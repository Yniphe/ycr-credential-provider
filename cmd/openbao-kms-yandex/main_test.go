package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Yniphe/ycr-credential-provider/internal/kms"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
	kmsplugin "github.com/openbao/go-kms-wrapping/plugin/v2"
	wrapping "github.com/openbao/go-kms-wrapping/v2"
)

func TestRunVersionAndInstallTo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	served := false
	if err := run([]string{"-version"}, &stdout, &stderr, func() { served = true }); err != nil {
		t.Fatalf("run -version: %v", err)
	}
	if served {
		t.Fatal("serve should not be called on -version")
	}
	if !strings.HasPrefix(stdout.String(), "openbao-kms-yandex ") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	dest := filepath.Join(t.TempDir(), "plugins", "openbao-kms-yandex")
	if err := run([]string{"-install-to", dest}, &stdout, &stderr, func() { served = true }); err != nil {
		t.Fatalf("run -install-to: %v", err)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatalf("stat installed binary: %v", err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected executable permissions, got %v", info.Mode().Perm())
	}
	if info.Size() == 0 {
		t.Fatal("installed binary is empty")
	}
}

func TestOpenBaoGRPCPluginRoundTrip(t *testing.T) {
	if os.Getenv("TEST_RUN_PLUGIN_HELPER") == "1" {
		caPEM, err := os.ReadFile(os.Getenv("TEST_CA_CERT_FILE"))
		if err != nil {
			t.Fatalf("read test CA: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			t.Fatal("failed to parse test CA PEM")
		}
		httpClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool},
			},
		}
		kmsplugin.Serve(&kmsplugin.ServeOpts{
			WrapperFactoryFunc: func() wrapping.Wrapper {
				return kms.NewWrapper(
					kms.WithUserAgent("openbao-kms-yandex/test"),
					kms.WithHTTPClient(httpClient),
				)
			},
		})
		return
	}

	const (
		keyID = "abj0123456789abcdef0"
		saID  = "aje0123456789abcdef0"
		jwt   = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6b3BlbmJhbzpvcGVuYmFvIn0.sig"
	)

	masterKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "t1.plugin-test-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case "/kms/v1/keys/" + keyID + ":encrypt":
			var req struct {
				Plaintext []byte `json:"plaintext"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			nonce := make([]byte, gcm.NonceSize())
			_, _ = io.ReadFull(rand.Reader, nonce)
			sealed := gcm.Seal(nonce, nonce, req.Plaintext, nil)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keyId":      keyID,
				"versionId":  "ver-grpc-1",
				"ciphertext": base64.StdEncoding.EncodeToString(sealed),
			})
		case "/kms/v1/keys/" + keyID + ":decrypt":
			var req struct {
				Ciphertext []byte `json:"ciphertext"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			ns := gcm.NonceSize()
			plain, err := gcm.Open(nil, req.Ciphertext[:ns], req.Ciphertext[ns:], nil)
			if err != nil {
				http.Error(w, "decrypt failed", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keyId":     keyID,
				"versionId": "ver-grpc-1",
				"plaintext": base64.StdEncoding.EncodeToString(plain),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	tokenPath := filepath.Join(tmpDir, "token")
	if err := os.WriteFile(tokenPath, []byte(jwt), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	caPath := filepath.Join(tmpDir, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write CA cert: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenBaoGRPCPluginRoundTrip$")
	cmd.Env = append(os.Environ(),
		"TEST_RUN_PLUGIN_HELPER=1",
		"TEST_CA_CERT_FILE="+caPath,
	)

	client := goplugin.NewClient(&goplugin.ClientConfig{
		HandshakeConfig:  kmsplugin.HandshakeConfig,
		VersionedPlugins: kmsplugin.PluginSets,
		Cmd:              cmd,
		AllowedProtocols: []goplugin.Protocol{goplugin.ProtocolGRPC},
		Logger:           hclog.NewNullLogger(),
	})
	defer client.Kill()

	rpcClient, err := client.Client()
	if err != nil {
		t.Fatalf("plugin client connect: %v", err)
	}
	raw, err := rpcClient.Dispense("wrapper")
	if err != nil {
		t.Fatalf("dispense wrapper: %v", err)
	}
	wrapper, ok := raw.(wrapping.Wrapper)
	if !ok {
		t.Fatalf("expected wrapping.Wrapper, got %T", raw)
	}

	ctx := context.Background()
	cfg, err := wrapper.SetConfig(ctx,
		wrapping.WithDisallowEnvVars(true),
		wrapping.WithConfigMap(map[string]string{
			"kms_key_id":         keyID,
			"service_account_id": saID,
			"token_path":         tokenPath,
			"kms_endpoint":       srv.URL,
			"iam_endpoint":       srv.URL + "/oauth/token",
		}),
	)
	if err != nil {
		t.Fatalf("gRPC SetConfig: %v", err)
	}
	if cfg.Metadata["kms_key_id"] != keyID {
		t.Fatalf("unexpected gRPC metadata: %+v", cfg.Metadata)
	}

	wt, err := wrapper.Type(ctx)
	if err != nil || wt != "yandexkms" {
		t.Fatalf("unexpected wrapper type %q (err=%v)", wt, err)
	}

	secret := []byte("openbao-root-key-material")
	aad := []byte("openbao-barrier")
	blob, err := wrapper.Encrypt(ctx, secret, wrapping.WithAad(aad))
	if err != nil {
		t.Fatalf("gRPC Encrypt: %v", err)
	}
	keyVersion, err := wrapper.KeyId(ctx)
	if err != nil || keyVersion != "ver-grpc-1" {
		t.Fatalf("unexpected gRPC KeyId %q (err=%v)", keyVersion, err)
	}

	out, err := wrapper.Decrypt(ctx, blob, wrapping.WithAad(aad))
	if err != nil {
		t.Fatalf("gRPC Decrypt: %v", err)
	}
	if !bytes.Equal(out, secret) {
		t.Fatalf("gRPC round-trip mismatch: got %q, want %q", out, secret)
	}
}
