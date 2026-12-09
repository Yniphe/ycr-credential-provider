package kms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type staticTokenSource struct {
	token string
	err   error
}

func (s staticTokenSource) Token(context.Context) (string, error) {
	return s.token, s.err
}

func TestConfigValidate(t *testing.T) {
	valid := Config{
		APIURL:  DefaultAPIURL,
		Timeout: 5 * time.Second,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}

	cases := []struct {
		name string
		cfg  Config
	}{
		{"http scheme", Config{APIURL: "http://kms.yandex", Timeout: time.Second}},
		{"missing host", Config{APIURL: "https://", Timeout: time.Second}},
		{"userinfo", Config{APIURL: "https://user:pass@kms.yandex", Timeout: time.Second}},
		{"query", Config{APIURL: "https://kms.yandex?foo=bar", Timeout: time.Second}},
		{"fragment", Config{APIURL: "https://kms.yandex#frag", Timeout: time.Second}},
		{"zero timeout", Config{APIURL: DefaultAPIURL, Timeout: 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestValidateKeyID(t *testing.T) {
	for _, valid := range []string{"abj0123456789abcdef0", "key-123"} {
		if err := ValidateKeyID(valid); err != nil {
			t.Fatalf("expected %q to be valid, got %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "UPPERCASE", "../escape", "key/slash", strings.Repeat("a", 51)} {
		if err := ValidateKeyID(invalid); err == nil {
			t.Fatalf("expected %q to be invalid", invalid)
		}
	}
}

func TestClientEncryptDecrypt(t *testing.T) {
	const (
		keyID     = "abj0123456789abcdef0"
		versionID = "abj9999999999version1"
		iamToken  = "t1.test-iam-token"
	)
	plaintext := []byte("super-secret-dek-material-32bytes")
	aad := []byte("openbao-aad")
	ciphertext := []byte("yc-kms-wrapped-ciphertext")

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method %s", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+iamToken {
			t.Errorf("unexpected Authorization header %q", got)
		}
		if got := r.Header.Get("User-Agent"); got != "test-agent/1.0" {
			t.Errorf("unexpected User-Agent %q", got)
		}

		switch r.URL.Path {
		case "/kms/v1/keys/" + keyID + ":encrypt":
			var req map[string]string
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode encrypt request: %v", err)
			}
			gotPlain, err := base64.StdEncoding.DecodeString(req["plaintext"])
			if err != nil || !bytes.Equal(gotPlain, plaintext) {
				t.Errorf("unexpected plaintext %q (err=%v)", gotPlain, err)
			}
			gotAAD, err := base64.StdEncoding.DecodeString(req["aadContext"])
			if err != nil || !bytes.Equal(gotAAD, aad) {
				t.Errorf("unexpected aadContext %q (err=%v)", gotAAD, err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keyId":      keyID,
				"versionId":  versionID,
				"ciphertext": base64.StdEncoding.EncodeToString(ciphertext),
			})

		case "/kms/v1/keys/" + keyID + ":decrypt":
			var req map[string]string
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode decrypt request: %v", err)
			}
			gotCipher, err := base64.StdEncoding.DecodeString(req["ciphertext"])
			if err != nil || !bytes.Equal(gotCipher, ciphertext) {
				t.Errorf("unexpected ciphertext %q (err=%v)", gotCipher, err)
			}
			gotAAD, err := base64.StdEncoding.DecodeString(req["aadContext"])
			if err != nil || !bytes.Equal(gotAAD, aad) {
				t.Errorf("unexpected aadContext %q (err=%v)", gotAAD, err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keyId":     keyID,
				"versionId": versionID,
				"plaintext": base64.StdEncoding.EncodeToString(plaintext),
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := New(Config{
		APIURL:    server.URL,
		Timeout:   5 * time.Second,
		UserAgent: "test-agent/1.0",
	}, server.Client(), staticTokenSource{token: iamToken})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	enc, err := client.Encrypt(context.Background(), keyID, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if enc.VersionID != versionID || !bytes.Equal(enc.Ciphertext, ciphertext) {
		t.Fatalf("unexpected EncryptResult: %+v", enc)
	}

	dec, err := client.Decrypt(context.Background(), keyID, ciphertext, aad)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if dec.VersionID != versionID || !bytes.Equal(dec.Plaintext, plaintext) {
		t.Fatalf("unexpected DecryptResult: %+v", dec)
	}
}

func TestClientErrorSanitizationAndLimits(t *testing.T) {
	const (
		keyID      = "abj0123456789abcdef0"
		secretBody = "SENSITIVE_BACKEND_BODY_DO_NOT_LEAK"
		iamToken   = "t1.super-secret-token"
	)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "req-abc-123")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(secretBody))
	}))
	defer server.Close()

	client, err := New(Config{
		APIURL:  server.URL,
		Timeout: 5 * time.Second,
	}, server.Client(), staticTokenSource{token: iamToken})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = client.Encrypt(context.Background(), keyID, []byte("dek"), nil)
	if err == nil {
		t.Fatal("expected HTTP 403 error")
	}
	if !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), "req-abc-123") {
		t.Fatalf("unexpected error format: %v", err)
	}
	if strings.Contains(err.Error(), secretBody) || strings.Contains(err.Error(), iamToken) {
		t.Fatalf("error leaked sensitive data: %v", err)
	}

	if _, err := client.Encrypt(context.Background(), keyID, bytes.Repeat([]byte("a"), maxPlaintextSize+1), nil); err == nil {
		t.Fatal("expected error for oversized plaintext")
	}
	if _, err := client.Encrypt(context.Background(), keyID, []byte("dek"), bytes.Repeat([]byte("b"), maxAADSize+1)); err == nil {
		t.Fatal("expected error for oversized AAD")
	}
}
