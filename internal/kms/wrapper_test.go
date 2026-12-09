package kms

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
)

type fakeKMSServer struct {
	mu               sync.Mutex
	keyID            string
	serviceAccountID string
	expectedJWT      string
	iamToken         string
	versionSeq       atomic.Int64
	exchangeCalls    atomic.Int64
	aead             cipher.AEAD
}

func newFakeKMSServer(t *testing.T, keyID, serviceAccountID, expectedJWT string) (*httptest.Server, *fakeKMSServer) {
	t.Helper()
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

	fake := &fakeKMSServer{
		keyID:            keyID,
		serviceAccountID: serviceAccountID,
		expectedJWT:      expectedJWT,
		iamToken:         "t1.fake-iam-token",
		aead:             gcm,
	}
	fake.versionSeq.Store(1)

	srv := httptest.NewTLSServer(http.HandlerFunc(fake.handle))
	return srv, fake
}

func (f *fakeKMSServer) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/oauth/token":
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("audience") != f.serviceAccountID || r.Form.Get("subject_token") != f.expectedJWT {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.exchangeCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": f.iamToken,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})

	case "/kms/v1/keys/" + f.keyID + ":encrypt":
		if r.Header.Get("Authorization") != "Bearer "+f.iamToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req encryptRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		nonce := make([]byte, f.aead.NonceSize())
		_, _ = io.ReadFull(rand.Reader, nonce)
		sealed := f.aead.Seal(nonce, nonce, req.Plaintext, req.AADContext)
		ver := "ver-" + string(rune('0'+f.versionSeq.Load()))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keyId":      f.keyID,
			"versionId":  ver,
			"ciphertext": base64.StdEncoding.EncodeToString(sealed),
		})

	case "/kms/v1/keys/" + f.keyID + ":decrypt":
		if r.Header.Get("Authorization") != "Bearer "+f.iamToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req decryptRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		ns := f.aead.NonceSize()
		if len(req.Ciphertext) < ns {
			http.Error(w, "invalid ciphertext", http.StatusBadRequest)
			return
		}
		plain, err := f.aead.Open(nil, req.Ciphertext[:ns], req.Ciphertext[ns:], req.AADContext)
		if err != nil {
			http.Error(w, "decrypt failed", http.StatusBadRequest)
			return
		}
		ver := "ver-" + string(rune('0'+f.versionSeq.Load()))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keyId":     f.keyID,
			"versionId": ver,
			"plaintext": base64.StdEncoding.EncodeToString(plain),
		})

	default:
		http.NotFound(w, r)
	}
}

func TestWrapperEndToEndWIFAndEnvelope(t *testing.T) {
	const (
		keyID = "abj0123456789abcdef0"
		saID  = "aje0123456789abcdef0"
		jwt   = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6b3BlbmJhbzpvcGVuYmFvIn0.sig"
	)

	srv, fake := newFakeKMSServer(t, keyID, saID, jwt)
	defer srv.Close()

	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte(jwt+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	w := NewWrapper(WithHTTPClient(srv.Client()))
	ctx := context.Background()

	wt, err := w.Type(ctx)
	if err != nil || wt != WrapperType {
		t.Fatalf("unexpected Type: %q, err=%v", wt, err)
	}

	cfg, err := w.SetConfig(ctx,
		wrapping.WithDisallowEnvVars(true),
		wrapping.WithConfigMap(map[string]string{
			"kms_key_id":         keyID,
			"service_account_id": saID,
			"token_path":         tokenPath,
			"kms_endpoint":       srv.URL,
			"iam_endpoint":       srv.URL + "/oauth/token",
			"timeout":            "5s",
		}),
	)
	if err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if cfg.Metadata["kms_key_id"] != keyID || cfg.Metadata["service_account_id"] != saID {
		t.Fatalf("unexpected metadata: %+v", cfg.Metadata)
	}

	initialKeyID, err := w.KeyId(ctx)
	if err != nil || initialKeyID != keyID {
		t.Fatalf("expected initial KeyId %q, got %q (err=%v)", keyID, initialKeyID, err)
	}

	// Large payload (> 32 KiB KMS direct limit) + AAD proves envelope encryption works.
	largePlaintext := bytes.Repeat([]byte("openbao-barrier-key-payload-"), 3000)
	aad := []byte("openbao-seal-aad")

	blob, err := w.Encrypt(ctx, largePlaintext, wrapping.WithAad(aad))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if blob.KeyInfo == nil || blob.KeyInfo.Mechanism != mechanismEnvelopeAESGCM || blob.KeyInfo.KeyId != "ver-1" {
		t.Fatalf("unexpected KeyInfo: %+v", blob.KeyInfo)
	}

	gotKeyID, err := w.KeyId(ctx)
	if err != nil || gotKeyID != "ver-1" {
		t.Fatalf("expected KeyId ver-1 after encrypt, got %q (err=%v)", gotKeyID, err)
	}

	decrypted, err := w.Decrypt(ctx, blob, wrapping.WithAad(aad))
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(decrypted, largePlaintext) {
		t.Fatal("decrypted plaintext does not match original")
	}

	// Wrong AAD must fail authentication.
	if _, err := w.Decrypt(ctx, blob, wrapping.WithAad([]byte("wrong-aad"))); err == nil {
		t.Fatal("expected decrypt with wrong AAD to fail")
	}

	// Simulate KMS key rotation to ver-2 and verify KeyId updates while old blob still decrypts.
	fake.versionSeq.Store(2)
	blob2, err := w.Encrypt(ctx, []byte("rotated"))
	if err != nil {
		t.Fatalf("Encrypt after rotation: %v", err)
	}
	if blob2.KeyInfo.KeyId != "ver-2" {
		t.Fatalf("expected ver-2, got %q", blob2.KeyInfo.KeyId)
	}
	if got, _ := w.KeyId(ctx); got != "ver-2" {
		t.Fatalf("expected KeyId ver-2, got %q", got)
	}
	if got, err := w.Decrypt(ctx, blob, wrapping.WithAad(aad)); err != nil || !bytes.Equal(got, largePlaintext) {
		t.Fatalf("decrypt old blob after rotation failed: err=%v", err)
	}

	// IAM token should have been exchanged once and cached across all calls.
	if calls := fake.exchangeCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 WIF token exchange call, got %d", calls)
	}

	// Concurrent encrypt/decrypt/KeyId calls (verified under -race).
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			msg := []byte("concurrent-message")
			b, err := w.Encrypt(ctx, msg)
			if err != nil {
				t.Errorf("goroutine %d Encrypt: %v", idx, err)
				return
			}
			out, err := w.Decrypt(ctx, b)
			if err != nil || !bytes.Equal(out, msg) {
				t.Errorf("goroutine %d Decrypt: err=%v", idx, err)
			}
			_, _ = w.KeyId(ctx)
		}(i)
	}
	wg.Wait()
}

func TestWrapperEnvVarsAndDisallowEnvVars(t *testing.T) {
	t.Setenv("BAO_YANDEXKMS_KEY_ID", "abj11111111111111111")
	t.Setenv("BAO_YANDEXKMS_SERVICE_ACCOUNT_ID", "aje11111111111111111")

	w := NewWrapper(WithCryptoClient(noopCryptoClient{}))
	cfg, err := w.SetConfig(context.Background())
	if err != nil {
		t.Fatalf("SetConfig from env: %v", err)
	}
	if cfg.Metadata["kms_key_id"] != "abj11111111111111111" {
		t.Fatalf("expected key ID from env, got %q", cfg.Metadata["kms_key_id"])
	}

	w2 := NewWrapper(WithCryptoClient(noopCryptoClient{}))
	if _, err := w2.SetConfig(context.Background(), wrapping.WithDisallowEnvVars(true)); err == nil {
		t.Fatal("expected error when env vars are disallowed and config map is empty")
	}
}

func TestWrapperUnconfiguredAndDirectDecrypt(t *testing.T) {
	ctx := context.Background()
	unconfigured := NewWrapper()
	if _, err := unconfigured.Encrypt(ctx, []byte("data")); err == nil {
		t.Fatal("expected error when encrypting with unconfigured wrapper")
	}
	if _, err := unconfigured.Decrypt(ctx, &wrapping.BlobInfo{Ciphertext: []byte("x")}); err == nil {
		t.Fatal("expected error when decrypting with unconfigured wrapper")
	}

	// Direct decrypt (Mechanism == 0) fallback.
	w := NewWrapper(WithCryptoClient(noopCryptoClient{}))
	if _, err := w.SetConfig(ctx,
		wrapping.WithDisallowEnvVars(true),
		wrapping.WithConfigMap(map[string]string{"kms_key_id": "abj0123456789abcdef0"}),
	); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}

	plain, err := w.Decrypt(ctx, &wrapping.BlobInfo{Ciphertext: []byte("raw-ciphertext")})
	if err != nil {
		t.Fatalf("direct Decrypt: %v", err)
	}
	if string(plain) != "raw-ciphertext" {
		t.Fatalf("unexpected direct plaintext %q", plain)
	}

	if _, err := w.Decrypt(ctx, &wrapping.BlobInfo{
		Ciphertext: []byte("x"),
		KeyInfo:    &wrapping.KeyInfo{Mechanism: 99},
	}); err == nil {
		t.Fatal("expected error for unsupported mechanism")
	}
}

type noopCryptoClient struct{}

func (noopCryptoClient) Encrypt(_ context.Context, keyID string, plaintext, _ []byte) (EncryptResult, error) {
	if len(plaintext) == 0 {
		return EncryptResult{}, errors.New("empty")
	}
	return EncryptResult{KeyID: keyID, VersionID: "ver-noop", Ciphertext: append([]byte(nil), plaintext...)}, nil
}

func (noopCryptoClient) Decrypt(_ context.Context, keyID string, ciphertext, _ []byte) (DecryptResult, error) {
	return DecryptResult{KeyID: keyID, VersionID: "ver-noop", Plaintext: append([]byte(nil), ciphertext...)}, nil
}
