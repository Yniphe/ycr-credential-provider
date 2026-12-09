package kms

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Yniphe/ycr-credential-provider/internal/identity"
	wrapping "github.com/openbao/go-kms-wrapping/v2"
)

const (
	WrapperType wrapping.WrapperType = "yandexkms"

	DefaultTokenPath         = "/var/run/secrets/yandex.cloud/token"
	DefaultTimeout           = 10 * time.Second
	DefaultCacheSafetyMargin = 5 * time.Minute

	mechanismDirect         uint64 = 0
	mechanismEnvelopeAESGCM uint64 = 1

	envBaoPrefix   = "BAO_YANDEXKMS_"
	envVaultPrefix = "VAULT_YANDEXKMS_"
)

type WrapperOption func(*Wrapper)

func WithUserAgent(userAgent string) WrapperOption {
	return func(w *Wrapper) {
		w.userAgent = strings.TrimSpace(userAgent)
	}
}

func WithHTTPClient(client *http.Client) WrapperOption {
	return func(w *Wrapper) {
		w.httpClient = client
	}
}

func WithCryptoClient(client CryptoClient) WrapperOption {
	return func(w *Wrapper) {
		w.injectedClient = client
	}
}

type Wrapper struct {
	mu sync.RWMutex

	userAgent      string
	httpClient     *http.Client
	injectedClient CryptoClient

	client           CryptoClient
	kmsKeyID         string
	serviceAccountID string
	tokenPath        string
	kmsEndpoint      string
	iamEndpoint      string

	currentKeyID atomic.Value
}

var _ wrapping.Wrapper = (*Wrapper)(nil)

func NewWrapper(opts ...WrapperOption) *Wrapper {
	w := &Wrapper{
		userAgent: "openbao-kms-yandex",
	}
	w.currentKeyID.Store("")
	for _, opt := range opts {
		if opt != nil {
			opt(w)
		}
	}
	return w
}

func (w *Wrapper) Type(_ context.Context) (wrapping.WrapperType, error) {
	return WrapperType, nil
}

func (w *Wrapper) KeyId(_ context.Context) (string, error) {
	keyID, _ := w.currentKeyID.Load().(string)
	return keyID, nil
}

func (w *Wrapper) SetConfig(_ context.Context, options ...wrapping.Option) (*wrapping.WrapperConfig, error) {
	opts, err := wrapping.GetOpts(options...)
	if err != nil {
		return nil, fmt.Errorf("parse wrapper options: %w", err)
	}

	cfgMap := opts.WithConfigMap
	allowEnv := !opts.WithDisallowEnvVars

	kmsKeyID := resolveSetting(allowEnv, []string{"KEY_ID", "KMS_KEY_ID"}, cfgMap, []string{"kms_key_id", "key_id"}, opts.WithKeyId)
	if err := ValidateKeyID(kmsKeyID); err != nil {
		return nil, err
	}

	serviceAccountID := resolveSetting(allowEnv, []string{"SERVICE_ACCOUNT_ID"}, cfgMap, []string{"service_account_id"}, "")
	tokenPath := resolveSetting(allowEnv, []string{"TOKEN_PATH", "SERVICE_ACCOUNT_TOKEN_FILE"}, cfgMap, []string{"token_path", "service_account_token_file"}, DefaultTokenPath)
	kmsEndpoint := resolveSetting(allowEnv, []string{"ENDPOINT", "KMS_ENDPOINT"}, cfgMap, []string{"kms_endpoint", "endpoint"}, DefaultAPIURL)
	iamEndpoint := resolveSetting(allowEnv, []string{"IAM_ENDPOINT", "TOKEN_URL"}, cfgMap, []string{"iam_endpoint", "token_url"}, identity.DefaultTokenURL)

	timeout, err := resolveDuration(allowEnv, []string{"TIMEOUT"}, cfgMap, []string{"timeout"}, DefaultTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid timeout: %w", err)
	}
	if timeout <= 0 {
		return nil, errors.New("timeout must be positive")
	}

	cacheSafetyMargin, err := resolveDuration(allowEnv, []string{"CACHE_SAFETY_MARGIN"}, cfgMap, []string{"cache_safety_margin"}, DefaultCacheSafetyMargin)
	if err != nil {
		return nil, fmt.Errorf("invalid cache_safety_margin: %w", err)
	}
	if cacheSafetyMargin < 0 {
		return nil, errors.New("cache_safety_margin must not be negative")
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	client := w.injectedClient
	if client == nil {
		httpClient := w.httpClient
		if httpClient == nil {
			httpClient = &http.Client{
				Timeout: timeout,
				CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}

		identityCfg := identity.Config{
			TokenURL:  iamEndpoint,
			Timeout:   timeout,
			UserAgent: w.userAgent,
		}
		if err := identityCfg.Validate(); err != nil {
			return nil, err
		}
		identityClient := identity.New(identityCfg, httpClient)
		tokenSource, err := identity.NewFileExchangeSource(identityClient, serviceAccountID, tokenPath, cacheSafetyMargin)
		if err != nil {
			return nil, err
		}

		kmsClient, err := New(Config{
			APIURL:    kmsEndpoint,
			Timeout:   timeout,
			UserAgent: w.userAgent,
		}, httpClient, tokenSource)
		if err != nil {
			return nil, err
		}
		client = kmsClient
	}

	w.client = client
	w.kmsKeyID = kmsKeyID
	w.serviceAccountID = serviceAccountID
	w.tokenPath = tokenPath
	w.kmsEndpoint = kmsEndpoint
	w.iamEndpoint = iamEndpoint
	w.currentKeyID.Store(kmsKeyID)

	metadata := map[string]string{
		"kms_key_id":   kmsKeyID,
		"kms_endpoint": kmsEndpoint,
		"iam_endpoint": iamEndpoint,
	}
	if serviceAccountID != "" {
		metadata["service_account_id"] = serviceAccountID
	}

	return &wrapping.WrapperConfig{
		Metadata: metadata,
	}, nil
}

func (w *Wrapper) Encrypt(ctx context.Context, plaintext []byte, options ...wrapping.Option) (*wrapping.BlobInfo, error) {
	if plaintext == nil {
		return nil, errors.New("given plaintext for encryption is nil")
	}

	opts, err := wrapping.GetOpts(options...)
	if err != nil {
		return nil, fmt.Errorf("parse encrypt options: %w", err)
	}

	client, keyID, err := w.resolveClientAndKey(opts.WithKeyId)
	if err != nil {
		return nil, err
	}

	var envOpts []wrapping.Option
	if len(opts.WithAad) > 0 {
		envOpts = append(envOpts, wrapping.WithAad(opts.WithAad))
	}

	envInfo, err := wrapping.EnvelopeEncrypt(plaintext, envOpts...)
	if err != nil {
		return nil, fmt.Errorf("envelope encrypt data: %w", err)
	}
	defer clear(envInfo.Key)

	resp, err := client.Encrypt(ctx, keyID, envInfo.Key, nil)
	if err != nil {
		return nil, fmt.Errorf("encrypt data key with Yandex KMS: %w", err)
	}

	if resp.VersionID != "" {
		w.currentKeyID.Store(resp.VersionID)
	}

	return &wrapping.BlobInfo{
		Ciphertext: envInfo.Ciphertext,
		Iv:         envInfo.Iv,
		KeyInfo: &wrapping.KeyInfo{
			Mechanism:  mechanismEnvelopeAESGCM,
			KeyId:      resp.VersionID,
			WrappedKey: resp.Ciphertext,
		},
	}, nil
}

func (w *Wrapper) Decrypt(ctx context.Context, blob *wrapping.BlobInfo, options ...wrapping.Option) ([]byte, error) {
	if blob == nil {
		return nil, errors.New("given input for decryption is nil")
	}

	opts, err := wrapping.GetOpts(options...)
	if err != nil {
		return nil, fmt.Errorf("parse decrypt options: %w", err)
	}

	client, keyID, err := w.resolveClientAndKey(opts.WithKeyId)
	if err != nil {
		return nil, err
	}

	mechanism := mechanismDirect
	if blob.KeyInfo != nil {
		mechanism = blob.KeyInfo.Mechanism
	}

	switch mechanism {
	case mechanismEnvelopeAESGCM:
		if blob.KeyInfo == nil || len(blob.KeyInfo.WrappedKey) == 0 {
			return nil, errors.New("encrypted blob is missing wrapped key")
		}
		resp, err := client.Decrypt(ctx, keyID, blob.KeyInfo.WrappedKey, nil)
		if err != nil {
			return nil, fmt.Errorf("decrypt data key with Yandex KMS: %w", err)
		}
		defer clear(resp.Plaintext)

		envInfo := &wrapping.EnvelopeInfo{
			Ciphertext: blob.Ciphertext,
			Key:        resp.Plaintext,
			Iv:         blob.Iv,
		}
		var envOpts []wrapping.Option
		if len(opts.WithAad) > 0 {
			envOpts = append(envOpts, wrapping.WithAad(opts.WithAad))
		}
		plaintext, err := wrapping.EnvelopeDecrypt(envInfo, envOpts...)
		if err != nil {
			return nil, fmt.Errorf("envelope decrypt data: %w", err)
		}
		return plaintext, nil

	case mechanismDirect:
		resp, err := client.Decrypt(ctx, keyID, blob.Ciphertext, opts.WithAad)
		if err != nil {
			return nil, fmt.Errorf("decrypt data with Yandex KMS: %w", err)
		}
		return resp.Plaintext, nil

	default:
		return nil, fmt.Errorf("unsupported encryption mechanism %d", mechanism)
	}
}

func (w *Wrapper) resolveClientAndKey(overrideKeyID string) (CryptoClient, string, error) {
	w.mu.RLock()
	client := w.client
	keyID := w.kmsKeyID
	w.mu.RUnlock()

	if client == nil {
		return nil, "", errors.New("wrapper is not configured")
	}
	if override := strings.TrimSpace(overrideKeyID); override != "" {
		if err := ValidateKeyID(override); err != nil {
			return nil, "", err
		}
		keyID = override
	}
	return client, keyID, nil
}

func resolveSetting(allowEnv bool, envSuffixes []string, cfgMap map[string]string, keys []string, fallback string) string {
	if allowEnv {
		for _, suffix := range envSuffixes {
			if value := strings.TrimSpace(os.Getenv(envBaoPrefix + suffix)); value != "" {
				return value
			}
			if value := strings.TrimSpace(os.Getenv(envVaultPrefix + suffix)); value != "" {
				return value
			}
		}
	}
	for _, key := range keys {
		if value := strings.TrimSpace(cfgMap[key]); value != "" {
			return value
		}
	}
	return strings.TrimSpace(fallback)
}

func resolveDuration(allowEnv bool, envSuffixes []string, cfgMap map[string]string, keys []string, fallback time.Duration) (time.Duration, error) {
	raw := resolveSetting(allowEnv, envSuffixes, cfgMap, keys, "")
	if raw == "" {
		return fallback, nil
	}
	return time.ParseDuration(raw)
}
