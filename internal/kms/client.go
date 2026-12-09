package kms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Yniphe/ycr-credential-provider/internal/identity"
)

const (
	DefaultAPIURL    = "https://kms.yandex"
	maxPlaintextSize = 32 * 1024
	maxAADSize       = 8 * 1024
	maxResponseSize  = 1 << 20
)

type Config struct {
	APIURL    string
	Timeout   time.Duration
	UserAgent string
}

func (c Config) Validate() error {
	endpoint, err := url.Parse(c.APIURL)
	if err != nil {
		return fmt.Errorf("invalid KMS API URL: %w", err)
	}
	if endpoint.Scheme != "https" || endpoint.Host == "" {
		return errors.New("KMS API URL must be an absolute HTTPS URL")
	}
	if endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return errors.New("KMS API URL must not contain user information, query, or fragment")
	}
	if c.Timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	return nil
}

type EncryptResult struct {
	KeyID      string
	VersionID  string
	Ciphertext []byte
}

type DecryptResult struct {
	KeyID     string
	VersionID string
	Plaintext []byte
}

type CryptoClient interface {
	Encrypt(ctx context.Context, keyID string, plaintext, aad []byte) (EncryptResult, error)
	Decrypt(ctx context.Context, keyID string, ciphertext, aad []byte) (DecryptResult, error)
}

type encryptRequest struct {
	Plaintext  []byte `json:"plaintext"`
	AADContext []byte `json:"aadContext,omitempty"`
}

type encryptResponse struct {
	KeyID      string `json:"keyId"`
	VersionID  string `json:"versionId"`
	Ciphertext []byte `json:"ciphertext"`
}

type decryptRequest struct {
	Ciphertext []byte `json:"ciphertext"`
	AADContext []byte `json:"aadContext,omitempty"`
}

type decryptResponse struct {
	KeyID     string `json:"keyId"`
	VersionID string `json:"versionId"`
	Plaintext []byte `json:"plaintext"`
}

type Client struct {
	config Config
	base   *url.URL
	http   *http.Client
	tokens identity.TokenSource
}

func New(config Config, httpClient *http.Client, tokens identity.TokenSource) (*Client, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	base, err := url.Parse(strings.TrimRight(config.APIURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("parse KMS API URL: %w", err)
	}
	if httpClient == nil {
		return nil, errors.New("HTTP client is required")
	}
	if tokens == nil {
		return nil, errors.New("IAM token source is required")
	}
	return &Client{config: config, base: base, http: httpClient, tokens: tokens}, nil
}

func (c *Client) Encrypt(ctx context.Context, keyID string, plaintext, aad []byte) (EncryptResult, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return EncryptResult{}, err
	}
	if len(plaintext) == 0 {
		return EncryptResult{}, errors.New("KMS plaintext is required")
	}
	if len(plaintext) > maxPlaintextSize {
		return EncryptResult{}, fmt.Errorf("KMS plaintext exceeds %d bytes", maxPlaintextSize)
	}
	if len(aad) > maxAADSize {
		return EncryptResult{}, fmt.Errorf("KMS AAD context exceeds %d bytes", maxAADSize)
	}

	var response encryptResponse
	if err := c.doJSON(ctx, keyID, "encrypt", encryptRequest{
		Plaintext:  plaintext,
		AADContext: aad,
	}, &response); err != nil {
		return EncryptResult{}, err
	}
	if len(response.Ciphertext) == 0 {
		return EncryptResult{}, errors.New("KMS encrypt response contains no ciphertext")
	}
	if strings.TrimSpace(response.VersionID) == "" {
		return EncryptResult{}, errors.New("KMS encrypt response contains no key version ID")
	}

	return EncryptResult{
		KeyID:      response.KeyID,
		VersionID:  response.VersionID,
		Ciphertext: response.Ciphertext,
	}, nil
}

func (c *Client) Decrypt(ctx context.Context, keyID string, ciphertext, aad []byte) (DecryptResult, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return DecryptResult{}, err
	}
	if len(ciphertext) == 0 {
		return DecryptResult{}, errors.New("KMS ciphertext is required")
	}
	if len(aad) > maxAADSize {
		return DecryptResult{}, fmt.Errorf("KMS AAD context exceeds %d bytes", maxAADSize)
	}

	var response decryptResponse
	if err := c.doJSON(ctx, keyID, "decrypt", decryptRequest{
		Ciphertext: ciphertext,
		AADContext: aad,
	}, &response); err != nil {
		return DecryptResult{}, err
	}
	if len(response.Plaintext) == 0 {
		return DecryptResult{}, errors.New("KMS decrypt response contains no plaintext")
	}

	return DecryptResult{
		KeyID:     response.KeyID,
		VersionID: response.VersionID,
		Plaintext: response.Plaintext,
	}, nil
}

func (c *Client) doJSON(ctx context.Context, keyID, action string, reqBody, respBody any) error {
	token, err := c.tokens.Token(ctx)
	if err != nil {
		return fmt.Errorf("get Yandex IAM token: %w", err)
	}

	encoded, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("encode KMS %s request: %w", action, err)
	}
	defer clear(encoded)

	endpoint := *c.base
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/kms/v1/keys/" + url.PathEscape(keyID) + ":" + action

	requestContext, cancel := context.WithTimeout(ctx, c.config.Timeout)
	defer cancel()

	request, err := http.NewRequestWithContext(requestContext, http.MethodPost, endpoint.String(), bytes.NewReader(encoded))
	if err != nil {
		return fmt.Errorf("create KMS %s request: %w", action, err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	if c.config.UserAgent != "" {
		request.Header.Set("User-Agent", c.config.UserAgent)
	}

	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("call KMS %s: %w", action, err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize+1))
	if err != nil {
		return fmt.Errorf("read KMS %s response: %w", action, err)
	}
	defer clear(body)

	if len(body) > maxResponseSize {
		return fmt.Errorf("KMS %s response is too large", action)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return kmsResponseError(action, response)
	}

	if err := json.Unmarshal(body, respBody); err != nil {
		return fmt.Errorf("decode KMS %s response: %w", action, err)
	}
	return nil
}

func ValidateKeyID(value string) error {
	if value == "" {
		return errors.New("Yandex KMS key ID is required")
	}
	if len(value) > 50 {
		return errors.New("Yandex KMS key ID is too long")
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return errors.New("Yandex KMS key ID contains invalid characters")
		}
	}
	return nil
}

func kmsResponseError(action string, response *http.Response) error {
	requestID := response.Header.Get("X-Request-Id")
	if requestID == "" {
		requestID = response.Header.Get("X-Ya-Request-Id")
	}
	if requestID != "" {
		return fmt.Errorf("KMS %s returned HTTP %d (request ID %s)", action, response.StatusCode, requestID)
	}
	return fmt.Errorf("KMS %s returned HTTP %d", action, response.StatusCode)
}
