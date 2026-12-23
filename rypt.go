// Package rypt encrypts files with keys held by rypt.sh, and is a client for
// its API, which wraps data keys.
package rypt

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultBaseURL  = "https://api.rypt.sh"
	defaultTimeout  = 30 * time.Second
	maxResponseSize = 1 << 20
)

// Client calls the rypt API. Create one with [New].
type Client struct {
	apiKey string
	url    string
	http   *http.Client
}

type Option func(*Client)

// WithURL sets the API's base URL.
func WithURL(url string) Option {
	return func(c *Client) {
		c.url = strings.TrimRight(url, "/")
	}
}

// New returns a client that authenticates with apiKey. It needs TLS 1.3 or
// later for an https URL.
func New(apiKey string, opts ...Option) *Client {
	c := &Client{
		apiKey: apiKey,
		url:    defaultBaseURL,
		http: &http.Client{
			Timeout: defaultTimeout,
			Transport: &http.Transport{
				Proxy:             http.ProxyFromEnvironment,
				TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13},
				ForceAttemptHTTP2: true, // off by default with a TLSClientConfig
				IdleConnTimeout:   90 * time.Second,
			},
			// A redirect could send the data key to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}

	for _, opt := range opts {
		opt(c)
	}

	return c
}

// Error is a response from the API with a status other than 2xx.
type Error struct {
	StatusCode int
	Message    string // empty if the response had no error message
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("rypt: status %d", e.StatusCode)
	}

	return fmt.Sprintf("rypt: status %d: %s", e.StatusCode, e.Message)
}

// CheckAPIKey returns nil if the API accepts the client's API key.
func (c *Client) CheckAPIKey(ctx context.Context) error {
	var res struct {
		Message string `json:"message"`
	}
	if err := c.do(ctx, http.MethodGet, "/", nil, &res); err != nil {
		return err
	}

	// Something other than the API may have answered.
	if res.Message == "" {
		return errors.New("rypt: response has no message")
	}

	return nil
}

type WrapRequest struct {
	KeyID string `json:"-"`
	// DataKey is the data key to wrap. If it is empty, the server
	// generates one and returns it in [WrapResponse].
	DataKey []byte `json:"data_key,omitempty"`
}

type WrapResponse struct {
	// DataKey is set only if the server generated the data key.
	DataKey        []byte `json:"data_key"`
	WrappedDataKey []byte `json:"wrapped_data_key"`
}

// Wrap encrypts a data key with the key wr.KeyID.
func (c *Client) Wrap(ctx context.Context, wr WrapRequest) (*WrapResponse, error) {
	path, err := keyPath(wr.KeyID)
	if err != nil {
		return nil, err
	}

	var res WrapResponse
	if err := c.do(ctx, http.MethodPost, path+"/wrap", wr, &res); err != nil {
		return nil, err
	}

	if len(res.WrappedDataKey) == 0 {
		return nil, errors.New("rypt: response has no wrapped data key")
	}
	if len(wr.DataKey) == 0 && len(res.DataKey) == 0 {
		return nil, errors.New("rypt: response has no generated data key")
	}

	return &res, nil
}

type UnwrapRequest struct {
	KeyID          string `json:"-"`
	WrappedDataKey []byte `json:"wrapped_data_key"`
}

type UnwrapResponse struct {
	DataKey []byte `json:"data_key"`
}

// Unwrap decrypts a wrapped data key that [Client.Wrap] made with the key
// ur.KeyID.
func (c *Client) Unwrap(ctx context.Context, ur UnwrapRequest) (*UnwrapResponse, error) {
	path, err := keyPath(ur.KeyID)
	if err != nil {
		return nil, err
	}
	if len(ur.WrappedDataKey) == 0 {
		return nil, errors.New("rypt: wrapped data key is empty")
	}

	var res UnwrapResponse
	if err := c.do(ctx, http.MethodPost, path+"/unwrap", ur, &res); err != nil {
		return nil, err
	}

	if len(res.DataKey) == 0 {
		return nil, errors.New("rypt: response has no data key")
	}

	return &res, nil
}

type Key struct {
	ID string `json:"id"`
	// PrimaryVersion is the key version that wraps data keys.
	PrimaryVersion int32     `json:"primary_version"`
	CreatedAt      time.Time `json:"created_at"`
}

// GetKey returns information about a key, never its key material.
func (c *Client) GetKey(ctx context.Context, keyID string) (*Key, error) {
	path, err := keyPath(keyID)
	if err != nil {
		return nil, err
	}

	var res Key
	if err := c.do(ctx, http.MethodGet, path, nil, &res); err != nil {
		return nil, err
	}

	return &res, nil
}

type KeyMetrics struct {
	// Versions has every version of the key, in order of version number.
	Versions []KeyVersionMetrics `json:"versions"`
}

type KeyVersionMetrics struct {
	Version int32 `json:"version"`
	Wraps   int64 `json:"wraps"`
	Unwraps int64 `json:"unwraps"`
}

// GetKeyMetrics returns how many times each version of a key has wrapped
// and unwrapped a data key. A count can be slightly low.
func (c *Client) GetKeyMetrics(ctx context.Context, keyID string) (*KeyMetrics, error) {
	path, err := keyPath(keyID)
	if err != nil {
		return nil, err
	}

	var res KeyMetrics
	if err := c.do(ctx, http.MethodGet, path+"/metrics", nil, &res); err != nil {
		return nil, err
	}

	return &res, nil
}

type RotateKeyResponse struct {
	// PrimaryVersion is the new key version.
	PrimaryVersion int32 `json:"primary_version"`
}

// RotateKey adds a new version to a key, which later wraps use. Data keys
// wrapped by earlier versions still unwrap.
//
// Every successful call adds a version. After an error such as a timeout, the
// key may have been rotated; [Client.GetKey] returns its primary version.
func (c *Client) RotateKey(ctx context.Context, keyID string) (*RotateKeyResponse, error) {
	path, err := keyPath(keyID)
	if err != nil {
		return nil, err
	}

	var res RotateKeyResponse
	if err := c.do(ctx, http.MethodPost, path+"/rotate", nil, &res); err != nil {
		return nil, err
	}

	return &res, nil
}

func keyPath(keyID string) (string, error) {
	if keyID == "" {
		return "", errors.New("rypt: key ID is empty")
	}

	return "/v1/keys/" + url.PathEscape(keyID), nil
}

// do sends in as JSON, if it is not nil, and decodes the response into out.
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("rypt: encode request: %w", err)
		}
		body = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.url+path, body)
	if err != nil {
		return fmt.Errorf("rypt: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("rypt: send request: %w", err)
	}
	defer res.Body.Close()

	resBody := io.LimitReader(res.Body, maxResponseSize)

	if res.StatusCode < 200 || res.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		// The status is enough if the body is not the API's JSON, such as
		// a proxy's error page.
		_ = json.NewDecoder(resBody).Decode(&e)
		return &Error{StatusCode: res.StatusCode, Message: e.Error}
	}

	if err := json.NewDecoder(resBody).Decode(out); err != nil {
		return fmt.Errorf("rypt: decode response: %w", err)
	}

	return nil
}
