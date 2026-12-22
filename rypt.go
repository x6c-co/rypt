// Package rypt is a client for the rypt.sh API, which wraps data keys.
package rypt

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

// New returns a client that authenticates with apiKey.
func New(apiKey string, opts ...Option) *Client {
	c := &Client{
		apiKey: apiKey,
		url:    defaultBaseURL,
		http: &http.Client{
			Timeout: defaultTimeout,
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
	if wr.KeyID == "" {
		return nil, errors.New("rypt: key ID is empty")
	}

	var res WrapResponse
	path := "/v1/keys/" + url.PathEscape(wr.KeyID) + "/wrap"
	if err := c.do(ctx, http.MethodPost, path, wr, &res); err != nil {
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
