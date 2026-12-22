package rypt

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

const defaultBaseURL = "https://api.rypt.sh"

type RyptClient struct {
	apiKey string
	url    string
}

type Option func(*RyptClient)

func WithURL(url string) Option {
	return func(rc *RyptClient) {
		rc.url = url
	}
}

func NewRyptClient(apiKey string, opts ...Option) *RyptClient {
	rc := &RyptClient{
		apiKey: apiKey,
	}

	for _, opt := range opts {
		opt(rc)
	}

	return rc
}

type WrapRequest struct {
	KeyID   string `json:"-"`
	DataKey []byte `json:"data_key,omitempty"`
}

func (rc *RyptClient) Wrap(wr WrapRequest) ([]byte, error) {
	url := strings.Join([]string{defaultBaseURL, "v1", wr.KeyID, "wrap"}, "/")
	body := bytes.NewReader(wr.DataKey)

	res, err := http.Post(url, "application/json", body)
	if err != nil {
		return []byte{}, err
	}

	resBody, err := io.ReadAll(res.Body)
	if err != nil {
		return []byte{}, err
	}

	return resBody, nil
}
