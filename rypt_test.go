package rypt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

const (
	testKeyID = "b304a5c5-e2f4-4073-bb10-2bbd8ddb0714"

	// 32 bytes of '*', from the examples in api.yaml.
	testDataKey = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio="
)

// serve starts a server that always gives the same response, and returns a
// client for it.
func serve(t *testing.T, status int, body string) *Client {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	return New("test-key", WithURL(srv.URL))
}

func TestNewDefaultURL(t *testing.T) {
	if got := New("test-key").url; got != "https://api.rypt.sh" {
		t.Errorf("url = %q", got)
	}
}

func TestWrap(t *testing.T) {
	dataKey := bytes.Repeat([]byte("*"), 32)

	tests := []struct {
		name        string
		dataKey     []byte
		wantBody    string
		response    string
		wantDataKey []byte
	}{
		{
			name:     "client data key",
			dataKey:  dataKey,
			wantBody: `{"data_key":"` + testDataKey + `"}`,
			response: `{"wrapped_data_key":"AQID"}`,
		},
		{
			name:        "generated data key",
			wantBody:    `{}`,
			response:    `{"data_key":"` + testDataKey + `","wrapped_data_key":"AQID"}`,
			wantDataKey: dataKey,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("method = %s", r.Method)
				}
				if want := "/v1/keys/" + testKeyID + "/wrap"; r.URL.Path != want {
					t.Errorf("path = %s, want %s", r.URL.Path, want)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
					t.Errorf("Authorization = %q", got)
				}
				if got := r.Header.Get("Content-Type"); got != "application/json" {
					t.Errorf("Content-Type = %q", got)
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				if string(body) != tt.wantBody {
					t.Errorf("body = %s, want %s", body, tt.wantBody)
				}
				io.WriteString(w, tt.response)
			}))
			defer srv.Close()

			// The trailing slash must not end up in the path.
			c := New("test-key", WithURL(srv.URL+"/"))
			res, err := c.Wrap(context.Background(), WrapRequest{KeyID: testKeyID, DataKey: tt.dataKey})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(res.WrappedDataKey, []byte{1, 2, 3}) {
				t.Errorf("WrappedDataKey = %v", res.WrappedDataKey)
			}
			if !bytes.Equal(res.DataKey, tt.wantDataKey) {
				t.Errorf("DataKey = %v, want %v", res.DataKey, tt.wantDataKey)
			}
		})
	}
}

func TestWrapAPIError(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   Error
	}{
		{"unauthorized", 401, `{"error":"unauthorized"}`, Error{401, "unauthorized"}},
		{"not found", 404, `{"error":"not found"}`, Error{404, "not found"}},
		{"not JSON", 502, `<html>bad gateway</html>`, Error{502, ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := serve(t, tt.status, tt.body)
			res, err := c.Wrap(context.Background(), WrapRequest{KeyID: testKeyID, DataKey: []byte("key")})
			if res != nil {
				t.Errorf("response = %v, want nil", res)
			}
			var apiErr *Error
			if !errors.As(err, &apiErr) {
				t.Fatalf("err = %v, want *Error", err)
			}
			if *apiErr != tt.want {
				t.Errorf("err = %+v, want %+v", *apiErr, tt.want)
			}
		})
	}
}

func TestWrapBadResponse(t *testing.T) {
	tests := []struct {
		name    string
		dataKey []byte
		body    string
	}{
		{"not JSON", []byte("key"), `hello`},
		{"no wrapped data key", []byte("key"), `{}`},
		{"no generated data key", nil, `{"wrapped_data_key":"AQID"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := serve(t, 200, tt.body)
			if _, err := c.Wrap(context.Background(), WrapRequest{KeyID: testKeyID, DataKey: tt.dataKey}); err == nil {
				t.Error("err = nil")
			}
		})
	}
}

func TestWrapEmptyKeyID(t *testing.T) {
	c := serve(t, 200, `{"wrapped_data_key":"AQID"}`)
	if _, err := c.Wrap(context.Background(), WrapRequest{DataKey: []byte("key")}); err == nil {
		t.Error("err = nil")
	}
}

func TestWrapDoesNotFollowRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("redirect was followed")
	}))
	defer target.Close()

	srv := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	defer srv.Close()

	_, err := New("test-key", WithURL(srv.URL)).Wrap(context.Background(), WrapRequest{KeyID: testKeyID, DataKey: []byte("key")})
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTemporaryRedirect {
		t.Errorf("err = %v, want status 307", err)
	}
}
