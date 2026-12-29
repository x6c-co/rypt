package rypt

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testKeyID     = "b304a5c5-e2f4-4073-bb10-2bbd8ddb0714"
	testRequestID = "5f0c6a1e-8d0b-4c0e-9a55-3f1d2f7f6b21"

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

func TestCheckAPIKey(t *testing.T) {
	c := serveExpecting(t, "GET", "/", "", `{"message":"Hello, World!"}`)
	if err := c.CheckAPIKey(context.Background()); err != nil {
		t.Error(err)
	}
}

func TestCheckAPIKeyUnauthorized(t *testing.T) {
	c := serve(t, 401, `{"error":"unauthorized"}`)
	var apiErr *Error
	if err := c.CheckAPIKey(context.Background()); !errors.As(err, &apiErr) || apiErr.StatusCode != 401 {
		t.Errorf("err = %v, want status 401", err)
	}
}

func TestCheckAPIKeyBadResponse(t *testing.T) {
	for _, body := range []string{`<html>hello</html>`, `{}`} {
		if err := serve(t, 200, body).CheckAPIKey(context.Background()); err == nil {
			t.Errorf("%s: err = nil", body)
		}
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
				w.Header().Set("X-Request-Id", testRequestID)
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
			if res.RequestID != testRequestID {
				t.Errorf("RequestID = %q, want %q", res.RequestID, testRequestID)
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
		{"unauthorized", 401, `{"error":"unauthorized"}`, Error{StatusCode: 401, Message: "unauthorized"}},
		{"not found", 404, `{"error":"not found"}`, Error{StatusCode: 404, Message: "not found"}},
		{"not JSON", 502, `<html>bad gateway</html>`, Error{StatusCode: 502}},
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

func TestErrorRequestID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", testRequestID)
		w.WriteHeader(500)
		io.WriteString(w, `{"error":"internal server error"}`)
	}))
	defer srv.Close()

	err := New("test-key", WithURL(srv.URL)).CheckAPIKey(context.Background())
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.RequestID != testRequestID {
		t.Errorf("err = %+v, want request ID %s", err, testRequestID)
	}
}

func TestErrorString(t *testing.T) {
	tests := []struct {
		err  Error
		want string
	}{
		{Error{StatusCode: 502}, "rypt: status 502"},
		{Error{StatusCode: 404, Message: "not found"}, "rypt: status 404: not found"},
		{Error{StatusCode: 500, RequestID: "id"}, "rypt: status 500 (request ID id)"},
		{Error{StatusCode: 404, Message: "not found", RequestID: "id"}, "rypt: status 404: not found (request ID id)"},
	}

	for _, tt := range tests {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("%+v: %q, want %q", tt.err, got, tt.want)
		}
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

// serveExpecting starts a server that checks each request and gives the
// response, and returns a client for it.
func serveExpecting(t *testing.T, method, path, body, response string) *Client {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method || r.URL.Path != path {
			t.Errorf("request = %s %s, want %s %s", r.Method, r.URL.Path, method, path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("Authorization = %q", got)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if string(got) != body {
			t.Errorf("body = %s, want %s", got, body)
		}
		w.Header().Set("X-Request-Id", testRequestID)
		io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)

	return New("test-key", WithURL(srv.URL))
}

func TestUnwrap(t *testing.T) {
	c := serveExpecting(t, "POST", "/v1/keys/"+testKeyID+"/unwrap",
		`{"wrapped_data_key":"AQID"}`, `{"data_key":"`+testDataKey+`"}`)

	res, err := c.Unwrap(context.Background(), UnwrapRequest{KeyID: testKeyID, WrappedDataKey: []byte{1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	if want := bytes.Repeat([]byte("*"), 32); !bytes.Equal(res.DataKey, want) {
		t.Errorf("DataKey = %v, want %v", res.DataKey, want)
	}
	if res.RequestID != testRequestID {
		t.Errorf("RequestID = %q, want %q", res.RequestID, testRequestID)
	}
}

func TestUnwrapEmptyWrappedDataKey(t *testing.T) {
	c := serve(t, 200, `{"data_key":"AQID"}`)
	if _, err := c.Unwrap(context.Background(), UnwrapRequest{KeyID: testKeyID}); err == nil {
		t.Error("err = nil")
	}
}

func TestUnwrapNoDataKey(t *testing.T) {
	c := serve(t, 200, `{}`)
	if _, err := c.Unwrap(context.Background(), UnwrapRequest{KeyID: testKeyID, WrappedDataKey: []byte{1}}); err == nil {
		t.Error("err = nil")
	}
}

func TestGetKey(t *testing.T) {
	c := serveExpecting(t, "GET", "/v1/keys/"+testKeyID, "",
		`{"id":"`+testKeyID+`","primary_version":1,"created_at":"2026-12-21T12:36:59.123456Z"}`)

	got, err := c.GetKey(context.Background(), testKeyID)
	if err != nil {
		t.Fatal(err)
	}
	want := Key{
		ID:             testKeyID,
		PrimaryVersion: 1,
		CreatedAt:      time.Date(2026, 12, 21, 12, 36, 59, 123456000, time.UTC),
	}
	if *got != want {
		t.Errorf("key = %+v, want %+v", *got, want)
	}
}

func TestGetKeyMetrics(t *testing.T) {
	c := serveExpecting(t, "GET", "/v1/keys/"+testKeyID+"/metrics", "",
		`{"versions":[{"version":1,"wraps":120,"unwraps":340},{"version":2,"wraps":15,"unwraps":4}]}`)

	got, err := c.GetKeyMetrics(context.Background(), testKeyID)
	if err != nil {
		t.Fatal(err)
	}
	want := []KeyVersionMetrics{{1, 120, 340}, {2, 15, 4}}
	if !slices.Equal(got.Versions, want) {
		t.Errorf("versions = %+v, want %+v", got.Versions, want)
	}
}

func TestGetKeyAuditLog(t *testing.T) {
	c := serveExpecting(t, "GET", "/v1/keys/"+testKeyID+"/audit-log", "", `{"entries":[
		{"operation":"unwrap","version":2,"created_at":"2026-12-21T12:40:10.654321Z","request_id":"5f0c6a1e-8d0b-4c0e-9a55-3f1d2f7f6b21"},
		{"operation":"wrap","version":1,"created_at":"2026-12-21T12:36:59.123456Z","request_id":null}]}`)

	got, err := c.GetKeyAuditLog(context.Background(), testKeyID)
	if err != nil {
		t.Fatal(err)
	}
	want := []AuditLogEntry{
		{"unwrap", 2, time.Date(2026, 12, 21, 12, 40, 10, 654321000, time.UTC), "5f0c6a1e-8d0b-4c0e-9a55-3f1d2f7f6b21"},
		{"wrap", 1, time.Date(2026, 12, 21, 12, 36, 59, 123456000, time.UTC), ""},
	}
	if !slices.Equal(got.Entries, want) {
		t.Errorf("entries = %+v, want %+v", got.Entries, want)
	}
}

func TestRotateKey(t *testing.T) {
	c := serveExpecting(t, "POST", "/v1/keys/"+testKeyID+"/rotate", "", `{"primary_version":2}`)

	got, err := c.RotateKey(context.Background(), testKeyID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PrimaryVersion != 2 {
		t.Errorf("PrimaryVersion = %d, want 2", got.PrimaryVersion)
	}
}

// calls has every method that takes a key ID.
var calls = map[string]func(c *Client, keyID string) error{
	"Wrap": func(c *Client, keyID string) error {
		_, err := c.Wrap(context.Background(), WrapRequest{KeyID: keyID, DataKey: []byte("key")})
		return err
	},
	"Unwrap": func(c *Client, keyID string) error {
		_, err := c.Unwrap(context.Background(), UnwrapRequest{KeyID: keyID, WrappedDataKey: []byte{1}})
		return err
	},
	"GetKey": func(c *Client, keyID string) error {
		_, err := c.GetKey(context.Background(), keyID)
		return err
	},
	"GetKeyMetrics": func(c *Client, keyID string) error {
		_, err := c.GetKeyMetrics(context.Background(), keyID)
		return err
	},
	"GetKeyAuditLog": func(c *Client, keyID string) error {
		_, err := c.GetKeyAuditLog(context.Background(), keyID)
		return err
	},
	"RotateKey": func(c *Client, keyID string) error {
		_, err := c.RotateKey(context.Background(), keyID)
		return err
	},
}

func TestEmptyKeyID(t *testing.T) {
	c := New("test-key", WithURL("http://127.0.0.1:0"))
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			if err := call(c, ""); err == nil || err.Error() != "rypt: key ID is empty" {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestKeyNotFound(t *testing.T) {
	c := serve(t, 404, `{"error":"not found"}`)
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			var apiErr *Error
			if err := call(c, testKeyID); !errors.As(err, &apiErr) || apiErr.StatusCode != 404 {
				t.Errorf("err = %v, want status 404", err)
			}
		})
	}
}

func TestMinTLSVersion(t *testing.T) {
	tests := []struct {
		name    string
		version uint16
		wantErr bool
	}{
		{"TLS 1.2", tls.VersionTLS12, true},
		{"TLS 1.3", tls.VersionTLS13, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("protocol = %s, want HTTP/2", r.Proto)
				}
				io.WriteString(w, `{"message":"Hello, World!"}`)
			}))
			srv.EnableHTTP2 = true
			srv.TLS = &tls.Config{MaxVersion: tt.version}
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.StartTLS()
			defer srv.Close()

			c := New("test-key", WithURL(srv.URL))
			// Trust the server, so that only the version can fail.
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			c.http.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots

			err := c.CheckAPIKey(context.Background())
			if tt.wantErr && (err == nil || !strings.Contains(err.Error(), "protocol version")) {
				t.Errorf("err = %v, want a protocol version error", err)
			}
			if !tt.wantErr && err != nil {
				t.Error(err)
			}
		})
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
