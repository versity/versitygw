// Copyright 2026 Versity Software
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package s3api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/s3api/controllers"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

const shutdownTestBody = "object data"

// shutdownBackend holds a call back until the server that made it shuts down,
// then answers with the error of the call's context, if any.
type shutdownBackend struct {
	backend.BackendUnsupported
	entered chan struct{}
}

func (b *shutdownBackend) wait(ctx context.Context) error {
	rctx, ok := httpctx.RequestCtx(ctx)
	if !ok {
		return errors.New("not the context of a request")
	}
	b.entered <- struct{}{}
	select {
	// fasthttp cancels the RequestCtx when the shutdown starts
	case <-rctx.Done():
		return ctx.Err()
	case <-time.After(shutDownDuration):
		return errors.New("the shutdown did not start")
	}
}

func (b *shutdownBackend) PutObject(ctx context.Context, input s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	if _, err := io.Copy(io.Discard, input.Body); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	return s3response.PutObjectOutput{ETag: "etag"}, b.wait(ctx)
}

// GetObject returns a body that is read after the handler returned.
func (b *shutdownBackend) GetObject(ctx context.Context, _ *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
	length := int64(len(shutdownTestBody))
	return &s3.GetObjectOutput{
		ContentLength: &length,
		Body: &shutdownBody{
			Reader: strings.NewReader(shutdownTestBody),
			wait:   func() error { return b.wait(ctx) },
		},
	}, nil
}

func (b *shutdownBackend) ListBucketsAndOwners(ctx context.Context) ([]s3response.Bucket, error) {
	return nil, b.wait(ctx)
}

func (*shutdownBackend) GetBucketAcl(context.Context, *s3.GetBucketAclInput) ([]byte, error) {
	return []byte{}, nil
}

func (*shutdownBackend) GetBucketCors(context.Context, string) ([]byte, error) {
	return nil, s3err.GetAPIError(s3err.ErrNoSuchCORSConfiguration)
}

func (*shutdownBackend) GetObjectLockConfiguration(context.Context, string) ([]byte, error) {
	return nil, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)
}

type shutdownBody struct {
	io.Reader
	wait func() error
}

func (b *shutdownBody) Read(p []byte) (int, error) {
	if b.wait != nil {
		if err := b.wait(); err != nil {
			return 0, err
		}
		b.wait = nil
	}
	return b.Reader.Read(p)
}

func (*shutdownBody) Close() error { return nil }

// TestShutDownFinishesOpenRequests checks that the backend call of a request
// that is open when a shutdown starts isn't canceled, and that the client gets
// the whole response.
func TestShutDownFinishesOpenRequests(t *testing.T) {
	type server struct {
		serve    func([]string) error
		shutdown func() error
	}
	s3Server := func(t *testing.T, be backend.Backend, onListen func([]net.Addr)) server {
		sa, err := New(be, testAdminRoot, "us-east-1", testAdminIAM(), nil, nil, nil, nil,
			WithQuiet(), WithConcurrencyLimiter(10, 10), WithOnListenAddrs(onListen))
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		return server{sa.ServeMultiPort, sa.ShutDown}
	}
	adminServer := func(_ *testing.T, be backend.Backend, onListen func([]net.Addr)) server {
		sa := NewAdminServer(be, testAdminRoot, "us-east-1", testAdminIAM(), nil, controllers.S3ApiController{},
			WithAdminQuiet(), WithAdminConcurrencyLimiter(10, 10),
			WithAdminWrapListener(func(ln net.Listener) net.Listener {
				onListen([]net.Addr{ln.Addr()})
				return ln
			}))
		return server{sa.ServeMultiPort, sa.Shutdown}
	}

	for _, tt := range []struct {
		name      string
		newServer func(*testing.T, backend.Backend, func([]net.Addr)) server
		method    string
		path      string
		body      string
		wantBody  string
	}{
		{"upload", s3Server, http.MethodPut, "/bucket/key", shutdownTestBody, ""},
		{"download", s3Server, http.MethodGet, "/bucket/key", "", shutdownTestBody},
		{"admin request", adminServer, http.MethodPatch, "/list-buckets", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			be := &shutdownBackend{entered: make(chan struct{}, 1)}
			listening := make(chan string, 1)
			srv := tt.newServer(t, be, func(addrs []net.Addr) { listening <- addrs[0].String() })
			go srv.serve([]string{"127.0.0.1:0"}) //nolint:errcheck

			req := signedRequest(t, tt.method, tt.path, "us-east-1", tt.body, nil)
			req.RequestURI = ""
			req.URL.Host = receiveBefore(t, listening, "listen")

			type result struct {
				status int
				body   string
				err    error
			}
			done := make(chan result, 1)
			go func() {
				client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: shutDownDuration}
				resp, err := client.Do(req)
				if err != nil {
					done <- result{err: err}
					return
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				done <- result{resp.StatusCode, string(body), err}
			}()

			receiveBefore(t, be.entered, "reach the backend")
			if err := srv.shutdown(); err != nil {
				t.Errorf("shutdown error = %v", err)
			}
			got := receiveBefore(t, done, "respond")
			if got.err != nil || got.status != http.StatusOK {
				t.Fatalf("got status %d, body %q, error %v, want 200", got.status, got.body, got.err)
			}
			if tt.wantBody != "" && got.body != tt.wantBody {
				t.Errorf("got body %q, want %q", got.body, tt.wantBody)
			}
		})
	}
}

func receiveBefore[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(shutDownDuration):
		t.Fatalf("the server did not %s in time", what)
		panic("unreachable")
	}
}
