// Copyright 2023 Versity Software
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
	"bytes"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/internal/bwlimit"
	"github.com/versity/versitygw/internal/netutil"
	"github.com/versity/versitygw/metrics"
	"github.com/versity/versitygw/s3api/middlewares"
)

func newTestS3ApiServer(opts ...Option) (*S3ApiServer, error) {
	return newTestS3ApiServerWithMetrics(nil, opts...)
}

func newTestS3ApiServerWithMetrics(mm metrics.Manager, opts ...Option) (*S3ApiServer, error) {
	allOpts := append([]Option{WithConcurrencyLimiter(10, 10)}, opts...)

	return New(
		backend.BackendUnsupported{},
		middlewares.RootUserConfig{Access: "access", Secret: "secret"},
		"us-east-1",
		auth.NewIAMServiceSingle(auth.Account{Access: "access", Secret: "secret"}),
		nil,
		nil,
		nil,
		mm,
		allOpts...,
	)
}

func TestS3ApiServer_Serve(t *testing.T) {
	tests := []struct {
		name    string
		sa      *S3ApiServer
		wantErr bool
		port    string
	}{
		{
			name:    "Serve-invalid-tcp-address",
			wantErr: true,
			sa: &S3ApiServer{
				app:     fiber.New(),
				backend: backend.BackendUnsupported{},
				Router:  &S3ApiRouter{},
			},
			port: "localhost:notaport",
		},
		{
			name:    "Serve-invalid-tcp-address-with-certificate",
			wantErr: true,
			sa: &S3ApiServer{
				app:         fiber.New(),
				backend:     backend.BackendUnsupported{},
				Router:      &S3ApiRouter{},
				CertStorage: &netutil.CertStorage{},
			},
			port: "localhost:notaport",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.sa.ServeMultiPort([]string{tt.port}); (err != nil) != tt.wantErr {
				t.Errorf("S3ApiServer.Serve() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestWithBandwidthLimitValidation(t *testing.T) {
	for _, tt := range []struct {
		name    string
		opt     Option
		wantErr string
	}{
		{"unlimited", WithBandwidthLimit(0, 0, 0, 0), ""},
		{"minimum rate", WithBandwidthLimit(bwlimit.MinRate, 0, bwlimit.MinRate, 0), ""},
		{"maximum rate", WithBandwidthLimit(bwlimit.MaxRate, 0, bwlimit.MaxRate, 0), ""},
		{"negative rate", WithBandwidthLimit(0, 0, -1, 0), "egress bandwidth rate must not be negative"},
		{"rate below minimum", WithBandwidthLimit(bwlimit.MinRate-1, 0, 0, 0), "ingress bandwidth rate must be at least"},
		{"rate above maximum", WithBandwidthLimit(0, 0, bwlimit.MaxRate+1, 0), "egress bandwidth rate must not exceed"},
		{"burst without rate", WithBandwidthLimit(0, 1<<20, 0, 0), "ingress bandwidth burst requires a non-zero rate"},
		{"burst below minimum", WithBandwidthLimit(0, 0, 1<<20, 1024), "egress bandwidth burst must be at least"},
		{"burst above maximum", WithBandwidthLimit(0, 0, 1<<30, 1<<31), "egress bandwidth burst must not exceed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newTestS3ApiServer(tt.opt)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("New() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("New() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestWithWriteBufferSize(t *testing.T) {
	sa, err := newTestS3ApiServer(WithWriteBufferSize(64 << 10))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if got := sa.app.Config().WriteBufferSize; got != 64<<10 {
		t.Fatalf("WriteBufferSize = %d, want %d", got, 64<<10)
	}
}

// TestWithOnListenAddrs serves on port 0 and checks that the listen hook
// reports the port the kernel chose, after the bind, for a listener that
// accepts connections.
func TestWithOnListenAddrs(t *testing.T) {
	got := make(chan []net.Addr, 1)
	sa, err := newTestS3ApiServer(WithOnListenAddrs(func(addrs []net.Addr) { got <- addrs }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- sa.ServeMultiPort([]string{"127.0.0.1:0"}) }()

	var addrs []net.Addr
	select {
	case addrs = <-got:
	case err := <-served:
		t.Fatalf("ServeMultiPort() returned before the listen hook fired: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("listen hook did not fire")
	}
	if len(addrs) != 1 {
		t.Fatalf("hook received %d addresses, want 1: %v", len(addrs), addrs)
	}
	tcp, ok := addrs[0].(*net.TCPAddr)
	if !ok || tcp.Port == 0 || !tcp.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("hook received %v, want a 127.0.0.1 address with the bound port", addrs[0])
	}
	conn, err := net.DialTimeout("tcp", tcp.String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dialing the reported address: %v", err)
	}
	conn.Close()

	if err := sa.ShutDown(); err != nil {
		t.Fatalf("ShutDown() error = %v", err)
	}
	// ServeMultiPort reports the closed listener on the way out; only that
	// it returns matters here.
	select {
	case <-served:
	case <-time.After(shutDownDuration + time.Second):
		t.Fatal("ServeMultiPort() did not return after ShutDown()")
	}
}

// TestShutDownFromListenHook shuts the server down from the listen hook,
// which fiber runs before fasthttp's Serve registers the listener for its
// own Shutdown to close.
func TestShutDownFromListenHook(t *testing.T) {
	var sa *S3ApiServer
	shutDown := make(chan error, 1)
	sa, err := newTestS3ApiServer(WithOnListen(func() { shutDown <- sa.ShutDown() }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- sa.ServeMultiPort([]string{"127.0.0.1:0"}) }()

	select {
	case <-served:
	case <-time.After(shutDownDuration + time.Second):
		t.Fatal("ServeMultiPort() did not return after ShutDown()")
	}
	if err := <-shutDown; err != nil {
		t.Fatalf("ShutDown() error = %v", err)
	}
}

// TestWithWrapListener checks that the server accepts its connections
// through the wrapper.
func TestWithWrapListener(t *testing.T) {
	var accepted atomic.Int32
	addrs := make(chan []net.Addr, 1)
	sa, err := newTestS3ApiServer(
		WithHealth("/health"),
		WithWrapListener(func(ln net.Listener) net.Listener {
			return countListener{ln, &accepted}
		}),
		WithOnListenAddrs(func(a []net.Addr) { addrs <- a }),
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- sa.ServeMultiPort([]string{"127.0.0.1:0"}) }()

	var addr net.Addr
	select {
	case a := <-addrs:
		addr = a[0]
	case err := <-served:
		t.Fatalf("ServeMultiPort() returned before the listen hook fired: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("listen hook did not fire")
	}
	resp, err := http.Get("http://" + addr.String() + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || accepted.Load() == 0 {
		t.Fatalf("GET /health status = %d, wrapper accepted %d connections", resp.StatusCode, accepted.Load())
	}

	if err := sa.ShutDown(); err != nil {
		t.Fatalf("ShutDown() error = %v", err)
	}
	select {
	case <-served:
	case <-time.After(shutDownDuration + time.Second):
		t.Fatal("ServeMultiPort() did not return after ShutDown()")
	}
}

type countListener struct {
	net.Listener
	n *atomic.Int32
}

func (l countListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

func TestWithRouteRegistersBeforeMiddleware(t *testing.T) {
	const routePath = "/custom/route"

	middlewareCalled := false
	server, err := newTestS3ApiServer(
		WithRoute(http.MethodGet, routePath, func(ctx fiber.Ctx) error {
			return ctx.SendStatus(http.StatusNoContent)
		}),
		WithMiddleware("/", func(ctx fiber.Ctx) error {
			middlewareCalled = true
			return ctx.SendStatus(http.StatusMisdirectedRequest)
		}),
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	resp, err := server.app.Test(httptest.NewRequest(http.MethodGet, routePath, nil))
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Fatalf("response close error = %v", err)
		}
	}()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	if middlewareCalled {
		t.Fatal("middleware was called for top-level route")
	}
}

func TestWithRouteRegistersAfterRateLimiter(t *testing.T) {
	const routePath = "/custom/limited"

	started := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)
	var once sync.Once

	server, err := newTestS3ApiServer(
		WithConcurrencyLimiter(10, 1),
		WithRoute(http.MethodGet, routePath, func(ctx fiber.Ctx) error {
			once.Do(func() {
				close(started)
			})
			<-release
			return ctx.SendStatus(http.StatusNoContent)
		}),
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	go func() {
		resp, err := server.app.Test(httptest.NewRequest(http.MethodGet, routePath, nil), fiber.TestConfig{Timeout: 0, FailOnTimeout: false})
		if err != nil {
			firstDone <- err
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			firstDone <- fiber.NewError(resp.StatusCode)
			return
		}
		firstDone <- nil
	}()

	<-started

	resp, err := server.app.Test(httptest.NewRequest(http.MethodGet, routePath, nil), fiber.TestConfig{Timeout: time.Duration(100) * time.Millisecond})
	if err != nil {
		close(release)
		t.Fatalf("second app.Test() error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		close(release)
		t.Fatalf("second status = %d, want %d", resp.StatusCode, http.StatusServiceUnavailable)
	}

	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first request error = %v", err)
	}
}

func TestCustomMountValidation(t *testing.T) {
	validHandler := func(ctx fiber.Ctx) error {
		return ctx.SendStatus(http.StatusNoContent)
	}

	tests := []struct {
		name    string
		opt     Option
		wantErr string
	}{
		{
			name:    "route empty method",
			opt:     WithRoute("", "/custom", validHandler),
			wantErr: "empty method",
		},
		{
			name:    "route unsupported HTTP method",
			opt:     WithRoute("BREW", "/custom", validHandler),
			wantErr: "invalid HTTP method",
		},
		{
			name:    "route empty path",
			opt:     WithRoute(http.MethodGet, "", validHandler),
			wantErr: "must start with /",
		},
		{
			name:    "route relative path",
			opt:     WithRoute(http.MethodGet, "custom", validHandler),
			wantErr: "must start with /",
		},
		{
			name:    "route no handlers",
			opt:     WithRoute(http.MethodGet, "/custom"),
			wantErr: "no handlers",
		},
		{
			name:    "route nil handler",
			opt:     WithRoute(http.MethodGet, "/custom", fiber.Handler(nil)),
			wantErr: "nil handler",
		},
		{
			name:    "middleware empty prefix",
			opt:     WithMiddleware("", validHandler),
			wantErr: "must start with /",
		},
		{
			name:    "middleware relative prefix",
			opt:     WithMiddleware("custom", validHandler),
			wantErr: "must start with /",
		},
		{
			name:    "middleware nil handler",
			opt:     WithMiddleware("/custom", nil),
			wantErr: "nil handler",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newTestS3ApiServer(tt.opt)
			if err == nil {
				t.Fatal("New() error = nil, want error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("New() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

// TestRequestAddressIgnoresProxyHeaders pins the peer address reported by
// ctx.IP(). The gateway deliberately configures neither fiber's ProxyHeader nor
// TrustProxy, because ctx.IP() feeds aws:SourceIp in IAM policy conditions and
// a client-supplied header must not be able to influence that. The logging
// address is resolved separately from an opt-in header.
func TestRequestAddressIgnoresProxyHeaders(t *testing.T) {
	server, err := newTestS3ApiServer(
		WithQuiet(),
		WithRoute(http.MethodGet, "/addr", func(ctx fiber.Ctx) error {
			// app.Test() serves over a placeholder connection; pin the peer
			// address so the fallback is deterministic.
			ctx.RequestCtx().SetRemoteAddr(&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 12345})
			return ctx.SendString(ctx.IP())
		}),
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/addr", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("X-Real-Ip", "203.0.113.7")

	resp, err := server.app.Test(req)
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if got := string(body); got != "192.0.2.1" {
		t.Fatalf("ctx.IP() = %q, want the socket peer address %q", got, "192.0.2.1")
	}
}

// POST Object reads its multipart body as a stream, so fasthttp must not
// parse the form first.
func TestMultipartBodyIsStreamed(t *testing.T) {
	server, err := newTestS3ApiServer(
		WithQuiet(),
		WithRoute(http.MethodPost, "/form", func(ctx fiber.Ctx) error {
			stream := ctx.Request().BodyStream()
			if stream == nil {
				return ctx.Status(http.StatusInternalServerError).SendString("no body stream")
			}
			body, err := io.ReadAll(stream)
			if err != nil {
				return err
			}
			return ctx.Send(body)
		}),
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	var sent bytes.Buffer
	w := multipart.NewWriter(&sent)
	if err := w.WriteField("key", "my-object"); err != nil {
		t.Fatalf("write field: %v", err)
	}
	fw, err := w.CreatePart(textproto.MIMEHeader{"Content-Disposition": {`form-data; name="file"`}})
	if err != nil {
		t.Fatalf("create file part: %v", err)
	}
	if _, err := fw.Write([]byte("some dummy data")); err != nil {
		t.Fatalf("write file part: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/form", bytes.NewReader(sent.Bytes()))
	req.Header.Set("Content-Type", w.FormDataContentType())

	resp, err := server.app.Test(req)
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer resp.Body.Close()

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !bytes.Equal(got, sent.Bytes()) {
		t.Fatalf("handler read %q, want the body as sent, %q", got, sent.Bytes())
	}
}

// S3 takes the bucket name out of a host with a userinfo like out of a
// virtual-hosted-style host, before its domain, or else takes the whole host.
func TestUserinfoHostBucket(t *testing.T) {
	tests := []struct {
		name, host, domain, want string
	}{
		{
			name:   "another bucket's host after the domain",
			host:   "s3.example.test:7070@bucketb.s3.example.test:7070",
			domain: "s3.example.test",
			want:   "s3.example.test:7070@bucketb",
		},
		{
			name:   "Host header's host as the domain",
			host:   "127.0.0.1:7070@bucketb.127.0.0.1:7070",
			domain: "127.0.0.1:7070",
			want:   "127.0.0.1:7070@bucketb",
		},
		{
			name:   "empty userinfo",
			host:   "@bucketb.s3.example.test",
			domain: "s3.example.test",
			want:   "@bucketb",
		},
		{
			name:   "domain in another case",
			host:   "user@bucketb.s3.example.test",
			domain: "S3.Example.Test",
			want:   "user@bucketb",
		},
		{
			name:   "host not under the domain",
			host:   "user@s3.example.test",
			domain: "s3.example.test",
			want:   "user@s3.example.test",
		},
		{
			name:   "no domain",
			host:   "user@bucketb.s3.example.test",
			domain: "",
			want:   "user@bucketb.s3.example.test",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := userinfoHostBucket(tt.host, tt.domain); got != tt.want {
				t.Fatalf("userinfoHostBucket(%q, %q) = %q, want %q", tt.host, tt.domain, got, tt.want)
			}
		})
	}
}
