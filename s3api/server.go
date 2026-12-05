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
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/logger"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/valyala/fasthttp"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/internal/bwlimit"
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/internal/netutil"
	"github.com/versity/versitygw/metrics"
	"github.com/versity/versitygw/s3api/controllers"
	"github.com/versity/versitygw/s3api/middlewares"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3event"
	"github.com/versity/versitygw/s3log"
	"github.com/versity/versitygw/webui"
)

const (
	shutDownDuration         = time.Second * 10
	requestHeaderMaxSize     = 8 * 1024
	bandwidthMetricsInterval = 10 * time.Second
)

type S3ApiServer struct {
	Router           *S3ApiRouter
	app              *fiber.App
	backend          backend.Backend
	CertStorage      *netutil.CertStorage
	quiet            bool
	keepAlive        bool
	health           string
	maxConnections   int
	maxRequests      int
	writeBufferSize  int
	ingressLimiter   *bwlimit.Limiter
	egressLimiter    *bwlimit.Limiter
	ingressRate      int64
	egressRate       int64
	bandwidthErr     error
	allowAnyRegion   bool
	webuiMountPrefix string
	webuiSrvCfg      *webui.ServerConfig
	clientIPHeader   string
	trustedProxies   utils.TrustedProxies
	routes           []routeMount
	middlewares      []middlewareMount
	socketPerm       os.FileMode
	wrapListener     func(net.Listener) net.Listener
	onListen         func()
	onListenAddrs    func(addrs []net.Addr)
	listener         atomic.Pointer[netutil.MultiListener]
	reporterMu       sync.Mutex
	reporterStop     chan struct{}
	reporterDone     chan struct{}
	reporterStopped  bool
}

type routeMount struct {
	method   string
	path     string
	handlers []fiber.Handler
}

type middlewareMount struct {
	prefix  string
	handler fiber.Handler
}

func New(
	be backend.Backend,
	root middlewares.RootUserConfig,
	region string,
	iam auth.IAMService,
	l s3log.AuditLogger,
	adminLogger s3log.AuditLogger,
	evs s3event.S3EventSender,
	mm metrics.Manager,
	opts ...Option,
) (*S3ApiServer, error) {
	server := &S3ApiServer{
		backend: be,
		Router: &S3ApiRouter{
			be:      be,
			iam:     iam,
			logger:  l,
			aLogger: adminLogger,
			evs:     evs,
			mm:      mm,
			root:    root,
			region:  region,
		},
	}

	for _, opt := range opts {
		opt(server)
	}
	if server.bandwidthErr != nil {
		return nil, server.bandwidthErr
	}

	if err := auth.ValidateListBucketsScope(iam, server.Router.listBucketsScope); err != nil {
		return nil, err
	}

	// validate the header once here, so the request path can compare it
	// directly instead of re-normalizing on every request
	if server.clientIPHeader != "" {
		header, err := utils.NormalizeClientIPHeader(server.clientIPHeader)
		if err != nil {
			return nil, err
		}
		server.clientIPHeader = header
	}

	app := fiber.NewWithCustomCtx(httpctx.NewCtx, fiber.Config{
		AppName:           "versitygw",
		ServerHeader:      "VERSITYGW",
		StreamRequestBody: true,
		DisableKeepalive:  !server.keepAlive,
		ErrorHandler:      errorHandler(server.Router.virtualDomain),
		Concurrency:       server.maxConnections,
		// Sets buffer limit to read/parse incoming requests
		// if the limit is reached, fiber/fasthttp will throw an error
		// in the global error handler
		ReadBufferSize: requestHeaderMaxSize,
		// Zero leaves fiber's default; see WithWriteBufferSize.
		WriteBufferSize: server.writeBufferSize,
		// POST Object reads its multipart body as a stream, part by part in the
		// order sent. fasthttp's pre-parse would hand it a rebuilt body instead,
		// with the fields in random order and a file part without a filename
		// among them.
		DisablePreParseMultipartForm: true,
	})

	server.app = app
	server.Router.app = app

	// initialize the panic recovery middleware
	app.Use("*", recover.New(
		recover.Config{
			EnableStackTrace:  true,
			StackTraceHandler: stackTraceHandler,
		}))

	// initialize the request body drainer. it goes right after the panic
	// recovery and before every route, so it wraps all of them and a panic in
	// the drain itself is still recovered
	app.Use("*", middlewares.DrainRequestBody())

	// Logging middlewares
	if !server.quiet {
		app.Use("*", logger.New(logger.Config{
			Format: "${time} | vgw | ${status} | ${latency} | ${ip} | ${method} | ${path} | ${error} | ${queryParams}\n",
			CustomTags: map[string]logger.LogFunc{
				logger.TagQueryStringParams: debuglogger.RedactedQueryParamsTag,
				logger.TagIP:                utils.ClientIPTag,
			},
		}))
	}

	// initialize requestId middleware
	app.Use("*", middlewares.RequestIDs())

	// resolve the logged client address from a trusted proxy header, when
	// one is configured
	if server.clientIPHeader != "" {
		app.Use("*", utils.ClientIPMiddleware(server.clientIPHeader, server.trustedProxies))
	}

	// Set up health endpoint if specified
	if server.health != "" {
		app.Get(server.health, func(ctx fiber.Ctx) error {
			return ctx.SendStatus(http.StatusOK)
		})
	}

	// Set up WebUI on the S3 port if configured
	if server.webuiSrvCfg != nil {
		if err := webui.MountOn(app, server.webuiMountPrefix, server.webuiSrvCfg); err != nil {
			return nil, fmt.Errorf("mount webui: %w", err)
		}
	}

	// initialize total requests cap limiter middleware
	app.Use("*", middlewares.RateLimiter(server.maxRequests, mm, l))

	for _, route := range server.routes {
		method, err := validateRouteMount(route)
		if err != nil {
			return nil, err
		}
		handlers := make([]any, len(route.handlers)-1)
		for i := range handlers {
			handlers[i] = route.handlers[i+1]
		}
		app.Add([]string{method}, route.path, route.handlers[0], handlers...)
	}

	for _, mount := range server.middlewares {
		if err := validateMiddlewareMount(mount); err != nil {
			return nil, err
		}
		app.Use(mount.prefix, mount.handler)
	}

	// initilaze the default value setter middleware
	app.Use("*", middlewares.SetDefaultValues(root, region, server.allowAnyRegion))

	// initialize the 'DecodeURL' middleware which
	// path unescapes the url
	app.Use("*", controllers.WrapMiddleware(middlewares.DecodeURL, l, mm))

	// initialize the host-style parser before the debug logger: the logger
	// recognizes uploads, whose body it must not read, by the path-style path
	if server.Router.virtualDomain != "" {
		app.Use("*", middlewares.HostStyleParser(server.Router.virtualDomain))
	}

	// initialize the debug logger in debug mode
	if debuglogger.IsDebugEnabled() {
		app.Use("*", middlewares.DebugLogger())
	}

	server.Router.Init()

	return server, nil
}

func validateRouteMount(route routeMount) (string, error) {
	if route.method == "" {
		return "", fmt.Errorf("invalid route for path %q: empty method", route.path)
	}
	method := strings.ToUpper(route.method)
	if !isStandardHTTPMethod(method) {
		return "", fmt.Errorf("invalid HTTP method %q for route path %q: must be one of %s",
			route.method, route.path, strings.Join(fiber.DefaultMethods, ", "))
	}
	if route.path == "" || route.path[0] != '/' {
		return "", fmt.Errorf("invalid route path %q: must start with /", route.path)
	}
	if len(route.handlers) == 0 {
		return "", fmt.Errorf("invalid route for %s %s: no handlers", method, route.path)
	}
	for i, handler := range route.handlers {
		if handler == nil {
			return "", fmt.Errorf("invalid route for %s %s: nil handler at index %d", method, route.path, i)
		}
	}
	return method, nil
}

func isStandardHTTPMethod(method string) bool {
	for _, valid := range fiber.DefaultMethods {
		if method == valid {
			return true
		}
	}
	return false
}

func validateMiddlewareMount(mount middlewareMount) error {
	if mount.prefix == "" || mount.prefix[0] != '/' {
		return fmt.Errorf("invalid middleware prefix %q: must start with /", mount.prefix)
	}
	if mount.handler == nil {
		return fmt.Errorf("invalid middleware for prefix %q: nil handler", mount.prefix)
	}
	return nil
}

// Option sets various options for New()
type Option func(*S3ApiServer)

// WithTLS sets TLS Credentials
func WithTLS(cs *netutil.CertStorage) Option {
	return func(s *S3ApiServer) { s.CertStorage = cs }
}

// WithAdminServer runs admin endpoints with the gateway in the same network
func WithAdminServer() Option {
	return func(s *S3ApiServer) { s.Router.WithAdmSrv = true }
}

// WithAdminServerPathPrefix mounts the admin endpoints served with the
// gateway under the given path prefix (e.g. "/admin").
func WithAdminServerPathPrefix(prefix string) Option {
	return func(s *S3ApiServer) { s.Router.adminPathPrefix = prefix }
}

// WithQuiet silences default logging output
func WithQuiet() Option {
	return func(s *S3ApiServer) { s.quiet = true }
}

// WithHealth sets up a GET health endpoint
func WithHealth(health string) Option {
	return func(s *S3ApiServer) { s.health = health }
}

func WithReadOnly() Option {
	return func(s *S3ApiServer) { s.Router.readonly = true }
}

// WithMpMaxParts sets the maximum number of parts allowed in a multipart upload.
func WithMpMaxParts(n int) Option {
	return func(s *S3ApiServer) { s.Router.mpMaxParts = n }
}

// WithDisableSSECTLS disables the TLS requirement for SSE-C requests.
func WithDisableSSECTLS() Option {
	return func(s *S3ApiServer) { s.Router.disableSSECTLS = true }
}

// WithAllowAnyRegion accepts requests signed for any region, not just the
// gateway region, and CreateBucket requests with any location constraint.
// The gateway still reports its own region to clients.
func WithAllowAnyRegion() Option {
	return func(s *S3ApiServer) { s.allowAnyRegion = true }
}

// WithHostStyle enabled host-style bucket addressing on the server
func WithHostStyle(virtualDomain string) Option {
	return func(s *S3ApiServer) {
		s.Router.virtualDomain = virtualDomain
	}
}

// WithKeepAlive enables the server keep alive
func WithKeepAlive() Option {
	return func(s *S3ApiServer) { s.keepAlive = true }
}

// WithCORSAllowOrigin sets the default CORS Access-Control-Allow-Origin value.
// This is applied when no bucket CORS configuration exists, and for admin APIs.
func WithCORSAllowOrigin(origin string) Option {
	return func(s *S3ApiServer) { s.Router.corsAllowOrigin = origin }
}

// WithClientIPHeader records the client address from the named proxy header in
// the request log and the S3 access logs. The accepted values are
// utils.ClientIPHeaderForwardedFor and utils.ClientIPHeaderRealIP; an empty
// value (the default) keeps the socket peer address. The header is only
// honoured from a peer listed in WithTrustedProxies. ctx.IP() is not changed,
// so IAM aws:SourceIp conditions keep evaluating the socket address.
func WithClientIPHeader(header string) Option {
	return func(s *S3ApiServer) { s.clientIPHeader = header }
}

// WithTrustedProxies sets the peers whose client IP header is trusted, as
// parsed by utils.ParseTrustedProxies. It only has an effect together with
// WithClientIPHeader.
func WithTrustedProxies(trusted utils.TrustedProxies) Option {
	return func(s *S3ApiServer) { s.trustedProxies = trusted }
}

// WithWebUI mounts the WebUI on the S3 server's Fiber app at the given path prefix,
// before S3 routes are registered. The prefix must start with "/" and must not be
// empty or just "/".
func WithWebUI(prefix string, cfg *webui.ServerConfig) Option {
	return func(s *S3ApiServer) {
		s.webuiMountPrefix = prefix
		s.webuiSrvCfg = cfg
	}
}

// WithRoute registers a top-level Fiber route after the gateway rate limiter
// and before S3 routes are registered. Handlers are terminal unless they
// explicitly call ctx.Next().
func WithRoute(method, path string, handlers ...fiber.Handler) Option {
	return func(s *S3ApiServer) {
		copied := append([]fiber.Handler(nil), handlers...)
		s.routes = append(s.routes, routeMount{
			method:   method,
			path:     path,
			handlers: copied,
		})
	}
}

// WithMiddleware mounts a Fiber middleware after the gateway rate limiter and
// before the S3 route table is registered. The middleware must call ctx.Next()
// for requests it does not fully handle.
func WithMiddleware(prefix string, handler fiber.Handler) Option {
	return func(s *S3ApiServer) {
		s.middlewares = append(s.middlewares, middlewareMount{
			prefix:  prefix,
			handler: handler,
		})
	}
}

// WithConcurrencyLimiter sets the server's maximum connection limit
// and the hard limit for in-flight requests.
func WithConcurrencyLimiter(maxConnections, maxRequests int) Option {
	return func(s *S3ApiServer) {
		s.maxConnections = maxConnections
		s.maxRequests = maxRequests
	}
}

// WithWriteBufferSize sets the size in bytes of each connection's response
// write buffer. Over TLS an object body is copied through it (plain HTTP uses
// sendfile instead), so it is the size of each file read and TLS write of a
// GetObject. Each open connection holds one. Zero or less leaves fiber's
// default of 8 KiB.
func WithWriteBufferSize(n int) Option {
	return func(s *S3ApiServer) { s.writeBufferSize = n }
}

// WithBandwidthLimit caps the aggregate bytes per second this gateway
// instance reads (ingress) and writes (egress) to all client connections.
// Rates are measured on the raw connection, including TLS records. Ingress
// shaping delays bytes returned to the server; the OS receive buffer may
// temporarily accept more bytes before TCP backpressure takes effect; OS send
// buffering can also shift egress timing. Traffic over the limit is delayed,
// not rejected. A zero rate leaves that direction unlimited. A zero burst
// selects a default of 10ms of traffic, between 64KiB and 1MiB. Nonzero
// rates must be between 64KiB/s and 1TiB/s, and configured bursts between
// 32KiB and 2GiB-1.
// The limit is shared by all clients, including unauthenticated ones, so it
// is a capacity cap, not a fairness or abuse control. Limits are lifted
// during graceful shutdown so in-flight transfers drain and connections close
// promptly; serving again restores them.
func WithBandwidthLimit(ingressRate, ingressBurst, egressRate, egressBurst int64) Option {
	return func(s *S3ApiServer) {
		for _, cfg := range []struct {
			direction string
			rate      int64
			burst     int64
		}{
			{"ingress", ingressRate, ingressBurst},
			{"egress", egressRate, egressBurst},
		} {
			if err := bwlimit.ValidateConfig(cfg.direction, cfg.rate, cfg.burst); err != nil {
				s.bandwidthErr = err
				return
			}
		}
		s.ingressLimiter = bwlimit.NewLimiter(ingressRate, ingressBurst)
		s.egressLimiter = bwlimit.NewLimiter(egressRate, egressBurst)
		s.ingressRate = ingressRate
		s.egressRate = egressRate
	}
}

// BandwidthLimits returns effective ingress and egress rates and burst sizes.
// A zero rate means that direction is unlimited; the burst is the effective
// size selected for the limiter, or zero when that direction is unlimited.
func (sa *S3ApiServer) BandwidthLimits() (ingressRate, ingressBurst, egressRate, egressBurst int64) {
	ingressRate = sa.ingressRate
	egressRate = sa.egressRate
	if sa.ingressLimiter != nil {
		ingressBurst = int64(sa.ingressLimiter.BurstSize())
	}
	if sa.egressLimiter != nil {
		egressBurst = int64(sa.egressLimiter.BurstSize())
	}
	return ingressRate, ingressBurst, egressRate, egressBurst
}

// WithSocketPerm sets the file-mode permissions applied to file-backed UNIX
// domain sockets after binding. It has no effect on TCP/IP or abstract
// namespace sockets.
func WithSocketPerm(perm os.FileMode) Option {
	return func(s *S3ApiServer) { s.socketPerm = perm }
}

// WithWrapListener wraps each listener ServeMultiPort binds, below any TLS
// layer. The wrapper sees every connection from its first byte, including the
// request headers and body bytes the server reads before any handler runs, so
// an embedder can, for example, set its own read and write deadlines.
//
// The wrapper must return a non-nil listener. Its connections must honor the
// deadlines set through them, and pass CloseWrite through when the underlying
// connection has it: a TLS port uses both to send its 400 reply to a plaintext
// HTTP request.
func WithWrapListener(wrap func(net.Listener) net.Listener) Option {
	return func(s *S3ApiServer) { s.wrapListener = wrap }
}

// WithDisableACL disables the s3 api server ACLs, by ignoring all
// bucket/object ACL headers
func WithDisableACL() Option {
	return func(s *S3ApiServer) { s.Router.disableACL = true }
}

// WithListBucketsScope sets which buckets ListBuckets returns to an account
// that is neither root nor an admin. New rejects any scope but
// auth.ListBucketsScopeOwned with an IAM service that evaluates identity
// policies or fixes bucket ownership.
func WithListBucketsScope(scope auth.ListBucketsScope) Option {
	return func(s *S3ApiServer) { s.Router.listBucketsScope = scope }
}

// WithOnListen registers a callback that is invoked once the server is bound
// and ready to accept requests. It is called from the fiber OnListen hook,
// which fires immediately before the server begins serving the first
// connection. Use this instead of a fixed sleep to detect readiness reliably.
func WithOnListen(fn func()) Option {
	return func(s *S3ApiServer) { s.onListen = fn }
}

// WithOnListenAddrs is WithOnListen with the addresses the server bound
// passed to the callback: one per listener, in the order of the port
// specifications given to ServeMultiPort, with a specification that resolves
// to several addresses contributing one each. This is how a caller that asked
// for port 0 learns which port the kernel chose; the server does not report
// it anywhere else.
func WithOnListenAddrs(fn func(addrs []net.Addr)) Option {
	return func(s *S3ApiServer) { s.onListenAddrs = fn }
}

// ServeMultiPort creates listeners for multiple port specifications and serves
// on all of them simultaneously. This supports listening on multiple ports and/or
// addresses (e.g., [":7070", "localhost:8080", "0.0.0.0:9090"]).
func (sa *S3ApiServer) ServeMultiPort(ports []string) error {
	if len(ports) == 0 {
		return fmt.Errorf("no ports specified")
	}

	lnOpts := netutil.ListenerOptions{SocketPerm: sa.socketPerm, WrapListener: sa.wrapListener}
	if sa.ingressLimiter != nil || sa.egressLimiter != nil {
		// A previous ShutDown lifted the limits and stopped the reporter.
		sa.ingressLimiter.SetUnlimited(false)
		sa.egressLimiter.SetUnlimited(false)
		sa.reporterMu.Lock()
		sa.reporterStopped = false
		sa.reporterMu.Unlock()
		lnOpts.WrapListener = func(ln net.Listener) net.Listener {
			if sa.wrapListener != nil {
				ln = sa.wrapListener(ln)
			}
			return bwlimit.NewListener(ln, sa.ingressLimiter, sa.egressLimiter)
		}
	}

	// Multiple ports - create listeners for each
	var listeners []net.Listener

	for _, portSpec := range ports {
		var ln net.Listener
		var err error

		if sa.CertStorage != nil {
			ln, err = netutil.NewMultiAddrTLSListener(fiber.NetworkTCP, portSpec, sa.CertStorage.GetCertificate, lnOpts)
		} else {
			ln, err = netutil.NewMultiAddrListener(fiber.NetworkTCP, portSpec, lnOpts)
		}
		if err != nil {
			return fmt.Errorf("failed to bind s3 listener %s: %w", portSpec, err)
		}

		listeners = append(listeners, ln)
	}

	if len(listeners) == 0 {
		return fmt.Errorf("failed to create any s3 listeners")
	}

	// Combine all listeners
	finalListener := netutil.NewMultiListener(listeners...)
	sa.listener.Store(finalListener)
	sa.startBandwidthReporter()

	if sa.onListen != nil || sa.onListenAddrs != nil {
		fn, fnAddrs := sa.onListen, sa.onListenAddrs
		sa.app.Hooks().OnListen(func(fiber.ListenData) error {
			if fn != nil {
				fn()
			}
			if fnAddrs != nil {
				fnAddrs(finalListener.Addrs())
			}
			return nil
		})
	}

	return sa.app.Listener(finalListener, fiber.ListenConfig{
		DisableStartupMessage: true,
	})
}

func (sa *S3ApiServer) startBandwidthReporter() {
	reporter, ok := sa.Router.mm.(metrics.BandwidthWaitReporter)
	if !ok || (sa.ingressLimiter == nil && sa.egressLimiter == nil) {
		return
	}
	sa.reporterMu.Lock()
	defer sa.reporterMu.Unlock()
	if sa.reporterStopped || sa.reporterStop != nil {
		return
	}
	sa.reporterStop = make(chan struct{})
	sa.reporterDone = make(chan struct{})
	go func(stop <-chan struct{}, done chan<- struct{}) {
		defer close(done)
		reportBandwidthWait(reporter, sa.ingressLimiter, sa.egressLimiter, stop)
	}(sa.reporterStop, sa.reporterDone)
}

// stopBandwidthReporter flushes the final bandwidth wait and stops reporting.
func (sa *S3ApiServer) stopBandwidthReporter() {
	sa.reporterMu.Lock()
	stop, done := sa.reporterStop, sa.reporterDone
	sa.reporterStop, sa.reporterDone = nil, nil
	sa.reporterStopped = true
	sa.reporterMu.Unlock()
	if stop == nil {
		return
	}
	close(stop)
	<-done
}

// reportBandwidthWait publishes how long connections were delayed by the
// bandwidth limiters each interval, and once more when stop is closed.
func reportBandwidthWait(mm metrics.BandwidthWaitReporter, ingress, egress *bwlimit.Limiter, stop <-chan struct{}) {
	flush := func() {
		if in := ingress.DrainWaitTime(); in > 0 {
			mm.SendBandwidthWait("ingress", in)
		}
		if out := egress.DrainWaitTime(); out > 0 {
			mm.SendBandwidthWait("egress", out)
		}
	}

	t := time.NewTicker(bandwidthMetricsInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			flush()
		case <-stop:
			flush()
			return
		}
	}
}

// ShutDown gracefully shuts down the server with a context timeout
func (sa *S3ApiServer) ShutDown() error {
	// Lift the limits so in-flight transfers drain and connections, including
	// TLS close_notify writes, close within the shutdown timeout.
	sa.ingressLimiter.SetUnlimited(true)
	sa.egressLimiter.SetUnlimited(true)

	// fasthttp's Shutdown closes only the listeners its Serve has already
	// registered, and the listen hooks fire before fiber calls Serve. Closing
	// the listener here makes a ShutDown in that window stop the server too:
	// Serve's first Accept fails and it returns.
	if ln := sa.listener.Load(); ln != nil {
		ln.Close()
	}
	err := sa.app.ShutdownWithTimeout(shutDownDuration)
	sa.stopBandwidthReporter()
	return err
}

// stackTraceHandler stores the system panics
// in the context locals
func stackTraceHandler(ctx fiber.Ctx, e any) {
	utils.ContextKeyStack.Set(ctx, e)
}

// errorHandler returns the error handler of a server whose virtual-hosted-style
// requests are under virtualDomain, if any.
func errorHandler(virtualDomain string) fiber.ErrorHandler {
	return func(ctx fiber.Ctx, er error) error {
		return globalErrorHandler(ctx, er, virtualDomain)
	}
}

// globalErrorHandler catches the errors before reaching to
// the handlers and any system panics
func globalErrorHandler(ctx fiber.Ctx, er error, virtualDomain string) error {
	requestID, hostID := utils.EnsureRequestIDs(ctx)

	// set content type to application/xml
	ctx.Response().Header.SetContentType(fiber.MIMEApplicationXML)

	if utils.ContextKeyStack.IsSet(ctx) {
		// if stack is set, it means the stack trace
		// has caught a panic
		// log it as a panic log
		debuglogger.Panic(er)
	} else {
		// handle the fiber specific errors
		var fiberErr *fiber.Error
		if errors.As(er, &fiberErr) {
			if errors.Is(fiberErr, fiber.ErrRequestHeaderFieldsTooLarge) {
				debuglogger.Logf("total request headers size exceeds the allowed 8KB")
				err := s3err.GetRequestHeaderSectionTooLargeErr(requestHeaderMaxSize)
				return ctx.Status(err.StatusCode()).Send(err.XMLBody(requestID, hostID))
			}
			if strings.Contains(fiberErr.Message, "cannot parse Content-Length") {
				debuglogger.Logf("failed to parse Content-Length")
				ctx.Status(http.StatusBadRequest)
				return nil
			}
			if strings.Contains(fiberErr.Message, "error when reading request headers") {
				// This error means fiber failed to parse the incoming request
				// which is a malfoedmed one. Return a BadRequest in this case
				debuglogger.Logf("failed to parse the http request")
				err := s3err.GetAPIError(s3err.ErrCannotParseHTTPRequest)
				return ctx.Status(err.StatusCode()).Send(err.XMLBody(requestID, hostID))
			}
			if strings.Contains(fiberErr.Message, fasthttp.ErrorInvalidURI.Error()) {
				// fasthttp rejects a request-target it can't take a host
				// and a path out of before any handler runs, like an
				// absolute-form one with a userinfo or an empty host, and
				// a host with a userinfo in the Host header too. S3 takes
				// a userinfo as part of the host, and a bucket name out of
				// it that isn't valid.
				if host := strings.ToLower(httpctx.RequestHost(ctx)); strings.Contains(host, "@") {
					// the userinfo may hold a password: leave the host out
					debuglogger.Logf("the request host has a userinfo")
					domain := virtualDomain
					if domain == "" {
						domain = string(ctx.Request().Header.Host())
					}
					err := s3err.GetBucketErr(s3err.ErrInvalidBucketName, userinfoHostBucket(host, domain))
					return ctx.Status(err.StatusCode()).Send(err.XMLBody(requestID, hostID))
				}
				debuglogger.Logf("failed to parse the request url: %v", fiberErr.Message)
				err := s3err.GetAPIError(s3err.ErrInvalidURI)
				return ctx.Status(err.StatusCode()).Send(err.XMLBody(requestID, hostID))
			}
		}

		// additionally log the internal error
		debuglogger.InternalError(er)
	}

	ctx.Status(http.StatusInternalServerError)

	return ctx.Send(s3err.GetAPIError(s3err.ErrInternalError).XMLBody(requestID, hostID))
}

// userinfoHostBucket returns the bucket name S3 takes out of host, a request
// host with a userinfo: the part before ".<domain>", as HostStyleParser takes
// a virtual-hosted-style one's, or else the whole host. domain is the virtual
// domain, or the Host header's host on a path-style gateway, naming the
// gateway like S3's own domain does S3.
func userinfoHostBucket(host, domain string) string {
	if domain == "" {
		return host
	}
	if bucket, _, found := strings.Cut(host, "."+strings.ToLower(domain)); found && bucket != "" {
		return bucket
	}
	return host
}
