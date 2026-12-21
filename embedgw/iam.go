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

package embedgw

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/iamapi"
	"github.com/versity/versitygw/iamapi/private"
	"github.com/versity/versitygw/iamapi/storage"
	"github.com/versity/versitygw/internal/netutil"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/webui"
)

const iamTitle = "VersityGW IAM API"

// IAMConfig holds all configuration options for running the VersityGW IAM API.
type IAMConfig struct {
	// RootUserAccess is the access key ID used to authenticate IAM API
	// requests. Required.
	RootUserAccess string
	// RootUserSecret is the secret access key used to authenticate IAM API
	// requests. Required.
	RootUserSecret string

	// Ports is the list of IAM API listening addresses. Each entry accepts
	// the same formats as Config.Ports: "host:port", ":port", file-backed
	// UNIX socket paths, or Linux abstract namespace sockets prefixed with
	// "@". Required.
	Ports []string

	// MaxConnections is the maximum number of concurrent TCP connections
	// accepted by the IAM API server.
	MaxConnections int
	// MaxRequests is the maximum number of concurrent in-flight IAM API
	// requests. Should not exceed MaxConnections.
	MaxRequests int

	// CertFile is the path to the TLS certificate file for the IAM API server.
	// Both CertFile and KeyFile must be provided together to enable TLS.
	CertFile string
	// KeyFile is the path to the TLS private key file for the IAM API server.
	KeyFile string

	// LogLevel controls the debug logger: LevelSilent (default) prints
	// nothing, LevelDebug prints full request/response details with
	// secrets and tokens masked, and LevelUnsafe prints them unmasked.
	// Never use LevelUnsafe in production.
	LogLevel debuglogger.Level
	// Quiet suppresses per-request summary logging and startup output.
	Quiet bool
	// KeepAlive enables HTTP keep-alive on IAM API connections.
	KeepAlive bool

	// HealthPath is the URL path for unauthenticated health-check requests
	// (e.g. "/healthz"). The endpoint returns HTTP 200 for GET requests.
	HealthPath string

	// SocketPerm is the octal file-mode string for file-backed UNIX domain
	// socket permissions. It has no effect on TCP/IP addresses or Linux
	// abstract namespace sockets.
	SocketPerm string

	// TLSMinVersion and TLSGroups set the TLS policy of every HTTPS listener
	// this process runs (IAM API, private endpoints, WebUI), as
	// Config.TLSMinVersion and Config.TLSGroups do for the gateway.
	TLSMinVersion string
	TLSGroups     []string

	// ClientIPHeader records the client address from this proxy header in the
	// IAM API and WebUI request logs. Accepted values are "X-Forwarded-For"
	// and "X-Real-Ip". Empty (the default) keeps the socket peer address. The
	// header is only honoured from a peer in TrustedProxies, which is
	// required when this is set.
	ClientIPHeader string
	// TrustedProxies lists the comma-separated IP addresses and CIDR prefixes
	// of the proxies in front of the IAM API. The entry "unix" trusts a peer
	// connected over a unix domain socket, whose address fasthttp reports as
	// 0.0.0.0. Required when ClientIPHeader is set: the header is ignored
	// from any other peer, and startup fails when the header is set with no
	// trusted proxies.
	TrustedProxies string

	// PrivatePorts is the list of listening addresses for the standalone
	// IAM service's private endpoints (derive-signing-key, evaluate-policy, resolve-identity)
	// — see private.PrivateAPI. Each address must be a unix socket, or a TCP
	// address with PrivateCertFile/PrivateKeyFile/PrivateClientCAFile all
	// set (mTLS with mandatory client-certificate verification); anything
	// else fails startup rather than serving these endpoints in the clear.
	// Empty disables the private endpoints entirely.
	PrivatePorts []string
	// PrivateCertFile/PrivateKeyFile are the private listener's own TLS
	// server certificate, distinct from CertFile/KeyFile (the public
	// control-plane listener's certificate) since the two listeners have
	// different security requirements.
	PrivateCertFile string
	PrivateKeyFile  string
	// PrivateClientCAFile verifies the S3 gateway's client certificate on
	// the private listener. Required, together with PrivateCertFile/
	// PrivateKeyFile, for any non-unix-socket PrivatePorts address.
	PrivateClientCAFile string
	// PrivateSocketPerm is the octal file-mode string for a file-backed
	// unix-socket PrivatePorts address.
	PrivateSocketPerm string

	// IAM API storage
	//
	// The IAM API supports an externally supplied Store or one of the
	// built-in storage backends, IAMDir and VaultEndpointURL. Store, when
	// set, takes priority over both built-in backends; otherwise exactly one
	// of IAMDir and VaultEndpointURL must be set.

	// Store, when non-nil, is used directly as the IAM API's storage backend
	// for both the public API and the private endpoints, and IAMDir and the
	// Vault* fields below are ignored. This lets an embedder serve its own
	// storage.Storer, such as a wrapper around the Vault store, behind the
	// listeners, TLS and certificate reloading that RunIAMAPI sets up. Both
	// listeners call it concurrently, so it must be safe for concurrent use.
	Store storage.Storer

	// IAMDir enables local file-backed IAM API storage. Set to the directory
	// path where the IAM API user database is stored.
	IAMDir string

	// VaultEndpointURL enables Vault-backed IAM API storage.
	VaultEndpointURL string
	// VaultNamespace is the fallback Vault namespace used when the specific
	// auth or secret-storage namespace is not set.
	VaultNamespace string
	// VaultSecretStoragePath is the KV v2 path prefix under which IAM users
	// are stored (defaults to "iam").
	VaultSecretStoragePath string
	// VaultSecretStorageNamespace overrides VaultNamespace for KV operations.
	VaultSecretStorageNamespace string
	// VaultAuthMethod is the AppRole mount path (defaults to "approle").
	VaultAuthMethod string
	// VaultAuthNamespace overrides VaultNamespace for AppRole login.
	VaultAuthNamespace string
	// VaultMountPath is the KV v2 engine mount path (defaults to "kv-v2").
	VaultMountPath string
	// VaultRootToken authenticates with a root token instead of AppRole.
	VaultRootToken string
	// VaultRoleID is the AppRole role ID.
	VaultRoleID string
	// VaultRoleSecret is the AppRole secret ID.
	VaultRoleSecret string
	// VaultServerCert is the PEM-encoded Vault server TLS certificate for
	// verification.
	VaultServerCert string
	// VaultClientCert is the PEM-encoded client TLS certificate presented to
	// Vault.
	VaultClientCert string
	// VaultClientCertKey is the PEM-encoded private key for VaultClientCert.
	VaultClientCertKey string

	// STS sessions
	//
	// By default every session AssumeRole and AssumeRoleWithWebIdentity
	// issue is a record in the IAM API's storage. With StatelessSessions the
	// session is sealed into its session token instead, encrypted and
	// authenticated with a session token key: issuing one writes nothing,
	// resolving one needs only the token and the key, and no cap applies to
	// how many a role has. Both kinds are accepted at the same time.
	//
	// The keys belong to the IAM service alone. Every instance serving the
	// same sessions needs the same keys, and the S3 gateway needs none.

	// SessionTokenKeyFile is the path of the session token key file: one key
	// on each line, 32 random bytes in base64 (openssl rand -base64 32), with
	// blank lines and lines starting with "#" ignored. The first key seals
	// new session tokens, and every key opens them, which is what lets keys
	// be rotated: a new key is added below the first on every instance,
	// then moved to the top on every instance, and the old key is removed
	// once the last session it sealed has expired, at most 12 hours later.
	// Removing a key invalidates every session sealed with it. The file is
	// read again on SigHup, and if it cannot be read or is not valid then,
	// the keys already loaded stay in use.
	//
	// The keys alone only make the service accept stateless sessions, so
	// they can be put in place everywhere before StatelessSessions is turned
	// on anywhere, and left in place after it is turned off.
	SessionTokenKeyFile string
	// SessionTokenKeys supplies the session token keys from code instead of
	// from SessionTokenKeyFile, for an embedder that keeps them somewhere
	// other than a file, such as a secret manager. It returns what the file
	// would contain. It is called once at startup and again on every SigHup,
	// with the same handling of a failure. It is an error to set both.
	SessionTokenKeys func() ([]byte, error)
	// StatelessSessions makes AssumeRole and AssumeRoleWithWebIdentity issue
	// stateless sessions, sealed with the first session token key. It
	// requires SessionTokenKeyFile or SessionTokenKeys.
	StatelessSessions bool

	// CORSAllowOrigin is the Access-Control-Allow-Origin value the IAM API
	// returns to browsers, and the switch that enables preflight handling.
	// No browser can reach this API without it, so leaving it empty while
	// WebuiPorts is set logs a warning and falls back to "*".
	CORSAllowOrigin string

	// The Webui* fields host the WebUI from the IAM service process, for
	// deployments with no S3 gateway behind it. They mirror Config's Webui*
	// fields, except that here the IAM gateway URLs are the auto-detected
	// ones (from Ports) and the S3/admin URLs can only come from a flag.
	//
	// WebuiPorts is the list of listening addresses for the WebUI server.
	// Empty disables the WebUI entirely.
	WebuiPorts []string
	// WebuiCertFile/WebuiKeyFile are the WebUI server's TLS certificate. When
	// both are empty and WebuiNoTLS is not set, the WebUI inherits
	// CertFile/KeyFile.
	WebuiCertFile string
	WebuiKeyFile  string
	// WebuiNoTLS forces the WebUI to plain HTTP even when TLS is configured
	// for the IAM API.
	WebuiNoTLS bool
	// WebuiPathPrefix mounts the WebUI under a single-segment path prefix
	// (e.g. "/ui").
	WebuiPathPrefix string
	// WebuiIAMGateways overrides the IAM service URLs auto-detected from
	// Ports, for when the browser reaches the IAM API through a name this
	// process cannot see, such as an ingress hostname.
	WebuiIAMGateways []string
	// WebuiGateways and WebuiAdminGateways are the S3 and admin gateway URLs
	// offered on the login page. Neither is auto-detected here, so leaving
	// both empty produces an IAM-only dashboard.
	WebuiGateways      []string
	WebuiAdminGateways []string
	// WebuiOIDC adds "Sign in with SSO" to the login page when its Issuer is
	// set; the token is exchanged at this process's own IAM API.
	WebuiOIDC webui.OIDCConfig
	// Region seeds the WebUI's default region selector. IAM's own signing
	// region is fixed, so this only matters when WebuiGateways points the
	// dashboard at an S3 gateway as well.
	Region string

	// SigHup is an optional channel that signals the IAM API to reload its
	// TLS certificates, the private listener's client CA bundle and the
	// session token keys. When nil, this feature is disabled.
	SigHup <-chan struct{}

	// Version, Build, and BuildTime are displayed in the startup banner.
	// All three are optional.
	Version   string
	Build     string
	BuildTime string

	// DisableOIDCThumbprintAutoFetch disables CreateOpenIDConnectProvider's
	// TLS auto-fetch fallback for when ThumbprintList is omitted. When set,
	// an omitted ThumbprintList is rejected instead of the IAM API making an
	// outbound TLS connection to the caller-supplied URL — for restricted
	// or air-gapped deployments.
	DisableOIDCThumbprintAutoFetch bool

	// OIDCAllowPrivateEndpoints permits OIDC provider URLs that resolve to
	// loopback/private/link-local addresses and that carry an explicit port,
	// both refused by default. Required to use an IdP that exists only on an
	// internal network, such as a SPIFFE/SPIRE OIDC discovery provider on a
	// cluster-internal Service. Transport stays https and fully verified.
	OIDCAllowPrivateEndpoints bool

	// OIDCAllowInsecureTransport permits plaintext http OIDC provider URLs
	// and drops TLS certificate verification (ThumbprintList pinning
	// included) for https ones, leaving the network path as the only thing
	// authenticating the IdP. For an IdP reachable only over a path that is
	// itself trusted, such as a discovery provider bound to loopback as a
	// sidecar in this process's own pod.
	OIDCAllowInsecureTransport bool

	// OIDCDiscoveryURLs redirects individual providers' discovery-document
	// fetches, as "<provider url>=<discovery url>" pairs. The discovery URL
	// is fetched exactly as given, path included. Only the fetch moves: the
	// provider Url stays what a token's iss claim and the fetched document's
	// own issuer field must match, so an IdP can hand out tokens naming its
	// public issuer while this process reads its keys over a private,
	// in-cluster path.
	OIDCDiscoveryURLs []string
}

// privateAPIServer is the standalone IAM service's private endpoint set
// together with everything RunIAMAPI needs to serve and maintain it: the
// TLS options ServeMultiPort will enforce, and the cert and client CA
// storage backing them so a SIGHUP can swap in rotated files.
type privateAPIServer struct {
	api         *private.PrivateAPI
	tlsOpts     netutil.TLSOptions
	certStorage *netutil.CertStorage
	clientCAs   *netutil.CAPoolStorage
}

// newPrivateAPI builds the standalone IAM service's private endpoint set
// and the TLS options ServeMultiPort will enforce (mTLS, or nothing at all
// for a unix-socket-only deployment — see netutil.RequireSecureTransport).
func newPrivateAPI(store storage.Storer, sessionKeys *iamapi.SessionTokenKeys, cfg *IAMConfig, tlsPolicy netutil.TLSPolicy) (*privateAPIServer, error) {
	allSet := cfg.PrivateCertFile != "" && cfg.PrivateKeyFile != "" && cfg.PrivateClientCAFile != ""
	noneSet := cfg.PrivateCertFile == "" && cfg.PrivateKeyFile == "" && cfg.PrivateClientCAFile == ""
	if !allSet && !noneSet {
		return nil, fmt.Errorf("--private-cert, --private-cert-key, and --private-client-ca must all be set together, or all left empty for a unix-socket-only private listener")
	}

	var tlsOpts netutil.TLSOptions
	var certStorage *netutil.CertStorage
	var clientCAs *netutil.CAPoolStorage
	if allSet {
		certStorage = netutil.NewCertStorage()
		if err := certStorage.SetCertificate(cfg.PrivateCertFile, cfg.PrivateKeyFile); err != nil {
			return nil, fmt.Errorf("private listener: load certs: %w", err)
		}
		clientCAs = netutil.NewCAPoolStorage()
		if err := clientCAs.SetCAPool(cfg.PrivateClientCAFile); err != nil {
			return nil, fmt.Errorf("private listener: %w", err)
		}
		tlsOpts = netutil.TLSOptions{
			GetCertificate:    certStorage.GetCertificate,
			GetClientCAs:      clientCAs.GetCAPool,
			RequireClientCert: true,
			Policy:            tlsPolicy,
		}
	}

	var privOpts []private.PrivateAPIOption
	if cfg.PrivateSocketPerm != "" {
		perm, err := strconv.ParseUint(cfg.PrivateSocketPerm, 8, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid PrivateSocketPerm value %q: must be an octal integer (e.g. '0660'): %w", cfg.PrivateSocketPerm, err)
		}
		privOpts = append(privOpts, private.WithPrivateSocketPerm(os.FileMode(perm)))
	}
	if cfg.Quiet {
		privOpts = append(privOpts, private.WithPrivateQuiet())
	}
	if cfg.Version != "" {
		privOpts = append(privOpts, private.WithPrivateServerVersion(cfg.Version))
	}
	if sessionKeys != nil {
		privOpts = append(privOpts, private.WithPrivateSessionTokenKeys(sessionKeys))
	}

	p, err := private.New(store, iamapi.RootCredentials{
		Access: cfg.RootUserAccess,
		Secret: cfg.RootUserSecret,
	}, privOpts...)
	if err != nil {
		return nil, fmt.Errorf("init private IAM API: %w", err)
	}

	return &privateAPIServer{api: p, tlsOpts: tlsOpts, certStorage: certStorage, clientCAs: clientCAs}, nil
}

// newSessionTokenKeys loads the session token keys cfg names, from its key
// file or from its own source. It returns nil when cfg names none, which
// leaves the service accepting stored sessions only.
func newSessionTokenKeys(cfg *IAMConfig) (*iamapi.SessionTokenKeys, error) {
	var source func() ([]byte, error)
	switch {
	case cfg.SessionTokenKeyFile != "" && cfg.SessionTokenKeys != nil:
		return nil, fmt.Errorf("session token keys: SessionTokenKeyFile and SessionTokenKeys are both set")
	case cfg.SessionTokenKeyFile != "":
		source = iamapi.SessionTokenKeyFile(cfg.SessionTokenKeyFile)
	case cfg.SessionTokenKeys != nil:
		source = cfg.SessionTokenKeys
	case cfg.StatelessSessions:
		return nil, fmt.Errorf("stateless sessions require session token keys (--session-token-keys)")
	default:
		return nil, nil
	}

	keys, err := iamapi.NewSessionTokenKeys(source)
	if err != nil {
		return nil, fmt.Errorf("load session token keys: %w", err)
	}
	return keys, nil
}

// sessionTokenKeysSummary describes the session token keys in use, for the
// line logged when they are loaded and each time they are reloaded: where
// they come from, which key seals new sessions and which keys open them.
// Keys are named by their id, which is what a token carries in the clear,
// and the keys themselves are never logged.
func sessionTokenKeysSummary(cfg *IAMConfig, keys *iamapi.SessionTokenKeys) string {
	origin := "supplied by the embedder"
	if cfg.SessionTokenKeyFile != "" {
		origin = "file: " + cfg.SessionTokenKeyFile
	}
	ids := keys.KeyIDs()
	if !cfg.StatelessSessions {
		return fmt.Sprintf("(%s): accepting stateless sessions sealed with key %s; stateless sessions are off, new sessions are stored",
			origin, strings.Join(ids, ", "))
	}
	summary := fmt.Sprintf("(%s): sealing new sessions with key %s", origin, ids[0])
	if len(ids) > 1 {
		summary += ", also accepting sessions sealed with key " + strings.Join(ids[1:], ", ")
	}
	return summary
}

// iamWebUIGateways resolves the IAM service URLs the WebUI login page offers.
// This process is the IAM service, so its own listening addresses are the
// auto-detected answer unless the operator overrode them.
func iamWebUIGateways(cfg *IAMConfig) ([]string, error) {
	if len(cfg.WebuiIAMGateways) > 0 {
		return validateGatewayURLs(cfg.WebuiIAMGateways, "WebuiIAMGateways")
	}

	var gateways []string
	for _, p := range cfg.Ports {
		urls, err := buildServiceURLs(p, cfg.CertFile != "")
		if err != nil {
			return nil, fmt.Errorf("webui: build IAM gateway URLs: %w", err)
		}
		gateways = append(gateways, urls...)
	}
	sortGatewayURLs(gateways)
	return gateways, nil
}

// iamWebUITLSFiles resolves the certificate the IAM-hosted WebUI serves: its
// own when either file is set, otherwise the IAM API's, and none under
// WebuiNoTLS.
func iamWebUITLSFiles(cfg *IAMConfig) (certFile, keyFile string) {
	if cfg.WebuiNoTLS {
		return "", ""
	}
	if cfg.WebuiCertFile == "" && cfg.WebuiKeyFile == "" {
		return cfg.CertFile, cfg.KeyFile
	}
	return cfg.WebuiCertFile, cfg.WebuiKeyFile
}

// newIAMWebUI builds the WebUI server hosted by the IAM service process. It
// returns nil when no WebuiPorts are configured. clientIPHeader and
// trustedProxies are the already-parsed client-ip-header settings, so the
// standalone WebUI request log records the client address like the other
// servers do.
func newIAMWebUI(cfg *IAMConfig, clientIPHeader string, trustedProxies utils.TrustedProxies, tlsPolicy netutil.TLSPolicy) (*webui.Server, error) {
	if len(cfg.WebuiPorts) == 0 {
		return nil, nil
	}

	if err := validateWebUIPathPrefix("WebuiPathPrefix", cfg.WebuiPathPrefix); err != nil {
		return nil, err
	}

	iamGateways, err := iamWebUIGateways(cfg)
	if err != nil {
		return nil, err
	}
	gateways, err := validateGatewayURLs(cfg.WebuiGateways, "WebuiGateways")
	if err != nil {
		return nil, err
	}
	adminGateways, err := validateGatewayURLs(cfg.WebuiAdminGateways, "WebuiAdminGateways")
	if err != nil {
		return nil, err
	}

	var webOpts []webui.Option
	webTLSCert, webTLSKey := iamWebUITLSFiles(cfg)
	if webTLSCert != "" || webTLSKey != "" {
		if webTLSCert == "" {
			return nil, fmt.Errorf("webui TLS key specified without cert file")
		}
		if webTLSKey == "" {
			return nil, fmt.Errorf("webui TLS cert specified without key file")
		}
		cs := netutil.NewCertStorage()
		if err := cs.SetCertificate(webTLSCert, webTLSKey); err != nil {
			return nil, fmt.Errorf("tls: load certs: %v", err)
		}
		webOpts = append(webOpts, webui.WithTLS(cs), webui.WithTLSPolicy(tlsPolicy))
	}
	if cfg.Quiet {
		webOpts = append(webOpts, webui.WithQuiet())
	}
	if cfg.WebuiPathPrefix != "" {
		webOpts = append(webOpts, webui.WithPathPrefix(cfg.WebuiPathPrefix))
	}
	if cfg.SocketPerm != "" {
		perm, err := strconv.ParseUint(cfg.SocketPerm, 8, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid SocketPerm value %q: must be an octal integer (e.g. '0660'): %w", cfg.SocketPerm, err)
		}
		webOpts = append(webOpts, webui.WithSocketPerm(os.FileMode(perm)))
	}
	if clientIPHeader != "" {
		webOpts = append(webOpts, webui.WithClientIPHeader(clientIPHeader))
		webOpts = append(webOpts, webui.WithTrustedProxies(trustedProxies))
	}

	return webui.NewServer(&webui.ServerConfig{
		Gateways:      gateways,
		AdminGateways: adminGateways,
		IAMGateways:   iamGateways,
		Region:        cfg.Region,
		OIDC:          cfg.WebuiOIDC,
	}, webOpts...)
}

var iamAPIRunning atomic.Bool

// RunIAMAPI starts the VersityGW IAM API with the supplied configuration. It
// blocks until ctx is cancelled, or an error occurs. The server is gracefully
// shut down before the function returns.
//
// Only one IAM API instance may run per process at a time. Calling RunIAMAPI
// concurrently or a second time before the first call returns will return an
// error.
func RunIAMAPI(ctx context.Context, cfg *IAMConfig) error {
	if cfg == nil {
		return fmt.Errorf("iam config is required")
	}
	if !iamAPIRunning.CompareAndSwap(false, true) {
		return fmt.Errorf("embedgw: RunIAMAPI is already running; only one instance per process is supported")
	}
	defer iamAPIRunning.Store(false)

	if cfg.MaxConnections < 1 {
		return fmt.Errorf("max-connections must be positive")
	}
	if cfg.MaxRequests < 1 {
		return fmt.Errorf("max-requests must be positive")
	}
	if cfg.MaxRequests > cfg.MaxConnections {
		log.Printf("WARNING: max-requests (%d) exceeds max-connections (%d) which could allow for IAM API to panic before throttling requests",
			cfg.MaxRequests, cfg.MaxConnections)
	}
	if len(cfg.Ports) == 0 {
		return fmt.Errorf("no ports specified")
	}
	if cfg.RootUserAccess == "" {
		return fmt.Errorf("root access key is required for IAM API authentication")
	}
	if cfg.RootUserSecret == "" {
		return fmt.Errorf("root secret key is required for IAM API authentication")
	}

	clientIPHeader, err := utils.NormalizeClientIPHeader(cfg.ClientIPHeader)
	if err != nil {
		return err
	}
	trustedProxies, err := utils.ParseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return err
	}
	if clientIPHeader != "" && trustedProxies.IsEmpty() {
		return fmt.Errorf("client-ip-header is set but trusted-proxies is empty: the header would be trusted from every peer")
	}
	tlsPolicy, err := parseTLSPolicy(cfg.TLSMinVersion, cfg.TLSGroups)
	if err != nil {
		return err
	}

	store := cfg.Store
	if store == nil {
		store, err = storage.New(storage.Config{
			Dir: cfg.IAMDir,
			Vault: storage.VaultConfig{
				EndpointURL:            cfg.VaultEndpointURL,
				Namespace:              cfg.VaultNamespace,
				SecretStoragePath:      cfg.VaultSecretStoragePath,
				SecretStorageNamespace: cfg.VaultSecretStorageNamespace,
				AuthMethod:             cfg.VaultAuthMethod,
				AuthNamespace:          cfg.VaultAuthNamespace,
				MountPath:              cfg.VaultMountPath,
				RootToken:              cfg.VaultRootToken,
				RoleID:                 cfg.VaultRoleID,
				RoleSecret:             cfg.VaultRoleSecret,
				ServerCert:             cfg.VaultServerCert,
				ClientCert:             cfg.VaultClientCert,
				ClientCertKey:          cfg.VaultClientCertKey,
			},
		})
		if err != nil {
			return err
		}
	}

	opts := []iamapi.Option{
		iamapi.WithConcurrencyLimiter(cfg.MaxConnections, cfg.MaxRequests),
	}
	if cfg.HealthPath != "" {
		opts = append(opts, iamapi.WithHealth(cfg.HealthPath))
	}
	if cfg.KeepAlive {
		opts = append(opts, iamapi.WithKeepAlive())
	}
	if cfg.Quiet {
		opts = append(opts, iamapi.WithQuiet())
	}
	if clientIPHeader != "" {
		opts = append(opts, iamapi.WithClientIPHeader(clientIPHeader))
		opts = append(opts, iamapi.WithTrustedProxies(trustedProxies))
	}
	if cfg.DisableOIDCThumbprintAutoFetch {
		opts = append(opts, iamapi.WithOIDCThumbprintAutoFetchDisabled())
	}
	if cfg.OIDCAllowPrivateEndpoints {
		opts = append(opts, iamapi.WithOIDCAllowPrivateEndpoints())
	}
	if cfg.OIDCAllowInsecureTransport {
		opts = append(opts, iamapi.WithOIDCAllowInsecureTransport())
	}
	if len(cfg.OIDCDiscoveryURLs) > 0 {
		opts = append(opts, iamapi.WithOIDCDiscoveryURLs(cfg.OIDCDiscoveryURLs))
	}
	corsAllowOrigin := strings.TrimSpace(cfg.CORSAllowOrigin)
	if len(cfg.WebuiPorts) > 0 && corsAllowOrigin == "" {
		// Every WebUI call to this API is cross-origin, so without an allowed
		// origin the dashboard this process serves cannot talk to it at all.
		corsAllowOrigin = "*"
		fmt.Fprintf(os.Stderr, "WARNING: WebuiPorts is set but CORSAllowOrigin is not; defaulting to '*'; consider setting it to the WebUI's own origin\n")
	}
	if corsAllowOrigin != "" {
		opts = append(opts, iamapi.WithCORSAllowOrigin(corsAllowOrigin))
	}
	debuglogger.SetLevel(cfg.LogLevel)
	if cfg.SocketPerm != "" {
		perm, err := strconv.ParseUint(cfg.SocketPerm, 8, 32)
		if err != nil {
			return fmt.Errorf("invalid SocketPerm value %q: must be an octal integer (e.g. '0660'): %w", cfg.SocketPerm, err)
		}
		opts = append(opts, iamapi.WithSocketPerm(os.FileMode(perm)))
	}
	sessionKeys, err := newSessionTokenKeys(cfg)
	if err != nil {
		return err
	}
	if sessionKeys != nil {
		opts = append(opts, iamapi.WithSessionTokenKeys(sessionKeys))
	}
	if cfg.StatelessSessions {
		opts = append(opts, iamapi.WithStatelessSessions())
	}
	if cfg.CertFile != "" || cfg.KeyFile != "" {
		if cfg.CertFile == "" {
			return fmt.Errorf("TLS key specified without cert file")
		}
		if cfg.KeyFile == "" {
			return fmt.Errorf("TLS cert specified without key file")
		}
		cs := iamapi.NewCertStorage()
		if err := cs.SetCertificate(cfg.CertFile, cfg.KeyFile); err != nil {
			return fmt.Errorf("tls: load certs: %v", err)
		}
		opts = append(opts, iamapi.WithTLS(cs), iamapi.WithTLSPolicy(tlsPolicy))
	}

	server, err := iamapi.New(store, iamapi.RootCredentials{
		Access: cfg.RootUserAccess,
		Secret: cfg.RootUserSecret,
	}, opts...)
	if err != nil {
		return fmt.Errorf("init IAM API server: %w", err)
	}

	var privateAPI *privateAPIServer
	if len(cfg.PrivatePorts) > 0 {
		privateAPI, err = newPrivateAPI(store, sessionKeys, cfg, tlsPolicy)
		if err != nil {
			return err
		}
	}

	webSrv, err := newIAMWebUI(cfg, clientIPHeader, trustedProxies, tlsPolicy)
	if err != nil {
		return fmt.Errorf("init webui: %w", err)
	}

	if !cfg.Quiet {
		cfg.printBanner()
		if sessionKeys != nil {
			fmt.Printf("session token keys loaded %s\n", sessionTokenKeysSummary(cfg, sessionKeys))
		}
	}

	errCh := make(chan error, 3)
	warnPlaintextTLSPolicy(tlsPolicy, server.CertStorage != nil, "IAM API", cfg.Ports)
	go func() {
		errCh <- server.ServeMultiPort(cfg.Ports)
	}()

	if privateAPI != nil {
		go func() {
			errCh <- privateAPI.api.ServeMultiPort(cfg.PrivatePorts, privateAPI.tlsOpts)
		}()
	}

	if webSrv != nil {
		if !cfg.WebuiNoTLS {
			warnPlaintextTLSPolicy(tlsPolicy, webSrv.CertStorage != nil, "IAM WebUI", cfg.WebuiPorts)
		}
		go func() {
			errCh <- webSrv.ServeMultiPort(cfg.WebuiPorts)
		}()
	}

	var sigHup <-chan struct{}
	if cfg.SigHup != nil {
		sigHup = cfg.SigHup
	} else {
		sigHup = make(chan struct{})
	}

Loop:
	for {
		select {
		case <-ctx.Done():
			break Loop
		case err = <-errCh:
			break Loop
		case <-sigHup:
			if cfg.CertFile != "" && cfg.KeyFile != "" && server.CertStorage != nil {
				reloadErr := server.CertStorage.SetCertificate(cfg.CertFile, cfg.KeyFile)
				if reloadErr != nil {
					debuglogger.InternalError(fmt.Errorf("iam api cert reload failed: %w", reloadErr))
				} else {
					fmt.Printf("iam api cert reloaded (cert: %s, key: %s)\n", cfg.CertFile, cfg.KeyFile)
				}
			}
			// the private listener has its own certificate, so it needs
			// its own reload: without this, new gateway-to-IAM TLS
			// connections would keep getting the pre-rotation cert until
			// the IAM service restarts.
			if privateAPI != nil && privateAPI.certStorage != nil {
				reloadErr := privateAPI.certStorage.SetCertificate(cfg.PrivateCertFile, cfg.PrivateKeyFile)
				if reloadErr != nil {
					debuglogger.InternalError(fmt.Errorf("private iam api cert reload failed: %w", reloadErr))
				} else {
					fmt.Printf("private iam api cert reloaded (cert: %s, key: %s)\n", cfg.PrivateCertFile, cfg.PrivateKeyFile)
				}
			}
			// a rotated CA bundle has to be picked up as well, or gateways
			// presenting client certs from the new CA are refused.
			if privateAPI != nil && privateAPI.clientCAs != nil {
				reloadErr := privateAPI.clientCAs.SetCAPool(cfg.PrivateClientCAFile)
				if reloadErr != nil {
					debuglogger.InternalError(fmt.Errorf("private iam api client ca reload failed: %w", reloadErr))
				} else {
					fmt.Printf("private iam api client ca reloaded (ca: %s)\n", cfg.PrivateClientCAFile)
				}
			}
			// rotated session token keys are picked up here too. A file
			// that cannot be read, or is not a valid key file, changes
			// nothing: the keys loaded before stay in use, so a botched
			// edit does not cut off the sessions already issued.
			if sessionKeys != nil {
				reloadErr := sessionKeys.Reload()
				if reloadErr != nil {
					debuglogger.InternalError(fmt.Errorf("session token keys reload failed, the keys loaded before stay in use: %w", reloadErr))
				} else {
					fmt.Printf("session token keys reloaded %s\n", sessionTokenKeysSummary(cfg, sessionKeys))
				}
			}
			if webSrv != nil && webSrv.CertStorage != nil {
				webTLSCert, webTLSKey := iamWebUITLSFiles(cfg)
				reloadErr := webSrv.CertStorage.SetCertificate(webTLSCert, webTLSKey)
				if reloadErr != nil {
					debuglogger.InternalError(fmt.Errorf("webSrv cert reload failed: %w", reloadErr))
				} else {
					fmt.Printf("webSrv cert reloaded (cert: %s, key: %s)\n", webTLSCert, webTLSKey)
				}
			}
		}
	}
	saveErr := err

	if err := server.Shutdown(); err != nil {
		fmt.Fprintf(os.Stderr, "shutdown IAM API server: %v\n", err)
	}
	if privateAPI != nil {
		if err := privateAPI.api.Shutdown(); err != nil {
			fmt.Fprintf(os.Stderr, "shutdown private IAM API server: %v\n", err)
		}
	}
	if webSrv != nil {
		if err := webSrv.Shutdown(); err != nil {
			fmt.Fprintf(os.Stderr, "shutdown webui server: %v\n", err)
		}
	}

	return saveErr
}

func (cfg IAMConfig) printBanner() {
	if len(cfg.Ports) == 0 {
		fmt.Fprintf(os.Stderr, "No ports specified\n")
		return
	}

	allInterfaces, allPorts := resolveIAMBannerInterfaces(cfg.Ports)
	if len(allInterfaces) == 0 {
		fmt.Fprintf(os.Stderr, "Failed to resolve any listening addresses\n")
		return
	}

	versionStr := fmt.Sprintf("Version %v, Build %v", cfg.Version, cfg.Build)
	if cfg.BuildTime != "" {
		versionStr += fmt.Sprintf(", BuildTime %v", cfg.BuildTime)
	}

	lines := []string{
		centerText(iamTitle),
		centerText(versionStr),
		centerText(formatIAMBannerBoundHost(cfg.Ports, allPorts)),
		centerText(""),
		leftText("IAM API service listening on:"),
	}

	for _, u := range buildIAMBannerURLs(allInterfaces, cfg.CertFile != "" || cfg.KeyFile != "") {
		lines = append(lines, leftText("  "+u))
	}

	if len(cfg.PrivatePorts) > 0 {
		privateInterfaces, _ := resolveIAMBannerInterfaces(cfg.PrivatePorts)
		if len(privateInterfaces) > 0 {
			lines = append(lines, centerText(""), leftText("IAM private service listening on:"))
			for _, u := range buildIAMBannerURLs(privateInterfaces, cfg.PrivateCertFile != "" || cfg.PrivateKeyFile != "") {
				lines = append(lines, leftText("  "+u))
			}
		}
	}

	if len(cfg.WebuiPorts) > 0 {
		webuiInterfaces, _ := resolveIAMBannerInterfaces(cfg.WebuiPorts)
		if len(webuiInterfaces) > 0 {
			webuiTLS := !cfg.WebuiNoTLS &&
				(cfg.WebuiCertFile != "" || cfg.WebuiKeyFile != "" || cfg.CertFile != "" || cfg.KeyFile != "")
			lines = append(lines, centerText(""), leftText("Web dashboard listening on:"))
			for _, u := range buildIAMBannerURLs(webuiInterfaces, webuiTLS) {
				lines = append(lines, leftText("  "+u+cfg.WebuiPathPrefix))
			}
		}
	}

	fmt.Println("┌" + strings.Repeat("─", columnWidth-2) + "┐")
	for _, line := range lines {
		fmt.Printf("│%-*s│\n", columnWidth-2, line)
	}
	fmt.Println("└" + strings.Repeat("─", columnWidth-2) + "┘")
}

func resolveIAMBannerInterfaces(ports []string) ([]string, []string) {
	var allInterfaces []string
	var allPorts []string
	interfaceMap := make(map[string]bool)

	for _, portSpec := range ports {
		if netutil.IsUnixSocketPath(portSpec) {
			allPorts = append(allPorts, portSpec)
			if !interfaceMap[portSpec] {
				interfaceMap[portSpec] = true
				allInterfaces = append(allInterfaces, portSpec)
			}
			continue
		}

		interfaces, err := getMatchingIPs(portSpec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to match local IP addresses for %s: %v\n", portSpec, err)
			continue
		}
		_, prt, err := net.SplitHostPort(portSpec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to parse port %s: %v\n", portSpec, err)
			continue
		}
		allPorts = append(allPorts, prt)

		for _, ip := range interfaces {
			key := net.JoinHostPort(ip, prt)
			if !interfaceMap[key] {
				interfaceMap[key] = true
				allInterfaces = append(allInterfaces, key)
			}
		}
	}

	return allInterfaces, allPorts
}

func formatIAMBannerBoundHost(ports, allPorts []string) string {
	if len(ports) == 1 {
		if netutil.IsUnixSocketPath(ports[0]) {
			return fmt.Sprintf("(unix socket: %s)", ports[0])
		}
		hst, prt, _ := net.SplitHostPort(ports[0])
		if hst == "" {
			hst = "0.0.0.0"
		}
		return fmt.Sprintf("(bound on host %s and port %s)", hst, prt)
	}

	return fmt.Sprintf("(bound on ports: %s)", strings.Join(allPorts, ", "))
}

func buildIAMBannerURLs(interfaces []string, tls bool) []string {
	var urls []string
	scheme := "http"
	if tls {
		scheme = "https"
	}

	for _, addrPort := range interfaces {
		if netutil.IsUnixSocketPath(addrPort) {
			urls = append(urls, "unix:"+addrPort)
			continue
		}

		ip, prt, err := net.SplitHostPort(addrPort)
		if err != nil {
			continue
		}
		urls = append(urls, fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(ip, prt)))
	}

	return urls
}
