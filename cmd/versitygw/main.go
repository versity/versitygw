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

package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"strings"

	"github.com/urfave/cli/v2"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/cmd/internal/gwcli"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/embedgw"
	"github.com/versity/versitygw/internal/bwlimit"
	"github.com/versity/versitygw/internal/netutil"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/webui"
)

var (
	ports                                         []string
	admPorts                                      []string
	region                                        string
	allowAnyRegion                                bool
	maxConnections, maxRequests                   int
	tlsBodyBufferSize                             int
	adminMaxConnections, adminMaxRequests         int
	ingressBWLimit, ingressBWBurst                string
	egressBWLimit, egressBWBurst                  string
	corsAllowOrigin                               string
	admCertFile, admKeyFile                       string
	adminPathPrefix                               string
	certFile, keyFile                             string
	kafkaURL, kafkaTopic, kafkaKey                string
	natsURL, natsTopic                            string
	rabbitmqURL, rabbitmqExchange                 string
	rabbitmqRoutingKey                            string
	eventWebhookURL                               string
	eventConfigFilePath                           string
	logWebhookURL, accessLog                      string
	adminLogFile                                  string
	clientIPHeader                                string
	trustedProxies                                string
	healthPath                                    string
	virtualDomain                                 string
	logLevel                                      string
	debug                                         bool
	keepAlive                                     bool
	pprof                                         string
	quiet                                         bool
	readonly                                      bool
	iamDir                                        string
	iamEncryptionKeys                             string
	iamEncryptionMigrate                          bool
	ldapURL, ldapBindDN, ldapPassword             string
	ldapQueryBase, ldapObjClasses                 string
	ldapAccessAtr, ldapSecAtr, ldapRoleAtr        string
	ldapUserIdAtr, ldapGroupIdAtr                 string
	ldapProjectIdAtr                              string
	ldapTLSSkipVerify                             bool
	vaultEndpointURL, vaultNamespace              string
	vaultSecretStoragePath                        string
	vaultSecretStorageNamespace                   string
	vaultAuthMethod, vaultAuthNamespace           string
	vaultMountPath                                string
	vaultRootToken, vaultRoleId                   string
	vaultRoleSecret, vaultServerCert              string
	vaultClientCert, vaultClientCertKey           string
	s3IamAccess, s3IamSecret                      string
	s3IamRegion, s3IamBucket                      string
	s3IamEndpoint                                 string
	s3IamSslNoVerify                              bool
	azIamAccount, azIamKey                        string
	azIamSASToken, azIamURL                       string
	azIamContainer                                string
	iamCacheDisable                               bool
	iamCacheTTL                                   int
	iamCachePrune                                 int
	metricsService                                string
	statsdServers                                 string
	dogstatsServers                               string
	ipaHost, ipaVaultName                         string
	ipaUser, ipaPassword                          string
	ipaInsecure                                   bool
	standaloneIAMEndpoint                         string
	standaloneIAMAccess, standaloneIAMSecret      string
	standaloneClientCert, standaloneClientCertKey string
	standaloneServerCA                            string
	standaloneDefaultUserID                       int
	standaloneDefaultGroupID                      int
	standaloneDefaultProjectID                    int
	standalonePolicyCacheTTL                      int
	iamDebug                                      bool
	webuiPorts                                    []string
	webuiCertFile, webuiKeyFile                   string
	webuiNoTLS                                    bool
	webuiGateways                                 []string
	webuiAdminGateways                            []string
	webuiIAMGateways                              []string
	webuiPathPrefix                               string
	webuiS3Prefix                                 string
	webuiOIDCIssuer, webuiOIDCClientID            string
	webuiOIDCRoleArn, webuiOIDCRoleClaim          string
	webuiOIDCScopes, webuiOIDCLabel               string
	webuiOIDCSessionDuration                      int
	webuiOIDCRedirectURI                          string
	webuiOIDCAllowHTTP                            bool
	websitePorts                                  []string
	websiteDomain                                 string
	websiteCertFile, websiteKeyFile               string
	websiteNoTLS                                  bool
	disableACLs                                   bool
	listBucketsScope                              string
	disableSSECTLS                                bool
	mpMaxParts                                    int
	socketPerm                                    string
	tlsMinVersion                                 string
	tlsGroups                                     []string
)

var (
	// Version is the latest tag (set within Makefile)
	Version = "git"
	// Build is the commit hash (set within Makefile)
	Build = "norev"
	// BuildTime is the date/time of build (set within Makefile)
	BuildTime = "none"
)

func main() {
	gwcli.SetupSignalHandler()
	gwcli.RunGateway = runGateway
	gwcli.RunIAM = runIAM

	app := initApp()
	posixCommand := gwcli.PosixCommand()
	posixCommand.Before = func(ctx *cli.Context) error {
		if ctx.Bool("disable-object-lock-file") || ctx.String("object-lock-mode") == "local" {
			fmt.Println("Warning: shared object publish locking disabled; conditional write atomicity is limited to this gateway process")
		}
		if ctx.String("object-lock-mode") == "none" {
			fmt.Println("Warning: conditional writes are disabled because object-lock-mode is none")
		}
		return nil
	}

	app.Commands = []*cli.Command{
		posixCommand,
		gwcli.ScoutfsCommand(),
		gwcli.S3Command(),
		gwcli.AzureCommand(),
		gwcli.DaosCommand(),
		gwcli.PluginCommand(),
		gwcli.IAMCommand(),
		gwcli.AdminCommand(),
		testCommand(),
		gwcli.UtilsCommand(),
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-gwcli.SigDone
		fmt.Fprintf(os.Stderr, "terminating signal caught, shutting down\n")
		cancel()
	}()

	if err := app.RunContext(ctx, os.Args); err != nil {
		log.Fatal(err)
	}
}

func initApp() *cli.App {
	return &cli.App{
		EnableBashCompletion: true,
		Usage:                "Versity S3 Gateway",
		Description: `The Versity S3 Gateway is an S3 protocol translator that allows an S3 client
to access the supported backend storage as if it was a native S3 service.
VersityGW is an open-source project licensed under the Apache 2.0 License. The
source code is hosted on GitHub at https://github.com/versity/versitygw, and
documentation can be found in the GitHub wiki.`,
		Copyright: "Copyright (c) 2023-2026 Versity Software",
		Before: func(ctx *cli.Context) error {
			// Initialize global variables from context (including default values)
			ports = ctx.StringSlice("port")
			webuiPorts = ctx.StringSlice("webui")
			admPorts = ctx.StringSlice("admin-port")
			webuiGateways = ctx.StringSlice("webui-gateways")
			webuiAdminGateways = ctx.StringSlice("webui-admin-gateways")
			webuiIAMGateways = ctx.StringSlice("webui-iam-gateways")
			webuiPathPrefix = ctx.String("webui-path-prefix")
			websitePorts = ctx.StringSlice("website")
			tlsGroups = ctx.StringSlice("tls-groups")

			// Resolve relative UNIX socket paths to absolute before any backend
			// (e.g. posix) can change the working directory via os.Chdir.
			var err error
			if ports, err = netutil.AbsSocketPaths(ports); err != nil {
				return err
			}
			if admPorts, err = netutil.AbsSocketPaths(admPorts); err != nil {
				return err
			}
			if webuiPorts, err = netutil.AbsSocketPaths(webuiPorts); err != nil {
				return err
			}
			if websitePorts, err = netutil.AbsSocketPaths(websitePorts); err != nil {
				return err
			}
			return nil
		},
		Action: func(ctx *cli.Context) error {
			return ctx.App.Command("help").Run(ctx)
		},
		Flags: initFlags(),
	}
}

func initFlags() []cli.Flag {
	return []cli.Flag{
		&cli.BoolFlag{
			Name:    "version",
			Usage:   "list versitygw version",
			Aliases: []string{"v"},
			Action: func(*cli.Context, bool) error {
				fmt.Println("Version  :", Version)
				fmt.Println("Build    :", Build)
				fmt.Println("BuildTime:", BuildTime)
				os.Exit(0)
				return nil
			},
		},
		&cli.StringSliceFlag{
			Name:    "port",
			Usage:   "gateway listen address: <ip>:<port>, :<port>, /path/to/socket for file-backed UNIX sockets, or @name for Linux abstract namespace sockets (can be specified multiple times for listening on multiple addresses)",
			EnvVars: []string{"VGW_PORT"},
			Value:   cli.NewStringSlice(":7070"),
			Aliases: []string{"p"},
		},
		&cli.StringSliceFlag{
			Name:    "webui",
			Usage:   "enable WebUI server on the specified listen address (e.g. ':7071', '127.0.0.1:7071', 'localhost:7071', '/run/vgw/webui.sock'; supports the same UNIX socket forms as --port; can be specified multiple times for listening on multiple addresses; disabled when omitted)",
			EnvVars: []string{"VGW_WEBUI_PORT"},
		},
		&cli.StringFlag{
			Name:        "webui-cert",
			Usage:       "TLS cert file for WebUI (defaults to --cert value when WebUI is enabled)",
			EnvVars:     []string{"VGW_WEBUI_CERT"},
			Destination: &webuiCertFile,
		},
		&cli.StringFlag{
			Name:        "webui-key",
			Usage:       "TLS key file for WebUI (defaults to --key value when WebUI is enabled)",
			EnvVars:     []string{"VGW_WEBUI_KEY"},
			Destination: &webuiKeyFile,
		},
		&cli.BoolFlag{
			Name:        "webui-no-tls",
			Usage:       "disable TLS for WebUI even if TLS is configured for the gateway",
			EnvVars:     []string{"VGW_WEBUI_NO_TLS"},
			Destination: &webuiNoTLS,
		},
		&cli.StringSliceFlag{
			Name:    "webui-gateways",
			Usage:   "override auto-detected S3 gateway URLs for WebUI (e.g. 'http://localhost:7070', 'https://s3.example.com'; can be specified multiple times)",
			EnvVars: []string{"VGW_WEBUI_GATEWAYS"},
		},
		&cli.StringSliceFlag{
			Name:    "webui-admin-gateways",
			Usage:   "override auto-detected admin gateway URLs for WebUI (e.g. 'http://localhost:7080', 'https://admin.example.com'; can be specified multiple times)",
			EnvVars: []string{"VGW_WEBUI_ADMIN_GATEWAYS"},
		},
		&cli.StringSliceFlag{
			Name:    "webui-iam-gateways",
			Usage:   "standalone IAM service URLs offered to the WebUI login page (e.g. 'http://localhost:7076', 'https://iam.example.com'; can be specified multiple times). Not auto-detected from an S3 gateway: the IAM service is a separate process. Setting this also tells the WebUI that the standalone IAM service, not the admin API, manages this deployment: the admin endpoint is ignored entirely (hidden from the login page along with every admin-API surface), and the management pages run on the S3 and IAM APIs alone",
			EnvVars: []string{"VGW_WEBUI_IAM_GATEWAYS"},
		},
		&cli.StringFlag{
			Name:        "webui-path-prefix",
			Usage:       "mount the WebUI under a path prefix (e.g. '/ui'); must be single segment path that starts with '/'",
			EnvVars:     []string{"VGW_WEBUI_PATH_PREFIX"},
			Destination: &webuiPathPrefix,
		},
		&cli.StringFlag{
			Name:        "webui-s3-prefix",
			Usage:       "mount the WebUI on the S3 port at the given path prefix (e.g. '/ui'); must start with '/', must not be '/', and must not end with '/'",
			EnvVars:     []string{"VGW_WEBUI_S3_PREFIX"},
			Destination: &webuiS3Prefix,
		},
		&cli.StringFlag{
			Name:        "webui-oidc-issuer",
			Usage:       "turn on WebUI single sign-on with this OpenID Connect provider issuer URL (e.g. 'https://auth.example.com/realms/main'); it must match the issuer in the provider's discovery document and the OIDC provider registered on the standalone IAM service exactly. The browser exchanges the provider's ID token for temporary credentials with AssumeRoleWithWebIdentity, so this requires --webui-iam-gateways. Nothing in the --webui-oidc-* settings is secret: all of it is sent to the browser",
			EnvVars:     []string{"VGW_WEBUI_OIDC_ISSUER"},
			Destination: &webuiOIDCIssuer,
		},
		&cli.StringFlag{
			Name:        "webui-oidc-client-id",
			Usage:       "client ID of the public client (no client secret, PKCE) registered at the provider for the WebUI; required with --webui-oidc-issuer, and must be in the IAM OIDC provider's client ID list",
			EnvVars:     []string{"VGW_WEBUI_OIDC_CLIENT_ID"},
			Destination: &webuiOIDCClientID,
		},
		&cli.StringFlag{
			Name:        "webui-oidc-role-arn",
			Usage:       "role assumed by WebUI single sign-on sessions (e.g. 'arn:aws:iam::000000000000:role/webui-users'); used when --webui-oidc-role-claim is unset or the token names no role. At least one of the two is required with --webui-oidc-issuer",
			EnvVars:     []string{"VGW_WEBUI_OIDC_ROLE_ARN"},
			Destination: &webuiOIDCRoleArn,
		},
		&cli.StringFlag{
			Name:        "webui-oidc-role-claim",
			Usage:       "name of an ID token claim holding one or more role ARNs for WebUI single sign-on; with several, the user picks one at sign-in",
			EnvVars:     []string{"VGW_WEBUI_OIDC_ROLE_CLAIM"},
			Destination: &webuiOIDCRoleClaim,
		},
		&cli.StringFlag{
			Name:        "webui-oidc-scopes",
			Usage:       "space-separated scopes requested at the provider for WebUI single sign-on; must include openid. Some providers only issue the refresh token that renews a session in the background when offline_access is requested",
			EnvVars:     []string{"VGW_WEBUI_OIDC_SCOPES"},
			Value:       webui.DefaultOIDCScopes,
			Destination: &webuiOIDCScopes,
		},
		&cli.StringFlag{
			Name:        "webui-oidc-label",
			Usage:       "text of the WebUI single sign-on button",
			EnvVars:     []string{"VGW_WEBUI_OIDC_LABEL"},
			Value:       webui.DefaultOIDCLabel,
			Destination: &webuiOIDCLabel,
		},
		&cli.IntFlag{
			Name:        "webui-oidc-session-duration",
			Usage:       "lifetime of WebUI single sign-on credentials in seconds, sent as AssumeRoleWithWebIdentity DurationSeconds (900-43200, and at most the role's MaxSessionDuration); 0 uses the IAM service default of 3600",
			EnvVars:     []string{"VGW_WEBUI_OIDC_SESSION_DURATION"},
			Destination: &webuiOIDCSessionDuration,
		},
		&cli.StringFlag{
			Name:        "webui-oidc-redirect-uri",
			Usage:       "redirect URI registered at the provider for WebUI single sign-on; by default the browser uses the login page's own URL (origin plus --webui-path-prefix or --webui-s3-prefix, with a trailing '/'). It must be on the same origin users open the WebUI from",
			EnvVars:     []string{"VGW_WEBUI_OIDC_REDIRECT_URI"},
			Destination: &webuiOIDCRedirectURI,
		},
		&cli.BoolFlag{
			Name:        "webui-oidc-allow-http",
			Usage:       "allow a plain http --webui-oidc-issuer, for test providers only; the IAM service needs --oidc-allow-insecure-transport to accept the same issuer",
			EnvVars:     []string{"VGW_WEBUI_OIDC_ALLOW_HTTP"},
			Destination: &webuiOIDCAllowHTTP,
		},
		&cli.StringSliceFlag{
			Name:    "website",
			Usage:   "enable static website hosting endpoint on the specified listen address (e.g. ':8080'; same forms as --port; can be specified multiple times; requires --website-domain)",
			EnvVars: []string{"VGW_WEBSITE_PORT"},
		},
		&cli.StringFlag{
			Name:        "website-domain",
			Usage:       "base domain for website virtual-host routing (e.g. 'example.com'); host 'blog.example.com' serves bucket 'blog', host 'example.com' serves bucket 'example.com'; when omitted the full hostname is used as the bucket name (catch-all mode, buckets named as FQDNs)",
			EnvVars:     []string{"VGW_WEBSITE_DOMAIN"},
			Destination: &websiteDomain,
		},
		&cli.StringFlag{
			Name:        "website-cert",
			Usage:       "TLS cert file for website endpoint (defaults to --cert value when website is enabled)",
			EnvVars:     []string{"VGW_WEBSITE_CERT"},
			Destination: &websiteCertFile,
		},
		&cli.StringFlag{
			Name:        "website-key",
			Usage:       "TLS key file for website endpoint (defaults to --key value when website is enabled)",
			EnvVars:     []string{"VGW_WEBSITE_KEY"},
			Destination: &websiteKeyFile,
		},
		&cli.BoolFlag{
			Name:        "website-no-tls",
			Usage:       "disable TLS for website endpoint even if TLS is configured for the gateway",
			EnvVars:     []string{"VGW_WEBSITE_NO_TLS"},
			Destination: &websiteNoTLS,
		},
		&cli.StringFlag{
			Name:        "access",
			Usage:       "root user access key",
			EnvVars:     []string{"ROOT_ACCESS_KEY_ID", "ROOT_ACCESS_KEY"},
			Aliases:     []string{"a"},
			Destination: &gwcli.RootUserAccess,
		},
		&cli.StringFlag{
			Name:        "secret",
			Usage:       "root user secret access key",
			EnvVars:     []string{"ROOT_SECRET_ACCESS_KEY", "ROOT_SECRET_KEY"},
			Aliases:     []string{"s"},
			Destination: &gwcli.RootUserSecret,
		},
		&cli.StringFlag{
			Name:        "region",
			Usage:       "s3 region string",
			EnvVars:     []string{"VGW_REGION"},
			Value:       "us-east-1",
			Destination: &region,
			Aliases:     []string{"r"},
		},
		&cli.BoolFlag{
			Name:        "allow-any-region",
			Usage:       "accept requests signed for any region, not only the gateway region",
			EnvVars:     []string{"VGW_ALLOW_ANY_REGION"},
			Destination: &allowAnyRegion,
		},
		&cli.IntFlag{
			Name:        "max-connections",
			Usage:       "maximum number of concurrent connections s3 api server may serve",
			EnvVars:     []string{"VGW_MAX_CONNECTIONS"},
			Value:       250000,
			Destination: &maxConnections,
			Aliases:     []string{"mc"},
		},
		&cli.IntFlag{
			Name:        "max-requests",
			Usage:       "maximum number of in-flight requests s3 api server may serve",
			EnvVars:     []string{"VGW_MAX_REQUESTS"},
			Value:       100000,
			Destination: &maxRequests,
			Aliases:     []string{"mr"},
		},
		&cli.IntFlag{
			Name:        "tls-body-buffer-size",
			Usage:       "size in bytes of the buffer an object download over TLS is copied through, which is the size of each backend read and TLS write; each download in progress over TLS holds one; plain HTTP does not use it (<=0 uses the default 1MiB)",
			EnvVars:     []string{"VGW_TLS_BODY_BUFFER_SIZE"},
			Value:       utils.DefaultTLSBodyBufferSize,
			Destination: &tlsBodyBufferSize,
		},
		&cli.StringFlag{
			Name:        "ingress-bandwidth-limit",
			Usage:       "maximum aggregate rate for this gateway instance to read from clients, e.g. 500MiB, 1GB, 10Gbit (non-zero range 64KiB/s to 1TiB/s; units required; B is bytes, bit is bits; lowercase b is ambiguous); excess traffic is delayed, not rejected; 0 for unlimited",
			EnvVars:     []string{"VGW_INGRESS_BANDWIDTH_LIMIT"},
			Destination: &ingressBWLimit,
		},
		&cli.StringFlag{
			Name:        "ingress-bandwidth-burst",
			Usage:       "maximum bytes transferred back-to-back after an idle period, e.g. 1MiB; range 32KiB to 2GiB-1; defaults to 10ms of traffic, between 64KiB and 1MiB",
			EnvVars:     []string{"VGW_INGRESS_BANDWIDTH_BURST"},
			Destination: &ingressBWBurst,
		},
		&cli.StringFlag{
			Name:        "egress-bandwidth-limit",
			Usage:       "maximum aggregate rate for this gateway instance to write to clients, e.g. 500MiB, 1GB, 10Gbit (non-zero range 64KiB/s to 1TiB/s; units required; B is bytes, bit is bits; lowercase b is ambiguous); excess traffic is delayed, not rejected; 0 for unlimited",
			EnvVars:     []string{"VGW_EGRESS_BANDWIDTH_LIMIT"},
			Destination: &egressBWLimit,
		},
		&cli.StringFlag{
			Name:        "egress-bandwidth-burst",
			Usage:       "maximum bytes transferred back-to-back after an idle period, e.g. 1MiB; range 32KiB to 2GiB-1; defaults to 10ms of traffic, between 64KiB and 1MiB",
			EnvVars:     []string{"VGW_EGRESS_BANDWIDTH_BURST"},
			Destination: &egressBWBurst,
		},
		&cli.StringFlag{
			Name:        "cors-allow-origin",
			Usage:       "default CORS Access-Control-Allow-Origin value (applied when no bucket CORS configuration exists, for admin APIs, and for the standalone IAM API); required on the 'iam' command before a browser-based WebUI on another origin can reach it",
			EnvVars:     []string{"VGW_CORS_ALLOW_ORIGIN"},
			Destination: &corsAllowOrigin,
		},
		&cli.StringFlag{
			Name:        "cert",
			Usage:       "TLS cert file",
			EnvVars:     []string{"VGW_CERT"},
			Destination: &certFile,
		},
		&cli.StringFlag{
			Name:        "key",
			Usage:       "TLS key file",
			EnvVars:     []string{"VGW_KEY"},
			Destination: &keyFile,
		},
		&cli.StringFlag{
			Name:        "tls-min-version",
			Usage:       "minimum TLS protocol version accepted by every HTTPS listener (S3, admin, WebUI, website, and the iam command's listeners): 1.2 or 1.3 (default 1.2)",
			EnvVars:     []string{"VGW_TLS_MIN_VERSION"},
			Destination: &tlsMinVersion,
		},
		&cli.StringSliceFlag{
			Name: "tls-groups",
			Usage: "restrict the TLS key exchange groups every HTTPS listener accepts; clients offering none of them are refused (comma-separated or repeated; order is ignored). Supported: " +
				strings.Join(netutil.TLSGroupNames(), ", ") + "; ML-KEM groups require TLS 1.3. Unset uses Go's defaults (normally all listed groups except MLKEM1024)",
			EnvVars: []string{"VGW_TLS_GROUPS"},
		},
		&cli.StringSliceFlag{
			Name:    "admin-port",
			Usage:   "gateway admin server listen address: <ip>:<port>, :<port>, /path/to/socket for file-backed UNIX sockets, or @name for Linux abstract namespace sockets (can be specified multiple times for listening on multiple addresses)",
			EnvVars: []string{"VGW_ADMIN_PORT"},
			Aliases: []string{"ap"},
		},
		&cli.IntFlag{
			Name:        "admin-max-connections",
			Usage:       "maximum number of concurrent connections s3 admin server may handle",
			EnvVars:     []string{"VGW_ADMIN_MAX_CONNECTIONS"},
			Value:       250000,
			Destination: &adminMaxConnections,
			Aliases:     []string{"amc"},
		},
		&cli.IntFlag{
			Name:        "admin-max-requests",
			Usage:       "maximum number of in-flight requests s3 admin server may handle",
			EnvVars:     []string{"VGW_ADMIN_MAX_REQUESTS"},
			Value:       100000,
			Destination: &adminMaxRequests,
			Aliases:     []string{"amr"},
		},
		&cli.StringFlag{
			Name:        "admin-cert",
			Usage:       "TLS cert file for admin server",
			EnvVars:     []string{"VGW_ADMIN_CERT"},
			Destination: &admCertFile,
		},
		&cli.StringFlag{
			Name:        "admin-cert-key",
			Usage:       "TLS key file for admin server",
			EnvVars:     []string{"VGW_ADMIN_CERT_KEY"},
			Destination: &admKeyFile,
		},
		&cli.StringFlag{
			Name:        "admin-path-prefix",
			Usage:       "mount the admin API under a path prefix (e.g. '/admin'), on --admin-port or, when that is unset, on the S3 port; must be '/' followed by a single segment of letters, digits, '-', '.', '_' or '~'",
			EnvVars:     []string{"VGW_ADMIN_PATH_PREFIX"},
			Destination: &adminPathPrefix,
		},
		&cli.StringFlag{
			Name: "log-level",
			Usage: `debug logger verbosity: "silent" (default, no debug output), ` +
				`"debug" (full request/response logging with secrets and tokens masked), or ` +
				`"unsafe" (full logging with NO masking -- prints access keys, secrets, session ` +
				`tokens, and signatures in the clear; only use for local troubleshooting, never in production)`,
			Value:       "silent",
			EnvVars:     []string{"VGW_LOG_LEVEL"},
			Destination: &logLevel,
		},
		&cli.BoolFlag{
			Name:        "debug",
			Usage:       "enable debug output (deprecated: use --log-level=debug for finer-grained control)",
			Value:       false,
			EnvVars:     []string{"VGW_DEBUG"},
			Destination: &debug,
		},
		&cli.StringFlag{
			Name:        "pprof",
			Usage:       "enable pprof debug on specified port",
			EnvVars:     []string{"VGW_PPROF"},
			Destination: &pprof,
		},
		&cli.BoolFlag{
			Name:        "keep-alive",
			Usage:       "enable keep-alive connections",
			EnvVars:     []string{"VGW_KEEP_ALIVE"},
			Destination: &keepAlive,
		},
		&cli.BoolFlag{
			Name:        "quiet",
			Usage:       "silence stdout request logging output",
			EnvVars:     []string{"VGW_QUIET"},
			Destination: &quiet,
			Aliases:     []string{"q"},
		},
		&cli.StringFlag{
			Name:        "virtual-domain",
			Usage:       "enables the virtual host style bucket addressing with the specified arg as the base domain",
			EnvVars:     []string{"VGW_VIRTUAL_DOMAIN"},
			Destination: &virtualDomain,
			Aliases:     []string{"vd"},
		},
		&cli.BoolFlag{
			Name:        "disable-acl",
			Usage:       "disables gateway ACLs, by ignoring all ACL headers",
			EnvVars:     []string{"VGW_DISABLE_ACL"},
			Destination: &disableACLs,
			Aliases:     []string{"noacl"},
		},
		&cli.StringFlag{
			Name: "list-buckets-scope",
			Usage: "which buckets ListBuckets returns to non-admin users of an IAM backend without identity policies (internal, LDAP, Vault, IPA, S3): " +
				"owned (their own buckets, as in AWS), " +
				"accessible (also buckets whose ACL or bucket policy grants them s3:ListBucket on at least part of the bucket, ignoring public grants; reads the policy of each bucket they don't own on every listing), " +
				"or all (every bucket). Only owned is allowed with the standalone IAM service",
			EnvVars:     []string{"VGW_LIST_BUCKETS_SCOPE"},
			Value:       string(auth.ListBucketsScopeOwned),
			Destination: &listBucketsScope,
		},
		&cli.BoolFlag{
			Name:        "disable-sse-c-tls-enforcement",
			Usage:       "allow SSE-C requests over plaintext HTTP",
			EnvVars:     []string{"VGW_DISABLE_SSE_C_TLS_ENFORCEMENT"},
			Destination: &disableSSECTLS,
		},
		&cli.StringFlag{
			Name:        "access-log",
			Usage:       "enable server access logging to specified file, stdout, stderr, or - for stdout",
			EnvVars:     []string{"LOGFILE", "VGW_ACCESS_LOG"},
			Destination: &accessLog,
		},
		&cli.StringFlag{
			Name:        "admin-access-log",
			Usage:       "enable admin server access logging to specified file, stdout, stderr, or - for stdout",
			EnvVars:     []string{"LOGFILE", "VGW_ADMIN_ACCESS_LOG"},
			Destination: &adminLogFile,
		},
		&cli.StringFlag{
			Name:        "client-ip-header",
			Usage:       `header to take the client IP for logs from: "X-Forwarded-For" or "X-Real-Ip"; disabled by default; requires --trusted-proxies`,
			EnvVars:     []string{"VGW_CLIENT_IP_HEADER"},
			Destination: &clientIPHeader,
		},
		&cli.StringFlag{
			Name:        "trusted-proxies",
			Usage:       `comma-separated IP addresses and CIDR prefixes of the proxies in front of the gateway, or "unix" to trust a peer connected over a unix socket; the client IP header is only honoured from these peers, and is required when --client-ip-header is set`,
			EnvVars:     []string{"VGW_TRUSTED_PROXIES"},
			Destination: &trustedProxies,
		},
		&cli.StringFlag{
			Name:        "log-webhook-url",
			Usage:       "webhook url to send the audit logs",
			EnvVars:     []string{"WEBHOOK", "VGW_LOG_WEBHOOK_URL"},
			Destination: &logWebhookURL,
		},
		&cli.StringFlag{
			Name:        "event-kafka-url",
			Usage:       "kafka server url to send the bucket notifications.",
			EnvVars:     []string{"VGW_EVENT_KAFKA_URL"},
			Destination: &kafkaURL,
			Aliases:     []string{"eku"},
		},
		&cli.StringFlag{
			Name:        "event-kafka-topic",
			Usage:       "kafka server pub-sub topic to send the bucket notifications to",
			EnvVars:     []string{"VGW_EVENT_KAFKA_TOPIC"},
			Destination: &kafkaTopic,
			Aliases:     []string{"ekt"},
		},
		&cli.StringFlag{
			Name:        "event-kafka-key",
			Usage:       "kafka server put-sub topic key to send the bucket notifications to",
			EnvVars:     []string{"VGW_EVENT_KAFKA_KEY"},
			Destination: &kafkaKey,
			Aliases:     []string{"ekk"},
		},
		&cli.StringFlag{
			Name:        "event-nats-url",
			Usage:       "nats server url to send the bucket notifications",
			EnvVars:     []string{"VGW_EVENT_NATS_URL"},
			Destination: &natsURL,
			Aliases:     []string{"enu"},
		},
		&cli.StringFlag{
			Name:        "event-nats-topic",
			Usage:       "nats server pub-sub topic to send the bucket notifications to",
			EnvVars:     []string{"VGW_EVENT_NATS_TOPIC"},
			Destination: &natsTopic,
			Aliases:     []string{"ent"},
		},
		&cli.StringFlag{
			Name:        "event-rabbitmq-url",
			Usage:       "rabbitmq server url to send the bucket notifications (amqp or amqps scheme)",
			EnvVars:     []string{"VGW_EVENT_RABBITMQ_URL"},
			Destination: &rabbitmqURL,
			Aliases:     []string{"eru"},
		},
		&cli.StringFlag{
			Name:        "event-rabbitmq-exchange",
			Usage:       "rabbitmq exchange to publish bucket notifications to (blank for default)",
			EnvVars:     []string{"VGW_EVENT_RABBITMQ_EXCHANGE"},
			Destination: &rabbitmqExchange,
			Aliases:     []string{"ere"},
		},
		&cli.StringFlag{
			Name:        "event-rabbitmq-routing-key",
			Usage:       "rabbitmq routing key when publishing bucket notifications (defaults to bucket name when blank)",
			EnvVars:     []string{"VGW_EVENT_RABBITMQ_ROUTING_KEY"},
			Destination: &rabbitmqRoutingKey,
			Aliases:     []string{"errk"},
		},
		&cli.StringFlag{
			Name:        "event-webhook-url",
			Usage:       "webhook url to send bucket notifications",
			EnvVars:     []string{"VGW_EVENT_WEBHOOK_URL"},
			Destination: &eventWebhookURL,
			Aliases:     []string{"ewu"},
		},
		&cli.StringFlag{
			Name:        "event-filter",
			Usage:       "bucket event notifications filters configuration file path",
			EnvVars:     []string{"VGW_EVENT_FILTER"},
			Destination: &eventConfigFilePath,
			Aliases:     []string{"ef"},
		},
		&cli.StringFlag{
			Name:        "iam-dir",
			Usage:       "if defined, run internal iam service within this directory",
			EnvVars:     []string{"VGW_IAM_DIR"},
			Destination: &iamDir,
		},
		&cli.StringFlag{
			Name:        "iam-encryption-keys",
			Usage:       "encrypt the internal iam accounts file (users.json in --iam-dir, and its backup) with the keys in this file: one key per line, 32 random bytes in base64 ('openssl rand -base64 32'), '#' starts a comment line. The first key encrypts and every key decrypts, so a key is replaced by putting the new one first with the old one below it, reloading with SIGHUP or restarting, which encrypts the files with the new key, and then removing the old one. Keep the file on other storage than --iam-dir, and keep a copy: the accounts cannot be read without it. Only supported with --iam-dir; the gateway refuses to start with it and any other iam service. An accounts file that is not encrypted yet is refused as well, see --iam-encryption-migrate",
			EnvVars:     []string{"VGW_IAM_ENCRYPTION_KEYS"},
			Destination: &iamEncryptionKeys,
		},
		&cli.BoolFlag{
			Name:        "iam-encryption-migrate",
			Usage:       "encrypt an internal iam accounts file that is not encrypted yet when the gateway starts, with the first --iam-encryption-keys key, instead of refusing to start. Use it for the one start that turns encryption on for an --iam-dir that already holds accounts, and remove it afterwards: while it is set, whoever can write --iam-dir can have an accounts file of their own read at the next start (requires --iam-encryption-keys)",
			EnvVars:     []string{"VGW_IAM_ENCRYPTION_MIGRATE"},
			Destination: &iamEncryptionMigrate,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-url",
			Usage:       "ldap server url to store iam data",
			EnvVars:     []string{"VGW_IAM_LDAP_URL"},
			Destination: &ldapURL,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-bind-dn",
			Usage:       "ldap server binding dn, example: 'cn=admin,dc=example,dc=com'",
			EnvVars:     []string{"VGW_IAM_LDAP_BIND_DN"},
			Destination: &ldapBindDN,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-bind-pass",
			Usage:       "ldap server user password",
			EnvVars:     []string{"VGW_IAM_LDAP_BIND_PASS"},
			Destination: &ldapPassword,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-query-base",
			Usage:       "ldap server destination query, example: 'ou=iam,dc=example,dc=com'",
			EnvVars:     []string{"VGW_IAM_LDAP_QUERY_BASE"},
			Destination: &ldapQueryBase,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-object-classes",
			Usage:       "ldap server object classes used to store the data. provide it as comma separated string, example: 'top,person'",
			EnvVars:     []string{"VGW_IAM_LDAP_OBJECT_CLASSES"},
			Destination: &ldapObjClasses,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-access-atr",
			Usage:       "ldap server user access key id attribute name",
			EnvVars:     []string{"VGW_IAM_LDAP_ACCESS_ATR"},
			Destination: &ldapAccessAtr,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-secret-atr",
			Usage:       "ldap server user secret access key attribute name",
			EnvVars:     []string{"VGW_IAM_LDAP_SECRET_ATR"},
			Destination: &ldapSecAtr,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-role-atr",
			Usage:       "ldap server user role attribute name",
			EnvVars:     []string{"VGW_IAM_LDAP_ROLE_ATR"},
			Destination: &ldapRoleAtr,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-user-id-atr",
			Usage:       "ldap server user id attribute name",
			EnvVars:     []string{"VGW_IAM_LDAP_USER_ID_ATR"},
			Destination: &ldapUserIdAtr,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-group-id-atr",
			Usage:       "ldap server user group id attribute name",
			EnvVars:     []string{"VGW_IAM_LDAP_GROUP_ID_ATR"},
			Destination: &ldapGroupIdAtr,
		},
		&cli.StringFlag{
			Name:        "iam-ldap-project-id-atr",
			Usage:       "ldap server user project id attribute name",
			EnvVars:     []string{"VGW_IAM_LDAP_PROJECT_ID_ATR"},
			Destination: &ldapProjectIdAtr,
		},
		&cli.BoolFlag{
			Name:        "iam-ldap-tls-skip-verify",
			Usage:       "disable TLS certificate verification for LDAP connections (insecure, for self-signed certificates)",
			EnvVars:     []string{"VGW_IAM_LDAP_TLS_SKIP_VERIFY"},
			Destination: &ldapTLSSkipVerify,
		},
		&cli.StringFlag{
			Name:        "iam-vault-endpoint-url",
			Usage:       "vault server url",
			EnvVars:     []string{"VGW_IAM_VAULT_ENDPOINT_URL"},
			Destination: &vaultEndpointURL,
		},
		&cli.StringFlag{
			Name:        "iam-vault-namespace",
			Usage:       "vault server namespace",
			EnvVars:     []string{"VGW_IAM_VAULT_NAMESPACE"},
			Destination: &vaultNamespace,
		},
		&cli.StringFlag{
			Name:        "iam-vault-secret-storage-path",
			Usage:       "vault server secret storage path",
			EnvVars:     []string{"VGW_IAM_VAULT_SECRET_STORAGE_PATH"},
			Destination: &vaultSecretStoragePath,
		},
		&cli.StringFlag{
			Name:        "iam-vault-secret-storage-namespace",
			Usage:       "vault server secret storage namespace",
			EnvVars:     []string{"VGW_IAM_VAULT_SECRET_STORAGE_NAMESPACE"},
			Destination: &vaultSecretStorageNamespace,
		},
		&cli.StringFlag{
			Name:        "iam-vault-auth-method",
			Usage:       "vault server auth method",
			EnvVars:     []string{"VGW_IAM_VAULT_AUTH_METHOD"},
			Destination: &vaultAuthMethod,
		},
		&cli.StringFlag{
			Name:        "iam-vault-auth-namespace",
			Usage:       "vault server auth namespace",
			EnvVars:     []string{"VGW_IAM_VAULT_AUTH_NAMESPACE"},
			Destination: &vaultAuthNamespace,
		},
		&cli.StringFlag{
			Name:        "iam-vault-mount-path",
			Usage:       "vault server mount path",
			EnvVars:     []string{"VGW_IAM_VAULT_MOUNT_PATH"},
			Destination: &vaultMountPath,
		},
		&cli.StringFlag{
			Name:        "iam-vault-root-token",
			Usage:       "vault server root token",
			EnvVars:     []string{"VGW_IAM_VAULT_ROOT_TOKEN"},
			Destination: &vaultRootToken,
		},
		&cli.StringFlag{
			Name:        "iam-vault-role-id",
			Usage:       "vault server user role id",
			EnvVars:     []string{"VGW_IAM_VAULT_ROLE_ID"},
			Destination: &vaultRoleId,
		},
		&cli.StringFlag{
			Name:        "iam-vault-role-secret",
			Usage:       "vault server user role secret",
			EnvVars:     []string{"VGW_IAM_VAULT_ROLE_SECRET"},
			Destination: &vaultRoleSecret,
		},
		&cli.StringFlag{
			Name:        "iam-vault-server_cert",
			Usage:       "vault server TLS certificate",
			EnvVars:     []string{"VGW_IAM_VAULT_SERVER_CERT"},
			Destination: &vaultServerCert,
		},
		&cli.StringFlag{
			Name:        "iam-vault-client_cert",
			Usage:       "vault client TLS certificate",
			EnvVars:     []string{"VGW_IAM_VAULT_CLIENT_CERT"},
			Destination: &vaultClientCert,
		},
		&cli.StringFlag{
			Name:        "iam-vault-client_cert_key",
			Usage:       "vault client TLS certificate key",
			EnvVars:     []string{"VGW_IAM_VAULT_CLIENT_CERT_KEY"},
			Destination: &vaultClientCertKey,
		},
		&cli.StringFlag{
			Name:        "s3-iam-access",
			Usage:       "s3 IAM access key",
			EnvVars:     []string{"VGW_S3_IAM_ACCESS_KEY"},
			Destination: &s3IamAccess,
		},
		&cli.StringFlag{
			Name:        "s3-iam-secret",
			Usage:       "s3 IAM secret key",
			EnvVars:     []string{"VGW_S3_IAM_SECRET_KEY"},
			Destination: &s3IamSecret,
		},
		&cli.StringFlag{
			Name:        "s3-iam-region",
			Usage:       "s3 IAM region",
			EnvVars:     []string{"VGW_S3_IAM_REGION"},
			Destination: &s3IamRegion,
			Value:       "us-east-1",
		},
		&cli.StringFlag{
			Name:        "s3-iam-bucket",
			Usage:       "s3 IAM bucket",
			EnvVars:     []string{"VGW_S3_IAM_BUCKET"},
			Destination: &s3IamBucket,
		},
		&cli.StringFlag{
			Name:        "s3-iam-endpoint",
			Usage:       "s3 IAM endpoint",
			EnvVars:     []string{"VGW_S3_IAM_ENDPOINT"},
			Destination: &s3IamEndpoint,
		},
		&cli.BoolFlag{
			Name:        "s3-iam-noverify",
			Usage:       "s3 IAM disable ssl verification",
			EnvVars:     []string{"VGW_S3_IAM_NO_VERIFY"},
			Destination: &s3IamSslNoVerify,
		},
		&cli.StringFlag{
			Name:        "iam-azure-account",
			Usage:       "azure IAM storage account name",
			EnvVars:     []string{"VGW_IAM_AZURE_ACCOUNT_NAME"},
			Destination: &azIamAccount,
		},
		&cli.StringFlag{
			Name:        "iam-azure-access-key",
			Usage:       "azure IAM storage account key",
			EnvVars:     []string{"VGW_IAM_AZURE_ACCESS_KEY"},
			Destination: &azIamKey,
		},
		&cli.StringFlag{
			Name:        "iam-azure-sas-token",
			Usage:       "azure IAM SAS token",
			EnvVars:     []string{"VGW_IAM_AZURE_SAS_TOKEN"},
			Destination: &azIamSASToken,
		},
		&cli.StringFlag{
			Name:        "iam-azure-url",
			Usage:       "azure IAM blob service URL, defaults to https://<account>.blob.core.windows.net/ (set it for Azurite or custom endpoints)",
			EnvVars:     []string{"VGW_IAM_AZURE_ENDPOINT"},
			Destination: &azIamURL,
		},
		&cli.StringFlag{
			Name:        "iam-azure-container",
			Usage:       "azure IAM container, enables the azure blob IAM service",
			EnvVars:     []string{"VGW_IAM_AZURE_CONTAINER"},
			Destination: &azIamContainer,
		},
		&cli.BoolFlag{
			Name:        "iam-cache-disable",
			Usage:       "disable local iam cache",
			EnvVars:     []string{"VGW_IAM_CACHE_DISABLE"},
			Destination: &iamCacheDisable,
		},
		&cli.IntFlag{
			Name:        "iam-cache-ttl",
			Usage:       "local iam cache entry ttl (seconds)",
			EnvVars:     []string{"VGW_IAM_CACHE_TTL"},
			Value:       120,
			Destination: &iamCacheTTL,
		},
		&cli.IntFlag{
			Name:        "iam-cache-prune",
			Usage:       "local iam cache cleanup interval (seconds)",
			EnvVars:     []string{"VGW_IAM_CACHE_PRUNE"},
			Value:       3600,
			Destination: &iamCachePrune,
		},
		&cli.BoolFlag{
			Name:        "iam-debug",
			Usage:       "enable IAM debug output",
			Value:       false,
			EnvVars:     []string{"VGW_IAM_DEBUG"},
			Destination: &iamDebug,
		},
		&cli.StringFlag{
			Name: "health",
			Usage: `health check endpoint path. Health endpoint will be configured on GET http method: GET <health>
					NOTICE: the path has to be specified with '/'. e.g /health`,
			EnvVars:     []string{"VGW_HEALTH"},
			Destination: &healthPath,
		},
		&cli.BoolFlag{
			Name:        "readonly",
			Usage:       "allow only read operations across all the gateway",
			EnvVars:     []string{"VGW_READ_ONLY"},
			Destination: &readonly,
		},
		&cli.BoolFlag{
			Name:        "disable-strict-bucket-names",
			Usage:       "allow relaxed bucket naming (disables strict validation checks)",
			EnvVars:     []string{"VGW_DISABLE_STRICT_BUCKET_NAMES"},
			Destination: &gwcli.DisableStrictBucketNames,
		},
		&cli.StringFlag{
			Name:        "metrics-service-name",
			Usage:       "service name tag for metrics, hostname if blank",
			EnvVars:     []string{"VGW_METRICS_SERVICE_NAME"},
			Aliases:     []string{"msn"},
			Destination: &metricsService,
		},
		&cli.StringFlag{
			Name:        "metrics-statsd-servers",
			Usage:       "StatsD server urls comma separated. e.g. 'statsd1.example.com:8125,statsd2.example.com:8125'",
			EnvVars:     []string{"VGW_METRICS_STATSD_SERVERS"},
			Aliases:     []string{"mss"},
			Destination: &statsdServers,
		},
		&cli.StringFlag{
			Name:        "metrics-dogstatsd-servers",
			Usage:       "DogStatsD server urls comma separated. e.g. '127.0.0.1:8125,dogstats.example.com:8125'",
			EnvVars:     []string{"VGW_METRICS_DOGSTATS_SERVERS"},
			Aliases:     []string{"mds"},
			Destination: &dogstatsServers,
		},
		&cli.StringFlag{
			Name:        "ipa-host",
			Usage:       "FreeIPA server url e.g. https://ipa.example.test",
			EnvVars:     []string{"VGW_IPA_HOST"},
			Destination: &ipaHost,
		},
		&cli.StringFlag{
			Name:        "ipa-vault-name",
			Usage:       "A name of the user vault containing their secret",
			EnvVars:     []string{"VGW_IPA_VAULT_NAME"},
			Destination: &ipaVaultName,
		},
		&cli.StringFlag{
			Name:        "ipa-user",
			Usage:       "Username used to connect to FreeIPA (requires permissions to read user vault contents)",
			EnvVars:     []string{"VGW_IPA_USER"},
			Destination: &ipaUser,
		},
		&cli.StringFlag{
			Name:        "ipa-password",
			Usage:       "Password of the user used to connect to FreeIPA",
			EnvVars:     []string{"VGW_IPA_PASSWORD"},
			Destination: &ipaPassword,
		},
		&cli.BoolFlag{
			Name:        "ipa-insecure",
			Usage:       "Disable verify TLS certificate of FreeIPA server",
			EnvVars:     []string{"VGW_IPA_INSECURE"},
			Destination: &ipaInsecure,
		},
		&cli.StringFlag{
			Name:        "iam-standalone-endpoint",
			Usage:       "standalone IAM service private-endpoint address: a unix socket path, or <host>:<port> when mTLS (--iam-standalone-client-cert/-key/--iam-standalone-server-ca) is also configured",
			EnvVars:     []string{"VGW_IAM_STANDALONE_ENDPOINT"},
			Destination: &standaloneIAMEndpoint,
		},
		&cli.StringFlag{
			Name:        "iam-standalone-access",
			Usage:       "access key this gateway signs its own calls to the standalone IAM service with (must be set together with --iam-standalone-secret; both default to --access/--secret root)",
			EnvVars:     []string{"VGW_IAM_STANDALONE_ACCESS"},
			Destination: &standaloneIAMAccess,
		},
		&cli.StringFlag{
			Name:        "iam-standalone-secret",
			Usage:       "secret key this gateway signs its own calls to the standalone IAM service with (must be set together with --iam-standalone-access; both default to --access/--secret root)",
			EnvVars:     []string{"VGW_IAM_STANDALONE_SECRET"},
			Destination: &standaloneIAMSecret,
		},
		&cli.StringFlag{
			Name:        "iam-standalone-client-cert",
			Usage:       "client TLS certificate this gateway presents to the standalone IAM service (required for a non-unix-socket --iam-standalone-endpoint)",
			EnvVars:     []string{"VGW_IAM_STANDALONE_CLIENT_CERT"},
			Destination: &standaloneClientCert,
		},
		&cli.StringFlag{
			Name:        "iam-standalone-client-cert-key",
			Usage:       "private key for --iam-standalone-client-cert",
			EnvVars:     []string{"VGW_IAM_STANDALONE_CLIENT_CERT_KEY"},
			Destination: &standaloneClientCertKey,
		},
		&cli.StringFlag{
			Name:        "iam-standalone-server-ca",
			Usage:       "PEM-encoded CA bundle used to verify the standalone IAM service's server certificate (required for a non-unix-socket --iam-standalone-endpoint)",
			EnvVars:     []string{"VGW_IAM_STANDALONE_SERVER_CA"},
			Destination: &standaloneServerCA,
		},
		&cli.IntFlag{
			Name:        "iam-standalone-default-uid",
			Usage:       "POSIX uid assigned to every account resolved through the standalone IAM backend (it has no per-user POSIX identity of its own)",
			EnvVars:     []string{"VGW_IAM_STANDALONE_DEFAULT_UID"},
			Destination: &standaloneDefaultUserID,
		},
		&cli.IntFlag{
			Name:        "iam-standalone-default-gid",
			Usage:       "POSIX gid assigned to every account resolved through the standalone IAM backend",
			EnvVars:     []string{"VGW_IAM_STANDALONE_DEFAULT_GID"},
			Destination: &standaloneDefaultGroupID,
		},
		&cli.IntFlag{
			Name:        "iam-standalone-default-project-id",
			Usage:       "project id assigned to every account resolved through the standalone IAM backend",
			EnvVars:     []string{"VGW_IAM_STANDALONE_DEFAULT_PROJECT_ID"},
			Destination: &standaloneDefaultProjectID,
		},
		&cli.IntFlag{
			Name:        "iam-standalone-policy-cache-ttl",
			Usage:       "how long the standalone IAM backend reuses an identity-policy decision, and so how long a policy change can take to apply (seconds, 0 disables; --iam-cache-disable also disables it)",
			EnvVars:     []string{"VGW_IAM_STANDALONE_POLICY_CACHE_TTL"},
			Value:       5,
			Destination: &standalonePolicyCacheTTL,
		},
		&cli.IntFlag{
			Name:        "mp-max-parts",
			Usage:       "maximum number of parts allowed in a multipart upload",
			EnvVars:     []string{"VGW_MP_MAX_PARTS"},
			Value:       10000,
			Destination: &mpMaxParts,
		},
		&cli.Int64Flag{
			Name:        "copy-object-threshold",
			Usage:       "maximum allowed source object size in bytes for CopyObject; objects larger than this are rejected",
			EnvVars:     []string{"VGW_COPY_OBJECT_THRESHOLD"},
			Value:       5 * 1024 * 1024 * 1024,
			Destination: &gwcli.CopyObjectThreshold,
		},
		&cli.StringFlag{
			Name:        "socket-perm",
			Usage:       "file permissions for file-backed UNIX domain sockets (octal, e.g. '0660'); ignored for TCP/IP and abstract namespace sockets",
			EnvVars:     []string{"VGW_SOCKET_PERM"},
			Destination: &socketPerm,
		},
	}
}

// parseLogLevel parses the --log-level flag value shared by the gateway and
// standalone IAM API commands. --debug is a deprecated alias for
// --log-level=debug, kept for backward compatibility.
func parseLogLevel() (debuglogger.Level, error) {
	if debug {
		fmt.Fprintf(os.Stderr, "WARNING: --debug is deprecated; use --log-level=debug for finer-grained control over debug logging\n")
		if logLevel == "silent" {
			return debuglogger.LevelDebug, nil
		}
	}
	return debuglogger.ParseLevel(logLevel)
}

func runGateway(ctx context.Context, be backend.Backend) error {
	if pprof != "" {
		// Listen on the specified address for pprof debug endpoints.
		// Point a browser to http://<host:port>/debug/pprof/
		go func() {
			log.Printf("pprof: listening on %s", pprof)
			if err := http.ListenAndServe(pprof, nil); err != nil {
				log.Printf("pprof: server exited: %v", err)
			}
		}()
	}

	if gwcli.CopyObjectThreshold < 1 {
		return fmt.Errorf("copy-object-threshold must be positive")
	}

	logLvl, err := parseLogLevel()
	if err != nil {
		return err
	}

	var bw [4]int64
	for i, f := range []struct {
		name string
		val  string
		rate bool
	}{
		{"ingress-bandwidth-limit", ingressBWLimit, true},
		{"ingress-bandwidth-burst", ingressBWBurst, false},
		{"egress-bandwidth-limit", egressBWLimit, true},
		{"egress-bandwidth-burst", egressBWBurst, false},
	} {
		if f.rate {
			bw[i], err = bwlimit.ParseRate(f.val)
		} else {
			bw[i], err = bwlimit.ParseBytes(f.val)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}

	return embedgw.RunVersityGW(ctx, be, &embedgw.Config{
		RootUserAccess:              gwcli.RootUserAccess,
		RootUserSecret:              gwcli.RootUserSecret,
		Region:                      region,
		AllowAnyRegion:              allowAnyRegion,
		Ports:                       ports,
		AdminPorts:                  admPorts,
		MaxConnections:              maxConnections,
		MaxRequests:                 maxRequests,
		TLSBodyBufferSize:           tlsBodyBufferSize,
		IngressBandwidthLimit:       bw[0],
		IngressBandwidthBurst:       bw[1],
		EgressBandwidthLimit:        bw[2],
		EgressBandwidthBurst:        bw[3],
		AdminMaxConnections:         adminMaxConnections,
		AdminMaxRequests:            adminMaxRequests,
		MultipartMaxParts:           mpMaxParts,
		CertFile:                    certFile,
		KeyFile:                     keyFile,
		AdminCertFile:               admCertFile,
		AdminKeyFile:                admKeyFile,
		AdminPathPrefix:             adminPathPrefix,
		CORSAllowOrigin:             corsAllowOrigin,
		LogLevel:                    logLvl,
		IAMDebug:                    iamDebug,
		Quiet:                       quiet,
		Readonly:                    readonly,
		KeepAlive:                   keepAlive,
		DisableACLs:                 disableACLs,
		ListBucketsScope:            listBucketsScope,
		DisableSSECTLS:              disableSSECTLS,
		DisableStrictBucketNames:    gwcli.DisableStrictBucketNames,
		VirtualDomain:               virtualDomain,
		HealthPath:                  healthPath,
		SocketPerm:                  socketPerm,
		TLSMinVersion:               tlsMinVersion,
		TLSGroups:                   tlsGroups,
		IAMDir:                      iamDir,
		IAMEncryptionKeyFile:        iamEncryptionKeys,
		IAMEncryptionMigrate:        iamEncryptionMigrate,
		LDAPServerURL:               ldapURL,
		LDAPBindDN:                  ldapBindDN,
		LDAPPassword:                ldapPassword,
		LDAPQueryBase:               ldapQueryBase,
		LDAPObjClasses:              ldapObjClasses,
		LDAPAccessAttr:              ldapAccessAtr,
		LDAPSecretAttr:              ldapSecAtr,
		LDAPRoleAttr:                ldapRoleAtr,
		LDAPUserIDAttr:              ldapUserIdAtr,
		LDAPGroupIDAttr:             ldapGroupIdAtr,
		LDAPProjectIDAttr:           ldapProjectIdAtr,
		LDAPTLSSkipVerify:           ldapTLSSkipVerify,
		VaultEndpointURL:            vaultEndpointURL,
		VaultNamespace:              vaultNamespace,
		VaultSecretStoragePath:      vaultSecretStoragePath,
		VaultSecretStorageNamespace: vaultSecretStorageNamespace,
		VaultAuthMethod:             vaultAuthMethod,
		VaultAuthNamespace:          vaultAuthNamespace,
		VaultMountPath:              vaultMountPath,
		VaultRootToken:              vaultRootToken,
		VaultRoleID:                 vaultRoleId,
		VaultRoleSecret:             vaultRoleSecret,
		VaultServerCert:             vaultServerCert,
		VaultClientCert:             vaultClientCert,
		VaultClientCertKey:          vaultClientCertKey,
		S3IAMAccess:                 s3IamAccess,
		S3IAMSecret:                 s3IamSecret,
		S3IAMRegion:                 s3IamRegion,
		S3IAMBucket:                 s3IamBucket,
		S3IAMEndpoint:               s3IamEndpoint,
		S3IAMDisableSSLVerify:       s3IamSslNoVerify,
		AzureIAMAccount:             azIamAccount,
		AzureIAMKey:                 azIamKey,
		AzureIAMSASToken:            azIamSASToken,
		AzureIAMURL:                 azIamURL,
		AzureIAMContainer:           azIamContainer,
		IAMCacheDisable:             iamCacheDisable,
		IAMCacheTTL:                 iamCacheTTL,
		IAMCachePrune:               iamCachePrune,
		IpaHost:                     ipaHost,
		IpaVaultName:                ipaVaultName,
		IpaUser:                     ipaUser,
		IpaPassword:                 ipaPassword,
		IpaInsecure:                 ipaInsecure,
		StandaloneIAMEndpoint:       standaloneIAMEndpoint,
		StandaloneIAMAccess:         standaloneIAMAccess,
		StandaloneIAMSecret:         standaloneIAMSecret,
		StandaloneClientCert:        standaloneClientCert,
		StandaloneClientCertKey:     standaloneClientCertKey,
		StandaloneServerCA:          standaloneServerCA,
		StandaloneDefaultUserID:     standaloneDefaultUserID,
		StandaloneDefaultGroupID:    standaloneDefaultGroupID,
		StandaloneDefaultProjectID:  standaloneDefaultProjectID,
		StandalonePolicyCacheTTL:    standalonePolicyCacheTTL,
		AccessLog:                   accessLog,
		LogWebhookURL:               logWebhookURL,
		AdminLogFile:                adminLogFile,
		ClientIPHeader:              clientIPHeader,
		TrustedProxies:              trustedProxies,
		MetricsService:              metricsService,
		StatsdServers:               statsdServers,
		DogstatsServers:             dogstatsServers,
		KafkaURL:                    kafkaURL,
		KafkaTopic:                  kafkaTopic,
		KafkaKey:                    kafkaKey,
		NatsURL:                     natsURL,
		NatsTopic:                   natsTopic,
		RabbitmqURL:                 rabbitmqURL,
		RabbitmqExchange:            rabbitmqExchange,
		RabbitmqRoutingKey:          rabbitmqRoutingKey,
		EventWebhookURL:             eventWebhookURL,
		EventConfigFilePath:         eventConfigFilePath,
		WebuiPorts:                  webuiPorts,
		WebuiCertFile:               webuiCertFile,
		WebuiKeyFile:                webuiKeyFile,
		WebuiNoTLS:                  webuiNoTLS,
		WebuiGateways:               webuiGateways,
		WebuiAdminGateways:          webuiAdminGateways,
		WebuiIAMGateways:            webuiIAMGateways,
		WebuiPathPrefix:             webuiPathPrefix,
		WebuiS3Prefix:               webuiS3Prefix,
		WebuiOIDC:                   webuiOIDCConfig(),
		WebsitePorts:                websitePorts,
		WebsiteDomain:               websiteDomain,
		WebsiteCertFile:             websiteCertFile,
		WebsiteKeyFile:              websiteKeyFile,
		WebsiteNoTLS:                websiteNoTLS,
		SigHup:                      gwcli.SigHup,
		Version:                     Version,
		Build:                       Build,
		BuildTime:                   BuildTime,
	})
}

// webuiOIDCConfig collects the --webui-oidc-* flags, shared by the WebUI the
// gateway hosts and the one the iam command hosts.
func webuiOIDCConfig() webui.OIDCConfig {
	return webui.OIDCConfig{
		Issuer:          webuiOIDCIssuer,
		ClientID:        webuiOIDCClientID,
		RoleArn:         webuiOIDCRoleArn,
		RoleClaim:       webuiOIDCRoleClaim,
		Scopes:          webuiOIDCScopes,
		Label:           webuiOIDCLabel,
		SessionDuration: webuiOIDCSessionDuration,
		RedirectURI:     webuiOIDCRedirectURI,
		AllowHTTP:       webuiOIDCAllowHTTP,
	}
}
