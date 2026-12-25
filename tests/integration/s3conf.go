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

package integration

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/logging"
)

type S3Conf struct {
	awsID             string
	awsSecret         string
	awsRegion         string
	endpoint          string
	iamEndpoint       string
	websiteScheme     string
	websiteDomain     string
	websitePort       string
	hostStyle         bool
	checksumDisable   bool
	PartSize          int64
	Concurrency       int
	debug             bool
	versioningEnabled bool
	azureTests        bool
	windowsTests      bool
	sidecarTests      bool
	sseEnabled        bool
	sseKMSKey         string
	tlsStatus         bool
	httpClient        *http.Client
	// sessionTokenKeyFile is the session token key file of the IAM service
	// under test, set when that service issues stateless sessions; see
	// WithIAMSessionTokenKeys.
	sessionTokenKeyFile string
}

func NewS3Conf(opts ...Option) *S3Conf {
	s := &S3Conf{}

	for _, opt := range opts {
		opt(s)
	}

	customTransport := &http.Transport{
		DialContext: dialRetry,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: s.tlsStatus,
		},
	}

	customHTTPClient := &http.Client{
		Transport: customTransport,
		Timeout:   shortTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	s.httpClient = customHTTPClient

	return s
}

type Option func(*S3Conf)

func WithAccess(ak string) Option {
	return func(s *S3Conf) { s.awsID = ak }
}
func WithSecret(sk string) Option {
	return func(s *S3Conf) { s.awsSecret = sk }
}
func WithRegion(r string) Option {
	return func(s *S3Conf) { s.awsRegion = r }
}
func WithEndpoint(e string) Option {
	return func(s *S3Conf) { s.endpoint = e }
}

// WithIAMEndpoint points the IAM/STS clients at a standalone IAM service
// separate from the S3 endpoint, for the test groups that drive both
// processes at once
func WithIAMEndpoint(e string) Option {
	return func(s *S3Conf) { s.iamEndpoint = e }
}

// WithIAMSessionTokenKeys tells the tests that the IAM service under test
// issues stateless sessions (--stateless-sessions), sealed with the keys in
// the file at path, which is the file the service was given as
// --session-token-keys. It turns on the tests of stateless sessions, which
// are skipped without it, and lets them seal session tokens of their own:
// the only way to present the service with an expired session, a session
// can last no less than 15 minutes.
func WithIAMSessionTokenKeys(path string) Option {
	return func(s *S3Conf) { s.sessionTokenKeyFile = path }
}
func WithWebsiteScheme(scheme string) Option {
	return func(s *S3Conf) { s.websiteScheme = scheme }
}
func WithWebsiteDomain(d string) Option {
	return func(s *S3Conf) { s.websiteDomain = d }
}
func WithWebsitePort(p string) Option {
	return func(s *S3Conf) { s.websitePort = p }
}
func WithDisableChecksum() Option {
	return func(s *S3Conf) { s.checksumDisable = true }
}
func WithHostStyle() Option {
	return func(s *S3Conf) { s.hostStyle = true }
}
func WithPartSize(p int64) Option {
	return func(s *S3Conf) { s.PartSize = p }
}
func WithConcurrency(c int) Option {
	return func(s *S3Conf) { s.Concurrency = c }
}
func WithDebug() Option {
	return func(s *S3Conf) { s.debug = true }
}
func WithVersioningEnabled() Option {
	return func(s *S3Conf) { s.versioningEnabled = true }
}
func WithAzureMode() Option {
	return func(s *S3Conf) { s.azureTests = true }
}
func WithWindowsMode() Option {
	return func(s *S3Conf) { s.windowsTests = true }
}
func WithSidecarMode() Option {
	return func(s *S3Conf) { s.sidecarTests = true }
}

// WithSSEEnabled tells the tests that the gateway runs with --sse-keys, and
// with kmsKey in its --sse-kms-keys if it's not empty.
func WithSSEEnabled(kmsKey string) Option {
	return func(s *S3Conf) {
		s.sseEnabled = true
		s.sseKMSKey = kmsKey
	}
}

// sseKMSEnabled tells whether the gateway has a KMS key other than the default.
func (c *S3Conf) sseKMSEnabled() bool {
	return c.sseEnabled && c.sseKMSKey != ""
}

// sseCEnabled tells whether the gateway accepts customer keys, which it does
// only over TLS.
func (c *S3Conf) sseCEnabled() bool {
	return c.sseEnabled && c.tlsStatus
}

func WithTLSStatus(ts bool) Option {
	return func(s *S3Conf) { s.tlsStatus = ts }
}

func (c *S3Conf) getCreds() credentials.StaticCredentialsProvider {
	// TODO support token/IAM
	if c.awsSecret == "" {
		c.awsSecret = os.Getenv("AWS_SECRET_ACCESS_KEY")
	}
	if c.awsSecret == "" {
		log.Fatal("no AWS_SECRET_ACCESS_KEY found")
	}

	return credentials.NewStaticCredentialsProvider(c.awsID, c.awsSecret, "")
}

func (c *S3Conf) GetClient() *s3.Client {
	return s3.NewFromConfig(c.Config(), func(o *s3.Options) {
		if c.hostStyle {
			o.BaseEndpoint = &c.endpoint
			o.UsePathStyle = false
		}
	})
}

func (c *S3Conf) GetIAMClient() *iam.Client {
	return iam.NewFromConfig(c.iamConfig())
}

// GetSTSClient returns an SDK client for STS actions
func (c *S3Conf) GetSTSClient() *sts.Client {
	return sts.NewFromConfig(c.iamConfig())
}

// iamConfig is Config with the base endpoint pointed at the IAM service
// when one was configured separately from the S3 endpoint.
func (c *S3Conf) iamConfig() aws.Config {
	cfg := c.Config()
	if c.iamEndpoint != "" {
		cfg.BaseEndpoint = &c.iamEndpoint
	}
	return cfg
}

func (c *S3Conf) GetPresignClient() *s3.PresignClient {
	return s3.NewPresignClient(c.GetClient())
}

func (c *S3Conf) GetAnonymousClient() *s3.Client {
	cfg := c.Config()
	cfg.Credentials = aws.AnonymousCredentials{}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		if c.hostStyle {
			o.BaseEndpoint = &c.endpoint
			o.UsePathStyle = false
		}
	})
}

func (cfg *S3Conf) getUserClient(usr user) *s3.Client {
	config := *cfg
	config.awsID = usr.access
	config.awsSecret = usr.secret

	return config.GetClient()
}

// Config builds the SDK configuration from the harness's own settings and
// nothing else. It does not go through config.LoadDefaultConfig: region,
// credentials, endpoint, and HTTP client all come from S3Conf, so the host's
// shared AWS configuration has nothing to contribute, and consulting it made
// the harness fail outright under an AWS_PROFILE the host does not define --
// the SDK insists a named profile exist even when every setting it could
// supply is already given.
func (c *S3Conf) Config() aws.Config {
	cfg := aws.Config{
		Region:           c.awsRegion,
		Credentials:      c.getCreds(),
		HTTPClient:       c.httpClient,
		RetryMaxAttempts: 1,
		Logger:           logging.NewStandardLogger(os.Stderr),
	}

	if c.checksumDisable {
		cfg.APIOptions = append(cfg.APIOptions,
			v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware)
	}

	if c.debug {
		cfg.ClientLogMode = aws.LogSigning | aws.LogRetries | aws.LogRequest | aws.LogResponse | aws.LogRequestEventMessage | aws.LogResponseEventMessage
	}

	if c.endpoint != "" && c.endpoint != "aws" {
		cfg.BaseEndpoint = &c.endpoint
	}

	return cfg
}

func (c *S3Conf) UploadData(r io.Reader, bucket, object string) error {
	uploader := transfermanager.New(c.GetClient(),
		func(options *transfermanager.Options) {
			options.PartSizeBytes = c.PartSize
			options.Concurrency = c.Concurrency
		})

	upinfo := &transfermanager.UploadObjectInput{
		Body:   r,
		Bucket: &bucket,
		Key:    &object,
	}

	_, err := uploader.UploadObject(context.Background(), upinfo)
	return err
}

func (c *S3Conf) DownloadData(w io.WriterAt, bucket, object string) (int64, error) {
	downloader := transfermanager.New(c.GetClient(),
		func(options *transfermanager.Options) {
			options.PartSizeBytes = c.PartSize
			options.Concurrency = c.Concurrency
		})

	downinfo := &transfermanager.DownloadObjectInput{
		Bucket:   &bucket,
		Key:      &object,
		WriterAt: w,
	}

	out, err := downloader.DownloadObject(context.Background(), downinfo)
	if err != nil {
		return 0, err
	}

	return *out.ContentLength, nil
}

func (c *S3Conf) getAdminCommand(args ...string) []string {
	if c.tlsStatus {
		return append([]string{"admin", "--allow-insecure"}, args...)
	}

	return append([]string{"admin"}, args...)
}

// dialRetry connects to addr, and tries again if that fails. The parallel tests
// can fill the accept queue of the gateway for a moment, and Go doesn't let
// Windows repeat a dropped SYN on the loopback interface.
func dialRetry(ctx context.Context, network, addr string) (net.Conn, error) {
	const attempts = 5
	var dialer net.Dialer
	for i := 1; ; i++ {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err == nil || i == attempts {
			return conn, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(time.Duration(i) * 100 * time.Millisecond):
		}
	}
}
