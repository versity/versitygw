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
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// hostStyleBackend serves any existing bucket, answering GetObject with the
// bucket and key it was asked for, so a test sees which object was served.
type hostStyleBackend struct {
	backend.BackendUnsupported
}

func (hostStyleBackend) GetBucketAcl(context.Context, *s3.GetBucketAclInput) ([]byte, error) {
	return []byte("{}"), nil
}

func (hostStyleBackend) GetObject(_ context.Context, input *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
	body := *input.Bucket + "/" + *input.Key
	return &s3.GetObjectOutput{
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: aws.Int64(int64(len(body))),
	}, nil
}

// uploadBackend serves uploads to any bucket without object lock, recording
// the body each one reads.
type uploadBackend struct {
	hostStyleBackend
	received *[]byte
}

func (uploadBackend) GetObjectLockConfiguration(context.Context, string) ([]byte, error) {
	return nil, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)
}

func (uploadBackend) ValidateUploadID(string) error { return nil }

func (b uploadBackend) PutObject(_ context.Context, input s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	var err error
	*b.received, err = io.ReadAll(input.Body)
	return s3response.PutObjectOutput{}, err
}

func (b uploadBackend) UploadPart(_ context.Context, input *s3.UploadPartInput) (*s3.UploadPartOutput, error) {
	var err error
	*b.received, err = io.ReadAll(input.Body)
	return &s3.UploadPartOutput{}, err
}

// The debug logger must leave a virtual-hosted-style upload's body to the
// handler, as it does a path-style one's, and log the URL the client sent.
func TestHostStyleUploadWithDebugLogger(t *testing.T) {
	const (
		domain = "s3.example.test"
		region = "us-east-1"
		body   = "hello\n"
	)
	debuglogger.SetLevel(debuglogger.LevelDebug)
	defer debuglogger.SetLevel(debuglogger.LevelSilent)

	var received []byte
	root := testAdminRoot
	srv, err := New(uploadBackend{received: &received}, root, region,
		auth.NewIAMServiceSingle(auth.Account{Access: root.Access, Secret: root.Secret}),
		nil, nil, nil, nil,
		WithConcurrencyLimiter(10, 10),
		WithQuiet(),
		WithHostStyle(domain),
	)
	if err != nil {
		t.Fatalf("new s3 server: %v", err)
	}

	sum := sha256.Sum256([]byte(body))
	payloadHash := hex.EncodeToString(sum[:])
	creds := aws.Credentials{AccessKeyID: root.Access, SecretAccessKey: root.Secret}

	tests := []struct {
		name   string
		target string
	}{
		{
			name:   "path-style PutObject",
			target: "http://" + domain + "/bucketa/key",
		},
		{
			name:   "virtual-hosted-style PutObject",
			target: "http://bucketa." + domain + "/key",
		},
		{
			name:   "virtual-hosted-style UploadPart",
			target: "http://bucketa." + domain + "/key?partNumber=1&uploadId=id",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			received = nil
			req, _ := http.NewRequest(http.MethodPut, tt.target, strings.NewReader(body))
			req.Header.Set("X-Amz-Content-Sha256", payloadHash)
			if err := v4.NewSigner().SignHTTP(context.Background(), creds, req, payloadHash, "s3", region, time.Now()); err != nil {
				t.Fatalf("sign request: %v", err)
			}
			var resp *http.Response
			logged := captureStdout(t, func() {
				resp, err = srv.app.Test(req)
			})
			if err != nil {
				t.Fatalf("app.Test: %v", err)
			}
			defer resp.Body.Close()
			got, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, got)
			}
			if string(received) != body {
				t.Errorf("handler read body %q, want %q", received, body)
			}
			if wantURL := "[URL]: " + tt.target + "\x1b[0m\n"; !strings.Contains(logged, wantURL) {
				t.Errorf("debug log has no %q line:\n%s", wantURL, logged)
			}
		})
	}
}

// captureStdout returns what fn writes to os.Stdout, where the debug logger
// prints.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	out := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		out <- string(b)
	}()
	stdout := os.Stdout
	os.Stdout = w
	fn()
	os.Stdout = stdout
	w.Close()
	return <-out
}

// A virtual-hosted-style gateway must route a request to the bucket of the
// very host it verifies the signature with, the way S3 does, so a signed
// request can't be pointed at another bucket than the one signed for: not by
// an absolute-form request-target ("GET http://host/path HTTP/1.1") naming
// another host than the Host header, nor by an origin-form one starting with
// another host ("//host/path"). The requests are served on a connection to
// the gateway's http server, which rejects some request-targets before any
// handler runs.
func TestHostStyleRoutesSignedHost(t *testing.T) {
	const (
		host   = "s3.example.test"
		domain = host + ":7070"
		region = "us-east-1"
	)
	root := testAdminRoot

	srv, err := New(hostStyleBackend{}, root, region,
		auth.NewIAMServiceSingle(auth.Account{Access: root.Access, Secret: root.Secret}),
		nil, nil, nil, nil,
		WithConcurrencyLimiter(10, 10),
		WithQuiet(),
		WithHostStyle(host),
	)
	if err != nil {
		t.Fatalf("new s3 server: %v", err)
	}

	creds := aws.Credentials{AccessKeyID: root.Access, SecretAccessKey: root.Secret}

	// presign GetObject bucketa/key, path-style and virtual-hosted-style
	presign := func(pathStyle bool) string {
		t.Helper()
		client := s3.New(s3.Options{
			Region:       region,
			BaseEndpoint: aws.String("http://" + domain),
			UsePathStyle: pathStyle,
			Credentials:  credentials.StaticCredentialsProvider{Value: creds},
		})
		req, err := s3.NewPresignClient(client).PresignGetObject(context.Background(),
			&s3.GetObjectInput{Bucket: aws.String("bucketa"), Key: aws.String("key")})
		if err != nil {
			t.Fatalf("presign: %v", err)
		}
		u, err := url.Parse(req.URL)
		if err != nil {
			t.Fatalf("parse presigned url: %v", err)
		}
		return u.RawQuery
	}
	pathQuery := presign(true)
	vhostQuery := presign(false)

	// header-sign a GetObject of the url u, returning the signature headers
	emptySum := sha256.Sum256(nil)
	payloadHash := hex.EncodeToString(emptySum[:])
	sign := func(u string) string {
		t.Helper()
		signed, _ := http.NewRequest(http.MethodGet, u, nil)
		signed.Header.Set("X-Amz-Content-Sha256", payloadHash)
		if err := v4.NewSigner().SignHTTP(context.Background(), creds, signed, payloadHash, "s3", region, time.Now()); err != nil {
			t.Fatalf("sign request: %v", err)
		}
		return "Authorization: " + signed.Header.Get("Authorization") + "\r\n" +
			"X-Amz-Date: " + signed.Header.Get("X-Amz-Date") + "\r\n" +
			"X-Amz-Content-Sha256: " + payloadHash + "\r\n"
	}
	// GetObject bucketa/key, path-style
	signedHeaders := sign("http://" + domain + "/bucketa/key")
	// the same, with an extra leading slash, which S3 drops from a
	// path-style path, but signs
	slashSignedHeaders := sign("http://" + domain + "//bucketa/key")

	tests := []struct {
		name       string
		target     string
		host       string
		headers    string
		wantStatus int
		// the object served, or the error code returned
		want string
	}{
		{
			name:       "path-style presigned",
			target:     "/bucketa/key?" + pathQuery,
			host:       domain,
			wantStatus: http.StatusOK,
			want:       "bucketa/key",
		},
		{
			name:       "path-style presigned, absolute-form",
			target:     "http://" + domain + "/bucketa/key?" + pathQuery,
			host:       domain,
			wantStatus: http.StatusOK,
			want:       "bucketa/key",
		},
		{
			name:       "path-style presigned, absolute-form naming another bucket's host",
			target:     "http://bucketb." + domain + "/bucketa/key?" + pathQuery,
			host:       domain,
			wantStatus: http.StatusForbidden,
			want:       "SignatureDoesNotMatch",
		},
		{
			name:       "path-style presigned, absolute-form naming another host",
			target:     "http://other.example.test/bucketa/key?" + pathQuery,
			host:       domain,
			wantStatus: http.StatusForbidden,
			want:       "SignatureDoesNotMatch",
		},
		{
			// the http server rejects a userinfo in the request-target,
			// and the bucket name taken out of the host with it isn't valid
			name:       "path-style presigned, absolute-form with another bucket's host after a userinfo",
			target:     "http://" + domain + "@bucketb." + domain + "/bucketa/key?" + pathQuery,
			host:       domain,
			wantStatus: http.StatusBadRequest,
			want:       "InvalidBucketName",
		},
		{
			name:       "path-style presigned, Host header with a userinfo",
			target:     "/bucketa/key?" + pathQuery,
			host:       "user@" + domain,
			wantStatus: http.StatusBadRequest,
			want:       "InvalidBucketName",
		},
		{
			// the http server rejects an absolute-form request-target
			// without a host
			name:       "path-style presigned, absolute-form with an empty host",
			target:     "http:///bucketa/key?" + pathQuery,
			host:       domain,
			wantStatus: http.StatusBadRequest,
			want:       "InvalidURI",
		},
		{
			name:       "path-style presigned, absolute-form of a non-http scheme",
			target:     "ftp://" + domain + "/bucketa/key?" + pathQuery,
			host:       domain,
			wantStatus: http.StatusBadRequest,
			want:       "InvalidURI",
		},
		{
			// the whole target is the path, the extra leading slash
			// dropped: its first segment, the host, is the bucket, and
			// the signature is checked for the path as it came
			name:       "path-style presigned, origin-form starting with another bucket's host",
			target:     "//bucketb." + host + "/bucketa/key?" + pathQuery,
			host:       domain,
			wantStatus: http.StatusForbidden,
			want:       "SignatureDoesNotMatch",
		},
		{
			// a bucket name has no port: S3 checks it before the
			// signature
			name:       "path-style presigned, origin-form starting with another bucket's host and port",
			target:     "//bucketb." + domain + "/bucketa/key?" + pathQuery,
			host:       domain,
			wantStatus: http.StatusBadRequest,
			want:       "InvalidBucketName",
		},
		{
			// S3 takes a raw '#' as a character of the path, but the
			// http server rejects it in a request-target
			name:       "path-style presigned, origin-form starting with another bucket's host, with a raw '#'",
			target:     "//bucketb." + domain + "/bucketa/key?" + pathQuery + "#://",
			host:       domain,
			wantStatus: http.StatusBadRequest,
			want:       "BadRequest",
		},
		{
			name:       "virtual-hosted-style presigned",
			target:     "/key?" + vhostQuery,
			host:       "bucketa." + domain,
			wantStatus: http.StatusOK,
			want:       "bucketa/key",
		},
		{
			name:       "virtual-hosted-style presigned, absolute-form",
			target:     "http://bucketa." + domain + "/key?" + vhostQuery,
			host:       "bucketa." + domain,
			wantStatus: http.StatusOK,
			want:       "bucketa/key",
		},
		{
			name:       "virtual-hosted-style presigned, absolute-form naming another bucket's host",
			target:     "http://bucketb." + domain + "/key?" + vhostQuery,
			host:       "bucketa." + domain,
			wantStatus: http.StatusForbidden,
			want:       "SignatureDoesNotMatch",
		},
		{
			name:       "header-signed",
			target:     "/bucketa/key",
			host:       domain,
			headers:    signedHeaders,
			wantStatus: http.StatusOK,
			want:       "bucketa/key",
		},
		{
			name:       "header-signed, absolute-form naming another bucket's host",
			target:     "http://bucketb." + domain + "/bucketa/key",
			host:       domain,
			headers:    signedHeaders,
			wantStatus: http.StatusForbidden,
			want:       "SignatureDoesNotMatch",
		},
		{
			name:       "header-signed, origin-form starting with another bucket's host",
			target:     "//bucketb." + host + "/bucketa/key",
			host:       domain,
			headers:    signedHeaders,
			wantStatus: http.StatusForbidden,
			want:       "SignatureDoesNotMatch",
		},
		{
			name:       "header-signed, origin-form starting with another bucket's host, with a raw '#'",
			target:     "//bucketb." + domain + "/bucketa/key#://",
			host:       domain,
			headers:    signedHeaders,
			wantStatus: http.StatusBadRequest,
			want:       "BadRequest",
		},
		{
			name:       "header-signed, path-style with an extra leading slash",
			target:     "//bucketa/key",
			host:       domain,
			headers:    slashSignedHeaders,
			wantStatus: http.StatusOK,
			want:       "bucketa/key",
		},
		{
			// the signature is checked for the path as it came
			name:       "header-signed, path-style with an extra leading slash signed without it",
			target:     "//bucketa/key",
			host:       domain,
			headers:    signedHeaders,
			wantStatus: http.StatusForbidden,
			want:       "SignatureDoesNotMatch",
		},
		{
			name:       "path-style with two extra leading slashes",
			target:     "///bucketa/key",
			host:       domain,
			headers:    slashSignedHeaders,
			wantStatus: http.StatusBadRequest,
			want:       "InvalidBucketName",
		},
		{
			name:       "path-style with only slashes",
			target:     "//",
			host:       domain,
			wantStatus: http.StatusBadRequest,
			want:       "InvalidBucketName",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := "GET " + tt.target + " HTTP/1.1\r\nHost: " + tt.host + "\r\n" + tt.headers + "Connection: close\r\n\r\n"
			status, body := serveRawRequest(t, srv.app, raw)
			if status != tt.wantStatus {
				t.Fatalf("status %d, want %d: %s", status, tt.wantStatus, body)
			}
			if tt.wantStatus == http.StatusOK {
				if body != tt.want {
					t.Fatalf("served %q, want %q", body, tt.want)
				}
				return
			}
			if !strings.Contains(body, "<Code>"+tt.want+"</Code>") {
				t.Fatalf("response %s, want error code %s", body, tt.want)
			}
		})
	}
}

// serveRawRequest serves the raw http request raw on a connection to app's
// http server, the way a client's connection is served, and returns the
// response status and body. Unlike a handler called with a request, the
// server checks the request-target before any handler runs.
func serveRawRequest(t *testing.T, app *fiber.App, raw string) (int, string) {
	t.Helper()
	// build the routes, as starting the app does
	app.Handler()

	client, conn := net.Pipe()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	served := make(chan struct{})
	go func() {
		// the error of a rejected request is in its response
		_ = app.Server().ServeConn(conn)
		close(served)
	}()

	if _, err := io.WriteString(client, raw); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	<-served
	return resp.StatusCode, string(body)
}
