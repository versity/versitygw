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

package s3log_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/s3api/controllers"
	"github.com/versity/versitygw/s3api/middlewares"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3log"
)

const awsCLIUserAgent = "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0 exe/x86_64"

// logField matches one field of an access log line in the AWS S3 format:
// a [time], a "quoted string" or a word.
var logField = regexp.MustCompile(`\[[^\]]*\]|"[^"]*"|[^ ]+`)

type logRequest struct {
	target  string // the request target, as sent
	headers map[string]string
	limited bool  // refused by the rate limiter
	err     error // the error of the request handler
}

// logOne serves one request, logs it and returns the fields of its log line.
func logOne(t *testing.T, initLogger func(string) (s3log.AuditLogger, error), lr logRequest) []string {
	t.Helper()

	logfile := filepath.Join(t.TempDir(), "access.log")
	logger, err := initLogger(logfile)
	require.NoError(t, err)
	defer logger.Shutdown()

	serveOne(t, logger, lr)

	content, err := os.ReadFile(logfile)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	require.Len(t, lines, 2, "one start line and one request line: %q", lines)
	return logField.FindAllString(lines[1], -1)
}

func serveOne(t *testing.T, logger s3log.AuditLogger, lr logRequest) {
	t.Helper()

	maxRequests := 1
	if lr.limited {
		maxRequests = 0
	}
	app := fiber.NewWithCustomCtx(httpctx.NewCtx)
	app.Use("*", middlewares.RateLimiter(maxRequests, nil, logger))
	app.Use("*", controllers.WrapMiddleware(middlewares.DecodeURL, logger, nil))
	app.Use("*", func(ctx fiber.Ctx) error {
		utils.ContextKeyRegion.Set(ctx, "us-east-1")
		logger.Log(ctx, lr.err, nil, s3log.LogMeta{Action: "s3_GetObject", HttpStatus: http.StatusOK})
		return nil
	})

	// httptest.NewRequest refuses a target with a malformed escape
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.Opaque = lr.target
	for name, value := range lr.headers {
		req.Header.Set(name, value)
	}
	resp, err := app.Test(req)
	require.NoError(t, err)
	resp.Body.Close()
}

// TestFileLoggerAWSFormat verifies that the access log has the fields of
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html,
// whatever the request has in them.
func TestFileLoggerAWSFormat(t *testing.T) {
	for _, tt := range []struct {
		name string
		req  logRequest
		want map[int]string // field index -> value
	}{
		{
			name: "aws-cli request",
			req: logRequest{
				target: "/bucket/photos/puppy.jpg?x-foo=bar",
				headers: map[string]string{
					"User-Agent": awsCLIUserAgent,
					"Referer":    "http://www.example.com/webservices",
				},
			},
			want: map[int]string{
				1:  "bucket",
				7:  "photos/puppy.jpg",
				8:  `"GET /bucket/photos/puppy.jpg?x-foo=bar HTTP/1.1"`,
				9:  "200",
				10: "-",
				15: `"http://www.example.com/webservices"`,
				16: `"` + awsCLIUserAgent + `"`,
				17: "-",
			},
		},
		{
			name: "no headers",
			req:  logRequest{target: "/bucket"},
			want: map[int]string{
				7:  "-",
				8:  `"GET /bucket HTTP/1.1"`,
				15: `"-"`,
				16: `"-"`,
			},
		},
		{
			name: "space and line break in key and version id",
			req: logRequest{
				target: "/bucket/my%20photos/a%0Ab.jpg?versionId=a%20b",
			},
			want: map[int]string{
				7:  "my%20photos/a%0Ab.jpg",
				8:  `"GET /bucket/my%20photos/a%0Ab.jpg?versionId=a%20b HTTP/1.1"`,
				17: "a%20b",
				24: "arn:aws:s3:::/bucket/my%20photos/a%0Ab.jpg",
			},
		},
		{
			name: "percent sign in key",
			req:  logRequest{target: "/bucket/100%2525.jpg"},
			want: map[int]string{
				7:  "100%2525.jpg",
				24: "arn:aws:s3:::/bucket/100%2525.jpg",
			},
		},
		// the path of these requests is not decoded
		{
			name: "refused by the rate limiter",
			req:  logRequest{target: "/bucket/my%20photos/a.jpg", limited: true},
			want: map[int]string{
				7:  "my%20photos/a.jpg",
				9:  "503",
				10: "SlowDown",
				24: "arn:aws:s3:::/bucket/my%20photos/a.jpg",
			},
		},
		{
			name: "malformed escape",
			req:  logRequest{target: "/bucket/my%20photos/a%2"},
			want: map[int]string{
				7:  "my%20photos/a%2",
				9:  "400",
				10: "InvalidURI",
				24: "arn:aws:s3:::/bucket/my%20photos/a%2",
			},
		},
		{
			name: "path climbing above the root",
			req:  logRequest{target: "/bucket/%2e%2e/%2e%2e/bucket/my%20photos"},
			want: map[int]string{
				7:  "my%20photos",
				9:  "400",
				10: "InvalidURI",
				24: "arn:aws:s3:::/bucket/my%20photos",
			},
		},
		{
			name: "S3 error",
			req: logRequest{
				target: "/bucket/key",
				err:    s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			want: map[int]string{9: "404", 10: "NoSuchBucket"},
		},
		{
			name: "internal error",
			req: logRequest{
				target: "/bucket/key",
				err:    errors.New("open bucket/key: input/output error"),
			},
			want: map[int]string{9: "500", 10: "InternalError"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fields := logOne(t, s3log.InitFileLogger, tt.req)
			require.Len(t, fields, 26, "fields: %q", fields)

			_, err := time.Parse("[02/Jan/2006:15:04:05 -0700]", fields[2])
			assert.NoError(t, err)
			for i, want := range tt.want {
				assert.Equal(t, want, fields[i], "field %v", i)
			}
		})
	}
}

// TestAdminFileLoggerFormat verifies that a request takes one line with a
// fixed number of fields in the admin log too.
func TestAdminFileLoggerFormat(t *testing.T) {
	for _, tt := range []struct {
		name     string
		err      error
		wantCode string
	}{
		{name: "success", wantCode: "-"},
		{name: "S3 error", err: s3err.GetAPIError(s3err.ErrAccessDenied), wantCode: "AccessDenied"},
		{name: "internal error", err: errors.New("open users.json: input/output error"), wantCode: "InternalError"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fields := logOne(t, s3log.InitAdminFileLogger, logRequest{
				target:  "/list-users?x=y",
				headers: map[string]string{"User-Agent": awsCLIUserAgent},
				err:     tt.err,
			})
			require.Len(t, fields, 18, "fields: %q", fields)

			_, err := time.Parse("[02/Jan/2006:15:04:05 -0700]", fields[0])
			assert.NoError(t, err)
			assert.Equal(t, `"GET /list-users?x=y HTTP/1.1"`, fields[5])
			assert.Equal(t, tt.wantCode, fields[7])
			assert.Equal(t, `"-"`, fields[11])
			assert.Equal(t, `"`+awsCLIUserAgent+`"`, fields[12])
		})
	}
}

// TestWebhookLogger verifies that the webhook gets the same request line and
// error code as the log file.
func TestWebhookLogger(t *testing.T) {
	for _, tt := range []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{name: "success", wantStatus: 200},
		{name: "S3 error", err: s3err.GetAPIError(s3err.ErrNoSuchBucket), wantStatus: 404, wantCode: "NoSuchBucket"},
		{name: "internal error", err: errors.New("open bucket/key: input/output error"), wantStatus: 500, wantCode: "InternalError"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := make(chan s3log.LogFields, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				var lf s3log.LogFields
				if json.NewDecoder(r.Body).Decode(&lf) == nil {
					logs <- lf
				}
			}))
			defer srv.Close()

			logger, err := s3log.InitWebhookLogger(srv.URL)
			require.NoError(t, err)
			serveOne(t, logger, logRequest{
				target:  "/bucket/my%20photos/a.jpg?x-foo=bar",
				headers: map[string]string{"User-Agent": awsCLIUserAgent},
				err:     tt.err,
			})

			select {
			case lf := <-logs:
				assert.Equal(t, "GET /bucket/my%20photos/a.jpg?x-foo=bar HTTP/1.1", lf.RequestURI)
				assert.Equal(t, "my photos/a.jpg", lf.Key)
				assert.Equal(t, awsCLIUserAgent, lf.UserAgent)
				assert.Equal(t, tt.wantStatus, lf.HttpStatus)
				assert.Equal(t, tt.wantCode, lf.ErrorCode)
			case <-time.After(5 * time.Second):
				t.Fatal("the webhook got no log")
			}
		})
	}
}
