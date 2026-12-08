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

package middlewares

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
)

// credentialTestIAM is a signing-key provider that refuses every credential
// with err, standing in for a standalone IAM service's verdict on it.
type credentialTestIAM struct {
	auth.IAMService
	err error
}

func (c credentialTestIAM) DeriveSigningKey(string, string, string, string, string) ([]byte, auth.Account, error) {
	return nil, auth.Account{}, c.err
}

// TestAuthMiddlewaresCredentialErrors covers how each of the three ways to
// authenticate an S3 request answers the IAM service's verdict on its
// credential. An expired session is S3's 400 ExpiredToken, echoing the
// request's token as <Token-0>, on all of them, as on AWS, and since the
// credential is resolved before the signature is checked, the signature
// these requests carry, which is never right, makes no difference.
func TestAuthMiddlewaresCredentialErrors(t *testing.T) {
	const (
		region = "us-east-1"
		access = "ASIASESSIONKEY000001"
		token  = "session-token"
	)
	root := RootUserConfig{Access: "root", Secret: "rootsecret"}
	badSignature := strings.Repeat("0", 64)

	verdicts := []struct {
		name string
		err  error
		want s3err.S3Error
	}{
		{name: "expired session", err: auth.ErrExpiredSessionToken, want: s3err.GetExpiredTokenErr(token)},
		{name: "invalid token", err: auth.ErrInvalidSessionToken, want: s3err.GetAPIError(s3err.ErrInvalidToken)},
		{name: "no such access key", err: auth.ErrNoSuchUser, want: s3err.GetInvalidAccessKeyIdErr(access)},
	}

	requests := []struct {
		name string
		app  func(iam auth.IAMService) *fiber.App
		req  func(t *testing.T) *http.Request
	}{
		{
			name: "header",
			app: func(iam auth.IAMService) *fiber.App {
				app := fiber.New(fiber.Config{ErrorHandler: postObjectErrorHandler})
				app.Get("/:bucket/:key", chainHandlers(
					VerifyV4Signature(root, iam, region, false, false, false),
					func(c fiber.Ctx) error { return c.SendStatus(http.StatusOK) },
				))
				return app
			},
			req: func(t *testing.T) *http.Request {
				now := time.Now().UTC()
				req := httptest.NewRequest(http.MethodGet, "/bucket/key", nil)
				req.Header.Set("X-Amz-Date", now.Format(iso8601Format))
				req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
				req.Header.Set("X-Amz-Security-Token", token)
				req.Header.Set("Authorization", fmt.Sprintf(
					"AWS4-HMAC-SHA256 Credential=%s/%s/%s/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=%s",
					access, now.Format("20060102"), region, badSignature))
				return req
			},
		},
		{
			name: "presigned url",
			app: func(iam auth.IAMService) *fiber.App {
				app := fiber.New(fiber.Config{ErrorHandler: postObjectErrorHandler})
				app.Get("/:bucket/:key", chainHandlers(
					VerifyPresignedV4Signature(root, iam, region, false),
					func(c fiber.Ctx) error { return c.SendStatus(http.StatusOK) },
				))
				return app
			},
			req: func(t *testing.T) *http.Request {
				now := time.Now().UTC()
				query := url.Values{
					"X-Amz-Algorithm":      {"AWS4-HMAC-SHA256"},
					"X-Amz-Credential":     {fmt.Sprintf("%s/%s/%s/s3/aws4_request", access, now.Format("20060102"), region)},
					"X-Amz-Date":           {now.Format(iso8601Format)},
					"X-Amz-Expires":        {"900"},
					"X-Amz-SignedHeaders":  {"host"},
					"X-Amz-Security-Token": {token},
					"X-Amz-Signature":      {badSignature},
				}
				return httptest.NewRequest(http.MethodGet, "/bucket/key?"+query.Encode(), nil)
			},
		},
		{
			name: "post form",
			app: func(iam auth.IAMService) *fiber.App {
				app := fiber.New(fiber.Config{ErrorHandler: postObjectErrorHandler})
				app.Post("/:bucket", chainHandlers(
					AuthorizePostObject(backend.New(), root, iam, region),
					func(c fiber.Ctx) error { return c.SendStatus(http.StatusOK) },
				))
				return app
			},
			req: func(t *testing.T) *http.Request {
				now := time.Now().UTC()
				body, boundary := buildMultipartBody(t, map[string]string{
					"key":                  "uploads/photo.jpg",
					"policy":               encodePOSTPolicy(t, []any{map[string]string{"bucket": "mybucket"}}),
					"x-amz-algorithm":      "AWS4-HMAC-SHA256",
					"x-amz-credential":     fmt.Sprintf("%s/%s/%s/s3/aws4_request", access, now.Format("20060102"), region),
					"x-amz-date":           now.Format(iso8601Format),
					"x-amz-security-token": token,
					"x-amz-signature":      badSignature,
				}, "file-content")
				return makePostRequest(t, body, boundary)
			},
		},
	}

	for _, r := range requests {
		for _, v := range verdicts {
			t.Run(r.name+"/"+v.name, func(t *testing.T) {
				resp, err := r.app(credentialTestIAM{err: v.err}).Test(r.req(t))
				assert.NoError(t, err)
				body, err := io.ReadAll(resp.Body)
				assert.NoError(t, err)
				assert.Equal(t, v.want.StatusCode(), resp.StatusCode, "body: %s", body)
				assert.Equal(t, string(v.want.XMLBody("", "")), string(body))
			})
		}
	}
}

// TestPresignedURLExpiryBeforeExpiredSession covers a presigned URL used
// after both it and the session that signed it have expired: as on AWS, the
// URL's own expiry is reported, not the session's.
func TestPresignedURLExpiryBeforeExpiredSession(t *testing.T) {
	const (
		region = "us-east-1"
		access = "ASIASESSIONKEY000001"
	)
	app := fiber.New(fiber.Config{ErrorHandler: postObjectErrorHandler})
	app.Get("/:bucket/:key", chainHandlers(
		VerifyPresignedV4Signature(RootUserConfig{Access: "root", Secret: "rootsecret"},
			credentialTestIAM{err: auth.ErrExpiredSessionToken}, region, false),
		func(c fiber.Ctx) error { return c.SendStatus(http.StatusOK) },
	))

	signed := time.Now().UTC().Add(-20 * time.Minute)
	query := url.Values{
		"X-Amz-Algorithm":      {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":     {fmt.Sprintf("%s/%s/%s/s3/aws4_request", access, signed.Format("20060102"), region)},
		"X-Amz-Date":           {signed.Format(iso8601Format)},
		"X-Amz-Expires":        {"60"},
		"X-Amz-SignedHeaders":  {"host"},
		"X-Amz-Security-Token": {"session-token"},
		"X-Amz-Signature":      {strings.Repeat("0", 64)},
	}
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/bucket/key?"+query.Encode(), nil))
	assert.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "body: %s", body)
	assert.Contains(t, string(body), "<Code>AccessDenied</Code><Message>Request has expired</Message>")
}
