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
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/valyala/fasthttp"
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/s3err"
)

func TestHostStyleParser(t *testing.T) {
	const domain = "s3.example.test"

	tests := []struct {
		name string
		// the gateway's virtual domain, empty for a path-style gateway
		virtualDomain string
		host          string
		uri           string
		wantPath      string
		// the path saved for SigV4, empty if none is
		wantSaved string
		wantErr   error
	}{
		{
			name:          "virtual-hosted-style object",
			virtualDomain: domain,
			host:          "bucket." + domain,
			uri:           "/key",
			wantPath:      "/bucket/key",
			wantSaved:     "/key",
		},
		{
			name:          "virtual-hosted-style bucket",
			virtualDomain: domain,
			host:          "bucket." + domain,
			uri:           "/",
			wantPath:      "/bucket",
			wantSaved:     "/",
		},
		{
			name:          "virtual-hosted-style uppercase host",
			virtualDomain: domain,
			host:          "Bucket.S3.Example.Test",
			uri:           "/key",
			wantPath:      "/bucket/key",
			wantSaved:     "/key",
		},
		{
			name:          "virtual-hosted-style key with a leading slash",
			virtualDomain: domain,
			host:          "bucket." + domain,
			uri:           "//key",
			wantPath:      "/bucket//key",
			wantSaved:     "//key",
		},
		{
			name:          "virtual-hosted-style path of only slashes",
			virtualDomain: domain,
			host:          "bucket." + domain,
			uri:           "//",
			wantPath:      "/bucket//",
			wantSaved:     "//",
		},
		{
			name:          "path-style on a virtual-hosted-style gateway",
			virtualDomain: domain,
			host:          domain,
			uri:           "/bucket/key",
			wantPath:      "/bucket/key",
		},
		{
			name:          "path-style with an extra leading slash on a virtual-hosted-style gateway",
			virtualDomain: domain,
			host:          domain,
			uri:           "//bucket/key",
			wantPath:      "/bucket/key",
			wantSaved:     "//bucket/key",
		},
		{
			name:     "single leading slash",
			host:     domain,
			uri:      "/bucket/key",
			wantPath: "/bucket/key",
		},
		{
			name:     "root",
			host:     domain,
			uri:      "/",
			wantPath: "/",
		},
		{
			name:     "host shaped like a virtual-hosted-style one on a path-style gateway",
			host:     "bucket." + domain,
			uri:      "/key",
			wantPath: "/key",
		},
		{
			name:      "extra leading slash before a key",
			host:      domain,
			uri:       "//bucket/key",
			wantPath:  "/bucket/key",
			wantSaved: "//bucket/key",
		},
		{
			name:      "extra leading slash before a bucket",
			host:      domain,
			uri:       "//bucket",
			wantPath:  "/bucket",
			wantSaved: "//bucket",
		},
		{
			name:      "extra leading slash before a bucket with a trailing slash",
			host:      domain,
			uri:       "//bucket/",
			wantPath:  "/bucket/",
			wantSaved: "//bucket/",
		},
		{
			name:      "empty segments after the bucket stay in the key",
			host:      domain,
			uri:       "//bucket//key",
			wantPath:  "/bucket//key",
			wantSaved: "//bucket//key",
		},
		{
			name:      "first segment shaped like a host",
			host:      domain,
			uri:       "//other." + domain + ":7070/bucket/key",
			wantPath:  "/other." + domain + ":7070/bucket/key",
			wantSaved: "//other." + domain + ":7070/bucket/key",
		},
		{
			name:      "escaped key",
			host:      domain,
			uri:       "//bucket/my%20key",
			wantPath:  "/bucket/my key",
			wantSaved: "//bucket/my key",
		},
		{
			name:    "two slashes",
			host:    domain,
			uri:     "//",
			wantErr: s3err.GetBucketErr(s3err.ErrInvalidBucketName, ""),
		},
		{
			name:    "three slashes",
			host:    domain,
			uri:     "///",
			wantErr: s3err.GetBucketErr(s3err.ErrInvalidBucketName, ""),
		},
		{
			name:    "two extra leading slashes",
			host:    domain,
			uri:     "///bucket/key",
			wantErr: s3err.GetBucketErr(s3err.ErrInvalidBucketName, ""),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fctx := &fasthttp.RequestCtx{}
			fctx.Request.SetRequestURI(tt.uri)
			fctx.Request.Header.SetHost(tt.host)
			app := fiber.NewWithCustomCtx(httpctx.NewCtx)
			ctx := app.AcquireCtx(fctx)
			defer app.ReleaseCtx(ctx)

			// the path reaches the parser decoded
			if !assert.NoError(t, DecodeURL(ctx)) {
				return
			}

			err := HostStyleParser(tt.virtualDomain)(ctx)
			if tt.wantErr != nil {
				assert.Equal(t, tt.wantErr, err)
				return
			}

			assert.NoError(t, err)
			assert.Equal(t, tt.wantPath, ctx.Path())
			saved, _ := httpctx.ContextKeyOriginalURIPath.Get(ctx).(string)
			assert.Equal(t, tt.wantSaved, saved)
		})
	}
}
