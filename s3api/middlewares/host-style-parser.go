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

package middlewares

import (
	"fmt"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/s3err"
)

// HostStyleParser turns the request path into the path-style one the gateway
// routes by. A virtual-hosted-style request names its bucket in the host, as
// '<bucket_name>.<virtual_domain>', and its whole path is the key: the bucket
// is moved into the path. A path-style request names it in the first segment
// of the path, after one extra leading slash S3 drops: "//bucket/key" names
// the bucket, and "//", "///" and "///bucket/key" an empty one, refused with
// InvalidBucketName. SigV4 verification signs the request's original,
// on-the-wire path, not the one used for routing here, so it is saved before
// ctx.Path() overwrites fasthttp's URI.PathOriginal too.
func HostStyleParser(virtualDomain string) fiber.Handler {
	return func(ctx fiber.Ctx) error {
		path := ctx.Path()

		if virtualDomain != "" {
			// the bucket must come from the very host SigV4 signs, else a
			// signed request could be pointed at another bucket than the
			// one signed for
			host := strings.ToLower(httpctx.RequestHost(ctx))
			if bucket, _, found := strings.Cut(host, "."+virtualDomain); found && bucket != "" {
				httpctx.ContextKeyOriginalURIPath.Set(ctx, string(ctx.Request().URI().PathOriginal()))
				if path == "/" {
					// omit the trailing / for bucket operations
					path = ""
				}
				ctx.Path(fmt.Sprintf("/%v%v", bucket, path))
				return nil
			}
		}

		if !strings.HasPrefix(path, "//") {
			return nil
		}
		if len(path) == 2 || path[2] == '/' {
			debuglogger.Logf("the path-style request path names no bucket: %q", path)
			return s3err.GetBucketErr(s3err.ErrInvalidBucketName, "")
		}
		httpctx.ContextKeyOriginalURIPath.Set(ctx, string(ctx.Request().URI().PathOriginal()))
		ctx.Path(path[1:])
		return nil
	}
}
