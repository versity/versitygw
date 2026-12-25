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

package utils

import (
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
	"github.com/versity/versitygw/s3err"
)

func TestParseSSE(t *testing.T) {
	invalidArg := s3err.GetInvalidArgumentErr
	// a request has SSE-C values with any one of them
	ssec := map[string]string{strings.ToLower(ssecKeyMD5Hdr): "md5"}
	enabled, disabled := true, false

	tests := []struct {
		name   string
		values map[string]string
		ssec   map[string]string
		want   SSEHeaders
		err    error
	}{
		{name: "none"},
		{name: "SSE-C", ssec: ssec},
		{name: "SSE-S3", values: map[string]string{sseHdr: "AES256"}, want: SSEHeaders{Algorithm: "AES256"}},
		{name: "SSE-KMS",
			values: map[string]string{sseHdr: "aws:kms", sseKMSKeyIDHdr: "key", sseKMSContextHdr: "e30=", sseBucketKeyHdr: "true"},
			want: SSEHeaders{Algorithm: "aws:kms", KMSKeyID: GetStringPtr("key"),
				KMSContext: GetStringPtr("e30="), BucketKeyEnabled: &enabled}},
		{name: "DSSE-KMS", values: map[string]string{sseHdr: "aws:kms:dsse"}, want: SSEHeaders{Algorithm: "aws:kms:dsse"}},
		{name: "bucket key alone", values: map[string]string{sseBucketKeyHdr: "false"}, want: SSEHeaders{BucketKeyEnabled: &disabled}},
		{name: "empty method", values: map[string]string{sseHdr: ""},
			err: invalidArg(s3err.InvalidArgSSEInvalidEncryptionMethod, "")},
		{name: "lowercase method", values: map[string]string{sseHdr: "aes256"},
			err: invalidArg(s3err.InvalidArgSSEInvalidEncryptionMethod, "aes256")},
		{name: "SSE-C and SSE-S3", values: map[string]string{sseHdr: "AES256"}, ssec: ssec,
			err: invalidArg(s3err.InvalidArgSSECIncompatibleEncryption, "AES256")},
		{name: "SSE-C and invalid method", values: map[string]string{sseHdr: "other"}, ssec: ssec,
			err: invalidArg(s3err.InvalidArgSSECIncompatibleEncryption, "other")},
		{name: "KMS key without method", values: map[string]string{sseKMSKeyIDHdr: "key"},
			err: invalidArg(s3err.InvalidArgSSEKMSRequiresMethod, "")},
		{name: "KMS context with SSE-S3", values: map[string]string{sseHdr: "AES256", sseKMSContextHdr: "e30="},
			err: invalidArg(s3err.InvalidArgSSEKMSRequiresMethod, "AES256")},
		{name: "invalid bucket key", values: map[string]string{sseHdr: "AES256", sseBucketKeyHdr: "yes"},
			err: invalidArg(s3err.InvalidArgSSEBucketKeyEnabled, "")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := maps.Clone(tt.ssec)
			if values == nil {
				values = map[string]string{}
			}
			maps.Copy(values, tt.values)
			ctx := fiber.New().AcquireCtx(&fasthttp.RequestCtx{})
			for name, value := range values {
				ctx.Request().Header.Set(name, value)
			}

			got, gotSSEC, err := ParseEncryptionHeaders(ctx)
			if !reflect.DeepEqual(err, tt.err) {
				t.Fatalf("headers: expected error %v, got %v", tt.err, err)
			}
			if err == nil && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("headers: expected %+v, got %+v", tt.want, got)
			}
			if gotSSEC.IsSet() != (tt.ssec != nil) {
				t.Errorf("headers: SSE-C values set: %v", gotSSEC.IsSet())
			}

			_, gotSSEC, err = ParseEncryptionFields(values)
			if !reflect.DeepEqual(err, tt.err) {
				t.Errorf("fields: expected error %v, got %v", tt.err, err)
			}
			if gotSSEC.IsSet() != (tt.ssec != nil) {
				t.Errorf("fields: SSE-C values set: %v", gotSSEC.IsSet())
			}
		})
	}
}

func TestValidateNoSSEHeaders(t *testing.T) {
	for _, header := range []string{"", sseHdr, sseKMSKeyIDHdr, sseKMSContextHdr, sseBucketKeyHdr} {
		ctx := fiber.New().AcquireCtx(&fasthttp.RequestCtx{})
		var want error
		if header != "" {
			ctx.Request().Header.Set(header, "value")
			want = s3err.GetUnsupportedHeaderErr(header, "value")
		}
		if err := ValidateNoSSEHeaders(ctx); !reflect.DeepEqual(err, want) {
			t.Errorf("%q: expected error %v, got %v", header, want, err)
		}
	}
}
