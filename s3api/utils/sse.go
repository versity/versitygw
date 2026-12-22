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
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3err"
)

const (
	sseHdr           = "x-amz-server-side-encryption"
	sseKMSKeyIDHdr   = "x-amz-server-side-encryption-aws-kms-key-id"
	sseKMSContextHdr = "x-amz-server-side-encryption-context"
	sseBucketKeyHdr  = "x-amz-server-side-encryption-bucket-key-enabled"
)

// SSEHeaders holds the values of a request that asks for SSE-S3 or SSE-KMS,
// the encryption with a key of the gateway. Unset values are empty or nil.
type SSEHeaders struct {
	Algorithm        types.ServerSideEncryption
	KMSKeyID         *string
	KMSContext       *string
	BucketKeyEnabled *bool
}

// ParseEncryptionHeaders parses the headers that choose how the object a
// request writes is encrypted. The SSE-C values are still to be validated.
func ParseEncryptionHeaders(ctx fiber.Ctx) (SSEHeaders, SSECHeaders, error) {
	ssec := ExtractSSECHeaders(ctx)
	sse, err := parseSSE(headerValue(ctx), ssec)
	return sse, ssec, err
}

// ParseEncryptionFields is ParseEncryptionHeaders for POST object form
// fields, whose names are expected to be lowercased.
func ParseEncryptionFields(fields map[string]string) (SSEHeaders, SSECHeaders, error) {
	ssec := ExtractSSECFields(fields)
	sse, err := parseSSE(fieldValue(fields), ssec)
	return sse, ssec, err
}

// ValidateNoSSEHeaders rejects the x-amz-server-side-encryption-* headers of
// a request that doesn't choose how the object is encrypted.
func ValidateNoSSEHeaders(ctx fiber.Ctx) error {
	value := headerValue(ctx)
	for _, name := range []string{sseHdr, sseKMSKeyIDHdr, sseBucketKeyHdr, sseKMSContextHdr} {
		if v, ok := value(name); ok {
			debuglogger.Logf("unsupported request header: %v", name)
			return s3err.GetUnsupportedHeaderErr(name, v)
		}
	}
	return nil
}

func parseSSE(value requestValue, ssec SSECHeaders) (SSEHeaders, error) {
	var h SSEHeaders

	algo, ok := value(sseHdr)
	if ok && ssec.IsSet() {
		debuglogger.Logf("SSE-C request with the encryption method %q", algo)
		return h, s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECIncompatibleEncryption, algo)
	}

	var isKMS bool
	if ok {
		h.Algorithm = types.ServerSideEncryption(algo)
		switch h.Algorithm {
		case types.ServerSideEncryptionAes256:
		case types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse:
			isKMS = true
		default:
			debuglogger.Logf("invalid encryption method: %q", algo)
			return h, s3err.GetInvalidArgumentErr(s3err.InvalidArgSSEInvalidEncryptionMethod, algo)
		}
	}

	if keyID, ok := value(sseKMSKeyIDHdr); ok {
		h.KMSKeyID = &keyID
	}
	if kmsContext, ok := value(sseKMSContextHdr); ok {
		h.KMSContext = &kmsContext
	}
	if !isKMS && (h.KMSKeyID != nil || h.KMSContext != nil) {
		debuglogger.Logf("KMS key id or context with the encryption method %q", algo)
		return h, s3err.GetInvalidArgumentErr(s3err.InvalidArgSSEKMSRequiresMethod, algo)
	}

	if bucketKey, ok := value(sseBucketKeyHdr); ok {
		enabled := strings.EqualFold(bucketKey, "true")
		if !enabled && !strings.EqualFold(bucketKey, "false") {
			debuglogger.Logf("invalid bucket key enabled value: %q", bucketKey)
			return h, s3err.GetInvalidArgumentErr(s3err.InvalidArgSSEBucketKeyEnabled, "")
		}
		h.BucketKeyEnabled = &enabled
	}

	return h, nil
}

// requestValue returns a value of a request, and whether the request has it:
// it may be empty.
type requestValue func(name string) (string, bool)

func headerValue(ctx fiber.Ctx) requestValue {
	return func(name string) (string, bool) {
		// fasthttp may hold an empty value as a nil slice
		values := ctx.Request().Header.PeekAll(name)
		if len(values) == 0 {
			return "", false
		}
		return string(values[0]), true
	}
}

func fieldValue(fields map[string]string) requestValue {
	return func(name string) (string, bool) {
		value, ok := fields[strings.ToLower(name)]
		return value, ok
	}
}
