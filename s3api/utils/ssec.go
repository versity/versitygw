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
	"crypto/md5"
	"encoding/base64"

	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3err"
)

const (
	ssecAlgorithmHdr    = "X-Amz-Server-Side-Encryption-Customer-Algorithm"
	ssecKeyHdr          = "X-Amz-Server-Side-Encryption-Customer-Key"
	ssecKeyMD5Hdr       = "X-Amz-Server-Side-Encryption-Customer-Key-Md5"
	srcSSECAlgorithmHdr = "X-Amz-Copy-Source-Server-Side-Encryption-Customer-Algorithm"
	srcSSECKeyHdr       = "X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key"
	srcSSECKeyMD5Hdr    = "X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key-Md5"
)

// SSECHeaders holds the SSE-C (server-side encryption with
// customer-provided keys) request values. Unset values are nil.
type SSECHeaders struct {
	Algorithm *string
	Key       *string
	KeyMD5    *string
}

// IsSet tells whether the request has any of the values.
func (h SSECHeaders) IsSet() bool {
	return h.Algorithm != nil || h.Key != nil || h.KeyMD5 != nil
}

// ExtractSSECHeaders reads the x-amz-server-side-encryption-customer-* request
// headers without validating them.
func ExtractSSECHeaders(ctx fiber.Ctx) SSECHeaders {
	return extractSSEC(headerValue(ctx), ssecAlgorithmHdr, ssecKeyHdr, ssecKeyMD5Hdr)
}

// ExtractCopySourceSSECHeaders reads the
// x-amz-copy-source-server-side-encryption-customer-* request headers without
// validating them.
func ExtractCopySourceSSECHeaders(ctx fiber.Ctx) SSECHeaders {
	return extractSSEC(headerValue(ctx), srcSSECAlgorithmHdr, srcSSECKeyHdr, srcSSECKeyMD5Hdr)
}

// ExtractSSECFields reads the SSE-C values of POST object form fields, whose
// names are expected to be lowercased, without validating them.
func ExtractSSECFields(fields map[string]string) SSECHeaders {
	return extractSSEC(fieldValue(fields), ssecAlgorithmHdr, ssecKeyHdr, ssecKeyMD5Hdr)
}

// Validate requires either none or a complete, consistent set of values.
func (h SSECHeaders) Validate() error {
	if !h.IsSet() {
		return nil
	}

	if h.Algorithm == nil {
		debuglogger.Logf("SSE-C request missing customer algorithm")
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECMissingAlgorithm, "")
	}
	if h.Key == nil {
		debuglogger.Logf("SSE-C request missing customer key")
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECMissingKey, "")
	}
	if h.KeyMD5 == nil {
		debuglogger.Logf("SSE-C request missing customer key MD5")
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECMissingKeyMD5, "")
	}
	key, err := base64.StdEncoding.DecodeString(*h.Key)
	sum := md5.Sum(key)
	if err != nil || *h.KeyMD5 != base64.StdEncoding.EncodeToString(sum[:]) {
		debuglogger.Logf("SSE-C customer key MD5 mismatch")
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECKeyMD5Mismatch, "")
	}
	if *h.Algorithm != "AES256" {
		debuglogger.Logf("invalid SSE-C customer algorithm: %q", *h.Algorithm)
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECInvalidAlgorithm, *h.Algorithm)
	}
	if len(key) != 32 {
		debuglogger.Logf("invalid SSE-C customer key size: %v", len(key))
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECInvalidKey, "")
	}
	return nil
}

func extractSSEC(value requestValue, algorithm, key, keyMD5 string) SSECHeaders {
	get := func(name string) *string {
		if v, ok := value(name); ok {
			return &v
		}
		return nil
	}
	return SSECHeaders{Algorithm: get(algorithm), Key: get(key), KeyMD5: get(keyMD5)}
}
