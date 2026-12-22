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

// Package kms provides the keys of SSE-KMS.
package kms

import (
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/internal/sse"
)

// DefaultKeyID is the key of the requests that don't name one. Like the AWS
// managed key of S3 it is always there, so it's not a key of a Provider.
const DefaultKeyID = "alias/aws/s3"

// IsAlgorithm tells whether objects with the algorithm are encrypted with a
// KMS key.
func IsAlgorithm(algorithm types.ServerSideEncryption) bool {
	return algorithm == types.ServerSideEncryptionAwsKms || algorithm == types.ServerSideEncryptionAwsKmsDsse
}

// ErrKeyNotFound is returned by a Provider for a key it doesn't have.
var ErrKeyNotFound = errors.New("KMS key not found")

// Provider has the keys that requests name by ID.
type Provider interface {
	// Key returns the key with the ID. What the key seals has to open with
	// the key that has the same ID later, even if its material was rotated.
	Key(id string) (sse.Key, error)
	// Reload picks up what changed, and returns the IDs of the keys. The
	// provider stays as it was on an error.
	Reload() ([]string, error)
}
