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

//go:build linux && amd64 && cgo && rdma

package cubackend

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"

	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/cumiddleware"
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/s3err"
)

// kmsObjectBackend has one object. It encrypts unless upstream is set.
type kmsObjectBackend struct {
	backend.BackendUnsupported
	algorithm types.ServerSideEncryption
	size      int64
	upstream  bool
	body      *closeTracker
}

func (b *kmsObjectBackend) GetObject(context.Context, *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
	return &s3.GetObjectOutput{
		ServerSideEncryption: b.algorithm,
		ContentLength:        &b.size,
		Body:                 b.body,
	}, nil
}

func (b *kmsObjectBackend) GetBucketEncryption(context.Context, string) ([]byte, error) {
	if b.upstream {
		return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	return nil, nil
}

type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error {
	c.closed = true
	return nil
}

// An object that an anonymous request may not read is refused before the
// RDMA transfer, which a CuServer without an RDMA server can't start. The
// objects that are let through are empty: they take no transfer.
func TestGetObjectAnonymousKMS(t *testing.T) {
	const aes256, awsKMS, dsse = types.ServerSideEncryptionAes256, types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse

	tests := []struct {
		name      string
		algorithm types.ServerSideEncryption
		size      int64
		public    bool
		upstream  bool
		refused   bool
	}{
		{name: "anonymous, aws:kms", algorithm: awsKMS, size: 9, public: true, refused: true},
		{name: "anonymous, aws:kms:dsse", algorithm: dsse, size: 9, public: true, refused: true},
		{name: "anonymous, empty aws:kms", algorithm: awsKMS, public: true, refused: true},
		{name: "anonymous, AES256", algorithm: aes256, public: true},
		{name: "anonymous, aws:kms of the backend's store", algorithm: awsKMS, public: true, upstream: true},
		{name: "signed, aws:kms", algorithm: awsKMS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := &closeTracker{Reader: strings.NewReader("plaintext"[:tt.size])}
			cs := &CuServer{Backend: &kmsObjectBackend{
				algorithm: tt.algorithm,
				size:      tt.size,
				upstream:  tt.upstream,
				body:      body,
			}}

			ctx := cumiddleware.InjectRDMAContext(context.Background(), "descriptor", tt.size, 0)
			if tt.public {
				//lint:ignore SA1029 a request value is looked up by its string key
				ctx = context.WithValue(ctx, string(httpctx.ContextKeyPublicBucket), true)
			}

			bucket, key := "bucket", "object"
			res, err := cs.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
			if !tt.refused {
				assert.NoError(t, err)
				assert.Equal(t, tt.algorithm, res.ServerSideEncryption)
				return
			}
			assert.Equal(t, s3err.GetInvalidArgumentErr(s3err.InvalidArgAnonymousKMSRequest, ""), err)
			assert.Nil(t, res)
			assert.True(t, body.closed, "the body of a refused object was left open")
		})
	}
}
