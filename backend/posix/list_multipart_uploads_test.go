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

package posix

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/s3response"
)

// TestListMultipartUploadsInitiatorOwner checks that a listed upload has the
// account that created it as the initiator and the bucket owner as the owner.
func TestListMultipartUploadsInitiatorOwner(t *testing.T) {
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			bucket := "testbucket"
			key := "object"

			acl, err := json.Marshal(auth.ACL{Owner: "bucket-owner"})
			if err != nil {
				t.Fatalf("marshal acl: %v", err)
			}
			err = p.CreateBucket(context.Background(), &s3.CreateBucketInput{
				Bucket:                    &bucket,
				CreateBucketConfiguration: &types.CreateBucketConfiguration{},
			}, acl)
			if err != nil {
				t.Fatalf("create bucket: %v", err)
			}

			//lint:ignore SA1029 the gateway passes the account under this string key
			ctx := context.WithValue(context.Background(), "account", auth.Account{Access: "initiator"})
			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    &key,
			})
			if err != nil {
				t.Fatalf("create multipart upload: %v", err)
			}

			res, err := p.ListMultipartUploads(context.Background(), &s3.ListMultipartUploadsInput{
				Bucket:     &bucket,
				MaxUploads: aws.Int32(1000),
			})
			assert.NoError(t, err)
			if assert.Len(t, res.Uploads, 1) {
				assert.Equal(t, mp.UploadId, res.Uploads[0].UploadID)
				assert.Equal(t, s3response.Initiator{ID: "initiator", DisplayName: "initiator"}, res.Uploads[0].Initiator)
				assert.Equal(t, s3response.Owner{ID: "bucket-owner"}, res.Uploads[0].Owner)
			}
		})
	}
}
