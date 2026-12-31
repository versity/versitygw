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
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// TestUploadPartShortBody checks that a part whose body ends before
// ContentLength is rejected, adds no new part, and leaves an existing part
// intact.
func TestUploadPartShortBody(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		if mode == "xattr" && runtime.GOOS == "windows" {
			continue
		}
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				storer, opts := mkMeta(t)
				opts.AbsolutePaths = true
				return storer, opts
			})
			t.Cleanup(p.Shutdown)

			bucket, key := "bucket", "object"
			createTestBucket(t, p, bucket)

			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    &key,
			})
			if err != nil {
				t.Fatalf("create multipart upload: %v", err)
			}

			uploadPart := func(partNumber int32, body string, length int64) (*s3.UploadPartOutput, error) {
				return p.UploadPart(ctx, &s3.UploadPartInput{
					Bucket:        &bucket,
					Key:           &key,
					UploadId:      &mp.UploadId,
					PartNumber:    aws.Int32(partNumber),
					ContentLength: &length,
					Body:          strings.NewReader(body),
				})
			}

			part, err := uploadPart(1, "original", 8)
			if err != nil {
				t.Fatalf("upload part 1: %v", err)
			}
			for _, partNumber := range []int32{1, 2} {
				_, err = uploadPart(partNumber, "short", 8)
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrIncompleteBody)) {
					t.Fatalf("upload short part %d: got err %v, want IncompleteBody", partNumber, err)
				}
			}

			list, err := p.ListParts(ctx, &s3.ListPartsInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: &mp.UploadId,
				MaxParts: aws.Int32(10),
			})
			if err != nil {
				t.Fatalf("list parts: %v", err)
			}
			if len(list.Parts) != 1 || list.Parts[0].PartNumber != 1 || list.Parts[0].ETag != *part.ETag || list.Parts[0].Size != 8 {
				t.Fatalf("listed parts = %+v, want only part 1 with ETag %v and size 8", list.Parts, *part.ETag)
			}
		})
	}
}
