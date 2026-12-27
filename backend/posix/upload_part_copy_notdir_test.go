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
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// TestUploadPartCopySourceParentIsFile checks that a copy source with a
// regular file as a parent path component returns the same not-found error
// as CopyObject: NoSuchKey, or NoSuchVersion when the source bucket is
// versioned. Wrapping ENOTDIR as an internal error turned it into a 500.
func TestUploadPartCopySourceParentIsFile(t *testing.T) {
	ctx := context.Background()
	bucket := "testbucket"
	src := bucket + "/dir/k3"

	for _, versioned := range []bool{false, true} {
		name := "unversioned"
		want := s3err.GetAPIError(s3err.ErrNoSuchKey)
		if versioned {
			name = "versioned"
			want = s3err.GetAPIError(s3err.ErrNoSuchVersion)
		}
		t.Run(name, func(t *testing.T) {
			var p *Posix
			if versioned {
				p = newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
					dir := t.TempDir()
					sc, err := meta.NewSideCar(dir)
					if err != nil {
						t.Fatalf("new sidecar: %v", err)
					}
					return sc, PosixOpts{NewDirPerm: 0755, SideCarDir: dir, VersioningDir: t.TempDir()}
				})
			} else {
				p = newTestPosix(t, metaModes(t)["sidecar"])
			}
			createTestBucket(t, p, bucket)
			if versioned {
				if err := p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusEnabled); err != nil {
					t.Fatalf("put bucket versioning: %v", err)
				}
			}

			_, err := p.PutObject(ctx, s3response.PutObjectInput{
				Bucket:        &bucket,
				Key:           aws.String("dir"),
				Body:          strings.NewReader("x"),
				ContentLength: aws.Int64(1),
			})
			if err != nil {
				t.Fatalf("put object: %v", err)
			}
			fi, err := os.Stat(p.ObjectPath(bucket, "dir"))
			if err != nil || !fi.Mode().IsRegular() {
				t.Fatalf("dir is not a regular file: %v", err)
			}

			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    aws.String("mp"),
			})
			if err != nil {
				t.Fatalf("create multipart upload: %v", err)
			}

			_, err = p.CopyObject(ctx, s3response.CopyObjectInput{
				Bucket:              &bucket,
				Key:                 aws.String("k1"),
				CopySource:          aws.String(src),
				ExpectedBucketOwner: aws.String(""),
			})
			if !errors.Is(err, want) {
				t.Fatalf("copy object: got %v, want %v", err, want)
			}

			_, err = p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket:          &bucket,
				Key:             aws.String("mp"),
				UploadId:        &mp.UploadId,
				PartNumber:      aws.Int32(1),
				CopySource:      aws.String(src),
				CopySourceRange: aws.String(""),
			})
			if !errors.Is(err, want) {
				t.Fatalf("upload part copy: got %v, want %v", err, want)
			}
		})
	}
}
