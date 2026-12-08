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
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// refuseAttrMeta fails every store of one attribute with err, the way the
// meta stores do when, for example, the attribute doesn't fit in the
// extended attributes (InsufficientStorage) or the file system is read-only
// (MethodNotAllowed).
type refuseAttrMeta struct {
	meta.MetadataStorer
	attr string
	err  error
}

func (m refuseAttrMeta) StoreAttribute(f *os.File, bucket, object, attribute string, value []byte) error {
	if attribute == m.attr {
		return m.err
	}
	return m.MetadataStorer.StoreAttribute(f, bucket, object, attribute, value)
}

// TestAttrStoreErr checks that an attribute store the meta store refuses
// with InsufficientStorage returns that error itself, not wrapped: the
// response layer matches S3 errors with a type assertion, and a wrapped one
// reaches the client as InternalError. Where a request fails this way,
// nothing it was creating is left behind. Any other error is still wrapped.
func TestAttrStoreErr(t *testing.T) {
	noSpace := s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
	tags := map[string]string{"key": "value"}

	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			p := newTestPosix(t, mkMeta)
			bucket, key := "bucket", "object"
			createTestBucket(t, p, bucket)
			if _, err := testPut(p, bucket, key, []byte("data"), nil, nil); err != nil {
				t.Fatalf("put object: %v", err)
			}
			// a multipart upload with tags, to complete once the meta
			// store refuses the tags
			taggedMp := createTestUploadWithTagging(t, p, bucket, "tagged-mp", "key=value")
			taggedMpEtag := uploadTestPart(t, p, bucket, "tagged-mp", taggedMp, 1, []byte("data"), "")
			mp := createTestUpload(t, p, bucket, "mp", "", "")
			mpEtag := uploadTestPart(t, p, bucket, "mp", mp, 1, []byte("data"), "")
			storer := p.meta.Unwrap()
			refuse := func(attr string, err error) {
				p.meta = partETagsMeta{refuseAttrMeta{storer, attr, err}}
			}
			objectNotPublished := func(t *testing.T, key string) {
				t.Helper()
				_, err := p.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
					t.Errorf("head object %v: got %v, want NoSuchKey", key, err)
				}
			}

			for _, c := range []struct {
				name  string
				attr  string
				call  func() error
				check func(t *testing.T)
			}{
				{"PutObjectTagging", tagHdr, func() error {
					return p.PutObjectTagging(ctx, bucket, key, "", tags)
				}, nil},
				{"PutBucketTagging", tagHdr, func() error {
					return p.PutBucketTagging(ctx, bucket, tags)
				}, nil},
				{"PutObject with tagging", tagHdr, func() error {
					_, err := p.PutObject(ctx, s3response.PutObjectInput{
						Bucket:        &bucket,
						Key:           aws.String("tagged"),
						Body:          bytes.NewReader([]byte("data")),
						ContentLength: aws.Int64(4),
						Tagging:       aws.String("key=value"),
					})
					return err
				}, func(t *testing.T) { objectNotPublished(t, "tagged") }},
				{"CreateBucket with tags", tagHdr, func() error {
					return p.CreateBucket(ctx, &s3.CreateBucketInput{
						Bucket: aws.String("tagged-bucket"),
						CreateBucketConfiguration: &types.CreateBucketConfiguration{
							Tags: []types.Tag{{Key: aws.String("key"), Value: aws.String("value")}},
						},
					}, []byte{})
				}, func(t *testing.T) {
					_, err := p.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String("tagged-bucket")})
					if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchBucket)) {
						t.Errorf("head bucket: got %v, want NoSuchBucket", err)
					}
				}},
				{"CompleteMultipartUpload with tagging", tagHdr, func() error {
					_, _, err := p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
						Bucket:          &bucket,
						Key:             aws.String("tagged-mp"),
						UploadId:        &taggedMp,
						MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{ETag: &taggedMpEtag, PartNumber: aws.Int32(1)}}},
					})
					return err
				}, func(t *testing.T) { objectNotPublished(t, "tagged-mp") }},
				{"CompleteMultipartUpload checksums", checksumsKey, func() error {
					_, _, err := p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
						Bucket:          &bucket,
						Key:             aws.String("mp"),
						UploadId:        &mp,
						MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{ETag: &mpEtag, PartNumber: aws.Int32(1)}}},
					})
					return err
				}, func(t *testing.T) { objectNotPublished(t, "mp") }},
			} {
				t.Run(c.name, func(t *testing.T) {
					refuse(c.attr, noSpace)
					err := c.call()
					if err != noSpace {
						t.Fatalf("got %T %v, want the S3 error %v itself", err, err, noSpace.Code)
					}
					if c.check != nil {
						c.check(t)
					}
				})
			}

			// any other S3 error, such as the MethodNotAllowed of a
			// read-only file system, is still wrapped
			methodNotAllowed := s3err.GetAPIError(s3err.ErrMethodNotAllowed)
			refuse(tagHdr, methodNotAllowed)
			err := p.PutObjectTagging(ctx, bucket, key, "", tags)
			if err == nil || err == methodNotAllowed || !errors.Is(err, methodNotAllowed) {
				t.Errorf("PutObjectTagging on a read-only file system: got %T %v, want it wrapped", err, err)
			}
		})
	}
}

func createTestUploadWithTagging(t *testing.T, p *Posix, bucket, key, tagging string) string {
	t.Helper()
	mp, err := p.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket:  &bucket,
		Key:     &key,
		Tagging: &tagging,
	})
	if err != nil {
		t.Fatalf("create multipart upload: %v", err)
	}
	return mp.UploadId
}
