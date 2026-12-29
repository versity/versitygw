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
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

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

// attrStoreCase is a request that stores attr, made while the meta store
// refuses attr; check, if any, looks at what the failed request left.
type attrStoreCase struct {
	name  string
	attr  string
	call  func() error
	check func(t *testing.T)
}

// loggedErr matches an error in the log together with what was being stored.
var loggedErr = regexp.MustCompile(`\[INTERNAL ERROR\]: (set|store) [^:]+: `)

// captureStderr returns what call writes to stderr, where errors are logged.
func captureStderr(t *testing.T, call func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatalf("create stderr file: %v", err)
	}
	defer f.Close()
	stderr := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = stderr }()
	call()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek stderr file: %v", err)
	}
	out, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read stderr file: %v", err)
	}
	return string(out)
}

// runAttrStoreCases checks that each request returns the InsufficientStorage
// of its refused attribute store itself, not wrapped: the response layer
// matches S3 errors with a type assertion, and a wrapped one reaches the
// client as InternalError. Since the response layer doesn't log an S3 error,
// the request must have logged it, once, with what was being stored.
func runAttrStoreCases(t *testing.T, p *Posix, cases []attrStoreCase) {
	t.Helper()
	noSpace := s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
	storer := p.meta.Unwrap()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p.meta = partETagsMeta{refuseAttrMeta{storer, c.attr, noSpace}}
			var err error
			logged := captureStderr(t, func() { err = c.call() })
			if err != noSpace {
				t.Fatalf("got %T %v, want the S3 error %v itself", err, err, noSpace.Code)
			}
			if strings.Count(logged, "[INTERNAL ERROR]") != 1 || !loggedErr.MatchString(logged) {
				t.Errorf("got log %q, want the error once, with what was being stored", logged)
			}
			if c.check != nil {
				c.check(t)
			}
		})
	}
	p.meta = partETagsMeta{storer}
}

// testUpload is a multipart upload with one part, ready to complete.
type testUpload struct {
	key, id, etag string
}

func newTestUpload(t *testing.T, p *Posix, input s3response.CreateMultipartUploadInput) testUpload {
	t.Helper()
	mp, err := p.CreateMultipartUpload(context.Background(), input)
	if err != nil {
		t.Fatalf("create multipart upload: %v", err)
	}
	// with its MD5, which a part of an upload with Object Lock parameters
	// needs
	body := []byte("data")
	sum := md5.Sum(body)
	part, err := p.UploadPart(context.Background(), &s3.UploadPartInput{
		Bucket:        input.Bucket,
		Key:           input.Key,
		UploadId:      &mp.UploadId,
		PartNumber:    aws.Int32(1),
		ContentLength: aws.Int64(int64(len(body))),
		ContentMD5:    aws.String(base64.StdEncoding.EncodeToString(sum[:])),
		Body:          bytes.NewReader(body),
	})
	if err != nil {
		t.Fatalf("upload part: %v", err)
	}
	return testUpload{key: *input.Key, id: mp.UploadId, etag: *part.ETag}
}

func (u testUpload) complete(p *Posix, bucket string) error {
	_, _, err := p.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket:          &bucket,
		Key:             &u.key,
		UploadId:        &u.id,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{ETag: &u.etag, PartNumber: aws.Int32(1)}}},
	})
	return err
}

func objectNotPublished(t *testing.T, p *Posix, bucket, key string) {
	t.Helper()
	_, err := p.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
		t.Errorf("head object %v: got %v, want NoSuchKey", key, err)
	}
}

func bucketNotCreated(t *testing.T, p *Posix, bucket string) {
	t.Helper()
	_, err := p.HeadBucket(context.Background(), &s3.HeadBucketInput{Bucket: &bucket})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchBucket)) {
		t.Errorf("head bucket %v: got %v, want NoSuchBucket", bucket, err)
	}
}

func noUploadLeft(t *testing.T, p *Posix, bucket, key string) {
	t.Helper()
	res, err := p.ListMultipartUploads(context.Background(), &s3.ListMultipartUploadsInput{
		Bucket:     &bucket,
		Prefix:     &key,
		MaxUploads: aws.Int32(1000),
	})
	if err != nil {
		t.Fatalf("list multipart uploads: %v", err)
	}
	if len(res.Uploads) != 0 {
		t.Errorf("got uploads %+v, want none", res.Uploads)
	}
}

// TestAttrStoreErr covers the attribute stores that can run out of room in
// the extended attributes as tags grow. Where a request fails this way,
// nothing it was creating is left behind. Any other error is still wrapped.
func TestAttrStoreErr(t *testing.T) {
	tags := map[string]string{"key": "value"}

	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			p := newTestPosix(t, mkMeta)
			p.copyObjectThreshold = 4 << 20
			bucket, key := "bucket", "object"
			createTestBucket(t, p, bucket)
			if _, err := testPut(p, bucket, key, []byte("data"), nil, nil); err != nil {
				t.Fatalf("put object: %v", err)
			}
			upload := func(key string) testUpload {
				return newTestUpload(t, p, s3response.CreateMultipartUploadInput{
					Bucket:  &bucket,
					Key:     &key,
					Tagging: aws.String("key=value"),
				})
			}
			taggedMp, checksumMp, etagMp, mpMetaMp := upload("tagged-mp"), upload("checksum-mp"), upload("etag-mp"), upload("mp-meta-mp")

			cases := []attrStoreCase{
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
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, "tagged") }},
				{"CreateMultipartUpload with tagging", tagHdr, func() error {
					_, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
						Bucket:  &bucket,
						Key:     aws.String("tags-mp"),
						Tagging: aws.String("key=value"),
					})
					return err
				}, func(t *testing.T) { noUploadLeft(t, p, bucket, "tags-mp") }},
				{"CreateMultipartUpload with a checksum algorithm", checksumsKey, func() error {
					_, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
						Bucket:            &bucket,
						Key:               aws.String("checksum-algo-mp"),
						Tagging:           aws.String("key=value"),
						ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
					})
					return err
				}, func(t *testing.T) { noUploadLeft(t, p, bucket, "checksum-algo-mp") }},
				{"CreateMultipartUpload with metadata", metadataHdr, func() error {
					_, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
						Bucket:   &bucket,
						Key:      aws.String("metadata-mp"),
						Tagging:  aws.String("key=value"),
						Metadata: map[string]string{"key": "value"},
					})
					return err
				}, func(t *testing.T) { noUploadLeft(t, p, bucket, "metadata-mp") }},
				{"CompleteMultipartUpload tags", tagHdr, func() error {
					return taggedMp.complete(p, bucket)
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, taggedMp.key) }},
				{"CompleteMultipartUpload checksums", checksumsKey, func() error {
					return checksumMp.complete(p, bucket)
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, checksumMp.key) }},
				{"CompleteMultipartUpload etag", etagkey, func() error {
					return etagMp.complete(p, bucket)
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, etagMp.key) }},
				{"CompleteMultipartUpload multipart metadata", mpMetaKey, func() error {
					return mpMetaMp.complete(p, bucket)
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, mpMetaMp.key) }},
				// a self-copy with another checksum algorithm stores the
				// new checksum before the metadata
				{"CopyObject onto itself with another checksum algorithm", checksumsKey, func() error {
					_, err := p.CopyObject(ctx, s3response.CopyObjectInput{
						Bucket:              &bucket,
						Key:                 &key,
						CopySource:          aws.String(bucket + "/" + key),
						ExpectedBucketOwner: aws.String(""),
						MetadataDirective:   types.MetadataDirectiveReplace,
						ChecksumAlgorithm:   types.ChecksumAlgorithmSha512,
					})
					return err
				}, nil},
			}

			// every store of PutObject, on the staged file of an object
			// and on a directory object
			for _, a := range []struct {
				attr  string
				input s3response.PutObjectInput
			}{
				{contentTypeHdr, s3response.PutObjectInput{ContentType: aws.String("text/plain")}},
				{contentEncHdr, s3response.PutObjectInput{ContentEncoding: aws.String("gzip")}},
				{contentDispHdr, s3response.PutObjectInput{ContentDisposition: aws.String("inline")}},
				{contentLangHdr, s3response.PutObjectInput{ContentLanguage: aws.String("en")}},
				{cacheCtrlHdr, s3response.PutObjectInput{CacheControl: aws.String("no-cache")}},
				{expiresHdr, s3response.PutObjectInput{Expires: aws.String("Wed, 21 Oct 2026 07:28:00 GMT")}},
				{websiteRedirectHdr, s3response.PutObjectInput{WebsiteRedirectLocation: aws.String("/other")}},
				{metadataHdr, s3response.PutObjectInput{Metadata: map[string]string{"key": "value"}}},
				{checksumsKey, s3response.PutObjectInput{}},
				{etagkey, s3response.PutObjectInput{}},
			} {
				for _, dir := range []bool{false, true} {
					obj, body, name := "put-"+a.attr, []byte("data"), "PutObject "+a.attr
					if dir {
						if a.attr == contentEncHdr || a.attr == contentDispHdr || a.attr == contentLangHdr || a.attr == cacheCtrlHdr || a.attr == expiresHdr {
							continue // a directory object doesn't store these
						}
						obj, body, name = obj+"-dir/", nil, name+" of a directory object"
					}
					input := a.input
					input.Bucket, input.Key = &bucket, &obj
					input.Body, input.ContentLength = bytes.NewReader(body), aws.Int64(int64(len(body)))
					cases = append(cases, attrStoreCase{name, a.attr, func() error {
						_, err := p.PutObject(ctx, input)
						return err
					}, func(t *testing.T) {
						if !dir {
							objectNotPublished(t, p, bucket, obj)
						}
					}})
				}
			}

			runAttrStoreCases(t, p, cases)

			// any other S3 error, such as the MethodNotAllowed of a
			// read-only file system, is still wrapped
			methodNotAllowed := s3err.GetAPIError(s3err.ErrMethodNotAllowed)
			p.meta = partETagsMeta{refuseAttrMeta{p.meta.Unwrap(), tagHdr, methodNotAllowed}}
			var err error
			logged := captureStderr(t, func() { err = p.PutObjectTagging(ctx, bucket, key, "", tags) })
			if err == nil || err == methodNotAllowed || !errors.Is(err, methodNotAllowed) {
				t.Errorf("PutObjectTagging on a read-only file system: got %T %v, want it wrapped", err, err)
			}
			// the response layer logs it
			if logged != "" {
				t.Errorf("PutObjectTagging on a read-only file system: got log %q, want none", logged)
			}
		})
	}
}

// TestAttrStoreErrObjectLock covers the stores of CreateBucket and
// PutBucketVersioning, and the version id, legal hold and retention
// stores, on an Object Lock bucket.
func TestAttrStoreErrObjectLock(t *testing.T) {
	retainUntil := time.Now().Add(time.Hour)

	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				storer, opts := mkMeta(t)
				opts.VersioningDir = t.TempDir()
				return storer, opts
			})
			bucket := "bucket"
			err := p.CreateBucket(ctx, &s3.CreateBucketInput{
				Bucket:                     &bucket,
				ObjectLockEnabledForBucket: aws.Bool(true),
				CreateBucketConfiguration:  &types.CreateBucketConfiguration{},
			}, []byte{})
			if err != nil {
				t.Fatalf("create bucket: %v", err)
			}
			put := func(key string, legalHold types.ObjectLockLegalHoldStatus, lockMode types.ObjectLockMode) error {
				body := []byte("data")
				if strings.HasSuffix(key, "/") {
					body = nil // a directory object
				}
				input := s3response.PutObjectInput{
					Bucket:                    &bucket,
					Key:                       &key,
					Body:                      bytes.NewReader(body),
					ContentLength:             aws.Int64(int64(len(body))),
					Tagging:                   aws.String("key=value"),
					ObjectLockLegalHoldStatus: legalHold,
					ObjectLockMode:            lockMode,
				}
				if lockMode != "" {
					input.ObjectLockRetainUntilDate = &retainUntil
				}
				_, err := p.PutObject(ctx, input)
				return err
			}
			upload := func(key string, legalHold types.ObjectLockLegalHoldStatus, lockMode types.ObjectLockMode) testUpload {
				input := s3response.CreateMultipartUploadInput{
					Bucket:                    &bucket,
					Key:                       &key,
					Tagging:                   aws.String("key=value"),
					ObjectLockLegalHoldStatus: legalHold,
					ObjectLockMode:            lockMode,
				}
				if lockMode != "" {
					input.ObjectLockRetainUntilDate = &retainUntil
				}
				return newTestUpload(t, p, input)
			}
			if err := put("locked", "", ""); err != nil {
				t.Fatalf("put object: %v", err)
			}
			retention, err := json.Marshal(types.ObjectLockRetention{
				Mode:            types.ObjectLockRetentionModeGovernance,
				RetainUntilDate: &retainUntil,
			})
			if err != nil {
				t.Fatalf("marshal retention: %v", err)
			}
			versionMp := upload("version-mp", "", "")
			legalHoldMp := upload("legal-hold-mp", types.ObjectLockLegalHoldStatusOn, "")
			retentionMp := upload("retention-mp", "", types.ObjectLockModeGovernance)

			cases := []attrStoreCase{
				{"PutObject with a legal hold", objectLegalHoldKey, func() error {
					return put("legal-hold", types.ObjectLockLegalHoldStatusOn, "")
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, "legal-hold") }},
				{"PutObject with a retention", objectRetentionKey, func() error {
					return put("retention", "", types.ObjectLockModeGovernance)
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, "retention") }},
				{"CompleteMultipartUpload version id", versionIdKey, func() error {
					return versionMp.complete(p, bucket)
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, versionMp.key) }},
				{"CompleteMultipartUpload legal hold", objectLegalHoldKey, func() error {
					return legalHoldMp.complete(p, bucket)
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, legalHoldMp.key) }},
				{"CompleteMultipartUpload retention", objectRetentionKey, func() error {
					return retentionMp.complete(p, bucket)
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, retentionMp.key) }},
				{"CreateMultipartUpload with a legal hold", mpObjectLockKey, func() error {
					_, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
						Bucket:                    &bucket,
						Key:                       aws.String("lock-mp"),
						Tagging:                   aws.String("key=value"),
						ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
					})
					return err
				}, func(t *testing.T) { noUploadLeft(t, p, bucket, "lock-mp") }},
				{"PutObjectLegalHold", objectLegalHoldKey, func() error {
					return p.PutObjectLegalHold(ctx, bucket, "locked", "", true)
				}, nil},
				{"PutObjectRetention", objectRetentionKey, func() error {
					return p.PutObjectRetention(ctx, bucket, "locked", "", retention)
				}, nil},
				// a directory object stores its lock settings through
				// PutObjectLegalHold and PutObjectRetention
				{"PutObject of a directory object with a legal hold", objectLegalHoldKey, func() error {
					return put("dir/", types.ObjectLockLegalHoldStatusOn, "")
				}, nil},
				{"PutObject of a directory object with a retention", objectRetentionKey, func() error {
					return put("dir2/", "", types.ObjectLockModeGovernance)
				}, nil},
				{"PutObject version id", versionIdKey, func() error {
					return put("version", "", "")
				}, func(t *testing.T) { objectNotPublished(t, p, bucket, "version") }},
				{"PutObject of a directory object, version id", versionIdKey, func() error {
					return put("dir3/", "", "")
				}, nil},
				{"PutBucketVersioning", versioningKey, func() error {
					return p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusEnabled)
				}, nil},
			}

			// every store of CreateBucket, in the order it makes them
			for _, attr := range []string{aclkey, ownershipkey, tagHdr, versioningKey, bucketLockKey} {
				name := "refused-" + attr
				cases = append(cases, attrStoreCase{"CreateBucket " + attr, attr, func() error {
					return p.CreateBucket(ctx, &s3.CreateBucketInput{
						Bucket:                     &name,
						ObjectLockEnabledForBucket: aws.Bool(true),
						CreateBucketConfiguration: &types.CreateBucketConfiguration{
							Tags: []types.Tag{{Key: aws.String("key"), Value: aws.String("value")}},
						},
					}, []byte{})
				}, func(t *testing.T) { bucketNotCreated(t, p, name) }})
			}

			runAttrStoreCases(t, p, cases)
		})
	}
}
