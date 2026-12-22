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
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"io"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/internal/sse"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

var (
	testCustomerKey      = customerKey('a')
	testOtherCustomerKey = customerKey('b')
)

func customerKey(b byte) *string {
	return aws.String(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)))
}

func putWithCustomerKey(t *testing.T, p *Posix, key string, data []byte) s3response.PutObjectOutput {
	t.Helper()
	out, err := p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:         aws.String(sseTestBucket),
		Key:            &key,
		Body:           bytes.NewReader(data),
		ContentLength:  aws.Int64(int64(len(data))),
		SSECustomerKey: testCustomerKey,
	})
	require.NoError(t, err)
	return out
}

func getWithCustomerKey(p *Posix, key string, customerKey *string) ([]byte, error) {
	out, err := p.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket:         aws.String(sseTestBucket),
		Key:            &key,
		SSECustomerKey: customerKey,
	})
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	return io.ReadAll(out.Body)
}

func TestCustomerKeyObject(t *testing.T) {
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			createTestBucket(t, p, sseTestBucket)
			data := sseTestData(sse.ChunkSize + 1)
			putWithCustomerKey(t, p, "obj", data)

			check := func() {
				t.Helper()
				got, err := getWithCustomerKey(p, "obj", testCustomerKey)
				require.NoError(t, err)
				assert.True(t, bytes.Equal(data, got), "data differs")
				_, err = getWithCustomerKey(p, "obj", nil)
				assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrSSECKeyRequired))
				_, err = getWithCustomerKey(p, "obj", testOtherCustomerKey)
				assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrSSECIncorrectKey))
			}
			check()

			// neither the data nor anything that tells the key is stored
			file, err := os.ReadFile(p.ObjectPath(sseTestBucket, "obj"))
			require.NoError(t, err)
			attr, err := p.meta.RetrieveAttribute(nil, sseTestBucket, "obj", ssekey)
			require.NoError(t, err)
			rawKey := bytes.Repeat([]byte{'a'}, 32)
			sum := md5.Sum(rawKey)
			for _, secret := range [][]byte{
				[]byte("plaintext"),
				rawKey,
				[]byte(*testCustomerKey),
				sum[:],
				[]byte(base64.StdEncoding.EncodeToString(sum[:])),
			} {
				assert.False(t, bytes.Contains(file, secret), "the file has %q", secret)
				assert.False(t, bytes.Contains(attr, secret), "the attribute has %q", secret)
			}

			require.NoError(t, p.meta.DeleteAttribute(sseTestBucket, "obj", ssekey))
			check()
		})
	}
}

// The ETag of an object with a customer key tells nothing about its data.
func TestCustomerKeyETag(t *testing.T) {
	for name, dataIntegrityEtag := range map[string]bool{"md5": false, "data integrity": true} {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				return meta.XattrMeta{}, PosixOpts{NewDirPerm: 0755, DataIntegrityEtag: dataIntegrityEtag}
			})
			createTestBucket(t, p, sseTestBucket)
			data := sseTestData(100)

			for _, key := range []string{"obj", "dir/"} {
				data := data
				if key == "dir/" {
					data = nil
				}
				first := putWithCustomerKey(t, p, key, data).ETag
				assert.Regexp(t, `^"[0-9a-f]{32}"$`, first)
				second := putWithCustomerKey(t, p, key, data).ETag
				assert.NotEqual(t, first, second, "the same data has the same ETag")
			}

			bucket, key := sseTestBucket, "mp"
			mp, err := p.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
				Bucket: &bucket, Key: &key, SSECustomerKey: testCustomerKey,
			})
			require.NoError(t, err)
			part, err := p.UploadPart(context.Background(), &s3.UploadPartInput{
				Bucket: &bucket, Key: &key, UploadId: &mp.UploadId, PartNumber: aws.Int32(1),
				Body: bytes.NewReader(data), ContentLength: aws.Int64(int64(len(data))),
				SSECustomerKey: testCustomerKey,
			})
			require.NoError(t, err)
			assert.Regexp(t, `^"[0-9a-f]{32}"$`, *part.ETag)

			completed := []types.CompletedPart{{ETag: part.ETag, PartNumber: aws.Int32(1)}}
			res, _, err := p.CompleteMultipartUpload(context.Background(),
				completeTestUploadInput(bucket, key, mp.UploadId, completed))
			require.NoError(t, err)
			expected, err := backend.ComputeMultipartETagFromPartETags(mp.UploadId, completed)
			require.NoError(t, err)
			assert.Equal(t, expected, *res.ETag)
			got, err := getWithCustomerKey(p, key, testCustomerKey)
			require.NoError(t, err)
			assert.Equal(t, data, got)
		})
	}
}

// A bucket that blocks customer keys refuses every upload with one, and goes on
// serving what was uploaded with one.
func TestCustomerKeyBlocked(t *testing.T) {
	ctx, bucket := context.Background(), sseTestBucket
	blocked := s3err.GetAPIError(s3err.ErrSSECBlocked)
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			p.copyObjectThreshold = 1 << 30
			createTestBucket(t, p, bucket)
			data := sseTestData(100)
			putWithCustomerKey(t, p, "obj", data)
			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket, Key: aws.String("mp"), SSECustomerKey: testCustomerKey,
			})
			require.NoError(t, err)

			config, err := xml.Marshal(s3response.ServerSideEncryptionConfiguration{
				Rules: []s3response.ServerSideEncryptionRule{{
					BlockedEncryptionTypes: &s3response.BlockedEncryptionTypes{
						EncryptionType: []types.EncryptionType{types.EncryptionTypeSseC},
					},
				}},
			})
			require.NoError(t, err)
			require.NoError(t, p.PutBucketEncryption(ctx, bucket, config))

			_, err = p.PutObject(ctx, s3response.PutObjectInput{
				Bucket: &bucket, Key: aws.String("new"), Body: bytes.NewReader(data),
				ContentLength: aws.Int64(int64(len(data))), SSECustomerKey: testCustomerKey,
			})
			assert.Equal(t, blocked, err)
			source := s3response.CopyObjectInput{
				Bucket: &bucket, Key: aws.String("new"), CopySource: aws.String(bucket + "/obj"),
				ExpectedBucketOwner: aws.String(""), CopySourceSSECustomerKey: testCustomerKey,
			}
			withKey := source
			withKey.SSECustomerKey = testCustomerKey
			_, err = p.CopyObject(ctx, withKey)
			assert.Equal(t, blocked, err)
			_, err = p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket, Key: aws.String("new"), SSECustomerKey: testCustomerKey,
			})
			assert.Equal(t, blocked, err)
			_, err = p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket: &bucket, Key: aws.String("mp"), UploadId: &mp.UploadId, PartNumber: aws.Int32(1),
				Body: bytes.NewReader(data), ContentLength: aws.Int64(int64(len(data))),
				SSECustomerKey: testCustomerKey,
			})
			assert.Equal(t, blocked, err)
			_, err = p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket: &bucket, Key: aws.String("mp"), UploadId: &mp.UploadId, PartNumber: aws.Int32(1),
				CopySource: aws.String(bucket + "/obj"), CopySourceRange: aws.String(""),
				CopySourceSSECustomerKey: testCustomerKey, SSECustomerKey: testCustomerKey,
			})
			assert.Equal(t, blocked, err)

			_, err = p.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: aws.String("new")})
			assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrNoSuchKey))
			list, err := p.ListParts(ctx, &s3.ListPartsInput{
				Bucket: &bucket, Key: aws.String("mp"), UploadId: &mp.UploadId, MaxParts: aws.Int32(10),
			})
			require.NoError(t, err)
			assert.Empty(t, list.Parts)

			// the key of a copy source is one that reads
			got, err := getWithCustomerKey(p, "obj", testCustomerKey)
			require.NoError(t, err)
			assert.Equal(t, data, got)
			_, err = p.CopyObject(ctx, source)
			require.NoError(t, err)
			checkSSEObject(t, p, "new", data, true)
		})
	}
}

// A part takes the customer key of its upload, and none if the upload has
// none.
func TestCustomerKeyUploadPart(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "mp"
	keyRequired := s3err.GetAPIError(s3err.ErrSSECUploadKeyRequired)
	tests := []struct {
		name         string
		upload, part *string
		err          error
	}{
		{"no key for an upload with one", testCustomerKey, nil, keyRequired},
		{"another key", testCustomerKey, testOtherCustomerKey, s3err.GetAPIError(s3err.ErrSSECKeyMismatch)},
		{"key for an upload with none", nil, testCustomerKey, keyRequired},
		{"key of the upload", testCustomerKey, testCustomerKey, nil},
		{"no key", nil, nil, nil},
	}

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			p.copyObjectThreshold = 1 << 30
			createTestBucket(t, p, bucket)
			data := sseTestData(100)
			_, err := testPut(p, bucket, "src", data, nil, nil)
			require.NoError(t, err)

			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
						Bucket: &bucket, Key: &key, SSECustomerKey: test.upload,
					})
					require.NoError(t, err)

					_, err = p.UploadPart(ctx, &s3.UploadPartInput{
						Bucket: &bucket, Key: &key, UploadId: &mp.UploadId, PartNumber: aws.Int32(1),
						Body: bytes.NewReader(data), ContentLength: aws.Int64(int64(len(data))),
						SSECustomerKey: test.part,
					})
					assert.Equal(t, test.err, err)
					_, err = p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
						Bucket: &bucket, Key: &key, UploadId: &mp.UploadId, PartNumber: aws.Int32(2),
						CopySource: aws.String(bucket + "/src"), CopySourceRange: aws.String(""),
						SSECustomerKey: test.part,
					})
					assert.Equal(t, test.err, err)

					// a part that is refused is not stored
					list, err := p.ListParts(ctx, &s3.ListPartsInput{
						Bucket: &bucket, Key: &key, UploadId: &mp.UploadId, MaxParts: aws.Int32(10),
					})
					require.NoError(t, err)
					if test.err != nil {
						assert.Empty(t, list.Parts)
						return
					}
					require.Len(t, list.Parts, 2)
					for _, part := range list.Parts {
						assert.EqualValues(t, len(data), part.Size, "part %d", part.PartNumber)
					}
				})
			}
		})
	}
}

// The parts of an upload with checksums are listed with the customer key of
// the upload, and with none if it has none. Without checksums the key is not
// looked at.
func TestCustomerKeyListParts(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "mp"
	const sha256Sum = types.ChecksumAlgorithmSha256
	keyRequired := s3err.GetAPIError(s3err.ErrSSECListPartsKeyRequired)
	tests := []struct {
		name     string
		upload   *string
		checksum types.ChecksumAlgorithm
		request  *string
		err      error
	}{
		{"no key", testCustomerKey, sha256Sum, nil, keyRequired},
		{"another key", testCustomerKey, sha256Sum, testOtherCustomerKey, s3err.GetAPIError(s3err.ErrSSECKeyMismatch)},
		{"key of the upload", testCustomerKey, sha256Sum, testCustomerKey, nil},
		{"key for an upload with none", nil, sha256Sum, testCustomerKey, keyRequired},
		{"no key for an upload with none", nil, sha256Sum, nil, nil},
		{"no key, no checksums", testCustomerKey, "", nil, nil},
		{"another key, no checksums", testCustomerKey, "", testOtherCustomerKey, nil},
		{"key for an upload with none, no checksums", nil, "", testCustomerKey, nil},
	}

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			createTestBucket(t, p, bucket)
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					input := s3response.CreateMultipartUploadInput{
						Bucket: &bucket, Key: &key, SSECustomerKey: test.upload, ChecksumAlgorithm: test.checksum,
					}
					if test.checksum != "" {
						input.ChecksumType = types.ChecksumTypeComposite
					}
					mp, err := p.CreateMultipartUpload(ctx, input)
					require.NoError(t, err)

					_, err = p.ListParts(ctx, &s3.ListPartsInput{
						Bucket: &bucket, Key: &key, UploadId: &mp.UploadId, MaxParts: aws.Int32(10),
						SSECustomerKey: test.request,
					})
					assert.Equal(t, test.err, err)
				})
			}
		})
	}
}

// A completion takes the customer key of its upload, and needs it if the
// upload has checksums. One that is refused for its key leaves the upload as
// it was.
func TestCustomerKeyCompleteUpload(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "mp"
	tests := []struct {
		name      string
		upload    *string
		checksums bool
		refused   []*string
		accepted  *string
	}{
		{"key is not needed", testCustomerKey, false, []*string{testOtherCustomerKey}, nil},
		{"key of the upload", testCustomerKey, false, nil, testCustomerKey},
		{"key is needed for checksums", testCustomerKey, true, []*string{nil, testOtherCustomerKey}, testCustomerKey},
		{"upload without a key", nil, false, []*string{testCustomerKey}, nil},
		{"upload without a key, with checksums", nil, true, []*string{testCustomerKey}, nil},
	}

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			createTestBucket(t, p, bucket)
			data := sseTestData(100)
			sum := sha256.Sum256(data)
			checksum := base64.StdEncoding.EncodeToString(sum[:])

			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					create := s3response.CreateMultipartUploadInput{Bucket: &bucket, Key: &key, SSECustomerKey: test.upload}
					part := &s3.UploadPartInput{
						Bucket: &bucket, Key: &key, PartNumber: aws.Int32(1),
						Body: bytes.NewReader(data), ContentLength: aws.Int64(int64(len(data))),
						SSECustomerKey: test.upload,
					}
					completed := types.CompletedPart{PartNumber: aws.Int32(1)}
					if test.checksums {
						create.ChecksumAlgorithm, create.ChecksumType = types.ChecksumAlgorithmSha256, types.ChecksumTypeComposite
						part.ChecksumSHA256, completed.ChecksumSHA256 = &checksum, &checksum
					}
					mp, err := p.CreateMultipartUpload(ctx, create)
					require.NoError(t, err)
					part.UploadId = &mp.UploadId
					uploaded, err := p.UploadPart(ctx, part)
					require.NoError(t, err)
					completed.ETag = uploaded.ETag

					input := completeTestUploadInput(bucket, key, mp.UploadId, []types.CompletedPart{completed})
					for _, customerKey := range test.refused {
						input.SSECustomerKey = customerKey
						_, _, err := p.CompleteMultipartUpload(ctx, input)
						assert.Equal(t, s3err.GetAPIError(s3err.ErrSSECCompleteUploadKeyRequired), err, "key %v", getString(customerKey))
					}
					input.SSECustomerKey = test.accepted
					_, _, err = p.CompleteMultipartUpload(ctx, input)
					require.NoError(t, err)

					// a repeated completion checks a key that is sent as well
					input.SSECustomerKey = testOtherCustomerKey
					_, _, err = p.CompleteMultipartUpload(ctx, input)
					assert.Equal(t, s3err.GetAPIError(s3err.ErrSSECCompleteUploadKeyRequired), err, "repeated completion")
					input.SSECustomerKey = test.accepted
					_, _, err = p.CompleteMultipartUpload(ctx, input)
					require.NoError(t, err, "repeated completion")

					got, err := getWithCustomerKey(p, key, test.upload)
					require.NoError(t, err)
					assert.Equal(t, data, got)
				})
			}
		})
	}
}
