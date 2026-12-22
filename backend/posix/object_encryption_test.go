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
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/internal/keyring"
	"github.com/versity/versitygw/internal/sse"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

const sseTestBucket = "bucket"

// sseTestData returns size bytes that are easy to find in a file.
func sseTestData(size int) []byte {
	return bytes.Repeat([]byte("plaintext "), size/10+1)[:size]
}

// checkSSEObject checks what is returned for an object, whole and in ranges,
// and that its file, if it is encrypted, doesn't have the data.
func checkSSEObject(t *testing.T, p *Posix, key string, data []byte, encrypted bool) {
	t.Helper()
	ctx, bucket := context.Background(), sseTestBucket
	size := int64(len(data))
	var algorithm types.ServerSideEncryption
	if encrypted {
		algorithm = types.ServerSideEncryptionAes256
	}

	head, err := p.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
	require.NoError(t, err)
	assert.Equal(t, size, *head.ContentLength)
	assert.Equal(t, algorithm, head.ServerSideEncryption)

	for _, r := range [][2]int64{{0, size}, {0, 1}, {size - 1, size}, {size / 3, size / 2}, {65535, 65537}} {
		if r[0] < 0 || r[0] >= r[1] || r[1] > size {
			continue
		}
		out, err := p.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &bucket,
			Key:    &key,
			Range:  aws.String(fmt.Sprintf("bytes=%d-%d", r[0], r[1]-1)),
		})
		require.NoError(t, err)
		assert.Equal(t, algorithm, out.ServerSideEncryption)
		assert.Equal(t, fmt.Sprintf("bytes %d-%d/%d", r[0], r[1]-1, size), *out.ContentRange)
		got, err := io.ReadAll(out.Body)
		require.NoError(t, err)
		require.NoError(t, out.Body.Close())
		assert.True(t, bytes.Equal(data[r[0]:r[1]], got), "range %v: data differs", r)
	}

	list, err := p.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: &bucket, Prefix: &key, MaxKeys: aws.Int32(1), StartAfter: aws.String(""),
	})
	require.NoError(t, err)
	require.Len(t, list.Contents, 1)
	assert.Equal(t, size, *list.Contents[0].Size)

	file, err := os.ReadFile(p.ObjectPath(bucket, key))
	require.NoError(t, err)
	if encrypted {
		assert.Zero(t, len(file)%sse.BlockSize)
		assert.False(t, bytes.Contains(file, []byte("plaintext")), "the file has plaintext")
	} else {
		assert.True(t, bytes.Equal(data, file), "the file doesn't have the data as it is")
	}
}

func TestEncryptedObject(t *testing.T) {
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			p.copyObjectThreshold = 1 << 30
			createTestBucket(t, p, sseTestBucket)

			for _, size := range []int{0, 1, 4096, sse.ChunkSize, 3*sse.ChunkSize + 5} {
				data := sseTestData(size)
				out, err := testPut(p, sseTestBucket, "obj", data, nil, nil)
				require.NoError(t, err)
				assert.Equal(t, types.ServerSideEncryptionAes256, out.ServerSideEncryption)
				assert.EqualValues(t, size, *out.Size)
				assert.Equal(t, md5Etag(data), out.ETag)
				checkSSEObject(t, p, "obj", data, true)

				for _, dst := range []string{"copy", "obj"} {
					_, err = testCopy(p, sseTestBucket, "obj", dst, types.MetadataDirectiveCopy, nil, nil)
					require.NoError(t, err)
					checkSSEObject(t, p, dst, data, true)
				}
			}
		})
	}
}

// A request body can be shorter than the length it was announced with.
func TestEncryptedObjectShorterThanAnnounced(t *testing.T) {
	p, _ := newSSETestPosix(t, metaModes(t)["xattr"])
	createTestBucket(t, p, sseTestBucket)
	data := sseTestData(100)

	out, err := p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:        aws.String(sseTestBucket),
		Key:           aws.String("obj"),
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(3 * sse.ChunkSize),
	})
	require.NoError(t, err)
	assert.EqualValues(t, 100, *out.Size)
	checkSSEObject(t, p, "obj", data, true)
}

func TestEncryptedMultipartUpload(t *testing.T) {
	// moves the data of a part and leaves the offset of the object file
	// where it was, as the scoutfs move does
	moveData := func(from, to *os.File) (bool, error) {
		fi, err := to.Stat()
		if err != nil {
			return true, err
		}
		_, err = io.Copy(io.NewOffsetWriter(to, fi.Size()), from)
		return false, err
	}

	for name, mkMeta := range metaModes(t) {
		for copyName, copyFunc := range map[string]CustomCopyFunc{"": nil, " moved": moveData} {
			t.Run(name+copyName, func(t *testing.T) {
				ctx, bucket, key := context.Background(), sseTestBucket, "obj"
				p, _ := newSSETestPosix(t, mkMeta)
				p.forceNoCopyFileRange = copyFunc == nil
				createTestBucket(t, p, bucket)

				uploadID := createTestUpload(t, p, bucket, key, "", "")
				var data []byte
				var parts []types.CompletedPart
				for i, size := range []int{backend.MinPartSize + 1, backend.MinPartSize, 10} {
					body, number := sseTestData(size), int32(i+1)
					etag := uploadTestPart(t, p, bucket, key, uploadID, number, body, "")
					parts = append(parts, types.CompletedPart{ETag: &etag, PartNumber: &number})
					data = append(data, body...)

					out, got := getTestPart(t, p, getPartInput(bucket, key, uploadID, number))
					assert.Equal(t, types.ServerSideEncryptionAes256, out.ServerSideEncryption)
					assert.True(t, bytes.Equal(body, got), "part %v: data differs", number)
				}

				list, err := p.ListParts(ctx, &s3.ListPartsInput{
					Bucket: &bucket, Key: &key, UploadId: &uploadID, MaxParts: aws.Int32(10),
				})
				require.NoError(t, err)
				require.Len(t, list.Parts, 3)
				assert.EqualValues(t, backend.MinPartSize+1, list.Parts[0].Size)

				input := completeTestUploadInput(bucket, key, uploadID, parts)
				input.MpuObjectSize = aws.Int64(int64(len(data)))
				res, _, err := p.CompleteMultipartUploadWithCopy(ctx, input, copyFunc)
				require.NoError(t, err)
				assert.Equal(t, types.ServerSideEncryptionAes256, res.ServerSideEncryption)
				checkSSEObject(t, p, key, data, true)

				out, got := getTestPart(t, p, getPartInput(bucket, key, uploadID, 2))
				assert.Equal(t, types.ServerSideEncryptionAes256, out.ServerSideEncryption)
				assert.True(t, bytes.Equal(sseTestData(backend.MinPartSize), got), "completed part: data differs")
			})
		}
	}
}

// The file has all it takes to read the data.
func TestEncryptedObjectWithoutAttribute(t *testing.T) {
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			createTestBucket(t, p, sseTestBucket)
			data := sseTestData(1000)
			_, err := testPut(p, sseTestBucket, "obj", data, nil, nil)
			require.NoError(t, err)

			require.NoError(t, p.meta.DeleteAttribute(sseTestBucket, "obj", ssekey))
			got, _ := getTestObject(t, p, sseTestBucket, "obj")
			assert.Equal(t, data, got)
		})
	}
}

// Encrypted data is never returned as it is stored.
func TestEncryptedObjectCannotBeOpened(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "obj"
	p, keys := newSSETestPosix(t, metaModes(t)["xattr"])
	createTestBucket(t, p, bucket)
	data := sseTestData(1000)
	_, err := testPut(p, bucket, key, data, nil, nil)
	require.NoError(t, err)
	uploadID := createTestUpload(t, p, bucket, key, "", "")

	// a key added in front of the others seals new objects only
	writeSSEKeys(t, keys)
	_, err = p.ReloadEncryptionKeys()
	require.NoError(t, err)
	checkSSEObject(t, p, key, data, true)
	_, err = testPut(p, bucket, "new", data, nil, nil)
	require.NoError(t, err)
	checkSSEObject(t, p, "new", data, true)

	check := func(t *testing.T) {
		var apiErr s3err.APIError
		for _, rng := range []string{"", "bytes=0-1"} {
			_, err := p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key, Range: &rng})
			require.Error(t, err)
			assert.False(t, errors.As(err, &apiErr), "expected an internal error, got %v", err)
		}
		_, err := testCopy(p, bucket, key, "copy", types.MetadataDirectiveCopy, nil, nil)
		assert.Error(t, err)
		_, err = p.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: &bucket, Key: &key, UploadId: &uploadID, PartNumber: aws.Int32(1), Body: bytes.NewReader(nil),
		})
		assert.Error(t, err)
	}

	t.Run("key is gone", func(t *testing.T) {
		require.NoError(t, os.Remove(keys))
		writeSSEKeys(t, keys)
		_, err := p.ReloadEncryptionKeys()
		require.NoError(t, err)
		check(t)
	})
	t.Run("encryption is disabled", func(t *testing.T) {
		p.sseKeys = nil
		check(t)
	})
}

func TestEncryptionEnabledLater(t *testing.T) {
	ctx, bucket := context.Background(), sseTestBucket
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			p.copyObjectThreshold = 1 << 30
			createTestBucket(t, p, bucket)
			data := sseTestData(2 * sse.BlockSize)

			enabled := p.sseKeys
			p.sseKeys = nil
			out, err := testPut(p, bucket, "obj", data, nil, nil)
			require.NoError(t, err)
			assert.Empty(t, out.ServerSideEncryption)
			_, err = testCopy(p, bucket, "obj", "obj", types.MetadataDirectiveCopy, nil, nil)
			assert.Equal(t, s3err.GetAPIError(s3err.ErrInvalidCopyDest), err)
			uploadID := createTestUpload(t, p, bucket, "mp", "", "")
			p.sseKeys = enabled

			checkSSEObject(t, p, "obj", data, false)
			_, err = testCopy(p, bucket, "obj", "obj", types.MetadataDirectiveCopy, nil, nil)
			require.NoError(t, err)
			checkSSEObject(t, p, "obj", data, true)

			// an upload keeps the encryption it was created with
			etag := uploadTestPart(t, p, bucket, "mp", uploadID, 1, data, "")
			_, _, err = p.CompleteMultipartUpload(ctx, completeTestUploadInput(bucket, "mp", uploadID,
				[]types.CompletedPart{{ETag: &etag, PartNumber: aws.Int32(1)}}))
			require.NoError(t, err)
			checkSSEObject(t, p, "mp", data, false)
		})
	}
}

// A file that was rewritten outside of the gateway is served as it is.
func TestEncryptedObjectRewritten(t *testing.T) {
	p, _ := newSSETestPosix(t, metaModes(t)["xattr"])
	createTestBucket(t, p, sseTestBucket)
	_, err := testPut(p, sseTestBucket, "obj", sseTestData(1000), nil, nil)
	require.NoError(t, err)

	data := sseTestData(50)
	require.NoError(t, os.WriteFile(p.ObjectPath(sseTestBucket, "obj"), data, 0600))
	checkSSEObject(t, p, "obj", data, false)
}

// The attribute of an object can be about a file that was replaced, or one that
// is not in place yet. The object is still reported as it is.
func TestEncryptedObjectWithOtherAttribute(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "obj"
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			createTestBucket(t, p, bucket)
			putWithCustomerKey(t, p, key, sseTestData(10))
			attr, err := p.meta.RetrieveAttribute(nil, bucket, key, ssekey)
			require.NoError(t, err)
			fi, err := os.Stat(p.ObjectPath(bucket, key))
			require.NoError(t, err)
			putWithCustomerKey(t, p, key, sseTestData(100_000))

			size, err := p.objectSize(bucket, key, fi)
			require.NoError(t, err)
			assert.EqualValues(t, 100_000, size)

			require.NoError(t, p.meta.StoreAttribute(nil, bucket, key, ssekey, attr))
			input := &s3.HeadObjectInput{Bucket: &bucket, Key: &key}
			_, err = p.HeadObject(ctx, input)
			assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrSSECKeyRequired))
			input.SSECustomerKey = testCustomerKey
			head, err := p.HeadObject(ctx, input)
			require.NoError(t, err)
			assert.EqualValues(t, 100_000, *head.ContentLength)
			list, err := p.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket: &bucket, Prefix: &key, MaxKeys: aws.Int32(1), StartAfter: aws.String(""),
			})
			require.NoError(t, err)
			assert.EqualValues(t, 100_000, *list.Contents[0].Size)

			fi, err = os.Stat(p.ObjectPath(bucket, key))
			require.NoError(t, err)
			require.NoError(t, os.Remove(p.ObjectPath(bucket, key)))
			_, err = p.objectSize(bucket, key, fi)
			assert.True(t, IsEntryGone(err), "err = %v", err)
		})
	}
}

// An encrypted file that lost its end is not served as it is stored, or as a
// shorter object.
func TestEncryptedObjectTruncated(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "obj"
	p, _ := newSSETestPosix(t, metaModes(t)["xattr"])
	createTestBucket(t, p, bucket)

	uploadID := createTestUpload(t, p, bucket, key, "", "")
	var parts []types.CompletedPart
	for i, size := range []int{backend.MinPartSize, 10} {
		etag := uploadTestPart(t, p, bucket, key, uploadID, int32(i+1), sseTestData(size), "")
		parts = append(parts, types.CompletedPart{ETag: &etag, PartNumber: aws.Int32(int32(i + 1))})
	}
	sum := sha256.Sum256([]byte(key))
	part, err := os.Stat(p.ObjectPath(bucket, filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sum), uploadID, "1")))
	require.NoError(t, err)
	_, _, err = p.CompleteMultipartUpload(ctx, completeTestUploadInput(bucket, key, uploadID, parts))
	require.NoError(t, err)
	object, err := os.Stat(p.ObjectPath(bucket, key))
	require.NoError(t, err)

	for _, size := range []int64{object.Size() - 1, object.Size() - sse.BlockSize, part.Size(), 100} {
		require.NoError(t, os.Truncate(p.ObjectPath(bucket, key), size))
		_, err = p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
		assert.ErrorIs(t, err, sse.ErrInvalidFile, "GET with %d bytes", size)
		_, err = p.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
		assert.ErrorIs(t, err, sse.ErrInvalidFile, "HEAD with %d bytes", size)
	}
}

// A completion without the keys changes nothing.
func TestEncryptedUploadCompletedWithoutKeys(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "obj"
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			createTestBucket(t, p, bucket)
			uploadID := createTestUpload(t, p, bucket, key, "", "")
			data := sseTestData(100)
			etag := uploadTestPart(t, p, bucket, key, uploadID, 1, data, "")
			input := completeTestUploadInput(bucket, key, uploadID, []types.CompletedPart{{ETag: &etag, PartNumber: aws.Int32(1)}})

			keys := p.sseKeys
			p.sseKeys = nil
			for range 2 {
				_, _, err := p.CompleteMultipartUpload(ctx, input)
				assert.ErrorIs(t, err, errNoKeyFile)
			}
			p.sseKeys = keys
			_, _, err := p.CompleteMultipartUpload(ctx, input)
			require.NoError(t, err)
			checkSSEObject(t, p, key, data, true)
		})
	}
}

// While a completion has an upload renamed, parts are refused rather than
// stored as if the upload was not encrypted.
func TestUploadPartOfClaimedUpload(t *testing.T) {
	bucket, key := sseTestBucket, "obj"
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			createTestBucket(t, p, bucket)
			uploadID := createTestUpload(t, p, bucket, key, "", "")
			uploadPath := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sha256.Sum256([]byte(key))), uploadID)

			claimed := uploadPath + inProgressSuffix
			require.NoError(t, os.Rename(p.ObjectPath(bucket, uploadPath), p.ObjectPath(bucket, claimed)))
			require.NoError(t, p.meta.RenameObject(bucket, uploadPath, claimed))
			_, err := p.uploadDataKey(bucket, uploadPath, nil)
			assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), err)
		})
	}
}

func TestDamagedEncryptedObject(t *testing.T) {
	p, _ := newSSETestPosix(t, metaModes(t)["xattr"])
	createTestBucket(t, p, sseTestBucket)
	damage := func(t *testing.T, offset int64) *s3.GetObjectInput {
		t.Helper()
		key := fmt.Sprintf("obj-%d", offset)
		_, err := testPut(p, sseTestBucket, key, sseTestData(2*sse.ChunkSize), nil, nil)
		require.NoError(t, err)

		f, err := os.OpenFile(p.ObjectPath(sseTestBucket, key), os.O_RDWR, 0)
		require.NoError(t, err)
		b := make([]byte, 1)
		_, err = f.ReadAt(b, offset)
		require.NoError(t, err)
		b[0] ^= 0xff
		_, err = f.WriteAt(b, offset)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		return &s3.GetObjectInput{Bucket: aws.String(sseTestBucket), Key: &key}
	}

	t.Run("data", func(t *testing.T) {
		out, err := p.GetObject(context.Background(), damage(t, sse.ChunkSize+1000))
		require.NoError(t, err)
		defer out.Body.Close()
		_, err = io.ReadAll(out.Body)
		assert.ErrorIs(t, err, sse.ErrInvalidFile)
	})

	// without its first bytes the file doesn't tell that it is encrypted
	t.Run("header", func(t *testing.T) {
		_, err := p.GetObject(context.Background(), damage(t, 0))
		assert.ErrorIs(t, err, sse.ErrInvalidFile)
	})
}

// The version of a directory object is a file without data, which has its
// envelope in the attribute only.
func TestEncryptedDirObjectVersion(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "dir/"
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				ms, opts := mkMeta(t)
				opts.VersioningDir = t.TempDir()
				return ms, opts
			})
			createTestBucket(t, p, bucket)
			require.NoError(t, p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusEnabled))
			first, err := testPut(p, bucket, key, nil, nil, nil)
			require.NoError(t, err)
			_, err = testPut(p, bucket, key, nil, nil, nil)
			require.NoError(t, err)

			out, err := p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key, VersionId: &first.VersionID})
			require.NoError(t, err)
			defer out.Body.Close()
			data, err := io.ReadAll(out.Body)
			require.NoError(t, err)
			assert.Empty(t, data)
			assert.Equal(t, types.ServerSideEncryptionAes256, out.ServerSideEncryption)
		})
	}
}

// The file of an archived object is not read before it is restored.
func TestEncryptedObjectArchived(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "obj"
	p, _ := newSSETestPosix(t, metaModes(t)["xattr"])
	p.copyObjectThreshold = 1 << 30
	createTestBucket(t, p, bucket)
	_, err := testPut(p, bucket, key, sseTestData(1000), nil, nil)
	require.NoError(t, err)

	// what is needed of the object is not taken from the file
	fi, err := os.Stat(p.ObjectPath(bucket, key))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(p.ObjectPath(bucket, key), make([]byte, fi.Size()), 0600))

	archived := s3err.GetAPIError(s3err.ErrInvalidObjectState)
	reject := func(*os.File) error { return archived }
	for rng, want := range map[string]error{
		"":            archived,
		"bytes=0-9":   archived,
		"bytes=2000-": s3err.GetInvalidRangeErr("bytes=2000-", 1000),
	} {
		_, err := p.GetObjectWithPreReadFunc(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key, Range: &rng}, reject)
		assert.Equal(t, want, err, "range %q", rng)
	}
	_, err = p.CopyObjectWithPreReadFunc(ctx, s3response.CopyObjectInput{
		Bucket: &bucket, Key: aws.String("copy"), CopySource: aws.String(bucket + "/" + key),
		ExpectedBucketOwner: aws.String(""),
	}, reject)
	assert.Equal(t, archived, err)
}

// The data key of an object is sealed with the first key.
func TestEncryptedObjectKeyID(t *testing.T) {
	p, _ := newSSETestPosix(t, metaModes(t)["xattr"])
	createTestBucket(t, p, sseTestBucket)
	_, err := testPut(p, sseTestBucket, "dir/", nil, nil, nil)
	require.NoError(t, err)

	enc, err := p.loadEncryption(nil, sseTestBucket, "dir/")
	require.NoError(t, err)
	assert.Equal(t, p.sseKeys.Keys().First().ID(), enc.KeyID)
	assert.NotEqual(t, keyring.ID{}, enc.KeyID)

	head, err := p.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: aws.String(sseTestBucket), Key: aws.String("dir/")})
	require.NoError(t, err)
	assert.Equal(t, types.ServerSideEncryptionAes256, head.ServerSideEncryption)
}
