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
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func TestGetPartInProgress(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			bucket, key := "testbucket", "dir/obj"
			createTestBucket(t, p, bucket)

			uploadID := createTestUpload(t, p, bucket, key, "", "")
			body := partBody(1, 1000)
			etag := uploadTestPart(t, p, bucket, key, uploadID, 1, body, "")

			t.Run("whole part", func(t *testing.T) {
				res, data := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
				if !bytes.Equal(data, body) {
					t.Fatalf("part data differs from what was uploaded")
				}
				if getString(res.ETag) != etag {
					t.Fatalf("etag = %q, want %q", getString(res.ETag), etag)
				}
				if res.MultipartUploadStatus != types.MultipartUploadStatusInProgress {
					t.Fatalf("status = %q, want IN_PROGRESS", res.MultipartUploadStatus)
				}
				if res.ContentRange != nil || *res.ContentLength != 1000 {
					t.Fatalf("content range = %v, length = %v", getString(res.ContentRange), *res.ContentLength)
				}
				if res.VersionId != nil {
					t.Fatalf("version id = %q, want none", *res.VersionId)
				}
				if res.ChecksumCRC64NVME != nil {
					t.Fatalf("checksum returned without checksum mode")
				}
			})

			t.Run("range", func(t *testing.T) {
				input := getPartInput(bucket, key, uploadID, 1)
				input.Range = aws.String("bytes=10-19")
				input.ChecksumMode = types.ChecksumModeEnabled
				res, data := getTestPart(t, p, input)
				if !bytes.Equal(data, body[10:20]) {
					t.Fatalf("range data differs")
				}
				if getString(res.ContentRange) != "bytes 10-19/1000" {
					t.Fatalf("content range = %q", getString(res.ContentRange))
				}
				if res.ChecksumCRC64NVME != nil {
					t.Fatalf("checksum returned for a part of the part")
				}
			})

			t.Run("unsatisfiable range comes with the output", func(t *testing.T) {
				input := getPartInput(bucket, key, uploadID, 1)
				input.Range = aws.String("bytes=1000-")
				res, err := p.GetPart(context.Background(), input)
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrInvalidRange)) {
					t.Fatalf("expected InvalidRange, got %v", err)
				}
				if res == nil || res.MultipartUploadStatus != types.MultipartUploadStatusInProgress {
					t.Fatalf("expected the upload status with the error, got %+v", res)
				}
			})

			t.Run("default crc64nvme checksum", func(t *testing.T) {
				input := getPartInput(bucket, key, uploadID, 1)
				input.ChecksumMode = types.ChecksumModeEnabled
				res, _ := getTestPart(t, p, input)
				if getString(res.ChecksumCRC64NVME) == "" {
					t.Fatalf("expected the crc64nvme of the part")
				}

				// a range of the whole part is still the whole part
				input.Range = aws.String("bytes=0-999")
				ranged, _ := getTestPart(t, p, input)
				if getString(ranged.ChecksumCRC64NVME) != *res.ChecksumCRC64NVME {
					t.Fatalf("checksum of a full range = %q, want %q", getString(ranged.ChecksumCRC64NVME), *res.ChecksumCRC64NVME)
				}
			})

			t.Run("missing part comes with the output", func(t *testing.T) {
				res, err := p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, 2))
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchPart)) {
					t.Fatalf("expected NoSuchPart, got %v", err)
				}
				if res == nil || res.MultipartUploadStatus != types.MultipartUploadStatusInProgress {
					t.Fatalf("expected the upload status with the error, got %+v", res)
				}
			})

			t.Run("empty part", func(t *testing.T) {
				uploadTestPart(t, p, bucket, key, uploadID, 3, nil, "")
				res, data := getTestPart(t, p, getPartInput(bucket, key, uploadID, 3))
				if len(data) != 0 || *res.ContentLength != 0 {
					t.Fatalf("expected an empty part, got %v bytes", len(data))
				}
				if getString(res.ETag) != emptyMD5 {
					t.Fatalf("etag = %q, want %q", getString(res.ETag), emptyMD5)
				}
			})

			t.Run("no such upload", func(t *testing.T) {
				for name, input := range map[string]*s3.GetPartInput{
					"unknown upload id":   getPartInput(bucket, key, "9a3a6f0c-8a47-4f0e-9d6c-0a2c4d1b7e55", 1),
					"malformed upload id": getPartInput(bucket, key, "../"+uploadID, 1),
					"another key":         getPartInput(bucket, key+"x", uploadID, 1),
				} {
					res, err := p.GetPart(context.Background(), input)
					if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)) {
						t.Fatalf("%v: expected NoSuchUpload, got %v", name, err)
					}
					if res != nil {
						t.Fatalf("%v: expected no output, got %+v", name, res)
					}
				}
			})

			t.Run("no such bucket", func(t *testing.T) {
				_, err := p.GetPart(context.Background(), getPartInput("nobucket", key, uploadID, 1))
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchBucket)) {
					t.Fatalf("expected NoSuchBucket, got %v", err)
				}
			})

			t.Run("aborted upload", func(t *testing.T) {
				aborted := createTestUpload(t, p, bucket, key, "", "")
				uploadTestPart(t, p, bucket, key, aborted, 1, body, "")
				err := p.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{
					Bucket:   &bucket,
					Key:      &key,
					UploadId: &aborted,
				})
				if err != nil {
					t.Fatalf("abort upload: %v", err)
				}

				_, err = p.GetPart(context.Background(), getPartInput(bucket, key, aborted, 1))
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)) {
					t.Fatalf("expected NoSuchUpload, got %v", err)
				}
			})
		})
	}
}

func TestGetPartCompleted(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			bucket, key := "testbucket", "obj"
			createTestBucket(t, p, bucket)

			uploadID := createTestUpload(t, p, bucket, key, "", "")
			bodies := [][]byte{partBody(1, backend.MinPartSize), partBody(2, backend.MinPartSize), partBody(3, 1000)}
			var parts []types.CompletedPart
			for i, body := range bodies {
				etag := uploadTestPart(t, p, bucket, key, uploadID, int32(i+1), body, "")
				parts = append(parts, types.CompletedPart{ETag: &etag, PartNumber: aws.Int32(int32(i + 1))})
			}
			// a part that is uploaded but left out of the completed object
			uploadTestPart(t, p, bucket, key, uploadID, 4, partBody(4, 10), "")
			completeTestUpload(t, p, bucket, key, uploadID, parts)

			t.Run("parts keep their data and etag", func(t *testing.T) {
				for i, body := range bodies {
					res, data := getTestPart(t, p, getPartInput(bucket, key, uploadID, int32(i+1)))
					if !bytes.Equal(data, body) {
						t.Fatalf("part %v data differs from what was uploaded", i+1)
					}
					if getString(res.ETag) != *parts[i].ETag {
						t.Fatalf("part %v etag = %q, want %q", i+1, getString(res.ETag), *parts[i].ETag)
					}
					if res.MultipartUploadStatus != types.MultipartUploadStatusCompleted {
						t.Fatalf("status = %q, want COMPLETED", res.MultipartUploadStatus)
					}
					if res.ContentRange != nil {
						t.Fatalf("content range = %q for a whole part", *res.ContentRange)
					}
				}
			})

			t.Run("range is relative to the part", func(t *testing.T) {
				input := getPartInput(bucket, key, uploadID, 2)
				input.Range = aws.String("bytes=-5")
				res, data := getTestPart(t, p, input)
				if !bytes.Equal(data, bodies[1][len(bodies[1])-5:]) {
					t.Fatalf("range data differs")
				}
				want := fmt.Sprintf("bytes %v-%v/%v", backend.MinPartSize-5, backend.MinPartSize-1, backend.MinPartSize)
				if getString(res.ContentRange) != want {
					t.Fatalf("content range = %q, want %q", getString(res.ContentRange), want)
				}
				if getString(res.ETag) != *parts[1].ETag {
					t.Fatalf("etag of a range = %q, want the part's %q", getString(res.ETag), *parts[1].ETag)
				}
			})

			t.Run("no checksum of a full object checksum's part", func(t *testing.T) {
				input := getPartInput(bucket, key, uploadID, 1)
				input.ChecksumMode = types.ChecksumModeEnabled
				res, _ := getTestPart(t, p, input)
				if res.ChecksumCRC64NVME != nil {
					t.Fatalf("checksum = %q, want none", *res.ChecksumCRC64NVME)
				}
			})

			t.Run("part left out of the object", func(t *testing.T) {
				res, err := p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, 4))
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchPart)) {
					t.Fatalf("expected NoSuchPart, got %v", err)
				}
				if res == nil || res.MultipartUploadStatus != types.MultipartUploadStatusCompleted {
					t.Fatalf("expected the upload status with the error, got %+v", res)
				}
			})

			t.Run("another upload of the key", func(t *testing.T) {
				other := createTestUpload(t, p, bucket, key, "", "")
				body := partBody(9, 100)
				uploadTestPart(t, p, bucket, key, other, 1, body, "")

				res, data := getTestPart(t, p, getPartInput(bucket, key, other, 1))
				if res.MultipartUploadStatus != types.MultipartUploadStatusInProgress || !bytes.Equal(data, body) {
					t.Fatalf("expected the part of the upload in progress")
				}
				res, data = getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
				if res.MultipartUploadStatus != types.MultipartUploadStatusCompleted || !bytes.Equal(data, bodies[0]) {
					t.Fatalf("expected the part of the completed upload")
				}
			})

			t.Run("replaced object", func(t *testing.T) {
				_, err := testPut(p, bucket, key, []byte("new"), nil, nil)
				if err != nil {
					t.Fatalf("put object: %v", err)
				}
				res, err := p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, 1))
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)) || res != nil {
					t.Fatalf("expected NoSuchUpload without an output, got %+v, %v", res, err)
				}
			})
		})
	}
}

func TestGetPartCompositeChecksum(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			bucket, key := "testbucket", "obj"
			createTestBucket(t, p, bucket)

			uploadID := createTestUpload(t, p, bucket, key, types.ChecksumAlgorithmSha256, types.ChecksumTypeComposite)
			body := partBody(1, 1000)
			sum := sha256.Sum256(body)
			checksum := base64.StdEncoding.EncodeToString(sum[:])
			etag := uploadTestPart(t, p, bucket, key, uploadID, 1, body, checksum)

			input := getPartInput(bucket, key, uploadID, 1)
			input.ChecksumMode = types.ChecksumModeEnabled

			res, _ := getTestPart(t, p, input)
			if getString(res.ChecksumSHA256) != checksum {
				t.Fatalf("in progress checksum = %q, want %q", getString(res.ChecksumSHA256), checksum)
			}

			completeTestUpload(t, p, bucket, key, uploadID, []types.CompletedPart{
				{ETag: &etag, PartNumber: aws.Int32(1), ChecksumSHA256: &checksum},
			})

			res, _ = getTestPart(t, p, input)
			if res.MultipartUploadStatus != types.MultipartUploadStatusCompleted {
				t.Fatalf("status = %q, want COMPLETED", res.MultipartUploadStatus)
			}
			if getString(res.ChecksumSHA256) != checksum {
				t.Fatalf("completed checksum = %q, want %q", getString(res.ChecksumSHA256), checksum)
			}

			input.Range = aws.String("bytes=0-9")
			res, _ = getTestPart(t, p, input)
			if res.ChecksumSHA256 != nil {
				t.Fatalf("checksum returned for a part of the part")
			}
		})
	}
}

func TestGetPartNonConsecutiveParts(t *testing.T) {
	p := newTestPosix(t, metaModes(t)["xattr"])
	bucket, key := "testbucket", "obj"
	createTestBucket(t, p, bucket)

	uploadID := createTestUpload(t, p, bucket, key, "", "")
	first := uploadTestPart(t, p, bucket, key, uploadID, 1, partBody(1, backend.MinPartSize), "")
	third := uploadTestPart(t, p, bucket, key, uploadID, 3, partBody(3, 100), "")
	completeTestUpload(t, p, bucket, key, uploadID, []types.CompletedPart{
		{ETag: &first, PartNumber: aws.Int32(1)},
		{ETag: &third, PartNumber: aws.Int32(3)},
	})

	if mpMeta := readTestMpMetadata(t, p, bucket, key); mpMeta.Consecutive {
		t.Fatalf("an upload completed with parts 1 and 3 is stored as consecutive")
	}

	for _, partNumber := range []int32{1, 2, 3, 4} {
		res, err := p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, partNumber))
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrGetPartNonConsecutiveParts)) {
			t.Fatalf("part %v: expected UnsupportedOperation, got %v", partNumber, err)
		}
		if res == nil || res.MultipartUploadStatus != types.MultipartUploadStatusCompleted {
			t.Fatalf("part %v: expected the upload status with the error, got %+v", partNumber, res)
		}
	}
}

// Multipart metadata stored before GetPart doesn't tell whether the upload
// was completed with consecutive part numbers, so its parts aren't served by
// their offsets: part 2 of an upload completed with parts 1 and 3 would be
// part 3.
func TestGetPartLegacyMpMetadata(t *testing.T) {
	for _, completed := range [][]int32{{1, 2}, {1, 3}} {
		t.Run(fmt.Sprint(completed), func(t *testing.T) {
			p := newTestPosix(t, metaModes(t)["xattr"])
			bucket, key := "testbucket", "obj"
			createTestBucket(t, p, bucket)

			uploadID := createTestUpload(t, p, bucket, key, "", "")
			var parts []types.CompletedPart
			for i, partNumber := range completed {
				size := 100
				if i < len(completed)-1 {
					size = backend.MinPartSize
				}
				etag := uploadTestPart(t, p, bucket, key, uploadID, partNumber, partBody(byte(partNumber), size), "")
				parts = append(parts, types.CompletedPart{ETag: &etag, PartNumber: aws.Int32(partNumber)})
			}
			completeTestUpload(t, p, bucket, key, uploadID, parts)

			// the metadata as an earlier release stored it
			mpMeta := readTestMpMetadata(t, p, bucket, key)
			legacy, err := backend.CompressData(fmt.Appendf(nil, `{"uploadId":%q,"parts":[%v,%v]}`,
				mpMeta.UploadID, mpMeta.Parts[0], mpMeta.Parts[1]))
			if err != nil {
				t.Fatalf("compress metadata: %v", err)
			}
			err = p.meta.StoreAttribute(nil, bucket, key, mpMetaKey, legacy)
			if err != nil {
				t.Fatalf("store multipart metadata: %v", err)
			}

			for _, partNumber := range []int32{1, 2, 3} {
				res, err := p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, partNumber))
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrGetPartNonConsecutiveParts)) {
					t.Fatalf("part %v: expected UnsupportedOperation, got %v", partNumber, err)
				}
				if res == nil || res.MultipartUploadStatus != types.MultipartUploadStatusCompleted {
					t.Fatalf("part %v: expected the upload status with the error, got %+v", partNumber, res)
				}
			}
		})
	}
}

func TestGetPartDataIntegrityEtag(t *testing.T) {
	p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
		return meta.XattrMeta{}, PosixOpts{NewDirPerm: 0755, DataIntegrityEtag: true}
	})
	bucket, key := "testbucket", "obj"
	createTestBucket(t, p, bucket)

	uploadID := createTestUpload(t, p, bucket, key, "", "")
	body := partBody(1, 1000)
	etag := uploadTestPart(t, p, bucket, key, uploadID, 1, body, "")

	res, _ := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
	if getString(res.ETag) != etag {
		t.Fatalf("in progress etag = %q, want %q", getString(res.ETag), etag)
	}

	completeTestUpload(t, p, bucket, key, uploadID, []types.CompletedPart{{ETag: &etag, PartNumber: aws.Int32(1)}})

	res, data := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
	if getString(res.ETag) != etag {
		t.Fatalf("completed etag = %q, want %q", getString(res.ETag), etag)
	}
	if !bytes.Equal(data, body) {
		t.Fatalf("part data differs from what was uploaded")
	}
}

func TestGetPartVersions(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newVersionedTestPosix(t, mkMeta)
			ctx := context.Background()
			bucket, key := "testbucket", "obj"
			createTestBucket(t, p, bucket)

			body := partBody(1, 1000)
			complete := func() (string, string) {
				uploadID := createTestUpload(t, p, bucket, key, "", "")
				etag := uploadTestPart(t, p, bucket, key, uploadID, 1, body, "")
				_, versionID, err := p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
					Bucket:          &bucket,
					Key:             &key,
					UploadId:        &uploadID,
					MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{ETag: &etag, PartNumber: aws.Int32(1)}}},
				})
				if err != nil {
					t.Fatalf("complete upload: %v", err)
				}
				return uploadID, versionID
			}
			expectVersion := func(uploadID, want string) {
				t.Helper()
				res, data := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
				if getString(res.VersionId) != want {
					t.Fatalf("version id = %q, want %q", getString(res.VersionId), want)
				}
				if !bytes.Equal(data, body) {
					t.Fatalf("part data differs from what was uploaded")
				}
			}

			// completed before the bucket was ever versioned
			unversioned, _ := complete()
			res, _ := getTestPart(t, p, getPartInput(bucket, key, unversioned, 1))
			if res.VersionId != nil {
				t.Fatalf("version id = %q in a bucket that was never versioned", *res.VersionId)
			}

			err := p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusEnabled)
			if err != nil {
				t.Fatalf("enable versioning: %v", err)
			}
			expectVersion(unversioned, nullVersionId)

			uploadID, versionID := complete()
			if versionID == "" {
				t.Fatalf("expected the completed upload to have a version id")
			}
			expectVersion(uploadID, versionID)
			// the object it replaced is kept as the null version
			expectVersion(unversioned, nullVersionId)

			// a newer version leaves the upload's version readable
			_, err = testPut(p, bucket, key, []byte("newer"), nil, nil)
			if err != nil {
				t.Fatalf("put object: %v", err)
			}
			expectVersion(uploadID, versionID)

			// and so does a delete marker
			_, err = p.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
			if err != nil {
				t.Fatalf("delete object: %v", err)
			}
			expectVersion(uploadID, versionID)

			_, err = p.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &key, VersionId: &versionID})
			if err != nil {
				t.Fatalf("delete object version: %v", err)
			}
			_, err = p.GetPart(ctx, getPartInput(bucket, key, uploadID, 1))
			if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)) {
				t.Fatalf("expected NoSuchUpload for a deleted version, got %v", err)
			}
		})
	}
}

// TestGetPartUploadBeingCompleted checks an upload whose directory is
// claimed by a CompleteMultipartUpload that hasn't linked the object yet.
func TestGetPartUploadBeingCompleted(t *testing.T) {
	p := newTestPosix(t, metaModes(t)["xattr"])
	bucket, key := "testbucket", "obj"
	createTestBucket(t, p, bucket)

	uploadID := createTestUpload(t, p, bucket, key, "", "")
	body := partBody(1, 1000)
	etag := uploadTestPart(t, p, bucket, key, uploadID, 1, body, "")

	objdir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sha256.Sum256([]byte(key))))
	uploadDir := p.ObjectPath(bucket, filepath.Join(objdir, uploadID))
	claimedName := uploadID + ".0123456789abcdef-1" + inProgressSuffix
	claimed := p.ObjectPath(bucket, filepath.Join(objdir, claimedName))

	err := os.Rename(uploadDir, claimed)
	if err != nil {
		t.Fatalf("claim upload: %v", err)
	}

	// the parts are still read, as parts of an upload in progress
	res, data := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
	if res.MultipartUploadStatus != types.MultipartUploadStatusInProgress {
		t.Fatalf("status = %q, want IN_PROGRESS", res.MultipartUploadStatus)
	}
	if !bytes.Equal(data, body) || getString(res.ETag) != etag {
		t.Fatalf("part of a claimed upload differs from what was uploaded")
	}
	res, err = p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, 2))
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchPart)) || res == nil {
		t.Fatalf("expected NoSuchPart with an output, got %+v, %v", res, err)
	}

	// a part that can't be read there isn't reported gone: the upload is
	// about to be an object
	partPath := filepath.Join(objdir, claimedName, "1")
	err = p.meta.DeleteAttribute(bucket, partPath, etagkey)
	if err != nil {
		t.Fatalf("delete part etag: %v", err)
	}
	res, err = p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, 1))
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrSlowDown)) || res != nil {
		t.Fatalf("expected SlowDown without an output, got %+v, %v", res, err)
	}
	err = p.meta.StoreAttribute(nil, bucket, partPath, etagkey, []byte(etag))
	if err != nil {
		t.Fatalf("store part etag: %v", err)
	}

	// a failed completion gives the directory back
	err = os.Rename(claimed, uploadDir)
	if err != nil {
		t.Fatalf("release upload: %v", err)
	}
	_, data = getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
	if !bytes.Equal(data, body) {
		t.Fatalf("part data differs from what was uploaded")
	}
}

// TestGetPartRaceUploadPart reads a part while it's being replaced. Every
// read has to be of one upload of the part: its data in one piece, with the
// ETag that belongs to it.
func TestGetPartRaceUploadPart(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			bucket, key := "testbucket", "obj"
			createTestBucket(t, p, bucket)

			uploadID := createTestUpload(t, p, bucket, key, "", "")
			// a part written in more than one piece
			const size = 64 * 1024
			uploadTestPart(t, p, bucket, key, uploadID, 1, partBody(0, size), "")

			stop := make(chan struct{})
			var writers sync.WaitGroup
			for w := range 2 {
				writers.Add(1)
				go func() {
					defer writers.Done()
					for i := 0; ; i++ {
						select {
						case <-stop:
							return
						default:
						}
						body := partBody(byte(w*50+i%50), size)
						_, err := p.UploadPart(context.Background(), &s3.UploadPartInput{
							Bucket:        &bucket,
							Key:           &key,
							UploadId:      &uploadID,
							PartNumber:    aws.Int32(1),
							ContentLength: aws.Int64(size),
							Body:          bytes.NewReader(body),
						})
						if err != nil {
							t.Errorf("upload part: %v", err)
							return
						}
					}
				}()
			}

			var readers sync.WaitGroup
			for range 4 {
				readers.Add(1)
				go func() {
					defer readers.Done()
					for range 25 {
						res, err := p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, 1))
						if err != nil {
							t.Errorf("get part: %v", err)
							return
						}
						data, err := io.ReadAll(res.Body)
						res.Body.Close()
						if err != nil {
							t.Errorf("read part: %v", err)
							return
						}
						if len(data) != size || !bytes.Equal(data, partBody(data[0], size)) {
							t.Errorf("part read in pieces of different uploads")
							return
						}
						// The ETag is the one of the file read when its attributes
						// are read from the open file. The sidecar stores them by
						// path, and so does macOS read them.
						if mode == "xattr" && runtime.GOOS != "darwin" && getString(res.ETag) != md5Etag(data) {
							t.Errorf("etag %v doesn't belong to the data read", getString(res.ETag))
							return
						}
					}
				}()
			}

			readers.Wait()
			close(stop)
			writers.Wait()
		})
	}
}

// TestGetPartRaceAbort reads a part while its upload is aborted: the part
// is either read in full or reported gone, never anything else.
func TestGetPartRaceAbort(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			bucket, key := "testbucket", "obj"
			createTestBucket(t, p, bucket)
			body := partBody(1, 64*1024)

			for range 10 {
				uploadID := createTestUpload(t, p, bucket, key, "", "")
				uploadTestPart(t, p, bucket, key, uploadID, 1, body, "")

				start := make(chan struct{})
				var wg sync.WaitGroup
				for range 4 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						for range 5 {
							res, err := p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, 1))
							if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)) ||
								errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchPart)) {
								continue
							}
							if err != nil {
								t.Errorf("get part: %v", err)
								return
							}
							data, err := io.ReadAll(res.Body)
							res.Body.Close()
							if err != nil || !bytes.Equal(data, body) {
								t.Errorf("part of an aborted upload read wrong: %v", err)
								return
							}
						}
					}()
				}

				close(start)
				err := p.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{
					Bucket:   &bucket,
					Key:      &key,
					UploadId: &uploadID,
				})
				if err != nil {
					t.Fatalf("abort upload: %v", err)
				}
				wg.Wait()
			}
		})
	}
}

// TestGetPartRaceComplete reads a part while its upload is completed: it's
// read from the upload or from the object, with the same data and ETag, or
// the read is told to come back while the object is assembled.
func TestGetPartRaceComplete(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			bucket := "testbucket"
			createTestBucket(t, p, bucket)
			body := partBody(1, 64*1024)

			for i := range 10 {
				key := fmt.Sprintf("obj-%v", i)
				uploadID := createTestUpload(t, p, bucket, key, "", "")
				etag := uploadTestPart(t, p, bucket, key, uploadID, 1, body, "")

				start := make(chan struct{})
				var wg sync.WaitGroup
				for range 4 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						for range 5 {
							res, err := p.GetPart(context.Background(), getPartInput(bucket, key, uploadID, 1))
							if errors.Is(err, s3err.GetAPIError(s3err.ErrSlowDown)) {
								continue
							}
							if err != nil {
								t.Errorf("get part: %v", err)
								return
							}
							data, err := io.ReadAll(res.Body)
							res.Body.Close()
							if err != nil || !bytes.Equal(data, body) {
								t.Errorf("part of a completed upload read wrong: %v", err)
								return
							}
							if getString(res.ETag) != etag {
								t.Errorf("etag = %q (%v), want %q", getString(res.ETag), res.MultipartUploadStatus, etag)
								return
							}
						}
					}()
				}

				close(start)
				completeTestUpload(t, p, bucket, key, uploadID, []types.CompletedPart{{ETag: &etag, PartNumber: aws.Int32(1)}})
				wg.Wait()

				res, _ := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
				if res.MultipartUploadStatus != types.MultipartUploadStatusCompleted {
					t.Fatalf("status = %q after the completion, want COMPLETED", res.MultipartUploadStatus)
				}
			}
		})
	}
}

// TestGetPartStoredETags checks that the ETags of the parts are stored with
// the object of a completed upload, and that GetPart answers with them.
func TestGetPartStoredETags(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			bucket, key := "testbucket", "obj"
			createTestBucket(t, p, bucket)

			uploadID := createTestUpload(t, p, bucket, key, "", "")
			first := uploadTestPart(t, p, bucket, key, uploadID, 1, partBody(1, backend.MinPartSize), "")
			second := uploadTestPart(t, p, bucket, key, uploadID, 2, partBody(2, 1000), "")
			completeTestUpload(t, p, bucket, key, uploadID, []types.CompletedPart{
				{ETag: &first, PartNumber: aws.Int32(1)},
				{ETag: &second, PartNumber: aws.Int32(2)},
			})

			mpMeta := readTestMpMetadata(t, p, bucket, key)
			if !slices.Equal(mpMeta.ETags, []string{first, second}) {
				t.Fatalf("stored etags = %v, want %v", mpMeta.ETags, []string{first, second})
			}

			// the stored ETag is the answer: the part isn't read for another
			mpMeta.ETags[1] = `"stored-etag"`
			storeTestMpMetadata(t, p, bucket, key, mpMeta)

			res, _ := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
			if getString(res.ETag) != first {
				t.Fatalf("part 1 etag = %q, want %q", getString(res.ETag), first)
			}
			res, _ = getTestPart(t, p, getPartInput(bucket, key, uploadID, 2))
			if getString(res.ETag) != mpMeta.ETags[1] {
				t.Fatalf("part 2 etag = %q, want the stored %q", getString(res.ETag), mpMeta.ETags[1])
			}
		})
	}
}

// smallAttrMeta stores attributes too small for the multipart metadata of an
// object with the ETags of its parts, and with noMpMeta for any of it. The
// metadata is refused with err, or with no space when err is nil.
type smallAttrMeta struct {
	meta.XattrMeta
	noMpMeta bool
	err      error
}

func (m smallAttrMeta) WithRootDir(rootdir string) meta.MetadataStorer {
	m.XattrMeta = m.XattrMeta.WithRootDir(rootdir).(meta.XattrMeta)
	return m
}

func (m smallAttrMeta) StoreAttribute(f *os.File, bucket, object, attribute string, value []byte) error {
	if attribute == mpMetaKey {
		mpMeta, err := backend.UnmarshalMpUploadMetadata(value, false)
		if err != nil {
			return err
		}
		if m.noMpMeta || len(mpMeta.ETags) != 0 {
			if m.err != nil {
				return m.err
			}
			return s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
	}
	return m.XattrMeta.StoreAttribute(f, bucket, object, attribute, value)
}

// TestGetPartETagsNotStored checks an object whose multipart metadata doesn't
// fit with the ETags of its parts: the upload is completed all the same, and
// the ETag of a part is computed from its data.
func TestGetPartETagsNotStored(t *testing.T) {
	for _, dataIntegrityEtag := range []bool{false, true} {
		t.Run(fmt.Sprintf("data integrity etag %v", dataIntegrityEtag), func(t *testing.T) {
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				return smallAttrMeta{}, PosixOpts{NewDirPerm: 0755, DataIntegrityEtag: dataIntegrityEtag}
			})
			bucket, key := "testbucket", "obj"
			createTestBucket(t, p, bucket)

			uploadID := createTestUpload(t, p, bucket, key, "", "")
			bodies := [][]byte{partBody(1, backend.MinPartSize), partBody(2, 1000)}
			var parts []types.CompletedPart
			for i, body := range bodies {
				etag := uploadTestPart(t, p, bucket, key, uploadID, int32(i+1), body, "")
				parts = append(parts, types.CompletedPart{ETag: &etag, PartNumber: aws.Int32(int32(i + 1))})
			}
			completeTestUpload(t, p, bucket, key, uploadID, parts)

			mpMeta := readTestMpMetadata(t, p, bucket, key)
			if len(mpMeta.ETags) != 0 || len(mpMeta.Parts) != len(parts) {
				t.Fatalf("stored metadata = %+v, want the part offsets without etags", mpMeta)
			}

			for i, body := range bodies {
				res, data := getTestPart(t, p, getPartInput(bucket, key, uploadID, int32(i+1)))
				if getString(res.ETag) != *parts[i].ETag {
					t.Fatalf("part %v etag = %q, want %q", i+1, getString(res.ETag), *parts[i].ETag)
				}
				if !bytes.Equal(data, body) {
					t.Fatalf("part %v data differs from what was uploaded", i+1)
				}
			}
		})
	}

	// only an error of the metadata's size is worked around
	for _, tc := range []struct {
		err      error
		complete bool
	}{
		{syscall.ENOSPC, true},
		{syscall.E2BIG, true},
		{syscall.ERANGE, true},
		{syscall.EIO, false},
		{syscall.EACCES, false},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				return smallAttrMeta{err: tc.err}, PosixOpts{NewDirPerm: 0755}
			})
			bucket, key := "testbucket", "obj"
			createTestBucket(t, p, bucket)

			uploadID := createTestUpload(t, p, bucket, key, "", "")
			etag := uploadTestPart(t, p, bucket, key, uploadID, 1, partBody(1, 1000), "")
			_, _, err := p.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
				Bucket:          &bucket,
				Key:             &key,
				UploadId:        &uploadID,
				MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{ETag: &etag, PartNumber: aws.Int32(1)}}},
			})
			if tc.complete {
				if err != nil {
					t.Fatalf("complete multipart upload: %v", err)
				}
				if mpMeta := readTestMpMetadata(t, p, bucket, key); len(mpMeta.ETags) != 0 {
					t.Fatalf("stored metadata = %+v, want it without the etags", mpMeta)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected the upload not to complete with %v", tc.err)
			}
			res, _ := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
			if res.MultipartUploadStatus != types.MultipartUploadStatusInProgress {
				t.Fatalf("expected the upload still in progress, got status %q", res.MultipartUploadStatus)
			}
		})
	}

	// the ETags are the only part of the metadata an upload completes without
	t.Run("no metadata fits", func(t *testing.T) {
		p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
			return smallAttrMeta{noMpMeta: true}, PosixOpts{NewDirPerm: 0755}
		})
		bucket, key := "testbucket", "obj"
		createTestBucket(t, p, bucket)

		uploadID := createTestUpload(t, p, bucket, key, "", "")
		body := partBody(1, 1000)
		etag := uploadTestPart(t, p, bucket, key, uploadID, 1, body, "")

		_, _, err := p.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
			Bucket:          &bucket,
			Key:             &key,
			UploadId:        &uploadID,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{ETag: &etag, PartNumber: aws.Int32(1)}}},
		})
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)) {
			t.Fatalf("expected the upload not to complete without its metadata, got %v", err)
		}

		// and stays as it was
		res, data := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
		if res.MultipartUploadStatus != types.MultipartUploadStatusInProgress || !bytes.Equal(data, body) {
			t.Fatalf("expected the part of the upload still in progress, got status %q", res.MultipartUploadStatus)
		}
	})
}

// crowdedAttrMeta has no room for the tags of an object next to the ETags of
// its parts, and with noTags for no tags at all
type crowdedAttrMeta struct {
	meta.XattrMeta
	noTags bool
}

func (m crowdedAttrMeta) WithRootDir(rootdir string) meta.MetadataStorer {
	m.XattrMeta = m.XattrMeta.WithRootDir(rootdir).(meta.XattrMeta)
	return m
}

func (m crowdedAttrMeta) StoreAttribute(f *os.File, bucket, object, attribute string, value []byte) error {
	if attribute == tagHdr {
		if m.noTags {
			return s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
		b, err := m.XattrMeta.RetrieveAttribute(f, bucket, object, mpMetaKey)
		if err == nil {
			mpMeta, err := backend.UnmarshalMpUploadMetadata(b, false)
			if err != nil {
				return err
			}
			if len(mpMeta.ETags) != 0 {
				return s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
			}
		}
	}
	return m.XattrMeta.StoreAttribute(f, bucket, object, attribute, value)
}

// TestGetPartETagsMakeRoom checks that the stored ETags of the parts never
// keep another attribute of the object from being stored: they are dropped
// for it, and the ETag of a part is computed from then on.
func TestGetPartETagsMakeRoom(t *testing.T) {
	complete := func(t *testing.T, p *Posix, bucket, key string) (string, string) {
		uploadID := createTestUpload(t, p, bucket, key, "", "")
		etag := uploadTestPart(t, p, bucket, key, uploadID, 1, partBody(1, 1000), "")
		completeTestUpload(t, p, bucket, key, uploadID, []types.CompletedPart{{ETag: &etag, PartNumber: aws.Int32(1)}})
		return uploadID, etag
	}
	tags := map[string]string{"key": "value"}

	t.Run("etags dropped for the tags", func(t *testing.T) {
		p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
			return crowdedAttrMeta{}, PosixOpts{NewDirPerm: 0755}
		})
		bucket, key := "testbucket", "obj"
		createTestBucket(t, p, bucket)
		uploadID, etag := complete(t, p, bucket, key)

		if mpMeta := readTestMpMetadata(t, p, bucket, key); len(mpMeta.ETags) != 1 {
			t.Fatalf("stored metadata = %+v, want the etag of the part", mpMeta)
		}

		_, err := p.PutObjectTagging(context.Background(), bucket, key, "", tags)
		if err != nil {
			t.Fatalf("put object tagging: %v", err)
		}
		got, err := p.GetObjectTagging(context.Background(), bucket, key, "")
		if err != nil || got["key"] != "value" {
			t.Fatalf("object tags = %v, %v", got, err)
		}

		mpMeta := readTestMpMetadata(t, p, bucket, key)
		if len(mpMeta.ETags) != 0 || len(mpMeta.Parts) != 1 || mpMeta.UploadID != uploadID {
			t.Fatalf("stored metadata = %+v, want it without the etags only", mpMeta)
		}
		res, _ := getTestPart(t, p, getPartInput(bucket, key, uploadID, 1))
		if getString(res.ETag) != etag {
			t.Fatalf("etag = %q, want %q", getString(res.ETag), etag)
		}
	})

	// only a lack of room that the ETags can make up for is worked around
	t.Run("no room without etags either", func(t *testing.T) {
		p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
			return crowdedAttrMeta{noTags: true}, PosixOpts{NewDirPerm: 0755}
		})
		bucket, key := "testbucket", "obj"
		createTestBucket(t, p, bucket)
		complete(t, p, bucket, key)

		_, err := p.PutObjectTagging(context.Background(), bucket, key, "", tags)
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)) {
			t.Fatalf("expected the tags not to be stored, got %v", err)
		}

		_, err = testPut(p, bucket, "plain", []byte("data"), nil, nil)
		if err != nil {
			t.Fatalf("put object: %v", err)
		}
		_, err = p.PutObjectTagging(context.Background(), bucket, "plain", "", tags)
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)) {
			t.Fatalf("expected the tags of a plain object not to be stored, got %v", err)
		}
	})
}

func getPartInput(bucket, key, uploadID string, partNumber int32) *s3.GetPartInput {
	return &s3.GetPartInput{
		Bucket:     &bucket,
		Key:        &key,
		UploadId:   &uploadID,
		PartNumber: &partNumber,
	}
}

func getTestPart(t *testing.T, p *Posix, input *s3.GetPartInput) (*s3.GetPartOutput, []byte) {
	t.Helper()
	res, err := p.GetPart(context.Background(), input)
	if err != nil {
		t.Fatalf("get part: %v", err)
	}
	defer res.Body.Close()

	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read part: %v", err)
	}
	if int64(len(data)) != *res.ContentLength {
		t.Fatalf("read %v bytes, content length is %v", len(data), *res.ContentLength)
	}
	return res, data
}

func createTestUpload(t *testing.T, p *Posix, bucket, key string, algo types.ChecksumAlgorithm, checksumType types.ChecksumType) string {
	t.Helper()
	mp, err := p.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket:            &bucket,
		Key:               &key,
		ChecksumAlgorithm: algo,
		ChecksumType:      checksumType,
	})
	if err != nil {
		t.Fatalf("create multipart upload: %v", err)
	}
	return mp.UploadId
}

// uploadTestPart uploads a part, with its sha256 checksum when one is given,
// and returns its ETag
func uploadTestPart(t *testing.T, p *Posix, bucket, key, uploadID string, partNumber int32, body []byte, sha256Sum string) string {
	t.Helper()
	input := &s3.UploadPartInput{
		Bucket:        &bucket,
		Key:           &key,
		UploadId:      &uploadID,
		PartNumber:    &partNumber,
		ContentLength: aws.Int64(int64(len(body))),
		Body:          bytes.NewReader(body),
	}
	if sha256Sum != "" {
		input.ChecksumSHA256 = &sha256Sum
	}

	res, err := p.UploadPart(context.Background(), input)
	if err != nil {
		t.Fatalf("upload part %v: %v", partNumber, err)
	}
	return *res.ETag
}

func completeTestUpload(t *testing.T, p *Posix, bucket, key, uploadID string, parts []types.CompletedPart) {
	t.Helper()
	_, _, err := p.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket:          &bucket,
		Key:             &key,
		UploadId:        &uploadID,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	if err != nil {
		t.Fatalf("complete upload: %v", err)
	}
}

// partBody returns size bytes of the same value, so that a body made of two
// uploads of a part can be told apart from one
func partBody(fill byte, size int) []byte {
	return bytes.Repeat([]byte{fill}, size)
}

func md5Etag(data []byte) string {
	sum := md5.Sum(data)
	return fmt.Sprintf("%q", hex.EncodeToString(sum[:]))
}

func readTestMpMetadata(t *testing.T, p *Posix, bucket, key string) backend.MpUploadMetadata {
	t.Helper()
	b, err := p.meta.RetrieveAttribute(nil, bucket, key, mpMetaKey)
	if err != nil {
		t.Fatalf("get multipart metadata: %v", err)
	}
	mpMeta, err := backend.UnmarshalMpUploadMetadata(b, false)
	if err != nil {
		t.Fatalf("parse multipart metadata: %v", err)
	}
	return mpMeta
}

func storeTestMpMetadata(t *testing.T, p *Posix, bucket, key string, mpMeta backend.MpUploadMetadata) {
	t.Helper()
	b, err := backend.MarshalMpUploadMetadata(mpMeta, false)
	if err != nil {
		t.Fatalf("marshal multipart metadata: %v", err)
	}
	err = p.meta.StoreAttribute(nil, bucket, key, mpMetaKey, b)
	if err != nil {
		t.Fatalf("store multipart metadata: %v", err)
	}
}
