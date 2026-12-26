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
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

type errAfterBytesReader struct {
	data []byte
	pos  int
	err  error
}

func (r *errAfterBytesReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func newUploadPartTestPosix(t *testing.T, dataIntegrityEtag bool) *Posix {
	t.Helper()
	sidecarDir := t.TempDir()
	sc, err := meta.NewSideCar(sidecarDir)
	if err != nil {
		t.Fatalf("new sidecar: %v", err)
	}
	p, err := New(t.TempDir(), sc, PosixOpts{
		AbsolutePaths:     true,
		NewDirPerm:        0755,
		SideCarDir:        sidecarDir,
		DataIntegrityEtag: dataIntegrityEtag,
	})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	t.Cleanup(p.Shutdown)
	return p
}

func requirePosixIncompleteBody(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected IncompleteBody error, got nil")
	}
	var apiErr s3err.S3Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected S3Error, got %T: %v", err, err)
	}
	want := s3err.GetAPIError(s3err.ErrIncompleteBody).Code
	if apiErr.BaseError().Code != want {
		t.Fatalf("got error code %q, want %q (%v)", apiErr.BaseError().Code, want, err)
	}
}

func TestUploadPartRejectsShortBody(t *testing.T) {
	ctx := context.Background()
	bucket := "testbucket"
	key := "obj.bin"

	for _, tc := range []struct {
		name              string
		dataIntegrityEtag bool
		mpChecksumAlgo    types.ChecksumAlgorithm
		mpChecksumType    types.ChecksumType
	}{
		{name: "default"},
		{name: "data-integrity-etag", dataIntegrityEtag: true},
		{
			name:              "full-object crc32 multipart",
			mpChecksumAlgo:    types.ChecksumAlgorithmCrc32,
			mpChecksumType:    types.ChecksumTypeFullObject,
			dataIntegrityEtag: false,
		},
		{
			name:              "full-object crc32 multipart with data-integrity-etag",
			mpChecksumAlgo:    types.ChecksumAlgorithmCrc32,
			mpChecksumType:    types.ChecksumTypeFullObject,
			dataIntegrityEtag: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newUploadPartTestPosix(t, tc.dataIntegrityEtag)
			createTestBucket(t, p, bucket)

			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket:            &bucket,
				Key:               &key,
				ChecksumAlgorithm: tc.mpChecksumAlgo,
				ChecksumType:      tc.mpChecksumType,
			})
			if err != nil {
				t.Fatalf("create multipart upload: %v", err)
			}

			// A short body that hits plain io.EOF before ContentLength bytes
			// must be rejected rather than committed as a truncated or
			// fallocate-zero-padded part.
			_, err = p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &mp.UploadId,
				PartNumber:    aws.Int32(1),
				ContentLength: aws.Int64(100),
				Body:          bytes.NewReader(bytes.Repeat([]byte("a"), 40)),
			})
			requirePosixIncompleteBody(t, err)

			listed, err := p.ListParts(ctx, &s3.ListPartsInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: &mp.UploadId,
				MaxParts: aws.Int32(1000),
			})
			if err != nil {
				t.Fatalf("list parts: %v", err)
			}
			if len(listed.Parts) != 0 {
				t.Fatalf("expected 0 committed parts, got %d", len(listed.Parts))
			}

			// No temp files should remain in .sgwtmp outside the multipart dir.
			entries, err := os.ReadDir(p.ObjectPath(bucket, MetaTmpDir))
			if err != nil {
				t.Fatalf("readdir %s: %v", MetaTmpDir, err)
			}
			for _, e := range entries {
				if e.Name() != "multipart" {
					t.Fatalf("unexpected leftover temp entry in %s: %s", MetaTmpDir, e.Name())
				}
			}
		})
	}

	t.Run("short retry does not overwrite existing good part", func(t *testing.T) {
		p := newUploadPartTestPosix(t, false)
		createTestBucket(t, p, bucket)

		mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
			Bucket: &bucket,
			Key:    &key,
		})
		if err != nil {
			t.Fatalf("create multipart upload: %v", err)
		}

		goodData := bytes.Repeat([]byte("g"), 64)
		goodRes, err := p.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:        &bucket,
			Key:           &key,
			UploadId:      &mp.UploadId,
			PartNumber:    aws.Int32(1),
			ContentLength: aws.Int64(int64(len(goodData))),
			Body:          bytes.NewReader(goodData),
		})
		if err != nil {
			t.Fatalf("upload good part: %v", err)
		}

		_, err = p.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:        &bucket,
			Key:           &key,
			UploadId:      &mp.UploadId,
			PartNumber:    aws.Int32(1),
			ContentLength: aws.Int64(int64(len(goodData))),
			Body:          bytes.NewReader(bytes.Repeat([]byte("b"), 16)),
		})
		requirePosixIncompleteBody(t, err)

		listed, err := p.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      &key,
			UploadId: &mp.UploadId,
			MaxParts: aws.Int32(1000),
		})
		if err != nil {
			t.Fatalf("list parts: %v", err)
		}
		if len(listed.Parts) != 1 {
			t.Fatalf("expected 1 part, got %d", len(listed.Parts))
		}
		if listed.Parts[0].ETag != aws.ToString(goodRes.ETag) || listed.Parts[0].Size != int64(len(goodData)) {
			t.Fatalf("good part was modified: got etag=%s size=%d, want etag=%s size=%d",
				listed.Parts[0].ETag, listed.Parts[0].Size, aws.ToString(goodRes.ETag), len(goodData))
		}
	})

	t.Run("zero-length parts still succeed", func(t *testing.T) {
		p := newUploadPartTestPosix(t, false)
		createTestBucket(t, p, bucket)

		mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
			Bucket: &bucket,
			Key:    &key,
		})
		if err != nil {
			t.Fatalf("create multipart upload: %v", err)
		}

		for i, cl := range []*int64{aws.Int64(0), nil} {
			_, err := p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &mp.UploadId,
				PartNumber:    aws.Int32(int32(i + 1)),
				ContentLength: cl,
				Body:          bytes.NewReader(nil),
			})
			if err != nil {
				t.Fatalf("zero-length part %d failed: %v", i+1, err)
			}
		}
	})
}

func TestAbortedUnsignedChunkedUploadLeavesNoPartOrObject(t *testing.T) {
	ctx := context.Background()
	bucket := "testbucket"
	const declared int64 = 1024

	newChunked := func(t *testing.T, trailer string, src io.Reader) io.Reader {
		t.Helper()
		var (
			ucr *utils.UnsignedChunkReader
			err error
		)
		switch trailer {
		case "":
			ucr, err = utils.NewUnsignedChunkReader(src, "", declared)
		case "x-amz-checksum-crc32":
			ucr, err = utils.NewUnsignedChunkReader(src, "x-amz-checksum-crc32", declared)
		case "x-amz-checksum-crc64nvme":
			ucr, err = utils.NewUnsignedChunkReader(src, "x-amz-checksum-crc64nvme", declared)
		default:
			t.Fatalf("unexpected trailer %q", trailer)
		}
		if err != nil {
			t.Fatalf("new unsigned chunk reader: %v", err)
		}
		return ucr
	}

	t.Run("UploadPart", func(t *testing.T) {
		for _, tc := range []struct {
			name              string
			trailer           string
			dataIntegrityEtag bool
			mpChecksumAlgo    types.ChecksumAlgorithm
		}{
			{name: "crc32 trailer", trailer: "x-amz-checksum-crc32"},
			{name: "crc64nvme trailer", trailer: "x-amz-checksum-crc64nvme"},
			{name: "trailerless", trailer: ""},
			{name: "crc32 trailer with data-integrity-etag", trailer: "x-amz-checksum-crc32", dataIntegrityEtag: true, mpChecksumAlgo: types.ChecksumAlgorithmCrc32},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := newUploadPartTestPosix(t, tc.dataIntegrityEtag)
				createTestBucket(t, p, bucket)
				key := "part-aborted.bin"

				mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
					Bucket:            &bucket,
					Key:               &key,
					ChecksumAlgorithm: tc.mpChecksumAlgo,
				})
				if err != nil {
					t.Fatalf("create multipart upload: %v", err)
				}

				rawPrefix := fmt.Sprintf("%x\r\n%s", declared, bytes.Repeat([]byte("x"), 256))
				src := &errAfterBytesReader{
					data: []byte(rawPrefix),
					err:  io.ErrUnexpectedEOF,
				}
				ucr := newChunked(t, tc.trailer, src)

				_, err = p.UploadPart(ctx, &s3.UploadPartInput{
					Bucket:        &bucket,
					Key:           &key,
					UploadId:      &mp.UploadId,
					PartNumber:    aws.Int32(1),
					ContentLength: aws.Int64(declared),
					Body:          ucr,
				})
				requirePosixIncompleteBody(t, err)

				listed, err := p.ListParts(ctx, &s3.ListPartsInput{
					Bucket:   &bucket,
					Key:      &key,
					UploadId: &mp.UploadId,
					MaxParts: aws.Int32(1000),
				})
				if err != nil {
					t.Fatalf("list parts: %v", err)
				}
				if len(listed.Parts) != 0 {
					t.Fatalf("expected 0 committed parts, got %d", len(listed.Parts))
				}
			})
		}
	})

	t.Run("PutObject", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			trailer string
		}{
			{name: "trailerless", trailer: ""},
			{name: "crc32 trailer", trailer: "x-amz-checksum-crc32"},
			{name: "crc64nvme trailer", trailer: "x-amz-checksum-crc64nvme"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := newUploadPartTestPosix(t, false)
				createTestBucket(t, p, bucket)
				key := "put-aborted.bin"

				rawPrefix := fmt.Sprintf("%x\r\n%s", declared, bytes.Repeat([]byte("y"), 256))
				src := &errAfterBytesReader{
					data: []byte(rawPrefix),
					err:  io.ErrUnexpectedEOF,
				}
				ucr := newChunked(t, tc.trailer, src)

				_, err := p.PutObject(ctx, s3response.PutObjectInput{
					Bucket:        &bucket,
					Key:           &key,
					ContentLength: aws.Int64(declared),
					Body:          ucr,
				})
				requirePosixIncompleteBody(t, err)

				_, err = p.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket: &bucket,
					Key:    &key,
				})
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
					t.Fatalf("expected ErrNoSuchKey after aborted PutObject, got %v", err)
				}
			})
		}
	})
}
