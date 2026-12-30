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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// TestCopyObjectSelfChecksumAlgorithm checks that a metadata-only copy of an
// object onto itself with a new checksum algorithm stores and returns the
// FULL_OBJECT checksum of the object's content in that algorithm, for an
// object larger than the copy buffer, a directory object and a multipart
// object with a COMPOSITE checksum.
func TestCopyObjectSelfChecksumAlgorithm(t *testing.T) {
	data := make([]byte, 1<<20)
	if _, err := rand.Read(data); err != nil {
		t.Fatalf("random data: %v", err)
	}

	sources := []struct {
		name string
		key  string
		body []byte
		put  func(t *testing.T, p *Posix, bucket, key string, body []byte)
	}{
		{name: "object", key: "object", body: data, put: putSelfCopySource},
		{name: "directory", key: "dir/", body: nil, put: putSelfCopySource},
		{name: "composite multipart", key: "mp", body: data, put: putCompositeSelfCopySource},
	}

	for mode, mkMeta := range metaModes(t) {
		for _, src := range sources {
			t.Run(mode+"/"+src.name, func(t *testing.T) {
				ctx := context.Background()
				p := newTestPosix(t, mkMeta)
				p.copyObjectThreshold = 4 << 20
				bucket, key := "bucket", src.key
				createTestBucket(t, p, bucket)
				src.put(t, p, bucket, key, src.body)

				shaSum := sha256.Sum256(src.body)
				crcSum := binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE(src.body))
				for _, tc := range []struct {
					algo types.ChecksumAlgorithm
					want types.ChecksumAlgorithm
					sum  string
					got  func(*s3response.CopyObjectResult) *string
					head func(*s3.HeadObjectOutput) *string
				}{
					{
						algo: types.ChecksumAlgorithmSha256,
						want: types.ChecksumAlgorithmSha256,
						sum:  base64.StdEncoding.EncodeToString(shaSum[:]),
						got:  func(r *s3response.CopyObjectResult) *string { return r.ChecksumSHA256 },
						head: func(h *s3.HeadObjectOutput) *string { return h.ChecksumSHA256 },
					},
					{
						// the algorithm is accepted in any case
						algo: "crc32",
						want: types.ChecksumAlgorithmCrc32,
						sum:  base64.StdEncoding.EncodeToString(crcSum),
						got:  func(r *s3response.CopyObjectResult) *string { return r.ChecksumCRC32 },
						head: func(h *s3.HeadObjectOutput) *string { return h.ChecksumCRC32 },
					},
				} {
					res, err := p.CopyObject(ctx, s3response.CopyObjectInput{
						Bucket:              &bucket,
						Key:                 &key,
						CopySource:          aws.String(bucket + "/" + key),
						ExpectedBucketOwner: aws.String(""),
						MetadataDirective:   types.MetadataDirectiveReplace,
						ChecksumAlgorithm:   tc.algo,
					})
					if err != nil {
						t.Fatalf("copy object with %v: %v", tc.algo, err)
					}
					if got := aws.ToString(tc.got(res.CopyObjectResult)); got != tc.sum {
						t.Errorf("copy %v checksum = %q, want %q", tc.algo, got, tc.sum)
					}

					head, err := p.HeadObject(ctx, &s3.HeadObjectInput{
						Bucket:       &bucket,
						Key:          &key,
						ChecksumMode: types.ChecksumModeEnabled,
					})
					if err != nil {
						t.Fatalf("head object: %v", err)
					}
					if got := aws.ToString(tc.head(head)); got != tc.sum {
						t.Errorf("head %v checksum = %q, want %q", tc.algo, got, tc.sum)
					}
					if head.ChecksumType != types.ChecksumTypeFullObject {
						t.Errorf("head checksum type = %q, want %q", head.ChecksumType, types.ChecksumTypeFullObject)
					}

					stored, err := p.retrieveChecksums(nil, bucket, key)
					if err != nil {
						t.Fatalf("retrieve checksums: %v", err)
					}
					if stored.Algorithm != tc.want || stored.Type != types.ChecksumTypeFullObject {
						t.Errorf("stored checksum is %v %v, want %v %v",
							stored.Algorithm, stored.Type, tc.want, types.ChecksumTypeFullObject)
					}

					if strings.HasSuffix(key, "/") {
						// directory objects are listed without
						// their checksum algorithm
						continue
					}
					list, err := p.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
						Bucket: &bucket, Prefix: &key, StartAfter: aws.String(""), MaxKeys: aws.Int32(10),
					})
					if err != nil {
						t.Fatalf("list objects: %v", err)
					}
					for _, o := range list.Contents {
						if aws.ToString(o.Key) == key && (len(o.ChecksumAlgorithm) != 1 || o.ChecksumAlgorithm[0] != tc.want) {
							t.Errorf("listed checksum algorithm = %v, want [%v]", o.ChecksumAlgorithm, tc.want)
						}
					}
				}
			})
		}
	}
}

// changeUnderLockMeta runs change once, after the self copy deletes the
// object metadata, which is its first step under the publish lock.
type changeUnderLockMeta struct {
	meta.MetadataStorer
	change func()
}

func (m *changeUnderLockMeta) DeleteAttribute(bucket, object, attribute string) error {
	err := m.MetadataStorer.DeleteAttribute(bucket, object, attribute)
	if attribute == metadataHdr && m.change != nil {
		m.change()
		m.change = nil
	}
	return err
}

// TestCopyObjectSelfChecksumChangedUnderLock checks that a self copy with a
// new checksum algorithm doesn't keep the checksum it computed before the
// publish lock when the object is replaced or rewritten in place after it
// was read, and stores and returns the checksum of the new data instead.
func TestCopyObjectSelfChecksumChangedUnderLock(t *testing.T) {
	changes := []struct {
		name   string
		change func(t *testing.T, path string, data []byte)
	}{
		{
			// another file with the size and modification time read
			name: "replaced",
			change: func(t *testing.T, path string, data []byte) {
				fi, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				tmp := path + ".new"
				if err := os.WriteFile(tmp, data, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(tmp, time.Now(), fi.ModTime()); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, path); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "written in place",
			change: func(t *testing.T, path string, data []byte) {
				fi, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, data, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, time.Now(), fi.ModTime().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for mode, mkMeta := range metaModes(t) {
		for _, c := range changes {
			t.Run(mode+"/"+c.name, func(t *testing.T) {
				oldData := make([]byte, 1<<20)
				newData := make([]byte, len(oldData))
				if _, err := rand.Read(oldData); err != nil {
					t.Fatalf("random data: %v", err)
				}
				if _, err := rand.Read(newData); err != nil {
					t.Fatalf("random data: %v", err)
				}

				ctx := context.Background()
				p := newTestPosix(t, mkMeta)
				p.copyObjectThreshold = 4 << 20
				bucket, key := "bucket", "object"
				createTestBucket(t, p, bucket)
				putSelfCopySource(t, p, bucket, key, oldData)

				path := p.ObjectPath(bucket, key)
				p.meta = partETagsMeta{&changeUnderLockMeta{
					MetadataStorer: p.meta.Unwrap(),
					change:         func() { c.change(t, path, newData) },
				}}

				res, err := p.CopyObject(ctx, s3response.CopyObjectInput{
					Bucket:              &bucket,
					Key:                 &key,
					CopySource:          aws.String(bucket + "/" + key),
					ExpectedBucketOwner: aws.String(""),
					MetadataDirective:   types.MetadataDirectiveReplace,
					ChecksumAlgorithm:   types.ChecksumAlgorithmSha256,
				})
				if err != nil {
					t.Fatalf("copy object: %v", err)
				}

				newSum := sha256.Sum256(newData)
				want := base64.StdEncoding.EncodeToString(newSum[:])
				if got := aws.ToString(res.CopyObjectResult.ChecksumSHA256); got != want {
					t.Errorf("copy checksum = %q, want the new data's %q", got, want)
				}
				stored, err := p.retrieveChecksums(nil, bucket, key)
				if err != nil {
					t.Fatalf("retrieve checksums: %v", err)
				}
				if got := aws.ToString(stored.SHA256); got != want {
					t.Errorf("stored checksum = %q, want the new data's %q", got, want)
				}
			})
		}
	}
}

// deleteOnceMeta deletes the object with DeleteObject once, when the
// attribute named at is first read or deleted.
type deleteOnceMeta struct {
	meta.MetadataStorer
	t      *testing.T
	p      *Posix
	bucket string
	key    string
	at     string
	done   bool
}

func (m *deleteOnceMeta) deleteObject(attribute string) {
	if m.done || attribute != m.at {
		return
	}
	m.done = true
	_, err := m.p.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &m.bucket, Key: &m.key})
	if err != nil {
		m.t.Fatalf("delete object: %v", err)
	}
}

func (m *deleteOnceMeta) RetrieveAttribute(f *os.File, bucket, object, attribute string) ([]byte, error) {
	m.deleteObject(attribute)
	return m.MetadataStorer.RetrieveAttribute(f, bucket, object, attribute)
}

func (m *deleteOnceMeta) DeleteAttribute(bucket, object, attribute string) error {
	err := m.MetadataStorer.DeleteAttribute(bucket, object, attribute)
	m.deleteObject(attribute)
	return err
}

// TestCopyObjectSelfDeleted checks that a self copy of an object deleted
// meanwhile, before the publish lock is taken or under it, returns
// NoSuchKey.
func TestCopyObjectSelfDeleted(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		for _, tc := range []struct {
			name string
			// the object is deleted when this attribute is first
			// read or deleted
			at   string
			algo types.ChecksumAlgorithm
			tags bool
		}{
			// the stored checksum is read before the lock is taken
			{name: "before the lock", at: checksumsKey, algo: types.ChecksumAlgorithmSha256},
			// the object metadata is deleted first under the lock
			{name: "under the lock", at: metadataHdr, algo: types.ChecksumAlgorithmSha256},
			{name: "under the lock without a checksum", at: metadataHdr},
			// the version id is read just before the new attributes
			// are stored; with sidecar metadata they are stored for
			// the deleted object, and the tagging fails afterwards
			{name: "before the attributes are stored", at: versionIdKey, tags: true},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				ctx := context.Background()
				p := newTestPosix(t, mkMeta)
				p.copyObjectThreshold = 4 << 20
				bucket, key := "bucket", "object"
				createTestBucket(t, p, bucket)
				putSelfCopySource(t, p, bucket, key, []byte("data"))

				storer := p.meta.Unwrap()
				p.meta = partETagsMeta{&deleteOnceMeta{
					MetadataStorer: storer, t: t, p: p,
					bucket: bucket, key: key, at: tc.at,
				}}

				input := s3response.CopyObjectInput{
					Bucket:              &bucket,
					Key:                 &key,
					CopySource:          aws.String(bucket + "/" + key),
					ExpectedBucketOwner: aws.String(""),
					MetadataDirective:   types.MetadataDirectiveReplace,
					ChecksumAlgorithm:   tc.algo,
					ContentType:         aws.String("text/plain"),
					Metadata:            map[string]string{"key": "value"},
				}
				if tc.tags {
					input.TaggingDirective = types.TaggingDirectiveReplace
					input.Tagging = aws.String("key=value")
				}
				_, err := p.CopyObject(ctx, input)
				if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
					t.Fatalf("self copy of a deleted object: got %v, want NoSuchKey", err)
				}
			})
		}
	}
}

func putSelfCopySource(t *testing.T, p *Posix, bucket, key string, body []byte) {
	t.Helper()
	if _, err := testPut(p, bucket, key, body, nil, nil); err != nil {
		t.Fatalf("put object: %v", err)
	}
}

// putCompositeSelfCopySource writes body as a one part multipart upload with
// a COMPOSITE CRC32 checksum.
func putCompositeSelfCopySource(t *testing.T, p *Posix, bucket, key string, body []byte) {
	t.Helper()
	ctx := context.Background()
	mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
		Bucket:            &bucket,
		Key:               &key,
		ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
		ChecksumType:      types.ChecksumTypeComposite,
	})
	if err != nil {
		t.Fatalf("create multipart upload: %v", err)
	}
	partCRC := base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE(body)))
	part, err := p.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:        &bucket,
		Key:           &key,
		UploadId:      &mp.UploadId,
		PartNumber:    aws.Int32(1),
		ContentLength: aws.Int64(int64(len(body))),
		Body:          bytes.NewReader(body),
		ChecksumCRC32: &partCRC,
	})
	if err != nil {
		t.Fatalf("upload part: %v", err)
	}
	_, _, err = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   &bucket,
		Key:      &key,
		UploadId: &mp.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{{ETag: part.ETag, PartNumber: aws.Int32(1), ChecksumCRC32: &partCRC}},
		},
	})
	if err != nil {
		t.Fatalf("complete multipart upload: %v", err)
	}
	stored, err := p.retrieveChecksums(nil, bucket, key)
	if err != nil {
		t.Fatalf("retrieve checksums: %v", err)
	}
	if stored.Type != types.ChecksumTypeComposite {
		t.Fatalf("multipart checksum type = %q, want %q", stored.Type, types.ChecksumTypeComposite)
	}
}

// TestSameObjectData checks that a checksum read from an object before the
// publish lock is taken is not used once the object was replaced or changed.
func TestSameObjectData(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "obj")
	if err := os.WriteFile(path, []byte("first"), 0o644); err != nil {
		t.Fatal(err)
	}
	read, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	same := func() bool {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return sameObjectData(read, fi)
	}
	if !same() {
		t.Fatal("unchanged object is reported changed")
	}

	// changed in place, with a new modification time
	if err := os.WriteFile(path, []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, time.Now(), read.ModTime().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if same() {
		t.Error("object changed in place is reported unchanged")
	}

	// replaced by another file with the size and modification time read
	tmp := filepath.Join(dir, "tmp")
	if err := os.WriteFile(tmp, []byte("third"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, time.Now(), read.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	if same() {
		t.Error("replaced object is reported unchanged")
	}

	// a directory object is the same as long as it is the same directory
	objDir := filepath.Join(dir, "dir")
	if err := os.Mkdir(objDir, 0o755); err != nil {
		t.Fatal(err)
	}
	read, err = os.Stat(objDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(objDir, "child"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(objDir)
	if err != nil {
		t.Fatal(err)
	}
	if !sameObjectData(read, fi) {
		t.Error("directory object with a new child is reported changed")
	}
}

// TestUploadPartCopyRangeChecksum checks that UploadPartCopy of a range of
// an object with the same checksum algorithm as the upload returns the
// checksum of the range, not the checksum of the whole source.
func TestUploadPartCopyRangeChecksum(t *testing.T) {
	data := make([]byte, 5<<20+1024)
	if _, err := rand.Read(data); err != nil {
		t.Fatalf("random data: %v", err)
	}
	half := 5 << 20
	crc64 := func(b []byte) string {
		rdr, err := utils.NewHashReader(bytes.NewReader(b), "", utils.HashTypeCRC64NVME)
		if err != nil {
			t.Fatalf("hash reader: %v", err)
		}
		if _, err := io.Copy(io.Discard, rdr); err != nil {
			t.Fatalf("hash: %v", err)
		}
		return rdr.Sum()
	}

	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			p := newTestPosix(t, mkMeta)
			p.copyObjectThreshold = 16 << 20
			bucket := "bucket"
			createTestBucket(t, p, bucket)

			_, err := p.PutObject(ctx, s3response.PutObjectInput{
				Bucket:            &bucket,
				Key:               aws.String("src"),
				Body:              bytes.NewReader(data),
				ContentLength:     aws.Int64(int64(len(data))),
				ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
			})
			if err != nil {
				t.Fatalf("put object: %v", err)
			}

			key := "dst"
			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket:            &bucket,
				Key:               &key,
				ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
				ChecksumType:      types.ChecksumTypeFullObject,
			})
			if err != nil {
				t.Fatalf("create multipart upload: %v", err)
			}

			ranges := []struct {
				header string
				body   []byte
			}{
				{"bytes=0-" + strconv.Itoa(half-1), data[:half]},
				{"bytes=" + strconv.Itoa(half) + "-" + strconv.Itoa(len(data)-1), data[half:]},
			}
			var completed []types.CompletedPart
			for i, rg := range ranges {
				res, err := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
					Bucket:          &bucket,
					Key:             &key,
					UploadId:        &mp.UploadId,
					PartNumber:      aws.Int32(int32(i + 1)),
					CopySource:      aws.String(bucket + "/src"),
					CopySourceRange: aws.String(rg.header),
				})
				if err != nil {
					t.Fatalf("upload part copy %d: %v", i+1, err)
				}
				got := ""
				if res.ChecksumCRC64NVME != nil {
					got = *res.ChecksumCRC64NVME
				}
				if want := crc64(rg.body); got != want {
					t.Fatalf("part %d checksum = %q, want %q", i+1, got, want)
				}
				completed = append(completed, types.CompletedPart{ETag: res.ETag, PartNumber: aws.Int32(int32(i + 1)), ChecksumCRC64NVME: res.ChecksumCRC64NVME})
			}

			_, _, err = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:          &bucket,
				Key:             &key,
				UploadId:        &mp.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
			})
			if err != nil {
				t.Fatalf("complete multipart upload: %v", err)
			}
			srcSum, err := p.retrieveChecksums(nil, bucket, "src")
			if err != nil {
				t.Fatalf("retrieve source checksums: %v", err)
			}
			dstSum, err := p.retrieveChecksums(nil, bucket, key)
			if err != nil {
				t.Fatalf("retrieve object checksums: %v", err)
			}
			if srcSum.CRC64NVME == nil || dstSum.CRC64NVME == nil || *srcSum.CRC64NVME != *dstSum.CRC64NVME {
				t.Fatalf("object checksum = %v, want source checksum %q", aws.ToString(dstSum.CRC64NVME), aws.ToString(srcSum.CRC64NVME))
			}
		})
	}
}

// TestUploadPartCopyComposite checks a SHA256 composite upload copying a range
// and the whole of a composite multipart source.
func TestUploadPartCopyComposite(t *testing.T) {
	sha := func(b []byte) string {
		sum := sha256.Sum256(b)
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			p := newTestPosix(t, mkMeta)
			p.copyObjectThreshold = 16 << 20
			bucket := "bucket"
			createTestBucket(t, p, bucket)

			srcKey := "src"
			smp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket, Key: &srcKey,
				ChecksumAlgorithm: types.ChecksumAlgorithmSha256, ChecksumType: types.ChecksumTypeComposite,
			})
			if err != nil {
				t.Fatalf("create source upload: %v", err)
			}
			data := make([]byte, 5<<20+1024)
			if _, err := rand.Read(data); err != nil {
				t.Fatal(err)
			}
			var sparts []types.CompletedPart
			for i, b := range [][]byte{data[:5<<20], data[5<<20:]} {
				sum := sha(b)
				part, err := p.UploadPart(ctx, &s3.UploadPartInput{
					Bucket: &bucket, Key: &srcKey, UploadId: &smp.UploadId,
					PartNumber: aws.Int32(int32(i + 1)), ContentLength: aws.Int64(int64(len(b))),
					Body: bytes.NewReader(b), ChecksumSHA256: &sum,
				})
				if err != nil {
					t.Fatalf("upload source part: %v", err)
				}
				sparts = append(sparts, types.CompletedPart{ETag: part.ETag, PartNumber: aws.Int32(int32(i + 1)), ChecksumSHA256: &sum})
			}
			if _, _, err := p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket: &bucket, Key: &srcKey, UploadId: &smp.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{Parts: sparts},
			}); err != nil {
				t.Fatalf("complete source: %v", err)
			}

			key := "dst"
			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket, Key: &key,
				ChecksumAlgorithm: types.ChecksumAlgorithmSha256, ChecksumType: types.ChecksumTypeComposite,
			})
			if err != nil {
				t.Fatalf("create multipart upload: %v", err)
			}
			cases := []struct {
				rng  string
				body []byte
			}{
				{"bytes=0-" + strconv.Itoa(len(data)-1), data},
				{"bytes=100-200", data[100:201]},
			}
			var completed []types.CompletedPart
			for i, c := range cases {
				res, err := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
					Bucket: &bucket, Key: &key, UploadId: &mp.UploadId,
					PartNumber: aws.Int32(int32(i + 1)), CopySource: aws.String(bucket + "/src"),
					CopySourceRange: aws.String(c.rng),
				})
				if err != nil {
					t.Fatalf("upload part copy %d: %v", i+1, err)
				}
				if res.ChecksumSHA256 == nil || *res.ChecksumSHA256 != sha(c.body) {
					t.Fatalf("part %d checksum = %q, want %q", i+1, aws.ToString(res.ChecksumSHA256), sha(c.body))
				}
				completed = append(completed, types.CompletedPart{ETag: res.ETag, PartNumber: aws.Int32(int32(i + 1)), ChecksumSHA256: res.ChecksumSHA256})
			}
			if _, _, err := p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket: &bucket, Key: &key, UploadId: &mp.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
			}); err != nil {
				t.Fatalf("complete multipart upload: %v", err)
			}
		})
	}
}

func TestUploadPartCopyMissingSource(t *testing.T) {
	ctx := context.Background()
	bucket, key := "bucket", "dst"
	p := newVersionedTestPosix(t, metaModes(t)["xattr"])
	createTestBucket(t, p, bucket)
	mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
		Bucket: &bucket, Key: &key,
	})
	if err != nil {
		t.Fatal(err)
	}

	check := func(source string, want error) {
		t.Helper()
		_, err := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
			Bucket: &bucket, Key: &key, UploadId: &mp.UploadId,
			CopySourceRange: aws.String(""), PartNumber: aws.Int32(1), CopySource: aws.String(bucket + "/" + source),
		})
		if !errors.Is(err, want) {
			t.Errorf("copy from %q: got %v, want %v", source, err, want)
		}
	}

	putVersion(t, p, "file", "")
	missing := s3err.GetAPIError(s3err.ErrNoSuchKey)
	check("missing", missing)

	putVersion(t, p, "dir/child", "")
	// Replace the parent after stat and the delete-marker check, before open.
	replace := func() {
		dir := p.ObjectPath(bucket, "dir")
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	orig := p.meta
	p.meta = partETagsMeta{removeAfterReadMeta{object: "dir/child", attribute: deleteMarkerKey, remove: &replace}}
	check("dir/child", missing)
	p.meta = orig
	check("file/child", missing)

	if err := p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusEnabled); err != nil {
		t.Fatal(err)
	}
	version := putVersion(t, p, "file", "data")
	check("file/child", s3err.GetNoSuchVersionErr("file/child", ""))
	check("file/child?versionId="+version, missing)
}
