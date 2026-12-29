// Copyright 2026 Versity Software
// Copyright 2026 Gluesys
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

package daos

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func TestMultipartCopiesPartBytes(t *testing.T) {
	d, fs := newTest(t)
	ctype := "text/plain"
	created, err := d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket:      backend.GetPtrFromString("bucket"),
		Key:         backend.GetPtrFromString("photos/a.jpg"),
		ContentType: &ctype,
		Metadata:    map[string]string{"origin": "lab"},
	})
	if err != nil {
		t.Fatal(err)
	}
	e1 := uploadPart(t, d, "photos/a.jpg", created.UploadId, 1, strings.Repeat("a", backend.MinPartSize))
	e2 := uploadPart(t, d, "photos/a.jpg", created.UploadId, 2, "world")
	listed, err := d.ListMultipartUploads(context.Background(), &s3.ListMultipartUploadsInput{
		Bucket: backend.GetPtrFromString("bucket"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Uploads) != 1 || listed.Uploads[0].Key != "photos/a.jpg" || listed.Uploads[0].UploadID != created.UploadId {
		t.Fatalf("uploads = %+v", listed.Uploads)
	}
	parts, err := d.ListParts(context.Background(), &s3.ListPartsInput{
		Bucket:   backend.GetPtrFromString("bucket"),
		Key:      backend.GetPtrFromString("photos/a.jpg"),
		UploadId: &created.UploadId,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(parts.Parts) != 2 || parts.Parts[0].ETag != e1 || parts.Parts[1].Size != 5 {
		t.Fatalf("parts = %+v", parts.Parts)
	}
	completed := []types.CompletedPart{
		{PartNumber: int32ptr(1), ETag: &e1},
		{PartNumber: int32ptr(2), ETag: &e2},
	}
	wantETag := `"2cfebadf2d1dc1268b6f9924a4e7c383-2"` // of the MD5 sums of both parts
	readBefore := fs.BytesRead()
	wroteBefore := fs.BytesWritten()
	done, version, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket:          backend.GetPtrFromString("bucket"),
		Key:             backend.GetPtrFromString("photos/a.jpg"),
		UploadId:        &created.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
	})
	if err != nil {
		t.Fatal(err)
	}
	if version != "" || awsString(done.ETag) != wantETag {
		t.Fatalf("complete version %q etag %q want %q", version, awsString(done.ETag), wantETag)
	}
	total := int64(backend.MinPartSize + 5)
	if fs.BytesRead()-readBefore != total || fs.BytesWritten()-wroteBefore != total {
		t.Fatalf("copied read %d write %d", fs.BytesRead()-readBefore, fs.BytesWritten()-wroteBefore)
	}
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("photos/a.jpg"),
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(got.Body)
	if !strings.HasPrefix(string(body), strings.Repeat("a", backend.MinPartSize)) || !strings.HasSuffix(string(body), "world") || awsString(got.ContentType) != ctype || got.Metadata["origin"] != "lab" {
		t.Fatalf("object type %q meta %v len %d", awsString(got.ContentType), got.Metadata, len(body))
	}
	objects, err := d.ListObjects(context.Background(), &s3.ListObjectsInput{
		Bucket:  backend.GetPtrFromString("bucket"),
		MaxKeys: int32ptr(100),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(objects.Contents) != 1 || awsString(objects.Contents[0].Key) != "photos/a.jpg" {
		t.Fatalf("list = %+v", objects.Contents)
	}
}

func TestCompleteRetriesClaimedUpload(t *testing.T) {
	d, fs := newTest(t)
	created := startUpload(t, d, "a.bin")
	e1 := uploadPart(t, d, "a.bin", created.UploadId, 1, "abcd")
	completed := []types.CompletedPart{{PartNumber: int32ptr(1), ETag: &e1}}
	fs.FailMoveOn(2)
	_, _, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket:          backend.GetPtrFromString("bucket"),
		Key:             backend.GetPtrFromString("a.bin"),
		UploadId:        &created.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
	})
	if err == nil {
		t.Fatal("expected publish failure")
	}
	still, err := d.ListParts(context.Background(), &s3.ListPartsInput{
		Bucket:   backend.GetPtrFromString("bucket"),
		Key:      backend.GetPtrFromString("a.bin"),
		UploadId: &created.UploadId,
	})
	if err != nil || len(still.Parts) != 1 {
		t.Fatalf("claimed list = %+v err %v", still.Parts, err)
	}
	readBefore := fs.BytesRead()
	_, _, err = d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket:          backend.GetPtrFromString("bucket"),
		Key:             backend.GetPtrFromString("a.bin"),
		UploadId:        &created.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fs.BytesRead()-readBefore != 4 {
		t.Fatalf("retry read %d", fs.BytesRead()-readBefore)
	}
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("a.bin"),
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(got.Body)
	if string(body) != "abcd" {
		t.Fatalf("body %q", body)
	}
}

func TestAbortRemovesUpload(t *testing.T) {
	d, _ := newTest(t)
	created := startUpload(t, d, "gone")
	uploadPart(t, d, "gone", created.UploadId, 1, "x")
	if err := d.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{
		Bucket:   backend.GetPtrFromString("bucket"),
		Key:      backend.GetPtrFromString("gone"),
		UploadId: &created.UploadId,
	}); err != nil {
		t.Fatal(err)
	}
	_, err := d.UploadPart(context.Background(), &s3.UploadPartInput{
		Bucket:     backend.GetPtrFromString("bucket"),
		Key:        backend.GetPtrFromString("gone"),
		UploadId:   &created.UploadId,
		PartNumber: int32ptr(2),
		Body:       bytes.NewReader([]byte("y")),
	})
	if !errors.Is(err, s3err.GetNoSuchUploadErr(created.UploadId)) {
		t.Fatalf("upload after abort = %v", err)
	}
}

func TestMultipartRejectsUnsupported(t *testing.T) {
	d, _ := newTest(t)
	_, err := d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("dir/"),
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)) {
		t.Fatalf("directory = %v", err)
	}
	var zero time.Time
	_, err = d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket:                    backend.GetPtrFromString("bucket"),
		Key:                       backend.GetPtrFromString("plain"),
		ObjectLockRetainUntilDate: &zero,
	})
	if err != nil {
		t.Fatalf("unset lock date = %v", err)
	}
}

func startUpload(t *testing.T, d *Daos, key string) s3response.InitiateMultipartUploadResult {
	t.Helper()
	created, err := d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString(key),
	})
	if err != nil {
		t.Fatal(err)
	}
	return created
}

func uploadPart(t *testing.T, d *Daos, key, uploadID string, n int32, body string) string {
	t.Helper()
	out, err := d.UploadPart(context.Background(), &s3.UploadPartInput{
		Bucket:        backend.GetPtrFromString("bucket"),
		Key:           backend.GetPtrFromString(key),
		UploadId:      &uploadID,
		PartNumber:    &n,
		ContentLength: int64ptr(int64(len(body))),
		Body:          bytes.NewReader([]byte(body)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return awsString(out.ETag)
}

func int64ptr(v int64) *int64 { return &v }

func TestListMultipartUploadsResumes(t *testing.T) {
	d, _ := newTest(t)
	first := startUpload(t, d, "photos/a.jpg")
	second := startUpload(t, d, "photos/a.jpg")
	max := int32(1)
	page, err := d.ListMultipartUploads(context.Background(), &s3.ListMultipartUploadsInput{
		Bucket:     backend.GetPtrFromString("bucket"),
		MaxUploads: &max,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !page.IsTruncated || len(page.Uploads) != 1 {
		t.Fatalf("first page = %+v truncated %v", page.Uploads, page.IsTruncated)
	}
	next, err := d.ListMultipartUploads(context.Background(), &s3.ListMultipartUploadsInput{
		Bucket:         backend.GetPtrFromString("bucket"),
		KeyMarker:      &page.NextKeyMarker,
		UploadIdMarker: &page.NextUploadIDMarker,
		MaxUploads:     &max,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Uploads) != 1 || next.IsTruncated {
		t.Fatalf("second page = %+v truncated %v", next.Uploads, next.IsTruncated)
	}
	got := map[string]bool{page.Uploads[0].UploadID: true, next.Uploads[0].UploadID: true}
	if !got[first.UploadId] || !got[second.UploadId] || page.Uploads[0].UploadID == next.Uploads[0].UploadID {
		t.Fatalf("pages %s then %s, want %s and %s", page.Uploads[0].UploadID, next.Uploads[0].UploadID, first.UploadId, second.UploadId)
	}
}

func TestListPartsReturnsChecksumAndHonorsZero(t *testing.T) {
	d, _ := newTest(t)
	sum, err := hashBytes(types.ChecksumAlgorithmCrc32, []byte("part"))
	if err != nil {
		t.Fatal(err)
	}
	created, err := d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket:            backend.GetPtrFromString("bucket"),
		Key:               backend.GetPtrFromString("listed"),
		ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
		ChecksumType:      types.ChecksumTypeFullObject,
	})
	if err != nil {
		t.Fatal(err)
	}
	n := int32(1)
	_, err = d.UploadPart(context.Background(), &s3.UploadPartInput{
		Bucket:        backend.GetPtrFromString("bucket"),
		Key:           backend.GetPtrFromString("listed"),
		UploadId:      &created.UploadId,
		PartNumber:    &n,
		Body:          bytes.NewReader([]byte("part")),
		ChecksumCRC32: &sum,
	})
	if err != nil {
		t.Fatal(err)
	}
	listed, err := d.ListParts(context.Background(), &s3.ListPartsInput{
		Bucket:   backend.GetPtrFromString("bucket"),
		Key:      backend.GetPtrFromString("listed"),
		UploadId: &created.UploadId,
	})
	if err != nil {
		t.Fatal(err)
	}
	if listed.ChecksumAlgorithm != types.ChecksumAlgorithmCrc32 || len(listed.Parts) != 1 || awsString(listed.Parts[0].ChecksumCRC32) != sum {
		t.Fatalf("listed = %+v", listed)
	}
	zero := int32(0)
	empty, err := d.ListParts(context.Background(), &s3.ListPartsInput{
		Bucket:   backend.GetPtrFromString("bucket"),
		Key:      backend.GetPtrFromString("listed"),
		UploadId: &created.UploadId,
		MaxParts: &zero,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(empty.Parts) != 0 || !empty.IsTruncated {
		t.Fatalf("zero page parts %d truncated %v", len(empty.Parts), empty.IsTruncated)
	}
}

// blockingPartBody is a body of one byte. The first Read reports on reading, and
// waits for release.
type blockingPartBody struct {
	reading chan struct{}
	release chan struct{}
}

func (b *blockingPartBody) Read(p []byte) (int, error) {
	b.reading <- struct{}{}
	<-b.release
	p[0] = 'x'
	return 1, io.EOF
}

func TestUploadPartsRunConcurrently(t *testing.T) {
	d, _ := newTest(t)
	created, err := d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("photos/a.jpg"),
	})
	if err != nil {
		t.Fatal(err)
	}
	body := &blockingPartBody{reading: make(chan struct{}, 2), release: make(chan struct{})}
	done := make(chan error, 2)
	for n := int32(1); n <= 2; n++ {
		go func() {
			_, err := d.UploadPart(context.Background(), &s3.UploadPartInput{
				Bucket:        backend.GetPtrFromString("bucket"),
				Key:           backend.GetPtrFromString("photos/a.jpg"),
				UploadId:      &created.UploadId,
				PartNumber:    &n,
				ContentLength: int64ptr(1),
				Body:          body,
			})
			done <- err
		}()
	}
	for range 2 {
		select {
		case <-body.reading:
		case <-time.After(10 * time.Second):
			t.Fatal("one part waits for the other")
		}
	}
	close(body.release)
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func TestCompleteWaitsForPartWriters(t *testing.T) {
	d, _ := newTest(t)
	created, err := d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("photos/a.jpg"),
	})
	if err != nil {
		t.Fatal(err)
	}
	body := &blockingPartBody{reading: make(chan struct{}, 1), release: make(chan struct{})}
	uploaded := make(chan error, 1)
	go func() {
		_, err := d.UploadPart(context.Background(), &s3.UploadPartInput{
			Bucket:        backend.GetPtrFromString("bucket"),
			Key:           backend.GetPtrFromString("photos/a.jpg"),
			UploadId:      &created.UploadId,
			PartNumber:    int32ptr(1),
			ContentLength: int64ptr(1),
			Body:          body,
		})
		uploaded <- err
	}()
	<-body.reading
	completed := make(chan error, 1)
	go func() {
		etag := `"9dd4e461268c8034f5c8564e155c67a6"` // of "x"
		_, _, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
			Bucket:   backend.GetPtrFromString("bucket"),
			Key:      backend.GetPtrFromString("photos/a.jpg"),
			UploadId: &created.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{
				Parts: []types.CompletedPart{{PartNumber: int32ptr(1), ETag: &etag}},
			},
		})
		completed <- err
	}()
	select {
	case err := <-completed:
		t.Fatalf("the completion did not wait for the part: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	close(body.release)
	if err := <-uploaded; err != nil {
		t.Fatal(err)
	}
	if err := <-completed; err != nil {
		t.Fatal(err)
	}
}

func TestCompleteChecksObjectSize(t *testing.T) {
	d, _ := newTest(t)
	created := startUpload(t, d, "obj")
	e1 := uploadPart(t, d, "obj", created.UploadId, 1, strings.Repeat("a", backend.MinPartSize))
	e2 := uploadPart(t, d, "obj", created.UploadId, 2, "tail")
	complete := func(size int64) error {
		_, _, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
			Bucket:        backend.GetPtrFromString("bucket"),
			Key:           backend.GetPtrFromString("obj"),
			UploadId:      &created.UploadId,
			MpuObjectSize: &size,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
				{PartNumber: int32ptr(1), ETag: &e1},
				{PartNumber: int32ptr(2), ETag: &e2},
			}},
		})
		return err
	}
	size := int64(backend.MinPartSize + len("tail"))
	if err := complete(size + 1); !errors.Is(err, s3err.GetIncorrectMpObjectSizeErr(size, size+1)) {
		t.Fatalf("wrong size = %v", err)
	}
	// The upload is still there, and can be completed with the right size.
	if err := complete(size); err != nil {
		t.Fatal(err)
	}
	head, err := d.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if *head.ContentLength != size {
		t.Fatalf("size = %d, want %d", *head.ContentLength, size)
	}
}

func TestValidateUploadID(t *testing.T) {
	d, _ := newTest(t)
	if err := d.ValidateUploadID(startUpload(t, d, "obj").UploadId); err != nil {
		t.Error(err)
	}
	if err := d.ValidateUploadID("no-upload"); !errors.Is(err, s3err.GetNoSuchUploadErr("no-upload")) {
		t.Errorf("got %v", err)
	}
}
