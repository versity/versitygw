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
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// TestObjectEvent checks the event data the calls that change an object
// return.
func TestObjectEvent(t *testing.T) {
	ctx := context.Background()
	const bucket = "testbucket"
	retention := []byte(`{"Mode":"GOVERNANCE"}`)

	for mode := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newEventTestPosix(t, mode, bucket)
			old := putTestBody(t, p, bucket, "obj", "1234")
			cur := putTestBody(t, p, bucket, "obj", "123456")
			dir := putTestBody(t, p, bucket, "dir/", "")

			for _, tt := range []struct {
				name, key, versionId string
				object               s3response.PutObjectOutput
				size                 int64
			}{
				{"current version", "obj", "", cur, 6},
				{"current version by ID", "obj", cur.VersionID, cur, 6},
				{"noncurrent version", "obj", old.VersionID, old, 4},
				{"directory object", "dir/", "", dir, 0},
			} {
				t.Run(tt.name, func(t *testing.T) {
					want := s3response.ObjectEvent{Size: &tt.size, ETag: &tt.object.ETag, VersionId: &tt.object.VersionID}

					got, err := p.PutObjectTagging(ctx, bucket, tt.key, tt.versionId, map[string]string{"k": "v"})
					require.NoError(t, err)
					assert.Equal(t, want, got)
					got, err = p.DeleteObjectTagging(ctx, bucket, tt.key, tt.versionId)
					require.NoError(t, err)
					assert.Equal(t, want, got)
					// there are no tags to remove any more
					got, err = p.DeleteObjectTagging(ctx, bucket, tt.key, tt.versionId)
					require.NoError(t, err)
					assert.Equal(t, want, got)
					got, err = p.PutObjectRetention(ctx, bucket, tt.key, tt.versionId, retention)
					require.NoError(t, err)
					assert.Equal(t, want, got)
				})
			}
		})
	}
}

// TestObjectEventSize checks the sizes the copy and multipart calls return,
// and that a repeated CompleteMultipartUpload is told apart from the one that
// created the object.
func TestObjectEventSize(t *testing.T) {
	ctx := context.Background()
	bucket, src, key := "testbucket", "src", "dir/obj"
	p := newEventTestPosix(t, "sidecar", "")
	createTestBucket(t, p, bucket)
	putTestBody(t, p, bucket, src, "12345")

	// a copy to another key, and one of an object onto itself
	for _, dst := range []string{key, src} {
		out, err := p.CopyObject(ctx, testCopyInput(bucket, src, dst))
		require.NoError(t, err)
		assert.Equal(t, int64(5), aws.ToInt64(out.Event.Size), "copy to %v", dst)
	}

	uploadID, parts := uploadTestParts(t, p, s3response.CreateMultipartUploadInput{Bucket: &bucket, Key: &key})
	for copyRange, size := range map[string]int64{"": 5, "bytes=2-": 3, "bytes=1-3": 3} {
		part, err := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
			Bucket: &bucket, Key: &key, UploadId: &uploadID, PartNumber: aws.Int32(2),
			CopySource: aws.String(bucket + "/" + src), CopySourceRange: &copyRange,
		})
		require.NoError(t, err)
		assert.Equal(t, size, aws.ToInt64(part.Event.Size), "range %q", copyRange)
		parts[1].ETag = part.ETag
	}
	out, err := p.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: &bucket, Key: &key, UploadId: &uploadID, PartNumber: aws.Int32(2),
		ContentLength: aws.Int64(3), Body: strings.NewReader("abc"),
	})
	require.NoError(t, err)
	parts[1].ETag = out.ETag

	input := completeTestUploadInput(bucket, key, uploadID, parts)
	first, _, err := p.CompleteMultipartUpload(ctx, input)
	require.NoError(t, err)
	assert.Equal(t, s3response.ObjectEvent{Size: aws.Int64(backend.MinPartSize + 3)}, first.Event)

	again, _, err := p.CompleteMultipartUpload(ctx, input)
	require.NoError(t, err)
	assert.Equal(t, first.ETag, again.ETag)
	assert.Equal(t, s3response.ObjectEvent{Repeated: true}, again.Event)
}

// TestObjectEventOfInterruptedUpload repeats a completion that was cut off after
// it published the object, and before it removed the upload. Its event was not
// sent, so the repeated one has to send it.
func TestObjectEventOfInterruptedUpload(t *testing.T) {
	ctx := context.Background()
	const bucket, key = "testbucket", "dir/obj"

	for mode := range metaModes(t) {
		for _, integrityEtag := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v/data integrity ETag %v", mode, integrityEtag), func(t *testing.T) {
				p := newEventTestPosix(t, mode, bucket)
				p.dataIntegrityEtag = integrityEtag
				uploadID, parts := uploadTestParts(t, p, s3response.CreateMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String(key)})
				input := completeTestUploadInput(bucket, key, uploadID, parts)

				// the directory name of the claim, as the completion makes it
				claim, err := backend.ComputeMultipartETagFromPartETags(uploadID, parts)
				if integrityEtag {
					sum := sha256.New()
					for _, part := range parts {
						fmt.Fprintf(sum, "%d:%s;", *part.PartNumber, strings.Trim(*part.ETag, `"`))
					}
					claim, err = fmt.Sprintf("%x-%d", sum.Sum(nil), len(parts)), nil
				}
				require.NoError(t, err)
				claimDir := p.ObjectPath(bucket, filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sha256.Sum256([]byte(key))),
					uploadID+"."+strings.Trim(claim, `"`)+inProgressSuffix))

				// the claim of a completion that has not published the object
				uploadDir := filepath.Join(filepath.Dir(claimDir), uploadID)
				if !integrityEtag {
					require.NoError(t, os.Rename(uploadDir, claimDir))
					running, _, err := p.CompleteMultipartUpload(ctx, input)
					require.NoError(t, err)
					assert.Equal(t, s3response.ObjectEvent{Repeated: true}, running.Event)
					require.NoError(t, os.Rename(claimDir, uploadDir))
				}

				first, firstVersion, err := p.CompleteMultipartUpload(ctx, input)
				require.NoError(t, err)

				// the parts were being removed
				require.NoError(t, os.MkdirAll(claimDir, 0o755))
				again, version, err := p.CompleteMultipartUpload(ctx, input)
				require.NoError(t, err)
				assert.Equal(t, first.ETag, again.ETag)
				assert.Equal(t, firstVersion, version)
				require.NotEmpty(t, version)
				assert.Equal(t, first.Event, again.Event)
				require.NotNil(t, again.Event.Size)

				// the lock is released on every path
				require.NoError(t, os.RemoveAll(claimDir))
				again, version, err = p.CompleteMultipartUpload(ctx, input)
				require.NoError(t, err)
				assert.Equal(t, firstVersion, version)
				assert.Equal(t, s3response.ObjectEvent{Repeated: true}, again.Event)
				putTestBody(t, p, bucket, key, "12345")
				_, _, err = p.CompleteMultipartUpload(ctx, input)
				assert.Equal(t, s3err.GetAPIError(s3err.ErrNoSuchUpload), err)
			})
		}
	}
}

// TestObjectEventRace tags an object while it is overwritten. The event data
// has to be the one of a single version, and the tags have to be on that
// version.
func TestObjectEventRace(t *testing.T) {
	ctx := context.Background()
	const bucket, key, writes = "testbucket", "obj", 60

	for mode := range metaModes(t) {
		for _, byVersion := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v/by version ID %v", mode, byVersion), func(t *testing.T) {
				p := newEventTestPosix(t, mode, bucket)

				versions := map[string]s3response.ObjectEvent{}
				var mu sync.Mutex
				latest := ""
				put := func(i int) {
					body := strings.Repeat("x", i)
					out, err := p.PutObject(ctx, s3response.PutObjectInput{
						Bucket: aws.String(bucket), Key: aws.String(key),
						ContentLength: aws.Int64(int64(i)), Body: strings.NewReader(body),
					})
					if !assert.NoError(t, err) {
						return
					}
					mu.Lock()
					defer mu.Unlock()
					latest = out.VersionID
					versions[latest] = s3response.ObjectEvent{
						Size: aws.Int64(int64(i)), ETag: &out.ETag, VersionId: aws.String(latest),
					}
				}
				put(1)

				var wg sync.WaitGroup
				done := make(chan struct{})
				wg.Go(func() {
					defer close(done)
					for i := range writes {
						put(i + 2)
					}
				})

				var events []s3response.ObjectEvent
				lastTag := map[string]string{}
				for i := 0; ; i++ {
					versionId := ""
					if byVersion {
						mu.Lock()
						versionId = latest
						mu.Unlock()
					}
					tag := fmt.Sprint(i)
					event, err := p.PutObjectTagging(ctx, bucket, key, versionId, map[string]string{"n": tag})
					if !assert.NoError(t, err) {
						break
					}
					events = append(events, event)
					lastTag[aws.ToString(event.VersionId)] = tag
					if byVersion {
						assert.Equal(t, versionId, aws.ToString(event.VersionId))
					}
					select {
					case <-done:
					default:
						continue
					}
					break
				}
				wg.Wait()

				for _, event := range events {
					assert.Equal(t, versions[aws.ToString(event.VersionId)], event)
				}
				for versionId := range versions {
					tags, err := p.GetObjectTagging(ctx, bucket, key, versionId)
					require.NoError(t, err)
					assert.Equal(t, lastTag[versionId], tags["n"], "tags of version %v", versionId)
				}
				t.Logf("%v events on %v of %v versions", len(events), len(lastTag), len(versions))
			})
		}
	}
}

// TestObjectEventSelfCopyRace copies an object onto itself while it is
// overwritten. In a bucket without versioning only its metadata is rewritten,
// and the size has to be the one of the object with the ETag returned.
func TestObjectEventSelfCopyRace(t *testing.T) {
	ctx := context.Background()
	const bucket, key, writes = "testbucket", "obj", 60

	for mode := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newEventTestPosix(t, mode, "")
			createTestBucket(t, p, bucket)
			sizes := map[string]int64{putTestBody(t, p, bucket, key, "x").ETag: 1}

			var wg sync.WaitGroup
			done := make(chan struct{})
			wg.Go(func() {
				defer close(done)
				for i := int64(2); i < writes; i++ {
					sizes[putTestBody(t, p, bucket, key, strings.Repeat("x", int(i))).ETag] = i
				}
			})

			got := map[string]int64{}
			for running := true; running; {
				select {
				case <-done:
					running = false
				default:
				}
				out, err := p.CopyObject(ctx, testCopyInput(bucket, key, key))
				if !assert.NoError(t, err) {
					break
				}
				etag, size := *out.CopyObjectResult.ETag, aws.ToInt64(out.Event.Size)
				if prev, ok := got[etag]; ok && prev != size {
					t.Errorf("object %v has sizes %v and %v", etag, prev, size)
				}
				got[etag] = size
			}
			wg.Wait()
			for etag, size := range got {
				assert.Equal(t, sizes[etag], size, "object %v", etag)
			}
		})
	}
}

// TestObjectEventOfOpenFile reads the event data of an object that was replaced
// after it was opened.
func TestObjectEventOfOpenFile(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the attributes of an open file are read by its path")
	}
	const bucket, key = "testbucket", "obj"
	p := newEventTestPosix(t, "xattr", bucket)
	opened := putTestBody(t, p, bucket, key, "123")
	f, err := os.Open(p.ObjectPath(bucket, key))
	require.NoError(t, err)
	defer f.Close()
	putTestBody(t, p, bucket, key, "12345")

	assert.Equal(t, s3response.ObjectEvent{Size: aws.Int64(3), ETag: &opened.ETag, VersionId: &opened.VersionID},
		p.ObjectEvent(context.Background(), f, bucket, key))
}

// newEventTestPosix returns a posix backend that supports versioning. With a
// bucket, it creates it with versioning and Object Lock enabled.
func newEventTestPosix(t *testing.T, mode, bucket string) *Posix {
	t.Helper()
	storer, opts := metaModes(t)[mode](t)
	opts.VersioningDir = t.TempDir()
	opts.CopyObjectThreshold = 1024
	p, err := New(t.TempDir(), storer, opts)
	require.NoError(t, err)
	if bucket != "" {
		createTestBucket(t, p, bucket)
		require.NoError(t, p.PutBucketVersioning(context.Background(), bucket, types.BucketVersioningStatusEnabled))
		require.NoError(t, p.PutObjectLockConfiguration(context.Background(), bucket, []byte(`{"Enabled":true}`)))
	}
	return p
}

func putTestBody(t *testing.T, p *Posix, bucket, key, body string) s3response.PutObjectOutput {
	t.Helper()
	out, err := p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: &bucket, Key: &key, ContentLength: aws.Int64(int64(len(body))), Body: strings.NewReader(body),
	})
	assert.NoError(t, err)
	return out
}

func testCopyInput(bucket, src, dst string) s3response.CopyObjectInput {
	return s3response.CopyObjectInput{
		Bucket: &bucket, Key: &dst, CopySource: aws.String(bucket + "/" + src),
		ExpectedBucketOwner: aws.String(""), MetadataDirective: types.MetadataDirectiveReplace,
	}
}
