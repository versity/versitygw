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

package azure

import (
	"context"
	"encoding/base64"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// The event data of a call is the one of the blob it changed, when another
// request replaces the blob while the call runs.
func TestObjectEventOfReplacedBlob(t *testing.T) {
	ctx := context.Background()
	selfCopy := s3response.CopyObjectInput{
		Bucket: aws.String("bkt"), Key: aws.String("obj"), CopySource: aws.String("bkt/obj"),
		MetadataDirective: types.MetadataDirectiveReplace, TaggingDirective: types.TaggingDirectiveReplace,
	}

	t.Run("PutObjectRetention", func(t *testing.T) {
		az, blb := newLockedBlob(t, 1)
		event, err := az.PutObjectRetention(ctx, "bkt", "obj", "", []byte("r"))
		require.NoError(t, err)
		// the retention went on the blob of size 20, and changed its ETag
		assert.Equal(t, s3response.ObjectEvent{Size: aws.Int64(20), ETag: aws.String("3-1")}, event)
		assert.Equal(t, 20, blb.size)
	})

	t.Run("CopyObject onto itself", func(t *testing.T) {
		az, _ := newLockedBlob(t, 1)
		out, err := az.CopyObject(ctx, selfCopy)
		require.NoError(t, err)
		assert.Equal(t, int64(20), aws.ToInt64(out.Event.Size))
		assert.Equal(t, "3-1", aws.ToString(out.CopyObjectResult.ETag))
	})

	t.Run("blob replaced on every try", func(t *testing.T) {
		az, _ := newLockedBlob(t, 1000)
		_, err := az.PutObjectRetention(ctx, "bkt", "obj", "", []byte("r"))
		assert.Equal(t, s3err.GetAPIError(s3err.ErrSlowDown), err)
	})

	t.Run("CopyObject", func(t *testing.T) {
		for replaced, size := range map[bool]*int64{false: aws.Int64(10), true: nil} {
			az, blb := newLockedBlob(t, 0)
			blb.replaceCopy = replaced
			input := selfCopy
			input.CopySource = aws.String("bkt/src")
			input.MetadataDirective = types.MetadataDirectiveCopy
			out, err := az.CopyObject(ctx, input)
			require.NoError(t, err)
			assert.Equal(t, size, out.Event.Size, "replaced: %v", replaced)
			if replaced {
				// the ETag the copy itself has returned
				assert.Equal(t, "copy-1", aws.ToString(out.CopyObjectResult.ETag))
			}
		}
	})
}

// Each deleted object is reported with the version ID of its entry, which is how
// the controller finds the entries to send events for.
func TestDeleteObjectsVersionId(t *testing.T) {
	az, _ := newUploadBlob(t, 0, false)
	entries := []types.ObjectIdentifier{{Key: aws.String("a")}, {Key: aws.String("b"), VersionId: aws.String("null")}}
	res, err := az.DeleteObjects(context.Background(), &s3.DeleteObjectsInput{
		Bucket: aws.String("bkt"), Delete: &types.Delete{Objects: entries},
	})
	require.NoError(t, err)
	assert.Empty(t, res.Error)

	merged := utils.MergeDeleteObjectsResult(entries, make([]error, len(entries)), res)
	assert.Equal(t, []types.DeletedObject{
		{Key: aws.String("a")}, {Key: aws.String("b"), VersionId: aws.String("null")},
	}, merged.Deleted)
}

// The upload is completed once its blocks are committed. A failure to clean up
// after that neither fails the request, nor leaves the event to a repeated one.
func TestCompleteMultipartUploadCleanup(t *testing.T) {
	ctx := context.Background()
	const uploadId = "upload"
	input := &s3.CompleteMultipartUploadInput{
		Bucket: aws.String("bkt"), Key: aws.String("obj"), UploadId: aws.String(uploadId),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: aws.Int32(1), ETag: aws.String(blockIDInt32ToBase64(1))},
		}},
	}
	abort := &s3.AbortMultipartUploadInput{Bucket: input.Bucket, Key: input.Key, UploadId: input.UploadId}
	created := s3response.ObjectEvent{Size: aws.Int64(7)}
	noSuchUpload := s3err.GetAPIError(s3err.ErrNoSuchUpload)

	t.Run("cleaned up", func(t *testing.T) {
		az, _ := newUploadBlob(t, 0, false)
		first, _, err := az.CompleteMultipartUpload(ctx, input)
		require.NoError(t, err)
		assert.Equal(t, created, first.Event)

		again, _, err := az.CompleteMultipartUpload(ctx, input)
		require.NoError(t, err)
		assert.Equal(t, first.ETag, again.ETag)
		assert.Equal(t, s3response.ObjectEvent{Repeated: true}, again.Event)
		assert.Equal(t, noSuchUpload, az.AbortMultipartUpload(ctx, abort))
	})

	t.Run("cleaned up, but the response is an error", func(t *testing.T) {
		az, _ := newUploadBlob(t, http.StatusForbidden, true)
		first, _, err := az.CompleteMultipartUpload(ctx, input)
		require.NoError(t, err)
		assert.Equal(t, created, first.Event)
	})

	t.Run("left behind, then aborted", func(t *testing.T) {
		az, blb := newUploadBlob(t, http.StatusForbidden, false)
		first, _, err := az.CompleteMultipartUpload(ctx, input)
		require.NoError(t, err)
		assert.Equal(t, created, first.Event)
		require.True(t, blb.upload)

		blb.deleteStatus = 0
		assert.Equal(t, noSuchUpload, az.AbortMultipartUpload(ctx, abort))
		assert.False(t, blb.upload)
		assert.NotNil(t, blb.object, "the abort removed the completed object")
	})

	t.Run("aborted", func(t *testing.T) {
		az, blb := newUploadBlob(t, 0, false)
		assert.NoError(t, az.AbortMultipartUpload(ctx, abort))
		assert.False(t, blb.upload)
	})
}

// uploadBlob serves the blobs of one multipart upload that has one part.
type uploadBlob struct {
	// upload is whether the blob of the upload in progress exists
	upload bool
	// object is the metadata of the completed object, nil before that
	object http.Header
	// deleteStatus is the error status of the deletes of the upload, 0 if they
	// succeed, and deleteAnyway is set when such a delete still takes effect
	deleteStatus int
	deleteAnyway bool
}

func newUploadBlob(t *testing.T, deleteStatus int, deleteAnyway bool) (*Azure, *uploadBlob) {
	t.Helper()
	b := &uploadBlob{upload: true, deleteStatus: deleteStatus, deleteAnyway: deleteAnyway}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	client, err := azblob.NewClientWithNoCredential(srv.URL+"/?"+fakeSAS, nil)
	require.NoError(t, err)
	return &Azure{client: client, serviceURL: srv.URL, sasToken: fakeSAS}, b
}

func (b *uploadBlob) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	isObject := strings.HasSuffix(r.URL.Path, "/obj")
	comp := r.URL.Query().Get("comp")
	exists := b.upload
	if isObject {
		exists = b.object != nil
	}

	switch {
	case isObject && comp == "blocklist" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<BlockList><UncommittedBlocks><Block><Name>`+blockIDInt32ToBase64(1)+
			`</Name><Size>7</Size></Block></UncommittedBlocks></BlockList>`)
	case isObject && comp == "blocklist":
		b.object = http.Header{}
		for name, values := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-ms-meta-") {
				b.object[name] = values
			}
		}
		w.Header().Set("ETag", `"1"`)
		w.WriteHeader(http.StatusCreated)
	case !exists:
		w.Header().Set("x-ms-error-code", "BlobNotFound")
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodHead:
		if isObject {
			maps.Copy(w.Header(), b.object)
		}
		w.Header().Set("ETag", `"1"`)
	case comp == "tags":
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<Tags><TagSet></TagSet></Tags>`)
	case r.Method == http.MethodDelete && isObject:
		b.object = nil
		w.WriteHeader(http.StatusAccepted)
	case r.Method == http.MethodDelete:
		if b.deleteStatus == 0 || b.deleteAnyway {
			b.upload = false
		}
		if b.deleteStatus != 0 {
			w.WriteHeader(b.deleteStatus)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

// lockedBlob serves one blob in a container with Object Lock. Every change gives
// the blob the next ETag.
type lockedBlob struct {
	size, etag int
	copyID     string
	// replace is how many times another request replaces the blob after its
	// properties were read
	replace int
	// replaceCopy is set when another request replaces a copy right after it
	// was made
	replaceCopy bool
}

func newLockedBlob(t *testing.T, replace int) (*Azure, *lockedBlob) {
	t.Helper()
	b := &lockedBlob{size: 10, etag: 1, replace: replace}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	client, err := azblob.NewClientWithNoCredential(srv.URL+"/?"+fakeSAS, nil)
	require.NoError(t, err)
	return &Azure{client: client, serviceURL: srv.URL, sasToken: fakeSAS, copyObjectThreshold: 1024}, b
}

func (b *lockedBlob) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.Contains(strings.TrimPrefix(r.URL.Path, "/"), "/") {
		w.Header().Set("x-ms-meta-"+string(keyBucketLock),
			base64.StdEncoding.EncodeToString([]byte(`{"Enabled":true}`)))
		return
	}

	etag := func() string { return `"` + strconv.Itoa(b.etag) + `"` }
	switch {
	case r.Method == http.MethodHead:
		w.Header().Set("ETag", etag())
		w.Header().Set("Content-Length", strconv.Itoa(b.size))
		if b.copyID != "" {
			w.Header().Set("x-ms-copy-id", b.copyID)
		}
		if b.replace > 0 {
			b.replace--
			b.size, b.etag = b.size*2, b.etag+1
		}
	case r.Header.Get("x-ms-copy-source") != "":
		w.Header().Set("ETag", `"copy"`)
		w.Header().Set("x-ms-copy-id", "id")
		w.Header().Set("x-ms-copy-status", "success")
		w.WriteHeader(http.StatusAccepted)
		if !b.replaceCopy {
			b.copyID = "id"
		}
	default:
		if match := r.Header.Get("If-Match"); match != "" && match != etag() {
			w.Header().Set("x-ms-error-code", "ConditionNotMet")
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		b.etag++
		w.Header().Set("ETag", etag())
		if r.URL.Query().Get("comp") == "tags" {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}
