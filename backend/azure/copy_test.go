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
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

const testServiceURL = "https://devstoreaccount1.blob.core.windows.net/devstoreaccount1"

func testSharedKeyAzure(t *testing.T) *Azure {
	t.Helper()

	// Any valid base64 key will do: the SAS is signed and inspected locally and
	// never sent anywhere, so there is no need for a real account key.
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("generate account key: %v", err)
	}

	cred, err := azblob.NewSharedKeyCredential("devstoreaccount1",
		base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatalf("NewSharedKeyCredential: %v", err)
	}

	return &Azure{
		serviceURL:     testServiceURL,
		sharedkeyCreds: cred,
	}
}

// copySourceURL returns plain errors: the fallback classification is applied
// once, by its caller. Keeping it in a single place is what puts every failure
// to build a source URL on the fallback path, including the ones that only
// surface in production (GetUserDelegationCredential when the gateway identity
// lacks the Storage Blob Delegator role, or against an endpoint with no
// delegation key API).
func TestCopySourceURLErrorsAreNotPreClassified(t *testing.T) {
	az := &Azure{serviceURL: testServiceURL}

	_, err := az.copySourceURL(context.Background(), "src-bucket", "src-object")
	if err == nil {
		t.Fatal("expected an error when no credentials are configured")
	}
	if errors.Is(err, errServerSideCopyFallback) {
		t.Fatal("copySourceURL must not classify its own errors; its caller does")
	}
}

// The other half of that contract: an unsignable copy source has to reach the
// caller classified as "server-side copy unavailable", so that CopyObject falls
// back to download+reupload instead of failing the request.
func TestServerSideCopyObjectNoCredentialsFallsBack(t *testing.T) {
	az := &Azure{serviceURL: testServiceURL}

	_, err := az.serverSideCopyObject(context.Background(),
		s3response.CopyObjectInput{}, "src-bucket", "src-object", nil, nil, nil)
	if err == nil {
		t.Fatal("expected an error when no credentials are configured")
	}
	if !errors.Is(err, errServerSideCopyFallback) {
		t.Fatalf("error must be classified as a fallback, got %v", err)
	}
}

// The MetadataDirective COPY path reads the source properties to filter the
// internal website-redirect key out of the destination metadata, so a caller
// that omits them must be turned away rather than panicking. Falling back keeps
// the copy correct, and skipping the filter instead would silently reintroduce
// the leaked redirect.
func TestServerSideCopyObjectNilSourcePropsFallsBack(t *testing.T) {
	az := testSharedKeyAzure(t)

	_, err := az.serverSideCopyObject(context.Background(),
		s3response.CopyObjectInput{}, "src-bucket", "src-object", nil, nil, nil)
	if err == nil {
		t.Fatal("expected an error when the source properties are missing")
	}
	if !errors.Is(err, errServerSideCopyFallback) {
		t.Fatalf("error must be classified as a fallback, got %v", err)
	}
}

// The copy-source SAS has to be signed, read-only and scoped to the source
// blob. Its service version is pinned by configuration for endpoints that lag
// the SDK, and left at the SDK default otherwise; an override that silently
// stopped being applied would not fail the integration suite, because copies
// would fall back to download+reupload rather than error.
func TestCopySourceURLSharedKeySAS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
	}{
		{name: "sdk default version", version: ""},
		{name: "pinned version", version: "2025-11-05"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			az := testSharedKeyAzure(t)
			az.copySASVersion = tc.version

			got, err := az.copySourceURL(context.Background(), "src-bucket", "src-object")
			if err != nil {
				t.Fatalf("copySourceURL: %v", err)
			}

			base, query, ok := strings.Cut(got, "?")
			if !ok {
				t.Fatalf("expected a query string carrying the SAS, got %v", got)
			}
			if want := az.getBlobURL("src-bucket", "src-object"); base != want {
				t.Fatalf("expected blob URL %v, got %v", want, base)
			}

			vals, err := url.ParseQuery(query)
			if err != nil {
				t.Fatalf("ParseQuery: %v", err)
			}
			if vals.Get("sig") == "" {
				t.Error("expected a signature in the SAS")
			}
			if got := vals.Get("sp"); got != "r" {
				t.Errorf("expected read-only permissions, got %q", got)
			}
			if got := vals.Get("sr"); got != "b" {
				t.Errorf("expected a blob-scoped SAS, got %q", got)
			}

			sv := vals.Get("sv")
			if tc.version == "" {
				if sv == "" {
					t.Error("expected the SDK default service version to be filled in")
				}
				return
			}
			if sv != tc.version {
				t.Errorf("expected service version %q, got %q", tc.version, sv)
			}
		})
	}
}

// A copy with the COPY metadata directive keeps the user metadata and the
// Expires of its source, and none of the keys that only describe the source.
func TestDeleteUncopiedMetadata(t *testing.T) {
	meta := map[string]string{
		"Mykey":                    "my value",
		string(keyExpires):         "Thu, 01 Dec 2094 16:00:00 GMT",
		string(keyWebsiteRedirect): "/other-object",
		string(keyObjRetention):    `{"Mode":"GOVERNANCE"}`,
		string(keyObjLegalHold):    "1",
		string(keyMpMetadata):      "multipart metadata",
	}

	deleteUncopiedMetadata(meta)

	want := map[string]string{
		"Mykey":            "my value",
		string(keyExpires): "Thu, 01 Dec 2094 16:00:00 GMT",
	}
	if !maps.Equal(meta, want) {
		t.Fatalf("copied metadata = %v, want %v", meta, want)
	}
}

// partCopyServer answers the requests of an UploadPartCopy whose source is
// data. stageFromURL decides the answer to Put Block From URL.
type partCopyServer struct {
	data         string
	version      int
	deleted      bool
	stageFromURL func(w http.ResponseWriter)
	// overwriteOnRead breaks the first download off and overwrites the source
	overwriteOnRead bool

	fromURL   []http.Header
	staged    []string
	zeroParts string
}

func azTestError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("x-ms-error-code", code)
	w.WriteHeader(status)
}

func (s *partCopyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	isSource := strings.HasPrefix(r.URL.Path, "/acct/src-bucket/")
	switch {
	case r.Method == http.MethodPut && r.URL.Query().Get("comp") == "metadata":
		s.zeroParts = r.Header.Get("x-ms-meta-" + string(keyMpZeroBytesParts))
	case r.Method == http.MethodPut && r.Header.Get("x-ms-copy-source") != "":
		s.fromURL = append(s.fromURL, r.Header.Clone())
		if s.stageFromURL != nil {
			s.stageFromURL(w)
			return
		}
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		s.staged = append(s.staged, string(body))
		w.WriteHeader(http.StatusCreated)
	case isSource && s.deleted:
		azTestError(w, http.StatusNotFound, "BlobNotFound")
	case isSource:
		etag := fmt.Sprintf("\"v%d\"", s.version)
		w.Header().Set("ETag", etag)
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprint(len(s.data)))
			return
		}
		if r.Header.Get("If-Match") != etag {
			azTestError(w, http.StatusPreconditionFailed, "ConditionNotMet")
			return
		}
		var first, last int
		fmt.Sscanf(r.Header.Get("x-ms-range"), "bytes=%d-%d", &first, &last)
		w.Header().Set("Content-Length", fmt.Sprint(last-first+1))
		w.WriteHeader(http.StatusPartialContent)
		if s.overwriteOnRead {
			s.overwriteOnRead = false
			io.WriteString(w, s.data[first:last])
			w.(http.Flusher).Flush()
			s.version++
			s.data = strings.ToUpper(s.data)
			panic(http.ErrAbortHandler)
		}
		io.WriteString(w, s.data[first:last+1])
	}
}

func testPartCopy(t *testing.T, srv *partCopyServer, threshold int64, noCreds bool, copySource, copyRange string) error {
	t.Helper()

	ts := httptest.NewServer(srv)
	defer ts.Close()

	az, err := newAzure("acct", base64.StdEncoding.EncodeToString([]byte("key")),
		ts.URL+"/acct", "", threshold, "", func(o *policy.ClientOptions) { o.Retry.MaxRetries = -1 })
	if err != nil {
		t.Fatalf("newAzure: %v", err)
	}
	if noCreds {
		// the client keeps its credentials, only signing the source URL fails
		az.sharedkeyCreds = nil
	}

	partNumber := int32(1)
	_, err = az.UploadPartCopy(context.Background(), &s3.UploadPartCopyInput{
		Bucket:          backend.GetPtrFromString("dst-bucket"),
		Key:             backend.GetPtrFromString("dst-object"),
		UploadId:        backend.GetPtrFromString("upload-id"),
		PartNumber:      &partNumber,
		CopySource:      &copySource,
		CopySourceRange: &copyRange,
	})
	return err
}

const (
	testCopySource    = "src-bucket/dir/src%20object"
	testCopyThreshold = 1 << 30
)

func TestUploadPartCopyRequest(t *testing.T) {
	data := strings.Repeat("0123456789", 10)
	for _, tc := range []struct {
		name       string
		data       string
		threshold  int64
		copySource string
		copyRange  string
		wantRange  string
		wantZero   string
		wantErr    error
	}{
		{name: "whole object", data: data, wantRange: "bytes=0-99"},
		{name: "null version", data: data, copySource: testCopySource + "?versionId=null", wantRange: "bytes=0-99"},
		{name: "range", data: data, copyRange: "bytes=10-19", wantRange: "bytes=10-19"},
		{name: "range within the size limit", data: data, threshold: 10, copyRange: "bytes=10-19", wantRange: "bytes=10-19"},
		{name: "range exceeding source", data: data, copyRange: "bytes=0-100", wantErr: s3err.GetInvalidArgExceedingRange(100)},
		{name: "inverted range past the source", data: data, copyRange: "bytes=200-150",
			wantErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceRange, "bytes=200-150")},
		{name: "over the size limit", data: data, threshold: 99, wantErr: s3err.GetCopySourceObjectTooLargeErr(99)},
		{name: "empty source", wantZero: "1"},
		{name: "version id", data: data, copySource: testCopySource + "?versionId=abc",
			wantErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, "abc")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.threshold == 0 {
				tc.threshold = testCopyThreshold
			}
			if tc.copySource == "" {
				tc.copySource = testCopySource
			}
			srv := &partCopyServer{data: tc.data}
			err := testPartCopy(t, srv, tc.threshold, false, tc.copySource, tc.copyRange)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
			if srv.zeroParts != tc.wantZero {
				t.Errorf("expected zero-byte parts %q, got %q", tc.wantZero, srv.zeroParts)
			}
			if tc.wantRange == "" {
				if len(srv.fromURL) != 0 {
					t.Fatal("expected no block to be staged")
				}
				return
			}
			if len(srv.fromURL) != 1 {
				t.Fatalf("expected 1 staged block, got %v", len(srv.fromURL))
			}

			staged := srv.fromURL[0]
			src, err := url.Parse(staged.Get("x-ms-copy-source"))
			if err != nil {
				t.Fatalf("parse copy source: %v", err)
			}
			if src.Path != "/acct/src-bucket/dir/src object" || src.Query().Get("sig") == "" {
				t.Errorf("expected a signed URL of the source blob, got %v", src)
			}
			if got := staged.Get("x-ms-source-range"); got != tc.wantRange {
				t.Errorf("expected source range %q, got %q", tc.wantRange, got)
			}
			if got := staged.Get("x-ms-source-if-match"); got != `"v0"` {
				t.Errorf("expected the copy to be pinned to the checked blob, got %q", got)
			}
		})
	}
}

// A source that is overwritten or deleted between its check and its copy is
// checked again instead of failing the request with an internal error.
func TestUploadPartCopySourceChanged(t *testing.T) {
	for _, tc := range []struct {
		name       string
		changes    int
		deleted    bool
		wantStaged int
		wantErr    error
	}{
		{name: "overwritten once", changes: 1, wantStaged: 2},
		{name: "overwritten on every attempt", changes: copySourceAttempts, wantStaged: copySourceAttempts,
			wantErr: s3err.GetAPIError(s3err.ErrSlowDown)},
		{name: "deleted", changes: 1, deleted: true, wantStaged: 1, wantErr: s3err.GetAPIError(s3err.ErrNoSuchKey)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &partCopyServer{data: "0123456789"}
			srv.stageFromURL = func(w http.ResponseWriter) {
				switch {
				case srv.version == tc.changes:
					w.WriteHeader(http.StatusCreated)
				case tc.deleted:
					srv.deleted = true
					azTestError(w, http.StatusNotFound, "CannotVerifyCopySource")
				default:
					srv.version++
					azTestError(w, http.StatusPreconditionFailed, "SourceConditionNotMet")
				}
			}
			err := testPartCopy(t, srv, testCopyThreshold, false, testCopySource, "bytes=2-4")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
			if len(srv.fromURL) != tc.wantStaged {
				t.Errorf("expected %v attempts, got %v", tc.wantStaged, len(srv.fromURL))
			}
			for i, h := range srv.fromURL {
				if got, want := h.Get("x-ms-source-if-match"), fmt.Sprintf("\"v%d\"", i); got != want {
					t.Errorf("attempt %v: expected If-Match %v, got %v", i, want, got)
				}
			}
		})
	}
}

// As in CopyObject, a source URL that can't be signed, or that Azure can't read,
// must not fail the copy: the range is downloaded and staged by the gateway.
func TestUploadPartCopyFallsBackToDownload(t *testing.T) {
	for _, tc := range []struct {
		name      string
		refused   bool
		overwrite bool
		want      string
	}{
		{name: "unsignable source", want: "cde"},
		{name: "unsignable source overwritten while it is read", overwrite: true, want: "CDE"},
		{name: "source refused by Azure", refused: true, want: "cde"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &partCopyServer{data: "abcdefghij", overwriteOnRead: tc.overwrite}
			wantFromURL := 0
			if tc.refused {
				wantFromURL = 1
				srv.stageFromURL = func(w http.ResponseWriter) {
					azTestError(w, http.StatusForbidden, "CannotVerifyCopySource")
				}
			}
			if err := testPartCopy(t, srv, testCopyThreshold, !tc.refused, testCopySource, "bytes=2-4"); err != nil {
				t.Fatalf("UploadPartCopy: %v", err)
			}
			if len(srv.fromURL) != wantFromURL {
				t.Errorf("expected %v Put Block From URL, got %v", wantFromURL, len(srv.fromURL))
			}
			if len(srv.staged) != 1 || srv.staged[0] != tc.want {
				t.Errorf("expected %q to be staged, got %q", tc.want, srv.staged)
			}
		})
	}
}

// valueCountContext counts the calls to Value.
type valueCountContext struct {
	context.Context
	calls atomic.Int32
}

func (c *valueCountContext) Value(key any) any {
	c.calls.Add(1)
	return c.Context.Value(key)
}

// When Azure answers before it has read the whole block, net/http can read the
// body once more after the call has returned. fasthttp may be reusing the
// request context by then, so its Value must not be called.
func TestStagePartDownloadLateRead(t *testing.T) {
	ts := httptest.NewServer(&partCopyServer{data: "0123456789"})
	defer ts.Close()

	az, err := newAzure("acct", base64.StdEncoding.EncodeToString([]byte("key")),
		ts.URL+"/acct", "", testCopyThreshold, "")
	if err != nil {
		t.Fatalf("newAzure: %v", err)
	}
	srcClient, err := az.getBlobClient("src-bucket", "src-object")
	if err != nil {
		t.Fatalf("getBlobClient: %v", err)
	}
	dstClient, err := az.getBlockBlobClient("dst-bucket", "dst-object")
	if err != nil {
		t.Fatalf("getBlockBlobClient: %v", err)
	}

	etag := azcore.ETag(`"v0"`)
	src := &blobRangeReader{client: srcClient, rng: blob.HTTPRange{Count: 10}, etag: &etag}
	ctx := &valueCountContext{Context: context.Background()}
	if err := stagePartDownload(ctx, dstClient, blockIDInt32ToBase64(1), src); err != nil {
		t.Fatalf("stagePartDownload: %v", err)
	}

	calls := ctx.calls.Load()
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	if _, err := src.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Errorf("expected the late read to be canceled, got %v", err)
	}
	if got := ctx.calls.Load() - calls; got != 0 {
		t.Errorf("the late read called Value of the request context %v times", got)
	}
}

func TestCopyObjectRejectsVersionId(t *testing.T) {
	ts := httptest.NewServer(&partCopyServer{data: "0123456789"})
	defer ts.Close()

	az, err := newAzure("acct", base64.StdEncoding.EncodeToString([]byte("key")),
		ts.URL+"/acct", "", testCopyThreshold, "")
	if err != nil {
		t.Fatalf("newAzure: %v", err)
	}
	_, err = az.CopyObject(context.Background(), s3response.CopyObjectInput{
		Bucket:     backend.GetPtrFromString("dst-bucket"),
		Key:        backend.GetPtrFromString("dst-object"),
		CopySource: backend.GetPtrFromString(testCopySource + "?versionId=abc"),
	})
	if want := s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, "abc"); !errors.Is(err, want) {
		t.Fatalf("expected error %v, got %v", want, err)
	}
}
