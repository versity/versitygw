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

package backend

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
)

func TestMpUploadMetadataRawGzipRoundTrip(t *testing.T) {
	want := MpUploadMetadata{
		UploadID: "upload-id",
		Parts:    []int64{5, 12, 12},
	}

	stored, err := MarshalMpUploadMetadata(want, false)
	if err != nil {
		t.Fatalf("MarshalMpUploadMetadata: %v", err)
	}
	if len(stored) < 2 || stored[0] != 0x1f || stored[1] != 0x8b {
		t.Fatalf("stored metadata should contain raw gzip payload: %q", stored)
	}
	if bytes.HasPrefix(stored, []byte("{")) {
		t.Fatalf("stored metadata should not be raw JSON: %q", stored)
	}

	got, err := UnmarshalMpUploadMetadata(stored, false)
	if err != nil {
		t.Fatalf("UnmarshalMpUploadMetadata: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata mismatch: got %+v want %+v", got, want)
	}
}

func TestMpUploadMetadataETagsRoundTrip(t *testing.T) {
	want := MpUploadMetadata{
		UploadID: "upload-id",
		Parts:    []int64{5, 12},
		ETags:    []string{`"9a0364b9e99bb480dd25e1f0284c8555"`, `"CRC64NVME-6vsXkKTdGtY="`},
	}

	stored, err := MarshalMpUploadMetadata(want, false)
	if err != nil {
		t.Fatalf("MarshalMpUploadMetadata: %v", err)
	}
	got, err := UnmarshalMpUploadMetadata(stored, false)
	if err != nil {
		t.Fatalf("UnmarshalMpUploadMetadata: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata mismatch: got %+v want %+v", got, want)
	}

	// metadata stored without the ETags reads as it always did
	want.ETags = nil
	stored, err = MarshalMpUploadMetadata(want, false)
	if err != nil {
		t.Fatalf("MarshalMpUploadMetadata: %v", err)
	}
	decompressed, err := DecompressData(stored)
	if err != nil {
		t.Fatalf("DecompressData: %v", err)
	}
	if bytes.Contains(decompressed, []byte("etags")) {
		t.Fatalf("stored metadata should leave the etags out when there are none")
	}
}

func TestMpUploadMetadataBase64RoundTrip(t *testing.T) {
	want := MpUploadMetadata{
		UploadID: "azure-upload-id",
		Parts:    []int64{10, 20, 35},
	}

	stored, err := MarshalMpUploadMetadata(want, true)
	if err != nil {
		t.Fatalf("MarshalMpUploadMetadata: %v", err)
	}
	if len(stored) >= 2 && stored[0] == 0x1f && stored[1] == 0x8b {
		t.Fatalf("stored metadata should not contain raw gzip bytes: %q", stored)
	}

	got, err := UnmarshalMpUploadMetadata(stored, true)
	if err != nil {
		t.Fatalf("UnmarshalMpUploadMetadata: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata mismatch: got %+v want %+v", got, want)
	}
}

func TestUnmarshalMpUploadMetadataLegacyJSON(t *testing.T) {
	want := MpUploadMetadata{
		UploadID: "legacy-upload-id",
		Parts:    []int64{1, 3, 6},
	}

	stored, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	got, err := UnmarshalMpUploadMetadata(stored, false)
	if err != nil {
		t.Fatalf("UnmarshalMpUploadMetadata: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata mismatch: got %+v want %+v", got, want)
	}
	got, err = UnmarshalMpUploadMetadata(stored, true)
	if err != nil {
		t.Fatalf("UnmarshalMpUploadMetadata: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata mismatch: got %+v want %+v", got, want)
	}
}

func TestUnmarshalMpUploadMetadataInvalid(t *testing.T) {
	_, err := UnmarshalMpUploadMetadata([]byte("not-gzip-or-json"), false)
	if err == nil {
		t.Fatal("expected invalid metadata error")
	}
}

func TestWebsiteConfigRawGzipRoundTrip(t *testing.T) {
	want := []byte(`<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument></WebsiteConfiguration>`)

	stored, err := MarshalWebsiteConfig(want, false)
	if err != nil {
		t.Fatalf("MarshalWebsiteConfig: %v", err)
	}
	if len(stored) < 2 || stored[0] != 0x1f || stored[1] != 0x8b {
		t.Fatalf("stored website config should contain raw gzip payload: %q", stored)
	}

	got, err := UnmarshalWebsiteConfig(stored, false)
	if err != nil {
		t.Fatalf("UnmarshalWebsiteConfig: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("website config mismatch: got %q want %q", got, want)
	}
}

func TestWebsiteConfigBase64RoundTrip(t *testing.T) {
	want := []byte(`<WebsiteConfiguration><RedirectAllRequestsTo><HostName>example.com</HostName></RedirectAllRequestsTo></WebsiteConfiguration>`)

	stored, err := MarshalWebsiteConfig(want, true)
	if err != nil {
		t.Fatalf("MarshalWebsiteConfig: %v", err)
	}
	if len(stored) >= 2 && stored[0] == 0x1f && stored[1] == 0x8b {
		t.Fatalf("stored website config should not contain raw gzip bytes: %q", stored)
	}

	got, err := UnmarshalWebsiteConfig(stored, true)
	if err != nil {
		t.Fatalf("UnmarshalWebsiteConfig: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("website config mismatch: got %q want %q", got, want)
	}
}

func TestUnmarshalWebsiteConfigInvalid(t *testing.T) {
	_, err := UnmarshalWebsiteConfig([]byte("not-gzip"), false)
	if err == nil {
		t.Fatal("expected invalid website config error")
	}
}

func TestParseCopySource(t *testing.T) {
	tests := []struct {
		name             string
		copySourceHeader string
		wantBucket       string
		wantObject       string
		wantVersionId    string
		wantErr          bool
		wantErrValue     error
	}{
		{
			name:             "simple path",
			copySourceHeader: "mybucket/myobject",
			wantBucket:       "mybucket",
			wantObject:       "myobject",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "path with leading slash",
			copySourceHeader: "/mybucket/myobject",
			wantBucket:       "mybucket",
			wantObject:       "myobject",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "path with versionId",
			copySourceHeader: "mybucket/myobject?versionId=abc123",
			wantBucket:       "mybucket",
			wantObject:       "myobject",
			wantVersionId:    "abc123",
			wantErr:          false,
		},
		{
			name:             "URL-encoded curly braces",
			copySourceHeader: "mybucket/myfolder/%7Be14c392b-09ad-4188-85f4-b779af00fb88%7D/testfile",
			wantBucket:       "mybucket",
			wantObject:       "myfolder/{e14c392b-09ad-4188-85f4-b779af00fb88}/testfile",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "URL-encoded space",
			copySourceHeader: "mybucket/my%20object",
			wantBucket:       "mybucket",
			wantObject:       "my object",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "URL-encoded special chars",
			copySourceHeader: "mybucket/obj%23%24%25%26",
			wantBucket:       "mybucket",
			wantObject:       "obj#$%&",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "URL-encoded path with versionId",
			copySourceHeader: "mybucket/my%20folder/my%20object?versionId=xyz789",
			wantBucket:       "mybucket",
			wantObject:       "my folder/my object",
			wantVersionId:    "xyz789",
			wantErr:          false,
		},
		{
			name:             "percent-encoded slash as bucket/key separator",
			copySourceHeader: "my-namespace-test-container%2Ftest-blob",
			wantBucket:       "my-namespace-test-container",
			wantObject:       "test-blob",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "percent-encoded slash separator with leading slash",
			copySourceHeader: "/my-namespace-test-container%2Ftest-blob",
			wantBucket:       "my-namespace-test-container",
			wantObject:       "test-blob",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "percent-encoded slash separator with versionId",
			copySourceHeader: "my-bucket%2Fmy-object?versionId=abc123",
			wantBucket:       "my-bucket",
			wantObject:       "my-object",
			wantVersionId:    "abc123",
			wantErr:          false,
		},
		{
			name:             "percent-encoded slash separator with encoded object key",
			copySourceHeader: "my-bucket%2Fmy%20folder%2Fmy%20object",
			wantBucket:       "my-bucket",
			wantObject:       "my folder/my object",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "encoded versionId separator stays in key",
			copySourceHeader: "bucket/safe%3FversionId%3D..%2f..%2fsecret.txt",
			wantBucket:       "bucket",
			wantObject:       "safe?versionId=../../secret.txt",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "encoded empty versionId separator stays in key",
			copySourceHeader: "bucket/secret.txt%3FversionId%3D",
			wantBucket:       "bucket",
			wantObject:       "secret.txt?versionId=",
			wantVersionId:    "",
			wantErr:          false,
		},
		{
			name:             "encoded question mark in key",
			copySourceHeader: "bucket/my%3Fobject?versionId=abc123",
			wantBucket:       "bucket",
			wantObject:       "my?object",
			wantVersionId:    "abc123",
			wantErr:          false,
		},
		{
			name:             "percent-encoded versionId",
			copySourceHeader: "bucket/object?versionId=abc%2Edef",
			wantBucket:       "bucket",
			wantObject:       "object",
			wantVersionId:    "abc.def",
			wantErr:          false,
		},
		{
			name:             "null versionId",
			copySourceHeader: "/bucket/object?versionId=null",
			wantBucket:       "bucket",
			wantObject:       "object",
			wantVersionId:    "null",
			wantErr:          false,
		},
		{
			name:             "empty versionId",
			copySourceHeader: "bucket/object?versionId=",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEmptyVersionId, ""),
		},
		{
			name:             "empty versionId with percent-encoded separator",
			copySourceHeader: "bucket%2Fobject?versionId=",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEmptyVersionId, ""),
		},
		{
			name:             "versionId without a value",
			copySourceHeader: "bucket/object?versionId",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/object?versionId"),
		},
		{
			name:             "lowercase versionid",
			copySourceHeader: "bucket/object?versionid=abc123",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/object?versionid=abc123"),
		},
		{
			name:             "unknown query parameter",
			copySourceHeader: "/bucket/object?foo=bar",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "/bucket/object?foo=bar"),
		},
		{
			name:             "versionId with another query parameter",
			copySourceHeader: "bucket/object?versionId=abc123&foo=bar",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/object?versionId=abc123&foo=bar"),
		},
		{
			name:             "versionId followed by an empty query parameter",
			copySourceHeader: "bucket/object?versionId=&",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/object?versionId=&"),
		},
		{
			name:             "second query",
			copySourceHeader: "bucket/object?versionId=abc?versionId=def",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/object?versionId=abc?versionId=def"),
		},
		{
			name:             "empty query",
			copySourceHeader: "bucket/object?",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/object?"),
		},
		{
			name:             "unencoded question mark in key",
			copySourceHeader: "bucket/my?object",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/my?object"),
		},
		{
			name:             "invalid versionId encoding",
			copySourceHeader: "bucket/object?versionId=%",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "bucket/object?versionId=%"),
		},
		{
			name:             "invalid URL encoding - incomplete escape",
			copySourceHeader: "mybucket/object%",
			wantBucket:       "",
			wantObject:       "",
			wantVersionId:    "",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "mybucket/object%"),
		},
		{
			name:             "invalid URL encoding - invalid hex",
			copySourceHeader: "mybucket/object%ZZ",
			wantBucket:       "",
			wantObject:       "",
			wantVersionId:    "",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "mybucket/object%ZZ"),
		},
		{
			name:             "empty string",
			copySourceHeader: "",
			wantBucket:       "",
			wantObject:       "",
			wantVersionId:    "",
			wantErr:          true,
			wantErrValue:     s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceBucket, ""),
		},
		{
			name:             "missing object",
			copySourceHeader: "mybucket",
			wantBucket:       "mybucket",
			wantObject:       "",
			wantVersionId:    "",
			wantErr:          false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotBucket, gotObject, gotVersionId, err := ParseCopySource(tt.copySourceHeader)

			if tt.wantErr {
				if err == nil {
					t.Errorf("ParseCopySource() error = nil, wantErr %v", tt.wantErr)
					return
				}
				if !errors.Is(err, tt.wantErrValue) {
					t.Errorf("ParseCopySource() error = %v, want error %v", err, tt.wantErrValue)
				}
				return
			}

			if err != nil {
				t.Errorf("ParseCopySource() unexpected error = %v", err)
				return
			}

			if gotBucket != tt.wantBucket {
				t.Errorf("ParseCopySource() gotBucket = %v, want %v", gotBucket, tt.wantBucket)
			}
			if gotObject != tt.wantObject {
				t.Errorf("ParseCopySource() gotObject = %v, want %v", gotObject, tt.wantObject)
			}
			if gotVersionId != tt.wantVersionId {
				t.Errorf("ParseCopySource() gotVersionId = %v, want %v", gotVersionId, tt.wantVersionId)
			}
		})
	}
}

func TestComputeMultipartETagFromPartETags(t *testing.T) {
	etag1 := "5d41402abc4b2a76b9719d911017c592"
	etag2 := "7d793037a0760186574b0282f2f435e7"
	raw1, _ := hex.DecodeString(etag1)
	raw2, _ := hex.DecodeString(etag2)
	sum := md5.Sum(append(raw1, raw2...))
	wantETag := fmt.Sprintf("\"%s-2\"", hex.EncodeToString(sum[:]))

	part := func(n int32, etag string) types.CompletedPart {
		return types.CompletedPart{PartNumber: &n, ETag: &etag}
	}

	tests := []struct {
		name     string
		parts    []types.CompletedPart
		wantETag string
		wantErr  error
	}{
		{
			name:     "quoted and unquoted part etags",
			parts:    []types.CompletedPart{part(1, "\""+etag1+"\""), part(2, etag2)},
			wantETag: wantETag,
		},
		{
			name:    "missing part etag",
			parts:   []types.CompletedPart{{PartNumber: new(int32)}},
			wantErr: s3err.GetAPIError(s3err.ErrMalformedXML),
		},
		{
			name:    "invalid part etag reports the upload, part and etag",
			parts:   []types.CompletedPart{part(1, etag1), part(2, "\"invalidETag\"")},
			wantErr: s3err.GetInvalidPartErr("upload-id", 2, "\"invalidETag\""),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			etag, err := ComputeMultipartETagFromPartETags("upload-id", tt.parts)
			if !reflect.DeepEqual(err, tt.wantErr) {
				t.Fatalf("expected error %#v, got %#v", tt.wantErr, err)
			}
			if etag != tt.wantETag {
				t.Fatalf("expected etag %q, got %q", tt.wantETag, etag)
			}
		})
	}
}

func TestValidateObjectPutPreconditionHeaders(t *testing.T) {
	str := func(s string) *string { return &s }

	tests := []struct {
		name        string
		ifMatch     *string
		ifNoneMatch *string
		wantErr     error
	}{
		{name: "no headers"},
		{name: "if-match etag", ifMatch: str("etag")},
		{name: "if-none-match star", ifNoneMatch: str("*")},
		{
			name:        "both headers",
			ifMatch:     str("*"),
			ifNoneMatch: str("etag"),
			wantErr:     s3err.GetNotImplementedErr("If-Match,If-None-Match", s3err.NmpAdditionalMessageMultipleCondHeaders),
		},
		{
			name:        "if-none-match etag",
			ifNoneMatch: str("etag"),
			wantErr:     s3err.GetNotImplementedErr("If-None-Match", s3err.NmpAdditionalMessageIfNoneMatch),
		},
		{
			name:    "if-match star",
			ifMatch: str("*"),
			wantErr: s3err.GetNotImplementedErr("If-Match", s3err.NmpAdditionalMessageIfMatch),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateObjectPutPreconditionHeaders(tt.ifMatch, tt.ifNoneMatch)
			if !reflect.DeepEqual(err, tt.wantErr) {
				t.Fatalf("expected error %v, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestEvaluatePreconditionsLastModified(t *testing.T) {
	const etag = "b1946ac92492d2347c6235b4d2611184"
	// the object modification time has a sub-second part, while the
	// Last-Modified header and the request dates are in seconds
	modTime := time.Date(2026, 10, 7, 6, 20, 25, 746772327, time.UTC)
	lastModified := modTime.Truncate(time.Second)
	before := lastModified.Add(-time.Second)
	after := lastModified.Add(time.Second)
	tm := func(v time.Time) *time.Time { return &v }

	errCond := s3err.GetPreconditionFailedErr(s3err.ConditionIfUnmodifiedSince)

	for _, tc := range []struct {
		name string
		pre  PreConditions
		want error
	}{
		{"if-modified-since before", PreConditions{IfModSince: tm(before)}, nil},
		{"if-modified-since last modified", PreConditions{IfModSince: tm(lastModified)}, errNotModified},
		{"if-modified-since after", PreConditions{IfModSince: tm(after)}, errNotModified},
		{"if-unmodified-since before", PreConditions{IfUnmodeSince: tm(before)}, errCond},
		{"if-unmodified-since last modified", PreConditions{IfUnmodeSince: tm(lastModified)}, nil},
		{"if-unmodified-since after", PreConditions{IfUnmodeSince: tm(after)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluatePreconditions(etag, modTime, tc.pre)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEvaluatePreconditionsETagList(t *testing.T) {
	const etag = "b1946ac92492d2347c6235b4d2611184"
	modTime := time.Date(2026, 10, 7, 6, 20, 25, 0, time.UTC)
	str := func(v string) *string { return &v }

	errIfMatch := s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)

	// the header values are passed with the outer quotes already trimmed,
	// as utils.ParsePreconditionHeaders does
	for _, tc := range []struct {
		name string
		pre  PreConditions
		want error
	}{
		{"if-match single", PreConditions{IfMatch: str(etag)}, nil},
		{"if-match list last", PreConditions{IfMatch: str(`abc", "` + etag)}, nil},
		{"if-match list first", PreConditions{IfMatch: str(etag + `","abc`)}, nil},
		{"if-match list no match", PreConditions{IfMatch: str(`abc", "def`)}, errIfMatch},
		{"if-none-match single", PreConditions{IfNoneMatch: str(etag)}, errNotModified},
		{"if-none-match list last", PreConditions{IfNoneMatch: str(`abc", "` + etag)}, errNotModified},
		{"if-none-match list no match", PreConditions{IfNoneMatch: str(`abc", "def`)}, nil},
		{"if-none-match star", PreConditions{IfNoneMatch: str("*")}, errNotModified},
		{"if-match star in list", PreConditions{IfMatch: str(`abc", *`)}, nil},
		{"if-none-match star in list", PreConditions{IfNoneMatch: str(`abc", *`)}, errNotModified},
		{"if-match weak", PreConditions{IfMatch: str(`W/"` + etag + `"`)}, nil},
		{"if-none-match weak", PreConditions{IfNoneMatch: str(`W/"` + etag + `"`)}, errNotModified},
		{"if-none-match weak in list", PreConditions{IfNoneMatch: str(`abc", W/"` + etag)}, errNotModified},
		{"if-match space separated", PreConditions{IfMatch: str(`abc" "` + etag)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluatePreconditions(`"`+etag+`"`, modTime, tc.pre)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEvaluatePreconditionsEmptyETagElement(t *testing.T) {
	// an empty list element doesn't match an empty ETag
	list := `abc",,"def`
	got := EvaluatePreconditions("", time.Now(), PreConditions{IfMatch: &list})
	want := s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("if-match: got %v, want %v", got, want)
	}

	got = EvaluatePreconditions("", time.Now(), PreConditions{IfNoneMatch: &list})
	if got != nil {
		t.Fatalf("if-none-match: got %v, want nil", got)
	}
}

func TestEvaluateCopySourcePreconditions(t *testing.T) {
	const etag = "b1946ac92492d2347c6235b4d2611184"
	modTime := time.Date(2026, 10, 7, 6, 20, 25, 746772327, time.UTC)
	lastModified := modTime.Truncate(time.Second)
	before := lastModified.Add(-time.Second)
	after := lastModified.Add(time.Second)
	tm := func(v time.Time) *time.Time { return &v }
	str := func(v string) *string { return &v }

	errIfMatch := s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfMatch)
	errIfNoneMatch := s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfNoneMatch)
	errIfModSince := s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfModifiedSince)
	errIfUnmodSince := s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfUnmodifiedSince)

	for _, tc := range []struct {
		name string
		pre  PreConditions
		want error
	}{
		{"no preconditions", PreConditions{}, nil},
		{"if-match mismatch", PreConditions{IfMatch: str("invalid")}, errIfMatch},
		{"if-match mismatch over the rest", PreConditions{IfMatch: str("invalid"), IfNoneMatch: str(etag), IfModSince: tm(after), IfUnmodeSince: tm(before)}, errIfMatch},
		{"if-match asterisk", PreConditions{IfMatch: str("*")}, nil},
		{"if-match with if-none-match match", PreConditions{IfMatch: str(etag), IfNoneMatch: str(etag)}, errIfNoneMatch},
		{"if-match with if-none-match mismatch", PreConditions{IfMatch: str(etag), IfNoneMatch: str("invalid"), IfModSince: tm(after)}, nil},
		{"if-match with if-modified-since false", PreConditions{IfMatch: str(etag), IfModSince: tm(after), IfUnmodeSince: tm(before)}, errIfModSince},
		{"if-match ignores if-unmodified-since", PreConditions{IfMatch: str(etag), IfUnmodeSince: tm(before)}, nil},
		{"if-none-match match", PreConditions{IfNoneMatch: str(etag)}, errIfNoneMatch},
		{"if-none-match asterisk", PreConditions{IfNoneMatch: str("*")}, errIfNoneMatch},
		{"if-none-match match with if-unmodified-since false", PreConditions{IfNoneMatch: str(etag), IfUnmodeSince: tm(before)}, errIfUnmodSince},
		{"if-none-match mismatch ignores if-modified-since", PreConditions{IfNoneMatch: str("invalid"), IfModSince: tm(after)}, nil},
		{"if-modified-since before", PreConditions{IfModSince: tm(before)}, nil},
		{"if-modified-since last modified", PreConditions{IfModSince: tm(lastModified)}, errIfModSince},
		{"if-modified-since after", PreConditions{IfModSince: tm(after)}, errIfModSince},
		{"both dates false", PreConditions{IfModSince: tm(after), IfUnmodeSince: tm(before)}, errIfUnmodSince},
		{"if-unmodified-since before", PreConditions{IfUnmodeSince: tm(before)}, errIfUnmodSince},
		{"if-unmodified-since last modified", PreConditions{IfUnmodeSince: tm(lastModified)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateCopySourcePreconditions(etag, modTime, tc.pre)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}

	// a copy passes or fails exactly as a read does, but never with a 304
	matches := []*string{nil, str(etag), str("invalid"), str("*"), str(`abc", "` + etag), str(`abc", "def`)}
	dates := []*time.Time{nil, tm(before), tm(lastModified), tm(after)}
	for _, ifMatch := range matches {
		for _, ifNoneMatch := range matches {
			for _, ifModSince := range dates {
				for _, ifUnmodSince := range dates {
					pre := PreConditions{
						IfMatch:       ifMatch,
						IfNoneMatch:   ifNoneMatch,
						IfModSince:    ifModSince,
						IfUnmodeSince: ifUnmodSince,
					}
					readErr := EvaluatePreconditions(etag, modTime, pre)
					copyErr := EvaluateCopySourcePreconditions(etag, modTime, pre)
					if (readErr == nil) != (copyErr == nil) {
						t.Fatalf("%+v: read got %v, copy got %v", pre, readErr, copyErr)
					}
					if copyErr == nil {
						continue
					}
					var pfErr s3err.PreconditionFailedError
					if !errors.As(copyErr, &pfErr) {
						t.Fatalf("%+v: expected a PreconditionFailed copy error, got %v", pre, copyErr)
					}
				}
			}
		}
	}
}

func TestIsValidRange(t *testing.T) {
	for _, rng := range []string{
		"bytes=0-9",
		"bytes=0-0",
		"bytes=10-",
		"bytes=-5",
		"bytes=-0",
		"bytes=00-09",
		"bytes=5-5",
		"bytes=0-9223372036854775807",
	} {
		if !IsValidRange(rng) {
			t.Errorf("expected %q to be a valid range", rng)
		}
	}

	for _, rng := range []string{
		"",
		"bytes=",
		"bytes=-",
		"bytes=5-2",
		"bytes=abc",
		"bytes=a-b",
		"bytes=0-1,3-4",
		"bytes=0-9,",
		"bytes=+0-9",
		"bytes=0-+9",
		"bytes=-+5",
		"bytes=--5",
		"bytes= 0-9",
		"bytes=0 - 9",
		"bytes=0-9 ",
		"bytes 0-9",
		"BYTES=0-9",
		"bites=0-9",
		"0-9",
		"bytes=9223372036854775808-",
		"bytes=0-9223372036854775808",
	} {
		if IsValidRange(rng) {
			t.Errorf("expected %q to be an invalid range", rng)
		}
	}
}

func TestParseObjectTags(t *testing.T) {
	tests := []struct {
		tagging string
		want    map[string]string
		wantErr error
	}{
		{"AWS:x=v", map[string]string{"AWS:x": "v"}, nil},
		{"aws=v", map[string]string{"aws": "v"}, nil},
		{"key=aws%3Ax", map[string]string{"key": "aws:x"}, nil},
		{"aws:x=v", nil, s3err.GetInvalidTagErr(s3err.ErrObjectTagKeyAWSPrefix, "aws:x", "")},
		{"aws%3Ax=v", nil, s3err.GetInvalidTagErr(s3err.ErrObjectTagKeyAWSPrefix, "aws:x", "")},
	}

	for _, tt := range tests {
		t.Run(tt.tagging, func(t *testing.T) {
			got, err := ParseObjectTags(tt.tagging)
			if !reflect.DeepEqual(err, tt.wantErr) {
				t.Fatalf("expected error %v, instead got %v", tt.wantErr, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("expected %v, instead got %v", tt.want, got)
			}
		})
	}
}
