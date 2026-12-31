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
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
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

func TestServerSideCopyMetadata(t *testing.T) {
	bucket, key := "dest-bucket", "dest-key"
	owner := "source"
	redirect := "/old"
	for _, tc := range []struct {
		name      string
		directive types.MetadataDirective
		metadata  map[string]string
		srcMeta   map[string]*string
		want      map[string]string
	}{
		{
			name:      "nil replacement",
			directive: types.MetadataDirectiveReplace,
			srcMeta:   map[string]*string{"owner": &owner},
			want:      map[string]string{},
		},
		{
			name:      "empty replacement",
			directive: types.MetadataDirectiveReplace,
			metadata:  map[string]string{},
			srcMeta:   map[string]*string{"owner": &owner},
			want:      map[string]string{},
		},
		{
			name:      "explicit replacement",
			directive: types.MetadataDirectiveReplace,
			metadata:  map[string]string{"owner": "new"},
			srcMeta:   map[string]*string{"owner": &owner},
			want:      map[string]string{"owner": "new"},
		},
		{
			name:    "default copy keeps user metadata",
			srcMeta: map[string]*string{"owner": &owner},
			want:    map[string]string{"owner": owner},
		},
		{
			name:    "default copy drops only uncopied metadata",
			srcMeta: map[string]*string{string(keyWebsiteRedirect): &redirect},
			want:    map[string]string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dest atomic.Value
			var setMetadataCalled atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Header.Get("x-ms-copy-source") != "":
					// Copy Blob inherits source metadata when no x-ms-meta-* headers are sent.
					got := make(map[string]*string)
					for k, vals := range r.Header {
						if rest, ok := strings.CutPrefix(strings.ToLower(k), "x-ms-meta-"); ok && len(vals) > 0 {
							v := vals[0]
							got[rest] = &v
						}
					}
					if len(got) == 0 {
						for k, v := range tc.srcMeta {
							got[strings.ToLower(k)] = v
						}
					}
					dest.Store(got)
					w.Header().Set("x-ms-copy-status", "success")
					w.WriteHeader(http.StatusAccepted)
				case r.Method == http.MethodPut && r.URL.Query().Get("comp") == "metadata":
					setMetadataCalled.Store(true)
				}
			}))
			defer srv.Close()
			az := testSharedKeyAzure(t)
			client, err := azblob.NewClientWithNoCredential(srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			az.client = client
			dst, err := az.getBlobClient(bucket, key)
			if err != nil {
				t.Fatal(err)
			}
			props := &blob.GetPropertiesResponse{Metadata: tc.srcMeta}
			_, err = az.serverSideCopyObject(context.Background(), s3response.CopyObjectInput{
				Bucket: &bucket, Key: &key, MetadataDirective: tc.directive, Metadata: tc.metadata,
			}, "src-bucket", "src-key", dst, nil, props)
			if err != nil {
				t.Fatal(err)
			}
			if setMetadataCalled.Load() {
				t.Fatal("unexpected post-copy SetMetadata call")
			}
			raw, _ := dest.Load().(map[string]*string)
			got := parseAndFilterAzMetadata(raw)
			if !maps.Equal(got, tc.want) {
				t.Errorf("destination metadata = %v, want %v", got, tc.want)
			}
		})
	}
}
