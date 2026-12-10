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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestListPartsZeroMaxParts(t *testing.T) {
	tests := []struct {
		name       string
		marker     string
		wantMarker int
	}{
		{name: "no marker", marker: "", wantMarker: 0},
		{name: "marker 1", marker: "1", wantMarker: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodHead:
					// checkIfMpExists issues GetProperties (HEAD) on the sgwtmp blob.
					w.WriteHeader(http.StatusOK)
				default:
					// max-parts=0 must not read the block list or the zero-byte parts.
					t.Errorf("unexpected request: %s %s", r.Method, r.URL)
					http.Error(w, "unexpected request", http.StatusInternalServerError)
				}
			}))
			t.Cleanup(srv.Close)

			client, err := azblob.NewClientWithNoCredential(srv.URL+"/", nil)
			if err != nil {
				t.Fatalf("init client: %v", err)
			}
			az := &Azure{client: client, serviceURL: srv.URL}

			res, err := az.ListParts(context.Background(), &s3.ListPartsInput{
				Bucket:           ptr("bkt"),
				Key:              ptr("obj"),
				UploadId:         ptr("upload"),
				PartNumberMarker: ptr(tc.marker),
				MaxParts:         new(int32),
			})
			if err != nil {
				t.Fatalf("list parts: %v", err)
			}
			if len(res.Parts) != 0 || res.IsTruncated || res.NextPartNumberMarker != 0 ||
				res.MaxParts != 0 || res.PartNumberMarker != tc.wantMarker {
				t.Errorf("got parts=%v truncated=%v nextMarker=%v maxParts=%v marker=%v; want empty, complete page with maxParts=0 marker=%v",
					res.Parts, res.IsTruncated, res.NextPartNumberMarker, res.MaxParts, res.PartNumberMarker, tc.wantMarker)
			}
		})
	}
}
