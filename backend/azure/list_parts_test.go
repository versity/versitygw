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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestListPartsZeroMaxParts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("comp") != "blocklist" {
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		//nolint:errcheck
		fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><BlockList><UncommittedBlocks>`+
			`<Block><Name>%s</Name><Size>7</Size></Block></UncommittedBlocks></BlockList>`,
			blockIDInt32ToBase64(1))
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
		PartNumberMarker: ptr(""),
		MaxParts:         new(int32),
	})
	if err != nil {
		t.Fatalf("list parts: %v", err)
	}
	if len(res.Parts) != 0 || res.IsTruncated || res.NextPartNumberMarker != 0 {
		t.Errorf("parts = %v, truncated = %v, next marker = %v, want an empty, complete page",
			res.Parts, res.IsTruncated, res.NextPartNumberMarker)
	}
}
