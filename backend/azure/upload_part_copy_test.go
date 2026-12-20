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
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/backend"
)

// Azurite doesn't implement Put Block From URL, so this checks the request the
// gateway sends: the copy source has to be a signed URL of the source blob and
// x-amz-copy-source-range has to reach Azure.
func TestUploadPartCopySourceURLAndRange(t *testing.T) {
	for _, tc := range []struct {
		name      string
		copyRange string
		wantRange string
		wantErr   bool
	}{
		{name: "whole object"},
		{name: "range", copyRange: "bytes=10-19", wantRange: "bytes=10-19"},
		{name: "open ended range", copyRange: "bytes=90-", wantRange: "bytes=90-99"},
		{name: "range exceeding source", copyRange: "bytes=0-100", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var staged http.Header
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					staged = r.Header.Clone()
					w.WriteHeader(http.StatusCreated)
					return
				}
				w.Header().Set("Content-Length", "100")
			}))
			defer srv.Close()

			key := base64.StdEncoding.EncodeToString([]byte("key"))
			partNumber := int32(1)
			az, err := newAzure("acct", key, srv.URL+"/acct", "", 0, "")
			require.NoError(t, err)

			_, err = az.UploadPartCopy(context.Background(), &s3.UploadPartCopyInput{
				Bucket:          backend.GetPtrFromString("dst-bucket"),
				Key:             backend.GetPtrFromString("dst-object"),
				UploadId:        backend.GetPtrFromString("upload-id"),
				PartNumber:      &partNumber,
				CopySource:      backend.GetPtrFromString("src-bucket/dir/src%20object"),
				CopySourceRange: &tc.copyRange,
			})
			if tc.wantErr {
				assert.Error(t, err)
				assert.Nil(t, staged)
				return
			}
			require.NoError(t, err)

			got, err := url.Parse(staged.Get("x-ms-copy-source"))
			require.NoError(t, err)
			assert.Equal(t, "/acct/src-bucket/dir/src object", got.Path)
			assert.NotEmpty(t, got.Query().Get("sig"))
			assert.Equal(t, tc.wantRange, staged.Get("x-ms-source-range"))
		})
	}
}
