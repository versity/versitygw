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
	"errors"
	"reflect"
	"testing"

	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func TestListMultipartUploadsZeroMaxUploads(t *testing.T) {
	const (
		firstID   = "11111111-1111-4111-8111-111111111111"
		secondID  = "22222222-2222-4222-8222-222222222222"
		thirdID   = "33333333-3333-4333-8333-333333333333"
		unknownID = "44444444-4444-4444-8444-444444444444"
	)
	uploads := []s3response.Upload{
		{Key: "a", UploadID: firstID},
		{Key: "dir/b", UploadID: secondID},
		{Key: "dir/c", UploadID: thirdID},
	}

	tests := []struct {
		name           string
		uploads        []s3response.Upload
		prefix         string
		delimiter      string
		keyMarker      string
		uploadIDMarker string
		wantErr        error
	}{
		{name: "no uploads"},
		{name: "uploads", uploads: uploads},
		{name: "common prefix", uploads: uploads[1:], delimiter: "/"},
		{name: "prefix and delimiter", uploads: uploads[1:], prefix: "dir/", delimiter: "/"},
		{name: "key marker", uploads: uploads[1:], keyMarker: "a"},
		{name: "upload id marker", uploads: uploads, keyMarker: "a", uploadIDMarker: firstID},
		{
			name:           "malformed upload id marker",
			uploads:        uploads,
			keyMarker:      "a",
			uploadIDMarker: "invalid",
			wantErr:        s3err.GetInvalidArgumentErr(s3err.InvalidArgUploadIdMarker, "invalid"),
		},
		{
			name:           "unknown upload id marker",
			uploads:        uploads,
			keyMarker:      "a",
			uploadIDMarker: unknownID,
			wantErr:        s3err.GetInvalidArgumentErr(s3err.InvalidArgUploadIdMarker, unknownID),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ListMultipartUploads(tt.uploads, tt.prefix, tt.delimiter, tt.keyMarker, tt.uploadIDMarker, 0)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("expected error %v, got %v", tt.wantErr, err)
			}
			if tt.wantErr != nil {
				return
			}
			if want := (&ListMultipartUploadsPage{}); !reflect.DeepEqual(got, want) {
				t.Fatalf("expected an empty page, got %+v", got)
			}
		})
	}
}
