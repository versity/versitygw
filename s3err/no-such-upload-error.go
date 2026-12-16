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

package s3err

import "encoding/xml"

// NoSuchUploadError is returned when the specified multipart upload does not exist.
// Produces an <UploadId> field in the XML response.
type NoSuchUploadError struct {
	APIError
	UploadId string
}

func (e NoSuchUploadError) XMLBody(requestID, hostID string) []byte {
	return encodeResponse(struct {
		XMLName   xml.Name `xml:"Error"`
		Code      string
		Message   string
		UploadId  string `xml:",omitempty"`
		RequestID string `xml:"RequestId,omitempty"`
		HostID    string `xml:"HostId,omitempty"`
	}{
		Code:      e.Code,
		Message:   e.Description,
		UploadId:  e.UploadId,
		RequestID: requestID,
		HostID:    hostID,
	})
}

func (e NoSuchUploadError) HTMLBody(requestID, hostID string) []byte {
	return e.APIError.encodeHTMLResponse(requestID, hostID,
		ErrorField{Name: "UploadId", Value: e.UploadId},
	)
}

func (e NoSuchUploadError) Is(target error) bool {
	t, ok := target.(APIError)
	return ok && e.APIError == t
}

func GetNoSuchUploadErr(uploadId string) NoSuchUploadError {
	return NoSuchUploadError{
		APIError: GetAPIError(ErrNoSuchUpload),
		UploadId: uploadId,
	}
}

// GetNoSuchPartUploadErr is the NoSuchUpload error of GetPart. A completed
// upload can still be read, so its message differs from the other actions'.
func GetNoSuchPartUploadErr(uploadId string) NoSuchUploadError {
	return NoSuchUploadError{
		APIError: GetAPIError(ErrNoSuchPartUpload),
		UploadId: uploadId,
	}
}
