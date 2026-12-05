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

// NoSuchPartError is returned when the requested part of a multipart upload
// does not exist.
// Produces <UploadId> and <PartNumber> fields in the XML response.
type NoSuchPartError struct {
	APIError
	UploadId   string
	PartNumber int32
}

func (e NoSuchPartError) XMLBody(requestID, hostID string) []byte {
	return encodeResponse(struct {
		XMLName    xml.Name `xml:"Error"`
		Code       string
		Message    string
		UploadId   string `xml:",omitempty"`
		PartNumber int32  `xml:",omitempty"`
		RequestID  string `xml:"RequestId,omitempty"`
		HostID     string `xml:"HostId,omitempty"`
	}{
		Code:       e.Code,
		Message:    e.Description,
		UploadId:   e.UploadId,
		PartNumber: e.PartNumber,
		RequestID:  requestID,
		HostID:     hostID,
	})
}

func (e NoSuchPartError) HTMLBody(requestID, hostID string) []byte {
	return e.APIError.encodeHTMLResponse(requestID, hostID,
		ErrorField{Name: "UploadId", Value: e.UploadId},
		ErrorField{Name: "PartNumber", Value: e.PartNumber},
	)
}

func (e NoSuchPartError) Is(target error) bool {
	t, ok := target.(APIError)
	return ok && e.APIError == t
}

func GetNoSuchPartErr(uploadId string, partNumber int32) NoSuchPartError {
	return NoSuchPartError{
		APIError:   GetAPIError(ErrNoSuchPart),
		UploadId:   uploadId,
		PartNumber: partNumber,
	}
}
