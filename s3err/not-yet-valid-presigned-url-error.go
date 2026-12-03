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

// NotYetValidPresignedURLError is returned for a presigned URL dated too far
// ahead of the server's clock. Produces <X-Amz-Date>, <Expires> and
// <ServerTime> fields in the XML response. Unlike the other two, which are
// RFC 3339 times, X-Amz-Date is in Unix milliseconds, as S3 reports it. A
// URL S3 refused, signed for 2026-11-29T21:17:38Z with X-Amz-Expires=3600:
//
//	<Error><Code>AccessDenied</Code><Message>Request is not yet valid</Message>
//	<X-Amz-Date>1795987058000</X-Amz-Date><Expires>2026-11-29T22:17:38Z</Expires>
//	<ServerTime>2026-11-29T20:17:38Z</ServerTime>...</Error>
type NotYetValidPresignedURLError struct {
	APIError
	XAmzDate   int64
	Expires    string
	ServerTime string
}

func (e NotYetValidPresignedURLError) XMLBody(requestID, hostID string) []byte {
	return encodeResponse(struct {
		XMLName    xml.Name `xml:"Error"`
		Code       string
		Message    string
		XAmzDate   int64  `xml:"X-Amz-Date"`
		Expires    string `xml:",omitempty"`
		ServerTime string `xml:",omitempty"`
		RequestID  string `xml:"RequestId,omitempty"`
		HostID     string `xml:"HostId,omitempty"`
	}{
		Code:       e.Code,
		Message:    e.Description,
		XAmzDate:   e.XAmzDate,
		Expires:    e.Expires,
		ServerTime: e.ServerTime,
		RequestID:  requestID,
		HostID:     hostID,
	})
}

func (e NotYetValidPresignedURLError) HTMLBody(requestID, hostID string) []byte {
	return e.APIError.encodeHTMLResponse(requestID, hostID,
		ErrorField{Name: "X-Amz-Date", Value: e.XAmzDate},
		ErrorField{Name: "Expires", Value: e.Expires},
		ErrorField{Name: "ServerTime", Value: e.ServerTime},
	)
}

func (e NotYetValidPresignedURLError) Is(target error) bool {
	t, ok := target.(APIError)
	return ok && e.APIError == t
}

func GetNotYetValidPresignedURLError(xAmzDate int64, expires, serverTime string) NotYetValidPresignedURLError {
	return NotYetValidPresignedURLError{
		APIError:   GetAPIError(ErrPresignRequestNotYetValid),
		XAmzDate:   xAmzDate,
		Expires:    expires,
		ServerTime: serverTime,
	}
}
