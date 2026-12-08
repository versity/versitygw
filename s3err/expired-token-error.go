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

// ExpiredTokenError is returned when the request's session token has expired.
// Like S3, it echoes the session token the request carried in a <Token-0>
// field of the XML response.
type ExpiredTokenError struct {
	APIError
	Token string
}

func (e ExpiredTokenError) XMLBody(requestID, hostID string) []byte {
	return encodeResponse(struct {
		XMLName   xml.Name `xml:"Error"`
		Code      string
		Message   string
		Token     string `xml:"Token-0,omitempty"`
		RequestID string `xml:"RequestId,omitempty"`
		HostID    string `xml:"HostId,omitempty"`
	}{
		Code:      e.Code,
		Message:   e.Description,
		Token:     e.Token,
		RequestID: requestID,
		HostID:    hostID,
	})
}

func (e ExpiredTokenError) HTMLBody(requestID, hostID string) []byte {
	return e.APIError.encodeHTMLResponse(requestID, hostID,
		ErrorField{Name: "Token-0", Value: e.Token},
	)
}

func (e ExpiredTokenError) Is(target error) bool {
	t, ok := target.(APIError)
	return ok && e.APIError == t
}

// GetExpiredTokenErr returns the ExpiredToken error for a request that
// carried the session token token.
func GetExpiredTokenErr(token string) ExpiredTokenError {
	return ExpiredTokenError{
		APIError: GetAPIError(ErrExpiredToken),
		Token:    token,
	}
}
