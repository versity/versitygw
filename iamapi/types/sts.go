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

package types

import (
	"encoding/xml"
	"time"
)

// Session is the storage-layer representation of a temporary credential set
// minted by AssumeRole or AssumeRoleWithWebIdentity. It is never marshaled
// to XML directly — request authentication reads it back by AccessKeyId to
// resolve the calling identity. Provider, Audience and Subject describe the
// web identity token a session was exchanged for, and are empty for a
// session minted by AssumeRole.
//
// CreateDate is when the session was issued, rounded down to the second (see
// iamutil.NewSession). It is the session's aws:TokenIssueTime, which a policy
// tests to refuse every session issued before some moment, and it is a field
// of the session rather than something looked up elsewhere, so it is the
// same wherever the session is read from.
type Session struct {
	AccessKeyId     string    `json:"accessKeyId"`
	SecretAccessKey string    `json:"secretAccessKey"`
	SessionToken    string    `json:"sessionToken"`
	RoleArn         string    `json:"roleArn"`
	RoleName        string    `json:"roleName"`
	RoleID          string    `json:"roleId"`
	RoleSessionName string    `json:"roleSessionName"`
	Provider        string    `json:"provider"`
	Audience        string    `json:"audience"`
	Subject         string    `json:"subject"`
	CreateDate      time.Time `json:"createDate"`
	Expiration      time.Time `json:"expiration"`
	// Policy is the optional inline session policy document supplied via
	// the Policy parameter, or "" if none was supplied. It can only narrow,
	// never widen, the assumed role's own permissions.
	Policy string `json:"policy,omitempty"`
}

// ActiveAt reports whether the session has not yet expired at now. A store
// keeps an expired session's record for a while (see storage.Storer's
// GetSession), so a caller that reads one must check this itself.
func (s Session) ActiveAt(now time.Time) bool {
	return s.Expiration.After(now)
}

// Credentials is the temporary security credential set returned by
// AssumeRole and AssumeRoleWithWebIdentity.
type Credentials struct {
	AccessKeyId     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

// AssumedRoleUser identifies the principal produced by assuming a role.
type AssumedRoleUser struct {
	AssumedRoleId string
	Arn           string
}

type AssumeRoleResponse struct {
	XMLName          xml.Name         `xml:"https://sts.amazonaws.com/doc/2011-06-15/ AssumeRoleResponse"`
	Result           AssumeRoleResult `xml:"AssumeRoleResult"`
	ResponseMetadata ResponseMetadata
}

func (r *AssumeRoleResponse) SetRequestID(requestID string) {
	r.ResponseMetadata.RequestID = requestID
}

// AssumeRoleResult and AssumeRoleWithWebIdentityResult keep the element
// order of STS's own responses. Both always carry the three token size
// fields, whether or not a session policy was passed.
type AssumeRoleResult struct {
	AssumedRoleUser AssumedRoleUser
	Credentials     Credentials
	// PackedPolicySize is deprecated, and STS reports in it the same value
	// as in SessionTokenUtilization.
	PackedPolicySize int32
	// SessionTokenSize is the length of Credentials.SessionToken in bytes.
	SessionTokenSize int32
	// SessionTokenUtilization is the percentage, rounded down, of the
	// maximum session token size that Credentials.SessionToken takes.
	SessionTokenUtilization int32
}

type AssumeRoleWithWebIdentityResponse struct {
	XMLName          xml.Name                        `xml:"https://sts.amazonaws.com/doc/2011-06-15/ AssumeRoleWithWebIdentityResponse"`
	Result           AssumeRoleWithWebIdentityResult `xml:"AssumeRoleWithWebIdentityResult"`
	ResponseMetadata ResponseMetadata
}

func (r *AssumeRoleWithWebIdentityResponse) SetRequestID(requestID string) {
	r.ResponseMetadata.RequestID = requestID
}

type AssumeRoleWithWebIdentityResult struct {
	Audience        string `xml:",omitempty"`
	AssumedRoleUser AssumedRoleUser
	Provider        string
	Credentials     Credentials
	// PackedPolicySize, SessionTokenSize and SessionTokenUtilization are as
	// in AssumeRoleResult. STS puts SubjectFromWebIdentityToken between
	// the deprecated field and the other two.
	PackedPolicySize            int32
	SubjectFromWebIdentityToken string
	SessionTokenSize            int32
	SessionTokenUtilization     int32
}

type GetCallerIdentityResponse struct {
	XMLName          xml.Name                `xml:"https://sts.amazonaws.com/doc/2011-06-15/ GetCallerIdentityResponse"`
	Result           GetCallerIdentityResult `xml:"GetCallerIdentityResult"`
	ResponseMetadata ResponseMetadata
}

func (r *GetCallerIdentityResponse) SetRequestID(requestID string) {
	r.ResponseMetadata.RequestID = requestID
}

type GetCallerIdentityResult struct {
	Arn     string
	UserId  string
	Account string
}
