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

package s3response

import (
	"encoding/xml"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3err"
)

// ServerSideEncryptionConfiguration is the default encryption of a bucket.
type ServerSideEncryptionConfiguration struct {
	XMLName xml.Name                   `xml:"ServerSideEncryptionConfiguration"`
	Xmlns   string                     `xml:"xmlns,attr"`
	Rules   []ServerSideEncryptionRule `xml:"Rule"`
	Unknown []unknownElement           `xml:",any"`
}

// ServerSideEncryptionRule is the single rule of a bucket's configuration.
type ServerSideEncryptionRule struct {
	BucketKeyEnabled       bool                         `xml:"BucketKeyEnabled"`
	ApplyByDefault         *ServerSideEncryptionDefault `xml:"ApplyServerSideEncryptionByDefault"`
	BlockedEncryptionTypes *BlockedEncryptionTypes      `xml:"BlockedEncryptionTypes"`
	Unknown                []unknownElement             `xml:",any"`
}

// ServerSideEncryptionDefault encrypts the uploads that don't ask for an
// encryption themselves.
type ServerSideEncryptionDefault struct {
	SSEAlgorithm   types.ServerSideEncryption `xml:"SSEAlgorithm"`
	KMSMasterKeyID *string                    `xml:"KMSMasterKeyID,omitempty"`
	Unknown        []unknownElement           `xml:",any"`
}

// BlockedEncryptionTypes lists the encryption types uploads may not use.
type BlockedEncryptionTypes struct {
	EncryptionType []types.EncryptionType `xml:"EncryptionType"`
	Unknown        []unknownElement       `xml:",any"`
}

// unknownElement catches an element the schema doesn't define.
type unknownElement struct {
	XMLName xml.Name
}

// DefaultBucketEncryption returns the configuration of a bucket that has none
// of its own. Unlike S3, it doesn't block SSE-C.
func DefaultBucketEncryption() *ServerSideEncryptionConfiguration {
	config := &ServerSideEncryptionConfiguration{
		Rules: []ServerSideEncryptionRule{{}},
	}
	config.setDefaults()
	return config
}

// ParseBucketEncryption parses and validates a PutBucketEncryption request
// body, and fills in the defaults of what it leaves out.
func ParseBucketEncryption(body []byte) (*ServerSideEncryptionConfiguration, error) {
	var config ServerSideEncryptionConfiguration
	err := xml.Unmarshal(body, &config)
	if err != nil {
		debuglogger.Logf("invalid bucket encryption request body: %v", err)
		return nil, s3err.GetAPIError(s3err.ErrMalformedXML)
	}
	return &config, config.complete()
}

// ParseBucketEncryptionOutput is ParseBucketEncryption for a stored
// configuration, which is expected to be valid.
func ParseBucketEncryptionOutput(data []byte) (*ServerSideEncryptionConfiguration, error) {
	var config ServerSideEncryptionConfiguration
	err := xml.Unmarshal(data, &config)
	if err != nil {
		debuglogger.Logf("failed to parse bucket encryption config: %v", err)
		return nil, fmt.Errorf("failed to parse bucket encryption config: %w", err)
	}
	if err := config.complete(); err != nil {
		return nil, fmt.Errorf("invalid stored bucket encryption config: %w", err)
	}
	return &config, nil
}

// BlocksSSEC tells whether uploads with a customer key are blocked.
func (r *ServerSideEncryptionRule) BlocksSSEC() bool {
	return r.BlockedEncryptionTypes != nil &&
		slices.Contains(r.BlockedEncryptionTypes.EncryptionType, types.EncryptionTypeSseC)
}

// complete validates the configuration and fills in the defaults of what it
// leaves out.
func (c *ServerSideEncryptionConfiguration) complete() error {
	if len(c.Rules) != 1 || len(c.Unknown) != 0 || len(c.Rules[0].Unknown) != 0 {
		debuglogger.Logf("bucket encryption must have a single rule and no unknown elements")
		return s3err.GetAPIError(s3err.ErrMalformedXML)
	}
	if err := c.Rules[0].ApplyByDefault.validate(); err != nil {
		return err
	}
	if err := c.Rules[0].BlockedEncryptionTypes.validate(); err != nil {
		return err
	}

	c.setDefaults()
	return nil
}

func (d *ServerSideEncryptionDefault) validate() error {
	if d == nil {
		return nil
	}
	if len(d.Unknown) != 0 {
		debuglogger.Logf("unknown bucket encryption element: %v", d.Unknown[0].XMLName.Local)
		return s3err.GetAPIError(s3err.ErrMalformedXML)
	}

	switch d.SSEAlgorithm {
	case types.ServerSideEncryptionAes256:
		if d.KMSMasterKeyID != nil {
			debuglogger.Logf("KMSMasterKeyID is set with the %v algorithm", d.SSEAlgorithm)
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgKMSKeyNotApplicable, "")
		}
	case types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse:
		if d.KMSMasterKeyID != nil && *d.KMSMasterKeyID == "" {
			debuglogger.Logf("KMSMasterKeyID is empty")
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyKMSKey, "")
		}
	default:
		debuglogger.Logf("invalid SSEAlgorithm: %q", d.SSEAlgorithm)
		return s3err.GetAPIError(s3err.ErrMalformedXML)
	}

	return nil
}

func (b *BlockedEncryptionTypes) validate() error {
	if b == nil {
		return nil
	}
	if len(b.Unknown) != 0 {
		debuglogger.Logf("unknown blocked encryption types element: %v", b.Unknown[0].XMLName.Local)
		return s3err.GetAPIError(s3err.ErrMalformedXML)
	}
	if len(b.EncryptionType) == 0 {
		debuglogger.Logf("the blocked encryption types list is empty")
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyBlockedEncryptionTypes, "")
	}

	for i, encryptionType := range b.EncryptionType {
		if !slices.Contains(encryptionType.Values(), encryptionType) {
			debuglogger.Logf("invalid blocked encryption type: %q", encryptionType)
			return s3err.GetAPIError(s3err.ErrMalformedXML)
		}
		if encryptionType == types.EncryptionTypeNone && len(b.EncryptionType) > 1 {
			debuglogger.Logf("NONE is not the only blocked encryption type")
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgBlockedEncryptionTypeNone, "")
		}
		if slices.Contains(b.EncryptionType[:i], encryptionType) {
			debuglogger.Logf("duplicate blocked encryption type: %q", encryptionType)
			return s3err.GetInvalidArgDuplicateBlockedEncryptionType(string(encryptionType))
		}
	}

	return nil
}

func (c *ServerSideEncryptionConfiguration) setDefaults() {
	c.Xmlns = "http://s3.amazonaws.com/doc/2006-03-01/"
	rule := &c.Rules[0]
	if rule.ApplyByDefault == nil {
		rule.ApplyByDefault = &ServerSideEncryptionDefault{
			SSEAlgorithm: types.ServerSideEncryptionAes256,
		}
	}
	if rule.BlockedEncryptionTypes == nil {
		rule.BlockedEncryptionTypes = &BlockedEncryptionTypes{
			EncryptionType: []types.EncryptionType{types.EncryptionTypeNone},
		}
	}
}
