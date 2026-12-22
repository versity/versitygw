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
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/s3err"
)

func TestParseBucketEncryption(t *testing.T) {
	const (
		open  = `<ServerSideEncryptionConfiguration><Rule>`
		close = `</Rule></ServerSideEncryptionConfiguration>`

		aes256, awsKMS, dsse = types.ServerSideEncryptionAes256, types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse
	)
	key := "k"
	none, sseC := []types.EncryptionType{types.EncryptionTypeNone}, []types.EncryptionType{types.EncryptionTypeSseC}

	// what a configuration is completed to
	valid := []struct {
		name      string
		body      string
		algorithm types.ServerSideEncryption
		kmsKey    *string
		bucketKey bool
		blocked   []types.EncryptionType
	}{
		{"defaults", open + close, aes256, nil, false, none},
		{"namespace", `<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule/></ServerSideEncryptionConfiguration>`, aes256, nil, false, none},
		{"AES256", open + `<ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault>` + close, aes256, nil, false, none},
		{"kms key", open + `<ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>k</KMSMasterKeyID></ApplyServerSideEncryptionByDefault>` + close, awsKMS, &key, false, none},
		{"kms without a key", open + `<ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm></ApplyServerSideEncryptionByDefault>` + close, awsKMS, nil, false, none},
		{"dual layer with a bucket key", open + `<BucketKeyEnabled>true</BucketKeyEnabled><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms:dsse</SSEAlgorithm><KMSMasterKeyID>k</KMSMasterKeyID></ApplyServerSideEncryptionByDefault>` + close, dsse, &key, true, none},
		{"bucket key alone", open + `<BucketKeyEnabled>true</BucketKeyEnabled>` + close, aes256, nil, true, none},
		{"no bucket key", open + `<BucketKeyEnabled>false</BucketKeyEnabled>` + close, aes256, nil, false, none},
		{"blocked NONE", open + `<BlockedEncryptionTypes><EncryptionType>NONE</EncryptionType></BlockedEncryptionTypes>` + close, aes256, nil, false, none},
		{"blocked SSE-C", open + `<BlockedEncryptionTypes><EncryptionType>SSE-C</EncryptionType></BlockedEncryptionTypes>` + close, aes256, nil, false, sseC},
		{"everything", open + `<ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>k</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled><BlockedEncryptionTypes><EncryptionType>SSE-C</EncryptionType></BlockedEncryptionTypes>` + close, awsKMS, &key, true, sseC},
	}
	for _, tt := range valid {
		t.Run(tt.name, func(t *testing.T) {
			config, err := ParseBucketEncryption([]byte(tt.body))
			require.NoError(t, err)
			assert.Equal(t, "http://s3.amazonaws.com/doc/2006-03-01/", config.Xmlns)
			require.Len(t, config.Rules, 1)
			rule := config.Rules[0]
			assert.Equal(t, tt.algorithm, rule.ApplyByDefault.SSEAlgorithm)
			assert.Equal(t, tt.kmsKey, rule.ApplyByDefault.KMSMasterKeyID)
			assert.Equal(t, tt.bucketKey, rule.BucketKeyEnabled)
			assert.Equal(t, tt.blocked, rule.BlockedEncryptionTypes.EncryptionType)

			// what is stored reads back as the same configuration
			data, err := xml.Marshal(config)
			require.NoError(t, err)
			stored, err := ParseBucketEncryptionOutput(data)
			require.NoError(t, err)
			assert.Equal(t, config.Rules, stored.Rules)
		})
	}

	malformed := s3err.GetAPIError(s3err.ErrMalformedXML)
	invalid := []struct {
		name string
		body string
		err  error
	}{
		{"not xml", "{}", malformed},
		{"no rule", `<ServerSideEncryptionConfiguration/>`, malformed},
		{"two rules", open + `</Rule><Rule>` + close, malformed},
		{"unknown element", open + `<A/>` + close, malformed},
		{"unknown default element", open + `<ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm><A/></ApplyServerSideEncryptionByDefault>` + close, malformed},
		{"unknown blocked element", open + `<BlockedEncryptionTypes><EncryptionType>NONE</EncryptionType><A/></BlockedEncryptionTypes>` + close, malformed},
		{"no algorithm", open + `<ApplyServerSideEncryptionByDefault/>` + close, malformed},
		{"unknown algorithm", open + `<ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:fsx</SSEAlgorithm></ApplyServerSideEncryptionByDefault>` + close, malformed},
		{"bucket key that is no boolean", open + `<BucketKeyEnabled>yes</BucketKeyEnabled>` + close, malformed},
		{"unknown blocked type", open + `<BlockedEncryptionTypes><EncryptionType>SSE-S3</EncryptionType></BlockedEncryptionTypes>` + close, malformed},
		{"kms key with AES256", open + `<ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm><KMSMasterKeyID>k</KMSMasterKeyID></ApplyServerSideEncryptionByDefault>` + close,
			s3err.GetInvalidArgumentErr(s3err.InvalidArgKMSKeyNotApplicable, "")},
		{"empty kms key", open + `<ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms:dsse</SSEAlgorithm><KMSMasterKeyID/></ApplyServerSideEncryptionByDefault>` + close,
			s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyKMSKey, "")},
		{"no blocked type", open + `<BlockedEncryptionTypes/>` + close,
			s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyBlockedEncryptionTypes, "")},
		{"blocked NONE and SSE-C", open + `<BlockedEncryptionTypes><EncryptionType>SSE-C</EncryptionType><EncryptionType>NONE</EncryptionType></BlockedEncryptionTypes>` + close,
			s3err.GetInvalidArgumentErr(s3err.InvalidArgBlockedEncryptionTypeNone, "")},
		{"duplicate blocked type", open + `<BlockedEncryptionTypes><EncryptionType>SSE-C</EncryptionType><EncryptionType>SSE-C</EncryptionType></BlockedEncryptionTypes>` + close,
			s3err.GetInvalidArgDuplicateBlockedEncryptionType("SSE-C")},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseBucketEncryption([]byte(tt.body))
			assert.Equal(t, tt.err, err)

			// a stored configuration is not served if it is not valid
			stored, err := ParseBucketEncryptionOutput([]byte(tt.body))
			assert.Error(t, err)
			assert.Nil(t, stored)
		})
	}
}

func TestBlocksSSEC(t *testing.T) {
	tests := []struct {
		name    string
		blocked *BlockedEncryptionTypes
		want    bool
	}{
		{"not set", nil, false},
		{"empty", &BlockedEncryptionTypes{}, false},
		{"NONE", &BlockedEncryptionTypes{EncryptionType: []types.EncryptionType{types.EncryptionTypeNone}}, false},
		{"SSE-C", &BlockedEncryptionTypes{EncryptionType: []types.EncryptionType{types.EncryptionTypeSseC}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := ServerSideEncryptionRule{BlockedEncryptionTypes: tt.blocked}
			assert.Equal(t, tt.want, rule.BlocksSSEC())
		})
	}
	assert.False(t, DefaultBucketEncryption().Rules[0].BlocksSSEC())
}

func TestDefaultBucketEncryption(t *testing.T) {
	rule := DefaultBucketEncryption().Rules[0]
	assert.False(t, rule.BucketKeyEnabled)
	assert.Equal(t, types.ServerSideEncryptionAes256, rule.ApplyByDefault.SSEAlgorithm)
	assert.Nil(t, rule.ApplyByDefault.KMSMasterKeyID)
	assert.Equal(t, []types.EncryptionType{types.EncryptionTypeNone}, rule.BlockedEncryptionTypes.EncryptionType)
}
