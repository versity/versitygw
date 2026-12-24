// Copyright 2023 Versity Software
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

package controllers

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func TestS3ApiController_GetBucketTagging(t *testing.T) {
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  map[string]string{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes: map[string]string{
					"key": "val",
				},
			},
			output: testOutput{
				response: &Response{
					Data: s3response.Tagging{
						TagSet: s3response.TagSet{
							Tags: []s3response.Tag{
								{Key: "key", Value: "val"},
							},
						},
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				GetBucketTaggingFunc: func(contextMoqParam context.Context, bucket string) (map[string]string, error) {
					return tt.input.beRes.(map[string]string), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.GetBucketTagging,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

func TestS3ApiController_GetBucketOwnershipControls(t *testing.T) {
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  types.ObjectOwnership(""),
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					Data: s3response.OwnershipControls{
						Rules: []types.OwnershipControlsRule{{}},
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  types.ObjectOwnershipBucketOwnerEnforced,
			},
			output: testOutput{
				response: &Response{
					Data: s3response.OwnershipControls{
						Rules: []types.OwnershipControlsRule{{ObjectOwnership: types.ObjectOwnershipBucketOwnerEnforced}},
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				GetBucketOwnershipControlsFunc: func(contextMoqParam context.Context, bucket string) (types.ObjectOwnership, error) {
					return tt.input.beRes.(types.ObjectOwnership), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.GetBucketOwnershipControls,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

func TestS3ApiController_GetBucketVersioning(t *testing.T) {
	status := types.BucketVersioningStatusEnabled
	validRes := s3response.GetBucketVersioningOutput{
		Status: &status,
	}

	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "non owner user with verified access",
			input: testInput{
				locals: map[utils.ContextKey]any{
					utils.ContextKeyIsRoot: false,
					utils.ContextKeyParsedAcl: auth.ACL{
						Owner: "root",
					},
					utils.ContextKeyAccount: auth.Account{
						Access: "user",
						Role:   auth.RoleUser,
					},
					utils.ContextKeyPublicBucket: true,
				},
				beRes: validRes,
			},
			output: testOutput{
				response: &Response{
					Data: validRes,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  s3response.GetBucketVersioningOutput{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					Data: s3response.GetBucketVersioningOutput{},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  validRes,
			},
			output: testOutput{
				response: &Response{
					Data: validRes,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				GetBucketVersioningFunc: func(contextMoqParam context.Context, bucket string) (s3response.GetBucketVersioningOutput, error) {
					return tt.input.beRes.(s3response.GetBucketVersioningOutput), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.GetBucketVersioning,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

func TestS3ApiController_GetBucketCors(t *testing.T) {
	cors := &auth.CORSConfiguration{
		Rules: []auth.CORSRule{
			{
				AllowedOrigins: []auth.CORSOrigin{"origin"},
				AllowedMethods: []auth.CORSHTTPMethod{http.MethodPut},
				AllowedHeaders: []auth.CORSHeader{"X-Amz-Date"},
			},
		},
	}
	beRes, err := xml.Marshal(cors)
	assert.NoError(t, err)

	var nilResp *auth.CORSConfiguration

	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "invalid data from backend",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte("invalid_data"),
			},
			output: testOutput{
				response: &Response{
					Data: nilResp,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: errors.New("failed to parse cors config:"),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  beRes,
			},
			output: testOutput{
				response: &Response{
					Data: cors,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				GetBucketCorsFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return tt.input.beRes.([]byte), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.GetBucketCors,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

func TestS3ApiController_GetBucketPolicy(t *testing.T) {
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				beRes:  []byte{},
				beErr:  s3err.GetAPIError(s3err.ErrAccessDenied),
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					Data: []byte{},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte("mock_policy_resp"),
			},
			output: testOutput{
				response: &Response{
					Data: []byte("mock_policy_resp"),
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return tt.input.beRes.([]byte), tt.input.beErr
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.GetBucketPolicy,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

func TestS3ApiController_GetBucketPolicyStatus(t *testing.T) {
	mockResp := `
	{
		"Statement": [
			{
			"Effect": "Allow",
			"Principal": {
				"AWS": "*"
			},
			"Action": ["s3:GetObject"],
			"Resource": "arn:aws:s3:::test/*"
			}
		]
	}
	`
	isPublic := true

	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				beRes:  []byte{},
				beErr:  s3err.GetAPIError(s3err.ErrAccessDenied),
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "fails to get bucket policy",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "fails to parse bucket policy",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte("invalid policy"),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.APIError{
					Code:           "MalformedPolicy",
					Description:    "This policy contains invalid Json",
					HTTPStatusCode: http.StatusBadRequest,
				},
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte(mockResp),
			},
			output: testOutput{
				response: &Response{
					Data: types.PolicyStatus{
						IsPublic: &isPublic,
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return tt.input.beRes.([]byte), tt.input.beErr
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.GetBucketPolicyStatus,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

func TestS3ApiController_ListObjectVersions(t *testing.T) {
	specialKeysVersionsResult := s3response.ListVersionsResult{
		Prefix:        utils.GetStringPtr("a b/"),
		Delimiter:     utils.GetStringPtr("/"),
		KeyMarker:     utils.GetStringPtr("a b"),
		NextKeyMarker: utils.GetStringPtr("c d"),
		Versions:      []s3response.ObjectVersion{{Key: utils.GetStringPtr("a b/c+d")}},
		DeleteMarkers: []s3response.DeleteMarkerEntry{{Key: utils.GetStringPtr("e f")}},
		CommonPrefixes: []types.CommonPrefix{
			{Prefix: utils.GetStringPtr("g h/")},
		},
	}
	urlEncodedVersionsResult := s3response.ListVersionsResult{
		EncodingType:  types.EncodingTypeUrl,
		Prefix:        utils.GetStringPtr("a+b/"),
		Delimiter:     utils.GetStringPtr("/"),
		KeyMarker:     utils.GetStringPtr("a+b"),
		NextKeyMarker: utils.GetStringPtr("c+d"),
		Versions:      []s3response.ObjectVersion{{Key: utils.GetStringPtr("a+b/c%2Bd")}},
		DeleteMarkers: []s3response.DeleteMarkerEntry{{Key: utils.GetStringPtr("e+f")}},
		CommonPrefixes: []types.CommonPrefix{
			{Prefix: utils.GetStringPtr("g+h/")},
		},
	}
	listVersionsResult := s3response.ListVersionsResult{
		Name:      utils.GetStringPtr("name"),
		Prefix:    utils.GetStringPtr("prefix"),
		Delimiter: utils.GetStringPtr("delim"),
		Versions: []s3response.ObjectVersion{
			{Key: utils.GetStringPtr("my-key")},
		},
	}
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "invalid encoding type",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"encoding-type": "gibberish",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEncodingType, "gibberish"),
			},
		},
		{
			name: "url encoding type",
			input: testInput{
				locals: defaultLocals,
				beRes:  specialKeysVersionsResult,
				queries: map[string]string{
					"encoding-type": "url",
				},
			},
			output: testOutput{
				response: &Response{
					Data: urlEncodedVersionsResult,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "invalid max keys",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"max-keys": "invalid",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgMaxLimiter(string(utils.LimiterTypeMaxKeys), "invalid"),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  s3response.ListVersionsResult{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  listVersionsResult,
			},
			output: testOutput{
				response: &Response{
					Data: listVersionsResult,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				ListObjectVersionsFunc: func(contextMoqParam context.Context, listObjectVersionsInput *s3.ListObjectVersionsInput) (s3response.ListVersionsResult, error) {
					return tt.input.beRes.(s3response.ListVersionsResult), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.ListObjectVersions,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals:  tt.input.locals,
					body:    tt.input.body,
					queries: tt.input.queries,
				})
		})
	}
}

func TestS3ApiController_GetObjectLockConfiguration(t *testing.T) {
	cfgBytes, err := json.Marshal(
		auth.BucketLockConfig{
			Enabled: true,
		})
	assert.NoError(t, err)

	var lockCfg *types.ObjectLockConfiguration

	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "invalid data from backend",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte{},
			},
			output: testOutput{
				response: &Response{
					Data: lockCfg,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: fmt.Errorf("parse object lock config: "),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  cfgBytes,
			},
			output: testOutput{
				response: &Response{
					Data: &types.ObjectLockConfiguration{
						ObjectLockEnabled: types.ObjectLockEnabledEnabled,
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				GetObjectLockConfigurationFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return tt.input.beRes.([]byte), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.GetObjectLockConfiguration,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

func TestS3ApiController_GetBucketAcl(t *testing.T) {
	aclBytes, err := json.Marshal(
		auth.ACL{
			Owner: "root",
		})
	assert.NoError(t, err)

	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "invalid data from backend",
			input: testInput{
				locals: defaultLocals,
				beRes:  []byte{'d'},
			},
			output: testOutput{
				response: &Response{
					Data: auth.GetBucketAclOutput{},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: fmt.Errorf("parse acl: "),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  aclBytes,
			},
			output: testOutput{
				response: &Response{
					Data: auth.GetBucketAclOutput{
						Owner: &types.Owner{
							ID: utils.GetStringPtr("root"),
						},
						AccessControlList: auth.AccessControlList{
							Grants: []auth.Grant{},
						},
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				GetBucketAclFunc: func(contextMoqParam context.Context, getBucketAclInput *s3.GetBucketAclInput) ([]byte, error) {
					return tt.input.beRes.([]byte), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.GetBucketAcl,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

func TestS3ApiController_ListMultipartUploads(t *testing.T) {
	specialKeysMpResult := s3response.ListMultipartUploadsResult{
		Bucket:         "bucket",
		Prefix:         "a b/",
		Delimiter:      "/",
		KeyMarker:      "a b",
		NextKeyMarker:  "c d",
		UploadIDMarker: "id",
		Uploads:        []s3response.Upload{{Key: "a b/c+d"}},
		CommonPrefixes: []s3response.CommonPrefix{{Prefix: "e f/"}},
	}
	urlEncodedMpResult := s3response.ListMultipartUploadsResult{
		Bucket:         "bucket",
		EncodingType:   "url",
		Prefix:         "a+b/",
		Delimiter:      "/",
		KeyMarker:      "a+b",
		NextKeyMarker:  "c+d",
		UploadIDMarker: "id",
		Uploads:        []s3response.Upload{{Key: "a+b/c%2Bd"}},
		CommonPrefixes: []s3response.CommonPrefix{{Prefix: "e+f/"}},
	}
	listMpResult := s3response.ListMultipartUploadsResult{
		Prefix:    "prefix",
		Delimiter: "delim",
		Bucket:    "bucket",
		Uploads: []s3response.Upload{
			{Key: "my-key"},
		},
	}
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "invalid encoding type",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"encoding-type": "gibberish",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEncodingType, "gibberish"),
			},
		},
		{
			name: "url encoding type",
			input: testInput{
				locals: defaultLocals,
				beRes:  specialKeysMpResult,
				queries: map[string]string{
					"encoding-type": "url",
				},
			},
			output: testOutput{
				response: &Response{
					Data: urlEncodedMpResult,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "invalid max uploads",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"max-uploads": "invalid",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgMaxLimiter(string(utils.LimiterTypeMaxUploads), "invalid"),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  s3response.ListMultipartUploadsResult{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  listMpResult,
			},
			output: testOutput{
				response: &Response{
					Data: listMpResult,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				ListMultipartUploadsFunc: func(contextMoqParam context.Context, listMultipartUploadsInput *s3.ListMultipartUploadsInput) (s3response.ListMultipartUploadsResult, error) {
					return tt.input.beRes.(s3response.ListMultipartUploadsResult), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.ListMultipartUploads,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals:  tt.input.locals,
					body:    tt.input.body,
					queries: tt.input.queries,
				})
		})
	}
}

func TestS3ApiController_ListObjectsV2(t *testing.T) {
	listV2Result := s3response.ListObjectsV2Result{
		Name:      utils.GetStringPtr("name"),
		Prefix:    utils.GetStringPtr("prefix"),
		Delimiter: utils.GetStringPtr("delim"),
		Contents: []s3response.Object{
			{Key: utils.GetStringPtr("my-key")},
		},
	}
	specialKeysV2Result := s3response.ListObjectsV2Result{
		Name:                  utils.GetStringPtr("name"),
		Prefix:                utils.GetStringPtr("dir/a+"),
		StartAfter:            utils.GetStringPtr("dir/a+ 0"),
		ContinuationToken:     utils.GetStringPtr("dir/a+ 1"),
		NextContinuationToken: utils.GetStringPtr("dir/a+ b.txt"),
		Delimiter:             utils.GetStringPtr("/"),
		Contents: []s3response.Object{
			{Key: utils.GetStringPtr("dir/a+ b.txt")},
		},
		CommonPrefixes: []types.CommonPrefix{
			{Prefix: utils.GetStringPtr("dir/a+ c/")},
		},
	}
	urlEncodedV2Result := s3response.ListObjectsV2Result{
		Name:                  utils.GetStringPtr("name"),
		Prefix:                utils.GetStringPtr("dir/a%2B"),
		StartAfter:            utils.GetStringPtr("dir/a%2B+0"),
		ContinuationToken:     utils.GetStringPtr("dir/a+ 1"),
		NextContinuationToken: utils.GetStringPtr("dir/a+ b.txt"),
		Delimiter:             utils.GetStringPtr("/"),
		Contents: []s3response.Object{
			{Key: utils.GetStringPtr("dir/a%2B+b.txt")},
		},
		CommonPrefixes: []types.CommonPrefix{
			{Prefix: utils.GetStringPtr("dir/a%2B+c/")},
		},
		EncodingType: types.EncodingTypeUrl,
	}
	urlEncodedV2ResultMixedCase := urlEncodedV2Result
	urlEncodedV2ResultMixedCase.EncodingType = "uRl"
	tests := []struct {
		name       string
		input      testInput
		output     testOutput
		wantCToken *string
	}{
		{
			name: "invalid encoding type",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"encoding-type": "gibberish",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEncodingType, "gibberish"),
			},
		},
		{
			name: "empty encoding type",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"encoding-type": "",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEncodingType, ""),
			},
		},
		{
			name: "url encoding type in any letter case",
			input: testInput{
				locals: defaultLocals,
				beRes:  specialKeysV2Result,
				queries: map[string]string{
					"encoding-type": "uRl",
				},
			},
			output: testOutput{
				response: &Response{
					Data: urlEncodedV2ResultMixedCase,
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "url encoding type",
			input: testInput{
				locals: defaultLocals,
				beRes:  specialKeysV2Result,
				queries: map[string]string{
					"encoding-type": "url",
				},
			},
			output: testOutput{
				response: &Response{
					Data: urlEncodedV2Result,
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "negative max keys",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"max-keys": "-1",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgNegativeMaxLimiter(string(utils.LimiterTypeMaxKeys), "-1"),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  s3response.ListObjectsV2Result{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  listV2Result,
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					Data: listV2Result,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "encodes xml-unsafe NextContinuationToken",
			input: testInput{
				locals: defaultLocals,
				beRes: s3response.ListObjectsV2Result{
					Name:                  utils.GetStringPtr("name"),
					NextContinuationToken: utils.GetStringPtr("b\x01"),
				},
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					Data: s3response.ListObjectsV2Result{
						Name:                  utils.GetStringPtr("name"),
						NextContinuationToken: utils.GetStringPtr("vgwxml1.YgE"),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "decodes continuation-token for backend and echoes query value",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"continuation-token": "vgwxml1.YgE",
				},
				beRes: s3response.ListObjectsV2Result{
					Name:              utils.GetStringPtr("name"),
					ContinuationToken: utils.GetStringPtr("b\x01"),
				},
			},
			wantCToken: utils.GetStringPtr("b\x01"),
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					Data: s3response.ListObjectsV2Result{
						Name:              utils.GetStringPtr("name"),
						ContinuationToken: utils.GetStringPtr("vgwxml1.YgE"),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "passes a continuation-token the encoder never emits to the backend unchanged",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"continuation-token": "vgwxml1.Yi0",
				},
				beRes: s3response.ListObjectsV2Result{
					Name:              utils.GetStringPtr("name"),
					ContinuationToken: utils.GetStringPtr("vgwxml1.Yi0"),
				},
			},
			wantCToken: utils.GetStringPtr("vgwxml1.Yi0"),
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					Data: s3response.ListObjectsV2Result{
						Name:              utils.GetStringPtr("name"),
						ContinuationToken: utils.GetStringPtr("vgwxml1.Yi0"),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				ListObjectsV2Func: func(contextMoqParam context.Context, listObjectsV2Input *s3.ListObjectsV2Input) (s3response.ListObjectsV2Result, error) {
					if tt.wantCToken != nil {
						assert.Equal(t, *tt.wantCToken, *listObjectsV2Input.ContinuationToken)
					}
					return tt.input.beRes.(s3response.ListObjectsV2Result), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.ListObjectsV2,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals:  tt.input.locals,
					body:    tt.input.body,
					queries: tt.input.queries,
				})
		})
	}
}

func TestS3ApiController_ListObjects(t *testing.T) {
	listResult := s3response.ListObjectsResult{
		Name:      utils.GetStringPtr("name"),
		Prefix:    utils.GetStringPtr("prefix"),
		Delimiter: utils.GetStringPtr("delim"),
		Contents: []s3response.Object{
			{Key: utils.GetStringPtr("my-key")},
		},
	}
	// The controller echoes the request marker back, so the element is in
	// the response even when the backend leaves it unset. utils.GetStringPtr
	// collapses "" to nil, which is the behaviour under test here, so take
	// the address of an empty string directly.
	emptyMarker := ""
	listResultEchoed := listResult
	listResultEchoed.Marker = &emptyMarker
	// S3 returns NextMarker only when the request has a delimiter
	listResultNextMarker := listResultEchoed
	listResultNextMarker.NextMarker = utils.GetStringPtr("my-key")
	specialKeysResult := s3response.ListObjectsResult{
		Name:       utils.GetStringPtr("name"),
		Prefix:     utils.GetStringPtr("dir/a+"),
		Marker:     utils.GetStringPtr("dir/a+ 0"),
		NextMarker: utils.GetStringPtr("dir/a+ b.txt"),
		Delimiter:  utils.GetStringPtr("/"),
		Contents: []s3response.Object{
			{Key: utils.GetStringPtr("dir/a+ b.txt")},
		},
		CommonPrefixes: []types.CommonPrefix{
			{Prefix: utils.GetStringPtr("dir/a+ c/")},
		},
	}
	urlEncodedResult := s3response.ListObjectsResult{
		Name:       utils.GetStringPtr("name"),
		Prefix:     utils.GetStringPtr("dir/a%2B"),
		Marker:     utils.GetStringPtr("dir/a%2B+0"),
		NextMarker: utils.GetStringPtr("dir/a%2B+b.txt"),
		Delimiter:  utils.GetStringPtr("/"),
		Contents: []s3response.Object{
			{Key: utils.GetStringPtr("dir/a%2B+b.txt")},
		},
		CommonPrefixes: []types.CommonPrefix{
			{Prefix: utils.GetStringPtr("dir/a%2B+c/")},
		},
		EncodingType: types.EncodingTypeUrl,
	}
	urlEncodedResultMixedCase := urlEncodedResult
	urlEncodedResultMixedCase.EncodingType = "uRl"
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "invalid encoding type",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"encoding-type": "gibberish",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEncodingType, "gibberish"),
			},
		},
		{
			name: "empty encoding type",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"encoding-type": "",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEncodingType, ""),
			},
		},
		{
			name: "url encoding type in any letter case",
			input: testInput{
				locals: defaultLocals,
				beRes:  specialKeysResult,
				queries: map[string]string{
					"delimiter":     "/",
					"encoding-type": "uRl",
				},
			},
			output: testOutput{
				response: &Response{
					Data: urlEncodedResultMixedCase,
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "url encoding type",
			input: testInput{
				locals: defaultLocals,
				beRes:  specialKeysResult,
				queries: map[string]string{
					"delimiter":     "/",
					"encoding-type": "url",
				},
			},
			output: testOutput{
				response: &Response{
					Data: urlEncodedResult,
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "start-after is not supported",
			input: testInput{
				locals: defaultLocals,
				beRes:  listResult,
				queries: map[string]string{
					"start-after": "my-key",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgStartAfter, ""),
			},
		},
		{
			name: "empty start-after is not supported",
			input: testInput{
				locals: defaultLocals,
				beRes:  listResult,
				queries: map[string]string{
					"start-after": "",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgStartAfter, ""),
			},
		},
		{
			name: "continuation-token is not supported",
			input: testInput{
				locals: defaultLocals,
				beRes:  listResult,
				queries: map[string]string{
					"continuation-token": "my-token",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgContinuationToken, ""),
			},
		},
		{
			name: "invalid max keys",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"max-keys": "bla",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgMaxLimiter(string(utils.LimiterTypeMaxKeys), "bla"),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  s3response.ListObjectsResult{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  listResult,
			},
			output: testOutput{
				response: &Response{
					Data: listResultEchoed,
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "next marker omitted without delimiter",
			input: testInput{
				locals: defaultLocals,
				beRes:  listResultNextMarker,
			},
			output: testOutput{
				response: &Response{
					Data: listResultEchoed,
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "next marker returned with delimiter",
			input: testInput{
				locals: defaultLocals,
				beRes:  listResultNextMarker,
				queries: map[string]string{
					"delimiter": "delim",
				},
			},
			output: testOutput{
				response: &Response{
					Data: listResultNextMarker,
					Headers: map[string]*string{
						"x-amz-bucket-region": utils.GetStringPtr(defaultRegion),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				ListObjectsFunc: func(contextMoqParam context.Context, listObjectsInput *s3.ListObjectsInput) (s3response.ListObjectsResult, error) {
					return tt.input.beRes.(s3response.ListObjectsResult), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.ListObjects,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals:  tt.input.locals,
					body:    tt.input.body,
					queries: tt.input.queries,
				})
		})
	}
}

func TestS3ApiController_GetBucketLocation(t *testing.T) {
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response us-east-1",
			input: testInput{
				locals: defaultLocals,
			},
			output: testOutput{
				response: &Response{
					Data: s3response.LocationConstraint{
						Value: nil,
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: map[utils.ContextKey]any{
					utils.ContextKeyIsRoot: true,
					utils.ContextKeyParsedAcl: auth.ACL{
						Owner: "root",
					},
					utils.ContextKeyAccount: auth.Account{
						Access: "root",
						Role:   auth.RoleAdmin,
					},
					utils.ContextKeyRegion: "us-east-2",
				},
			},
			output: testOutput{
				response: &Response{
					Data: s3response.LocationConstraint{
						Value: utils.GetStringPtr("us-east-2"),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				HeadBucketFunc: func(contextMoqParam context.Context, headBucketInput *s3.HeadBucketInput) (*s3.HeadBucketOutput, error) {
					return &s3.HeadBucketOutput{}, tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.GetBucketLocation,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}
