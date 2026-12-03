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
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func TestS3ApiController_GetObjectTagging(t *testing.T) {
	versionId := ulid.Make().String()
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "empty versionId query param",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"versionId": "",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyVersionId, ""),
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
				queries: map[string]string{
					"versionId": versionId,
				},
				locals: defaultLocals,
				beRes: map[string]string{
					"key": "val",
				},
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"x-amz-version-id": utils.GetStringPtr(versionId),
					},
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
				GetObjectTaggingFunc: func(contextMoqParam context.Context, bucket, object, versionId string) (map[string]string, error) {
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
				ctrl.GetObjectTagging,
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

func TestS3ApiController_GetObjectRetention(t *testing.T) {
	retainUntil := time.Date(2026, 10, 5, 8, 5, 32, 45000000, time.UTC)
	retBytes, err := json.Marshal(types.ObjectLockRetention{
		Mode:            types.ObjectLockRetentionModeCompliance,
		RetainUntilDate: &retainUntil,
	})
	assert.NoError(t, err)

	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "empty versionId query param",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"versionId": "",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyVersionId, ""),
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
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: fmt.Errorf("parse object lock retention: "),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes:  retBytes,
			},
			output: testOutput{
				response: &Response{
					Data: s3response.GetObjectRetentionResult{
						Mode:            types.ObjectLockRetentionModeCompliance,
						RetainUntilDate: s3response.AmzDate{Time: retainUntil},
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
				GetObjectRetentionFunc: func(contextMoqParam context.Context, bucket, object, versionId string) ([]byte, error) {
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
				ctrl.GetObjectRetention,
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

func TestS3ApiController_GetObjectLegalHold(t *testing.T) {
	var legalHold *bool
	var emptyLegalHold *s3response.GetObjectLegalHoldResult
	status := true

	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "empty versionId query param",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"versionId": "",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyVersionId, ""),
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
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  legalHold,
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					Data: emptyLegalHold,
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
				beRes:  &status,
			},
			output: testOutput{
				response: &Response{
					Data: &s3response.GetObjectLegalHoldResult{
						Status: types.ObjectLockLegalHoldStatusOn,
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
				GetObjectLegalHoldFunc: func(contextMoqParam context.Context, bucket, object, versionId string) (*bool, error) {
					return tt.input.beRes.(*bool), tt.input.beErr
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
				ctrl.GetObjectLegalHold,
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

func TestS3ApiController_GetObjectAcl(t *testing.T) {
	var emptyRes *s3.GetObjectAclOutput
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
				beRes:  emptyRes,
				beErr:  s3err.GetAPIError(s3err.ErrNotImplemented),
			},
			output: testOutput{
				response: &Response{
					Data: emptyRes,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNotImplemented),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals: defaultLocals,
				beRes: &s3.GetObjectAclOutput{
					Owner: &types.Owner{
						ID: utils.GetStringPtr("something"),
					},
				},
			},
			output: testOutput{
				response: &Response{
					Data: &s3.GetObjectAclOutput{
						Owner: &types.Owner{
							ID: utils.GetStringPtr("something"),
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
				GetObjectAclFunc: func(contextMoqParam context.Context, getObjectAclInput *s3.GetObjectAclInput) (*s3.GetObjectAclOutput, error) {
					return tt.input.beRes.(*s3.GetObjectAclOutput), tt.input.beErr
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
				ctrl.GetObjectAcl,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

func TestS3ApiController_ListParts(t *testing.T) {
	listPartsResult := s3response.ListPartsResult{
		Bucket:      "my-bucket",
		Key:         "obj",
		IsTruncated: false,
		Parts: []s3response.Part{
			{ETag: "ETag"},
		},
	}
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "non integer max parts",
			input: testInput{
				locals:       accessDeniedLocals,
				extraMockErr: s3err.GetNoSuchUploadErr("bad"),
				queries: map[string]string{
					"max-parts": "foo",
					"uploadId":  "bad",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgMaxLimiter(string(utils.LimiterTypeMaxParts), "foo"),
			},
		},
		{
			name: "malformed upload id",
			input: testInput{
				locals:       accessDeniedLocals,
				extraMockErr: s3err.GetNoSuchUploadErr("bad"),
				queries: map[string]string{
					"max-parts": "-1",
					"uploadId":  "bad",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetNoSuchUploadErr("bad"),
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
			name: "invalid part number marker",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"part-number-marker": "foo",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgMaxLimiter(string(utils.LimiterTypePartNumberMarker), "foo"),
			},
		},
		{
			name: "negative max parts",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"max-parts": "-1",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgNegativeMaxLimiter(string(utils.LimiterTypeMaxParts), "-1"),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  s3response.ListPartsResult{},
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
			output: testOutput{
				response: &Response{
					Data: s3response.ListPartsResult{},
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
				beRes:  listPartsResult,
				headers: map[string]string{
					"X-Amz-Server-Side-Encryption-Customer-Algorithm": "invalid",
					"X-Amz-Server-Side-Encryption-Customer-Key":       "malformed-key",
					"X-Amz-Server-Side-Encryption-Customer-Key-Md5":   "malformed-md5",
				},
			},
			output: testOutput{
				response: &Response{
					Data: listPartsResult,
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
				ValidateUploadIDFunc: func(uploadID string) error {
					return tt.input.extraMockErr
				},
				ListPartsFunc: func(contextMoqParam context.Context, listPartsInput *s3.ListPartsInput) (s3response.ListPartsResult, error) {
					if tt.input.headers != nil {
						assert.Equal(t, "invalid", *listPartsInput.SSECustomerAlgorithm)
						assert.Equal(t, "malformed-key", *listPartsInput.SSECustomerKey)
						assert.Equal(t, "malformed-md5", *listPartsInput.SSECustomerKeyMD5)
					}
					return tt.input.beRes.(s3response.ListPartsResult), tt.input.beErr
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
				ctrl.ListParts,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals:  tt.input.locals,
					body:    tt.input.body,
					headers: tt.input.headers,
					queries: tt.input.queries,
				})
		})
	}
}

func TestS3ApiController_GetObjectAttributes(t *testing.T) {
	delMarker, lastModTime, etag := true, time.Now(), "ETag"
	timeFormatted := lastModTime.UTC().Format(iso8601TimeFormatExtended)

	validRes := s3response.GetObjectAttributesResponse{
		DeleteMarker: &delMarker,
		LastModified: &lastModTime,
		VersionId:    utils.GetStringPtr("versionId"),
		ETag:         &etag,
	}
	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "empty versionId query param",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"versionId": "",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyVersionId, ""),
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
			name: "invalid object attributes",
			input: testInput{
				locals: defaultLocals,
				headers: map[string]string{
					"X-Amz-Object-Attributes": "invalid_attribute",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgObjectAttributes, "invalid_attribute"),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beRes:  validRes,
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchBucket),
				headers: map[string]string{
					"X-Amz-Object-Attributes": "ETag",
				},
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"x-amz-version-id":    utils.GetStringPtr("versionId"),
						"x-amz-delete-marker": utils.GetStringPtr("true"),
					},
					Data: nil,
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
				headers: map[string]string{
					"X-Amz-Object-Attributes": "ETag",
				},
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"x-amz-version-id":    utils.GetStringPtr("versionId"),
						"x-amz-delete-marker": utils.GetStringPtr("true"),
						"Last-Modified":       &timeFormatted,
					},
					Data: s3response.GetObjectAttributesResponse{
						ETag: &etag,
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
				GetObjectAttributesFunc: func(contextMoqParam context.Context, getObjectAttributesInput *s3.GetObjectAttributesInput) (s3response.GetObjectAttributesResponse, error) {
					return tt.input.beRes.(s3response.GetObjectAttributesResponse), tt.input.beErr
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
				ctrl.GetObjectAttributes,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals:  tt.input.locals,
					body:    tt.input.body,
					headers: tt.input.headers,
					queries: tt.input.queries,
				})
		})
	}
}

// TestS3ApiController_GetObjectAttributes_policy checks that a bucket policy
// has to grant s3:GetObject along with s3:GetObjectAttributes, and
// s3:GetObjectVersion along with s3:GetObjectVersionAttributes for a request
// naming a version, as AWS requires.
func TestS3ApiController_GetObjectAttributes_policy(t *testing.T) {
	versionId := ulid.Make().String()
	etag := "ETag"
	tests := []struct {
		name      string
		actions   string
		versionId string
		allowed   bool
	}{
		{name: "s3:GetObjectAttributes alone", actions: `"s3:GetObjectAttributes"`},
		{name: "s3:GetObjectAttributes and s3:GetObject", actions: `["s3:GetObjectAttributes","s3:GetObject"]`, allowed: true},
		{name: "s3:GetObjectVersionAttributes alone", actions: `"s3:GetObjectVersionAttributes"`, versionId: versionId},
		{name: "s3:GetObjectVersionAttributes and s3:GetObject", actions: `["s3:GetObjectVersionAttributes","s3:GetObject"]`, versionId: versionId},
		{name: "s3:GetObjectVersionAttributes and s3:GetObjectVersion", actions: `["s3:GetObjectVersionAttributes","s3:GetObjectVersion"]`, versionId: versionId, allowed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := fmt.Sprintf(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"user"},"Action":%s,"Resource":"arn:aws:s3:::bucket/object"}]}`, tt.actions)
			be := &BackendMock{
				GetObjectAttributesFunc: func(contextMoqParam context.Context, getObjectAttributesInput *s3.GetObjectAttributesInput) (s3response.GetObjectAttributesResponse, error) {
					return s3response.GetObjectAttributesResponse{ETag: &etag}, nil
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return []byte(policy), nil
				},
				NormalizeObjectKeyFunc: func(bucket, object string) string {
					return object
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			var queries map[string]string
			if tt.versionId != "" {
				queries = map[string]string{
					"versionId": tt.versionId,
				}
			}

			response := &Response{
				MetaOpts: &MetaOptions{
					BucketOwner: "root",
				},
			}
			var wantErr error = s3err.GetAPIError(s3err.ErrAccessDenied)
			if tt.allowed {
				response.Headers = map[string]*string{
					"x-amz-version-id": nil,
					"Last-Modified":    nil,
				}
				response.Data = s3response.GetObjectAttributesResponse{
					ETag: &etag,
				}
				wantErr = nil
			}

			testController(
				t,
				ctrl.GetObjectAttributes,
				response,
				wantErr,
				ctxInputs{
					locals: accessDeniedLocals,
					headers: map[string]string{
						"X-Amz-Object-Attributes": "ETag",
					},
					queries: queries,
				})
		})
	}
}

// TestS3ApiController_GetObjectAttributes_list_bucket checks that a missing
// object or version is reported as such only to a caller with
// s3:ListBucket, and as AccessDenied otherwise, whether or not the read
// action is granted, that any other backend error is AccessDenied too when
// the read action is denied, that s3:ListBucket doesn't stand in for
// s3:GetObject on an existing object, and that the backend isn't asked at all
// when the attributes action is denied, as AWS does.
func TestS3ApiController_GetObjectAttributes_list_bucket(t *testing.T) {
	versionId := ulid.Make().String()
	etag := "ETag"
	noSuchKey := s3err.GetAPIError(s3err.ErrNoSuchKey)
	noSuchVersion := s3err.GetNoSuchVersionErr("object", versionId)
	accessDenied := s3err.GetAPIError(s3err.ErrAccessDenied)
	internalError := s3err.GetAPIError(s3err.ErrInternalError)
	keyTooLong := s3err.GetAPIError(s3err.ErrKeyTooLong)
	versionHeaders := map[string]*string{
		"x-amz-version-id": nil,
	}
	tests := []struct {
		name             string
		actions          string
		versionId        string
		beErr            error
		attributesDenied bool
		wantErr          error
		wantHeaders      map[string]*string
	}{
		{name: "missing object, s3:GetObjectAttributes alone", actions: `"s3:GetObjectAttributes"`, beErr: noSuchKey, wantErr: accessDenied},
		{name: "missing object, s3:GetObjectAttributes and s3:GetObject", actions: `["s3:GetObjectAttributes","s3:GetObject"]`, beErr: noSuchKey, wantErr: accessDenied},
		{name: "missing object, s3:GetObjectAttributes and s3:ListBucket", actions: `["s3:GetObjectAttributes","s3:ListBucket"]`, beErr: noSuchKey, wantErr: noSuchKey, wantHeaders: versionHeaders},
		{name: "missing object with versionId, s3:GetObjectVersionAttributes and s3:GetObjectVersion", actions: `["s3:GetObjectVersionAttributes","s3:GetObjectVersion"]`, versionId: versionId, beErr: noSuchKey, wantErr: accessDenied},
		{name: "missing object with versionId, s3:GetObjectVersionAttributes and s3:ListBucket", actions: `["s3:GetObjectVersionAttributes","s3:ListBucket"]`, versionId: versionId, beErr: noSuchKey, wantErr: noSuchKey, wantHeaders: versionHeaders},
		{name: "missing version, s3:GetObjectVersionAttributes and s3:GetObjectVersion", actions: `["s3:GetObjectVersionAttributes","s3:GetObjectVersion"]`, versionId: versionId, beErr: noSuchVersion, wantErr: accessDenied},
		{name: "missing version, s3:GetObjectVersionAttributes and s3:ListBucket", actions: `["s3:GetObjectVersionAttributes","s3:ListBucket"]`, versionId: versionId, beErr: noSuchVersion, wantErr: noSuchVersion, wantHeaders: versionHeaders},
		{name: "backend error, s3:GetObjectAttributes alone", actions: `"s3:GetObjectAttributes"`, beErr: internalError, wantErr: accessDenied},
		{name: "backend error, s3:GetObjectAttributes and s3:ListBucket", actions: `["s3:GetObjectAttributes","s3:ListBucket"]`, beErr: keyTooLong, wantErr: accessDenied},
		{name: "existing object, s3:GetObjectAttributes and s3:ListBucket", actions: `["s3:GetObjectAttributes","s3:ListBucket"]`, wantErr: accessDenied},
		{name: "s3:GetObject and s3:ListBucket", actions: `["s3:GetObject","s3:ListBucket"]`, attributesDenied: true, wantErr: accessDenied},
		{name: "s3:GetObjectAttributes and s3:ListBucket, with versionId", actions: `["s3:GetObjectAttributes","s3:ListBucket"]`, versionId: versionId, attributesDenied: true, wantErr: accessDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := fmt.Sprintf(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"user"},"Action":%s,"Resource":["arn:aws:s3:::bucket","arn:aws:s3:::bucket/object"]}]}`, tt.actions)
			be := &BackendMock{
				GetObjectAttributesFunc: func(contextMoqParam context.Context, getObjectAttributesInput *s3.GetObjectAttributesInput) (s3response.GetObjectAttributesResponse, error) {
					if tt.attributesDenied {
						t.Fatal("object looked up although the attributes action is denied")
					}
					if tt.beErr != nil {
						return s3response.GetObjectAttributesResponse{}, tt.beErr
					}
					return s3response.GetObjectAttributesResponse{ETag: &etag}, nil
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return []byte(policy), nil
				},
				NormalizeObjectKeyFunc: func(bucket, object string) string {
					return object
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			var queries map[string]string
			if tt.versionId != "" {
				queries = map[string]string{
					"versionId": tt.versionId,
				}
			}

			testController(
				t,
				ctrl.GetObjectAttributes,
				&Response{
					Headers: tt.wantHeaders,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				tt.wantErr,
				ctxInputs{
					locals: accessDeniedLocals,
					headers: map[string]string{
						"X-Amz-Object-Attributes": "ETag",
					},
					queries: queries,
				})
		})
	}
}

func TestS3ApiController_GetObject(t *testing.T) {
	tm := time.Now()
	cLength := int64(11)
	rdr := io.NopCloser(strings.NewReader("hello world"))
	delMarker := true
	// a 304 output carries the 200's fields, content ones included; the
	// controller keeps only those a 304 repeats
	tagCount, partsCount := int32(2), int32(3)
	retainUntil := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	notModifiedRes := &s3.GetObjectOutput{
		ObjectLockMode:            types.ObjectLockModeGovernance,
		ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
		ObjectLockRetainUntilDate: &retainUntil,
		Restore:                   utils.GetStringPtr(`ongoing-request="false"`),
		ETag:                      utils.GetStringPtr(`"etag"`),
		LastModified:              &tm,
		CacheControl:              utils.GetStringPtr("max-age=60"),
		ExpiresString:             utils.GetStringPtr("Thu, 01 Jan 2099 00:00:00 GMT"),
		VersionId:                 utils.GetStringPtr("versionId"),
		StorageClass:              types.StorageClassStandard,
		WebsiteRedirectLocation:   utils.GetStringPtr("/redirect"),
		TagCount:                  &tagCount,
		PartsCount:                &partsCount,
		ContentType:               utils.GetStringPtr("text/plain"),
		ContentLength:             &cLength,
		ContentLanguage:           utils.GetStringPtr("en"),
		AcceptRanges:              utils.GetStringPtr("bytes"),
		ChecksumCRC32:             utils.GetStringPtr("crc32"),
	}
	notModifiedHeaders := func(cacheControl, expires string) map[string]*string {
		return map[string]*string{
			"ETag":                                utils.GetStringPtr(`"etag"`),
			"Last-Modified":                       utils.GetStringPtr(tm.UTC().Format(timefmt)),
			"Cache-Control":                       utils.GetStringPtr(cacheControl),
			"Expires":                             utils.GetStringPtr(expires),
			"x-amz-version-id":                    utils.GetStringPtr("versionId"),
			"x-amz-storage-class":                 utils.GetStringPtr("STANDARD"),
			"x-amz-website-redirect-location":     utils.GetStringPtr("/redirect"),
			"x-amz-tagging-count":                 utils.GetStringPtr("2"),
			"x-amz-mp-parts-count":                utils.GetStringPtr("3"),
			"x-amz-object-lock-mode":              utils.GetStringPtr("GOVERNANCE"),
			"x-amz-object-lock-legal-hold":        utils.GetStringPtr("ON"),
			"x-amz-object-lock-retain-until-date": utils.GetStringPtr("2099-01-01T00:00:00Z"),
			"x-amz-restore":                       utils.GetStringPtr(`ongoing-request="false"`),
		}
	}

	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "empty versionId query param",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"versionId": "",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyVersionId, ""),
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
			name: "invalid checksum mode",
			input: testInput{
				locals: defaultLocals,
				headers: map[string]string{
					"x-amz-checksum-mode": "invalid_checksum_mode",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidChecksumHeaderErr("x-amz-checksum-mode"),
			},
		},
		{
			name: "invalid part number",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"partNumber": "-2",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, "-2"),
			},
		},
		{
			name: "both partNumber and Range",
			input: testInput{
				locals: defaultLocals,
				queries: map[string]string{
					"partNumber": "2",
				},
				headers: map[string]string{
					"Range": "bytes=10-20",
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrRangeAndPartNumber),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals: defaultLocals,
				beErr:  s3err.GetMethodNotAllowedErr(http.MethodGet, s3err.ResourceTypeDeleteMarker, []string{http.MethodDelete}),
				beRes: &s3.GetObjectOutput{
					DeleteMarker: &delMarker,
					VersionId:    utils.GetStringPtr("versionId"),
					LastModified: &tm,
				},
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"x-amz-delete-marker": utils.GetStringPtr("true"),
						"x-amz-version-id":    utils.GetStringPtr("versionId"),
						"Last-Modified":       utils.GetStringPtr(tm.UTC().Format(timefmt)),
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetMethodNotAllowedErr(http.MethodGet, s3err.ResourceTypeDeleteMarker, []string{http.MethodDelete}),
			},
		},
		{
			name: "backend returns error without last modified",
			input: testInput{
				locals: defaultLocals,
				beErr:  s3err.GetAPIError(s3err.ErrNoSuchKey),
				beRes: &s3.GetObjectOutput{
					DeleteMarker: &delMarker,
					VersionId:    utils.GetStringPtr("versionId"),
				},
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"x-amz-delete-marker": utils.GetStringPtr("true"),
						"x-amz-version-id":    utils.GetStringPtr("versionId"),
						"Last-Modified":       nil,
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchKey),
			},
		},
		{
			name: "backend returns not modified",
			input: testInput{
				locals: defaultLocals,
				beErr:  s3err.GetAPIError(s3err.ErrNotModified),
				beRes:  notModifiedRes,
			},
			output: testOutput{
				response: &Response{
					Headers:  notModifiedHeaders("max-age=60", "Thu, 01 Jan 2099 00:00:00 GMT"),
					MetaOpts: &MetaOptions{BucketOwner: "root"},
				},
				err: s3err.GetAPIError(s3err.ErrNotModified),
			},
		},
		{
			name: "backend returns not modified with response overrides",
			input: testInput{
				queries: map[string]string{
					"response-cache-control": "no-cache",
					"response-expires":       "Fri, 01 Jan 2100 00:00:00 GMT",
				},
				locals: defaultLocals,
				beErr:  s3err.GetAPIError(s3err.ErrNotModified),
				beRes:  notModifiedRes,
			},
			output: testOutput{
				response: &Response{
					Headers:  notModifiedHeaders("no-cache", "Fri, 01 Jan 2100 00:00:00 GMT"),
					MetaOpts: &MetaOptions{BucketOwner: "root"},
				},
				err: s3err.GetAPIError(s3err.ErrNotModified),
			},
		},
		{
			name: "backend returns not modified without output",
			input: testInput{
				locals: defaultLocals,
				beErr:  s3err.GetAPIError(s3err.ErrNotModified),
				beRes:  (*s3.GetObjectOutput)(nil),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{BucketOwner: "root"},
				},
				err: s3err.GetAPIError(s3err.ErrNotModified),
			},
		},
		{
			name: "backend returns error with an output that is not a delete marker",
			input: testInput{
				locals: defaultLocals,
				beErr:  s3err.GetAPIError(s3err.ErrInvalidAccessKeyID),
				beRes:  &s3.GetObjectOutput{LastModified: &tm},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{BucketOwner: "root"},
				},
				err: s3err.GetAPIError(s3err.ErrInvalidAccessKeyID),
			},
		},
		{
			name: "successful response",
			input: testInput{
				headers: map[string]string{
					"Range": "100-200",
				},
				queries: map[string]string{
					"versionId": "01BX5ZZKBKACTAV9WEVGEMMVRZ",
				},
				locals: defaultLocals,
				beRes: &s3.GetObjectOutput{
					ETag:          utils.GetStringPtr("ETag"),
					ContentType:   utils.GetStringPtr("application/xml"),
					ContentLength: &cLength,
					Body:          rdr,
				},
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"ETag":                                            utils.GetStringPtr("ETag"),
						"x-amz-restore":                                   nil,
						"accept-ranges":                                   nil,
						"Content-Range":                                   nil,
						"Content-Disposition":                             nil,
						"Content-Encoding":                                nil,
						"Content-Language":                                nil,
						"Cache-Control":                                   nil,
						"Expires":                                         nil,
						"x-amz-website-redirect-location":                 nil,
						"x-amz-checksum-crc32":                            nil,
						"x-amz-checksum-crc64nvme":                        nil,
						"x-amz-checksum-crc32c":                           nil,
						"x-amz-checksum-sha1":                             nil,
						"x-amz-checksum-sha256":                           nil,
						"x-amz-checksum-sha512":                           nil,
						"x-amz-checksum-md5":                              nil,
						"x-amz-checksum-xxhash64":                         nil,
						"x-amz-checksum-xxhash3":                          nil,
						"x-amz-checksum-xxhash128":                        nil,
						"x-amz-version-id":                                nil,
						"x-amz-mp-parts-count":                            nil,
						"x-amz-object-lock-mode":                          nil,
						"x-amz-object-lock-legal-hold":                    nil,
						"x-amz-storage-class":                             nil,
						"x-amz-checksum-type":                             nil,
						"x-amz-object-lock-retain-until-date":             nil,
						"Last-Modified":                                   nil,
						"x-amz-tagging-count":                             nil,
						"x-amz-server-side-encryption-customer-algorithm": nil,
						"x-amz-server-side-encryption-customer-key-MD5":   nil,
						"Content-Type":                                    utils.GetStringPtr("application/xml"),
						"Content-Length":                                  utils.GetStringPtr("11"),
					},
					MetaOpts: &MetaOptions{
						BucketOwner:   "root",
						Status:        http.StatusOK,
						ContentLength: cLength,
					},
				},
			},
		},
		{
			name: "successful partial response",
			input: testInput{
				locals: defaultLocals,
				beRes: &s3.GetObjectOutput{
					ContentRange: utils.GetStringPtr("bytes 2-4/15"),
				},
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"ETag":                                            nil,
						"x-amz-restore":                                   nil,
						"accept-ranges":                                   nil,
						"Content-Range":                                   utils.GetStringPtr("bytes 2-4/15"),
						"Content-Disposition":                             nil,
						"Content-Encoding":                                nil,
						"Content-Language":                                nil,
						"Cache-Control":                                   nil,
						"Expires":                                         nil,
						"x-amz-website-redirect-location":                 nil,
						"x-amz-checksum-crc32":                            nil,
						"x-amz-checksum-crc64nvme":                        nil,
						"x-amz-checksum-crc32c":                           nil,
						"x-amz-checksum-sha1":                             nil,
						"x-amz-checksum-sha256":                           nil,
						"x-amz-checksum-sha512":                           nil,
						"x-amz-checksum-md5":                              nil,
						"x-amz-checksum-xxhash64":                         nil,
						"x-amz-checksum-xxhash3":                          nil,
						"x-amz-checksum-xxhash128":                        nil,
						"x-amz-version-id":                                nil,
						"x-amz-mp-parts-count":                            nil,
						"x-amz-object-lock-mode":                          nil,
						"x-amz-object-lock-legal-hold":                    nil,
						"x-amz-storage-class":                             nil,
						"x-amz-checksum-type":                             nil,
						"x-amz-object-lock-retain-until-date":             nil,
						"Last-Modified":                                   nil,
						"x-amz-tagging-count":                             nil,
						"x-amz-server-side-encryption-customer-algorithm": nil,
						"x-amz-server-side-encryption-customer-key-MD5":   nil,
						"Content-Type":                                    nil,
						"Content-Length":                                  nil,
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
						Status:      http.StatusPartialContent,
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				GetObjectFunc: func(contextMoqParam context.Context, getObjectInput *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
					return tt.input.beRes.(*s3.GetObjectOutput), tt.input.beErr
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
				ctrl.GetObject,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals:  tt.input.locals,
					headers: tt.input.headers,
					queries: tt.input.queries,
				})
		})
	}
}
