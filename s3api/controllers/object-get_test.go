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
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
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
	keyBytes := bytes.Repeat([]byte{0x42}, 32)
	keySum := md5.Sum(keyBytes)
	ssecHeaders := map[string]string{
		"X-Amz-Server-Side-Encryption-Customer-Algorithm": "AES256",
		"X-Amz-Server-Side-Encryption-Customer-Key":       base64.StdEncoding.EncodeToString(keyBytes),
		"X-Amz-Server-Side-Encryption-Customer-Key-Md5":   base64.StdEncoding.EncodeToString(keySum[:]),
	}
	errResponse := &Response{
		MetaOpts: &MetaOptions{
			BucketOwner: "root",
		},
	}
	tests := []struct {
		name   string
		input  testInput
		output testOutput
		// requireTLS has the controller refuse a customer key on a plain
		// connection, which every request of the test is on
		requireTLS bool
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
			name: "customer key on a plain connection",
			input: testInput{
				locals:  defaultLocals,
				headers: ssecHeaders,
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECRequiresTLS, ""),
			},
			requireTLS: true,
		},
		{
			name: "invalid customer key",
			input: testInput{
				locals: defaultLocals,
				headers: map[string]string{
					"X-Amz-Server-Side-Encryption-Customer-Algorithm": "AES256",
					"X-Amz-Server-Side-Encryption-Customer-Key":       "malformed-key",
					"X-Amz-Server-Side-Encryption-Customer-Key-Md5":   "malformed-md5",
				},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECKeyMD5Mismatch, ""),
			},
		},
		{
			name: "encryption header",
			input: testInput{
				locals: defaultLocals,
				headers: map[string]string{
					"X-Amz-Server-Side-Encryption": "AES256",
				},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetUnsupportedHeaderErr("x-amz-server-side-encryption", "AES256"),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals:  defaultLocals,
				beRes:   listPartsResult,
				headers: ssecHeaders,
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
						assert.Equal(t, ssecHeaders["X-Amz-Server-Side-Encryption-Customer-Algorithm"], *listPartsInput.SSECustomerAlgorithm)
						assert.Equal(t, ssecHeaders["X-Amz-Server-Side-Encryption-Customer-Key"], *listPartsInput.SSECustomerKey)
						assert.Equal(t, ssecHeaders["X-Amz-Server-Side-Encryption-Customer-Key-Md5"], *listPartsInput.SSECustomerKeyMD5)
					}
					return tt.input.beRes.(s3response.ListPartsResult), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
			}

			ctrl := S3ApiController{
				be:             be,
				disableSSECTLS: !tt.requireTLS,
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
// object or version, and a delete marker named by the versionId, are reported
// as such only to a caller with s3:ListBucket, and as AccessDenied otherwise,
// whether or not the read action is granted, that any other backend error is
// AccessDenied too when the read action is denied, that s3:ListBucket doesn't
// stand in for s3:GetObject on an existing object, that an explicit deny on
// the read action is reported as such, and that the backend isn't asked at
// all when the attributes action is denied, as AWS does.
func TestS3ApiController_GetObjectAttributes_list_bucket(t *testing.T) {
	versionId := ulid.Make().String()
	etag := "ETag"
	delMarker := true
	noSuchKey := s3err.GetAPIError(s3err.ErrNoSuchKey)
	noSuchVersion := s3err.GetNoSuchVersionErr("object", versionId)
	methodNotAllowed := s3err.GetAPIError(s3err.ErrMethodNotAllowed)
	accessDenied := s3err.GetAPIError(s3err.ErrAccessDenied)
	internalError := s3err.GetAPIError(s3err.ErrInternalError)
	keyTooLong := s3err.GetAPIError(s3err.ErrKeyTooLong)
	readExplicitDeny := s3err.GetExplicitDenyAccessErr("user", "s3:GetObject", "arn:aws:s3:::bucket/object", "a resource-based policy")
	versionHeaders := map[string]*string{
		"x-amz-version-id": nil,
	}
	deleteMarkerHeaders := map[string]*string{
		"x-amz-version-id":    &versionId,
		"x-amz-delete-marker": utils.GetStringPtr("true"),
	}
	tests := []struct {
		name             string
		actions          string
		deny             string
		versionId        string
		beErr            error
		deleteMarker     bool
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
		{name: "delete marker version, s3:GetObjectVersionAttributes and s3:GetObjectVersion", actions: `["s3:GetObjectVersionAttributes","s3:GetObjectVersion"]`, versionId: versionId, beErr: methodNotAllowed, deleteMarker: true, wantErr: accessDenied},
		{name: "delete marker version, s3:GetObjectVersionAttributes and s3:ListBucket", actions: `["s3:GetObjectVersionAttributes","s3:ListBucket"]`, versionId: versionId, beErr: methodNotAllowed, deleteMarker: true, wantErr: methodNotAllowed, wantHeaders: deleteMarkerHeaders},
		{name: "backend error, s3:GetObjectAttributes alone", actions: `"s3:GetObjectAttributes"`, beErr: internalError, wantErr: accessDenied},
		{name: "backend error, s3:GetObjectAttributes and s3:ListBucket", actions: `["s3:GetObjectAttributes","s3:ListBucket"]`, beErr: keyTooLong, wantErr: accessDenied},
		{name: "existing object, s3:GetObjectAttributes and s3:ListBucket", actions: `["s3:GetObjectAttributes","s3:ListBucket"]`, wantErr: accessDenied},
		{name: "existing object, s3:GetObject explicitly denied", actions: `["s3:GetObjectAttributes","s3:GetObject","s3:ListBucket"]`, deny: `"s3:GetObject"`, wantErr: readExplicitDeny},
		{name: "s3:GetObject and s3:ListBucket", actions: `["s3:GetObject","s3:ListBucket"]`, attributesDenied: true, wantErr: accessDenied},
		{name: "s3:GetObjectAttributes and s3:ListBucket, with versionId", actions: `["s3:GetObjectAttributes","s3:ListBucket"]`, versionId: versionId, attributesDenied: true, wantErr: accessDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statements := fmt.Sprintf(`{"Effect":"Allow","Principal":{"AWS":"user"},"Action":%s,"Resource":["arn:aws:s3:::bucket","arn:aws:s3:::bucket/object"]}`, tt.actions)
			if tt.deny != "" {
				statements += fmt.Sprintf(`,{"Effect":"Deny","Principal":{"AWS":"user"},"Action":%s,"Resource":"arn:aws:s3:::bucket/object"}`, tt.deny)
			}
			policy := fmt.Sprintf(`{"Statement":[%s]}`, statements)
			be := &BackendMock{
				GetObjectAttributesFunc: func(contextMoqParam context.Context, getObjectAttributesInput *s3.GetObjectAttributesInput) (s3response.GetObjectAttributesResponse, error) {
					if tt.attributesDenied {
						t.Fatal("object looked up although the attributes action is denied")
					}
					if tt.deleteMarker {
						return s3response.GetObjectAttributesResponse{
							DeleteMarker: &delMarker,
							VersionId:    &versionId,
						}, tt.beErr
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
						"x-amz-server-side-encryption":                    nil,
						"x-amz-server-side-encryption-aws-kms-key-id":     nil,
						"x-amz-server-side-encryption-bucket-key-enabled": nil,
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
						"x-amz-server-side-encryption":                    nil,
						"x-amz-server-side-encryption-aws-kms-key-id":     nil,
						"x-amz-server-side-encryption-bucket-key-enabled": nil,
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

// closeTracker records whether a response body was closed
type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error {
	c.closed = true
	return nil
}

func TestS3ApiController_GetPart(t *testing.T) {
	uploadId := "3c4d1b1e-5c5b-4d6f-9f55-0d3a2b1c4e5f"
	cLength := int64(11)
	partQueries := func(extra ...string) map[string]string {
		queries := map[string]string{
			"part":       "",
			"partNumber": "1",
			"uploadId":   uploadId,
		}
		for i := 0; i+1 < len(extra); i += 2 {
			queries[extra[i]] = extra[i+1]
		}
		return queries
	}
	errResponse := &Response{
		MetaOpts: &MetaOptions{
			BucketOwner: "root",
		},
	}
	partHeaders := func(override map[string]*string) map[string]*string {
		headers := map[string]*string{
			"ETag":                          nil,
			"accept-ranges":                 nil,
			"Content-Range":                 nil,
			"Content-Length":                nil,
			"x-amz-multipart-upload-status": nil,
			"x-amz-server-side-encryption":  nil,
			"x-amz-server-side-encryption-aws-kms-key-id":     nil,
			"x-amz-server-side-encryption-bucket-key-enabled": nil,
			"x-amz-storage-class":                             nil,
			"x-amz-version-id":                                nil,
			"x-amz-checksum-crc32":                            nil,
			"x-amz-checksum-crc32c":                           nil,
			"x-amz-checksum-crc64nvme":                        nil,
			"x-amz-checksum-sha1":                             nil,
			"x-amz-checksum-sha256":                           nil,
			"x-amz-checksum-sha512":                           nil,
			"x-amz-checksum-md5":                              nil,
			"x-amz-checksum-xxhash64":                         nil,
			"x-amz-checksum-xxhash3":                          nil,
			"x-amz-checksum-xxhash128":                        nil,
		}
		for key, value := range override {
			headers[key] = value
		}
		return headers
	}

	tests := []struct {
		name     string
		input    testInput
		output   testOutput
		noLookup bool
	}{
		{
			name: "missing uploadId",
			input: testInput{
				locals:  defaultLocals,
				queries: map[string]string{"part": "", "partNumber": "abc"},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetMissingQueryParamErr("uploadId"),
			},
		},
		{
			name: "missing partNumber",
			input: testInput{
				locals:  defaultLocals,
				queries: map[string]string{"part": "", "uploadId": uploadId},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetMissingQueryParamErr("partNumber"),
			},
		},
		{
			name: "part number is not a number",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("partNumber", "abc"),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, "abc"),
			},
		},
		{
			name: "empty part number",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("partNumber", ""),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, ""),
			},
		},
		{
			name: "part number below the range",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("partNumber", "0"),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, "0"),
			},
		},
		{
			name: "part number above the range",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("partNumber", "10001"),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, "10001"),
			},
		},
		{
			name: "part number overflowing int32",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("partNumber", "4294967297"),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, "4294967297"),
			},
		},
		{
			name: "invalid part number comes before an unsupported header",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("partNumber", "0"),
				headers: map[string]string{"If-Match": "etag"},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, "0"),
			},
		},
		{
			name: "unsupported precondition header",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries(),
				headers: map[string]string{"If-None-Match": "etag"},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetUnsupportedHeaderErr("if-none-match", "etag"),
			},
		},
		{
			name: "unsupported encryption header",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries(),
				headers: map[string]string{"X-Amz-Server-Side-Encryption-Customer-Algorithm": "AES256"},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetUnsupportedHeaderErr("x-amz-server-side-encryption-customer-algorithm", "AES256"),
			},
		},
		{
			name: "unsupported header comes before an unsupported query parameter",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("versionId", "abc"),
				headers: map[string]string{"If-Match": "etag"},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetUnsupportedHeaderErr("if-match", "etag"),
			},
		},
		{
			name: "versionId query parameter",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("versionId", "abc"),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetUnsupportedQueryParamErr("versionId", "abc"),
			},
		},
		{
			name: "empty versionId query parameter",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("versionId", ""),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetUnsupportedQueryParamErr("versionId", ""),
			},
		},
		{
			name: "response override query parameter",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("response-content-type", "text/plain"),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetUnsupportedQueryParamErr("response-content-type", "text/plain"),
			},
		},
		{
			name: "unsupported query parameter comes before an invalid range",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("versionId", "abc"),
				headers: map[string]string{"Range": "bytes=5-2"},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetUnsupportedQueryParamErr("versionId", "abc"),
			},
		},
		{
			name: "invalid range",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries(),
				headers: map[string]string{"Range": "bytes=5-2"},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgRange, "bytes=5-2"),
			},
		},
		{
			name: "invalid range comes before an invalid checksum mode",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries(),
				headers: map[string]string{"Range": "bytes=0-1,3-4", "X-Amz-Checksum-Mode": "foo"},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgRange, "bytes=0-1,3-4"),
			},
		},
		{
			name: "invalid checksum mode",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries(),
				headers: map[string]string{"X-Amz-Checksum-Mode": "foo"},
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidArgumentErr(s3err.InvalidArgChecksumMode, "foo"),
			},
		},
		{
			name: "access denied without asking the backend",
			input: testInput{
				locals:  accessDeniedLocals,
				queries: partQueries(),
				beErr:   s3err.GetNoSuchPartUploadErr(uploadId),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetAPIError(s3err.ErrAccessDenied),
			},
			noLookup: true,
		},
		{
			name: "no such upload",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries(),
				beErr:   s3err.GetNoSuchPartUploadErr(uploadId),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetNoSuchPartUploadErr(uploadId),
			},
		},
		{
			name: "missing part",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries(),
				beRes: &s3.GetPartOutput{
					MultipartUploadStatus: types.MultipartUploadStatusInProgress,
				},
				beErr: s3err.GetNoSuchPartErr(uploadId, 1),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetNoSuchPartErr(uploadId, 1),
			},
		},
		{
			name: "unsatisfiable range",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries(),
				headers: map[string]string{"Range": "bytes=100-"},
				beRes: &s3.GetPartOutput{
					MultipartUploadStatus: types.MultipartUploadStatusCompleted,
				},
				beErr: s3err.GetInvalidRangeErr("bytes=100-", 11),
			},
			output: testOutput{
				response: errResponse,
				err:      s3err.GetInvalidRangeErr("bytes=100-", 11),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals:  defaultLocals,
				queries: partQueries("partNumber", "+01"),
				headers: map[string]string{"X-Amz-Checksum-Mode": "enabled"},
				beRes: &s3.GetPartOutput{
					AcceptRanges:          utils.GetStringPtr("bytes"),
					ContentLength:         &cLength,
					ETag:                  utils.GetStringPtr("ETag"),
					MultipartUploadStatus: types.MultipartUploadStatusInProgress,
					StorageClass:          types.StorageClassStandard,
					ChecksumCRC32:         utils.GetStringPtr("crc32"),
					Body:                  io.NopCloser(strings.NewReader("hello world")),
				},
			},
			output: testOutput{
				response: &Response{
					Headers: partHeaders(map[string]*string{
						"ETag":                          utils.GetStringPtr("ETag"),
						"accept-ranges":                 utils.GetStringPtr("bytes"),
						"Content-Length":                utils.GetStringPtr("11"),
						"x-amz-multipart-upload-status": utils.GetStringPtr("IN_PROGRESS"),
						"x-amz-storage-class":           utils.GetStringPtr("STANDARD"),
						"x-amz-checksum-crc32":          utils.GetStringPtr("crc32"),
					}),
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
				locals:  defaultLocals,
				queries: partQueries(),
				headers: map[string]string{"Range": "bytes=2-4"},
				beRes: &s3.GetPartOutput{
					ContentRange:          utils.GetStringPtr("bytes 2-4/15"),
					MultipartUploadStatus: types.MultipartUploadStatusCompleted,
					VersionId:             utils.GetStringPtr("01BX5ZZKBKACTAV9WEVGEMMVRZ"),
				},
			},
			output: testOutput{
				response: &Response{
					Headers: partHeaders(map[string]*string{
						"Content-Range":                 utils.GetStringPtr("bytes 2-4/15"),
						"x-amz-multipart-upload-status": utils.GetStringPtr("COMPLETED"),
						"x-amz-version-id":              utils.GetStringPtr("01BX5ZZKBKACTAV9WEVGEMMVRZ"),
					}),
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
				GetPartFunc: func(contextMoqParam context.Context, getPartInput *s3.GetPartInput) (*s3.GetPartOutput, error) {
					assert.Equal(t, uploadId, *getPartInput.UploadId)
					assert.Equal(t, int32(1), *getPartInput.PartNumber)
					if rng, ok := tt.input.headers["Range"]; ok {
						assert.Equal(t, rng, *getPartInput.Range)
					} else {
						assert.Nil(t, getPartInput.Range)
					}
					if tt.input.headers["X-Amz-Checksum-Mode"] != "" {
						assert.Equal(t, types.ChecksumModeEnabled, getPartInput.ChecksumMode)
					}

					res, _ := tt.input.beRes.(*s3.GetPartOutput)
					return res, tt.input.beErr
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
				ctrl.GetPart,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals:  tt.input.locals,
					headers: tt.input.headers,
					queries: tt.input.queries,
				})
			if tt.noLookup {
				assert.Empty(t, be.GetPartCalls())
			}
		})
	}
}

func TestS3ApiController_GetPart_policy(t *testing.T) {
	uploadId := "3c4d1b1e-5c5b-4d6f-9f55-0d3a2b1c4e5f"
	versionId := ulid.Make().String()
	readAndIncomplete := `["s3:GetObject","s3:GetObjectVersion","s3:GetIncompleteUpload"]`
	noSuchUpload := s3err.GetNoSuchPartUploadErr(uploadId)
	noSuchPart := s3err.GetNoSuchPartErr(uploadId, 1)
	tests := []struct {
		name      string
		actions   string
		deny      string
		status    types.MultipartUploadStatus
		versionId string
		// the error the backend answers with
		beErr error
		// not denied: the part is read, or beErr reaches the caller
		allowed bool
		// denied before the backend is asked
		gated bool
	}{
		{name: "in progress: s3:GetObject alone", actions: `"s3:GetObject"`, status: types.MultipartUploadStatusInProgress},
		{name: "in progress: s3:GetIncompleteUpload alone", actions: `"s3:GetIncompleteUpload"`, status: types.MultipartUploadStatusInProgress, gated: true},
		{name: "in progress: s3:GetObject and s3:ListMultipartUploadParts", actions: `["s3:GetObject","s3:ListMultipartUploadParts"]`, status: types.MultipartUploadStatusInProgress},
		{name: "in progress: s3:GetObject and s3:GetIncompleteUpload", actions: `["s3:GetObject","s3:GetIncompleteUpload"]`, status: types.MultipartUploadStatusInProgress, allowed: true},
		{name: "in progress with a version: s3:GetObject and s3:GetIncompleteUpload", actions: `["s3:GetObject","s3:GetIncompleteUpload"]`, status: types.MultipartUploadStatusInProgress, versionId: versionId},
		{name: "in progress with a version: s3:GetObjectVersion and s3:GetIncompleteUpload", actions: `["s3:GetObjectVersion","s3:GetIncompleteUpload"]`, status: types.MultipartUploadStatusInProgress, versionId: versionId, allowed: true},
		{name: "in progress: s3:GetIncompleteUpload denied", actions: readAndIncomplete, deny: `"s3:GetIncompleteUpload"`, status: types.MultipartUploadStatusInProgress},
		{name: "unknown status: s3:GetObject alone", actions: `"s3:GetObject"`},
		{name: "unknown status: s3:GetObject and s3:GetIncompleteUpload", actions: `["s3:GetObject","s3:GetIncompleteUpload"]`, allowed: true},
		{name: "completed: s3:GetIncompleteUpload alone", actions: `"s3:GetIncompleteUpload"`, status: types.MultipartUploadStatusCompleted, gated: true},
		{name: "completed: s3:GetObjectVersion alone", actions: `"s3:GetObjectVersion"`, status: types.MultipartUploadStatusCompleted},
		{name: "completed: s3:GetObject alone", actions: `"s3:GetObject"`, status: types.MultipartUploadStatusCompleted, allowed: true},
		{name: "completed: s3:GetIncompleteUpload denied", actions: readAndIncomplete, deny: `"s3:GetIncompleteUpload"`, status: types.MultipartUploadStatusCompleted, allowed: true},
		{name: "completed: s3:GetObject denied", actions: readAndIncomplete, deny: `"s3:GetObject"`, status: types.MultipartUploadStatusCompleted},
		{name: "completed: both read actions denied", actions: readAndIncomplete, deny: `["s3:GetObject","s3:GetObjectVersion"]`, status: types.MultipartUploadStatusCompleted, gated: true},
		{name: "completed null version: s3:GetObject alone", actions: `"s3:GetObject"`, status: types.MultipartUploadStatusCompleted, versionId: "null", allowed: true},
		{name: "completed null version: s3:GetObjectVersion alone", actions: `"s3:GetObjectVersion"`, status: types.MultipartUploadStatusCompleted, versionId: "null"},
		{name: "completed with a version: s3:GetObject alone", actions: `"s3:GetObject"`, status: types.MultipartUploadStatusCompleted, versionId: versionId},
		{name: "completed with a version: s3:GetObjectVersion alone", actions: `"s3:GetObjectVersion"`, status: types.MultipartUploadStatusCompleted, versionId: versionId, allowed: true},
		{name: "completed with a version: s3:GetObject denied", actions: readAndIncomplete, deny: `"s3:GetObject"`, status: types.MultipartUploadStatusCompleted, versionId: versionId, allowed: true},
		{name: "no such upload: no read action", actions: `"s3:GetIncompleteUpload"`, beErr: noSuchUpload, gated: true},
		{name: "no such upload: s3:GetObject alone", actions: `"s3:GetObject"`, beErr: noSuchUpload, allowed: true},
		{name: "no such upload: s3:GetObjectVersion alone", actions: `"s3:GetObjectVersion"`, beErr: noSuchUpload, allowed: true},
		{name: "missing part: s3:GetObject alone", actions: `"s3:GetObject"`, status: types.MultipartUploadStatusInProgress, beErr: noSuchPart},
		{name: "missing part: s3:GetObject and s3:GetIncompleteUpload", actions: `["s3:GetObject","s3:GetIncompleteUpload"]`, status: types.MultipartUploadStatusInProgress, beErr: noSuchPart, allowed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := fmt.Sprintf(`{"Effect":"Allow","Principal":{"AWS":"user"},"Action":%s,"Resource":"arn:aws:s3:::bucket/object"}`, tt.actions)
			if tt.deny != "" {
				policy += fmt.Sprintf(`,{"Effect":"Deny","Principal":{"AWS":"user"},"Action":%s,"Resource":"arn:aws:s3:::bucket/object"}`, tt.deny)
			}
			policy = fmt.Sprintf(`{"Statement":[%s]}`, policy)

			body := &closeTracker{Reader: strings.NewReader("")}
			be := &BackendMock{
				GetPartFunc: func(contextMoqParam context.Context, getPartInput *s3.GetPartInput) (*s3.GetPartOutput, error) {
					if errors.Is(tt.beErr, noSuchUpload) {
						return nil, tt.beErr
					}
					return &s3.GetPartOutput{
						MultipartUploadStatus: tt.status,
						VersionId:             utils.GetStringPtr(tt.versionId),
						Body:                  body,
					}, tt.beErr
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

			app := fiber.New()
			app.Get("/:bucket/*", func(ctx fiber.Ctx) error {
				for key, local := range accessDeniedLocals {
					key.Set(ctx, local)
				}

				res, err := ctrl.GetPart(ctx)
				assert.Len(t, be.GetBucketPolicyCalls(), 1, "the actions are evaluated in one go")
				if tt.gated {
					assert.Empty(t, be.GetPartCalls(), "the backend was asked about a part the caller can't read")
				} else {
					assert.Len(t, be.GetPartCalls(), 1)
				}

				switch {
				case tt.allowed && tt.beErr != nil:
					assert.EqualValues(t, tt.beErr, err)
				case tt.allowed:
					assert.NoError(t, err)
					assert.Equal(t, http.StatusOK, res.MetaOpts.Status)
				default:
					var apiErr s3err.APIError
					if assert.ErrorAs(t, err, &apiErr) {
						assert.Equal(t, "AccessDenied", apiErr.Code)
						assert.Equal(t, http.StatusForbidden, apiErr.HTTPStatusCode)
					}
					assert.Equal(t, &Response{MetaOpts: &MetaOptions{BucketOwner: "root"}}, res)
					// a denied part is never sent, so its file is released here
					if !tt.gated && !errors.Is(tt.beErr, noSuchUpload) {
						assert.True(t, body.closed, "the body of a denied part was left open")
					}
				}
				return nil
			})

			req := httptest.NewRequest(http.MethodGet, "/bucket/object?part&partNumber=1&uploadId="+uploadId, nil)
			_, err := app.Test(req)
			assert.NoError(t, err)
		})
	}
}

// An anonymous request isn't sent an object or a part that is encrypted with
// a KMS key.
func TestS3ApiController_anonymousKMSRead(t *testing.T) {
	const aes256, awsKMS, dsse = types.ServerSideEncryptionAes256, types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse
	uploadId := "3c4d1b1e-5c5b-4d6f-9f55-0d3a2b1c4e5f"

	tests := []struct {
		name      string
		algorithm types.ServerSideEncryption
		public    bool
		// upstream is set for a backend that doesn't encrypt: its store does
		upstream bool
		refused  bool
	}{
		{name: "anonymous, not encrypted", public: true},
		{name: "anonymous, AES256", algorithm: aes256, public: true},
		{name: "anonymous, aws:kms", algorithm: awsKMS, public: true, refused: true},
		{name: "anonymous, aws:kms:dsse", algorithm: dsse, public: true, refused: true},
		{name: "anonymous, aws:kms of the backend's store", algorithm: awsKMS, public: true, upstream: true},
		{name: "signed, aws:kms", algorithm: awsKMS},
	}
	for _, tt := range tests {
		for _, action := range []string{"GetObject", "GetPart"} {
			t.Run(action+" "+tt.name, func(t *testing.T) {
				body := &closeTracker{Reader: strings.NewReader("")}
				be := &BackendMock{
					GetObjectFunc: func(context.Context, *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
						return &s3.GetObjectOutput{ServerSideEncryption: tt.algorithm, Body: body}, nil
					},
					GetPartFunc: func(context.Context, *s3.GetPartInput) (*s3.GetPartOutput, error) {
						return &s3.GetPartOutput{
							MultipartUploadStatus: types.MultipartUploadStatusCompleted,
							ServerSideEncryption:  tt.algorithm,
							Body:                  body,
						}, nil
					},
					GetBucketEncryptionFunc: func(context.Context, string) ([]byte, error) {
						if tt.upstream {
							return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
						}
						return nil, nil
					},
				}
				ctrl := S3ApiController{be: be}
				handler, target := ctrl.GetObject, "/bucket/object"
				if action == "GetPart" {
					handler, target = ctrl.GetPart, "/bucket/object?part&partNumber=1&uploadId="+uploadId
				}

				app := fiber.New()
				app.Get("/:bucket/*", func(ctx fiber.Ctx) error {
					for key, local := range defaultLocals {
						key.Set(ctx, local)
					}
					if tt.public {
						utils.ContextKeyPublicBucket.Set(ctx, true)
					}

					res, err := handler(ctx)
					if !tt.refused {
						assert.NoError(t, err)
						assert.False(t, body.closed)
						return nil
					}
					assert.Equal(t, s3err.GetInvalidArgumentErr(s3err.InvalidArgAnonymousKMSRequest, ""), err)
					assert.Equal(t, &Response{MetaOpts: &MetaOptions{BucketOwner: "root"}}, res)
					assert.True(t, body.closed, "the body of a refused object was left open")
					return nil
				})

				_, err := app.Test(httptest.NewRequest(http.MethodGet, target, nil))
				assert.NoError(t, err)
			})
		}
	}
}
