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
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/s3api/middlewares"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3event"
	"github.com/versity/versitygw/s3response"
)

func TestS3ApiController_DeleteObjects(t *testing.T) {
	validBody, err := xml.Marshal(s3response.DeleteObjects{
		Objects: []types.ObjectIdentifier{
			{Key: utils.GetStringPtr("obj")},
		},
	})
	assert.NoError(t, err)

	validRes := s3response.DeleteResult{
		Deleted: []types.DeletedObject{
			{Key: utils.GetStringPtr("obj")},
		},
	}

	partialSuccessBody, err := xml.Marshal(s3response.DeleteObjects{
		Objects: []types.ObjectIdentifier{
			{Key: utils.GetStringPtr("locked")},
			{Key: utils.GetStringPtr("ok")},
		},
	})
	assert.NoError(t, err)

	// 1000 keys is the S3 limit for a single DeleteObjects request; 1001
	// must be rejected before any of them reaches the backend. The counts
	// are spelled out rather than derived from the limit constant so the
	// test pins the documented boundary.
	const keyLimit = 1000
	keyLimitObjs := make([]types.ObjectIdentifier, keyLimit+1)
	for i := range keyLimitObjs {
		keyLimitObjs[i] = types.ObjectIdentifier{Key: utils.GetStringPtr(fmt.Sprintf("key-%d", i))}
	}
	atLimitBody, err := xml.Marshal(s3response.DeleteObjects{Objects: keyLimitObjs[:keyLimit]})
	assert.NoError(t, err)

	overLimitBody, err := xml.Marshal(s3response.DeleteObjects{Objects: keyLimitObjs})
	assert.NoError(t, err)

	emptyBody, err := xml.Marshal(s3response.DeleteObjects{Objects: []types.ObjectIdentifier{}})
	assert.NoError(t, err)

	invalidKeyBody, err := xml.Marshal(s3response.DeleteObjects{
		Objects: []types.ObjectIdentifier{
			{Key: utils.GetStringPtr("obj")},
			{Key: utils.GetStringPtr("../../outside/file")},
		},
	})
	assert.NoError(t, err)

	emptySegmentKeyBody, err := xml.Marshal(s3response.DeleteObjects{
		Objects: []types.ObjectIdentifier{
			{Key: utils.GetStringPtr("a/b")},
			{Key: utils.GetStringPtr("a//b")},
		},
	})
	assert.NoError(t, err)

	missingKeyBody, err := xml.Marshal(s3response.DeleteObjects{
		Objects: []types.ObjectIdentifier{
			{Key: utils.GetStringPtr("obj")},
			{VersionId: utils.GetStringPtr("null")},
		},
	})
	assert.NoError(t, err)

	// AWS SDKs and the AWS CLI send LastModifiedTime as an HTTP date.
	httpDateBody := []byte(`<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<Object><Key>obj</Key>` +
		`<LastModifiedTime>Wed, 07 Oct 2026 05:00:00 GMT</LastModifiedTime>` +
		`</Object></Delete>`)
	httpDateLMT := time.Date(2026, time.October, 7, 5, 0, 0, 0, time.UTC)

	quietBody, err := xml.Marshal(s3response.DeleteObjects{
		Objects: []types.ObjectIdentifier{
			{Key: utils.GetStringPtr("ok")},
			{Key: utils.GetStringPtr("failed")},
		},
		Quiet: true,
	})
	assert.NoError(t, err)

	failedCode, failedMessage := "InternalError", "We encountered an internal error. Please try again."
	quietBackendRes := s3response.DeleteResult{
		Deleted: []types.DeletedObject{{Key: utils.GetStringPtr("ok")}},
		Error: []types.Error{
			{Key: utils.GetStringPtr("failed"), Code: &failedCode, Message: &failedMessage},
		},
	}

	lockConfig, err := json.Marshal(auth.BucketLockConfig{Enabled: true})
	assert.NoError(t, err)

	emptyETag := ""
	etagConditionBody, err := xml.Marshal(s3response.DeleteObjects{
		Objects: []types.ObjectIdentifier{
			{Key: utils.GetStringPtr("empty"), ETag: &emptyETag},
			{Key: utils.GetStringPtr("versioned"), VersionId: utils.GetStringPtr("v1"), ETag: utils.GetStringPtr("etag")},
			{Key: utils.GetStringPtr("ok"), ETag: utils.GetStringPtr("etag")},
		},
	})
	assert.NoError(t, err)

	emptyETagCode, emptyETagMessage := "InvalidArgument", "The value provided for the ETag field cannot be empty for this API."
	versionedETagCode, versionedETagMessage := "NotImplemented", "A form field you provided implies functionality that is not implemented"

	emptyVersionId := ""
	emptyVersionIdBody, err := xml.Marshal(s3response.DeleteObjects{
		Objects: []types.ObjectIdentifier{
			{Key: utils.GetStringPtr("empty-ver"), VersionId: &emptyVersionId},
			{Key: utils.GetStringPtr("empty-ver-empty-etag"), VersionId: &emptyVersionId, ETag: &emptyETag},
			{Key: utils.GetStringPtr("empty-ver-etag"), VersionId: &emptyVersionId, ETag: utils.GetStringPtr("*")},
			{Key: utils.GetStringPtr("invalid-ver"), VersionId: utils.GetStringPtr("invalid-id")},
			{Key: utils.GetStringPtr("ok")},
		},
	})
	assert.NoError(t, err)
	noSuchVersionCode, noSuchVersionMessage := "NoSuchVersion", "The specified version does not exist."

	legalHoldOn, legalHoldOff := true, false
	lockedObjectCode := "AccessDenied"
	lockedObjectMessage := "Access Denied because object protected by object lock."

	tests := []struct {
		name          string
		input         testInput
		output        testOutput
		configureMock func(be *BackendMock)
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: accessDeniedLocals,
				body:   validBody,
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
			name: "invalid request body",
			input: testInput{
				locals: defaultLocals,
				body:   []byte("invalid_body"),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrInvalidRequest),
			},
		},
		{
			name: "invalid last modified time",
			input: testInput{
				locals: defaultLocals,
				body: []byte(`<Delete><Object><Key>obj</Key>` +
					`<LastModifiedTime>2026-10-07T05:00:00Z</LastModifiedTime></Object></Delete>`),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidDateAttributeErr("2026-10-07T05:00:00Z"),
			},
		},
		{
			name: "empty last modified time",
			input: testInput{
				locals: defaultLocals,
				body: []byte(`<Delete><Object><Key>obj</Key>` +
					`<LastModifiedTime></LastModifiedTime></Object></Delete>`),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrMalformedXML),
			},
		},
		{
			name: "check object access returns error",
			input: testInput{
				locals:       defaultLocals,
				body:         validBody,
				extraMockErr: s3err.GetAPIError(s3err.ErrObjectLocked),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrObjectLocked),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				locals:       defaultLocals,
				beRes:        s3response.DeleteResult{},
				beErr:        s3err.GetAPIError(s3err.ErrNoSuchBucket),
				body:         validBody,
				extraMockErr: s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound),
			},
			output: testOutput{
				response: &Response{
					Data: s3response.DeleteResult{},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
						EventName:   s3event.EventObjectRemovedDeleteObjects,
						ObjectCount: 1,
					},
				},
				err: s3err.GetAPIError(s3err.ErrNoSuchBucket),
			},
		},
		{
			name: "successful response",
			input: testInput{
				locals:       defaultLocals,
				body:         validBody,
				beRes:        validRes,
				extraMockErr: s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound),
			},
			output: testOutput{
				response: &Response{
					Data: validRes,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
						EventName:   s3event.EventObjectRemovedDeleteObjects,
						ObjectCount: 1,
					},
				},
			},
		},
		{
			name: "last modified time as an HTTP date",
			input: testInput{
				locals:       defaultLocals,
				body:         httpDateBody,
				extraMockErr: s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound),
			},
			configureMock: func(be *BackendMock) {
				be.DeleteObjectsFunc = func(_ context.Context, input *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					objs := input.Delete.Objects
					if len(objs) != 1 || objs[0].LastModifiedTime == nil || !objs[0].LastModifiedTime.Equal(httpDateLMT) {
						return s3response.DeleteResult{}, s3err.GetAPIError(s3err.ErrInternalError)
					}
					return validRes, nil
				}
			},
			output: testOutput{
				response: &Response{
					Data: validRes,
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
						EventName:   s3event.EventObjectRemovedDeleteObjects,
						ObjectCount: 1,
					},
				},
			},
		},
		{
			name: "quiet mode reports only the objects not deleted",
			input: testInput{
				locals:       defaultLocals,
				body:         quietBody,
				beRes:        quietBackendRes,
				extraMockErr: s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound),
			},
			output: testOutput{
				response: &Response{
					Data: s3response.DeleteResult{
						Error: []types.Error{
							{Key: utils.GetStringPtr("failed"), Code: &failedCode, Message: &failedMessage},
						},
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
						EventName:   s3event.EventObjectRemovedDeleteObjects,
						ObjectCount: 2,
					},
				},
			},
		},
		{
			name: "empty delete list",
			input: testInput{
				locals:       defaultLocals,
				body:         emptyBody,
				extraMockErr: s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrMalformedXML),
			},
			configureMock: func(be *BackendMock) {
				be.DeleteObjectsFunc = func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					t.Error("backend DeleteObjects called for an empty delete list")
					return s3response.DeleteResult{}, nil
				}
			},
		},
		{
			name: "exactly at the 1000 key limit",
			input: testInput{
				locals:       defaultLocals,
				body:         atLimitBody,
				extraMockErr: s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound),
			},
			output: testOutput{
				response: &Response{
					Data: s3response.DeleteResult{},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
						EventName:   s3event.EventObjectRemovedDeleteObjects,
						ObjectCount: 1000,
					},
				},
			},
			configureMock: func(be *BackendMock) {
				be.DeleteObjectsFunc = func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					assert.Len(t, deleteObjectsInput.Delete.Objects, 1000)
					return s3response.DeleteResult{}, nil
				}
			},
		},
		{
			name: "over the 1000 key limit",
			input: testInput{
				locals:       defaultLocals,
				body:         overLimitBody,
				extraMockErr: s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrMalformedXML),
			},
			configureMock: func(be *BackendMock) {
				be.DeleteObjectsFunc = func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					t.Error("backend DeleteObjects called for an over-limit request")
					return s3response.DeleteResult{}, nil
				}
			},
		},
		{
			name: "object key escaping the bucket",
			input: testInput{
				locals: defaultLocals,
				body:   invalidKeyBody,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrBadRequest),
			},
			configureMock: func(be *BackendMock) {
				// a backend storing objects as files
				be.StoresKeysVerbatimFunc = func() bool { return false }
				be.DeleteObjectsFunc = func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					t.Error("backend DeleteObjects called for a request with an invalid key")
					return s3response.DeleteResult{}, nil
				}
			},
		},
		{
			name: "object key with repeated slashes",
			input: testInput{
				locals: defaultLocals,
				body:   emptySegmentKeyBody,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrBadRequest),
			},
			configureMock: func(be *BackendMock) {
				// a backend storing objects as files
				be.StoresKeysVerbatimFunc = func() bool { return false }
				be.DeleteObjectsFunc = func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					t.Error("backend DeleteObjects called for a request with an invalid key")
					return s3response.DeleteResult{}, nil
				}
			},
		},
		{
			name: "missing object key",
			input: testInput{
				locals: defaultLocals,
				body:   missingKeyBody,
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrBadRequest),
			},
			configureMock: func(be *BackendMock) {
				be.DeleteObjectsFunc = func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					t.Error("backend DeleteObjects called for a request with a missing key")
					return s3response.DeleteResult{}, nil
				}
			},
		},
		{
			name: "partial success: one object locked, one succeeds",
			input: testInput{
				locals: defaultLocals,
				body:   partialSuccessBody,
			},
			output: testOutput{
				response: &Response{
					Data: s3response.DeleteResult{
						Deleted: []types.DeletedObject{
							{Key: utils.GetStringPtr("ok")},
						},
						Error: []types.Error{
							{Key: utils.GetStringPtr("locked"), Code: &lockedObjectCode, Message: &lockedObjectMessage},
						},
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
						EventName:   s3event.EventObjectRemovedDeleteObjects,
						ObjectCount: 2,
					},
				},
			},
			configureMock: func(be *BackendMock) {
				be.GetObjectLockConfigurationFunc = func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return lockConfig, nil
				}
				be.GetBucketVersioningFunc = func(contextMoqParam context.Context, bucket string) (s3response.GetBucketVersioningOutput, error) {
					return s3response.GetBucketVersioningOutput{}, nil
				}
				be.GetObjectRetentionFunc = func(contextMoqParam context.Context, bucket, object, versionId string) ([]byte, error) {
					return []byte("{}"), nil
				}
				be.GetObjectLegalHoldFunc = func(contextMoqParam context.Context, bucket, object, versionId string) (*bool, error) {
					if object == "locked" {
						return &legalHoldOn, nil
					}
					return &legalHoldOff, nil
				}
				be.DeleteObjectsFunc = func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					// Only the object that cleared the lock check should
					// ever reach the backend.
					assert.Len(t, deleteObjectsInput.Delete.Objects, 1)
					assert.Equal(t, "ok", *deleteObjectsInput.Delete.Objects[0].Key)
					return s3response.DeleteResult{
						Deleted: []types.DeletedObject{{Key: utils.GetStringPtr("ok")}},
					}, nil
				}
			},
		},
		{
			name: "ETag conditions validated ahead of authorization",
			input: testInput{
				locals: defaultLocals,
				body:   etagConditionBody,
			},
			output: testOutput{
				response: &Response{
					Data: s3response.DeleteResult{
						Deleted: []types.DeletedObject{
							{Key: utils.GetStringPtr("ok")},
						},
						Error: []types.Error{
							{Key: utils.GetStringPtr("empty"), Code: &emptyETagCode, Message: &emptyETagMessage},
							{Key: utils.GetStringPtr("versioned"), VersionId: utils.GetStringPtr("v1"), Code: &versionedETagCode, Message: &versionedETagMessage},
						},
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
						EventName:   s3event.EventObjectRemovedDeleteObjects,
						ObjectCount: 3,
					},
				},
			},
			configureMock: func(be *BackendMock) {
				// every object but "ok" is locked, which the ETag
				// errors take precedence over
				be.GetObjectLockConfigurationFunc = func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return lockConfig, nil
				}
				be.GetBucketVersioningFunc = func(contextMoqParam context.Context, bucket string) (s3response.GetBucketVersioningOutput, error) {
					return s3response.GetBucketVersioningOutput{}, nil
				}
				be.GetObjectRetentionFunc = func(contextMoqParam context.Context, bucket, object, versionId string) ([]byte, error) {
					return []byte("{}"), nil
				}
				be.GetObjectLegalHoldFunc = func(contextMoqParam context.Context, bucket, object, versionId string) (*bool, error) {
					if object == "ok" {
						return &legalHoldOff, nil
					}
					return &legalHoldOn, nil
				}
				be.DeleteObjectsFunc = func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					assert.Len(t, deleteObjectsInput.Delete.Objects, 1)
					assert.Equal(t, "ok", *deleteObjectsInput.Delete.Objects[0].Key)
					assert.Equal(t, "etag", *deleteObjectsInput.Delete.Objects[0].ETag)
					return s3response.DeleteResult{
						Deleted: []types.DeletedObject{{Key: utils.GetStringPtr("ok")}},
					}, nil
				}
			},
		},
		{
			name: "empty and invalid versionId return per-object errors without failing batch",
			input: testInput{
				locals: defaultLocals,
				body:   emptyVersionIdBody,
			},
			output: testOutput{
				response: &Response{
					Data: s3response.DeleteResult{
						Deleted: []types.DeletedObject{
							{Key: utils.GetStringPtr("ok")},
						},
						Error: []types.Error{
							{Key: utils.GetStringPtr("empty-ver"), VersionId: &emptyVersionId, Code: &noSuchVersionCode, Message: &noSuchVersionMessage},
							{Key: utils.GetStringPtr("empty-ver-empty-etag"), VersionId: &emptyVersionId, Code: &emptyETagCode, Message: &emptyETagMessage},
							{Key: utils.GetStringPtr("empty-ver-etag"), VersionId: &emptyVersionId, Code: &versionedETagCode, Message: &versionedETagMessage},
							{Key: utils.GetStringPtr("invalid-ver"), VersionId: utils.GetStringPtr("invalid-id"), Code: &noSuchVersionCode, Message: &noSuchVersionMessage},
						},
					},
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
						EventName:   s3event.EventObjectRemovedDeleteObjects,
						ObjectCount: 5,
					},
				},
			},
			configureMock: func(be *BackendMock) {
				be.GetObjectLockConfigurationFunc = func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return lockConfig, nil
				}
				be.GetBucketVersioningFunc = func(contextMoqParam context.Context, bucket string) (s3response.GetBucketVersioningOutput, error) {
					return s3response.GetBucketVersioningOutput{}, nil
				}
				be.GetObjectRetentionFunc = func(contextMoqParam context.Context, bucket, object, versionId string) ([]byte, error) {
					if versionId == "invalid-id" {
						return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
					}
					return []byte("{}"), nil
				}
				be.GetObjectLegalHoldFunc = func(contextMoqParam context.Context, bucket, object, versionId string) (*bool, error) {
					if object == "ok" {
						return &legalHoldOff, nil
					}
					return &legalHoldOn, nil
				}
				be.DeleteObjectsFunc = func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					assert.Len(t, deleteObjectsInput.Delete.Objects, 1)
					assert.Equal(t, "ok", *deleteObjectsInput.Delete.Objects[0].Key)
					return s3response.DeleteResult{
						Deleted: []types.DeletedObject{{Key: utils.GetStringPtr("ok")}},
					}, nil
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				DeleteObjectsFunc: func(contextMoqParam context.Context, deleteObjectsInput *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
					return tt.input.beRes.(s3response.DeleteResult), tt.input.beErr
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
				GetObjectLockConfigurationFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, tt.input.extraMockErr
				},
			}
			if tt.configureMock != nil {
				tt.configureMock(be)
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.DeleteObjects,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
					body:   tt.input.body,
				})
		})
	}
}

// mockMpFileReader wraps an io.Reader and satisfies utils.MpFileReader.
// It tracks the number of bytes delivered to callers so that Length returns
// the same value that finalFileReader.Length would return after a real upload.
type mockMpFileReader struct {
	r         io.Reader
	bytesRead int64
	// size is the size of the file if its end is in the bytes the reader
	// holds, as for a small file in the parser's buffer, and negative if the
	// file goes on past them.
	size int64
}

func (m *mockMpFileReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	m.bytesRead += int64(n)
	return n, err
}

func (m *mockMpFileReader) Length() int64 { return m.bytesRead }

func (m *mockMpFileReader) BufferedSize() (int64, bool) { return m.size, m.size >= 0 }

func newMockFileReader(content string) *mockMpFileReader {
	return &mockMpFileReader{r: strings.NewReader(content), size: int64(len(content))}
}

func TestS3ApiController_POSTObject(t *testing.T) {
	encodePOSTPolicyForControllerTest := func(t *testing.T, expiration time.Time, conditions []any) string {
		t.Helper()

		policy := map[string]any{
			"expiration": expiration.UTC().Format(time.RFC3339),
			"conditions": conditions,
		}

		b, err := json.Marshal(policy)
		assert.NoError(t, err)

		return base64.StdEncoding.EncodeToString(b)
	}
	postObjectLocalsForTest := func(parsed middlewares.PostObjectResult) map[utils.ContextKey]any {
		return map[utils.ContextKey]any{
			utils.ContextKeyIsRoot: true,
			utils.ContextKeyParsedAcl: auth.ACL{
				Owner: "root",
			},
			utils.ContextKeyAccount: auth.Account{
				Access: "root",
				Role:   auth.RoleAdmin,
			},
			utils.ContextKeyRegion:           "us-east-1",
			utils.ContextKeyObjectPostResult: parsed,
		}
	}
	marshalObjectTaggingForControllerTest := func(t *testing.T, tags []s3response.Tag) string {
		t.Helper()

		data, err := xml.Marshal(s3response.Tagging{
			TagSet: s3response.TagSet{
				Tags: tags,
			},
		})
		assert.NoError(t, err)

		return string(data)
	}

	validTaggingXML := marshalObjectTaggingForControllerTest(t, []s3response.Tag{
		{Key: "project", Value: "alpha team"},
	})
	baseFields := map[string]string{
		"key":             "uploads/photo.jpg",
		"file":            "ignored",
		"x-amz-signature": "ignored",
	}
	basePolicy := encodePOSTPolicyForControllerTest(t, time.Now().Add(15*time.Minute), []any{
		map[string]string{"bucket": "bucket"},
		[]any{"starts-with", "$key", "uploads/"},
	})
	baseFields["policy"] = basePolicy

	location := "http://example.com/bucket/uploads%2Fphoto.jpg"

	tests := []struct {
		name   string
		input  testInput
		output testOutput
	}{
		{
			name: "verify access fails",
			input: testInput{
				locals: map[utils.ContextKey]any{
					utils.ContextKeyIsRoot: false,
					utils.ContextKeyParsedAcl: auth.ACL{
						Owner: "user",
					},
					utils.ContextKeyAccount: auth.Account{
						Access: "user",
						Role:   auth.RoleUser,
					},
					utils.ContextKeyRegion: "us-east-1",
					utils.ContextKeyObjectPostResult: middlewares.PostObjectResult{
						Fields:       baseFields,
						FileRdr:      newMockFileReader("payload"),
						ProposedSize: int64(len("payload")),
					},
				},
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "user",
					},
				},
				err: s3err.GetAPIError(s3err.ErrAccessDenied),
			},
		},
		{
			name: "invalid policy",
			input: testInput{
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields: map[string]string{
						"key":             "uploads/photo.jpg",
						"policy":          "%%%not-base64%%%",
						"file":            "ignored",
						"x-amz-signature": "ignored",
					},
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.InvalidPolicyDocument.InvalidBase64Encoding(),
			},
		},
		{
			name: "policy evaluation fails on extra field",
			input: testInput{
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields: map[string]string{
						"key":             "uploads/photo.jpg",
						"policy":          basePolicy,
						"file":            "ignored",
						"x-amz-signature": "ignored",
						"unexpected":      "value",
					},
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.InvalidPolicyDocument.ExtraInputField("unexpected"),
			},
		},
		{
			name: "invalid tagging xml",
			input: testInput{
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields: map[string]string{
						"key": "uploads/photo.jpg",
						"policy": encodePOSTPolicyForControllerTest(t, time.Now().Add(15*time.Minute), []any{
							map[string]string{"bucket": "bucket"},
							[]any{"starts-with", "$key", "uploads/"},
							[]any{"eq", "$tagging", "invalid-xml"},
						}),
						"file":            "ignored",
						"x-amz-signature": "ignored",
						"tagging":         "invalid-xml",
					},
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrMalformedXML),
			},
		},
		{
			name: "invalid checksum fields",
			input: testInput{
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields: map[string]string{
						"key": "uploads/photo.jpg",
						"policy": encodePOSTPolicyForControllerTest(t, time.Now().Add(15*time.Minute), []any{
							map[string]string{"bucket": "bucket"},
							[]any{"starts-with", "$key", "uploads/"},
							[]any{"eq", "$x-amz-checksum-crc32", "invalid_base64_string"},
						}),
						"file":                 "ignored",
						"x-amz-signature":      "ignored",
						"x-amz-checksum-crc32": "invalid_base64_string",
					},
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetInvalidChecksumHeaderErr("x-amz-checksum-crc32"),
			},
		},
		{
			name: "metadata too large",
			input: testInput{
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields: map[string]string{
						"key": "uploads/photo.jpg",
						"policy": encodePOSTPolicyForControllerTest(t, time.Now().Add(15*time.Minute), []any{
							map[string]string{"bucket": "bucket"},
							[]any{"starts-with", "$key", "uploads/"},
							[]any{"starts-with", "$x-amz-meta-big", ""},
						}),
						"file":            "ignored",
						"x-amz-signature": "ignored",
						"x-amz-meta-big":  strings.Repeat("a", 2050),
					},
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetMetadataTooLargeErr(2053, 2048),
			},
		},
		{
			name: "overwriting a locked object",
			input: testInput{
				// object lock enabled on the bucket; the mock reports a
				// legal hold on every object
				extraMockResp: []byte(`{"Enabled":true}`),
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields:       baseFields,
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.GetAPIError(s3err.ErrObjectLocked),
			},
		},
		{
			name: "backend returns error",
			input: testInput{
				beErr: s3err.GetAPIError(s3err.ErrNoSuchBucket),
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields:       baseFields,
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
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
			name: "successful redirect response",
			input: testInput{
				beRes: s3response.PutObjectOutput{
					ETag:      "etag-123",
					VersionID: "vid-123",
				},
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields: map[string]string{
						"key": "uploads/photo.jpg",
						"policy": encodePOSTPolicyForControllerTest(t, time.Now().Add(15*time.Minute), []any{
							map[string]string{"bucket": "bucket"},
							[]any{"starts-with", "$key", "uploads/"},
							[]any{"eq", "$success_action_redirect", "https://client.example/upload-complete"},
						}),
						"file":                    "ignored",
						"x-amz-signature":         "ignored",
						"success_action_redirect": "https://client.example/upload-complete",
					},
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"Location": utils.GetStringPtr("https://client.example/upload-complete?bucket=bucket&etag=etag-123&key=uploads%2Fphoto.jpg"),
					},
					MetaOpts: &MetaOptions{
						BucketOwner:   "root",
						ContentLength: int64(len("payload")),
						ObjectETag:    utils.GetStringPtr("etag-123"),
						ObjectSize:    int64(len("payload")),
						EventName:     s3event.EventObjectCreatedPost,
						Status:        303,
					},
				},
			},
		},
		{
			name: "successful created response",
			input: testInput{
				beRes: s3response.PutObjectOutput{
					ETag:          "etag-123",
					VersionID:     "vid-123",
					ChecksumCRC32: utils.GetStringPtr("crc32-out"),
					ChecksumType:  types.ChecksumTypeComposite,
				},
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields: map[string]string{
						"key": "uploads/photo.jpg",
						"policy": encodePOSTPolicyForControllerTest(t, time.Now().Add(15*time.Minute), []any{
							map[string]string{"bucket": "bucket"},
							[]any{"starts-with", "$key", "uploads/"},
							[]any{"eq", "$success_action_status", "201"},
							[]any{"eq", "$tagging", validTaggingXML},
							[]any{"eq", "$x-amz-meta-owner", "alice"},
							[]any{"eq", "$x-amz-checksum-crc32", "ww2FVQ=="},
							[]any{"eq", "$cache-control", "max-age=60"},
							[]any{"eq", "$content-type", "image/jpeg"},
							[]any{"eq", "$content-disposition", "inline"},
							[]any{"eq", "$content-encoding", "gzip"},
							[]any{"eq", "$content-language", "en-US"},
							[]any{"eq", "$expires", "Fri, 21 Mar 2026 00:00:00 GMT"},
							[]any{"eq", "$x-amz-storage-class", string(types.StorageClassGlacier)},
						}),
						"file":                  "ignored",
						"x-amz-signature":       "ignored",
						"success_action_status": "201",
						"tagging":               validTaggingXML,
						"x-amz-meta-owner":      "alice",
						"x-amz-checksum-crc32":  "ww2FVQ==",
						"cache-control":         "max-age=60",
						"content-type":          "image/jpeg",
						"content-disposition":   "inline",
						"content-encoding":      "gzip",
						"content-language":      "en-US",
						"expires":               "Fri, 21 Mar 2026 00:00:00 GMT",
						"x-amz-storage-class":   string(types.StorageClassGlacier),
					},
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"Etag":                     utils.GetStringPtr("etag-123"),
						"Location":                 &location,
						"x-amz-checksum-crc32":     utils.GetStringPtr("crc32-out"),
						"x-amz-checksum-crc32c":    utils.GetStringPtr(""),
						"x-amz-checksum-crc64nvme": utils.GetStringPtr(""),
						"x-amz-checksum-sha1":      utils.GetStringPtr(""),
						"x-amz-checksum-sha256":    utils.GetStringPtr(""),
						"x-amz-checksum-sha512":    utils.GetStringPtr(""),
						"x-amz-checksum-md5":       utils.GetStringPtr(""),
						"x-amz-checksum-xxhash64":  utils.GetStringPtr(""),
						"x-amz-checksum-xxhash3":   utils.GetStringPtr(""),
						"x-amz-checksum-xxhash128": utils.GetStringPtr(""),
						"x-amz-checksum-type":      utils.GetStringPtr(string(types.ChecksumTypeComposite)),
						"x-amz-version-id":         utils.GetStringPtr("vid-123"),
					},
					Data: &s3response.PostResponse{
						Bucket:   "bucket",
						Key:      "uploads/photo.jpg",
						ETag:     "etag-123",
						Location: location,
					},
					MetaOpts: &MetaOptions{
						BucketOwner:   "root",
						ContentLength: int64(len("payload")),
						ObjectETag:    utils.GetStringPtr("etag-123"),
						ObjectSize:    int64(len("payload")),
						EventName:     s3event.EventObjectCreatedPost,
						Status:        http.StatusCreated,
					},
				},
			},
		},
		{
			name: "default content type when field is omitted",
			input: testInput{
				beRes: s3response.PutObjectOutput{
					ETag: "etag-123",
				},
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields:       baseFields,
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					Headers: map[string]*string{
						"Etag":                     utils.GetStringPtr("etag-123"),
						"Location":                 &location,
						"x-amz-checksum-crc32":     nil,
						"x-amz-checksum-crc32c":    nil,
						"x-amz-checksum-crc64nvme": nil,
						"x-amz-checksum-sha1":      nil,
						"x-amz-checksum-sha256":    nil,
						"x-amz-checksum-sha512":    nil,
						"x-amz-checksum-md5":       nil,
						"x-amz-checksum-xxhash64":  nil,
						"x-amz-checksum-xxhash3":   nil,
						"x-amz-checksum-xxhash128": nil,
						"x-amz-checksum-type":      nil,
						"x-amz-version-id":         nil,
					},
					MetaOpts: &MetaOptions{
						BucketOwner:   "root",
						ContentLength: int64(len("payload")),
						ObjectETag:    utils.GetStringPtr("etag-123"),
						ObjectSize:    int64(len("payload")),
						EventName:     s3event.EventObjectCreatedPost,
						Status:        http.StatusNoContent,
					},
				},
			},
		},
		{
			name: "anonymous upload with policy is evaluated",
			input: testInput{
				locals: postObjectLocalsForTest(middlewares.PostObjectResult{
					Fields: map[string]string{
						"key": "uploads/anon.bin",
						"policy": encodePOSTPolicyForControllerTest(t, time.Now().Add(15*time.Minute), []any{
							map[string]string{"bucket": "bucket"},
							// key condition intentionally omitted -> ExtraInputField for "key"
						}),
						"file": "ignored",
					},
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				}),
			},
			output: testOutput{
				response: &Response{
					MetaOpts: &MetaOptions{
						BucketOwner: "root",
					},
				},
				err: s3err.InvalidPolicyDocument.ExtraInputField("key"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &BackendMock{
				PutObjectFunc: func(contextMoqParam context.Context, putObjectInput s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
					if tt.input.beErr != nil {
						return s3response.PutObjectOutput{}, tt.input.beErr
					}

					// Drain the body as a real backend would, so that FileRdr.Length()
					// reflects the actual bytes written after PutObject returns.
					body, err := io.ReadAll(putObjectInput.Body)
					assert.NoError(t, err)

					if tt.name == "anonymous upload succeeds without policy" {
						assert.Equal(t, "uploads/anon.bin", *putObjectInput.Key)
						assert.Equal(t, "anon-payload", string(body))
					}

					if tt.name == "default content type when field is omitted" {
						assert.Equal(t, defaultContentType, *putObjectInput.ContentType)
					}

					if tt.name == "successful created response" {
						assert.Equal(t, "bucket", *putObjectInput.Bucket)
						assert.Equal(t, "uploads/photo.jpg", *putObjectInput.Key)
						assert.Equal(t, "image/jpeg", *putObjectInput.ContentType)
						assert.Equal(t, "gzip", *putObjectInput.ContentEncoding)
						assert.Equal(t, "inline", *putObjectInput.ContentDisposition)
						assert.Equal(t, "en-US", *putObjectInput.ContentLanguage)
						assert.Equal(t, "max-age=60", *putObjectInput.CacheControl)
						assert.Equal(t, "Fri, 21 Mar 2026 00:00:00 GMT", *putObjectInput.Expires)
						assert.Equal(t, types.StorageClassGlacier, putObjectInput.StorageClass)
						assert.Equal(t, int64(len("payload")), *putObjectInput.ContentLength)
						assert.Equal(t, "project=alpha+team", *putObjectInput.Tagging)
						assert.Equal(t, map[string]string{"owner": "alice"}, putObjectInput.Metadata)
						assert.Equal(t, utils.GetStringPtr("ww2FVQ=="), putObjectInput.ChecksumCRC32)
						assert.Equal(t, "payload", string(body))
					}

					return tt.input.beRes.(s3response.PutObjectOutput), nil
				},
				GetBucketPolicyFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
				GetBucketVersioningFunc: func(contextMoqParam context.Context, bucket string) (s3response.GetBucketVersioningOutput, error) {
					return s3response.GetBucketVersioningOutput{}, s3err.GetAPIError(s3err.ErrNotImplemented)
				},
				GetObjectLockConfigurationFunc: func(contextMoqParam context.Context, bucket string) ([]byte, error) {
					if tt.input.extraMockResp != nil {
						return tt.input.extraMockResp.([]byte), nil
					}
					return nil, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)
				},
				GetObjectRetentionFunc: func(contextMoqParam context.Context, bucket, object, versionId string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrNoSuchObjectLockConfiguration)
				},
				GetObjectLegalHoldFunc: func(contextMoqParam context.Context, bucket, object, versionId string) (*bool, error) {
					legalHold := true
					return &legalHold, nil
				},
			}

			ctrl := S3ApiController{
				be: be,
			}

			testController(
				t,
				ctrl.POSTObject,
				tt.output.response,
				tt.output.err,
				ctxInputs{
					locals: tt.input.locals,
				},
			)
		})
	}
}

// TestS3ApiController_POSTObject_FileSize covers the size of the file: the
// backend gets the size the request proposes as its length, and not more than
// one byte over the max of the policy's content-length-range. The file is
// checked against that range as the backend reads it.
func TestS3ApiController_POSTObject_FileSize(t *testing.T) {
	const redirect = "https://client.example/upload-complete"

	redirected := &Response{
		Headers: map[string]*string{
			"Location": utils.GetStringPtr(redirect + "?bucket=bucket&etag=etag-123&key=uploads%2Fphoto.jpg"),
		},
		MetaOpts: &MetaOptions{
			BucketOwner:   "root",
			ContentLength: int64(len("payload")),
			ObjectETag:    utils.GetStringPtr("etag-123"),
			ObjectSize:    int64(len("payload")),
			EventName:     s3event.EventObjectCreatedPost,
			Status:        http.StatusSeeOther,
		},
	}
	failed := &Response{
		MetaOpts: &MetaOptions{
			BucketOwner: "root",
		},
	}

	// fields are the form fields of an upload with a policy that has the
	// conditions
	fields := func(conditions ...any) map[string]string {
		b, err := json.Marshal(map[string]any{
			"expiration": time.Now().Add(15 * time.Minute).UTC().Format(time.RFC3339),
			"conditions": append([]any{
				map[string]string{"bucket": "bucket"},
				[]any{"starts-with", "$key", "uploads/"},
				[]any{"eq", "$success_action_redirect", redirect},
			}, conditions...),
		})
		assert.NoError(t, err)

		return map[string]string{
			"key":                     "uploads/photo.jpg",
			"file":                    "ignored",
			"x-amz-signature":         "ignored",
			"success_action_redirect": redirect,
			"policy":                  base64.StdEncoding.EncodeToString(b),
		}
	}
	sizeRange := func(lo, hi int) []any {
		return []any{[]any{"content-length-range", lo, hi}}
	}

	type putFunc func(s3response.PutObjectInput) (s3response.PutObjectOutput, error)

	// readsFile is a backend that reads the file to its end, like posix, and
	// gives the error of the read as it is
	readsFile := func(in s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
		if _, err := io.ReadAll(in.Body); err != nil {
			return s3response.PutObjectOutput{}, err
		}

		return s3response.PutObjectOutput{ETag: "etag-123"}, nil
	}
	// sendsLength is a backend that reads the length it is given and no more,
	// and stores the file when it has them, as the S3 proxy does: it sends
	// the length as the Content-Length of a request, which the upstream
	// stores when its body is complete. It does not read the file at all for
	// a length of 0. It fails on a file shorter than the length.
	sendsLength := func(in s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
		if _, err := io.CopyN(io.Discard, in.Body, *in.ContentLength); err != nil {
			return s3response.PutObjectOutput{}, fmt.Errorf("put object: %w", err)
		}

		return s3response.PutObjectOutput{ETag: "etag-123"}, nil
	}
	// wrapsReadErr is one that wraps the error of the read, like the S3 proxy
	// and Azure backends
	wrapsReadErr := func(in s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
		out, err := readsFile(in)
		if err != nil {
			return out, fmt.Errorf("put object: %w", err)
		}

		return out, nil
	}
	// failsAfterFile is one that reads the file to its end and fails with err
	failsAfterFile := func(err error) putFunc {
		return func(in s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
			_, _ = io.ReadAll(in.Body)

			return s3response.PutObjectOutput{}, err
		}
	}
	// the file is longer than what the test's reads get from it
	longFile := func() *mockMpFileReader {
		return &mockMpFileReader{r: io.MultiReader(
			strings.NewReader("payload"),
			strings.NewReader(strings.Repeat("x", 4<<10)),
		), size: -1}
	}

	s3ProxyErr := fmt.Errorf("put object: http: ContentLength=%d with Body length %d", 200, len("payload"))
	internalErr := errors.New("write object data: input/output error")

	tests := []struct {
		name         string
		fields       map[string]string
		file         *mockMpFileReader
		proposedSize int64
		put          putFunc
		// wantLength is the length the backend gets, if it is reached
		wantLength int64
		wantRes    *Response
		wantErr    error
	}{
		{
			name:         "file in the range",
			fields:       fields(sizeRange(1, 7)...),
			file:         newMockFileReader("payload"),
			proposedSize: int64(len("payload")),
			put:          readsFile,
			wantLength:   int64(len("payload")),
			wantRes:      redirected,
		},
		{
			name:         "no content-length-range",
			fields:       fields(),
			file:         newMockFileReader("payload"),
			proposedSize: int64(len("payload")),
			put:          readsFile,
			wantLength:   int64(len("payload")),
			wantRes:      redirected,
		},
		{
			// a request can claim any size, and a backend can reserve what it
			// is given: it gets no more than one byte over what S3 takes in
			// one upload
			name:         "no content-length-range, a request that proposes over 5 GiB",
			fields:       fields(),
			file:         newMockFileReader("payload"),
			proposedSize: 6 << 30,
			put:          readsFile,
			wantLength:   5<<30 + 1,
			wantRes:      redirected,
		},
		{
			// the form has a field or an epilogue after the file: the file is
			// shorter than the request proposes, and in the range. The backend
			// gets one byte over the max, which the file cannot pass.
			name:         "file shorter than the request proposes",
			fields:       fields(sizeRange(7, 7)...),
			file:         newMockFileReader("payload"),
			proposedSize: 200,
			put:          readsFile,
			wantLength:   8,
			wantRes:      redirected,
		},
		{
			name:         "file over the max",
			fields:       fields(sizeRange(1, 5)...),
			file:         newMockFileReader("payload"),
			proposedSize: int64(len("payload")),
			put:          readsFile,
			wantLength:   6,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooLargeErr(int64(len("payload")), 5),
		},
		{
			name:         "file over the max, with the error wrapped by the backend",
			fields:       fields(sizeRange(1, 5)...),
			file:         newMockFileReader("payload"),
			proposedSize: int64(len("payload")),
			put:          wrapsReadErr,
			wantLength:   6,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooLargeErr(int64(len("payload")), 5),
		},
		{
			// the size reported is the file's, not the form's
			name:         "file over the max, with a field after it",
			fields:       fields(sizeRange(1, 5)...),
			file:         newMockFileReader("payload"),
			proposedSize: 200,
			put:          readsFile,
			wantLength:   6,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooLargeErr(int64(len("payload")), 5),
		},
		{
			// the file is refused as soon as it passes the max, without
			// reading the rest of it, so the size reported is the request's.
			// The backend gets one byte over the max, not the size the request
			// claims.
			name:         "file far over the max",
			fields:       fields(sizeRange(1, 5)...),
			file:         longFile(),
			proposedSize: 1 << 30,
			put:          readsFile,
			wantLength:   6,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooLargeErr(1<<30, 5),
		},
		{
			// a backend takes a length of 0 for an empty file and does not
			// read the file it has: it gets 1, one over the max, and the
			// reader refuses the file
			name:         "file over a max of zero",
			fields:       fields(sizeRange(0, 0)...),
			file:         newMockFileReader("payload"),
			proposedSize: int64(len("payload")),
			put:          readsFile,
			wantLength:   1,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooLargeErr(int64(len("payload")), 0),
		},
		{
			// the backend does not read an empty file and would store it: the
			// controller reads it, so that the reader refuses it
			name:         "empty file under the min, with a backend that does not read it",
			fields:       fields(sizeRange(1, 100)...),
			file:         newMockFileReader(""),
			proposedSize: 0,
			put:          sendsLength,
			wantLength:   0,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooSmallErr(0, 1),
		},
		{
			name:         "empty file in the range, with a backend that does not read it",
			fields:       fields(sizeRange(0, 100)...),
			file:         newMockFileReader(""),
			proposedSize: 0,
			put:          sendsLength,
			wantLength:   0,
			wantRes: &Response{
				Headers: redirected.Headers,
				MetaOpts: &MetaOptions{
					BucketOwner:   "root",
					ContentLength: 0,
					ObjectETag:    utils.GetStringPtr("etag-123"),
					ObjectSize:    0,
					EventName:     s3event.EventObjectCreatedPost,
					Status:        http.StatusSeeOther,
				},
			},
		},
		{
			name:         "file as long as the min, with a backend that stores the length it is given",
			fields:       fields(sizeRange(7, 100)...),
			file:         newMockFileReader("payload"),
			proposedSize: int64(len("payload")),
			put:          sendsLength,
			wantLength:   int64(len("payload")),
			wantRes:      redirected,
		},
		{
			// the request proposes less than the file has, as for a body
			// without the final CRLF, and the file is in the range: the file is
			// read to refuse it, so the backend cannot get it
			name:         "file in the range, with a proposal under the min",
			fields:       fields(sizeRange(6, 100)...),
			file:         newMockFileReader("payload"),
			proposedSize: 5,
			put:          readsFile,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			// the request proposes less than the file has, as for a body that
			// ends with "--boundary" and no closing "--". A backend that sends
			// the length it is given has sent a complete request once it has
			// read it, and the upstream stores the file cut short: the reader
			// fails before it gives the last byte of the length.
			name:         "file longer than the request proposes, with a backend that stops at the length",
			fields:       fields(sizeRange(0, 100)...),
			file:         newMockFileReader("payload"),
			proposedSize: 5,
			put:          sendsLength,
			wantLength:   5,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			name:         "file longer than the request proposes, with a backend that reads the file to its end",
			fields:       fields(sizeRange(0, 100)...),
			file:         newMockFileReader("payload"),
			proposedSize: 5,
			put:          readsFile,
			wantLength:   5,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			name:         "file longer than the request proposes, with the error wrapped by the backend",
			fields:       fields(sizeRange(0, 100)...),
			file:         newMockFileReader("payload"),
			proposedSize: 5,
			put:          wrapsReadErr,
			wantLength:   5,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			// the file is over the max as well, which S3 reports
			name:         "file over the max, with a proposal as long as the max",
			fields:       fields(sizeRange(0, 5)...),
			file:         newMockFileReader("payload"),
			proposedSize: 5,
			put:          sendsLength,
			wantLength:   5,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooLargeErr(int64(len("payload")), 5),
		},
		{
			// a backend does not read a file it is given a length of 0 for: the
			// controller reads it, so that a file that is not empty never
			// reaches the backend as an empty one
			name:         "file with a proposal of 0, with a backend that does not read it",
			fields:       fields(sizeRange(0, 100)...),
			file:         newMockFileReader("payload"),
			proposedSize: 0,
			put:          sendsLength,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			name:         "file with a proposal of 0, with no size range",
			fields:       fields(),
			file:         newMockFileReader("payload"),
			proposedSize: 0,
			put:          sendsLength,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			// the file cannot be read to see that it is empty
			name:   "empty file with a proposal of 0, cut short",
			fields: fields(),
			file: &mockMpFileReader{r: &dataThenErrForTest{
				err: s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
			}, size: -1},
			proposedSize: 0,
			put:          sendsLength,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			// the backend gets as many bytes as the file has, and would store
			// them before the reader sees that the file ends under the min:
			// it does not get the file
			name:         "file under the min",
			fields:       fields(sizeRange(10, 100)...),
			file:         newMockFileReader("payload"),
			proposedSize: int64(len("payload")),
			put:          sendsLength,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooSmallErr(int64(len("payload")), 10),
		},
		{
			name:         "file under the min, with the error wrapped by the backend",
			fields:       fields(sizeRange(10, 100)...),
			file:         newMockFileReader("payload"),
			proposedSize: 200,
			put:          wrapsReadErr,
			wantLength:   101,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooSmallErr(int64(len("payload")), 10),
		},
		{
			// the file is under the min though the form is not
			name:         "file under the min, with a field after it",
			fields:       fields(sizeRange(10, 100)...),
			file:         newMockFileReader("payload"),
			proposedSize: 200,
			put:          readsFile,
			wantLength:   101,
			wantRes:      failed,
			wantErr:      s3err.GetEntityTooSmallErr(int64(len("payload")), 10),
		},
		{
			// the form ends before the boundary of the file: the error of the
			// file's reader is the one to report
			name:   "file cut short, with the error wrapped by the backend",
			fields: fields(),
			file: &mockMpFileReader{r: &dataThenErrForTest{
				data: "payl",
				err:  s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
			}, size: -1},
			proposedSize: int64(len("payload")),
			put:          wrapsReadErr,
			wantLength:   int64(len("payload")),
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			// a backend that fails on a body shorter than the length it is
			// given, like the S3 proxy
			name:         "backend fails on a file shorter than the request proposes",
			fields:       fields(),
			file:         newMockFileReader("payload"),
			proposedSize: 200,
			put:          failsAfterFile(s3ProxyErr),
			wantLength:   200,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			// the backend gets one byte over the max, so a file as long as the
			// max with a field after it is shorter than that length
			name:         "backend fails on a file at the max, with a field after it",
			fields:       fields(sizeRange(7, 7)...),
			file:         newMockFileReader("payload"),
			proposedSize: 200,
			put:          failsAfterFile(s3ProxyErr),
			wantLength:   8,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrMalformedPOSTRequest),
		},
		{
			name:         "backend S3 error on a file shorter than the request proposes",
			fields:       fields(),
			file:         newMockFileReader("payload"),
			proposedSize: 200,
			put:          failsAfterFile(s3err.GetAPIError(s3err.ErrNoSuchBucket)),
			wantLength:   200,
			wantRes:      failed,
			wantErr:      s3err.GetAPIError(s3err.ErrNoSuchBucket),
		},
		{
			name:         "backend fails on a file as long as the request proposes",
			fields:       fields(),
			file:         newMockFileReader("payload"),
			proposedSize: int64(len("payload")),
			put:          failsAfterFile(internalErr),
			wantLength:   int64(len("payload")),
			wantRes:      failed,
			wantErr:      internalErr,
		},
		{
			name:         "backend fails before the file ends",
			fields:       fields(),
			file:         longFile(),
			proposedSize: 200,
			put: func(s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
				return s3response.PutObjectOutput{}, internalErr
			},
			wantLength: 200,
			wantRes:    failed,
			wantErr:    internalErr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotLength int64
			var stored bool
			be := &BackendMock{
				PutObjectFunc: func(_ context.Context, in s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
					gotLength = *in.ContentLength

					out, err := tt.put(in)
					stored = stored || err == nil

					return out, err
				},
				GetBucketPolicyFunc: func(context.Context, string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrAccessDenied)
				},
				GetBucketVersioningFunc: func(context.Context, string) (s3response.GetBucketVersioningOutput, error) {
					return s3response.GetBucketVersioningOutput{}, s3err.GetAPIError(s3err.ErrNotImplemented)
				},
				GetObjectLockConfigurationFunc: func(context.Context, string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)
				},
				GetObjectRetentionFunc: func(context.Context, string, string, string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrNoSuchObjectLockConfiguration)
				},
				GetObjectLegalHoldFunc: func(context.Context, string, string, string) (*bool, error) {
					legalHold := true
					return &legalHold, nil
				},
			}

			testController(
				t,
				S3ApiController{be: be}.POSTObject,
				tt.wantRes,
				tt.wantErr,
				ctxInputs{
					locals: map[utils.ContextKey]any{
						utils.ContextKeyIsRoot:           true,
						utils.ContextKeyParsedAcl:        auth.ACL{Owner: "root"},
						utils.ContextKeyAccount:          auth.Account{Access: "root", Role: auth.RoleAdmin},
						utils.ContextKeyRegion:           "us-east-1",
						utils.ContextKeyObjectPostResult: middlewares.PostObjectResult{Fields: tt.fields, FileRdr: tt.file, ProposedSize: tt.proposedSize},
					},
				},
			)

			assert.Equal(t, tt.wantLength, gotLength, "the length the backend is given")
			assert.Equal(t, tt.wantErr == nil, stored, "the backend stores the file only if the upload succeeds")
		})
	}
}

// dataThenErrForTest gives data, then fails with err.
type dataThenErrForTest struct {
	data string
	err  error
}

func (r *dataThenErrForTest) Read(p []byte) (int, error) {
	if r.data == "" {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]

	return n, nil
}
