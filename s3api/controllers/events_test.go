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

package controllers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/s3api/middlewares"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3event"
	"github.com/versity/versitygw/s3response"
)

// TestS3Events runs the actions that send S3 events against a backend mock
// and checks the "s3.object" and event data the webhook receives. The expected
// JSON is what S3 sends for the same requests. The mock panics on a call that
// a test case doesn't expect, such as one to look up the object.
func TestS3Events(t *testing.T) {
	const (
		emptyETag = `"d41d8cd98f00b204e9800998ecf8427e"`
		tagging   = `<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>`
		complete  = `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"p"</ETag></Part></CompleteMultipartUpload>`
		retention = `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2999-01-02T03:04:05Z</RetainUntilDate></Retention>`
	)
	str := utils.GetStringPtr
	// the fields of a POST upload, with a policy that allows them
	postFields := func(fields map[string]string) map[string]string {
		conditions := []any{map[string]string{"bucket": "bucket"}}
		for name, value := range fields {
			conditions = append(conditions, map[string]string{name: value})
		}
		policy, err := json.Marshal(map[string]any{
			"expiration": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"conditions": conditions,
		})
		require.NoError(t, err)
		fields["policy"] = base64.StdEncoding.EncodeToString(policy)
		return fields
	}
	object := s3response.ObjectEvent{Size: new(int64(7)), ETag: str(`"etag"`), VersionId: str("v1")}

	tests := []struct {
		name    string
		method  string
		target  string
		body    string
		headers map[string]string
		locals  map[utils.ContextKey]any
		filter  string
		be      *BackendMock
		action  func(S3ApiController) Controller
		// one "eventName object data" line for each event, in any order
		want []string
	}{
		{
			name:   "PutObject",
			method: http.MethodPut, target: "/bucket/a%20b+c", body: "payload",
			be: &BackendMock{PutObjectFunc: func(context.Context, s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
				return s3response.PutObjectOutput{ETag: `"etag"`, VersionID: "v1"}, nil
			}},
			action: func(c S3ApiController) Controller { return c.PutObject },
			want:   []string{`ObjectCreated:Put {"key":"a+b%2Bc","size":7,"eTag":"etag","versionId":"v1","sequencer":true}`},
		},
		{
			name:   "PutObject without versioning, empty",
			method: http.MethodPut, target: "/bucket/dir/obj",
			be: &BackendMock{PutObjectFunc: func(context.Context, s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
				return s3response.PutObjectOutput{ETag: emptyETag, VersionID: "null"}, nil
			}},
			action: func(c S3ApiController) Controller { return c.PutObject },
			want:   []string{`ObjectCreated:Put {"key":"dir/obj","size":0,"eTag":"d41d8cd98f00b204e9800998ecf8427e","sequencer":true}`},
		},
		{
			name:   "failed PutObject",
			method: http.MethodPut, target: "/bucket/obj",
			be: &BackendMock{PutObjectFunc: func(context.Context, s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
				return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSuchBucket)
			}},
			action: func(c S3ApiController) Controller { return c.PutObject },
		},
		{
			name:   "CopyObject",
			method: http.MethodPut, target: "/bucket/obj",
			headers: map[string]string{"X-Amz-Copy-Source": "src/obj"},
			be: &BackendMock{CopyObjectFunc: func(context.Context, s3response.CopyObjectInput) (s3response.CopyObjectOutput, error) {
				return s3response.CopyObjectOutput{
					CopyObjectResult: &s3response.CopyObjectResult{ETag: str(`"etag"`)}, VersionId: str("v1"),
					Event: s3response.ObjectEvent{Size: new(int64(3))},
				}, nil
			}},
			action: func(c S3ApiController) Controller { return c.CopyObject },
			want:   []string{`ObjectCreated:Copy {"key":"obj","size":3,"eTag":"etag","versionId":"v1","sequencer":true,"hasObjectAnnotation":false}`},
		},
		{
			name:   "CopyObject, size not known",
			method: http.MethodPut, target: "/bucket/obj",
			headers: map[string]string{"X-Amz-Copy-Source": "src/obj"},
			be: &BackendMock{CopyObjectFunc: func(context.Context, s3response.CopyObjectInput) (s3response.CopyObjectOutput, error) {
				return s3response.CopyObjectOutput{CopyObjectResult: &s3response.CopyObjectResult{ETag: str("etag")}}, nil
			}},
			action: func(c S3ApiController) Controller { return c.CopyObject },
			want:   []string{`ObjectCreated:Copy {"key":"obj","eTag":"etag","sequencer":true,"hasObjectAnnotation":false}`},
		},
		{
			name:   "UploadPart",
			method: http.MethodPut, target: "/bucket/obj?uploadId=uid&partNumber=2", body: "part",
			be: &BackendMock{UploadPartFunc: func(context.Context, *s3.UploadPartInput) (*s3.UploadPartOutput, error) {
				return &s3.UploadPartOutput{ETag: str(`"petag"`)}, nil
			}},
			action: func(c S3ApiController) Controller { return c.UploadPart },
			want:   []string{`MultipartUpload:PartUploaded {"key":"obj","sequencer":true} {"uploadId":"uid","partNumber":2,"partSize":4,"partETag":"petag"}`},
		},
		{
			name:   "UploadPart, empty",
			method: http.MethodPut, target: "/bucket/obj?uploadId=uid&partNumber=2",
			be: &BackendMock{UploadPartFunc: func(context.Context, *s3.UploadPartInput) (*s3.UploadPartOutput, error) {
				return &s3.UploadPartOutput{ETag: str(`"petag"`)}, nil
			}},
			action: func(c S3ApiController) Controller { return c.UploadPart },
			want:   []string{`MultipartUpload:PartUploaded {"key":"obj","sequencer":true} {"uploadId":"uid","partNumber":2,"partSize":0,"partETag":"petag"}`},
		},
		{
			name:   "UploadPartCopy",
			method: http.MethodPut, target: "/bucket/obj?uploadId=uid&partNumber=2",
			headers: map[string]string{"X-Amz-Copy-Source": "src/obj"},
			be: &BackendMock{UploadPartCopyFunc: func(context.Context, *s3.UploadPartCopyInput) (s3response.CopyPartResult, error) {
				return s3response.CopyPartResult{ETag: str(`"petag"`), Event: s3response.ObjectEvent{Size: new(int64(9))}}, nil
			}},
			action: func(c S3ApiController) Controller { return c.UploadPartCopy },
			want:   []string{`MultipartUpload:PartCopied {"key":"obj","sequencer":true} {"uploadId":"uid","partNumber":2,"partSize":9,"partETag":"petag"}`},
		},
		{
			name:   "UploadPartCopy, size not known",
			method: http.MethodPut, target: "/bucket/obj?uploadId=uid&partNumber=2",
			headers: map[string]string{"X-Amz-Copy-Source": "src/obj"},
			be: &BackendMock{UploadPartCopyFunc: func(context.Context, *s3.UploadPartCopyInput) (s3response.CopyPartResult, error) {
				return s3response.CopyPartResult{ETag: str(`"petag"`)}, nil
			}},
			action: func(c S3ApiController) Controller { return c.UploadPartCopy },
			want:   []string{`MultipartUpload:PartCopied {"key":"obj","sequencer":true} {"uploadId":"uid","partNumber":2,"partETag":"petag"}`},
		},
		{
			name:   "AbortMultipartUpload",
			method: http.MethodDelete, target: "/bucket/obj?uploadId=uid",
			be:     &BackendMock{AbortMultipartUploadFunc: func(context.Context, *s3.AbortMultipartUploadInput) error { return nil }},
			action: func(c S3ApiController) Controller { return c.AbortMultipartUpload },
			want:   []string{`MultipartUpload:Aborted {"key":"obj"} {"uploadId":"uid"}`},
		},
		{
			name:   "CompleteMultipartUpload",
			method: http.MethodPost, target: "/bucket/obj?uploadId=uid", body: complete,
			be: &BackendMock{CompleteMultipartUploadFunc: func(context.Context, *s3.CompleteMultipartUploadInput) (s3response.CompleteMultipartUploadResult, string, error) {
				return s3response.CompleteMultipartUploadResult{ETag: str(`"etag-1"`), Event: s3response.ObjectEvent{Size: new(int64(5))}}, "v1", nil
			}},
			action: func(c S3ApiController) Controller { return c.CompleteMultipartUpload },
			want:   []string{`ObjectCreated:CompleteMultipartUpload {"key":"obj","size":5,"eTag":"etag-1","versionId":"v1","sequencer":true} {"uploadId":"uid"}`},
		},
		{
			name:   "CompleteMultipartUpload of a completed upload",
			method: http.MethodPost, target: "/bucket/obj?uploadId=uid", body: complete,
			be: &BackendMock{CompleteMultipartUploadFunc: func(context.Context, *s3.CompleteMultipartUploadInput) (s3response.CompleteMultipartUploadResult, string, error) {
				return s3response.CompleteMultipartUploadResult{ETag: str(`"etag-1"`), Event: s3response.ObjectEvent{Repeated: true}}, "v1", nil
			}},
			action: func(c S3ApiController) Controller { return c.CompleteMultipartUpload },
		},
		{
			name:   "DeleteObject without versioning",
			method: http.MethodDelete, target: "/bucket/obj",
			be: &BackendMock{DeleteObjectFunc: func(context.Context, *s3.DeleteObjectInput) (*s3.DeleteObjectOutput, error) {
				return &s3.DeleteObjectOutput{}, nil
			}},
			action: func(c S3ApiController) Controller { return c.DeleteObject },
			want:   []string{`ObjectRemoved:Delete {"key":"obj","sequencer":true}`},
		},
		{
			name:   "DeleteObject creating a delete marker",
			method: http.MethodDelete, target: "/bucket/obj",
			be: &BackendMock{DeleteObjectFunc: func(context.Context, *s3.DeleteObjectInput) (*s3.DeleteObjectOutput, error) {
				return &s3.DeleteObjectOutput{DeleteMarker: new(true), VersionId: str("dm")}, nil
			}},
			action: func(c S3ApiController) Controller { return c.DeleteObject },
			want:   []string{`ObjectRemoved:DeleteMarkerCreated {"key":"obj","eTag":"d41d8cd98f00b204e9800998ecf8427e","versionId":"dm","sequencer":true}`},
		},
		{
			name:   "DeleteObject of a delete marker",
			method: http.MethodDelete, target: "/bucket/obj?versionId=dm",
			be: &BackendMock{DeleteObjectFunc: func(context.Context, *s3.DeleteObjectInput) (*s3.DeleteObjectOutput, error) {
				return &s3.DeleteObjectOutput{DeleteMarker: new(true), VersionId: str("dm")}, nil
			}},
			action: func(c S3ApiController) Controller { return c.DeleteObject },
			want:   []string{`ObjectRemoved:Delete {"key":"obj","versionId":"dm","sequencer":true}`},
		},
		{
			name:   "DeleteObjects, quiet, with a failed object",
			method: http.MethodPost, target: "/bucket?delete",
			body: `<Delete><Quiet>true</Quiet><Object><Key>a b</Key></Object><Object><Key>c</Key><VersionId>v1</VersionId></Object><Object><Key>locked</Key></Object></Delete>`,
			be: &BackendMock{DeleteObjectsFunc: func(context.Context, *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
				return s3response.DeleteResult{
					Deleted: []types.DeletedObject{
						{Key: str("a b"), DeleteMarker: new(true), DeleteMarkerVersionId: str("dm")},
						{Key: str("c"), VersionId: str("v1")},
					},
					Error: []types.Error{{Key: str("locked"), Code: str("AccessDenied")}},
				}, nil
			}},
			action: func(c S3ApiController) Controller { return c.DeleteObjects },
			want: []string{
				`ObjectRemoved:DeleteMarkerCreated {"key":"a+b","eTag":"d41d8cd98f00b204e9800998ecf8427e","versionId":"dm","sequencer":true}`,
				`ObjectRemoved:Delete {"key":"c","versionId":"v1","sequencer":true}`,
			},
		},
		{
			name:   "PutObjectTagging",
			method: http.MethodPut, target: "/bucket/obj?tagging", body: tagging,
			be: &BackendMock{PutObjectTaggingFunc: func(context.Context, string, string, string, map[string]string) (s3response.ObjectEvent, error) {
				return object, nil
			}},
			action: func(c S3ApiController) Controller { return c.PutObjectTagging },
			want:   []string{`ObjectTagging:Put {"key":"obj","eTag":"etag","versionId":"v1"}`},
		},
		{
			name:   "PutObjectTagging, ETag not known",
			method: http.MethodPut, target: "/bucket/obj?tagging", body: tagging,
			be: &BackendMock{PutObjectTaggingFunc: func(context.Context, string, string, string, map[string]string) (s3response.ObjectEvent, error) {
				return s3response.ObjectEvent{VersionId: str("v1")}, nil
			}},
			action: func(c S3ApiController) Controller { return c.PutObjectTagging },
			want:   []string{`ObjectTagging:Put {"key":"obj","versionId":"v1"}`},
		},
		{
			name:   "PutObjectTagging, filtered out",
			method: http.MethodPut, target: "/bucket/obj?tagging", body: tagging,
			filter: `{"s3:ObjectCreated:*": true}`,
			be: &BackendMock{PutObjectTaggingFunc: func(context.Context, string, string, string, map[string]string) (s3response.ObjectEvent, error) {
				return object, nil
			}},
			action: func(c S3ApiController) Controller { return c.PutObjectTagging },
		},
		{
			name:   "DeleteObjectTagging",
			method: http.MethodDelete, target: "/bucket/obj?tagging",
			be:     &BackendMock{DeleteObjectTaggingFunc: func(context.Context, string, string, string) (s3response.ObjectEvent, error) { return object, nil }},
			action: func(c S3ApiController) Controller { return c.DeleteObjectTagging },
			want:   []string{`ObjectTagging:Delete {"key":"obj","eTag":"etag","versionId":"v1"}`},
		},
		{
			name:   "PutObjectAcl",
			method: http.MethodPut, target: "/bucket/obj?acl",
			be:     &BackendMock{PutObjectAclFunc: func(context.Context, *s3.PutObjectAclInput) (s3response.ObjectEvent, error) { return object, nil }},
			action: func(c S3ApiController) Controller { return c.PutObjectAcl },
			want:   []string{`ObjectAcl:Put {"key":"obj","eTag":"etag","versionId":"v1"}`},
		},
		{
			name:   "PutObjectRetention",
			method: http.MethodPut, target: "/bucket/obj?retention", body: retention,
			be: &BackendMock{
				PutObjectRetentionFunc: func(context.Context, string, string, string, []byte) (s3response.ObjectEvent, error) {
					return object, nil
				},
				GetObjectRetentionFunc: func(context.Context, string, string, string) ([]byte, error) {
					return nil, s3err.GetAPIError(s3err.ErrNoSuchObjectLockConfiguration)
				},
			},
			action: func(c S3ApiController) Controller { return c.PutObjectRetention },
			want:   []string{`ObjectRetention:Put {"key":"obj","size":7,"eTag":"etag","versionId":"v1"} {"mode":"GOVERNANCE","retainUntilDate":"2999-01-02T03:04:05.000Z"}`},
		},
		{
			name:   "RestoreObject",
			method: http.MethodPost, target: "/bucket/obj?restore", body: `<RestoreRequest><Days>1</Days></RestoreRequest>`,
			be:     &BackendMock{RestoreObjectFunc: func(context.Context, *s3.RestoreObjectInput) (s3response.ObjectEvent, error) { return object, nil }},
			action: func(c S3ApiController) Controller { return c.RestoreObject },
			want:   []string{`ObjectRestore:Post {"key":"obj","size":7,"eTag":"etag","versionId":"v1"}`},
		},
		{
			name:   "POSTObject",
			method: http.MethodPost, target: "/bucket",
			locals: map[utils.ContextKey]any{utils.ContextKeyObjectPostResult: middlewares.PostObjectResult{
				Fields: postFields(map[string]string{"key": "uploads/my photo.jpg"}), FileRdr: newMockFileReader("payload"), ProposedSize: 7,
			}},
			be: &BackendMock{PutObjectFunc: func(_ context.Context, input s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
				// the size of the event is counted as the file is read
				_, err := io.Copy(io.Discard, input.Body)
				return s3response.PutObjectOutput{ETag: `"etag"`, VersionID: "v1"}, err
			}},
			action: func(c S3ApiController) Controller { return c.POSTObject },
			want:   []string{`ObjectCreated:Post {"key":"uploads/my+photo.jpg","size":7,"eTag":"etag","versionId":"v1","sequencer":true}`},
		},
		{
			name:   "POSTObject with a redirect",
			method: http.MethodPost, target: "/bucket",
			locals: map[utils.ContextKey]any{utils.ContextKeyObjectPostResult: middlewares.PostObjectResult{
				Fields:  postFields(map[string]string{"key": "photo.jpg", "success_action_redirect": "https://client.example/done"}),
				FileRdr: newMockFileReader("payload"), ProposedSize: 7,
			}},
			be: &BackendMock{PutObjectFunc: func(_ context.Context, input s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
				// the size of the event is counted as the file is read
				_, err := io.Copy(io.Discard, input.Body)
				return s3response.PutObjectOutput{ETag: `"etag"`, VersionID: "v1"}, err
			}},
			action: func(c S3ApiController) Controller { return c.POSTObject },
			want:   []string{`ObjectCreated:Post {"key":"photo.jpg","size":7,"eTag":"etag","versionId":"v1","sequencer":true}`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := newTestEventSender(t, tt.filter)

			be := tt.be
			be.ValidateUploadIDFunc = func(string) error { return nil }
			be.StoresKeysVerbatimFunc = func() bool { return true }
			be.NormalizeObjectKeyFunc = func(_, key string) string { return key }
			be.GetBucketPolicyFunc = func(context.Context, string) ([]byte, error) {
				return nil, s3err.GetAPIError(s3err.ErrNoSuchBucketPolicy)
			}
			be.GetBucketVersioningFunc = func(context.Context, string) (s3response.GetBucketVersioningOutput, error) {
				return s3response.GetBucketVersioningOutput{}, s3err.GetAPIError(s3err.ErrNotImplemented)
			}
			be.GetObjectLockConfigurationFunc = func(context.Context, string) ([]byte, error) {
				return nil, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)
			}
			ctrl := S3ApiController{be: be, evSender: sender}

			app := fiber.New()
			app.All("/:bucket/*", func(ctx fiber.Ctx) error {
				for key, local := range defaultLocals {
					key.Set(ctx, local)
				}
				for key, local := range tt.locals {
					key.Set(ctx, local)
				}
				utils.ContextKeyBodyReader.Set(ctx, strings.NewReader(tt.body))
				// what the gateway's DecodeURL middleware does
				path := string(ctx.Request().URI().PathOriginal())
				ctx.Path(strings.ReplaceAll(path, "%20", " "))
				return ProcessController(ctx, tt.action(ctrl), "action", &Services{EventSender: sender})
			})

			req := httptest.NewRequest(tt.method, tt.target, strings.NewReader(tt.body))
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			resp, err := app.Test(req)
			require.NoError(t, err)

			var got []string
			for _, record := range sender.records(t, len(tt.want)) {
				assert.NotEmpty(t, record.ResponseElements.RequestId)
				assert.NotEmpty(t, record.ResponseElements.HostId)
				assert.Equal(t, resp.Header.Get(utils.HeaderAmzRequestID), record.ResponseElements.RequestId)
				assert.Equal(t, resp.Header.Get(utils.HeaderAmzID2), record.ResponseElements.HostId)
				assert.Equal(t, "bucket", record.S3.Bucket.Name)
				assert.Equal(t, "arn:aws:s3:::bucket", record.S3.Bucket.Arn)
				assert.Equal(t, "root", record.S3.Bucket.OwnerIdentity.PrincipalId)
				got = append(got, formatRecord(t, record))
			}
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestS3Events_anonymousRequest(t *testing.T) {
	sender := newTestEventSender(t, "")
	app := fiber.New()
	app.All("/:bucket/*", func(ctx fiber.Ctx) error {
		utils.ContextKeyAccount.Set(ctx, auth.Account{})
		utils.ContextKeyRegion.Set(ctx, "us-east-1")
		return ProcessController(ctx, func(fiber.Ctx) (*Response, error) {
			return &Response{MetaOpts: &MetaOptions{EventName: s3event.EventObjectCreatedPut}}, nil
		}, "action", &Services{EventSender: sender})
	})
	_, err := app.Test(httptest.NewRequest(http.MethodPut, "/bucket/obj", nil))
	require.NoError(t, err)
	assert.Equal(t, "Anonymous", sender.records(t, 1)[0].UserIdentity.PrincipalId)
}

// testEventSender is a webhook event sender with the webhook that receives its
// events.
type testEventSender struct {
	s3event.S3EventSender
	received chan s3event.EventRecord
}

func newTestEventSender(t *testing.T, filterConfig string) *testEventSender {
	received := make(chan s3event.EventRecord, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var event s3event.EventSchema
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&event))
		// the test event of the sender has no records
		for _, record := range event.Records {
			received <- record
		}
	}))
	t.Cleanup(srv.Close)

	var filter s3event.EventFilter
	if filterConfig != "" {
		require.NoError(t, json.Unmarshal([]byte(filterConfig), &filter))
	}
	sender, err := s3event.InitWebhookEventSender(srv.URL, filter)
	require.NoError(t, err)
	return &testEventSender{S3EventSender: sender, received: received}
}

// records waits for count events, and makes sure that no other one follows.
func (s *testEventSender) records(t *testing.T, count int) []s3event.EventRecord {
	t.Helper()
	var records []s3event.EventRecord
	for {
		wait := 2 * time.Second
		if len(records) >= count {
			wait = 20 * time.Millisecond
		}
		select {
		case record := <-s.received:
			records = append(records, record)
		case <-time.After(wait):
			require.Len(t, records, count)
			return records
		}
	}
}

// formatRecord formats the fields of an event that depend on the action. The
// sequencer differs in every event, so only its presence is kept.
func formatRecord(t *testing.T, record s3event.EventRecord) string {
	object, err := json.Marshal(record.S3.Object)
	require.NoError(t, err)
	parts := []string{record.EventName, string(object)}
	if seq := record.S3.Object.Sequencer; seq != "" {
		parts[1] = strings.Replace(parts[1], `"`+seq+`"`, "true", 1)
	}
	if record.MultipartUploadEventData != nil {
		data, err := json.Marshal(record.MultipartUploadEventData)
		require.NoError(t, err)
		parts = append(parts, string(data))
	}
	if record.ObjectRetentionEventData != nil {
		data, err := json.Marshal(record.ObjectRetentionEventData)
		require.NoError(t, err)
		parts = append(parts, string(data))
	}
	return strings.Join(parts, " ")
}
