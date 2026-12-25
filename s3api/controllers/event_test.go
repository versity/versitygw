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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/metrics"
	"github.com/versity/versitygw/s3api/middlewares"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3event"
	"github.com/versity/versitygw/s3response"
)

// TestS3ApiController_UploadEvent covers the bucket, key and request IDs of the
// event an upload sends. The key of a POST upload is in its form, the key of a
// PUT in the request path.
func TestS3ApiController_UploadEvent(t *testing.T) {
	events := make(chan s3event.EventSchema, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var event s3event.EventSchema
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&event))
		// the test event of the sender has no records
		if len(event.Records) != 0 {
			events <- event
		}
	}))
	defer srv.Close()

	sender, err := s3event.InitWebhookEventSender(srv.URL, nil)
	assert.NoError(t, err)

	ctrl := S3ApiController{
		be: &BackendMock{
			PutObjectFunc: func(context.Context, s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
				return s3response.PutObjectOutput{ETag: "etag-123"}, nil
			},
			GetBucketVersioningFunc: func(context.Context, string) (s3response.GetBucketVersioningOutput, error) {
				return s3response.GetBucketVersioningOutput{}, s3err.GetAPIError(s3err.ErrNotImplemented)
			},
			GetObjectLockConfigurationFunc: func(context.Context, string) ([]byte, error) {
				return nil, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)
			},
		},
	}

	tests := []struct {
		name       string
		method     string
		path       string
		fields     map[string]string
		controller Controller
		wantKey    string
	}{
		{
			name:   "PUT",
			method: http.MethodPut,
			path:   "/bucket/dir/a.txt",
			controller: func(fiber.Ctx) (*Response, error) {
				return &Response{
					MetaOpts: &MetaOptions{EventName: s3event.EventObjectCreatedPut},
				}, nil
			},
			wantKey: "dir/a.txt",
		},
		{
			name:       "POST",
			method:     http.MethodPost,
			path:       "/bucket",
			fields:     map[string]string{"key": "uploads/photo.jpg"},
			controller: ctrl.POSTObject,
			wantKey:    "uploads/photo.jpg",
		},
		{
			name:   "POST with a redirect",
			method: http.MethodPost,
			path:   "/bucket",
			fields: map[string]string{
				"key":                     "uploads/photo.jpg",
				"success_action_redirect": "https://client.example/done",
			},
			controller: ctrl.POSTObject,
			wantKey:    "uploads/photo.jpg",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := fiber.New()
			app.All("/:bucket/*", func(ctx fiber.Ctx) error {
				for key, local := range defaultLocals {
					key.Set(ctx, local)
				}
				utils.ContextKeyPublicBucket.Set(ctx, true)
				utils.ContextKeyObjectPostResult.Set(ctx, middlewares.PostObjectResult{
					Fields:       tt.fields,
					FileRdr:      newMockFileReader("payload"),
					ProposedSize: int64(len("payload")),
				})
				return ProcessController(ctx, tt.controller, metrics.ActionPostObject, &Services{EventSender: sender})
			})

			resp, err := app.Test(httptest.NewRequest(tt.method, tt.path, nil))
			if !assert.NoError(t, err) {
				return
			}

			select {
			case event := <-events:
				record := event.Records[0]
				assert.Equal(t, tt.wantKey, record.S3.Object.Key)
				assert.Equal(t, "bucket", record.S3.Bucket.Name)
				assert.Equal(t, "arn:aws:s3:::bucket", record.S3.Bucket.Arn)
				assert.NotEmpty(t, record.ResponseElements.RequestId)
				assert.Equal(t, resp.Header.Get(utils.HeaderAmzRequestID), record.ResponseElements.RequestId)
				assert.Equal(t, resp.Header.Get(utils.HeaderAmzID2), record.ResponseElements.HostId)
			case <-time.After(5 * time.Second):
				t.Fatal("no event received")
			}
		})
	}
}
