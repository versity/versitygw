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

package s3proxy

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// captureHTTPClient records the request the aws sdk sends and answers
// respStatus (200 when unset) with respHeader and respBody, so tests can
// assert on the wire format and on how responses are mapped without a real
// backend.
type captureHTTPClient struct {
	respStatus    int
	respHeader    http.Header
	respBody      string
	query         url.Values
	body          []byte
	contentLength int64
	header        http.Header
}

func (c *captureHTTPClient) Do(req *http.Request) (*http.Response, error) {
	c.query = req.URL.Query()
	c.header = req.Header.Clone()
	c.contentLength = req.ContentLength
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		c.body = b
	} else {
		c.body = nil
	}
	status := c.respStatus
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Header:     c.respHeader,
		Body:       io.NopCloser(strings.NewReader(c.respBody)),
		Request:    req,
	}, nil
}

func newCaptureProxy(t *testing.T) (*S3Proxy, *captureHTTPClient) {
	t.Helper()
	return newCaptureProxyWithRegion(t, "us-east-1")
}

func newCaptureProxyWithRegion(t *testing.T, region string) (*S3Proxy, *captureHTTPClient) {
	t.Helper()
	capture := &captureHTTPClient{respHeader: http.Header{}}
	client := s3.New(s3.Options{
		Region:       region,
		BaseEndpoint: aws.String("http://backend.test"),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("access", "secret", ""),
		HTTPClient:   capture,
	})
	p, err := NewWithClient(context.Background(), client, "")
	if err != nil {
		t.Fatalf("NewWithClient: %v", err)
	}
	return p, capture
}

// The api layer always populates CreateBucketConfiguration (it carries the
// bucket tags), so the backend must drop it when empty: strict backends such
// as Ceph RGW reject an empty <CreateBucketConfiguration/> element with
// 400 InvalidArgument, while a bodyless CreateBucket is accepted by all
// tested backends for this no-location case.
func TestCreateBucketOmitsEmptyConfiguration(t *testing.T) {
	p, capture := newCaptureProxy(t)

	err := p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket:                    aws.String("test-bucket"),
		CreateBucketConfiguration: &types.CreateBucketConfiguration{},
	}, []byte{})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if len(capture.body) != 0 {
		t.Errorf("CreateBucket without tags must send no body, got %q", capture.body)
	}
	if capture.contentLength != 0 {
		t.Errorf("CreateBucket without tags must send Content-Length 0, got %d", capture.contentLength)
	}
}

func TestCreateBucketKeepsTaggedConfiguration(t *testing.T) {
	p, capture := newCaptureProxy(t)

	err := p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket: aws.String("test-bucket"),
		CreateBucketConfiguration: &types.CreateBucketConfiguration{
			Tags: []types.Tag{
				{Key: aws.String("env"), Value: aws.String("test")},
			},
		},
	}, []byte{})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	body := string(capture.body)
	if !strings.Contains(body, "<Key>env</Key>") || !strings.Contains(body, "<Value>test</Value>") {
		t.Errorf("CreateBucket with tags must forward the configuration, got %q", body)
	}
}

func TestCreateBucketKeepsLocationConstraint(t *testing.T) {
	p, capture := newCaptureProxy(t)

	err := p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket: aws.String("test-bucket"),
		CreateBucketConfiguration: &types.CreateBucketConfiguration{
			LocationConstraint: types.BucketLocationConstraint("eu-west-1"),
		},
	}, []byte{})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if !strings.Contains(string(capture.body), "<LocationConstraint>eu-west-1</LocationConstraint>") {
		t.Errorf("CreateBucket with a location constraint must forward the configuration, got %q", capture.body)
	}
}

func TestCreateBucketKeepsLocationInfo(t *testing.T) {
	p, capture := newCaptureProxy(t)

	err := p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket: aws.String("test-bucket"),
		CreateBucketConfiguration: &types.CreateBucketConfiguration{
			Location: &types.LocationInfo{
				Name: aws.String("usw2-az1"),
				Type: types.LocationTypeAvailabilityZone,
			},
		},
	}, []byte{})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if !strings.Contains(string(capture.body), "usw2-az1") {
		t.Errorf("CreateBucket with location info must forward the configuration, got %q", capture.body)
	}
}

func TestCreateBucketKeepsBucketInfo(t *testing.T) {
	p, capture := newCaptureProxy(t)

	err := p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket: aws.String("test-bucket"),
		CreateBucketConfiguration: &types.CreateBucketConfiguration{
			Bucket: &types.BucketInfo{
				DataRedundancy: types.DataRedundancySingleAvailabilityZone,
				Type:           types.BucketTypeDirectory,
			},
		},
	}, []byte{})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if !strings.Contains(string(capture.body), "Directory") {
		t.Errorf("CreateBucket with bucket info must forward the configuration, got %q", capture.body)
	}
}

// The bucket is created in the backend region, not the gateway region the
// api layer validated the client's constraint against. A regional endpoint
// outside us-east-1 rejects a CreateBucket that carries no constraint, so the
// backend has to add its own even when the api layer sent none.
func TestCreateBucketSetsBackendRegionConstraint(t *testing.T) {
	p, capture := newCaptureProxyWithRegion(t, "eu-west-1")

	err := p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket:                    aws.String("test-bucket"),
		CreateBucketConfiguration: &types.CreateBucketConfiguration{},
	}, []byte{})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if !strings.Contains(string(capture.body), "<LocationConstraint>eu-west-1</LocationConstraint>") {
		t.Errorf("CreateBucket against a regional backend must carry the backend region constraint, got %q", capture.body)
	}
}

func TestCreateBucketKeepsTagsAndSetsBackendRegionConstraint(t *testing.T) {
	p, capture := newCaptureProxyWithRegion(t, "eu-west-1")

	err := p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket: aws.String("test-bucket"),
		CreateBucketConfiguration: &types.CreateBucketConfiguration{
			Tags: []types.Tag{
				{Key: aws.String("env"), Value: aws.String("test")},
			},
		},
	}, []byte{})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	body := string(capture.body)
	if !strings.Contains(body, "<LocationConstraint>eu-west-1</LocationConstraint>") {
		t.Errorf("CreateBucket against a regional backend must carry the backend region constraint, got %q", body)
	}
	if !strings.Contains(body, "<Key>env</Key>") || !strings.Contains(body, "<Value>test</Value>") {
		t.Errorf("CreateBucket must keep the requested tags, got %q", body)
	}
}

func TestGetObjectAttributesMapsResponse(t *testing.T) {
	p, capture := newCaptureProxy(t)
	capture.respHeader.Set("x-amz-version-id", "v1")
	capture.respHeader.Set("x-amz-delete-marker", "false")
	capture.respBody = `<?xml version="1.0" encoding="UTF-8"?>
<GetObjectAttributesResponse>
  <ETag>abc-3</ETag>
  <ObjectParts>
    <PartNumberMarker>1</PartNumberMarker>
    <NextPartNumberMarker>2</NextPartNumberMarker>
    <MaxParts>1</MaxParts>
    <IsTruncated>true</IsTruncated>
    <PartsCount>3</PartsCount>
  </ObjectParts>
  <ObjectSize>30</ObjectSize>
</GetObjectAttributesResponse>`

	out, err := p.GetObjectAttributes(context.Background(), &s3.GetObjectAttributesInput{
		Bucket:           aws.String("test-bucket"),
		Key:              aws.String("obj"),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesObjectParts},
	})
	if err != nil {
		t.Fatalf("GetObjectAttributes: %v", err)
	}
	if got := aws.ToString(out.VersionId); got != "v1" {
		t.Errorf("expected version id v1, got %q", got)
	}
	if out.DeleteMarker == nil || *out.DeleteMarker {
		t.Errorf("expected delete marker false, got %v", out.DeleteMarker)
	}
	parts := out.ObjectParts
	if parts == nil {
		t.Fatal("expected object parts")
	}
	if got := aws.ToInt32(parts.PartsCount); got != 3 {
		t.Errorf("expected parts count 3, got %d", got)
	}
	if parts.PartNumberMarker != 1 || parts.NextPartNumberMarker != 2 ||
		parts.MaxParts != 1 || !parts.IsTruncated {
		t.Errorf("unexpected object parts %+v", *parts)
	}
}

func TestGetObjectAttributesNoObjectParts(t *testing.T) {
	p, capture := newCaptureProxy(t)
	capture.respBody = `<?xml version="1.0" encoding="UTF-8"?>
<GetObjectAttributesResponse>
  <ETag>abc</ETag>
  <ObjectSize>10</ObjectSize>
</GetObjectAttributesResponse>`

	out, err := p.GetObjectAttributes(context.Background(), &s3.GetObjectAttributesInput{
		Bucket:           aws.String("test-bucket"),
		Key:              aws.String("obj"),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesObjectParts},
	})
	if err != nil {
		t.Fatalf("GetObjectAttributes: %v", err)
	}
	if out.ObjectParts != nil {
		t.Errorf("expected no object parts, got %+v", *out.ObjectParts)
	}
}

// S3 rejects an empty versionId with 400 InvalidArgument, so the tagging
// calls must leave the query parameter out when no version was requested.
func TestObjectTaggingVersionId(t *testing.T) {
	ops := []struct {
		name string
		call func(p *S3Proxy, versionId string) error
	}{
		{"PutObjectTagging", func(p *S3Proxy, versionId string) error {
			return p.PutObjectTagging(context.Background(), "test-bucket", "obj",
				versionId, map[string]string{"key": "val"})
		}},
		{"GetObjectTagging", func(p *S3Proxy, versionId string) error {
			_, err := p.GetObjectTagging(context.Background(), "test-bucket", "obj", versionId)
			return err
		}},
		{"DeleteObjectTagging", func(p *S3Proxy, versionId string) error {
			return p.DeleteObjectTagging(context.Background(), "test-bucket", "obj", versionId)
		}},
	}

	for _, op := range ops {
		t.Run(op.name+" without version id", func(t *testing.T) {
			p, capture := newCaptureProxy(t)
			capture.respBody = "<Tagging><TagSet></TagSet></Tagging>"

			if err := op.call(p, ""); err != nil {
				t.Fatalf("%s: %v", op.name, err)
			}
			if capture.query.Has("versionId") {
				t.Errorf("expected no versionId query parameter, got %q", capture.query.Encode())
			}
		})
		t.Run(op.name+" with version id", func(t *testing.T) {
			p, capture := newCaptureProxy(t)
			capture.respBody = "<Tagging><TagSet></TagSet></Tagging>"

			if err := op.call(p, "v1"); err != nil {
				t.Fatalf("%s: %v", op.name, err)
			}
			if got := capture.query.Get("versionId"); got != "v1" {
				t.Errorf("expected versionId v1, got %q", got)
			}
		})
	}
}

// A bucket that was never versioned answers with an empty
// VersioningConfiguration, and S3 leaves MfaDelete out unless it was
// configured. Neither element may then show up in the gateway response.
func TestGetBucketVersioningOmitsUnsetFields(t *testing.T) {
	tests := []struct {
		name     string
		respBody string
		want     string
	}{
		{
			name:     "never versioned",
			respBody: `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>`,
			want:     `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></VersioningConfiguration>`,
		},
		{
			name:     "enabled",
			respBody: `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`,
			want:     `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`,
		},
		{
			name:     "suspended with mfa delete",
			respBody: `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`,
			want:     `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, capture := newCaptureProxy(t)
			capture.respBody = tt.respBody

			out, err := p.GetBucketVersioning(context.Background(), "test-bucket")
			if err != nil {
				t.Fatalf("GetBucketVersioning: %v", err)
			}
			got, err := xml.Marshal(out)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("expected %s, got %s", tt.want, got)
			}
		})
	}
}

// The sdk keeps only the code and message of an upstream error, so the
// UploadId S3 puts in an InvalidPartOrder error has to come back from the
// request, while other errors pass through unchanged.
func TestCompleteMultipartUploadErrorUploadId(t *testing.T) {
	tests := []struct {
		name         string
		respBody     string
		wantUploadId bool
		wantErr      s3err.APIError
	}{
		{
			name:         "invalid part order",
			respBody:     `<Error><Code>InvalidPartOrder</Code><Message>The list of parts was not in ascending order. Parts must be ordered by part number.</Message><UploadId>upload-id</UploadId></Error>`,
			wantUploadId: true,
			wantErr:      s3err.GetAPIError(s3err.ErrInvalidPartOrder),
		},
		{
			name:     "no such upload",
			respBody: `<Error><Code>NoSuchUpload</Code><Message>The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.</Message><UploadId>upload-id</UploadId></Error>`,
			wantErr: s3err.APIError{
				Code:           "NoSuchUpload",
				Description:    "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.",
				HTTPStatusCode: http.StatusBadRequest,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, capture := newCaptureProxy(t)
			capture.respStatus = http.StatusBadRequest
			capture.respBody = tt.respBody

			_, _, err := p.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String("test-bucket"),
				Key:      aws.String("obj"),
				UploadId: aws.String("upload-id"),
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{
						{PartNumber: aws.Int32(2), ETag: aws.String(`"etag2"`)},
						{PartNumber: aws.Int32(1), ETag: aws.String(`"etag1"`)},
					},
				},
			})

			var orderErr s3err.InvalidPartOrderError
			isOrderErr := errors.As(err, &orderErr)
			if isOrderErr != tt.wantUploadId {
				t.Fatalf("expected an InvalidPartOrderError to be %v, got %T: %v", tt.wantUploadId, err, err)
			}
			if isOrderErr {
				if orderErr.UploadId != "upload-id" {
					t.Errorf("expected UploadId %q, got %q", "upload-id", orderErr.UploadId)
				}
				if orderErr.APIError != tt.wantErr {
					t.Errorf("expected %+v, got %+v", tt.wantErr, orderErr.APIError)
				}
				return
			}
			if err != tt.wantErr {
				t.Errorf("expected %+v, got %T: %+v", tt.wantErr, err, err)
			}
		})
	}
}

// S3 reports a delete marker only in the headers of the GET or HEAD error
// response, which the sdk returns without an output. The proxy passes the
// marker on, so the gateway sends x-amz-delete-marker and x-amz-version-id
// too, and keeps the Allow header and the resource type of the 405.
func TestHeadGetObjectDeleteMarker(t *testing.T) {
	lastModified := time.Date(2026, time.November, 26, 10, 19, 6, 0, time.UTC)
	tests := []struct {
		name             string
		status           int
		header           http.Header
		getBody          string
		wantDeleteMarker bool
		wantVersionId    string
		wantLastModified *time.Time
		// wantErr is the GET error, HEAD has the same status and no body
		wantErr        s3err.APIError
		wantNotAllowed bool
	}{
		{
			name:   "current version is a delete marker",
			status: http.StatusNotFound,
			header: http.Header{
				"X-Amz-Delete-Marker": {"true"},
				"X-Amz-Version-Id":    {"dm-version"},
			},
			getBody:          `<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message><Key>obj</Key></Error>`,
			wantDeleteMarker: true,
			wantVersionId:    "dm-version",
			wantErr:          s3err.GetAPIError(s3err.ErrNoSuchKey),
		},
		{
			name:   "version is a delete marker",
			status: http.StatusMethodNotAllowed,
			header: http.Header{
				"X-Amz-Delete-Marker": {"true"},
				"X-Amz-Version-Id":    {"dm-version"},
				"Last-Modified":       {lastModified.Format(http.TimeFormat)},
				"Allow":               {"DELETE"},
			},
			getBody:          `<Error><Code>MethodNotAllowed</Code><Message>The specified method is not allowed against this resource.</Message><Method>GET</Method><ResourceType>DeleteMarker</ResourceType></Error>`,
			wantDeleteMarker: true,
			wantVersionId:    "dm-version",
			wantLastModified: &lastModified,
			wantErr:          s3err.GetAPIError(s3err.ErrMethodNotAllowed),
			wantNotAllowed:   true,
		},
		{
			name:    "no such key",
			status:  http.StatusNotFound,
			header:  http.Header{},
			getBody: `<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message><Key>obj</Key></Error>`,
			wantErr: s3err.GetAPIError(s3err.ErrNoSuchKey),
		},
	}

	type result struct {
		deleteMarker *bool
		versionId    *string
		lastModified *time.Time
		hasOutput    bool
	}

	for _, tt := range tests {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(tt.name+"/"+method, func(t *testing.T) {
				p, capture := newCaptureProxy(t)
				capture.respStatus = tt.status
				capture.respHeader = tt.header

				var res result
				var err error
				if method == http.MethodGet {
					capture.respBody = tt.getBody
					var out *s3.GetObjectOutput
					out, err = p.GetObject(context.Background(), &s3.GetObjectInput{
						Bucket: aws.String("test-bucket"),
						Key:    aws.String("obj"),
					})
					if out != nil {
						res = result{out.DeleteMarker, out.VersionId, out.LastModified, true}
					}
				} else {
					var out *s3.HeadObjectOutput
					out, err = p.HeadObject(context.Background(), &s3.HeadObjectInput{
						Bucket: aws.String("test-bucket"),
						Key:    aws.String("obj"),
					})
					if out != nil {
						res = result{out.DeleteMarker, out.VersionId, out.LastModified, true}
					}
				}

				var serr s3err.S3Error
				if !errors.As(err, &serr) {
					t.Fatalf("expected an s3 error, got %T: %v", err, err)
				}
				if serr.StatusCode() != tt.status {
					t.Errorf("expected status %d, got %d", tt.status, serr.StatusCode())
				}
				// a HEAD error has no body to carry the error code
				if method == http.MethodGet && !errors.Is(err, tt.wantErr) {
					t.Errorf("expected %+v, got %T: %+v", tt.wantErr, err, err)
				}

				var mnaErr s3err.MethodNotAllowedError
				if errors.As(err, &mnaErr) != tt.wantNotAllowed {
					t.Fatalf("expected a MethodNotAllowedError to be %v, got %T: %v", tt.wantNotAllowed, err, err)
				}
				if tt.wantNotAllowed {
					want := s3err.GetMethodNotAllowedErr(method, s3err.ResourceTypeDeleteMarker, []string{http.MethodDelete})
					if mnaErr.Method != want.Method || mnaErr.ResourceType != want.ResourceType ||
						mnaErr.AllowedMethodsString() != want.AllowedMethodsString() {
						t.Errorf("expected %+v, got %+v", want, mnaErr)
					}
				}

				if !tt.wantDeleteMarker {
					if res.hasOutput {
						t.Errorf("expected no output, got %+v", res)
					}
					return
				}
				if !aws.ToBool(res.deleteMarker) {
					t.Errorf("expected the delete marker to be true, got %v", res.deleteMarker)
				}
				if got := aws.ToString(res.versionId); got != tt.wantVersionId {
					t.Errorf("expected version id %q, got %q", tt.wantVersionId, got)
				}
				switch {
				case tt.wantLastModified == nil && res.lastModified != nil:
					t.Errorf("expected no last modified, got %v", *res.lastModified)
				case tt.wantLastModified != nil && (res.lastModified == nil || !res.lastModified.Equal(*tt.wantLastModified)):
					t.Errorf("expected last modified %v, got %v", *tt.wantLastModified, res.lastModified)
				}
			})
		}
	}
}

// The expected bucket owner headers name gateway accounts, so they are never
// forwarded to the upstream service.
func TestCopyObjectDoesNotForwardExpectedBucketOwner(t *testing.T) {
	for _, owner := range []string{"", "user"} {
		t.Run("owner="+owner, func(t *testing.T) {
			p, capture := newCaptureProxy(t)
			capture.respBody = `<CopyObjectResult><ETag>"etag"</ETag></CopyObjectResult>`

			_, err := p.CopyObject(context.Background(), s3response.CopyObjectInput{
				Bucket:              aws.String("dst-bucket"),
				Key:                 aws.String("dst-key"),
				CopySource:          aws.String("src-bucket/src-key"),
				ExpectedBucketOwner: aws.String(owner),
			})
			assert.NoError(t, err)
			assert.Empty(t, capture.header.Values("X-Amz-Expected-Bucket-Owner"))
		})
	}
}

// metaACLClient serves aclJSON as the meta bucket ACL object, answers copy
// requests with success and records their headers.
type metaACLClient struct {
	aclJSON    string
	copyHeader http.Header
}

func (c *metaACLClient) Do(req *http.Request) (*http.Response, error) {
	body := ""
	switch {
	case req.Header.Get("X-Amz-Copy-Source") != "":
		c.copyHeader = req.Header.Clone()
		body = `<CopyResult><ETag>"etag"</ETag><LastModified>2026-01-01T00:00:00Z</LastModified></CopyResult>`
	case req.Method == http.MethodGet:
		body = c.aclJSON
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func TestCopyChecksSourceExpectedBucketOwner(t *testing.T) {
	copies := map[string]func(ctx context.Context, p *S3Proxy, owner string) error{
		"CopyObject": func(ctx context.Context, p *S3Proxy, owner string) error {
			_, err := p.CopyObject(ctx, s3response.CopyObjectInput{
				Bucket:                    aws.String("dst-bucket"),
				Key:                       aws.String("dst-key"),
				CopySource:                aws.String("src-bucket/src-key"),
				ExpectedSourceBucketOwner: aws.String(owner),
			})
			return err
		},
		"UploadPartCopy": func(ctx context.Context, p *S3Proxy, owner string) error {
			_, err := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket:                    aws.String("dst-bucket"),
				Key:                       aws.String("dst-key"),
				UploadId:                  aws.String("upload-id"),
				PartNumber:                aws.Int32(1),
				CopySource:                aws.String("src-bucket/src-key"),
				ExpectedSourceBucketOwner: aws.String(owner),
			})
			return err
		},
	}

	//lint:ignore SA1029 the backend reads fiber locals by their string key from the fasthttp RequestCtx
	ctx := context.WithValue(context.Background(), string(httpctx.ContextKeyRootAccessKey), "user")
	for name, copyFn := range copies {
		for _, acl := range []struct {
			name, metaBucket, json string
		}{
			{"explicit-owner", "meta-bucket", `{"Owner":"user"}`},
			{"default-owner", "meta-bucket", `{}`},
			{"no-meta-bucket", "", ""},
		} {
			for _, owner := range []string{"user", "someone-else"} {
				t.Run(name+"/"+acl.name+"/"+owner, func(t *testing.T) {
					upstream := &metaACLClient{aclJSON: acl.json}
					client := s3.New(s3.Options{
						Region:       "us-east-1",
						BaseEndpoint: aws.String("http://backend.test"),
						UsePathStyle: true,
						Credentials:  credentials.NewStaticCredentialsProvider("access", "secret", ""),
						HTTPClient:   upstream,
					})
					p, err := NewWithClient(ctx, client, acl.metaBucket)
					if err != nil {
						t.Fatalf("NewWithClient: %v", err)
					}

					err = copyFn(ctx, p, owner)
					if owner != "user" {
						assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrAccessDenied))
						assert.Nil(t, upstream.copyHeader)
						return
					}
					assert.NoError(t, err)
					assert.NotNil(t, upstream.copyHeader)
					assert.Empty(t, upstream.copyHeader.Values("X-Amz-Source-Expected-Bucket-Owner"))
				})
			}
		}
	}
}

// recordingChecksumClient records the upload request the gateway sends
// upstream and answers with a fixed set of response headers, standing in for
// S3.
type recordingChecksumClient struct {
	header http.Header
	body   []byte
	resp   http.Header
}

func (c *recordingChecksumClient) Do(req *http.Request) (*http.Response, error) {
	c.header = req.Header.Clone()
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		c.body = b
	}
	h := c.resp.Clone()
	if h == nil {
		h = http.Header{}
	}
	h.Set("ETag", `"etag"`)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

// unseekableReader hides Seek, like the request body the gateway streams
// upstream in production.
type unseekableReader struct{ r io.Reader }

func (u unseekableReader) Read(p []byte) (int, error) { return u.r.Read(p) }

func newChecksumTestProxy(t *testing.T, endpoint string, resp http.Header) (*S3Proxy, *recordingChecksumClient) {
	t.Helper()
	upstream := &recordingChecksumClient{resp: resp}
	client := s3.New(s3.Options{
		Region:                     "us-east-1",
		BaseEndpoint:               aws.String(endpoint),
		UsePathStyle:               true,
		Credentials:                credentials.NewStaticCredentialsProvider("access", "secret", ""),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenSupported,
		HTTPClient:                 upstream,
	})
	p, err := NewWithClient(context.Background(), client, "")
	if err != nil {
		t.Fatalf("NewWithClient: %v", err)
	}
	return p, upstream
}

func assertNoChecksumHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-checksum-") ||
			lk == "x-amz-trailer" ||
			lk == "x-amz-sdk-checksum-algorithm" {
			t.Errorf("upstream request has %s: %q", k, h.Get(k))
		}
	}
}

// When the client sent no checksum, the gateway must not add the SDK's
// default CRC32: the upstream then answers as it would answer the client
// directly, and its response is passed through untouched.
func TestUploadPartNoClientChecksum(t *testing.T) {
	body := []byte("part-bytes")
	cases := []struct {
		name       string
		endpoint   string
		contentMD5 *string
	}{
		{name: "tls", endpoint: "https://backend.test"},
		{name: "plain http", endpoint: "http://backend.test"},
		{name: "content-md5", endpoint: "https://backend.test",
			contentMD5: aws.String("CY9rzUYh03PK3k6DJie09g==")},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			// e.g. an upload created with a FULL_OBJECT CRC32 checksum
			resp := http.Header{}
			resp.Set("x-amz-checksum-crc32", "upstream==")
			p, upstream := newChecksumTestProxy(t, tt.endpoint, resp)
			out, err := p.UploadPart(context.Background(), &s3.UploadPartInput{
				Bucket:        aws.String("bucket"),
				Key:           aws.String("key"),
				UploadId:      aws.String("upload-id"),
				PartNumber:    aws.Int32(1),
				ContentLength: aws.Int64(int64(len(body))),
				ContentMD5:    tt.contentMD5,
				Body:          unseekableReader{bytes.NewReader(body)},
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			assertNoChecksumHeaders(t, upstream.header)
			if tt.contentMD5 != nil && upstream.header.Get("Content-Md5") != *tt.contentMD5 {
				t.Errorf("Content-MD5 = %q, want %q", upstream.header.Get("Content-Md5"), *tt.contentMD5)
			}
			if !bytes.Equal(upstream.body, body) {
				t.Errorf("upstream body = %q, want %q", upstream.body, body)
			}
			if got := aws.ToString(out.ChecksumCRC32); got != "upstream==" {
				t.Errorf("response crc32 = %q, want upstream value passed through", got)
			}
			if aws.ToString(out.ETag) == "" {
				t.Error("ETag must still be returned")
			}
		})
	}
}

// A checksum the client sent is still forwarded upstream, both when the client
// provides the value in a header and when only ChecksumAlgorithm is set so the
// SDK computes a trailing checksum over TLS.
func TestUploadPartForwardsClientChecksum(t *testing.T) {
	body := []byte("part-bytes")
	const crc32c = "QRUFTw=="

	t.Run("header crc32c", func(t *testing.T) {
		p, upstream := newChecksumTestProxy(t, "https://backend.test", nil)
		_, err := p.UploadPart(context.Background(), &s3.UploadPartInput{
			Bucket:            aws.String("bucket"),
			Key:               aws.String("key"),
			UploadId:          aws.String("upload-id"),
			PartNumber:        aws.Int32(1),
			ContentLength:     aws.Int64(int64(len(body))),
			Body:              unseekableReader{bytes.NewReader(body)},
			ChecksumAlgorithm: types.ChecksumAlgorithmCrc32c,
			ChecksumCRC32C:    aws.String(crc32c),
		})
		if err != nil {
			t.Fatalf("UploadPart: %v", err)
		}
		if got := upstream.header.Get("x-amz-checksum-crc32c"); got != crc32c {
			t.Errorf("x-amz-checksum-crc32c = %q, want %q (headers=%v)", got, crc32c, upstream.header)
		}
		if got := upstream.header.Get("x-amz-checksum-crc32"); got != "" {
			t.Errorf("unexpected sdk crc32 %q", got)
		}
	})

	t.Run("trailing crc32c", func(t *testing.T) {
		p, upstream := newChecksumTestProxy(t, "https://backend.test", nil)
		_, err := p.UploadPart(context.Background(), &s3.UploadPartInput{
			Bucket:            aws.String("bucket"),
			Key:               aws.String("key"),
			UploadId:          aws.String("upload-id"),
			PartNumber:        aws.Int32(1),
			ContentLength:     aws.Int64(int64(len(body))),
			Body:              unseekableReader{bytes.NewReader(body)},
			ChecksumAlgorithm: types.ChecksumAlgorithmCrc32c,
		})
		if err != nil {
			t.Fatalf("UploadPart: %v", err)
		}
		if got := upstream.header.Get("x-amz-trailer"); got != "x-amz-checksum-crc32c" {
			t.Errorf("x-amz-trailer = %q, want %q (headers=%v)", got, "x-amz-checksum-crc32c", upstream.header)
		}
		if got := upstream.header.Get("x-amz-checksum-crc32"); got != "" {
			t.Errorf("unexpected sdk crc32 %q", got)
		}
	})
}

func TestPutObjectChecksums(t *testing.T) {
	body := []byte("part-bytes")
	const crc32c = "QRUFTw=="
	cases := []struct {
		name           string
		endpoint       string
		contentMD5     *string
		checksumAlgo   types.ChecksumAlgorithm
		checksumCRC32C *string
	}{
		{name: "tls", endpoint: "https://backend.test"},
		{name: "plain http", endpoint: "http://backend.test"},
		{name: "content-md5", endpoint: "https://backend.test", contentMD5: aws.String("CY9rzUYh03PK3k6DJie09g==")},
		{name: "client crc32c", endpoint: "https://backend.test", checksumAlgo: types.ChecksumAlgorithmCrc32c, checksumCRC32C: aws.String(crc32c)},
		{name: "trailing crc32c", endpoint: "https://backend.test", checksumAlgo: types.ChecksumAlgorithmCrc32c},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			resp := http.Header{}
			resp.Set("x-amz-checksum-type", string(types.ChecksumTypeFullObject))
			p, upstream := newChecksumTestProxy(t, tt.endpoint, resp)
			input := s3response.PutObjectInput{
				Bucket:            aws.String("bucket"),
				Key:               aws.String("key"),
				ContentLength:     aws.Int64(int64(len(body))),
				ContentMD5:        tt.contentMD5,
				ChecksumAlgorithm: tt.checksumAlgo,
				ChecksumCRC32C:    tt.checksumCRC32C,
				Body:              unseekableReader{bytes.NewReader(body)},
			}
			out, err := p.PutObject(context.Background(), input)
			if err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			if out.ChecksumType != types.ChecksumTypeFullObject {
				t.Errorf("ChecksumType = %q, want %q", out.ChecksumType, types.ChecksumTypeFullObject)
			}
			switch {
			case tt.checksumAlgo == "":
				assertNoChecksumHeaders(t, upstream.header)
			case tt.checksumCRC32C != nil:
				if got := upstream.header.Get("x-amz-checksum-crc32c"); got != crc32c {
					t.Errorf("x-amz-checksum-crc32c = %q, want %q", got, crc32c)
				}
				if got := upstream.header.Get("x-amz-checksum-crc32"); got != "" {
					t.Errorf("unexpected SDK CRC32 %q", got)
				}
			default:
				if got := upstream.header.Get("x-amz-trailer"); got != "x-amz-checksum-crc32c" {
					t.Errorf("x-amz-trailer = %q, want %q (headers=%v)", got, "x-amz-checksum-crc32c", upstream.header)
				}
				if got := upstream.header.Get("x-amz-checksum-crc32"); got != "" {
					t.Errorf("unexpected SDK CRC32 %q", got)
				}
			}
			if got, want := upstream.header.Get("Content-MD5"), aws.ToString(tt.contentMD5); got != want {
				t.Errorf("Content-MD5 = %q, want %q", got, want)
			}
			if tt.checksumAlgo != "" && tt.checksumCRC32C == nil {
				if !bytes.Contains(upstream.body, body) {
					t.Errorf("upstream trailing body %q does not contain %q", upstream.body, body)
				}
			} else if !bytes.Equal(upstream.body, body) {
				t.Errorf("upstream body = %q, want %q", upstream.body, body)
			}
		})
	}
}

// A zero x-amz-if-match-size or a year-0001 x-amz-if-match-* date is a
// condition the upstream fails unless the object matches it, so it is
// forwarded like any other value.
func TestDeleteObjectForwardsZeroPreconditions(t *testing.T) {
	p, capture := newCaptureProxy(t)
	capture.respStatus = http.StatusNoContent

	_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket:                  aws.String("bucket"),
		Key:                     aws.String("key"),
		IfMatchLastModifiedTime: &time.Time{},
		IfMatchSize:             aws.Int64(0),
	})
	assert.NoError(t, err)
	assert.Equal(t, []string{"Mon, 01 Jan 0001 00:00:00 GMT"},
		capture.header.Values("X-Amz-If-Match-Last-Modified-Time"))
	assert.Equal(t, []string{"0"}, capture.header.Values("X-Amz-If-Match-Size"))
}

func TestAbortMultipartUploadForwardsZeroInitiatedTime(t *testing.T) {
	p, capture := newCaptureProxy(t)
	capture.respStatus = http.StatusNoContent

	err := p.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{
		Bucket:               aws.String("bucket"),
		Key:                  aws.String("key"),
		UploadId:             aws.String("upload-id"),
		IfMatchInitiatedTime: &time.Time{},
	})
	assert.NoError(t, err)
	assert.Equal(t, []string{"Mon, 01 Jan 0001 00:00:00 GMT"},
		capture.header.Values("X-Amz-If-Match-Initiated-Time"))
}

func TestGetPart(t *testing.T) {
	input := func() *s3.GetPartInput {
		return &s3.GetPartInput{
			Bucket:     aws.String("test-bucket"),
			Key:        aws.String("obj"),
			UploadId:   aws.String("upload-id"),
			PartNumber: aws.Int32(2),
			Range:      aws.String(""),
		}
	}

	t.Run("passes the part on", func(t *testing.T) {
		p, capture := newCaptureProxy(t)
		capture.respHeader.Set("ETag", `"etag"`)
		capture.respHeader.Set("x-amz-multipart-upload-status", "COMPLETED")
		capture.respHeader.Set("x-amz-version-id", "version-id")
		capture.respBody = "part data"

		out, err := p.GetPart(context.Background(), input())
		if err != nil {
			t.Fatalf("GetPart: %v", err)
		}
		defer out.Body.Close()

		if out.MultipartUploadStatus != types.MultipartUploadStatusCompleted {
			t.Errorf("expected status %v, got %v", types.MultipartUploadStatusCompleted, out.MultipartUploadStatus)
		}
		if aws.ToString(out.VersionId) != "version-id" || aws.ToString(out.ETag) != `"etag"` {
			t.Errorf("unexpected version id %q or etag %q", aws.ToString(out.VersionId), aws.ToString(out.ETag))
		}
		body, err := io.ReadAll(out.Body)
		if err != nil || string(body) != "part data" {
			t.Errorf("expected the part data, got %q: %v", body, err)
		}
		if !capture.query.Has("part") || capture.query.Get("partNumber") != "2" || capture.query.Get("uploadId") != "upload-id" {
			t.Errorf("unexpected query %v", capture.query)
		}
	})

	// The output tells the caller that the upload exists, and that the
	// request is to be authorized before the error is reported
	for _, tt := range []struct {
		code       string
		status     int
		wantOutput bool
	}{
		{"NoSuchUpload", http.StatusNotFound, false},
		{"NoSuchBucket", http.StatusNotFound, false},
		{"AccessDenied", http.StatusForbidden, false},
		{"NoSuchPart", http.StatusNotFound, true},
		{"InvalidRange", http.StatusRequestedRangeNotSatisfiable, true},
		{"UnsupportedOperation", http.StatusMethodNotAllowed, true},
		{"InvalidObjectState", http.StatusForbidden, true},
	} {
		t.Run(tt.code, func(t *testing.T) {
			p, capture := newCaptureProxy(t)
			capture.respStatus = tt.status
			capture.respBody = `<Error><Code>` + tt.code + `</Code><Message>message</Message></Error>`

			out, err := p.GetPart(context.Background(), input())
			if (out != nil) != tt.wantOutput {
				t.Fatalf("expected an output to be %v, got %+v", tt.wantOutput, out)
			}

			wantErr := s3err.APIError{Code: tt.code, Description: "message", HTTPStatusCode: tt.status}
			serr, ok := err.(s3err.S3Error)
			if !ok || serr.BaseError() != wantErr {
				t.Fatalf("expected %+v, got %T: %+v", wantErr, err, err)
			}

			switch tt.code {
			case "NoSuchUpload":
				uploadErr, ok := err.(s3err.NoSuchUploadError)
				if !ok || uploadErr.UploadId != "upload-id" {
					t.Errorf("expected the upload id in the error, got %T: %+v", err, err)
				}
			case "NoSuchPart":
				partErr, ok := err.(s3err.NoSuchPartError)
				if !ok || partErr.UploadId != "upload-id" || partErr.PartNumber != 2 {
					t.Errorf("expected the upload id and part number in the error, got %T: %+v", err, err)
				}
			}
		})
	}
}

// A zero max-keys, max-uploads or max-parts is a value the client asked for
// (the api layer fills in the default when it is absent), so it has to reach
// the backend, which would otherwise answer with a full page.
func TestListingsForwardZeroLimit(t *testing.T) {
	ctx := context.Background()
	bucket, key := aws.String("test-bucket"), aws.String("obj")
	zero := func() *int32 { return aws.Int32(0) }

	query := func(name string) func(*captureHTTPClient) string {
		return func(c *captureHTTPClient) string { return c.query.Get(name) }
	}
	header := func(name string) func(*captureHTTPClient) string {
		return func(c *captureHTTPClient) string { return c.header.Get(name) }
	}

	tests := []struct {
		name string
		sent func(*captureHTTPClient) string
		call func(*S3Proxy) error
	}{
		{"ListObjects", query("max-keys"), func(p *S3Proxy) error {
			_, err := p.ListObjects(ctx, &s3.ListObjectsInput{Bucket: bucket, MaxKeys: zero()})
			return err
		}},
		{"ListObjectsV2", query("max-keys"), func(p *S3Proxy) error {
			_, err := p.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: bucket, MaxKeys: zero()})
			return err
		}},
		{"ListObjectVersions", query("max-keys"), func(p *S3Proxy) error {
			_, err := p.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: bucket, MaxKeys: zero()})
			return err
		}},
		{"ListMultipartUploads", query("max-uploads"), func(p *S3Proxy) error {
			_, err := p.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: bucket, MaxUploads: zero()})
			return err
		}},
		{"ListParts", query("max-parts"), func(p *S3Proxy) error {
			_, err := p.ListParts(ctx, &s3.ListPartsInput{Bucket: bucket, Key: key, UploadId: aws.String("id"), MaxParts: zero()})
			return err
		}},
		{"GetObjectAttributes", header("X-Amz-Max-Parts"), func(p *S3Proxy) error {
			_, err := p.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
				Bucket:           bucket,
				Key:              key,
				ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesObjectParts},
				MaxParts:         zero(),
			})
			return err
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, capture := newCaptureProxy(t)
			if err := tt.call(p); err != nil {
				t.Fatal(err)
			}
			if got := tt.sent(capture); got != "0" {
				t.Errorf("expected a zero limit to be sent, got %q", got)
			}
		})
	}
}

func TestListPartsMapsZeroLimitPage(t *testing.T) {
	p, capture := newCaptureProxy(t)
	capture.respBody = `<ListPartsResult><Bucket>test-bucket</Bucket><Key>obj</Key><UploadId>id</UploadId>` +
		`<PartNumberMarker>0</PartNumberMarker><NextPartNumberMarker>0</NextPartNumberMarker>` +
		`<MaxParts>0</MaxParts><IsTruncated>false</IsTruncated></ListPartsResult>`

	res, err := p.ListParts(context.Background(), &s3.ListPartsInput{
		Bucket:   aws.String("test-bucket"),
		Key:      aws.String("obj"),
		UploadId: aws.String("id"),
		MaxParts: aws.Int32(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Bucket != "test-bucket" || res.Key != "obj" || res.UploadID != "id" {
		t.Errorf("unexpected upload identity: %+v", res)
	}
	if res.MaxParts != 0 || res.IsTruncated || len(res.Parts) != 0 ||
		res.PartNumberMarker != 0 || res.NextPartNumberMarker != 0 {
		t.Errorf("expected an empty, not truncated page, got %+v", res)
	}
}

// The api layer leaves MpuObjectSize nil without x-amz-mp-object-size, so a
// zero was sent by the client and the backend has to validate it.
func TestCompleteMultipartUploadForwardsZeroObjectSize(t *testing.T) {
	p, capture := newCaptureProxy(t)
	capture.respBody = `<CompleteMultipartUploadResult></CompleteMultipartUploadResult>`

	_, _, err := p.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket:        aws.String("test-bucket"),
		Key:           aws.String("obj"),
		UploadId:      aws.String("id"),
		MpuObjectSize: aws.Int64(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := capture.header.Get("X-Amz-Mp-Object-Size"); got != "0" {
		t.Errorf("expected x-amz-mp-object-size=0 to be sent, got %q", got)
	}
}

func TestNotModifiedReturnsHeaders(t *testing.T) {
	lastMod := time.Date(2026, time.December, 1, 10, 0, 0, 0, time.UTC)
	retainUntil := time.Date(2027, time.January, 15, 12, 30, 0, 0, time.UTC)
	respHeader := http.Header{
		"Etag":                                {`"abc123"`},
		"Last-Modified":                       {lastMod.Format(http.TimeFormat)},
		"Cache-Control":                       {"public, max-age=60"},
		"Expires":                             {"Wed, 02 Dec 2026 10:00:00 GMT"},
		"X-Amz-Website-Redirect-Location":     {"/moved.html"},
		"X-Amz-Version-Id":                    {"v1"},
		"X-Amz-Storage-Class":                 {"STANDARD_IA"},
		"X-Amz-Tagging-Count":                 {"3"},
		"X-Amz-Mp-Parts-Count":                {"4"},
		"X-Amz-Object-Lock-Mode":              {"COMPLIANCE"},
		"X-Amz-Object-Lock-Legal-Hold":        {"ON"},
		"X-Amz-Object-Lock-Retain-Until-Date": {retainUntil.Format(time.RFC3339)},
		"X-Amz-Restore":                       {`ongoing-request="false"`},
		"X-Amz-Meta-Color":                    {"blue"},
	}

	t.Run("GetObject", func(t *testing.T) {
		p, capture := newCaptureProxy(t)
		capture.respStatus = http.StatusNotModified
		capture.respHeader = respHeader

		out, err := p.GetObject(context.Background(), &s3.GetObjectInput{
			Bucket:      aws.String("test-bucket"),
			Key:         aws.String("obj"),
			IfNoneMatch: aws.String(`"abc123"`),
		})
		assert.Equal(t, s3err.GetAPIError(s3err.ErrNotModified), err)
		if assert.NotNil(t, out) {
			assert.Equal(t, `"abc123"`, aws.ToString(out.ETag))
			if assert.NotNil(t, out.LastModified) {
				assert.True(t, lastMod.Equal(*out.LastModified))
			}
			assert.Equal(t, "public, max-age=60", aws.ToString(out.CacheControl))
			assert.Equal(t, "Wed, 02 Dec 2026 10:00:00 GMT", aws.ToString(out.ExpiresString))
			assert.Equal(t, "/moved.html", aws.ToString(out.WebsiteRedirectLocation))
			assert.Equal(t, "v1", aws.ToString(out.VersionId))
			assert.Equal(t, types.StorageClassStandardIa, out.StorageClass)
			assert.Equal(t, int32(3), aws.ToInt32(out.TagCount))
			assert.Equal(t, int32(4), aws.ToInt32(out.PartsCount))
			assert.Equal(t, types.ObjectLockModeCompliance, out.ObjectLockMode)
			assert.Equal(t, types.ObjectLockLegalHoldStatusOn, out.ObjectLockLegalHoldStatus)
			if assert.NotNil(t, out.ObjectLockRetainUntilDate) {
				assert.True(t, retainUntil.Equal(*out.ObjectLockRetainUntilDate))
			}
			assert.Equal(t, `ongoing-request="false"`, aws.ToString(out.Restore))
			assert.Equal(t, map[string]string{"color": "blue"}, out.Metadata)
		}
	})

	t.Run("HeadObject", func(t *testing.T) {
		p, capture := newCaptureProxy(t)
		capture.respStatus = http.StatusNotModified
		capture.respHeader = respHeader

		out, err := p.HeadObject(context.Background(), &s3.HeadObjectInput{
			Bucket:      aws.String("test-bucket"),
			Key:         aws.String("obj"),
			IfNoneMatch: aws.String(`"abc123"`),
		})
		assert.Equal(t, s3err.GetAPIError(s3err.ErrNotModified), err)
		if assert.NotNil(t, out) {
			assert.Equal(t, `"abc123"`, aws.ToString(out.ETag))
			if assert.NotNil(t, out.LastModified) {
				assert.True(t, lastMod.Equal(*out.LastModified))
			}
			assert.Equal(t, "public, max-age=60", aws.ToString(out.CacheControl))
			assert.Equal(t, "Wed, 02 Dec 2026 10:00:00 GMT", aws.ToString(out.ExpiresString))
			assert.Equal(t, "/moved.html", aws.ToString(out.WebsiteRedirectLocation))
			assert.Equal(t, "v1", aws.ToString(out.VersionId))
			assert.Equal(t, types.StorageClassStandardIa, out.StorageClass)
			assert.Equal(t, int32(3), aws.ToInt32(out.TagCount))
			assert.Equal(t, int32(4), aws.ToInt32(out.PartsCount))
			assert.Equal(t, types.ObjectLockModeCompliance, out.ObjectLockMode)
			assert.Equal(t, types.ObjectLockLegalHoldStatusOn, out.ObjectLockLegalHoldStatus)
			if assert.NotNil(t, out.ObjectLockRetainUntilDate) {
				assert.True(t, retainUntil.Equal(*out.ObjectLockRetainUntilDate))
			}
			assert.Equal(t, `ongoing-request="false"`, aws.ToString(out.Restore))
			assert.Equal(t, map[string]string{"color": "blue"}, out.Metadata)
		}
	})
}
