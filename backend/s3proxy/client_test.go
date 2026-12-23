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

package s3proxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3response"
)

// upstreamTargets records the host and the path of the requests sent to the
// upstream, and answers them with status (200 when unset) and no body.
type upstreamTargets struct {
	status  int
	targets []string
}

func (u *upstreamTargets) Do(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		if _, err := io.Copy(io.Discard, req.Body); err != nil {
			return nil, err
		}
	}
	u.targets = append(u.targets, req.URL.Host+req.URL.EscapedPath())
	status := u.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

func newTargetsProxyWithClient(t *testing.T, pathStyle bool) (*S3Proxy, *upstreamTargets) {
	t.Helper()
	upstream := &upstreamTargets{}
	p, err := NewWithClient(context.Background(), s3.New(s3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String("http://backend.test"),
		UsePathStyle: pathStyle,
		Credentials:  credentials.NewStaticCredentialsProvider("access", "secret", ""),
		HTTPClient:   upstream,
	}), "")
	if err != nil {
		t.Fatalf("NewWithClient: %v", err)
	}
	return p, upstream
}

func newTargetsProxy(t *testing.T, endpoint string, pathStyle bool) (*S3Proxy, *upstreamTargets) {
	t.Helper()
	p, err := New(context.Background(), "access", "secret", endpoint, "us-east-1", "",
		false, false, false, false, pathStyle, false, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	upstream := &upstreamTargets{}
	p.client = s3.New(p.client.Options(), func(o *s3.Options) { o.HTTPClient = upstream })
	return p, upstream
}

// S3 rejects a virtual-hosted-style path whose ".." segments climb above the
// root, but takes the same key in a path-style path, so these keys, and no
// others, are addressed path style on a virtual-hosted-style client.
func TestClimbingKeysAddressedPathStyle(t *testing.T) {
	const (
		vhost     = "bucket.backend.test/"
		pathStyle = "backend.test/bucket/"
		awsVhost  = "bucket.s3.us-east-1.amazonaws.com/"
		awsPath   = "s3.us-east-1.amazonaws.com/bucket/"
	)
	keys := []struct {
		key    string
		sent   string
		climbs bool
	}{
		{"key", "key", false},
		{"a/../key", "a/../key", false},
		{"a/..", "a/..", false},
		{"./key", "./key", false},
		{"..key", "..key", false},
		{"..", "..", true},
		{"../", "../", true},
		{"../key", "../key", true},
		{"../other/key", "../other/key", true},
		{"./../key", "./../key", true},
		{"/../key", "/../key", true},
		{"a/../../key", "a/../../key", true},
		{"a//../../key", "a//../../key", true},
		{"..\\key", "..%5Ckey", true},
	}

	for _, tt := range []struct {
		name         string
		proxy        func(*testing.T) (*S3Proxy, *upstreamTargets)
		root         string
		climbingRoot string
	}{
		{"virtual-hosted-style client", func(t *testing.T) (*S3Proxy, *upstreamTargets) {
			return newTargetsProxyWithClient(t, false)
		}, vhost, pathStyle},
		{"path-style client", func(t *testing.T) (*S3Proxy, *upstreamTargets) {
			return newTargetsProxyWithClient(t, true)
		}, pathStyle, pathStyle},
		{"virtual-hosted-style endpoint", func(t *testing.T) (*S3Proxy, *upstreamTargets) {
			return newTargetsProxy(t, "http://backend.test", false)
		}, vhost, pathStyle},
		{"path-style endpoint", func(t *testing.T) (*S3Proxy, *upstreamTargets) {
			return newTargetsProxy(t, "http://backend.test", true)
		}, pathStyle, pathStyle},
		{"default endpoint", func(t *testing.T) (*S3Proxy, *upstreamTargets) {
			return newTargetsProxy(t, "", false)
		}, awsVhost, awsPath},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, upstream := tt.proxy(t)
			for _, k := range keys {
				upstream.targets = nil
				_, err := p.GetObject(context.Background(), &s3.GetObjectInput{
					Bucket: aws.String("bucket"),
					Key:    aws.String(k.key),
				})
				if err != nil {
					t.Errorf("%q: %v", k.key, err)
					continue
				}
				want := tt.root + k.sent
				if k.climbs {
					want = tt.climbingRoot + k.sent
				}
				if len(upstream.targets) != 1 || upstream.targets[0] != want {
					t.Errorf("%q: sent to %q, want %q", k.key, upstream.targets, want)
				}
			}
		})
	}
}

// The SDK gives the endpoint resolver the key of some object operations only,
// so each one the backend sends is checked.
func TestClimbingKeyAddressedPathStyleInEveryOperation(t *testing.T) {
	var (
		ctx    = context.Background()
		bucket = aws.String("bucket")
		key    = aws.String("../key")
		id     = aws.String("upload-id")
		source = aws.String("bucket/source")
	)

	for _, tt := range []struct {
		name string
		call func(*S3Proxy)
	}{
		{"PutObject", func(p *S3Proxy) {
			p.PutObject(ctx, s3response.PutObjectInput{Bucket: bucket, Key: key, Body: strings.NewReader("")})
		}},
		{"HeadObject", func(p *S3Proxy) {
			p.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key})
		}},
		{"GetObject", func(p *S3Proxy) {
			p.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key})
		}},
		{"GetPart", func(p *S3Proxy) {
			p.GetPart(ctx, &s3.GetPartInput{Bucket: bucket, Key: key, UploadId: id, PartNumber: aws.Int32(1)})
		}},
		{"GetObjectAttributes", func(p *S3Proxy) {
			p.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
				Bucket:           bucket,
				Key:              key,
				ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
			})
		}},
		{"CopyObject", func(p *S3Proxy) {
			p.CopyObject(ctx, s3response.CopyObjectInput{Bucket: bucket, Key: key, CopySource: source})
		}},
		{"DeleteObject", func(p *S3Proxy) {
			p.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: key})
		}},
		{"PutObjectTagging", func(p *S3Proxy) {
			p.PutObjectTagging(ctx, *bucket, *key, "", map[string]string{"k": "v"})
		}},
		{"GetObjectTagging", func(p *S3Proxy) {
			p.GetObjectTagging(ctx, *bucket, *key, "")
		}},
		{"DeleteObjectTagging", func(p *S3Proxy) {
			p.DeleteObjectTagging(ctx, *bucket, *key, "")
		}},
		{"CreateMultipartUpload", func(p *S3Proxy) {
			p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{Bucket: bucket, Key: key})
		}},
		{"UploadPart", func(p *S3Proxy) {
			p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket: bucket, Key: key, UploadId: id, PartNumber: aws.Int32(1), Body: strings.NewReader(""),
			})
		}},
		{"UploadPartCopy", func(p *S3Proxy) {
			p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket: bucket, Key: key, UploadId: id, PartNumber: aws.Int32(1), CopySource: source,
			})
		}},
		{"ListParts", func(p *S3Proxy) {
			p.ListParts(ctx, &s3.ListPartsInput{Bucket: bucket, Key: key, UploadId: id})
		}},
		{"CompleteMultipartUpload", func(p *S3Proxy) {
			p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{Bucket: bucket, Key: key, UploadId: id})
		}},
		{"AbortMultipartUpload", func(p *S3Proxy) {
			p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: bucket, Key: key, UploadId: id})
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, upstream := newTargetsProxyWithClient(t, false)
			// only the request matters, and an error spares the backend
			// from mapping an empty output
			upstream.status = http.StatusBadRequest
			tt.call(p)

			if len(upstream.targets) == 0 {
				t.Fatal("no request reached the upstream")
			}
			for _, target := range upstream.targets {
				if want := "backend.test/bucket/../key"; target != want {
					t.Errorf("sent to %q, want %q", target, want)
				}
			}
		})
	}
}
