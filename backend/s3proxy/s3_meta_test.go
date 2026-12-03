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
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/s3err"
)

const testMetaBucket = "vgwmeta"

// fakeS3 is a minimal in-memory upstream: bucket create/head/delete and
// object put/get/delete, enough for the meta bucket handling.
type fakeS3 struct {
	buckets map[string]map[string][]byte
	// headStatus, when set, answers every HeadBucket with this status
	headStatus int
	// deleteObjectStatus, when set, answers every DeleteObject with this status
	deleteObjectStatus int
}

func newFakeS3() *fakeS3 {
	return &fakeS3{buckets: map[string]map[string][]byte{
		testMetaBucket: {},
	}}
}

func xmlErr(req *http.Request, status int, code string) *http.Response {
	body := fmt.Sprintf("<Error><Code>%s</Code><Message>%s</Message></Error>", code, code)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/xml"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func (f *fakeS3) Do(req *http.Request) (*http.Response, error) {
	resp := func(status int, body []byte) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader(string(body))),
			Request:    req,
		}, nil
	}

	bucket, key, _ := strings.Cut(strings.TrimPrefix(req.URL.Path, "/"), "/")
	objs, exists := f.buckets[bucket]

	if key == "" {
		switch req.Method {
		case http.MethodHead:
			if f.headStatus != 0 {
				return resp(f.headStatus, nil)
			}
			if !exists {
				return resp(http.StatusNotFound, nil)
			}
			return resp(http.StatusOK, nil)
		case http.MethodPut:
			if exists {
				return xmlErr(req, http.StatusConflict, "BucketAlreadyOwnedByYou"), nil
			}
			f.buckets[bucket] = map[string][]byte{}
			return resp(http.StatusOK, nil)
		case http.MethodDelete:
			if !exists {
				return xmlErr(req, http.StatusNotFound, "NoSuchBucket"), nil
			}
			if len(objs) != 0 {
				return xmlErr(req, http.StatusConflict, "BucketNotEmpty"), nil
			}
			delete(f.buckets, bucket)
			return resp(http.StatusNoContent, nil)
		}
		return nil, fmt.Errorf("unexpected bucket request %s %s", req.Method, req.URL)
	}

	if !exists {
		return xmlErr(req, http.StatusNotFound, "NoSuchBucket"), nil
	}
	switch req.Method {
	case http.MethodPut:
		data, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		objs[key] = data
		return resp(http.StatusOK, nil)
	case http.MethodGet:
		data, ok := objs[key]
		if !ok {
			return xmlErr(req, http.StatusNotFound, "NoSuchKey"), nil
		}
		return resp(http.StatusOK, data)
	case http.MethodDelete:
		if f.deleteObjectStatus != 0 {
			return xmlErr(req, f.deleteObjectStatus, "InternalError"), nil
		}
		// like S3, deleting a missing key succeeds
		delete(objs, key)
		return resp(http.StatusNoContent, nil)
	}
	return nil, fmt.Errorf("unexpected object request %s %s", req.Method, req.URL)
}

func (f *fakeS3) metaKeys() []string {
	keys := []string{}
	for k := range f.buckets[testMetaBucket] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func newMetaProxy(t *testing.T) (*S3Proxy, *fakeS3) {
	t.Helper()
	fake := newFakeS3()
	client := s3.New(s3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String("http://backend.test"),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("access", "secret", ""),
		HTTPClient:   fake,
		// keep the tests fast and deterministic on injected 500s
		RetryMaxAttempts: 1,
	})
	p, err := NewWithClient(context.Background(), client, testMetaBucket)
	if err != nil {
		t.Fatalf("NewWithClient: %v", err)
	}
	return p, fake
}

func acctCtx(access string) context.Context {
	//lint:ignore SA1029 the backend reads the account under this string key
	return context.WithValue(context.Background(), "account", auth.Account{Access: access})
}

func aclFor(owner string) []byte {
	return []byte(`{"Owner":"` + owner + `","Grantees":[]}`)
}

func createBucket(ctx context.Context, p *S3Proxy, bucket, owner string) error {
	return p.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}, aclFor(owner))
}

func assertKeys(t *testing.T, got []string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("meta bucket keys: got %q, want %q", got, want)
	}
}

func assertAPIErr(t *testing.T, err error, code string) {
	t.Helper()
	var apiErr s3err.APIError
	var bucketErr s3err.BucketError
	if errors.As(err, &bucketErr) {
		apiErr = bucketErr.APIError
	} else if !errors.As(err, &apiErr) {
		t.Fatalf("expected %s error, got %v", code, err)
	}
	if apiErr.Code != code {
		t.Fatalf("expected %s error, got %v", code, err)
	}
}

func TestDeleteBucketRemovesMetaObjects(t *testing.T) {
	p, fake := newMetaProxy(t)
	ctx := acctCtx("user")

	if err := createBucket(ctx, p, "leaky", "user"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := p.PutBucketCors(ctx, "leaky", []byte("cors")); err != nil {
		t.Fatalf("PutBucketCors: %v", err)
	}
	if err := p.PutBucketPolicy(ctx, "leaky", []byte("policy")); err != nil {
		t.Fatalf("PutBucketPolicy: %v", err)
	}
	if err := p.PutBucketWebsite(ctx, "leaky", []byte("website")); err != nil {
		t.Fatalf("PutBucketWebsite: %v", err)
	}
	assertKeys(t, fake.metaKeys(),
		"vgw-meta-acl-leaky", "vgw-meta-cors-leaky", "vgw-meta-policy-leaky", "vgw-meta-website-leaky")

	if err := p.DeleteBucket(ctx, "leaky"); err != nil {
		t.Fatalf("DeleteBucket: %v", err)
	}
	assertKeys(t, fake.metaKeys())

	if err := createBucket(ctx, p, "leaky", "user"); err != nil {
		t.Fatalf("recreate CreateBucket: %v", err)
	}
	assertKeys(t, fake.metaKeys(), "vgw-meta-acl-leaky")
}

func TestDeleteBucketNotEmptyKeepsMetaObjects(t *testing.T) {
	p, fake := newMetaProxy(t)
	ctx := acctCtx("user")

	if err := createBucket(ctx, p, "full", "user"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := p.PutBucketCors(ctx, "full", []byte("cors")); err != nil {
		t.Fatalf("PutBucketCors: %v", err)
	}
	fake.buckets["full"]["obj"] = []byte("data")

	assertAPIErr(t, p.DeleteBucket(ctx, "full"), "BucketNotEmpty")
	assertKeys(t, fake.metaKeys(), "vgw-meta-acl-full", "vgw-meta-cors-full")
	if got := string(fake.buckets[testMetaBucket]["vgw-meta-acl-full"]); got != string(aclFor("user")) {
		t.Fatalf("acl changed: %q", got)
	}
}

func TestDeleteBucketReportsMetaCleanupFailure(t *testing.T) {
	p, fake := newMetaProxy(t)
	ctx := acctCtx("user")

	if err := createBucket(ctx, p, "bkt", "user"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	fake.deleteObjectStatus = http.StatusInternalServerError

	assertAPIErr(t, p.DeleteBucket(ctx, "bkt"), "InternalError")
	assertKeys(t, fake.metaKeys(), "vgw-meta-acl-bkt")
}

func TestCreateBucketRemovesStaleMetaObjects(t *testing.T) {
	p, fake := newMetaProxy(t)
	meta := fake.buckets[testMetaBucket]
	meta["vgw-meta-acl-gone"] = aclFor("olduser")
	meta["vgw-meta-policy-gone"] = []byte("policy")
	meta["vgw-meta-cors-gone"] = []byte("cors")
	meta["vgw-meta-website-gone"] = []byte("website")

	if err := createBucket(acctCtx("newuser"), p, "gone", "newuser"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, ok := fake.buckets["gone"]; !ok {
		t.Fatal("bucket not created upstream")
	}
	assertKeys(t, fake.metaKeys(), "vgw-meta-acl-gone")
	if got := string(meta["vgw-meta-acl-gone"]); got != string(aclFor("newuser")) {
		t.Fatalf("acl: got %q, want the new owner's", got)
	}
}

func TestCreateBucketExistingBucketConflicts(t *testing.T) {
	p, fake := newMetaProxy(t)

	if err := createBucket(acctCtx("owner"), p, "taken", "owner"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := p.PutBucketCors(acctCtx("owner"), "taken", []byte("cors")); err != nil {
		t.Fatalf("PutBucketCors: %v", err)
	}

	assertAPIErr(t, createBucket(acctCtx("owner"), p, "taken", "owner"), "BucketAlreadyOwnedByYou")
	assertAPIErr(t, createBucket(acctCtx("other"), p, "taken", "other"), "BucketAlreadyExists")
	assertKeys(t, fake.metaKeys(), "vgw-meta-acl-taken", "vgw-meta-cors-taken")
	if got := string(fake.buckets[testMetaBucket]["vgw-meta-acl-taken"]); got != string(aclFor("owner")) {
		t.Fatalf("acl changed: %q", got)
	}
}

func TestCreateBucketKeepsMetaOnHeadBucketError(t *testing.T) {
	p, fake := newMetaProxy(t)
	meta := fake.buckets[testMetaBucket]
	meta["vgw-meta-acl-unknown"] = aclFor("olduser")
	meta["vgw-meta-cors-unknown"] = []byte("cors")
	fake.headStatus = http.StatusInternalServerError

	if err := createBucket(acctCtx("newuser"), p, "unknown", "newuser"); err == nil {
		t.Fatal("CreateBucket succeeded despite the HeadBucket failure")
	}
	if _, ok := fake.buckets["unknown"]; ok {
		t.Fatal("bucket created upstream")
	}
	assertKeys(t, fake.metaKeys(), "vgw-meta-acl-unknown", "vgw-meta-cors-unknown")
}
