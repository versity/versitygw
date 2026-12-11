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
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/s3err"
)

const testMetaBucket = "vgwmeta"

// metaFakeS3 is a minimal in-memory upstream: bucket create/head/delete and
// object put/get/delete, enough for the meta bucket handling.
type metaFakeS3 struct {
	buckets map[string]map[string][]byte
	// headStatus, when set, answers every HeadBucket with this status
	headStatus int
	// deleteObjectStatus, when set, answers every DeleteObject with this status
	deleteObjectStatus int
	// deleteObjectFailPrefix, when set, fails the DeleteObject calls for
	// the keys with this prefix with a 500
	deleteObjectFailPrefix string
	// getObjectStatus, when set, answers every GetObject with this status
	getObjectStatus int
}

func newMetaFakeS3() *metaFakeS3 {
	return &metaFakeS3{buckets: map[string]map[string][]byte{
		testMetaBucket: {},
	}}
}

func metaXMLErr(req *http.Request, status int, code string) *http.Response {
	body := fmt.Sprintf("<Error><Code>%s</Code><Message>%s</Message></Error>", code, code)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/xml"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func (f *metaFakeS3) Do(req *http.Request) (*http.Response, error) {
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
				return metaXMLErr(req, http.StatusConflict, "BucketAlreadyOwnedByYou"), nil
			}
			f.buckets[bucket] = map[string][]byte{}
			return resp(http.StatusOK, nil)
		case http.MethodDelete:
			if !exists {
				return metaXMLErr(req, http.StatusNotFound, "NoSuchBucket"), nil
			}
			if len(objs) != 0 {
				return metaXMLErr(req, http.StatusConflict, "BucketNotEmpty"), nil
			}
			delete(f.buckets, bucket)
			return resp(http.StatusNoContent, nil)
		}
		return nil, fmt.Errorf("unexpected bucket request %s %s", req.Method, req.URL)
	}

	if !exists {
		return metaXMLErr(req, http.StatusNotFound, "NoSuchBucket"), nil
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
		if f.getObjectStatus != 0 {
			return metaXMLErr(req, f.getObjectStatus, "ServiceUnavailable"), nil
		}
		data, ok := objs[key]
		if !ok {
			return metaXMLErr(req, http.StatusNotFound, "NoSuchKey"), nil
		}
		return resp(http.StatusOK, data)
	case http.MethodDelete:
		if f.deleteObjectStatus != 0 {
			return metaXMLErr(req, f.deleteObjectStatus, "InternalError"), nil
		}
		if f.deleteObjectFailPrefix != "" && strings.HasPrefix(key, f.deleteObjectFailPrefix) {
			return metaXMLErr(req, http.StatusInternalServerError, "InternalError"), nil
		}
		// like S3, deleting a missing key succeeds
		delete(objs, key)
		return resp(http.StatusNoContent, nil)
	}
	return nil, fmt.Errorf("unexpected object request %s %s", req.Method, req.URL)
}

func (f *metaFakeS3) metaKeys() []string {
	keys := []string{}
	for k := range f.buckets[testMetaBucket] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func newMetaProxy(t *testing.T) (*S3Proxy, *metaFakeS3) {
	t.Helper()
	fake := newMetaFakeS3()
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

func metaAcctCtx(access string) context.Context {
	//lint:ignore SA1029 the backend reads the account under this string key
	return context.WithValue(context.Background(), "account", auth.Account{Access: access})
}

func metaACLFor(owner string) []byte {
	return []byte(`{"Owner":"` + owner + `","Grantees":[]}`)
}

func metaCreateBucket(ctx context.Context, p *S3Proxy, bucket, owner string) error {
	return p.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}, metaACLFor(owner))
}

func metaAssertKeys(t *testing.T, got []string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("meta bucket keys: got %q, want %q", got, want)
	}
}

func metaAssertAPIErr(t *testing.T, err error, code string) {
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
	ctx := metaAcctCtx("user")

	if err := metaCreateBucket(ctx, p, "leaky", "user"); err != nil {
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
	metaAssertKeys(t, fake.metaKeys(),
		"vgw-meta-acl-leaky", "vgw-meta-cors-leaky", "vgw-meta-policy-leaky", "vgw-meta-website-leaky")

	if err := p.DeleteBucket(ctx, "leaky"); err != nil {
		t.Fatalf("DeleteBucket: %v", err)
	}
	metaAssertKeys(t, fake.metaKeys())

	if err := metaCreateBucket(ctx, p, "leaky", "user"); err != nil {
		t.Fatalf("recreate CreateBucket: %v", err)
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-leaky")
}

func TestDeleteBucketNotEmptyKeepsMetaObjects(t *testing.T) {
	p, fake := newMetaProxy(t)
	ctx := metaAcctCtx("user")

	if err := metaCreateBucket(ctx, p, "full", "user"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := p.PutBucketCors(ctx, "full", []byte("cors")); err != nil {
		t.Fatalf("PutBucketCors: %v", err)
	}
	fake.buckets["full"]["obj"] = []byte("data")

	metaAssertAPIErr(t, p.DeleteBucket(ctx, "full"), "BucketNotEmpty")
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-full", "vgw-meta-cors-full")
	if got := string(fake.buckets[testMetaBucket]["vgw-meta-acl-full"]); got != string(metaACLFor("user")) {
		t.Fatalf("acl changed: %q", got)
	}
}

func TestDeleteBucketIgnoresMetaCleanupFailure(t *testing.T) {
	p, fake := newMetaProxy(t)
	ctx := metaAcctCtx("user")

	if err := metaCreateBucket(ctx, p, "bkt", "user"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	fake.deleteObjectStatus = http.StatusInternalServerError

	// the upstream bucket is gone, so the delete is reported as done
	if err := p.DeleteBucket(ctx, "bkt"); err != nil {
		t.Fatalf("DeleteBucket: %v", err)
	}
	if _, ok := fake.buckets["bkt"]; ok {
		t.Fatal("bucket still exists upstream")
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-bkt")

	// the next create removes the leftovers
	fake.deleteObjectStatus = 0
	if err := metaCreateBucket(metaAcctCtx("other"), p, "bkt", "other"); err != nil {
		t.Fatalf("recreate CreateBucket: %v", err)
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-bkt")
	if got := string(fake.buckets[testMetaBucket]["vgw-meta-acl-bkt"]); got != string(metaACLFor("other")) {
		t.Fatalf("acl: got %q, want the new owner's", got)
	}
}

func TestDeleteBucketPartialMetaCleanupKeepsACL(t *testing.T) {
	p, fake := newMetaProxy(t)
	ctx := metaAcctCtx("user")

	if err := metaCreateBucket(ctx, p, "part", "user"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	for _, put := range []func(context.Context, string, []byte) error{
		p.PutBucketPolicy, p.PutBucketCors, p.PutBucketWebsite,
	} {
		if err := put(ctx, "part", []byte("config")); err != nil {
			t.Fatalf("put config: %v", err)
		}
	}
	fake.deleteObjectFailPrefix = "vgw-meta-policy-"

	if err := p.DeleteBucket(ctx, "part"); err != nil {
		t.Fatalf("DeleteBucket: %v", err)
	}
	// the cleanup stops at the failed policy delete, before the acl
	metaAssertKeys(t, fake.metaKeys(),
		"vgw-meta-acl-part", "vgw-meta-cors-part", "vgw-meta-policy-part", "vgw-meta-website-part")

	// a create while the policy delete still fails is refused and keeps
	// the acl, so a later create retries the cleanup
	if err := metaCreateBucket(metaAcctCtx("other"), p, "part", "other"); err == nil {
		t.Fatal("CreateBucket succeeded despite the failed cleanup")
	}
	if _, ok := fake.buckets["part"]; ok {
		t.Fatal("bucket created upstream")
	}
	if _, ok := fake.buckets[testMetaBucket]["vgw-meta-acl-part"]; !ok {
		t.Fatal("acl removed by the failed cleanup")
	}

	fake.deleteObjectFailPrefix = ""
	if err := metaCreateBucket(metaAcctCtx("other"), p, "part", "other"); err != nil {
		t.Fatalf("retry CreateBucket: %v", err)
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-part")
	if got := string(fake.buckets[testMetaBucket]["vgw-meta-acl-part"]); got != string(metaACLFor("other")) {
		t.Fatalf("acl: got %q, want the new owner's", got)
	}
}

func TestCreateBucketClearsOrphanedMetaObjects(t *testing.T) {
	p, fake := newMetaProxy(t)
	meta := fake.buckets[testMetaBucket]
	// configuration left without an acl beside it
	meta["vgw-meta-policy-orphan"] = []byte("policy")
	meta["vgw-meta-cors-orphan"] = []byte("cors")
	meta["vgw-meta-website-orphan"] = []byte("website")

	if err := metaCreateBucket(metaAcctCtx("newuser"), p, "orphan", "newuser"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-orphan")
}

func TestCreateBucketRemovesStaleMetaObjects(t *testing.T) {
	p, fake := newMetaProxy(t)
	meta := fake.buckets[testMetaBucket]
	meta["vgw-meta-acl-gone"] = metaACLFor("olduser")
	meta["vgw-meta-policy-gone"] = []byte("policy")
	meta["vgw-meta-cors-gone"] = []byte("cors")
	meta["vgw-meta-website-gone"] = []byte("website")

	if err := metaCreateBucket(metaAcctCtx("newuser"), p, "gone", "newuser"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, ok := fake.buckets["gone"]; !ok {
		t.Fatal("bucket not created upstream")
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-gone")
	if got := string(meta["vgw-meta-acl-gone"]); got != string(metaACLFor("newuser")) {
		t.Fatalf("acl: got %q, want the new owner's", got)
	}
}

func TestCreateBucketExistingBucketConflicts(t *testing.T) {
	p, fake := newMetaProxy(t)

	if err := metaCreateBucket(metaAcctCtx("owner"), p, "taken", "owner"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := p.PutBucketCors(metaAcctCtx("owner"), "taken", []byte("cors")); err != nil {
		t.Fatalf("PutBucketCors: %v", err)
	}

	metaAssertAPIErr(t, metaCreateBucket(metaAcctCtx("owner"), p, "taken", "owner"), "BucketAlreadyOwnedByYou")
	metaAssertAPIErr(t, metaCreateBucket(metaAcctCtx("other"), p, "taken", "other"), "BucketAlreadyExists")
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-taken", "vgw-meta-cors-taken")
	if got := string(fake.buckets[testMetaBucket]["vgw-meta-acl-taken"]); got != string(metaACLFor("owner")) {
		t.Fatalf("acl changed: %q", got)
	}
}

func TestCreateBucketKeepsMetaOnHeadBucketError(t *testing.T) {
	p, fake := newMetaProxy(t)
	meta := fake.buckets[testMetaBucket]
	meta["vgw-meta-acl-unknown"] = metaACLFor("olduser")
	meta["vgw-meta-cors-unknown"] = []byte("cors")
	fake.headStatus = http.StatusInternalServerError

	metaAssertAPIErr(t, metaCreateBucket(metaAcctCtx("newuser"), p, "unknown", "newuser"), "InternalError")
	if _, ok := fake.buckets["unknown"]; ok {
		t.Fatal("bucket created upstream")
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-unknown", "vgw-meta-cors-unknown")
}

func TestCreateBucketACLReadErrorFails(t *testing.T) {
	p, fake := newMetaProxy(t)

	if err := metaCreateBucket(metaAcctCtx("owner"), p, "live", "owner"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := p.PutBucketCors(metaAcctCtx("owner"), "live", []byte("cors")); err != nil {
		t.Fatalf("PutBucketCors: %v", err)
	}
	fake.getObjectStatus = http.StatusServiceUnavailable

	for _, user := range []string{"owner", "other"} {
		metaAssertAPIErr(t, metaCreateBucket(metaAcctCtx(user), p, "live", user), "ServiceUnavailable")
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-live", "vgw-meta-cors-live")
	if got := string(fake.buckets[testMetaBucket]["vgw-meta-acl-live"]); got != string(metaACLFor("owner")) {
		t.Fatalf("acl changed: %q", got)
	}

	// a free name isn't created either while the acl can't be read
	if err := metaCreateBucket(metaAcctCtx("other"), p, "free", "other"); err == nil {
		t.Fatal("CreateBucket succeeded despite the acl read failure")
	}
	if _, ok := fake.buckets["free"]; ok {
		t.Fatal("bucket created upstream")
	}
}

func TestCreateBucketHeadBucketNon404TreatedAsExisting(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusMovedPermanently} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			p, fake := newMetaProxy(t)
			meta := fake.buckets[testMetaBucket]
			meta["vgw-meta-acl-elsewhere"] = metaACLFor("owner")
			meta["vgw-meta-cors-elsewhere"] = []byte("cors")
			fake.headStatus = status

			metaAssertAPIErr(t, metaCreateBucket(metaAcctCtx("owner"), p, "elsewhere", "owner"), "BucketAlreadyOwnedByYou")
			metaAssertAPIErr(t, metaCreateBucket(metaAcctCtx("other"), p, "elsewhere", "other"), "BucketAlreadyExists")
			if _, ok := fake.buckets["elsewhere"]; ok {
				t.Fatal("bucket created upstream")
			}
			metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-elsewhere", "vgw-meta-cors-elsewhere")
			if got := string(meta["vgw-meta-acl-elsewhere"]); got != string(metaACLFor("owner")) {
				t.Fatalf("acl changed: %q", got)
			}
		})
	}
}

func TestCreateBucketRollsBackOnOrphanCleanupFailure(t *testing.T) {
	p, fake := newMetaProxy(t)
	meta := fake.buckets[testMetaBucket]
	meta["vgw-meta-policy-orphan"] = []byte("policy")
	fake.deleteObjectFailPrefix = "vgw-meta-policy-"

	if err := metaCreateBucket(metaAcctCtx("user"), p, "orphan", "user"); err == nil {
		t.Fatal("CreateBucket succeeded despite the policy delete failure")
	}
	if _, ok := fake.buckets["orphan"]; ok {
		t.Fatal("bucket left upstream after the rollback")
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-policy-orphan")

	// the next create cleans the orphan up
	fake.deleteObjectFailPrefix = ""
	if err := metaCreateBucket(metaAcctCtx("user"), p, "orphan", "user"); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-orphan")
}

func metaRootCtx(access, root string) context.Context {
	ctx := metaAcctCtx(access)
	//lint:ignore SA1029 the backend reads the root access key under this string key
	return context.WithValue(ctx, string(httpctx.ContextKeyRootAccessKey), root)
}

func TestCreateBucketWithoutACLExistingUpstreamIsRootOwned(t *testing.T) {
	p, fake := newMetaProxy(t)
	// created directly on the upstream: no acl in the meta bucket
	fake.buckets["direct"] = map[string][]byte{}

	metaAssertAPIErr(t, metaCreateBucket(metaRootCtx("root", "root"), p, "direct", "root"), "BucketAlreadyOwnedByYou")
	metaAssertAPIErr(t, metaCreateBucket(metaRootCtx("other", "root"), p, "direct", "other"), "BucketAlreadyExists")
	// without a known root account nobody owns it
	metaAssertAPIErr(t, metaCreateBucket(metaAcctCtx(""), p, "direct", ""), "BucketAlreadyExists")
	metaAssertKeys(t, fake.metaKeys())

	for _, status := range []int{http.StatusForbidden, http.StatusMovedPermanently} {
		fake.headStatus = status
		metaAssertAPIErr(t, metaCreateBucket(metaRootCtx("other", "root"), p, "elsewhere", "other"), "BucketAlreadyExists")
		// another upstream account's or region's bucket: root can't use it
		metaAssertAPIErr(t, metaCreateBucket(metaRootCtx("root", "root"), p, "elsewhere", "root"), "BucketAlreadyExists")
	}
	if _, ok := fake.buckets["elsewhere"]; ok {
		t.Fatal("bucket created upstream")
	}

	fake.headStatus = http.StatusInternalServerError
	metaAssertAPIErr(t, metaCreateBucket(metaRootCtx("other", "root"), p, "unknown", "other"), "InternalError")
	if _, ok := fake.buckets["unknown"]; ok {
		t.Fatal("bucket created upstream")
	}
	metaAssertKeys(t, fake.metaKeys())
}

func TestCreateBucketHeadBucketOtherErrorsReturned(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{
		{http.StatusTooManyRequests, "ServiceUnavailable"},
		{http.StatusServiceUnavailable, "ServiceUnavailable"},
		{http.StatusBadRequest, "InternalError"},
		{http.StatusUnauthorized, "InternalError"},
		{http.StatusMethodNotAllowed, "InternalError"},
		{http.StatusInternalServerError, "InternalError"},
		{http.StatusBadGateway, "InternalError"},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			p, fake := newMetaProxy(t)
			meta := fake.buckets[testMetaBucket]
			meta["vgw-meta-acl-stale"] = metaACLFor("owner")
			meta["vgw-meta-cors-stale"] = []byte("cors")
			fake.headStatus = tc.status

			// with an acl
			metaAssertAPIErr(t, metaCreateBucket(metaAcctCtx("owner"), p, "stale", "owner"), tc.code)
			metaAssertAPIErr(t, metaCreateBucket(metaAcctCtx("other"), p, "stale", "other"), tc.code)
			// without an acl
			metaAssertAPIErr(t, metaCreateBucket(metaRootCtx("other", "root"), p, "noacl", "other"), tc.code)

			for _, b := range []string{"stale", "noacl"} {
				if _, ok := fake.buckets[b]; ok {
					t.Fatalf("bucket %s created upstream", b)
				}
			}
			metaAssertKeys(t, fake.metaKeys(), "vgw-meta-acl-stale", "vgw-meta-cors-stale")
		})
	}
}
