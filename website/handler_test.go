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

package website

import (
	"context"
	"encoding/json"
	"encoding/xml"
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
	"github.com/valyala/fasthttp"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

type websiteTestBackend struct {
	backend.BackendUnsupported

	websiteConfig   []byte
	corsConfig      []byte
	corsErr         error
	objects         map[string]string
	objectRedirects map[string]string
	objectErrors    map[string]error
	public          bool
	calls           []string
	objectKeys      []string
}

func (b *websiteTestBackend) record(call string) {
	b.calls = append(b.calls, call)
}

func (b *websiteTestBackend) GetBucketWebsite(_ context.Context, _ string) ([]byte, error) {
	b.record("GetBucketWebsite")
	return b.websiteConfig, nil
}

func (b *websiteTestBackend) GetBucketCors(_ context.Context, _ string) ([]byte, error) {
	b.record("GetBucketCors")
	if b.corsErr != nil {
		return nil, b.corsErr
	}
	if b.corsConfig == nil {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchCORSConfiguration)
	}
	return b.corsConfig, nil
}

func (b *websiteTestBackend) GetBucketPolicy(_ context.Context, _ string) ([]byte, error) {
	b.record("GetBucketPolicy")
	return nil, s3err.GetAPIError(s3err.ErrNoSuchBucketPolicy)
}

func (b *websiteTestBackend) GetBucketAcl(_ context.Context, _ *s3.GetBucketAclInput) ([]byte, error) {
	b.record("GetBucketAcl")
	acl := auth.ACL{Owner: "owner"}
	if b.public {
		acl.Grantees = []auth.Grantee{
			{
				Permission: auth.PermissionRead,
				Access:     "all-users",
				Type:       types.TypeGroup,
			},
		}
	}

	data, err := json.Marshal(acl)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func (b *websiteTestBackend) HeadObject(_ context.Context, input *s3.HeadObjectInput) (*s3.HeadObjectOutput, error) {
	b.record("HeadObject")
	if input == nil || input.Key == nil {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	b.objectKeys = append(b.objectKeys, *input.Key)
	if err, ok := b.objectErrors[*input.Key]; ok {
		return nil, err
	}
	body, ok := b.objects[*input.Key]
	if !ok {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	length := int64(len(body))
	contentType := "text/html"
	redirectLocation := redirectPtr(b.objectRedirects[*input.Key])
	return &s3.HeadObjectOutput{
		ContentLength:           &length,
		ContentType:             &contentType,
		WebsiteRedirectLocation: redirectLocation,
	}, nil
}

func (b *websiteTestBackend) GetObject(_ context.Context, input *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
	b.record("GetObject")
	if input == nil || input.Key == nil {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	b.objectKeys = append(b.objectKeys, *input.Key)
	if err, ok := b.objectErrors[*input.Key]; ok {
		return nil, err
	}
	body, ok := b.objects[*input.Key]
	if !ok {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	length := int64(len(body))
	contentType := "text/html"
	redirectLocation := redirectPtr(b.objectRedirects[*input.Key])
	return &s3.GetObjectOutput{
		Body:                    io.NopCloser(strings.NewReader(body)),
		ContentLength:           &length,
		ContentType:             &contentType,
		WebsiteRedirectLocation: redirectLocation,
	}, nil
}

func redirectPtr(location string) *string {
	if location == "" {
		return nil
	}
	return &location
}

func TestWebsiteHandlerRoutingRuleOrder(t *testing.T) {
	tests := []struct {
		name         string
		rules        []s3response.RoutingRule
		wantStatus   int
		wantLocation string
	}{
		{
			name: "key prefix rule before 404 rule wins",
			rules: []s3response.RoutingRule{
				{
					Condition: &s3response.RoutingRuleCondition{
						KeyPrefixEquals: "old/",
					},
					Redirect: &s3response.Redirect{
						ReplaceKeyPrefixWith: "new/",
						HttpRedirectCode:     "301",
					},
				},
				{
					Condition: &s3response.RoutingRuleCondition{
						HttpErrorCodeReturnedEquals: "404",
					},
					Redirect: &s3response.Redirect{
						ReplaceKeyWith:   "error.html",
						HttpRedirectCode: "302",
					},
				},
			},
			wantStatus:   http.StatusMovedPermanently,
			wantLocation: "http://site.test/new/missing.html",
		},
		{
			name: "key prefix rule wins pre-fetch even when 404 rule comes first",
			rules: []s3response.RoutingRule{
				{
					Condition: &s3response.RoutingRuleCondition{
						HttpErrorCodeReturnedEquals: "404",
					},
					Redirect: &s3response.Redirect{
						ReplaceKeyWith:   "error.html",
						HttpRedirectCode: "302",
					},
				},
				{
					Condition: &s3response.RoutingRuleCondition{
						KeyPrefixEquals: "old/",
					},
					Redirect: &s3response.Redirect{
						ReplaceKeyPrefixWith: "new/",
						HttpRedirectCode:     "301",
					},
				},
			},
			wantStatus:   http.StatusMovedPermanently,
			wantLocation: "http://site.test/new/missing.html",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
				IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
				RoutingRules:  tt.rules,
			}, nil, true)

			resp := websiteRequest(t, be, "/old/missing.html")
			defer resp.Body.Close()

			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if got := resp.Header.Get("Location"); got != tt.wantLocation {
				t.Fatalf("Location = %q, want %q", got, tt.wantLocation)
			}
			if containsCall(be.calls, "GetObject") {
				t.Fatal("GetObject was called for a redirect response")
			}
		})
	}
}

func TestWebsiteHandlerRoutingRuleBothConditions(t *testing.T) {
	config := s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
		RoutingRules: []s3response.RoutingRule{
			{
				Condition: &s3response.RoutingRuleCondition{
					KeyPrefixEquals:             "old/",
					HttpErrorCodeReturnedEquals: "404",
				},
				Redirect: &s3response.Redirect{
					ReplaceKeyPrefixWith: "new/",
					HttpRedirectCode:     "302",
				},
			},
		},
	}

	t.Run("missing object with matching prefix redirects", func(t *testing.T) {
		be := newWebsiteTestBackend(t, config, nil, true)
		resp := websiteRequest(t, be, "/old/missing.html")
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusFound {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
		}
		if got := resp.Header.Get("Location"); got != "http://site.test/new/missing.html" {
			t.Fatalf("Location = %q", got)
		}
	})

	t.Run("existing object with matching prefix does not redirect", func(t *testing.T) {
		be := newWebsiteTestBackend(t, config, map[string]string{
			"old/existing.html": "served",
		}, true)
		resp := websiteRequest(t, be, "/old/existing.html")
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
		}
		if got := readBody(t, resp); got != "served" {
			t.Fatalf("body = %q, want %q", got, "served")
		}
		if got := resp.Header.Get("Location"); got != "" {
			t.Fatalf("unexpected Location header %q", got)
		}
	})

	t.Run("missing object with wrong prefix does not redirect", func(t *testing.T) {
		be := newWebsiteTestBackend(t, config, nil, true)
		resp := websiteRequest(t, be, "/other/missing.html")
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
		}
		if got := resp.Header.Get("Location"); got != "" {
			t.Fatalf("unexpected Location header %q", got)
		}
	})
}

func TestWebsiteHandlerObjectRedirectLocation(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, map[string]string{
		"old.html": "old",
	}, true)
	be.objectRedirects["old.html"] = "/new.html"

	resp := websiteRequest(t, be, "/old.html")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusMovedPermanently)
	}
	if got := resp.Header.Get("Location"); got != "/new.html" {
		t.Fatalf("Location = %q, want %q", got, "/new.html")
	}
	if got := readBody(t, resp); got != "" {
		t.Fatalf("body = %q, want empty body", got)
	}
}

const conditionalTestETag = "etag-page"

var conditionalTestModTime = time.Date(2026, time.December, 1, 10, 0, 0, 0, time.UTC)

// conditionalTestBackend applies the range and the preconditions to the objects
// of websiteTestBackend, as the real backends do.
type conditionalTestBackend struct {
	*websiteTestBackend
}

func (b conditionalTestBackend) GetObject(ctx context.Context, input *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
	res, err := b.websiteTestBackend.GetObject(ctx, input)
	if err != nil {
		return nil, err
	}

	etag := `"` + conditionalTestETag + `"`
	err = backend.EvaluatePreconditions(etag, conditionalTestModTime, backend.PreConditions{
		IfMatch:       input.IfMatch,
		IfNoneMatch:   input.IfNoneMatch,
		IfModSince:    input.IfModifiedSince,
		IfUnmodeSince: input.IfUnmodifiedSince,
	})
	if errors.Is(err, s3err.GetAPIError(s3err.ErrNotModified)) {
		return &s3.GetObjectOutput{
			ETag:                    &etag,
			LastModified:            &conditionalTestModTime,
			WebsiteRedirectLocation: res.WebsiteRedirectLocation,
		}, err
	}
	if err != nil {
		return nil, err
	}

	size := *res.ContentLength
	start, length, isValid, err := backend.ParseObjectRange(size, backend.GetStringFromPtr(input.Range))
	if err != nil {
		return nil, err
	}
	if isValid {
		contentRange := fmt.Sprintf("bytes %d-%d/%d", start, start+length-1, size)
		res.ContentRange = &contentRange
	}
	res.ETag = &etag
	res.LastModified = &conditionalTestModTime
	res.ContentLength = &length
	res.Body = io.NopCloser(strings.NewReader(b.objects[*input.Key][start : start+length]))
	return res, nil
}

func (b conditionalTestBackend) HeadObject(ctx context.Context, input *s3.HeadObjectInput) (*s3.HeadObjectOutput, error) {
	res, err := b.GetObject(ctx, &s3.GetObjectInput{
		Bucket:            input.Bucket,
		Key:               input.Key,
		Range:             input.Range,
		IfMatch:           input.IfMatch,
		IfNoneMatch:       input.IfNoneMatch,
		IfModifiedSince:   input.IfModifiedSince,
		IfUnmodifiedSince: input.IfUnmodifiedSince,
	})
	if res == nil {
		return nil, err
	}
	return &s3.HeadObjectOutput{
		ETag:                    res.ETag,
		LastModified:            res.LastModified,
		ContentLength:           res.ContentLength,
		ContentRange:            res.ContentRange,
		ContentType:             res.ContentType,
		WebsiteRedirectLocation: res.WebsiteRedirectLocation,
	}, err
}

func TestWebsiteHandlerRangeAndConditionalHeaders(t *testing.T) {
	const (
		page         = "0123456789"
		errorPage    = "error page"
		etag         = `"` + conditionalTestETag + `"`
		lastModified = "Tue, 01 Dec 2026 10:00:00 GMT"
		dayBefore    = "Mon, 30 Nov 2026 10:00:00 GMT"
		preEpoch     = "Wed, 31 Dec 1969 23:59:59 GMT"
	)
	future := time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)

	for _, tt := range []struct {
		name      string
		path      string
		headers   map[string]string
		status    int
		body      string
		bodyRange string
		location  string
	}{
		{name: "no headers", path: "/page", status: 200, body: page},
		{name: "range", path: "/page", headers: map[string]string{"Range": "bytes=2-4"}, status: 206, body: "234", bodyRange: "bytes 2-4/10"},
		{name: "open range", path: "/page", headers: map[string]string{"Range": "bytes=7-"}, status: 206, body: "789", bodyRange: "bytes 7-9/10"},
		{name: "malformed range", path: "/page", headers: map[string]string{"Range": "bytes=a-b"}, status: 200, body: page},
		{name: "range past the end", path: "/page", headers: map[string]string{"Range": "bytes=10-"}, status: 416, body: errorPage},
		{name: "range of a missing object", path: "/missing", headers: map[string]string{"Range": "bytes=2-4"}, status: 404, body: errorPage},
		{name: "If-None-Match, same ETag", path: "/page", headers: map[string]string{"If-None-Match": etag}, status: 304},
		{name: "If-None-Match, other ETag", path: "/page", headers: map[string]string{"If-None-Match": `"other"`}, status: 200, body: page},
		{name: "If-None-Match, missing object", path: "/missing", headers: map[string]string{"If-None-Match": "*"}, status: 404, body: errorPage},
		{name: "If-Modified-Since, not modified", path: "/page", headers: map[string]string{"If-Modified-Since": lastModified}, status: 304},
		{name: "If-Modified-Since, modified", path: "/page", headers: map[string]string{"If-Modified-Since": dayBefore}, status: 200, body: page},
		{name: "If-Match, other ETag", path: "/page", headers: map[string]string{"If-Match": `"other"`}, status: 412, body: errorPage},
		{name: "If-Unmodified-Since, modified", path: "/page", headers: map[string]string{"If-Unmodified-Since": dayBefore}, status: 412, body: errorPage},
		{name: "If-Range, same ETag", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": etag}, status: 206, body: "234", bodyRange: "bytes 2-4/10"},
		{name: "If-Range, unquoted ETag", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": conditionalTestETag}, status: 206, body: "234", bodyRange: "bytes 2-4/10"},
		{name: "If-Range, other ETag", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": `"other"`}, status: 200, body: page},
		{name: "If-Range, empty quoted ETag", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": `""`}, status: 200, body: page},
		{name: "If-Range, wildcard", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": "*"}, status: 200, body: page},
		{name: "If-Range, other ETag and range past the end", path: "/page", headers: map[string]string{"Range": "bytes=10-", "If-Range": `"other"`}, status: 200, body: page},
		{name: "If-Range, not modified", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": lastModified}, status: 206, body: "234", bodyRange: "bytes 2-4/10"},
		{name: "If-Range, modified", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": dayBefore}, status: 200, body: page},
		{name: "If-Range, future date", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": future}, status: 200, body: page},
		{name: "If-Range, pre-epoch date", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": preEpoch}, status: 200, body: page},
		{name: "If-Range, weak ETag", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": "W/" + etag}, status: 206, body: "234", bodyRange: "bytes 2-4/10"},
		{name: "If-Range and If-Match", path: "/page", headers: map[string]string{"Range": "bytes=2-4", "If-Range": `"other"`, "If-Match": etag}, status: 200, body: page},
		{name: "If-Range without a range", path: "/page", headers: map[string]string{"If-Range": `"other"`}, status: 200, body: page},
		{name: "redirect, range of an empty object", path: "/moved", headers: map[string]string{"Range": "bytes=0-"}, status: 301, location: "/page"},
		{name: "redirect, If-Match", path: "/moved", headers: map[string]string{"If-Match": `"other"`}, status: 301, location: "/page"},
		{name: "redirect, If-None-Match", path: "/moved", headers: map[string]string{"If-None-Match": etag}, status: 301, location: "/page"},
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(method+" "+tt.name, func(t *testing.T) {
				be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
					IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
					ErrorDocument: &s3response.ErrorDocument{Key: "error.html"},
				}, map[string]string{"page": page, "error.html": errorPage, "moved": ""}, true)
				be.objectRedirects["moved"] = "/page"

				resp := websiteRequestWithHeaders(t, conditionalTestBackend{be}, method, tt.path, tt.headers)
				defer resp.Body.Close()

				if resp.StatusCode != tt.status {
					t.Fatalf("status = %d, want %d", resp.StatusCode, tt.status)
				}
				wantBody := tt.body
				if method == http.MethodHead {
					wantBody = ""
				}
				if got := readBody(t, resp); got != wantBody {
					t.Fatalf("body = %q, want %q", got, wantBody)
				}
				if got := resp.Header.Get("Content-Range"); got != tt.bodyRange {
					t.Fatalf("Content-Range = %q, want %q", got, tt.bodyRange)
				}
				if got := resp.Header.Get("Location"); got != tt.location {
					t.Fatalf("Location = %q, want %q", got, tt.location)
				}
				if tt.status == http.StatusNotModified {
					if got := resp.Header.Get("ETag"); got != etag {
						t.Fatalf("ETag = %q, want %q", got, etag)
					}
					if got := resp.Header.Get("Content-Type"); got != "" {
						t.Fatalf("Content-Type = %q, want none", got)
					}
				}
			})
		}
	}
}

func TestWebsiteHandlerPrefetchRoutingPrecedesObjectRedirect(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
		RoutingRules: []s3response.RoutingRule{
			{
				Condition: &s3response.RoutingRuleCondition{
					KeyPrefixEquals: "old/",
				},
				Redirect: &s3response.Redirect{
					ReplaceKeyPrefixWith: "new/",
					HttpRedirectCode:     "302",
				},
			},
		},
	}, map[string]string{
		"old/page.html": "old",
	}, true)
	be.objectRedirects["old/page.html"] = "/object-redirect.html"

	resp := websiteRequest(t, be, "/old/page.html")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	if got := resp.Header.Get("Location"); got != "http://site.test/new/page.html" {
		t.Fatalf("Location = %q", got)
	}
	if containsCall(be.calls, "GetObject") {
		t.Fatal("GetObject was called before pre-fetch routing completed")
	}
}

func TestWebsiteHandlerRedirectConstruction(t *testing.T) {
	tests := []struct {
		name         string
		rule         s3response.RoutingRule
		path         string
		wantLocation string
	}{
		{
			name: "ReplaceKeyWith replaces full key",
			rule: s3response.RoutingRule{
				Condition: &s3response.RoutingRuleCondition{
					HttpErrorCodeReturnedEquals: "404",
				},
				Redirect: &s3response.Redirect{
					ReplaceKeyWith: "error.html",
				},
			},
			path:         "/a/b/c.html",
			wantLocation: "http://site.test/error.html",
		},
		{
			name: "ReplaceKeyPrefixWith replaces matching prefix",
			rule: s3response.RoutingRule{
				Condition: &s3response.RoutingRuleCondition{
					KeyPrefixEquals: "old/",
				},
				Redirect: &s3response.Redirect{
					ReplaceKeyPrefixWith: "new/",
				},
			},
			path:         "/old/a/b.html",
			wantLocation: "http://site.test/new/a/b.html",
		},
		{
			name: "HostName Protocol and query string are preserved",
			rule: s3response.RoutingRule{
				Condition: &s3response.RoutingRuleCondition{
					KeyPrefixEquals: "old/",
				},
				Redirect: &s3response.Redirect{
					HostName:             "example.com",
					Protocol:             "https",
					ReplaceKeyPrefixWith: "new/",
				},
			},
			path:         "/old/page.html?x=1&y=2",
			wantLocation: "https://example.com/new/page.html?x=1&y=2",
		},
		{
			name: "query string is preserved with current endpoint host",
			rule: s3response.RoutingRule{
				Condition: &s3response.RoutingRuleCondition{
					KeyPrefixEquals: "old/",
				},
				Redirect: &s3response.Redirect{
					ReplaceKeyPrefixWith: "new/",
				},
			},
			path:         "/old/page.html?x=1&y=2",
			wantLocation: "http://site.test/new/page.html?x=1&y=2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
				IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
				RoutingRules:  []s3response.RoutingRule{tt.rule},
			}, nil, true)

			resp := websiteRequest(t, be, tt.path)
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusMovedPermanently {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusMovedPermanently)
			}
			if got := resp.Header.Get("Location"); got != tt.wantLocation {
				t.Fatalf("Location = %q, want %q", got, tt.wantLocation)
			}
		})
	}
}

func TestWebsiteHandlerPostErrorRoutingUsesOriginalKeyBeforeIndexExpansion(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
		RoutingRules: []s3response.RoutingRule{
			{
				Condition: &s3response.RoutingRuleCondition{
					KeyPrefixEquals:             "blog/",
					HttpErrorCodeReturnedEquals: "404",
				},
				Redirect: &s3response.Redirect{
					ReplaceKeyPrefixWith: "archive/",
					HttpRedirectCode:     "302",
				},
			},
		},
	}, nil, true)

	resp := websiteRequest(t, be, "/blog/")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	if got := resp.Header.Get("Location"); got != "http://site.test/archive/" {
		t.Fatalf("Location = %q, want %q", got, "http://site.test/archive/")
	}
	if countCalls(be.calls, "GetObject") != 1 {
		t.Fatalf("GetObject calls = %d, want 1; calls: %v", countCalls(be.calls, "GetObject"), be.calls)
	}
}

func TestWebsiteHandlerObjectStore5xxBypassesRoutingAndErrorDocument(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
		ErrorDocument: &s3response.ErrorDocument{Key: "error.html"},
		RoutingRules: []s3response.RoutingRule{
			{
				Condition: &s3response.RoutingRuleCondition{
					HttpErrorCodeReturnedEquals: "500",
				},
				Redirect: &s3response.Redirect{
					ReplaceKeyWith:   "elsewhere.html",
					HttpRedirectCode: "302",
				},
			},
		},
	}, map[string]string{
		"error.html": "custom error document",
	}, true)
	be.objectErrors = map[string]error{
		"boom.html": s3err.GetAPIError(s3err.ErrInternalError),
	}

	resp := websiteRequest(t, be, "/boom.html")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusInternalServerError)
	}
	if got := resp.Header.Get("Location"); got != "" {
		t.Fatalf("unexpected Location header %q", got)
	}
	if got := resp.Header.Get("x-amz-error-code"); got != "InternalError" {
		t.Fatalf("x-amz-error-code = %q, want %q", got, "InternalError")
	}
	if got := countCalls(be.calls, "GetObject"); got != 1 {
		t.Fatalf("GetObject calls = %d, want 1; calls: %v", got, be.calls)
	}
}

func TestWebsiteHandlerPublicAccessDeniedPreventsObjectReadAndCanRoute(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
		RoutingRules: []s3response.RoutingRule{
			{
				Condition: &s3response.RoutingRuleCondition{
					HttpErrorCodeReturnedEquals: "403",
				},
				Redirect: &s3response.Redirect{
					ReplaceKeyWith:   "denied.html",
					HttpRedirectCode: "302",
				},
			},
		},
	}, map[string]string{
		"private.html": "secret",
	}, false)

	resp := websiteRequest(t, be, "/private.html")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	if got := resp.Header.Get("Location"); got != "http://site.test/denied.html" {
		t.Fatalf("Location = %q", got)
	}
	if containsCall(be.calls, "HeadObject") {
		t.Fatal("HeadObject was called after public access was denied")
	}
	if containsCall(be.calls, "GetObject") {
		t.Fatal("GetObject was called after public access was denied")
	}
}

func TestWebsiteHandlerVerifiesPublicAccessBeforeGetObject(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, map[string]string{
		"index.html": "home",
	}, true)

	resp := websiteRequest(t, be, "/")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if got := readBody(t, resp); got != "home" {
		t.Fatalf("body = %q, want %q", got, "home")
	}

	verifyIdx := firstCallIndex(be.calls, "GetBucketAcl")
	getObjectIdx := firstCallIndex(be.calls, "GetObject")
	if verifyIdx == -1 {
		t.Fatal("expected public access verification to read bucket ACL")
	}
	if getObjectIdx == -1 {
		t.Fatal("expected GetObject call")
	}
	if verifyIdx > getObjectIdx {
		t.Fatalf("GetObject happened before public access verification: %v", be.calls)
	}
}

func TestWebsiteHandlerHeadUsesHeadObjectAndReturnsHeadersOnly(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, map[string]string{
		"index.html": "home",
	}, true)

	resp := websiteRequestWithMethod(t, be, http.MethodHead, "/")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if got := resp.Header.Get("Content-Length"); got != "4" {
		t.Fatalf("Content-Length = %q, want %q", got, "4")
	}
	if got := resp.Header.Get("Content-Type"); got != "text/html" {
		t.Fatalf("Content-Type = %q, want %q", got, "text/html")
	}
	if got := readBody(t, resp); got != "" {
		t.Fatalf("body = %q, want empty body", got)
	}
	if containsCall(be.calls, "GetObject") {
		t.Fatalf("GetObject was called for HEAD request: %v", be.calls)
	}
	if !containsCall(be.calls, "HeadObject") {
		t.Fatalf("HeadObject was not called for HEAD request: %v", be.calls)
	}
}

func TestWebsiteHandlerGetValidatesBucketName(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, nil, true)

	resp := websiteRequestWithHostAndHeaders(t, be, http.MethodGet, "bad_bucket", "/", nil)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if got := resp.Header.Get("x-amz-error-code"); got != "InvalidBucketName" {
		t.Fatalf("x-amz-error-code = %q", got)
	}
	if len(be.calls) != 0 {
		t.Fatalf("invalid bucket should not call backend, got calls: %v", be.calls)
	}
}

func TestWebsiteHandlerNoBucketInRequestSetsLocation(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, nil, true)

	resp := websiteRequestWithDomainHostAndHeaders(t, be, "site.test", http.MethodGet, "wrong.test:8080", "/", nil)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusMovedPermanently)
	}
	if got := resp.Header.Get("Location"); got != "http://site.test:8080/" {
		t.Fatalf("Location = %q, want %q", got, "http://site.test:8080/")
	}
	if got := resp.Header.Get("x-amz-error-code"); got != "WebsiteRedirect" {
		t.Fatalf("x-amz-error-code = %q, want %q", got, "WebsiteRedirect")
	}
	if len(be.calls) != 0 {
		t.Fatalf("request without bucket should not call backend, got calls: %v", be.calls)
	}
}

func TestWebsiteHandlerHeadValidatesObjectName(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, nil, true)

	resp := websiteRequestWithHeaders(t, be, http.MethodHead, "/dir/../private.html", nil)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if got := resp.Header.Get("x-amz-error-code"); got != "400" {
		t.Fatalf("x-amz-error-code = %q", got)
	}
	if len(be.calls) != 0 {
		t.Fatalf("invalid object should not call backend, got calls: %v", be.calls)
	}
}

func TestWebsiteHandlerGetAppliesBucketCORS(t *testing.T) {
	corsConfig, err := xml.Marshal(auth.CORSConfiguration{
		Rules: []auth.CORSRule{
			{
				AllowedOrigins: []auth.CORSOrigin{"https://client.example"},
				AllowedMethods: []auth.CORSHTTPMethod{http.MethodGet, http.MethodHead},
				ExposeHeaders:  []auth.CORSHeader{"Content-Length"},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal cors config: %v", err)
	}

	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, map[string]string{
		"index.html": "home",
	}, true)
	be.corsConfig = corsConfig

	resp := websiteRequestWithHeaders(t, be, http.MethodGet, "/", map[string]string{
		"Origin": "https://client.example",
	})
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://client.example" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Methods"); got != "GET, HEAD" {
		t.Fatalf("Access-Control-Allow-Methods = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Expose-Headers"); got != "Content-Length, ETag, x-amz-storage-class, x-amz-restore" {
		t.Fatalf("Access-Control-Expose-Headers = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("Access-Control-Allow-Credentials = %q", got)
	}
	if got := resp.Header.Get("Vary"); got != "Origin, Access-Control-Request-Headers, Access-Control-Request-Method" {
		t.Fatalf("Vary = %q", got)
	}
	if got := readBody(t, resp); got != "home" {
		t.Fatalf("body = %q, want %q", got, "home")
	}
	if !containsCall(be.calls, "GetBucketCors") {
		t.Fatalf("GetBucketCors was not called: %v", be.calls)
	}
}

func TestWebsiteHandlerHeadAppliesBucketCORS(t *testing.T) {
	corsConfig, err := xml.Marshal(auth.CORSConfiguration{
		Rules: []auth.CORSRule{
			{
				AllowedOrigins: []auth.CORSOrigin{"https://client.example"},
				AllowedMethods: []auth.CORSHTTPMethod{http.MethodHead},
				ExposeHeaders:  []auth.CORSHeader{"Content-Length"},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal cors config: %v", err)
	}

	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, map[string]string{
		"index.html": "home",
	}, true)
	be.corsConfig = corsConfig

	resp := websiteRequestWithHeaders(t, be, http.MethodHead, "/", map[string]string{
		"Origin": "https://client.example",
	})
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://client.example" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Methods"); got != "HEAD" {
		t.Fatalf("Access-Control-Allow-Methods = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Expose-Headers"); got != "Content-Length, ETag, x-amz-storage-class, x-amz-restore" {
		t.Fatalf("Access-Control-Expose-Headers = %q", got)
	}
	if got := readBody(t, resp); got != "" {
		t.Fatalf("body = %q, want empty body", got)
	}
	if !containsCall(be.calls, "GetBucketCors") {
		t.Fatalf("GetBucketCors was not called: %v", be.calls)
	}
	if containsCall(be.calls, "GetObject") {
		t.Fatalf("GetObject was called for HEAD request: %v", be.calls)
	}
}

func TestWebsiteHandlerOptionsAccessGranted(t *testing.T) {
	maxAge := int32(42)
	corsConfig, err := xml.Marshal(auth.CORSConfiguration{
		Rules: []auth.CORSRule{
			{
				AllowedOrigins: []auth.CORSOrigin{"https://client.example"},
				AllowedMethods: []auth.CORSHTTPMethod{http.MethodGet, http.MethodHead},
				AllowedHeaders: []auth.CORSHeader{"Content-Type", "X-Amz-Date"},
				ExposeHeaders:  []auth.CORSHeader{"Content-Length"},
				MaxAgeSeconds:  &maxAge,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal cors config: %v", err)
	}

	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, map[string]string{
		"index.html": "home",
	}, true)
	be.corsConfig = corsConfig

	resp := websiteRequestWithHeaders(t, be, http.MethodOptions, "/index.html", map[string]string{
		"Origin":                         "https://client.example",
		"Access-Control-Request-Method":  http.MethodGet,
		"Access-Control-Request-Headers": "content-type, X-Amz-Date",
	})
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://client.example" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Methods"); got != "GET, HEAD" {
		t.Fatalf("Access-Control-Allow-Methods = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Headers"); got != "content-type, x-amz-date" {
		t.Fatalf("Access-Control-Allow-Headers = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Expose-Headers"); got != "Content-Length" {
		t.Fatalf("Access-Control-Expose-Headers = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Max-Age"); got != "42" {
		t.Fatalf("Access-Control-Max-Age = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("Access-Control-Allow-Credentials = %q", got)
	}
	if got := resp.Header.Get("Vary"); got != "Origin, Access-Control-Request-Headers, Access-Control-Request-Method" {
		t.Fatalf("Vary = %q", got)
	}
	if got := readBody(t, resp); got != "" {
		t.Fatalf("body = %q, want empty body", got)
	}
	if !containsCall(be.calls, "GetBucketCors") {
		t.Fatalf("GetBucketCors was not called: %v", be.calls)
	}
	for _, unexpected := range []string{"GetBucketWebsite", "GetObject", "HeadObject", "GetBucketAcl"} {
		if containsCall(be.calls, unexpected) {
			t.Fatalf("%s was called for OPTIONS request: %v", unexpected, be.calls)
		}
	}
}

func TestWebsiteHandlerOptionsMissingOrigin(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, nil, true)

	resp := websiteRequestWithHeaders(t, be, http.MethodOptions, "/", map[string]string{
		"Access-Control-Request-Method": http.MethodGet,
	})
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if got := resp.Header.Get("x-amz-error-code"); got != "BadRequest" {
		t.Fatalf("x-amz-error-code = %q", got)
	}
	if containsCall(be.calls, "GetBucketCors") {
		t.Fatalf("GetBucketCors was called despite missing origin: %v", be.calls)
	}
}

func TestWebsiteHandlerOptionsInvalidRequestMethod(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, nil, true)

	resp := websiteRequestWithHeaders(t, be, http.MethodOptions, "/", map[string]string{
		"Origin":                        "https://client.example",
		"Access-Control-Request-Method": http.MethodOptions,
	})
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if got := resp.Header.Get("x-amz-error-code"); got != "BadRequest" {
		t.Fatalf("x-amz-error-code = %q", got)
	}
	if containsCall(be.calls, "GetBucketCors") {
		t.Fatalf("GetBucketCors was called despite invalid request method: %v", be.calls)
	}
}

func TestWebsiteHandlerOptionsUnsetBucketCORS(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, nil, true)
	be.corsErr = s3err.GetAPIError(s3err.ErrNoSuchCORSConfiguration)

	resp := websiteRequestWithHeaders(t, be, http.MethodOptions, "/", map[string]string{
		"Origin":                        "https://client.example",
		"Access-Control-Request-Method": http.MethodGet,
	})
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	if got := resp.Header.Get("x-amz-error-code"); got != "AccessForbidden" {
		t.Fatalf("x-amz-error-code = %q", got)
	}
	body := readBody(t, resp)
	for _, want := range []string{
		"<li>Method: OPTIONS</li>",
		"<li>ResourceType: BUCKET</li>",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body missing %q: %s", want, body)
		}
	}
}

func TestWebsiteHandlerOptionsAccessForbidden(t *testing.T) {
	corsConfig, err := xml.Marshal(auth.CORSConfiguration{
		Rules: []auth.CORSRule{
			{
				AllowedOrigins: []auth.CORSOrigin{"https://client.example"},
				AllowedMethods: []auth.CORSHTTPMethod{http.MethodHead},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal cors config: %v", err)
	}

	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, nil, true)
	be.corsConfig = corsConfig

	resp := websiteRequestWithHeaders(t, be, http.MethodOptions, "/index.html", map[string]string{
		"Origin":                        "https://client.example",
		"Access-Control-Request-Method": http.MethodGet,
	})
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	if got := resp.Header.Get("x-amz-error-code"); got != "AccessForbidden" {
		t.Fatalf("x-amz-error-code = %q", got)
	}
	body := readBody(t, resp)
	for _, want := range []string{
		"<li>Method: OPTIONS</li>",
		"<li>ResourceType: OBJECT</li>",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body missing %q: %s", want, body)
		}
	}
}

func TestWebsiteHandlerMethodNotAllowed(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, nil, true)

	resp := websiteRequestWithMethod(t, be, http.MethodPut, "/some-key")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
	if got := resp.Header.Get("Allow"); got != "GET, HEAD, OPTIONS" {
		t.Fatalf("Allow = %q, want %q", got, "GET, HEAD, OPTIONS")
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", got)
	}
	if got := resp.Header.Get("Server"); got != "VERSITYGW" {
		t.Fatalf("Server = %q, want %q", got, "VERSITYGW")
	}

	body := readBody(t, resp)
	for _, want := range []string{
		"<li>Code: MethodNotAllowed</li>",
		"<li>Method: PUT</li>",
		"<li>ResourceType: OBJECT</li>",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("method not allowed body missing %q: %s", want, body)
		}
	}
	if containsCall(be.calls, "GetBucketWebsite") {
		t.Fatalf("unmatched method should not load website config: %v", be.calls)
	}
}

func TestWebsiteHandlerDecodesURLEncodedPath(t *testing.T) {
	tests := []struct {
		name    string
		method  string
		path    string
		wantKey string
	}{
		{
			name:    "space in the object key",
			method:  http.MethodGet,
			path:    "/my%20file.html",
			wantKey: "my file.html",
		},
		{
			name:    "space in the directory prefix resolves the index document",
			method:  http.MethodGet,
			path:    "/my%20dir/",
			wantKey: "my dir/index.html",
		},
		{
			name:    "utf8 multibyte characters",
			method:  http.MethodHead,
			path:    "/caf%C3%A9.html",
			wantKey: "café.html",
		},
		{
			name:    "literal plus sign is not turned into a space",
			method:  http.MethodGet,
			path:    "/c++notes.html",
			wantKey: "c++notes.html",
		},
		{
			name:    "percent in the object name is decoded only once",
			method:  http.MethodGet,
			path:    "/a%2520b.txt",
			wantKey: "a%20b.txt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := "content of " + tt.wantKey
			be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
				IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
			}, map[string]string{tt.wantKey: body}, true)

			resp := websiteRequestWithMethod(t, be, tt.method, tt.path)
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want %d (requested keys: %v)",
					resp.StatusCode, http.StatusOK, be.objectKeys)
			}
			if len(be.objectKeys) != 1 || be.objectKeys[0] != tt.wantKey {
				t.Fatalf("requested keys = %v, want [%q]", be.objectKeys, tt.wantKey)
			}
			if tt.method != http.MethodGet {
				return
			}
			if got := readBody(t, resp); got != body {
				t.Fatalf("body = %q, want %q", got, body)
			}
		})
	}
}

// TestWebsiteHandlerEncodedPathTraversalIsRejected covers the validation
// hardening the path decoding brings: before decoding, the literal "%2E%2E%2F"
// contained no "..", so it passed the object name validation.
func TestWebsiteHandlerEncodedPathTraversalIsRejected(t *testing.T) {
	be := newWebsiteTestBackend(t, s3response.WebsiteConfiguration{
		IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
	}, nil, true)

	resp := websiteRequest(t, be, "/%2E%2E%2Fprivate.html")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if len(be.objectKeys) != 0 {
		t.Fatalf("traversal should not reach the backend, got keys: %v", be.objectKeys)
	}
}

// TestWebsiteHandlerInvalidPercentEncoding exercises the decodeURL middleware
// directly: net/http refuses to build a request with a malformed escape, so
// such a path can only come from a raw client.
func TestWebsiteHandlerInvalidPercentEncoding(t *testing.T) {
	fctx := &fasthttp.RequestCtx{}
	fctx.Request.SetRequestURI("/%zz")
	ctx := fiber.New().AcquireCtx(fctx)

	if err := decodeURL(ctx); err != nil {
		t.Fatalf("decodeURL returned an error: %v", err)
	}
	if got := ctx.Response().StatusCode(); got != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", got, http.StatusBadRequest)
	}
	if got := string(ctx.Response().Header.Peek("x-amz-error-code")); got != "InvalidURI" {
		t.Fatalf("x-amz-error-code = %q, want %q", got, "InvalidURI")
	}
}

func TestWebsiteHandlerRedirectLocationIsEncoded(t *testing.T) {
	tests := []struct {
		name         string
		config       s3response.WebsiteConfiguration
		path         string
		wantLocation string
	}{
		{
			name: "RedirectAllRequestsTo keeps the key encoded",
			config: s3response.WebsiteConfiguration{
				RedirectAllRequestsTo: &s3response.RedirectAllRequestsTo{
					HostName: "target.test",
					Protocol: "https",
				},
			},
			path:         "/my%20file.html",
			wantLocation: "https://target.test/my%20file.html",
		},
		{
			name: "routing rule prefix replacement keeps the suffix encoded",
			config: s3response.WebsiteConfiguration{
				IndexDocument: &s3response.IndexDocument{Suffix: "index.html"},
				RoutingRules: []s3response.RoutingRule{
					{
						Condition: &s3response.RoutingRuleCondition{
							KeyPrefixEquals: "old dir/",
						},
						Redirect: &s3response.Redirect{
							ReplaceKeyPrefixWith: "new dir/",
						},
					},
				},
			},
			path:         "/old%20dir/my%20file.html",
			wantLocation: "http://site.test/new%20dir/my%20file.html",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := newWebsiteTestBackend(t, tt.config, nil, true)

			resp := websiteRequest(t, be, tt.path)
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusMovedPermanently {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusMovedPermanently)
			}
			if got := resp.Header.Get("Location"); got != tt.wantLocation {
				t.Fatalf("Location = %q, want %q", got, tt.wantLocation)
			}
		})
	}
}

func newWebsiteTestBackend(t *testing.T, config s3response.WebsiteConfiguration, objects map[string]string, public bool) *websiteTestBackend {
	t.Helper()

	data, err := xml.Marshal(config)
	if err != nil {
		t.Fatalf("marshal website config: %v", err)
	}
	if objects == nil {
		objects = map[string]string{}
	}

	return &websiteTestBackend{
		websiteConfig:   data,
		objects:         objects,
		objectRedirects: map[string]string{},
		public:          public,
	}
}

func websiteRequest(t *testing.T, be backend.Backend, path string) *http.Response {
	t.Helper()

	return websiteRequestWithMethod(t, be, http.MethodGet, path)
}

func websiteRequestWithMethod(t *testing.T, be backend.Backend, method, path string) *http.Response {
	t.Helper()

	return websiteRequestWithHeaders(t, be, method, path, nil)
}

func websiteRequestWithHeaders(t *testing.T, be backend.Backend, method, path string, headers map[string]string) *http.Response {
	t.Helper()

	return websiteRequestWithHostAndHeaders(t, be, method, "site.test", path, headers)
}

func websiteRequestWithHostAndHeaders(t *testing.T, be backend.Backend, method, host, path string, headers map[string]string) *http.Response {
	t.Helper()

	return websiteRequestWithDomainHostAndHeaders(t, be, "", method, host, path, headers)
}

func websiteRequestWithDomainHostAndHeaders(t *testing.T, be backend.Backend, domain, method, host, path string, headers map[string]string) *http.Response {
	t.Helper()

	app := fiber.NewWithCustomCtx(httpctx.NewCtx, fiber.Config{ServerHeader: "VERSITYGW"})
	registerWebsiteRoutes(app, be, domain)

	req := httptest.NewRequest(method, path, nil)
	req.Host = host
	req.Header.Set("Host", host)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 0, FailOnTimeout: false})
	if err != nil {
		t.Fatalf("website request failed: %v", err)
	}
	return resp
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return string(body)
}

func containsCall(calls []string, want string) bool {
	return firstCallIndex(calls, want) != -1
}

func countCalls(calls []string, want string) int {
	var count int
	for _, call := range calls {
		if call == want {
			count++
		}
	}
	return count
}

func firstCallIndex(calls []string, want string) int {
	for i, call := range calls {
		if call == want {
			return i
		}
	}
	return -1
}

type trackingReadCloser struct {
	r          io.Reader
	readCalled bool
	closed     bool
}

func (t *trackingReadCloser) Read(p []byte) (int, error) {
	t.readCalled = true
	return t.r.Read(p)
}

func (t *trackingReadCloser) Close() error {
	t.closed = true
	return nil
}

func TestServeObjectStreamsBody(t *testing.T) {
	app := fiber.New()
	fctx := app.AcquireCtx(&fasthttp.RequestCtx{})
	defer app.ReleaseCtx(fctx)

	const payload = "streamed-body"
	body := &trackingReadCloser{r: strings.NewReader(payload)}
	contentLen := fmt.Sprintf("%d", len(payload))

	err := serveObject(fctx, websiteObject{
		Body: body,
		Headers: map[string]*string{
			"Content-Length": &contentLen,
		},
	}, http.StatusOK)
	if err != nil {
		t.Fatalf("serveObject returned error: %v", err)
	}
	if !fctx.Response().IsBodyStream() {
		t.Fatalf("expected response to use a body stream, got buffered body")
	}
	if body.readCalled {
		t.Fatalf("expected serveObject not to read the body eagerly into memory")
	}

	got, err := io.ReadAll(fctx.Response().BodyStream())
	if err != nil {
		t.Fatalf("reading response body stream: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("streamed body = %q, want %q", string(got), payload)
	}
	if !body.readCalled {
		t.Fatalf("expected reading the body stream to read from the underlying body")
	}
	if err := fctx.Response().CloseBodyStream(); err != nil {
		t.Fatalf("closing response body stream: %v", err)
	}
	if !body.closed {
		t.Fatalf("expected closing response body stream to close the underlying body")
	}
}
