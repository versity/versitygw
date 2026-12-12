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
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/backend/posix"
	"github.com/versity/versitygw/s3response"
)

// TestListObjectsV2XMLContinuationToken checks that a ListObjectsV2 page
// whose last key XML 1.0 cannot carry still resumes at that key. The token
// the client sends back is the text of NextContinuationToken after
// xml.Marshal, the same substitution the response writer applies, not the
// Go field from before the marshal.
func TestListObjectsV2XMLContinuationToken(t *testing.T) {
	t.Run("control character", func(t *testing.T) {
		be := newListTokenPosix(t)
		putEmptyObjects(t, be, "bucket", []string{"a", "b\x01", "b-", "c"})
		ctrl := S3ApiController{be: be}

		page1 := listObjectsV2Page(t, ctrl, map[string]string{
			"max-keys":      "2",
			"encoding-type": "url",
		})
		res1 := listResult(t, page1)
		if got, want := objectKeys(res1), []string{"a", "b%01"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("page 1 keys = %#v, want %#v", got, want)
		}
		if !aws.ToBool(res1.IsTruncated) {
			t.Fatal("page 1 IsTruncated = false, want true")
		}
		token, ok := nextContinuationTokenText(t, page1.Data)
		if !ok {
			t.Fatal("page 1 has no NextContinuationToken")
		}

		page2 := listObjectsV2Page(t, ctrl, map[string]string{
			"max-keys":           "2",
			"encoding-type":      "url",
			"continuation-token": token,
		})
		res2 := listResult(t, page2)
		if got, want := objectKeys(res2), []string{"b-", "c"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("page 2 keys = %#v, want %#v", got, want)
		}
		if aws.ToBool(res2.IsTruncated) {
			t.Fatal("page 2 IsTruncated = true, want false")
		}
		if strings.ContainsRune(token, '\uFFFD') {
			t.Fatalf("NextContinuationToken contains U+FFFD: %q", token)
		}
	})

	t.Run("noncharacter", func(t *testing.T) {
		be := newListTokenPosix(t)
		putEmptyObjects(t, be, "bucket", []string{"a", "b\uFFFF", "c"})
		ctrl := S3ApiController{be: be}

		page1 := listObjectsV2Page(t, ctrl, map[string]string{
			"max-keys": "2",
		})
		token, ok := nextContinuationTokenText(t, page1.Data)
		if !ok {
			t.Fatal("page 1 has no NextContinuationToken")
		}
		page2 := listObjectsV2Page(t, ctrl, map[string]string{
			"max-keys":           "2",
			"continuation-token": token,
		})
		res2 := listResult(t, page2)
		if got, want := objectKeys(res2), []string{"c"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("page 2 keys = %#v, want %#v", got, want)
		}
	})
}

func newListTokenPosix(t *testing.T) *posix.Posix {
	t.Helper()
	root := t.TempDir()
	opts := posix.PosixOpts{NewDirPerm: 0o755, AbsolutePaths: true}
	p, err := posix.New(root, meta.XattrMeta{}, opts)
	if err == nil {
		return p
	}
	dir := t.TempDir()
	sc, scErr := meta.NewSideCar(dir)
	if scErr != nil {
		t.Fatalf("new sidecar: %v (posix: %v)", scErr, err)
	}
	opts.SideCarDir = dir
	p, err = posix.New(root, sc, opts)
	if err != nil {
		t.Fatalf("new posix sidecar: %v", err)
	}
	return p
}

func putEmptyObjects(t *testing.T, p *posix.Posix, bucket string, keys []string) {
	t.Helper()
	err := p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket:                    &bucket,
		CreateBucketConfiguration: &types.CreateBucketConfiguration{},
	}, []byte{})
	if err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	for _, key := range keys {
		_, err := p.PutObject(context.Background(), s3response.PutObjectInput{
			Bucket:        &bucket,
			Key:           aws.String(key),
			Body:          strings.NewReader(""),
			ContentLength: aws.Int64(0),
		})
		if err != nil {
			t.Fatalf("put %q: %v", key, err)
		}
	}
}

func listObjectsV2Page(t *testing.T, ctrl S3ApiController, queries map[string]string) *Response {
	t.Helper()
	var got *Response
	var gotErr error
	app := fiber.New()
	app.Post("/:bucket/*", func(ctx fiber.Ctx) error {
		for key, local := range defaultLocals {
			key.Set(ctx, local)
		}
		got, gotErr = ctrl.ListObjectsV2(ctx)
		return nil
	})
	req := buildRequest("bucket", "", nil, nil, queries)
	if _, err := app.Test(req); err != nil {
		t.Fatalf("fiber test: %v", err)
	}
	if gotErr != nil {
		t.Fatalf("ListObjectsV2: %v", gotErr)
	}
	if got == nil {
		t.Fatal("nil response")
	}
	return got
}

func listResult(t *testing.T, resp *Response) s3response.ListObjectsV2Result {
	t.Helper()
	res, ok := resp.Data.(s3response.ListObjectsV2Result)
	if !ok {
		t.Fatalf("response data is %T, want ListObjectsV2Result", resp.Data)
	}
	return res
}

func objectKeys(res s3response.ListObjectsV2Result) []string {
	keys := make([]string, 0, len(res.Contents))
	for _, obj := range res.Contents {
		keys = append(keys, aws.ToString(obj.Key))
	}
	return keys
}

// nextContinuationTokenText returns the character data of NextContinuationToken
// in the XML encoding/xml writes for data, as base.go does before sending
// the response.
func nextContinuationTokenText(t *testing.T, data any) (string, bool) {
	t.Helper()
	raw, err := xml.Marshal(data)
	if err != nil {
		t.Fatalf("xml.Marshal: %v", err)
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var in bool
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("xml token: %v", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			if el.Name.Local == "NextContinuationToken" {
				in = true
				b.Reset()
			}
		case xml.EndElement:
			if el.Name.Local == "NextContinuationToken" && in {
				return b.String(), true
			}
		case xml.CharData:
			if in {
				b.Write(el)
			}
		}
	}
	return "", false
}
