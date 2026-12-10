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

//go:build linux

package posix

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/versity/versitygw/s3response"
)

// TestOverwriteTempNameHiddenFromList checks that replacing an object does
// not publish the .sgwtmp temporary name linkatOTmpfile uses when the object
// already exists. A listing of the bucket must keep returning only the key
// the client wrote.
func TestOverwriteTempNameHiddenFromList(t *testing.T) {
	p := newTestPosix(t, metaModes(t)["xattr"])
	bucket := "bucket"
	createTestBucket(t, p, bucket)
	skipWithoutOTmpfile(t, p.BucketPath(bucket))

	ctx := context.Background()
	key := "k"
	put := func(body string) error {
		_, err := p.PutObject(ctx, s3response.PutObjectInput{
			Bucket:        &bucket,
			Key:           &key,
			Body:          strings.NewReader(body),
			ContentLength: aws.Int64(int64(len(body))),
		})
		return err
	}
	if err := put("v0"); err != nil {
		t.Fatalf("put object: %v", err)
	}

	dir := p.BucketPath(bucket)
	var bad atomic.Value // string
	stop := make(chan struct{})
	var wg sync.WaitGroup
	note := func(s string) {
		bad.CompareAndSwap(nil, s)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if strings.Contains(e.Name(), ".sgwtmp.") {
					note("dir " + e.Name())
					return
				}
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		in := &s3.ListObjectsV2Input{
			Bucket:     &bucket,
			MaxKeys:    aws.Int32(1000),
			StartAfter: aws.String(""),
		}
		for {
			select {
			case <-stop:
				return
			default:
			}
			out, err := p.ListObjectsV2(ctx, in)
			if err != nil {
				continue
			}
			if len(out.Contents) != 1 {
				var keys []string
				for _, obj := range out.Contents {
					keys = append(keys, aws.ToString(obj.Key))
				}
				note(fmt.Sprintf("list %d entries %v", len(out.Contents), keys))
				return
			}
			if got := aws.ToString(out.Contents[0].Key); got != key {
				note("list " + got)
				return
			}
		}
	}()

	for i := 0; i < 200; i++ {
		if bad.Load() != nil {
			break
		}
		if err := put(fmt.Sprintf("v%d", i)); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("overwrite %d: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
	if v := bad.Load(); v != nil {
		t.Fatalf("List during writes returned %q", v)
	}

	out, err := p.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:     &bucket,
		MaxKeys:    aws.Int32(1000),
		StartAfter: aws.String(""),
	})
	if err != nil {
		t.Fatalf("list objects: %v", err)
	}
	if len(out.Contents) != 1 || aws.ToString(out.Contents[0].Key) != key {
		var keys []string
		for _, obj := range out.Contents {
			keys = append(keys, aws.ToString(obj.Key))
		}
		t.Fatalf("ListObjectsV2 = %v, want [%s]", keys, key)
	}
	// The last overwrite is the object that must be visible.
	got, err := os.ReadFile(filepath.Join(dir, key))
	if err != nil {
		t.Fatalf("read object: %v", err)
	}
	if string(got) != "v199" {
		t.Fatalf("object = %q, want %q", got, "v199")
	}
}
