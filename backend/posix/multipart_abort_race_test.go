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

package posix

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

type triggerOnRead struct {
	r       io.Reader
	once    sync.Once
	trigger func()
}

func (tr *triggerOnRead) Read(p []byte) (int, error) {
	tr.once.Do(tr.trigger)
	return tr.r.Read(p)
}

type metaHooks struct {
	mu             sync.Mutex
	storeAttribute func(next func(*os.File, string, string, string, []byte) error, f *os.File, bucket, object, attribute string, value []byte) error
	renameObject   func(next func(string, string, string) error, bucket, oldObject, newObject string) error
	removeObject   func(next func(string, string) error, bucket, object string) error
}

func (m *metaHooks) setStoreAttribute(fn func(next func(*os.File, string, string, string, []byte) error, f *os.File, bucket, object, attribute string, value []byte) error) {
	m.mu.Lock()
	m.storeAttribute = fn
	m.mu.Unlock()
}

func (m *metaHooks) setRenameObject(fn func(next func(string, string, string) error, bucket, oldObject, newObject string) error) {
	m.mu.Lock()
	m.renameObject = fn
	m.mu.Unlock()
}

func (m *metaHooks) setRemoveObject(fn func(next func(string, string) error, bucket, object string) error) {
	m.mu.Lock()
	m.removeObject = fn
	m.mu.Unlock()
}

type hookMetadataStorer struct {
	meta.MetadataStorer
	hooks *metaHooks
}

var (
	_ meta.RootDirSetter = (*hookMetadataStorer)(nil)
	_ meta.TmpFileTester = (*hookMetadataStorer)(nil)
)

func (h *hookMetadataStorer) WithRootDir(rootdir string) meta.MetadataStorer {
	inner := h.MetadataStorer
	if rds, ok := inner.(meta.RootDirSetter); ok {
		inner = rds.WithRootDir(rootdir)
	}
	return &hookMetadataStorer{
		MetadataStorer: inner,
		hooks:          h.hooks,
	}
}

func (h *hookMetadataStorer) TestFile(f *os.File) error {
	if tester, ok := h.MetadataStorer.(meta.TmpFileTester); ok {
		return tester.TestFile(f)
	}
	return nil
}

func (h *hookMetadataStorer) StoreAttribute(f *os.File, bucket, object, attribute string, value []byte) error {
	h.hooks.mu.Lock()
	fn := h.hooks.storeAttribute
	h.hooks.mu.Unlock()
	if fn != nil {
		return fn(h.MetadataStorer.StoreAttribute, f, bucket, object, attribute, value)
	}
	return h.MetadataStorer.StoreAttribute(f, bucket, object, attribute, value)
}

func (h *hookMetadataStorer) RenameObject(bucket, oldObject, newObject string) error {
	h.hooks.mu.Lock()
	fn := h.hooks.renameObject
	h.hooks.mu.Unlock()
	if fn != nil {
		return fn(h.MetadataStorer.RenameObject, bucket, oldObject, newObject)
	}
	return h.MetadataStorer.RenameObject(bucket, oldObject, newObject)
}

func (h *hookMetadataStorer) RemoveObject(bucket, object string) error {
	h.hooks.mu.Lock()
	fn := h.hooks.removeObject
	h.hooks.mu.Unlock()
	if fn != nil {
		return fn(h.MetadataStorer.RemoveObject, bucket, object)
	}
	return h.MetadataStorer.RemoveObject(bucket, object)
}

func newMultipartPosix(t *testing.T, rootDir, sidecarDir string, hooks *metaHooks, opts PosixOpts) *Posix {
	t.Helper()
	opts.NewDirPerm = 0755
	opts.AbsolutePaths = true
	if opts.CopyObjectThreshold == 0 {
		opts.CopyObjectThreshold = 5 * 1024 * 1024
	}

	var storer meta.MetadataStorer
	if sidecarDir != "" {
		sc, err := meta.NewSideCar(sidecarDir)
		require.NoError(t, err)
		storer = sc
		opts.SideCarDir = sidecarDir
	} else {
		storer = meta.XattrMeta{}
	}
	if hooks != nil {
		storer = &hookMetadataStorer{
			MetadataStorer: storer,
			hooks:          hooks,
		}
	}

	p, err := New(rootDir, storer, opts)
	require.NoError(t, err)
	t.Cleanup(p.Shutdown)
	return p
}

func isNoSuchUploadErr(err error) bool {
	var nsuErr s3err.NoSuchUploadError
	if errors.As(err, &nsuErr) {
		return true
	}
	var apiErr s3err.APIError
	return errors.As(err, &apiErr) && apiErr.Code == "NoSuchUpload"
}

func allMultipartLeftovers(t *testing.T, rootDir, sidecarDir, bucket string) []string {
	t.Helper()
	leftovers := multipartLeftovers(t, filepath.Join(rootDir, bucket))
	if sidecarDir != "" {
		leftovers = append(leftovers, multipartLeftovers(t, filepath.Join(sidecarDir, bucket))...)
	}
	return leftovers
}

func assertNoInProgressLeftovers(t *testing.T, rootDir, sidecarDir, bucket string) {
	t.Helper()
	for _, path := range allMultipartLeftovers(t, rootDir, sidecarDir, bucket) {
		assert.False(t, strings.HasSuffix(filepath.Base(path), inProgressSuffix), "unexpected in-progress entry: %s", path)
	}
}

func assertUploadAbsent(t *testing.T, p *Posix, bucket, key, uploadID string) {
	t.Helper()
	ctx := context.Background()

	listRes, err := p.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
		Bucket:     &bucket,
		MaxUploads: aws.Int32(1000),
	})
	require.NoError(t, err)
	for _, u := range listRes.Uploads {
		assert.NotEqual(t, uploadID, u.UploadID, "upload %s must not appear in ListMultipartUploads", uploadID)
	}

	_, err = p.ListParts(ctx, &s3.ListPartsInput{
		Bucket:   &bucket,
		Key:      &key,
		UploadId: &uploadID,
		MaxParts: aws.Int32(1000),
	})
	assert.True(t, isNoSuchUploadErr(err), "ListParts expected NoSuchUpload, got: %v", err)

	_, _, err = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   &bucket,
		Key:      &key,
		UploadId: &uploadID,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{{
				PartNumber: aws.Int32(1),
				ETag:       aws.String("\"00000000000000000000000000000000\""),
			}},
		},
	})
	assert.True(t, isNoSuchUploadErr(err), "CompleteMultipartUpload expected NoSuchUpload, got: %v", err)
}

func TestUploadPartAfterAbortDoesNotResurrect(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		sidecar bool
	}{
		{name: "sidecar", sidecar: true},
		{name: "xattr", sidecar: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			sidecarDir := ""
			if tc.sidecar {
				sidecarDir = t.TempDir()
			}
			p := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{})
			bucket := "mpubucket"
			createTestBucket(t, p, bucket)

			key := "mpu/resurrected"
			initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    &key,
			})
			require.NoError(t, err)
			uploadID := initRes.UploadId
			payload := []byte("part-uploaded-while-abort-runs")

			var abortErr error
			body := &triggerOnRead{
				r: bytes.NewReader(payload),
				trigger: func() {
					abortErr = p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
						Bucket:   &bucket,
						Key:      &key,
						UploadId: &uploadID,
					})
				},
			}

			partNum := int32(1)
			cl := int64(len(payload))
			_, upErr := p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &uploadID,
				PartNumber:    &partNum,
				ContentLength: &cl,
				Body:          body,
			})
			require.NoError(t, abortErr)
			assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), upErr)
			assertUploadAbsent(t, p, bucket, key, uploadID)
			assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket))
		})
	}
}

func TestUploadPartAbortBeforeLink(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		sidecar bool
	}{
		{name: "sidecar", sidecar: true},
		{name: "xattr", sidecar: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			sidecarDir := ""
			if tc.sidecar {
				sidecarDir = t.TempDir()
			}
			p := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{})
			bucket := "mpubucket"
			createTestBucket(t, p, bucket)

			key := "mpu/abort-before-link"
			initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    &key,
			})
			require.NoError(t, err)
			uploadID := initRes.UploadId
			payload := []byte("part-aborted-right-before-link")

			var abortErr error
			partNum := int32(1)
			cl := int64(len(payload))
			_, upErr := p.UploadPartWithPostFunc(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &uploadID,
				PartNumber:    &partNum,
				ContentLength: &cl,
				Body:          bytes.NewReader(payload),
			}, func(*os.File) error {
				abortErr = p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
					Bucket:   &bucket,
					Key:      &key,
					UploadId: &uploadID,
				})
				return nil
			})
			require.NoError(t, abortErr)
			assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), upErr)
			assertUploadAbsent(t, p, bucket, key, uploadID)
			assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket))
		})
	}
}

func TestUploadPartCopyVsAbort(t *testing.T) {
	ctx := context.Background()

	putSource := func(t *testing.T, p *Posix, bucket, srcKey string, body []byte) string {
		t.Helper()
		cl := int64(len(body))
		_, err := p.PutObject(ctx, s3response.PutObjectInput{
			Bucket:        &bucket,
			Key:           &srcKey,
			ContentLength: &cl,
			Body:          bytes.NewReader(body),
		})
		require.NoError(t, err)
		return url.PathEscape(bucket + "/" + srcKey)
	}

	t.Run("after_abort", func(t *testing.T) {
		rootDir := t.TempDir()
		sidecarDir := t.TempDir()
		p := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{})
		bucket := "mpubucket"
		createTestBucket(t, p, bucket)
		copySource := putSource(t, p, bucket, "src/object", bytes.Repeat([]byte("c"), 16*1024))

		key := "mpu/copy-after-abort"
		initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
			Bucket: &bucket,
			Key:    &key,
		})
		require.NoError(t, err)
		uploadID := initRes.UploadId

		require.NoError(t, p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &key,
			UploadId: &uploadID,
		}))

		partNum := int32(1)
		_, copyErr := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
			Bucket:          &bucket,
			Key:             &key,
			UploadId:        &uploadID,
			PartNumber:      &partNum,
			CopySource:      &copySource,
			CopySourceRange: aws.String(""),
		})
		assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), copyErr)
		assertUploadAbsent(t, p, bucket, key, uploadID)
		assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket))
	})

	for _, tc := range []struct {
		name    string
		sidecar bool
	}{
		{name: "concurrent_sidecar", sidecar: true},
		{name: "concurrent_xattr", sidecar: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			sidecarDir := ""
			if tc.sidecar {
				sidecarDir = t.TempDir()
			}
			p := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{})
			bucket := "mpubucket"
			createTestBucket(t, p, bucket)
			copySource := putSource(t, p, bucket, "src/object", bytes.Repeat([]byte("x"), 64*1024))

			for round := range 20 {
				key := fmt.Sprintf("mpu/copy-race-%d", round)
				initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
					Bucket: &bucket,
					Key:    &key,
				})
				require.NoError(t, err)
				uploadID := initRes.UploadId

				start := make(chan struct{})
				var wg sync.WaitGroup
				var abortErr, copyErr error

				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					partNum := int32(1)
					_, copyErr = p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
						Bucket:          &bucket,
						Key:             &key,
						UploadId:        &uploadID,
						PartNumber:      &partNum,
						CopySource:      &copySource,
						CopySourceRange: aws.String(""),
					})
				}()
				go func() {
					defer wg.Done()
					<-start
					abortErr = p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
						Bucket:   &bucket,
						Key:      &key,
						UploadId: &uploadID,
					})
				}()

				close(start)
				wg.Wait()

				require.NoError(t, abortErr, "round %d", round)
				if copyErr != nil {
					assert.True(t, isNoSuchUploadErr(copyErr), "round %d: expected NoSuchUpload, got: %v", round, copyErr)
				}
				assertUploadAbsent(t, p, bucket, key, uploadID)
				assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket), "round %d", round)
			}
		})
	}
}

func TestUploadPartConcurrentAbort(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name       string
		sidecar    bool
		opts       PosixOpts
		earlyAbort bool
	}{
		{name: "sidecar", sidecar: true},
		{name: "sidecar_no_otmpfile", sidecar: true, opts: PosixOpts{ForceNoTmpFile: true}},
		{name: "xattr", sidecar: false},
		{name: "xattr_early_abort", sidecar: false, earlyAbort: true},
		{name: "xattr_fsync", sidecar: false, opts: PosixOpts{Fsync: true}},
		{name: "sidecar_fsync", sidecar: true, opts: PosixOpts{Fsync: true}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			sidecarDir := ""
			if tc.sidecar {
				sidecarDir = t.TempDir()
			}
			p := newMultipartPosix(t, rootDir, sidecarDir, nil, tc.opts)
			bucket := "mpubucket"
			createTestBucket(t, p, bucket)

			payload := bytes.Repeat([]byte("p"), 32*1024)
			rounds := 16
			if tc.opts.Fsync {
				rounds = 8
			}

			for round := range rounds {
				key := fmt.Sprintf("mpu/concurrent-abort-%d", round)
				initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
					Bucket: &bucket,
					Key:    &key,
				})
				require.NoError(t, err)
				uploadID := initRes.UploadId

				const workers = 3
				partErrs := make([]error, workers)
				var abortErr, listErr error
				start := make(chan struct{})
				var wg sync.WaitGroup

				for w := range workers {
					wg.Add(1)
					go func(idx int) {
						defer wg.Done()
						<-start
						partNum := int32(idx + 1)
						cl := int64(len(payload))
						_, partErrs[idx] = p.UploadPart(ctx, &s3.UploadPartInput{
							Bucket:        &bucket,
							Key:           &key,
							UploadId:      &uploadID,
							PartNumber:    &partNum,
							ContentLength: &cl,
							Body:          bytes.NewReader(payload),
						})
					}(w)
				}

				wg.Add(2)
				go func() {
					defer wg.Done()
					if !tc.earlyAbort {
						<-start
					}
					abortErr = p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
						Bucket:   &bucket,
						Key:      &key,
						UploadId: &uploadID,
					})
				}()
				go func() {
					defer wg.Done()
					<-start
					_, listErr = p.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
						Bucket:     &bucket,
						MaxUploads: aws.Int32(1000),
					})
				}()

				close(start)
				wg.Wait()

				require.NoError(t, abortErr, "round %d", round)
				require.NoError(t, listErr, "round %d: ListMultipartUploads failed concurrently", round)
				for idx, perr := range partErrs {
					if perr != nil {
						assert.True(t, isNoSuchUploadErr(perr), "round %d worker %d: expected NoSuchUpload, got: %v", round, idx, perr)
					}
				}
				assertUploadAbsent(t, p, bucket, key, uploadID)
				assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket), "round %d", round)
			}
		})
	}
}

func TestUploadPartConcurrentComplete(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		sidecar bool
	}{
		{name: "sidecar", sidecar: true},
		{name: "xattr", sidecar: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			sidecarDir := ""
			if tc.sidecar {
				sidecarDir = t.TempDir()
			}
			p := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{})
			bucket := "mpubucket"
			createTestBucket(t, p, bucket)

			part1Body := []byte("completed-part-one-body")
			part2Body := bytes.Repeat([]byte("2"), 32*1024)

			for round := range 20 {
				key := fmt.Sprintf("mpu/concurrent-complete-%d", round)
				initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
					Bucket: &bucket,
					Key:    &key,
				})
				require.NoError(t, err)
				uploadID := initRes.UploadId

				p1 := int32(1)
				cl1 := int64(len(part1Body))
				up1, err := p.UploadPart(ctx, &s3.UploadPartInput{
					Bucket:        &bucket,
					Key:           &key,
					UploadId:      &uploadID,
					PartNumber:    &p1,
					ContentLength: &cl1,
					Body:          bytes.NewReader(part1Body),
				})
				require.NoError(t, err)

				start := make(chan struct{})
				var wg sync.WaitGroup
				var compErr, up2Err error

				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					p2 := int32(2)
					cl2 := int64(len(part2Body))
					_, up2Err = p.UploadPart(ctx, &s3.UploadPartInput{
						Bucket:        &bucket,
						Key:           &key,
						UploadId:      &uploadID,
						PartNumber:    &p2,
						ContentLength: &cl2,
						Body:          bytes.NewReader(part2Body),
					})
				}()
				go func() {
					defer wg.Done()
					<-start
					_, _, compErr = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
						Bucket:   &bucket,
						Key:      &key,
						UploadId: &uploadID,
						MultipartUpload: &types.CompletedMultipartUpload{
							Parts: []types.CompletedPart{{
								PartNumber: &p1,
								ETag:       up1.ETag,
							}},
						},
					})
				}()

				close(start)
				wg.Wait()

				require.NoError(t, compErr, "round %d", round)
				if up2Err != nil {
					assert.True(t, isNoSuchUploadErr(up2Err), "round %d: expected NoSuchUpload, got: %v", round, up2Err)
				}

				got, err := p.GetObject(ctx, &s3.GetObjectInput{
					Bucket: &bucket,
					Key:    &key,
				})
				require.NoError(t, err)
				gotBytes, err := io.ReadAll(got.Body)
				got.Body.Close()
				require.NoError(t, err)
				assert.Equal(t, part1Body, gotBytes, "round %d", round)

				listRes, err := p.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
					Bucket:     &bucket,
					MaxUploads: aws.Int32(1000),
				})
				require.NoError(t, err)
				for _, u := range listRes.Uploads {
					assert.NotEqual(t, uploadID, u.UploadID)
				}
				assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket), "round %d", round)
			}
		})
	}
}

func TestUploadPartVsFailedCompleteRollback(t *testing.T) {
	ctx := context.Background()

	t.Run("deterministic_sidecar", func(t *testing.T) {
		rootDir := t.TempDir()
		sidecarDir := t.TempDir()
		hooks := &metaHooks{}
		p := newMultipartPosix(t, rootDir, sidecarDir, hooks, PosixOpts{})
		bucket := "mpubucket"
		createTestBucket(t, p, bucket)

		key := "mpu/failed-complete-rollback"
		initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
			Bucket: &bucket,
			Key:    &key,
		})
		require.NoError(t, err)
		uploadID := initRes.UploadId

		part1Body := []byte("part-one-survives-failed-complete")
		p1 := int32(1)
		cl1 := int64(len(part1Body))
		up1, err := p.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:        &bucket,
			Key:           &key,
			UploadId:      &uploadID,
			PartNumber:    &p1,
			ContentLength: &cl1,
			Body:          bytes.NewReader(part1Body),
		})
		require.NoError(t, err)

		// Pause part 2 right before StoreAttribute (after its os.Stat pre-check),
		// let Complete claim .inprogress, then let part 2 write sidecar + fail link,
		// and also inject a stale sidecar entry right before rollback's first
		// RenameObject so restoreClaimedUploadMeta exercises its retry path.
		part2AtStore := make(chan struct{})
		claimedInProgress := make(chan struct{})
		part2Done := make(chan error, 1)
		var part2Err error
		var rollbackAttempts atomic.Int32

		hooks.setStoreAttribute(func(next func(*os.File, string, string, string, []byte) error, f *os.File, b, obj, attr string, val []byte) error {
			if strings.HasSuffix(obj, "/"+uploadID+"/2") && attr == etagkey {
				close(part2AtStore)
				<-claimedInProgress
			}
			return next(f, b, obj, attr, val)
		})
		hooks.setRenameObject(func(next func(string, string, string) error, b, oldObj, newObj string) error {
			if strings.HasSuffix(newObj, inProgressSuffix) {
				err := next(b, oldObj, newObj)
				if err == nil {
					close(claimedInProgress)
					// Wait for part 2 to write sidecar and finish failing link.
					part2Err = <-part2Done
				}
				return err
			}
			if strings.HasSuffix(oldObj, inProgressSuffix) && rollbackAttempts.Add(1) == 1 {
				// Simulate a concurrent part write recreating oldObj between
				// removeUploadMetaRetry and RenameObject, forcing a retry.
				sc, err := meta.NewSideCar(sidecarDir)
				if err == nil {
					_ = sc.StoreAttribute(nil, b, filepath.Join(newObj, "2"), etagkey, []byte("\"stale\""))
				}
				return next(b, oldObj, newObj)
			}
			return next(b, oldObj, newObj)
		})

		part2Body := []byte("part-two-during-inprogress")
		go func() {
			p2 := int32(2)
			cl2 := int64(len(part2Body))
			_, err := p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &uploadID,
				PartNumber:    &p2,
				ContentLength: &cl2,
				Body:          bytes.NewReader(part2Body),
			})
			part2Done <- err
		}()

		<-part2AtStore

		_, _, compErr := p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &key,
			UploadId: &uploadID,
			MultipartUpload: &types.CompletedMultipartUpload{
				Parts: []types.CompletedPart{{
					PartNumber: &p1,
					ETag:       aws.String("\"00000000000000000000000000000000\""),
				}},
			},
		})
		require.Error(t, compErr)
		assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), part2Err, "part 2 should fail with NoSuchUpload once Complete claimed the upload")
		assert.GreaterOrEqual(t, rollbackAttempts.Load(), int32(2), "restoreClaimedUploadMeta should have retried on non-empty target")

		hooks.setStoreAttribute(nil)
		hooks.setRenameObject(nil)

		assertNoInProgressLeftovers(t, rootDir, sidecarDir, bucket)

		partsOut, err := p.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      &key,
			UploadId: &uploadID,
			MaxParts: aws.Int32(1000),
		})
		require.NoError(t, err)
		require.Len(t, partsOut.Parts, 1)
		assert.Equal(t, 1, partsOut.Parts[0].PartNumber)
		assert.Equal(t, *up1.ETag, partsOut.Parts[0].ETag)

		_, _, err = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &key,
			UploadId: &uploadID,
			MultipartUpload: &types.CompletedMultipartUpload{
				Parts: []types.CompletedPart{{
					PartNumber: &p1,
					ETag:       up1.ETag,
				}},
			},
		})
		require.NoError(t, err)

		got, err := p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
		require.NoError(t, err)
		gotBytes, err := io.ReadAll(got.Body)
		got.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, part1Body, gotBytes)
		assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket))
	})

	t.Run("concurrent_sidecar_distinct_part", func(t *testing.T) {
		rootDir := t.TempDir()
		sidecarDir := t.TempDir()
		p := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{})
		bucket := "mpubucket"
		createTestBucket(t, p, bucket)

		part1Body := []byte("distinct-part-one")
		part2Body := bytes.Repeat([]byte("2"), 16*1024)

		for round := range 15 {
			key := fmt.Sprintf("mpu/rollback-distinct-%d", round)
			initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    &key,
			})
			require.NoError(t, err)
			uploadID := initRes.UploadId

			p1 := int32(1)
			cl1 := int64(len(part1Body))
			up1, err := p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &uploadID,
				PartNumber:    &p1,
				ContentLength: &cl1,
				Body:          bytes.NewReader(part1Body),
			})
			require.NoError(t, err)

			start := make(chan struct{})
			var wg sync.WaitGroup
			var compErr, up2Err error
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				p2 := int32(2)
				cl2 := int64(len(part2Body))
				_, up2Err = p.UploadPart(ctx, &s3.UploadPartInput{
					Bucket:        &bucket,
					Key:           &key,
					UploadId:      &uploadID,
					PartNumber:    &p2,
					ContentLength: &cl2,
					Body:          bytes.NewReader(part2Body),
				})
			}()
			go func() {
				defer wg.Done()
				<-start
				_, _, compErr = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
					Bucket:   &bucket,
					Key:      &key,
					UploadId: &uploadID,
					MultipartUpload: &types.CompletedMultipartUpload{
						Parts: []types.CompletedPart{{
							PartNumber: &p1,
							ETag:       aws.String("\"00000000000000000000000000000000\""),
						}},
					},
				})
			}()
			close(start)
			wg.Wait()

			require.Error(t, compErr, "round %d", round)
			if up2Err != nil {
				assert.True(t, isNoSuchUploadErr(up2Err), "round %d: expected NoSuchUpload, got: %v", round, up2Err)
			}
			assertNoInProgressLeftovers(t, rootDir, sidecarDir, bucket)

			partsOut, err := p.ListParts(ctx, &s3.ListPartsInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: &uploadID,
				MaxParts: aws.Int32(1000),
			})
			require.NoError(t, err, "round %d", round)
			var foundPart1 bool
			for _, pt := range partsOut.Parts {
				if pt.PartNumber == 1 {
					foundPart1 = true
					assert.Equal(t, *up1.ETag, pt.ETag, "round %d", round)
				}
			}
			assert.True(t, foundPart1, "round %d: part 1 missing after rollback", round)

			_, _, err = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: &uploadID,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{{
						PartNumber: &p1,
						ETag:       up1.ETag,
					}},
				},
			})
			require.NoError(t, err, "round %d", round)

			got, err := p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
			require.NoError(t, err)
			gotBytes, err := io.ReadAll(got.Body)
			got.Body.Close()
			require.NoError(t, err)
			assert.Equal(t, part1Body, gotBytes, "round %d", round)
			assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket), "round %d", round)
		}
	})

	t.Run("concurrent_xattr_same_part", func(t *testing.T) {
		rootDir := t.TempDir()
		p := newMultipartPosix(t, rootDir, "", nil, PosixOpts{})
		bucket := "mpubucket"
		createTestBucket(t, p, bucket)

		part1Orig := []byte("original-part-one")
		part1Repl := []byte("replacement-part-one")

		for round := range 15 {
			key := fmt.Sprintf("mpu/rollback-same-part-%d", round)
			initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    &key,
			})
			require.NoError(t, err)
			uploadID := initRes.UploadId

			p1 := int32(1)
			cl1 := int64(len(part1Orig))
			_, err = p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &uploadID,
				PartNumber:    &p1,
				ContentLength: &cl1,
				Body:          bytes.NewReader(part1Orig),
			})
			require.NoError(t, err)

			start := make(chan struct{})
			var wg sync.WaitGroup
			var compErr, replErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				clRepl := int64(len(part1Repl))
				_, replErr = p.UploadPart(ctx, &s3.UploadPartInput{
					Bucket:        &bucket,
					Key:           &key,
					UploadId:      &uploadID,
					PartNumber:    &p1,
					ContentLength: &clRepl,
					Body:          bytes.NewReader(part1Repl),
				})
			}()
			go func() {
				defer wg.Done()
				<-start
				_, _, compErr = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
					Bucket:   &bucket,
					Key:      &key,
					UploadId: &uploadID,
					MultipartUpload: &types.CompletedMultipartUpload{
						Parts: []types.CompletedPart{{
							PartNumber: &p1,
							ETag:       aws.String("\"00000000000000000000000000000000\""),
						}},
					},
				})
			}()
			close(start)
			wg.Wait()

			require.Error(t, compErr, "round %d", round)
			if replErr != nil {
				assert.True(t, isNoSuchUploadErr(replErr), "round %d: expected NoSuchUpload, got: %v", round, replErr)
			}
			assertNoInProgressLeftovers(t, rootDir, "", bucket)

			partsOut, err := p.ListParts(ctx, &s3.ListPartsInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: &uploadID,
				MaxParts: aws.Int32(1000),
			})
			require.NoError(t, err, "round %d", round)
			require.Len(t, partsOut.Parts, 1, "round %d", round)

			_, _, err = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: &uploadID,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{{
						PartNumber: &p1,
						ETag:       aws.String(partsOut.Parts[0].ETag),
					}},
				},
			})
			require.NoError(t, err, "round %d", round)
			assert.Empty(t, allMultipartLeftovers(t, rootDir, "", bucket), "round %d", round)
		}
	})
}

func TestAbortMultipartUploadTombstoneRecovery(t *testing.T) {
	ctx := context.Background()
	rootDir := t.TempDir()
	sidecarDir := t.TempDir()
	hooks := &metaHooks{}
	p := newMultipartPosix(t, rootDir, sidecarDir, hooks, PosixOpts{})
	bucket := "mpubucket"
	createTestBucket(t, p, bucket)

	key := "mpu/tombstone-recovery"
	initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
		Bucket: &bucket,
		Key:    &key,
	})
	require.NoError(t, err)
	uploadID := initRes.UploadId

	body := []byte("tombstone-part-data")
	p1 := int32(1)
	cl := int64(len(body))
	_, err = p.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:        &bucket,
		Key:           &key,
		UploadId:      &uploadID,
		PartNumber:    &p1,
		ContentLength: &cl,
		Body:          bytes.NewReader(body),
	})
	require.NoError(t, err)

	injectedErr := errors.New("injected metadata remove failure")
	var removeCalls atomic.Int32
	hooks.setRemoveObject(func(next func(string, string) error, b, obj string) error {
		if removeCalls.Add(1) == 1 {
			return injectedErr
		}
		return next(b, obj)
	})

	err = p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket:   &bucket,
		Key:      &key,
		UploadId: &uploadID,
	})
	require.ErrorIs(t, err, injectedErr)

	// Tombstone remains on disk while hidden from all live upload APIs.
	leftovers := allMultipartLeftovers(t, rootDir, sidecarDir, bucket)
	require.NotEmpty(t, leftovers, "expected .aborting tombstone to remain after metadata remove failure")
	var foundTombstone bool
	for _, path := range leftovers {
		if strings.HasSuffix(filepath.Base(path), abortingSuffix) {
			foundTombstone = true
			break
		}
	}
	assert.True(t, foundTombstone, "expected .aborting entry in %v", leftovers)

	assertUploadAbsent(t, p, bucket, key, uploadID)
	_, upErr := p.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:        &bucket,
		Key:           &key,
		UploadId:      &uploadID,
		PartNumber:    aws.Int32(2),
		ContentLength: &cl,
		Body:          bytes.NewReader(body),
	})
	assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), upErr)

	// Second abort completes cleanup of the tombstone and returns nil (204).
	require.NoError(t, p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket:   &bucket,
		Key:      &key,
		UploadId: &uploadID,
	}))
	assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket))

	// Third abort sees the upload is fully gone.
	err = p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket:   &bucket,
		Key:      &key,
		UploadId: &uploadID,
	})
	assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), err)
}

func TestAbortMultipartUploadConcurrent(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		sidecar bool
	}{
		{name: "sidecar", sidecar: true},
		{name: "xattr", sidecar: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			sidecarDir := ""
			if tc.sidecar {
				sidecarDir = t.TempDir()
			}
			p := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{})
			bucket := "mpubucket"
			createTestBucket(t, p, bucket)

			body := []byte("concurrent-abort-part")
			for round := range 20 {
				key := fmt.Sprintf("mpu/double-abort-%d", round)
				initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
					Bucket: &bucket,
					Key:    &key,
				})
				require.NoError(t, err)
				uploadID := initRes.UploadId

				p1 := int32(1)
				cl := int64(len(body))
				_, err = p.UploadPart(ctx, &s3.UploadPartInput{
					Bucket:        &bucket,
					Key:           &key,
					UploadId:      &uploadID,
					PartNumber:    &p1,
					ContentLength: &cl,
					Body:          bytes.NewReader(body),
				})
				require.NoError(t, err)

				start := make(chan struct{})
				errs := make([]error, 2)
				var wg sync.WaitGroup
				for i := range 2 {
					wg.Add(1)
					go func(idx int) {
						defer wg.Done()
						<-start
						errs[idx] = p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
							Bucket:   &bucket,
							Key:      &key,
							UploadId: &uploadID,
						})
					}(i)
				}
				close(start)
				wg.Wait()

				var successes int
				for i, aerr := range errs {
					if aerr == nil {
						successes++
					} else {
						assert.True(t, isNoSuchUploadErr(aerr), "round %d caller %d: expected nil or NoSuchUpload, got: %v", round, i, aerr)
					}
				}
				assert.GreaterOrEqual(t, successes, 1, "round %d: at least one abort must succeed", round)
				assertUploadAbsent(t, p, bucket, key, uploadID)
				assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket), "round %d", round)
			}
		})
	}
}

func TestUploadPartRacingAbortMultiGateway(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name             string
		sidecar          bool
		abortBeforeStore bool
		copyPart         bool
	}{
		{name: "sidecar_abort_before_store", sidecar: true, abortBeforeStore: true},
		{name: "sidecar_abort_after_store", sidecar: true, abortBeforeStore: false},
		{name: "xattr_abort_before_store", sidecar: false, abortBeforeStore: true},
		{name: "xattr_abort_after_store", sidecar: false, abortBeforeStore: false},
		{name: "sidecar_upload_part_copy", sidecar: true, abortBeforeStore: true, copyPart: true},
		{name: "xattr_upload_part_copy", sidecar: false, abortBeforeStore: true, copyPart: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			sidecarDir := ""
			if tc.sidecar {
				sidecarDir = t.TempDir()
			}
			hooks1 := &metaHooks{}
			gw1 := newMultipartPosix(t, rootDir, sidecarDir, hooks1, PosixOpts{
				ObjectLockMode: ObjectLockModeLocal,
			})
			gw2 := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{
				ObjectLockMode: ObjectLockModeLocal,
			})

			bucket := "mpubucket"
			createTestBucket(t, gw1, bucket)

			var copySource string
			if tc.copyPart {
				srcKey := "src/multi-gw"
				srcBody := []byte("copy-source-body")
				cl := int64(len(srcBody))
				_, err := gw1.PutObject(ctx, s3response.PutObjectInput{
					Bucket:        &bucket,
					Key:           &srcKey,
					ContentLength: &cl,
					Body:          bytes.NewReader(srcBody),
				})
				require.NoError(t, err)
				copySource = url.PathEscape(bucket + "/" + srcKey)
			}

			key := "mpu/multi-gw-race"
			initRes, err := gw1.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    &key,
			})
			require.NoError(t, err)
			uploadID := initRes.UploadId

			var abortErr error
			var abortOnce sync.Once
			triggerAbort := func() {
				abortOnce.Do(func() {
					abortErr = gw2.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
						Bucket:   &bucket,
						Key:      &key,
						UploadId: &uploadID,
					})
				})
			}

			hooks1.setStoreAttribute(func(next func(*os.File, string, string, string, []byte) error, f *os.File, b, obj, attr string, val []byte) error {
				if strings.HasSuffix(obj, "/"+uploadID+"/1") && attr == etagkey {
					if tc.abortBeforeStore {
						triggerAbort()
						return next(f, b, obj, attr, val)
					}
					err := next(f, b, obj, attr, val)
					triggerAbort()
					return err
				}
				return next(f, b, obj, attr, val)
			})

			partNum := int32(1)
			var opErr error
			if tc.copyPart {
				_, opErr = gw1.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
					Bucket:          &bucket,
					Key:             &key,
					UploadId:        &uploadID,
					PartNumber:      &partNum,
					CopySource:      &copySource,
					CopySourceRange: aws.String(""),
				})
			} else {
				payload := []byte("multi-gw-part-payload")
				cl := int64(len(payload))
				_, opErr = gw1.UploadPart(ctx, &s3.UploadPartInput{
					Bucket:        &bucket,
					Key:           &key,
					UploadId:      &uploadID,
					PartNumber:    &partNum,
					ContentLength: &cl,
					Body:          bytes.NewReader(payload),
				})
			}

			require.NoError(t, abortErr)
			assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), opErr)
			assertUploadAbsent(t, gw2, bucket, key, uploadID)
			assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket))
		})
	}
}

func TestAbortMultipartUploadCrashHelper(t *testing.T) {
	if os.Getenv("VGW_ABORT_CRASH_HELPER") != "1" {
		t.Skip("subprocess crash helper")
	}

	rootDir := os.Getenv("VGW_CRASH_ROOT")
	sidecarDir := os.Getenv("VGW_CRASH_SIDECAR")
	bucket := os.Getenv("VGW_CRASH_BUCKET")
	key := os.Getenv("VGW_CRASH_KEY")
	uploadID := os.Getenv("VGW_CRASH_UPLOAD_ID")
	stage := os.Getenv("VGW_CRASH_STAGE")

	hooks := &metaHooks{}
	hooks.setRemoveObject(func(next func(string, string) error, b, obj string) error {
		switch stage {
		case "sidecar_before_meta_remove", "xattr_before_data_remove":
			fmt.Fprintln(os.Stdout, "READY")
			select {}
		case "sidecar_after_meta_remove":
			if err := next(b, obj); err != nil {
				return err
			}
			fmt.Fprintln(os.Stdout, "READY")
			select {}
		default:
			return fmt.Errorf("unknown crash stage: %s", stage)
		}
	})

	p := newMultipartPosix(t, rootDir, sidecarDir, hooks, PosixOpts{})
	_ = p.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{
		Bucket:   &bucket,
		Key:      &key,
		UploadId: &uploadID,
	})
}

func TestAbortMultipartUploadCrashRecovery(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		sidecar bool
		stage   string
	}{
		{name: "sidecar_before_meta_remove", sidecar: true, stage: "sidecar_before_meta_remove"},
		{name: "sidecar_after_meta_remove", sidecar: true, stage: "sidecar_after_meta_remove"},
		{name: "xattr_before_data_remove", sidecar: false, stage: "xattr_before_data_remove"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			sidecarDir := ""
			if tc.sidecar {
				sidecarDir = t.TempDir()
			}
			p := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{})
			bucket := "mpubucket"
			createTestBucket(t, p, bucket)

			key := "mpu/crash-recovery"
			initRes, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    &key,
			})
			require.NoError(t, err)
			uploadID := initRes.UploadId

			body := []byte("crash-recovery-part-payload")
			p1 := int32(1)
			cl := int64(len(body))
			_, err = p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &uploadID,
				PartNumber:    &p1,
				ContentLength: &cl,
				Body:          bytes.NewReader(body),
			})
			require.NoError(t, err)

			cmd := exec.Command(os.Args[0], "-test.run=^TestAbortMultipartUploadCrashHelper$")
			cmd.Env = append(os.Environ(),
				"VGW_ABORT_CRASH_HELPER=1",
				"VGW_CRASH_ROOT="+rootDir,
				"VGW_CRASH_SIDECAR="+sidecarDir,
				"VGW_CRASH_BUCKET="+bucket,
				"VGW_CRASH_KEY="+key,
				"VGW_CRASH_UPLOAD_ID="+uploadID,
				"VGW_CRASH_STAGE="+tc.stage,
			)

			stdout, err := cmd.StdoutPipe()
			require.NoError(t, err)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr

			require.NoError(t, cmd.Start())
			reaped := false
			defer func() {
				if !reaped && cmd.Process != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()

			readyCh := make(chan error, 1)
			go func() {
				scanner := bufio.NewScanner(stdout)
				for scanner.Scan() {
					if strings.TrimSpace(scanner.Text()) == "READY" {
						readyCh <- nil
						return
					}
				}
				if err := scanner.Err(); err != nil {
					readyCh <- err
					return
				}
				readyCh <- errors.New("helper exited before printing READY")
			}()

			timer := time.NewTimer(15 * time.Second)
			defer timer.Stop()
			select {
			case err := <-readyCh:
				if err != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					reaped = true
					t.Fatalf("crash helper failed before READY: %v; stderr: %s", err, stderr.String())
				}
			case <-timer.C:
				_ = cmd.Process.Kill()
				// Drain the scanner result so the stdout reader goroutine
				// finishes on EOF before Wait closes the pipe.
				<-readyCh
				_ = cmd.Wait()
				reaped = true
				t.Fatalf("timed out waiting for crash helper READY; stderr: %s", stderr.String())
			}

			require.NoError(t, cmd.Process.Kill())
			_ = cmd.Wait()
			reaped = true

			// Tombstone must exist on disk, while all live APIs treat upload as absent.
			leftovers := allMultipartLeftovers(t, rootDir, sidecarDir, bucket)
			require.NotEmpty(t, leftovers, "expected .aborting tombstone after SIGKILL")
			var foundTombstone bool
			for _, path := range leftovers {
				if strings.HasSuffix(filepath.Base(path), abortingSuffix) {
					foundTombstone = true
					break
				}
			}
			assert.True(t, foundTombstone, "expected .aborting entry in %v", leftovers)

			fresh := newMultipartPosix(t, rootDir, sidecarDir, nil, PosixOpts{})
			assertUploadAbsent(t, fresh, bucket, key, uploadID)
			_, upErr := fresh.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &uploadID,
				PartNumber:    aws.Int32(2),
				ContentLength: &cl,
				Body:          bytes.NewReader(body),
			})
			assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), upErr)

			// Retry AbortMultipartUpload on fresh gateway finishes cleanup.
			require.NoError(t, fresh.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: &uploadID,
			}))
			assert.Empty(t, allMultipartLeftovers(t, rootDir, sidecarDir, bucket))

			// Subsequent abort returns NoSuchUpload.
			err = fresh.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: &uploadID,
			})
			assert.Equal(t, s3err.GetNoSuchUploadErr(uploadID), err)
		})
	}
}

// TestUploadPartCopySourceReplacedDuringCopy covers a source replaced by a
// smaller or a bigger object by another gateway's PutObject while the part
// is copied. The part is exactly one of the two versions.
func TestUploadPartCopySourceReplacedDuringCopy(t *testing.T) {
	ctx := context.Background()
	for _, sidecar := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			repl string
		}{
			{"smaller", strings.Repeat("s", 64*1024)},
			{"bigger", strings.Repeat("B", 256*1024)},
		} {
			// before the source is opened, and after, as it is read
			for _, point := range []string{versioningKey, deleteMarkerKey} {
				name := tc.name + "/" + point + "/xattr"
				if sidecar {
					name = tc.name + "/" + point + "/sidecar"
				}
				t.Run(name, func(t *testing.T) {
					orig := strings.Repeat("o", 160*1024)
					p, other, hook := newGatewayPair(t, ObjectLockModeLocal, sidecar)
					putVersion(t, p, "src", orig)
					obj := "src"
					if point == versioningKey {
						obj = ""
					}
					hookOnce(hook, "bucket", obj, point, func() {
						putVersion(t, other, "src", tc.repl)
					})
					mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
						Bucket: aws.String("bucket"), Key: aws.String("dst"),
					})
					require.NoError(t, err)
					part, err := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
						Bucket:          aws.String("bucket"),
						Key:             aws.String("dst"),
						UploadId:        &mp.UploadId,
						PartNumber:      aws.Int32(1),
						CopySource:      aws.String("bucket/src"),
						CopySourceRange: aws.String(""),
					})
					require.NoError(t, err)
					body := copyCheckBody(t, p, "dst", mp.UploadId, part.ETag)
					assert.True(t, body == orig || body == tc.repl,
						"part of %d bytes is neither version of the source", len(body))
				})
			}
		}
	}
}

// TestUploadPartCopySourceTruncatedDuringCopy covers a source truncated in
// place after its size was read. The copy fails and no part is stored.
func TestUploadPartCopySourceTruncatedDuringCopy(t *testing.T) {
	ctx := context.Background()
	for _, sidecar := range []bool{false, true} {
		name := "xattr"
		if sidecar {
			name = "sidecar"
		}
		t.Run(name, func(t *testing.T) {
			p, _, hook := newGatewayPair(t, ObjectLockModeLocal, sidecar)
			putVersion(t, p, "src", strings.Repeat("o", 160*1024))
			hookOnce(hook, "bucket", "src", deleteMarkerKey, func() {
				require.NoError(t, os.Truncate(p.ObjectPath("bucket", "src"), 64*1024))
			})
			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: aws.String("bucket"), Key: aws.String("dst"),
			})
			require.NoError(t, err)
			_, err = p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket:          aws.String("bucket"),
				Key:             aws.String("dst"),
				UploadId:        &mp.UploadId,
				PartNumber:      aws.Int32(1),
				CopySource:      aws.String("bucket/src"),
				CopySourceRange: aws.String(""),
			})
			require.Error(t, err)
			res, err := p.ListParts(ctx, &s3.ListPartsInput{
				Bucket: aws.String("bucket"), Key: aws.String("dst"), UploadId: &mp.UploadId,
				MaxParts: aws.Int32(1000),
			})
			require.NoError(t, err)
			assert.Empty(t, res.Parts)
		})
	}
}
