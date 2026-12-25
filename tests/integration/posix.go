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

package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
	"golang.org/x/sync/errgroup"
)

func PutObject_overwrite_dir_obj(s *S3Conf) error {
	testName := "PutObject_overwrite_dir_obj"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"foo/", "foo"}, bucket)
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)); err != nil {
			return err
		}
		return nil
	})
}

func PutObject_overwrite_file_obj(s *S3Conf) error {
	testName := "PutObject_overwrite_file_obj"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"foo", "foo/"}, bucket)
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrObjectParentIsFile)); err != nil {
			return err
		}
		return nil
	})
}

func PutObject_overwrite_file_obj_with_nested_obj(s *S3Conf) error {
	testName := "PutObject_overwrite_file_obj_with_nested_obj"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"foo", "foo/bar"}, bucket)
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrObjectParentIsFile)); err != nil {
			return err
		}
		return nil
	})
}

func PutObject_dir_obj_with_data(s *S3Conf) error {
	testName := "PutObject_dir_obj_with_data"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjectWithData(int64(20), &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    getPtr("obj/"),
		}, s3client)
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)); err != nil {
			return err
		}
		return nil
	})
}

func PutObject_windows_reserved_names(s *S3Conf) error {
	testName := "PutObject_windows_reserved_names"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		// Windows can't name a file after these keys: each one is next to
		// the key Windows would store it as
		keys := []string{
			"question?", "question", "asterisk*", `quote"`, "colon:name", "C:drive",
			"lt<gt>", "pipe|", "tab\tchar",
			`back\slash`, "back/slash", `dir\..\..\escape`,
			"trailingdot.", "trailingdot", "trailingspace ", "trailingspace",
			"dotdir./file", "dotdir/file", "spacedir /file", "spacedir/file",
			"CON", "nul.txt", "aux/obj", "com1", "LPT9.log", "CONIN$",
			"pua\uf03f", "pua?",
		}
		for _, key := range keys {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
				Body:   strings.NewReader(key),
			})
			cancel()
			if err != nil {
				return fmt.Errorf("put %q: %w", key, err)
			}
		}

		for _, key := range keys {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			if err != nil {
				cancel()
				return fmt.Errorf("get %q: %w", key, err)
			}
			body, err := io.ReadAll(out.Body)
			out.Body.Close()
			cancel()
			if err != nil {
				return fmt.Errorf("read %q: %w", key, err)
			}
			if string(body) != key {
				return fmt.Errorf("expected the body of %q to be the key, instead got %q", key, body)
			}
		}

		sort.Strings(keys)
		var wantContents []string
		var wantPrefixes []string
		for _, key := range keys {
			prefix, _, found := strings.Cut(key, "/")
			if !found {
				wantContents = append(wantContents, key)
			} else if !slices.Contains(wantPrefixes, prefix+"/") {
				wantPrefixes = append(wantPrefixes, prefix+"/")
			}
		}

		for _, delimiter := range []string{"", "/"} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			res, err := s3client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket:    &bucket,
				Delimiter: &delimiter,
			})
			cancel()
			if err != nil {
				return err
			}
			var contents, prefixes []string
			for _, obj := range res.Contents {
				contents = append(contents, *obj.Key)
			}
			for _, cp := range res.CommonPrefixes {
				prefixes = append(prefixes, *cp.Prefix)
			}

			want, wantCps := keys, []string(nil)
			if delimiter != "" {
				want, wantCps = wantContents, wantPrefixes
			}
			if !slices.Equal(contents, want) {
				return fmt.Errorf("expected the objects listed with delimiter %q to be %q, instead got %q",
					delimiter, want, contents)
			}
			if !slices.Equal(prefixes, wantCps) {
				return fmt.Errorf("expected the common prefixes listed with delimiter %q to be %q, instead got %q",
					delimiter, wantCps, prefixes)
			}
		}

		return nil
	})
}

func CreateMultipartUpload_dir_obj(s *S3Conf) error {
	testName := "CreateMultipartUpload_dir_obj"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := createMp(s3client, bucket, "obj/")
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)); err != nil {
			return err
		}
		return nil
	})
}

func PutObject_name_too_long(s *S3Conf) error {
	testName := "PutObject_name_too_long"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		key := genRandString(300)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &key,
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrKeyTooLong)); err != nil {
			return err
		}

		return nil
	})
}

func HeadObject_name_too_long(s *S3Conf) error {
	testName := "HeadObject_name_too_long"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    getPtr(genRandString(300)),
		})
		cancel()
		if err := checkSdkApiErr(err, "BadRequest"); err != nil {
			return err
		}

		return nil
	})
}

func DeleteObject_name_too_long(s *S3Conf) error {
	testName := "DeleteObject_name_too_long"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    getPtr(genRandString(300)),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrKeyTooLong)); err != nil {
			return err
		}
		return nil
	})
}

func CopyObject_overwrite_same_dir_object(s *S3Conf) error {
	testName := "CopyObject_overwrite_same_dir_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"foo/"}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        getPtr("foo"),
			CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, "foo/")),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)); err != nil {
			return err
		}

		return nil
	})
}

func CopyObject_overwrite_same_file_object(s *S3Conf) error {
	testName := "CopyObject_overwrite_same_file_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"foo"}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        getPtr("foo/"),
			CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, "foo")),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrObjectParentIsFile)); err != nil {
			return err
		}

		return nil
	})
}

func CompleteMultipartUpload_overwrite_dir_obj(s *S3Conf) error {
	testName := "CompleteMultipartUpload_overwrite_dir_obj"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		dir, obj := "foo/", "foo"
		_, err := putObjects(s3client, []string{dir}, bucket)
		if err != nil {
			return err
		}

		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		parts, _, err := uploadParts(s3client, 100, 1, bucket, obj, *mp.UploadId)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: mp.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{
				Parts: []types.CompletedPart{
					{ETag: parts[0].ETag, PartNumber: parts[0].PartNumber},
				},
			},
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)); err != nil {
			return err
		}

		// the directory object isn't taken for the object of a completed upload
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: getPtr("non-existing-upload-id"),
			MultipartUpload: &types.CompletedMultipartUpload{
				Parts: []types.CompletedPart{
					{ETag: parts[0].ETag, PartNumber: parts[0].PartNumber},
				},
			},
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchUpload)); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &dir,
		})
		cancel()
		if err != nil {
			return err
		}

		// the failed upload can still be completed or aborted
		return checkAndAbortUpload(s3client, bucket, obj, *mp.UploadId)
	})
}

func CompleteMultipartUpload_overwrite_dir_obj_delete_marker(s *S3Conf) error {
	testName := "CompleteMultipartUpload_overwrite_dir_obj_delete_marker"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		dir, obj := "foo/", "foo"
		versions, err := createObjVersions(s3client, bucket, dir, 1)
		if err != nil {
			return err
		}
		versions[0].IsLatest = getPtr(false)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &dir,
		})
		cancel()
		if err != nil {
			return err
		}
		delMarkers := []types.DeleteMarkerEntry{
			{Key: &dir, VersionId: out.VersionId, IsLatest: getPtr(true)},
		}

		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		parts, _, err := uploadParts(s3client, 100, 1, bucket, obj, *mp.UploadId)
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: mp.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{
				Parts: []types.CompletedPart{
					{ETag: parts[0].ETag, PartNumber: parts[0].PartNumber},
				},
			},
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)); err != nil {
			return err
		}

		// the delete marker of the directory object is left in place
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		if !compareVersions(versions, res.Versions) {
			return fmt.Errorf("expected the versions to be %v, instead got %v",
				versions, res.Versions)
		}
		if !compareDelMarkers(delMarkers, res.DeleteMarkers) {
			return fmt.Errorf("expected the delete markers to be %v, instead got %v",
				delMarkers, res.DeleteMarkers)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &dir,
		})
		cancel()
		if err := checkSdkApiErr(err, "NotFound"); err != nil {
			return err
		}

		return checkAndAbortUpload(s3client, bucket, obj, *mp.UploadId)
	}, withVersioning(types.BucketVersioningStatusEnabled))
}

func ObjectTagging_trailing_slash_counterpart(s *S3Conf) error {
	testName := "ObjectTagging_trailing_slash_counterpart"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		tagSet := []types.Tag{{Key: getPtr("key"), Value: getPtr("value")}}

		// a key and the same key with a trailing slash have one path: the
		// object of one of them isn't an object of the other
		for _, keys := range [][2]string{{"my-dir/", "my-dir"}, {"my-obj", "my-obj/"}} {
			obj, other := keys[0], keys[1]
			_, err := putObjectWithData(objDataLen(obj, 10), &s3.PutObjectInput{
				Bucket:  &bucket,
				Key:     &obj,
				Tagging: getPtr("key=value"),
			}, s3client)
			if err != nil {
				return err
			}

			err = checkObjectTaggingErr(s3client, bucket, other, "", s3err.GetAPIError(s3err.ErrNoSuchKey))
			if err != nil {
				return fmt.Errorf("%v: %w", other, err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			res, err := s3client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: &bucket,
				Key:    &obj,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("%v: %w", obj, err)
			}
			if !areTagsSame(res.TagSet, tagSet) {
				return fmt.Errorf("%v: expected the tag set to be %v, instead got %v",
					obj, tagSet, res.TagSet)
			}
		}

		// neither key names the parent directory of an object
		_, err := putObjects(s3client, []string{"my-parent/obj"}, bucket)
		if err != nil {
			return err
		}
		for _, key := range []string{"my-parent/", "my-parent"} {
			err := checkObjectTaggingErr(s3client, bucket, key, "", s3err.GetAPIError(s3err.ErrNoSuchKey))
			if err != nil {
				return fmt.Errorf("%v: %w", key, err)
			}
		}

		return nil
	})
}

func ObjectLock_trailing_slash_counterpart(s *S3Conf) error {
	testName := "ObjectLock_trailing_slash_counterpart"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		rDate := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
		lockedObjs := []objToDelete{}

		for _, keys := range [][2]string{{"my-dir/", "my-dir"}, {"my-obj", "my-obj/"}} {
			obj, other := keys[0], keys[1]
			_, err := putObjectWithData(objDataLen(obj, 10), &s3.PutObjectInput{
				Bucket:                    &bucket,
				Key:                       &obj,
				ChecksumAlgorithm:         types.ChecksumAlgorithmCrc32,
				ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
				ObjectLockMode:            types.ObjectLockModeGovernance,
				ObjectLockRetainUntilDate: &rDate,
			}, s3client)
			if err != nil {
				return err
			}
			lockedObjs = append(lockedObjs, objToDelete{key: obj, removeOnlyLeglHold: true})

			err = checkObjectLockErr(s3client, bucket, other, "", s3err.GetAPIError(s3err.ErrNoSuchKey))
			if err != nil {
				return fmt.Errorf("%v: %w", other, err)
			}

			// the lock of the object doesn't protect the other key
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &other,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("%v: %w", other, err)
			}

			err = checkObjectLock(s3client, bucket, obj, "", rDate)
			if err != nil {
				return fmt.Errorf("%v: %w", obj, err)
			}
		}

		return cleanupLockedObjects(s3client, bucket, lockedObjs)
	}, withLock())
}

// PutObject_race_with_delete tests the race between PutObject and DeleteObject
// in the same subdirectory.
// One goroutine sequentially puts "race-dir/0.txt" … "race-dir/N-1.txt".
// A second goroutine loops for the same number of iterations: it lists all
// objects under "race-dir/" and bulk-deletes them.  When the batch delete
// removes the last visible object in the directory, removeParents() rmdir's
// "race-dir/", which can race with the uploader's final link() step.
// The test asserts that no error is returned from either goroutine.
func PutObject_race_with_delete(s *S3Conf) error {
	testName := "PutObject_race_with_delete"
	const iterations = 100
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		eg := errgroup.Group{}

		// Upload goroutine: sequentially puts objects into race-dir/
		eg.Go(func() error {
			for i := range iterations {
				key := fmt.Sprintf("race-dir/%d.txt", i)
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
					Bucket: &bucket,
					Key:    &key,
				})
				cancel()
				if err != nil {
					return fmt.Errorf("put %d: %w", i, err)
				}
			}
			return nil
		})

		// Delete goroutine: repeatedly lists race-dir/ and bulk-deletes everything.
		// When the last object is removed, removeParents() rmdir's the directory,
		// racing with the concurrent link() call in the upload goroutine.
		eg.Go(func() error {
			for range iterations {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				res, err := s3client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
					Bucket: &bucket,
					Prefix: getPtr("race-dir/"),
				})
				cancel()
				if err != nil {
					return fmt.Errorf("list: %w", err)
				}
				if len(res.Contents) == 0 {
					continue
				}

				objs := make([]types.ObjectIdentifier, 0, len(res.Contents))
				for _, obj := range res.Contents {
					objs = append(objs, types.ObjectIdentifier{Key: obj.Key})
				}

				ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
				out, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
					Bucket: &bucket,
					Delete: &types.Delete{Objects: objs},
				})
				cancel()
				if err != nil {
					return fmt.Errorf("delete objects: %w", err)
				}
				if len(out.Errors) > 0 {
					return fmt.Errorf("delete error: key=%v code=%v msg=%v",
						aws.ToString(out.Errors[0].Key), aws.ToString(out.Errors[0].Code), aws.ToString(out.Errors[0].Message))
				}
			}
			return nil
		})

		return eg.Wait()
	})
}

// ListObjectsV2_race_with_overwrite lists the bucket while several writers
// overwrite their own key under one prefix. An overwrite goes through a
// temporary name before it replaces the object, and that name must never be
// listed as an object.
func ListObjectsV2_race_with_overwrite(s *S3Conf) error {
	testName := "ListObjectsV2_race_with_overwrite"
	const (
		writers    = 4
		listers    = 4
		iterations = 500
	)
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		keys := make(map[string]struct{}, writers)
		put := func(key, body string) error {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
				Body:   strings.NewReader(body),
			})
			return err
		}
		for w := range writers {
			key := fmt.Sprintf("a/b/k%d", w)
			keys[key] = struct{}{}
			if err := put(key, "init"); err != nil {
				return fmt.Errorf("initial put of %v: %w", key, err)
			}
		}

		stop := make(chan struct{})
		eg := errgroup.Group{}

		var putWG sync.WaitGroup
		for w := range writers {
			putWG.Add(1)
			eg.Go(func() error {
				defer putWG.Done()
				key := fmt.Sprintf("a/b/k%d", w)
				for i := range iterations {
					if err := put(key, fmt.Sprintf("v%d", i)); err != nil {
						return fmt.Errorf("writer %d overwrite %d: %w", w, i, err)
					}
				}
				return nil
			})
		}

		go func() {
			putWG.Wait()
			close(stop)
		}()

		for range listers {
			eg.Go(func() error {
				for {
					select {
					case <-stop:
						return nil
					default:
					}
					ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
					res, err := s3client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
						Bucket: &bucket,
					})
					cancel()
					if err != nil {
						return fmt.Errorf("list: %w", err)
					}
					for _, obj := range res.Contents {
						got := aws.ToString(obj.Key)
						if _, ok := keys[got]; !ok {
							return fmt.Errorf("unexpected key listed during overwrite: %q", got)
						}
					}
				}
			})
		}

		return eg.Wait()
	})
}

// PutObject_race_with_delete_same_key overwrites one nested key while it is
// being deleted. A delete of the key removes its empty parent directories,
// possibly after an overwrite has staged its data and before it publishes
// the object. Every upload must succeed.
func PutObject_race_with_delete_same_key(s *S3Conf) error {
	testName := "PutObject_race_with_delete_same_key"
	const (
		writers    = 4
		deleters   = 2
		iterations = 100
	)
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		key := "a/b/k"
		stop := make(chan struct{})
		eg := errgroup.Group{}

		var putWG sync.WaitGroup
		for w := range writers {
			putWG.Add(1)
			eg.Go(func() error {
				defer putWG.Done()
				for i := range iterations {
					body := fmt.Sprintf("w%d-%d", w, i)
					ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
					_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
						Bucket: &bucket,
						Key:    &key,
						Body:   strings.NewReader(body),
					})
					cancel()
					if err != nil {
						return fmt.Errorf("writer %d iter %d: %w", w, i, err)
					}
				}
				return nil
			})
		}

		go func() {
			putWG.Wait()
			close(stop)
		}()

		for range deleters {
			eg.Go(func() error {
				for {
					select {
					case <-stop:
						return nil
					default:
					}
					ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
					_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
						Bucket: &bucket,
						Key:    &key,
					})
					cancel()
					if err != nil {
						return fmt.Errorf("delete: %w", err)
					}
				}
			})
		}

		return eg.Wait()
	})
}

// PutObject_race_with_sibling_deletes uploads, reads back and deletes
// distinct objects under the same nested prefix concurrently. The uploads
// stage their data outside of the prefix, so a delete of a sibling object
// removes the parent directories an upload has just made, or is about to
// publish its object in. Every upload must succeed and be readable.
func PutObject_race_with_sibling_deletes(s *S3Conf) error {
	testName := "PutObject_race_with_sibling_deletes"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return putGetDeleteRace(s3client, bucket, siblingRaceKey, func(key string, data []byte) error {
			_, err := putObjectWithData(int64(len(data)), &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
				Body:   bytes.NewReader(data),
			}, s3client)
			return err
		})
	})
}

// PutObject_race_into_new_dirs is PutObject_race_with_sibling_deletes with
// new parent directories for each iteration: the uploads of the workers make
// the same directories at once, while the deletes of the workers that are
// ahead remove them.
func PutObject_race_into_new_dirs(s *S3Conf) error {
	testName := "PutObject_race_into_new_dirs"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return putGetDeleteRace(s3client, bucket, func(w, i int) string {
			return fmt.Sprintf("race/%d/a/b/c/d/e/w%d", i, w)
		}, func(key string, data []byte) error {
			_, err := putObjectWithData(int64(len(data)), &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
				Body:   bytes.NewReader(data),
			}, s3client)
			return err
		})
	})
}

// CopyObject_race_with_sibling_deletes is PutObject_race_with_sibling_deletes
// with the objects made by CopyObject.
func CopyObject_race_with_sibling_deletes(s *S3Conf) error {
	testName := "CopyObject_race_with_sibling_deletes"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return putGetDeleteRace(s3client, bucket, siblingRaceKey, func(key string, data []byte) error {
			// the source is outside of the prefix, so that it doesn't keep
			// the parent directories of the copies in place
			src := "src/" + key
			_, err := putObjectWithData(int64(len(data)), &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &src,
				Body:   bytes.NewReader(data),
			}, s3client)
			if err != nil {
				return fmt.Errorf("put copy source: %w", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     &bucket,
				Key:        &key,
				CopySource: getPtr(bucket + "/" + src),
			})
			cancel()
			if err != nil {
				return err
			}
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &src,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("delete copy source: %w", err)
			}
			return nil
		})
	})
}

// CompleteMultipartUpload_race_with_sibling_deletes is
// PutObject_race_with_sibling_deletes with the objects made by multipart
// uploads.
func CompleteMultipartUpload_race_with_sibling_deletes(s *S3Conf) error {
	testName := "CompleteMultipartUpload_race_with_sibling_deletes"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return putGetDeleteRace(s3client, bucket, siblingRaceKey, func(key string, data []byte) error {
			mp, err := createMp(s3client, bucket, key)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			part, err := s3client.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     &bucket,
				Key:        &key,
				UploadId:   mp.UploadId,
				PartNumber: getPtr(int32(1)),
				Body:       bytes.NewReader(data),
			})
			cancel()
			if err != nil {
				return fmt.Errorf("upload part: %w", err)
			}
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: mp.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{
						{ETag: part.ETag, PartNumber: getPtr(int32(1))},
					},
				},
			})
			cancel()
			return err
		})
	})
}

// PutObject_race_with_sibling_version_deletes races the uploads and the
// permanent deletes of the versions of distinct objects under the same
// nested prefix in a versioning-enabled bucket. Overwriting an object moves
// its previous version into the versioning directory, where the versions of
// objects share their parent directories too. Deleting a version removes the
// parent directories that hold no other version, and deleting the latest
// version of an object restores the previous one in its place.
func PutObject_race_with_sibling_version_deletes(s *S3Conf) error {
	testName := "PutObject_race_with_sibling_version_deletes"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return raceWorkers(siblingRaceWorkers, siblingRaceIterations/2, func(w, i int) error {
			key := siblingRaceKey(w, i)
			var versions []string
			var datas [][]byte
			for v := range 2 {
				data := siblingRaceData(fmt.Sprintf("%v-%d", key, v))
				out, err := putObjectWithData(int64(len(data)), &s3.PutObjectInput{
					Bucket: &bucket,
					Key:    &key,
					Body:   bytes.NewReader(data),
				}, s3client)
				if err != nil {
					return fmt.Errorf("put %v version %d: %w", key, v, err)
				}
				versions = append(versions, getString(out.res.VersionId))
				datas = append(datas, data)
			}
			for v := range versions {
				err := checkObjectData(s3client, bucket, key, versions[v], datas[v])
				if err != nil {
					return fmt.Errorf("version %d: %w", v, err)
				}
			}
			// delete the latest version first, which restores the
			// previous one in its place
			for _, v := range []int{1, 0} {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket:    &bucket,
					Key:       &key,
					VersionId: &versions[v],
				})
				cancel()
				if err != nil {
					return fmt.Errorf("delete %v version %d: %w", key, v, err)
				}
				if v == 1 {
					err := checkObjectData(s3client, bucket, key, "", datas[0])
					if err != nil {
						return fmt.Errorf("restored version: %w", err)
					}
				}
			}
			return nil
		})
	}, withVersioning(types.BucketVersioningStatusEnabled))
}

// DeleteObject_race_with_version_deletes races, on each key, the deletes of
// its latest and its previous version, a put of a new version followed by
// the delete of that version, and listings of the versions of the key.
// Deleting the latest version restores the previous one in its place while
// the other requests remove or replace the versions it reads, and the
// listings read the versions and the directories of the key while they are
// removed. Every request must succeed. Every other key is a directory object.
// The versions left of the key, if any, are listed and deleted after: one
// left without a current version isn't listed, and keeps the bucket from
// being deleted.
func DeleteObject_race_with_version_deletes(s *S3Conf) error {
	testName := "DeleteObject_race_with_version_deletes"
	const workers, iterations, listers = 8, 10, 2
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return raceWorkers(workers, iterations, func(w, i int) error {
			// the key is alone in its parent directory, which is removed
			// with its last version
			key := fmt.Sprintf("race/%d/obj-%d", w, i)
			var data []byte
			if i%2 == 1 {
				key += "/"
			} else {
				data = siblingRaceData(key)
			}

			put := func() (string, error) {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				defer cancel()
				out, err := s3client.PutObject(ctx, &s3.PutObjectInput{
					Bucket: &bucket,
					Key:    &key,
					Body:   bytes.NewReader(data),
				})
				if err != nil {
					return "", fmt.Errorf("put %v: %w", key, err)
				}
				return getString(out.VersionId), nil
			}
			del := func(versionId string) error {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				defer cancel()
				_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket:    &bucket,
					Key:       &key,
					VersionId: &versionId,
				})
				if err != nil {
					return fmt.Errorf("delete %v version %v: %w", key, versionId, err)
				}
				return nil
			}

			var versions []string
			for range 2 {
				versionId, err := put()
				if err != nil {
					return err
				}
				versions = append(versions, versionId)
			}

			var writers errgroup.Group
			writers.Go(func() error { return del(versions[1]) })
			writers.Go(func() error { return del(versions[0]) })
			writers.Go(func() error {
				versionId, err := put()
				if err != nil {
					return err
				}
				return del(versionId)
			})

			done := make(chan struct{})
			var readers errgroup.Group
			for range listers {
				readers.Go(func() error {
					for {
						select {
						case <-done:
							return nil
						default:
						}
						ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
						_, err := s3client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
							Bucket: &bucket,
							Prefix: &key,
						})
						cancel()
						if err != nil {
							return fmt.Errorf("list object versions %v: %w", key, err)
						}
					}
				})
			}
			err := writers.Wait()
			close(done)
			if lerr := readers.Wait(); err == nil {
				err = lerr
			}
			if err != nil {
				return err
			}

			// remove the versions of the key that are left, if any
			return deleteKeyVersions(s3client, bucket, key)
		})
	}, withVersioning(types.BucketVersioningStatusEnabled))
}

// ListObjects_race_with_parent_dir_replaced lists prefixes while, under each
// of them, "d" is in turn the parent directory of an object and an object
// itself. Deleting the nested object removes its parent directories and
// uploading "d" puts a file in their place, so a listing can read a directory
// and then find a file in the path of its entries. An object that stays under
// each prefix keeps the prefix directory in place. A listing must not fail,
// and must list the object that stays.
func ListObjects_race_with_parent_dir_replaced(s *S3Conf) error {
	testName := "ListObjects_race_with_parent_dir_replaced"
	const iterations = 200
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		var anchors []string
		for w := 0; w < siblingRaceWorkers; w += 2 {
			anchors = append(anchors, fmt.Sprintf("race/%d/anchor", w/2))
		}
		if _, err := putObjects(s3client, anchors, bucket); err != nil {
			return err
		}

		return raceWorkers(siblingRaceWorkers, iterations, func(w, i int) error {
			// the workers share a prefix in pairs: one lists it, the
			// other turns "d" from a directory into an object and back
			prefix := fmt.Sprintf("race/%d/", w/2)
			anchor := prefix + "anchor"
			isAnchor := func(key *string) bool { return getString(key) == anchor }
			if w%2 == 1 {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				out, err := s3client.ListObjects(ctx, &s3.ListObjectsInput{
					Bucket: &bucket,
					Prefix: &prefix,
				})
				cancel()
				if err != nil {
					return fmt.Errorf("list objects %v: %w", prefix, err)
				}
				if !slices.ContainsFunc(out.Contents, func(o types.Object) bool { return isAnchor(o.Key) }) {
					return fmt.Errorf("list objects %v: expected %v to be listed", prefix, anchor)
				}
				ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
				outV2, err := s3client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
					Bucket: &bucket,
					Prefix: &prefix,
				})
				cancel()
				if err != nil {
					return fmt.Errorf("list objects v2 %v: %w", prefix, err)
				}
				if !slices.ContainsFunc(outV2.Contents, func(o types.Object) bool { return isAnchor(o.Key) }) {
					return fmt.Errorf("list objects v2 %v: expected %v to be listed", prefix, anchor)
				}
				return nil
			}

			key := prefix + "d/e/obj"
			if i%2 == 1 {
				key = prefix + "d"
			}
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("put %v: %w", key, err)
			}
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("delete %v: %w", key, err)
			}
			return nil
		})
	})
}

// PutObject_race_with_parent_object_deletes uploads, reads back and deletes
// objects under a key while another worker uploads, reads back and deletes an
// object at that key itself. A posix directory can't be a file at once, so an
// upload under the key conflicts with the object at it while that exists, and
// the other way around while objects are under the key. An upload can't fail
// otherwise, even when the object it conflicted with is deleted right after
// the upload looked it up, and an upload that succeeded must be readable.
func PutObject_race_with_parent_object_deletes(s *S3Conf) error {
	testName := "PutObject_race_with_parent_object_deletes"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return raceWorkers(siblingRaceWorkers, siblingRaceIterations, func(w, i int) error {
			parent := fmt.Sprintf("race/%d/b", w/parentRaceGroupSize)
			key, conflict := parent, s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)
			if w%parentRaceGroupSize != 0 {
				key, conflict = fmt.Sprintf("%v/w%d-%d", parent, w, i), s3err.GetAPIError(s3err.ErrObjectParentIsFile)
			}
			data := siblingRaceData(key)
			_, err := putObjectWithData(int64(len(data)), &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
				Body:   bytes.NewReader(data),
			}, s3client)
			if err != nil {
				// the object at the parent key, or the objects under it,
				// were in the way
				if err := checkApiErr(err, conflict); err != nil {
					return fmt.Errorf("put %v: %w", key, err)
				}
				return nil
			}
			if err := checkObjectData(s3client, bucket, key, "", data); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("delete %v: %w", key, err)
			}
			return nil
		})
	})
}

// HeadObject_GetObject_race_with_delete reads objects with HeadObject and
// GetObject while they are uploaded and deleted over and over. With a
// versioning directory configured, a read looks up the version id of the
// object after its stat, so a delete can remove the object in between. A
// read must find the object or answer NoSuchKey, and must not fail otherwise.
func HeadObject_GetObject_race_with_delete(s *S3Conf) error {
	testName := "HeadObject_GetObject_race_with_delete"
	// a read fails only if the delete removes the object between the
	// read's stat of it and its lookup of the version id
	const workers, iterations = 16, 200
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return raceWorkers(workers, iterations, func(w, i int) error {
			// the workers share a key in pairs: one reads it, the other
			// uploads and deletes it
			key := fmt.Sprintf("race/%d/obj", w/2)
			if w%2 == 1 {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				_, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket: &bucket,
					Key:    &key,
				})
				cancel()
				if err != nil {
					if err := checkSdkApiErr(err, "NotFound"); err != nil {
						return fmt.Errorf("head %v: %w", key, err)
					}
				}
				ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
				defer cancel()
				out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
					Bucket: &bucket,
					Key:    &key,
				})
				if err != nil {
					if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchKey)); err != nil {
						return fmt.Errorf("get %v: %w", key, err)
					}
					return nil
				}
				defer out.Body.Close()
				if _, err := io.Copy(io.Discard, out.Body); err != nil {
					return fmt.Errorf("read %v: %w", key, err)
				}
				return nil
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
				Body:   bytes.NewReader(siblingRaceData(key)),
			})
			cancel()
			if err != nil {
				return fmt.Errorf("put %v: %w", key, err)
			}
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("delete %v: %w", key, err)
			}
			return nil
		})
	})
}

// GetObject_etag_race_with_put reads one object with GetObject while it is
// overwritten over and over. The ETag returned by every PutObject is recorded
// with the body it was uploaded with, without assuming how the gateway
// computes it (it is not the MD5 of the body with --data-integrity-etag).
// A read that takes the ETag from one version of the object and the body
// from another is told apart: the body of every read must be the body
// recorded for the ETag of that read. Every other read sends the ETag of the
// previous read as If-Match: it either fails the precondition, or it returns
// that very ETag and the body recorded for it. The sidecar metadata is not
// stored on the object's inode, so this check does not apply to it.
func GetObject_etag_race_with_put(s *S3Conf) error {
	testName := "GetObject_etag_race_with_put"
	const writers, readers, iterations = 4, 4, 100
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		key := "race/obj"

		type read struct {
			etag string
			body []byte
		}
		var mu sync.Mutex
		bodies := map[string][]byte{}
		var reads []read
		prev := make([]string, readers)

		err := raceWorkers(writers+readers, iterations, func(w, i int) error {
			if w < writers {
				body := fmt.Appendf(nil, "%s version %d-%d\n", key, w, i)
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				defer cancel()
				out, err := s3client.PutObject(ctx, &s3.PutObjectInput{
					Bucket: &bucket,
					Key:    &key,
					Body:   bytes.NewReader(body),
				})
				if err != nil {
					return fmt.Errorf("put %v: %w", key, err)
				}
				mu.Lock()
				bodies[aws.ToString(out.ETag)] = body
				mu.Unlock()
				return nil
			}

			// each reader is one worker, so prev[r] is not shared
			r := w - writers
			input := &s3.GetObjectInput{Bucket: &bucket, Key: &key}
			ifMatch := i%2 == 1 && prev[r] != ""
			if ifMatch {
				input.IfMatch = &prev[r]
			}
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			out, err := s3client.GetObject(ctx, input)
			if err != nil {
				if ifMatch {
					// the object was overwritten since the previous read
					if err := checkSdkApiErr(err, "PreconditionFailed"); err != nil {
						return fmt.Errorf("get %v if-match %v: %w", key, prev[r], err)
					}
					prev[r] = ""
					return nil
				}
				// no writer may have uploaded yet
				if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchKey)); err != nil {
					return fmt.Errorf("get %v: %w", key, err)
				}
				return nil
			}
			defer out.Body.Close()
			body, err := io.ReadAll(out.Body)
			if err != nil {
				return fmt.Errorf("read %v: %w", key, err)
			}
			etag := aws.ToString(out.ETag)
			if ifMatch && etag != prev[r] {
				return fmt.Errorf("get %v if-match %v: returned etag %v", key, prev[r], etag)
			}
			prev[r] = etag
			mu.Lock()
			reads = append(reads, read{etag: etag, body: body})
			mu.Unlock()
			return nil
		})
		if err != nil {
			return err
		}

		// the writers are done, so every etag a read returned is recorded
		for _, rd := range reads {
			want, ok := bodies[rd.etag]
			if !ok {
				return fmt.Errorf("get %v: etag %v was not returned by any put", key, rd.etag)
			}
			if !bytes.Equal(rd.body, want) {
				return fmt.Errorf("get %v: etag %v does not belong to the body returned: got %q, want %q", key, rd.etag, rd.body, want)
			}
		}
		return nil
	})
}

// UploadPartCopy_race_with_put copies one source with UploadPartCopy while
// other requests overwrite it with bodies of two different sizes. A part is
// one complete version of the source: the ETag returned for it and the size
// ListParts reports for it must belong to the same body. The ETag of a part
// of each body is recorded first by uploading that body as a part.
func UploadPartCopy_race_with_put(s *S3Conf) error {
	testName := "UploadPartCopy_race_with_put"
	const writers, copiers, iterations = 4, 4, 500
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		src := "race/src"
		small := bytes.Repeat([]byte("s"), 1024)
		big := bytes.Repeat([]byte("B"), 3*1024)
		bodies := [][]byte{small, big}

		put := func(body []byte) error {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &src,
				Body:   bytes.NewReader(body),
			})
			if err != nil {
				return fmt.Errorf("put %v: %w", src, err)
			}
			return nil
		}

		// the part ETag of each body, by its size
		partEtags := map[int64]string{}
		refKey := "race/ref"
		ref, err := createMp(s3client, bucket, refKey)
		if err != nil {
			return err
		}
		for _, body := range bodies {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     &bucket,
				Key:        &refKey,
				UploadId:   ref.UploadId,
				PartNumber: getPtr(int32(1)),
				Body:       bytes.NewReader(body),
			})
			cancel()
			if err != nil {
				return fmt.Errorf("upload reference part: %w", err)
			}
			partEtags[int64(len(body))] = aws.ToString(out.ETag)
		}

		if err := put(small); err != nil {
			return err
		}

		// each copier has its own upload, and overwrites its part 1
		uploads := make([]*s3.CreateMultipartUploadOutput, copiers)
		keys := make([]string, copiers)
		for c := range copiers {
			keys[c] = fmt.Sprintf("race/dst-%d", c)
			uploads[c], err = createMp(s3client, bucket, keys[c])
			if err != nil {
				return err
			}
		}

		return raceWorkers(writers+copiers, iterations, func(w, i int) error {
			if w < writers {
				return put(bodies[(w+i)%2])
			}

			c := w - writers
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			res, err := s3client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket:     &bucket,
				Key:        &keys[c],
				UploadId:   uploads[c].UploadId,
				PartNumber: getPtr(int32(1)),
				CopySource: getPtr(bucket + "/" + src),
			})
			if err != nil {
				return fmt.Errorf("upload part copy %v: %w", src, err)
			}
			list, err := s3client.ListParts(ctx, &s3.ListPartsInput{
				Bucket:   &bucket,
				Key:      &keys[c],
				UploadId: uploads[c].UploadId,
			})
			if err != nil {
				return fmt.Errorf("list parts of %v: %w", keys[c], err)
			}
			if len(list.Parts) != 1 {
				return fmt.Errorf("list parts of %v: got %v parts, want 1", keys[c], len(list.Parts))
			}
			size := aws.ToInt64(list.Parts[0].Size)
			want, ok := partEtags[size]
			if !ok {
				return fmt.Errorf("part of %v has size %v, which is no version of the source", keys[c], size)
			}
			if got := aws.ToString(res.CopyPartResult.ETag); got != want {
				return fmt.Errorf("part of %v: etag %v does not belong to the %v bytes stored, want %v", keys[c], got, size, want)
			}
			return nil
		})
	})
}

// DeleteObject_race_with_delete deletes each object through several
// requests at once. Deleting an absent key succeeds, so every request must
// succeed, whether it removes the object or finds it removed by another,
// and the object must be gone afterwards.
func DeleteObject_race_with_delete(s *S3Conf) error {
	testName := "DeleteObject_race_with_delete"
	// a delete fails only if another delete removes the object between
	// the delete's stat of it and its unlink
	const groups, deleters, iterations = 8, 4, 50
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return raceWorkers(groups, iterations, func(g, i int) error {
			// the keys have no prefix, so that no delete removes the
			// directory of a key being uploaded; every other group
			// deletes directory objects
			key := fmt.Sprintf("race-%d-obj-%d", g, i)
			if g%2 == 1 {
				key += "/"
			}
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("put %v: %w", key, err)
			}

			eg := errgroup.Group{}
			for range deleters {
				eg.Go(func() error {
					ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
					defer cancel()
					_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
						Bucket: &bucket,
						Key:    &key,
					})
					if err != nil {
						return fmt.Errorf("delete %v: %w", key, err)
					}
					return nil
				})
			}
			if err := eg.Wait(); err != nil {
				return err
			}

			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			if err == nil {
				return fmt.Errorf("%v exists after it was deleted", key)
			}
			if err := checkSdkApiErr(err, "NotFound"); err != nil {
				return fmt.Errorf("head %v after delete: %w", key, err)
			}
			return nil
		})
	})
}

// ListObjects_race_with_prefix_removal lists prefixes while the only object
// under each of them is uploaded and deleted over and over. Deleting the
// object removes the prefix directory, so a listing can read the directory
// and find it gone right after. A listing must not fail.
func ListObjects_race_with_prefix_removal(s *S3Conf) error {
	testName := "ListObjects_race_with_prefix_removal"
	// a listing fails only if the delete removes the prefix directory
	// between the listing's read of the directory and its stat of it
	const iterations = 100
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return raceWorkers(siblingRaceWorkers, iterations, func(w, i int) error {
			// the workers share a prefix in pairs: one lists it, the
			// other uploads and deletes the object under it
			prefix := fmt.Sprintf("race/%d/", w/2)
			if w%2 == 1 {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				_, err := s3client.ListObjects(ctx, &s3.ListObjectsInput{
					Bucket: &bucket,
					Prefix: &prefix,
				})
				cancel()
				if err != nil {
					return fmt.Errorf("list objects %v: %w", prefix, err)
				}
				ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
				_, err = s3client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
					Bucket: &bucket,
					Prefix: &prefix,
				})
				cancel()
				if err != nil {
					return fmt.Errorf("list objects v2 %v: %w", prefix, err)
				}
				return nil
			}

			key := fmt.Sprintf("%vobj-%d", prefix, i)
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("put %v: %w", key, err)
			}
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("delete %v: %w", key, err)
			}
			return nil
		})
	})
}

// PutObject_reserved_key checks that no key reaches the .sgwtmp directory of
// a bucket, where its multipart uploads are staged: the parts of an upload at
// .sgwtmp/multipart/<sha256 of the key>/<upload id>/. A client can't replace
// the parts of another client's upload, however the key spells their path.
func PutObject_reserved_key(s *S3Conf) error {
	testName := "PutObject_reserved_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		parts, _, err := uploadParts(s3client, 100, 1, bucket, obj, *mp.UploadId)
		if err != nil {
			return err
		}

		partKey := fmt.Sprintf(".sgwtmp/multipart/%x/%v/1", sha256.Sum256([]byte(obj)), *mp.UploadId)
		for _, key := range []string{
			partKey,
			".SGWTMP" + strings.TrimPrefix(partKey, ".sgwtmp"),
			".sgwtmp/",
			".sgwtmp/my-obj",
		} {
			_, err := putObjectWithData(objDataLen(key, 10), &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
			}, s3client)
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrReservedObjectKey)); err != nil {
				return fmt.Errorf("%v: %w", key, err)
			}
		}

		// the staged part is the one the client uploaded
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: mp.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{
				Parts: []types.CompletedPart{
					{ETag: parts[0].ETag, PartNumber: parts[0].PartNumber},
				},
			},
		})
		cancel()
		return err
	})
}

func CreateMultipartUpload_reserved_key(s *S3Conf) error {
	testName := "CreateMultipartUpload_reserved_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := createMp(s3client, bucket, ".sgwtmp/my-obj")
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrReservedObjectKey))
	})
}

func GetObject_reserved_key(s *S3Conf) error {
	testName := "GetObject_reserved_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		_, _, err = uploadParts(s3client, 100, 1, bucket, obj, *mp.UploadId)
		if err != nil {
			return err
		}

		partKey := fmt.Sprintf(".sgwtmp/multipart/%x/%v/1", sha256.Sum256([]byte(obj)), *mp.UploadId)
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &bucket,
			Key:    &partKey,
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrReservedObjectKey)); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &partKey,
		})
		cancel()
		if err == nil {
			return fmt.Errorf("expected HeadObject to fail")
		}
		if err := checkSdkApiErr(err, "BadRequest"); err != nil {
			return err
		}

		return checkAndAbortUpload(s3client, bucket, obj, *mp.UploadId)
	})
}

func CopyObject_reserved_key(s *S3Conf) error {
	testName := "CopyObject_reserved_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		_, _, err = uploadParts(s3client, 100, 1, bucket, obj, *mp.UploadId)
		if err != nil {
			return err
		}
		_, err = putObjects(s3client, []string{"src-obj"}, bucket)
		if err != nil {
			return err
		}

		partKey := fmt.Sprintf(".sgwtmp/multipart/%x/%v/1", sha256.Sum256([]byte(obj)), *mp.UploadId)
		for _, keys := range [][2]string{
			{partKey, "dst-obj"},
			{"src-obj", partKey},
		} {
			src, dst := keys[0], keys[1]
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     &bucket,
				Key:        &dst,
				CopySource: getPtr(bucket + "/" + src),
			})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrReservedObjectKey)); err != nil {
				return fmt.Errorf("%v to %v: %w", src, dst, err)
			}
		}

		return checkAndAbortUpload(s3client, bucket, obj, *mp.UploadId)
	})
}

func DeleteObject_reserved_key(s *S3Conf) error {
	testName := "DeleteObject_reserved_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		parts, _, err := uploadParts(s3client, 100, 1, bucket, obj, *mp.UploadId)
		if err != nil {
			return err
		}

		partKey := fmt.Sprintf(".sgwtmp/multipart/%x/%v/1", sha256.Sum256([]byte(obj)), *mp.UploadId)
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &partKey,
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrReservedObjectKey)); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Objects: []types.ObjectIdentifier{{Key: &partKey}},
			},
		})
		cancel()
		if err != nil {
			return err
		}
		expectedErr := s3err.GetAPIError(s3err.ErrReservedObjectKey)
		if len(out.Deleted) != 0 || len(out.Errors) != 1 ||
			getString(out.Errors[0].Key) != partKey ||
			getString(out.Errors[0].Code) != expectedErr.Code ||
			getString(out.Errors[0].Message) != expectedErr.Description {
			return fmt.Errorf("expected the deletion of %v to fail with %v, instead got deleted %v and errors %v",
				partKey, expectedErr.Code, len(out.Deleted), out.Errors)
		}

		// the staged part is still there
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: mp.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{
				Parts: []types.CompletedPart{
					{ETag: parts[0].ETag, PartNumber: parts[0].PartNumber},
				},
			},
		})
		cancel()
		return err
	})
}

func ListObjectsV2_reserved_prefix(s *S3Conf) error {
	testName := "ListObjectsV2_reserved_prefix"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		_, _, err = uploadParts(s3client, 100, 1, bucket, obj, *mp.UploadId)
		if err != nil {
			return err
		}

		uploadDir := fmt.Sprintf(".sgwtmp/multipart/%x/%v/", sha256.Sum256([]byte(obj)), *mp.UploadId)
		for _, prefix := range []string{
			".sgwtmp/",
			".sgwtmp/multipart/",
			uploadDir,
			".SGWTMP" + strings.TrimPrefix(uploadDir, ".sgwtmp"),
		} {
			for _, delimiter := range []string{"", "/"} {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				res, err := s3client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
					Bucket:    &bucket,
					Prefix:    &prefix,
					Delimiter: &delimiter,
				})
				cancel()
				if err != nil {
					return err
				}
				if len(res.Contents) != 0 || len(res.CommonPrefixes) != 0 {
					return fmt.Errorf("prefix %q delimiter %q: expected nothing to be listed, instead got objects %v and common prefixes %v",
						prefix, delimiter, objStrings(res.Contents), res.CommonPrefixes)
				}
			}
		}

		return checkAndAbortUpload(s3client, bucket, obj, *mp.UploadId)
	})
}

// S3 takes "." and ".." segments as part of the key, but posix stores an
// object at the path of its key, which would resolve them to another
// object or to a path outside the bucket. Such keys are rejected.
func PutObject_dot_segment_key(s *S3Conf) error {
	testName := "PutObject_dot_segment_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		keys := []string{
			".",
			"./",
			"/.",
			"x/.",
			"x/..",
			"a/./b",
			"./" + obj,
			"a/../" + obj,
		}
		if !s.hostStyle {
			// without the bucket in the path these climb above its root
			keys = append(keys, "..", "../", "for/../../bar/", "../"+bucket+"/"+obj)
		}
		for _, key := range keys {
			_, err := putObjectWithData(10, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
			}, s3client)
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrBadRequest)); err != nil {
				return fmt.Errorf("%v: %w", key, err)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		if err != nil {
			return err
		}
		if res.ContentLength == nil || *res.ContentLength != 0 {
			return fmt.Errorf("expected %v to keep its empty body, instead got size %v", obj, res.ContentLength)
		}

		return nil
	})
}

func PostObject_dot_segment_key(s *S3Conf) error {
	testName := "PostObject_dot_segment_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, obj := range []string{
			".",
			"..",
			"./",
			"/.",
			"../",
			"/..",
			"../.",
			"a/./b",
			"a/../b",
			"../../../.",
			"../../../etc/passwd",
			"../../../../tmp/foo",
			"for/../../bar/",
			"a/a/a/../../../../../etc/passwd",
			"/a/../../b/../../c/../../../etc/passwd",
		} {
			resp, err := sendPostObject(PostRequestConfig{
				bucket:      bucket,
				key:         obj,
				s3Conf:      s,
				fileContent: []byte("data"),
			})
			if err != nil {
				return err
			}

			if err := checkHTTPResponseApiErr(resp, s3err.GetAPIError(s3err.ErrBadRequest)); err != nil {
				return fmt.Errorf("%v: %w", obj, err)
			}
		}

		return nil
	})
}

func DeleteObjects_dot_segment_key(s *S3Conf) error {
	testName := "DeleteObjects_dot_segment_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj, otherObj := "my-obj", "other-obj"
		_, err := putObjects(s3client, []string{obj, otherObj}, bucket)
		if err != nil {
			return err
		}

		// Every key resolves outside the bucket or to the bucket itself;
		// the ones climbing back into it name obj. A request holding any of
		// them is rejected as a whole, so its valid key isn't deleted
		// either.
		for _, key := range []string{
			".",
			"..",
			"../",
			"./" + obj,
			"a/../" + obj,
			"../../../etc/passwd",
			"../" + bucket + "/" + obj,
			"dir/../../" + bucket + "/" + obj,
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: &bucket,
				Delete: &types.Delete{
					Objects: []types.ObjectIdentifier{
						{Key: &otherObj},
						{Key: &key},
					},
				},
			})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrBadRequest)); err != nil {
				return fmt.Errorf("key %q: %w", key, err)
			}
		}

		for _, key := range []string{obj, otherObj} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("head %v: %w", key, err)
			}
		}

		return nil
	})
}

func CopyObject_dot_segment_copy_source(s *S3Conf) error {
	testName := "CopyObject_dot_segment_copy_source"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		for _, test := range []struct {
			copySource string
			object     string
		}{
			{"bucket/.", "."},
			{"bucket/..", ".."},
			{"bucket/../", "../"},
			{"bucket/foo/ba/../../../r/baz", "foo/ba/../../../r/baz"},
			// would copy obj
			{bucket + "/a/../" + obj, "a/../" + obj},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     &bucket,
				Key:        getPtr("obj"),
				CopySource: &test.copySource,
			})
			cancel()
			if err := checkApiErr(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceObject, test.object)); err != nil {
				return fmt.Errorf("%v: %w", test.copySource, err)
			}
		}

		return nil
	})
}

func UploadPartCopy_dot_segment_copy_source(s *S3Conf) error {
	testName := "UploadPartCopy_dot_segment_copy_source"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		// A malformed upload ID would be rejected before the copy source
		// is checked.
		mp, err := createMp(s3client, bucket, "obj")
		if err != nil {
			return err
		}

		partNumber := int32(1)
		for _, test := range []struct {
			copySource string
			object     string
		}{
			{"bucket/.", "."},
			{"bucket/..", ".."},
			{"bucket/../", "../"},
			{"bucket/foo/ba/../../../r/baz", "foo/ba/../../../r/baz"},
			// would copy obj
			{bucket + "/a/../" + obj, "a/../" + obj},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket:     &bucket,
				Key:        getPtr("obj"),
				UploadId:   mp.UploadId,
				CopySource: &test.copySource,
				PartNumber: &partNumber,
			})
			cancel()
			if err := checkApiErr(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceObject, test.object)); err != nil {
				return fmt.Errorf("%v: %w", test.copySource, err)
			}
		}

		return nil
	})
}

// emptySegmentKeys name the object "foo/bar", or the directory object
// "foo/", once posix resolves their empty segments.
var emptySegmentKeys = []string{
	"foo//bar",
	"foo//////bar",
	"/foo/bar",
	"////////foo/bar",
	"/foo//bar",
	"foo/bar//",
	"foo//",
	"/foo/",
}

// S3 takes the empty segments of repeated and leading slashes as part of the
// key, so "foo//bar" and "/foo/bar" are objects of their own, but posix
// stores an object at the path of its key, which would resolve them to the
// object "foo/bar". Such keys are rejected.
func PutObject_empty_segment_key(s *S3Conf) error {
	testName := "PutObject_empty_segment_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "foo/bar"
		objs, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		for _, key := range emptySegmentKeys {
			_, err := putObjectWithData(10, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &key,
			}, s3client)
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrBadRequest)); err != nil {
				return fmt.Errorf("%v: %w", key, err)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}
		if !compareObjects(objs, res.Contents) {
			return fmt.Errorf("expected the objects to be %v, instead got %v",
				objStrings(objs), objStrings(res.Contents))
		}

		return nil
	})
}

func GetObject_empty_segment_key(s *S3Conf) error {
	testName := "GetObject_empty_segment_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"foo/", "foo/bar"}, bucket)
		if err != nil {
			return err
		}

		for _, key := range emptySegmentKeys {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrBadRequest)); err != nil {
				return fmt.Errorf("get %v: %w", key, err)
			}

			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err == nil {
				return fmt.Errorf("head %v: expected the request to fail", key)
			}
			if err := checkSdkApiErr(err, "BadRequest"); err != nil {
				return fmt.Errorf("head %v: %w", key, err)
			}
		}

		return nil
	})
}

func DeleteObject_empty_segment_key(s *S3Conf) error {
	testName := "DeleteObject_empty_segment_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		objs := []string{"foo/", "foo/bar"}
		_, err := putObjects(s3client, objs, bucket)
		if err != nil {
			return err
		}

		for _, key := range emptySegmentKeys {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrBadRequest)); err != nil {
				return fmt.Errorf("%v: %w", key, err)
			}
		}

		for _, key := range objs {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("head %v: %w", key, err)
			}
		}

		return nil
	})
}

func PostObject_empty_segment_key(s *S3Conf) error {
	testName := "PostObject_empty_segment_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, obj := range emptySegmentKeys {
			resp, err := sendPostObject(PostRequestConfig{
				bucket:      bucket,
				key:         obj,
				s3Conf:      s,
				fileContent: []byte("data"),
			})
			if err != nil {
				return err
			}

			if err := checkHTTPResponseApiErr(resp, s3err.GetAPIError(s3err.ErrBadRequest)); err != nil {
				return fmt.Errorf("%v: %w", obj, err)
			}
		}

		return nil
	})
}

func DeleteObjects_empty_segment_key(s *S3Conf) error {
	testName := "DeleteObjects_empty_segment_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		objs := []string{"foo/", "foo/bar", "other-obj"}
		_, err := putObjects(s3client, objs, bucket)
		if err != nil {
			return err
		}

		// A request holding any of the keys is rejected as a whole, so its
		// valid key isn't deleted either.
		for _, key := range emptySegmentKeys {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: &bucket,
				Delete: &types.Delete{
					Objects: []types.ObjectIdentifier{
						{Key: getPtr("other-obj")},
						{Key: &key},
					},
				},
			})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrBadRequest)); err != nil {
				return fmt.Errorf("key %q: %w", key, err)
			}
		}

		for _, key := range objs {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("head %v: %w", key, err)
			}
		}

		return nil
	})
}

func CopyObject_empty_segment_copy_source(s *S3Conf) error {
	testName := "CopyObject_empty_segment_copy_source"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"foo/", "foo/bar"}, bucket)
		if err != nil {
			return err
		}

		for _, key := range emptySegmentKeys {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     &bucket,
				Key:        getPtr("obj"),
				CopySource: getPtr(bucket + "/" + key),
			})
			cancel()
			if err := checkApiErr(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceObject, key)); err != nil {
				return fmt.Errorf("%v: %w", key, err)
			}
		}

		return nil
	})
}

func UploadPartCopy_empty_segment_copy_source(s *S3Conf) error {
	testName := "UploadPartCopy_empty_segment_copy_source"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"foo/", "foo/bar"}, bucket)
		if err != nil {
			return err
		}

		// A malformed upload ID would be rejected before the copy source
		// is checked.
		mp, err := createMp(s3client, bucket, "obj")
		if err != nil {
			return err
		}

		partNumber := int32(1)
		for _, key := range emptySegmentKeys {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket:     &bucket,
				Key:        getPtr("obj"),
				UploadId:   mp.UploadId,
				CopySource: getPtr(bucket + "/" + key),
				PartNumber: &partNumber,
			})
			cancel()
			if err := checkApiErr(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceObject, key)); err != nil {
				return fmt.Errorf("%v: %w", key, err)
			}
		}

		return nil
	})
}
