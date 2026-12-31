package posix

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func TestUploadPartCopyMissingSource(t *testing.T) {
	ctx := context.Background()
	missing := s3err.GetAPIError(s3err.ErrNoSuchKey)

	for name, metaFn := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			bucket, key := "bucket", "dst"
			p := newVersionedTestPosix(t, metaFn)
			createTestBucket(t, p, bucket)
			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket, Key: &key,
			})
			if err != nil {
				t.Fatal(err)
			}

			checkUploadPartCopy := func(source string, want error) {
				t.Helper()
				_, err := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
					Bucket: &bucket, Key: &key, UploadId: &mp.UploadId,
					CopySourceRange: aws.String(""), PartNumber: aws.Int32(1), CopySource: aws.String(bucket + "/" + source),
				})
				if !errors.Is(err, want) {
					t.Errorf("UploadPartCopy from %q: got %v, want %v", source, err, want)
				}
			}
			checkCopyObject := func(source string, want error) {
				t.Helper()
				_, err := p.CopyObject(ctx, s3response.CopyObjectInput{
					Bucket:              &bucket,
					Key:                 &key,
					CopySource:          aws.String(bucket + "/" + source),
					ExpectedBucketOwner: aws.String(""),
					MetadataDirective:   types.MetadataDirectiveCopy,
				})
				if !errors.Is(err, want) {
					t.Errorf("CopyObject from %q: got %v, want %v", source, err, want)
				}
			}

			putVersion(t, p, "file", "")
			checkUploadPartCopy("missing", missing)
			checkUploadPartCopy("file/child", missing)
			checkCopyObject("file/child", missing)

			if err := p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusEnabled); err != nil {
				t.Fatal(err)
			}
			version := putVersion(t, p, "file", "data")
			checkUploadPartCopy("file/child", missing)
			checkCopyObject("file/child", missing)

			var wantExplicitVersion error = missing
			if name == "sidecar" {
				wantExplicitVersion = s3err.GetNoSuchVersionErr("file/child", version)
			}
			checkUploadPartCopy("file/child?versionId="+version, wantExplicitVersion)
		})
	}

	t.Run("xattr_race_parent_replaced", func(t *testing.T) {
		bucket, key := "bucket", "dst"
		p := newVersionedTestPosix(t, metaModes(t)["xattr"])
		createTestBucket(t, p, bucket)
		mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
			Bucket: &bucket, Key: &key,
		})
		if err != nil {
			t.Fatal(err)
		}

		check := func(source string) {
			t.Helper()
			_, err := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket: &bucket, Key: &key, UploadId: &mp.UploadId,
				CopySourceRange: aws.String(""), PartNumber: aws.Int32(1), CopySource: aws.String(bucket + "/" + source),
			})
			if !errors.Is(err, missing) {
				t.Errorf("copy from %q: got %v, want %v", source, err, missing)
			}
		}

		replaceDir := func(name string) func() {
			return func() {
				dir := p.ObjectPath(bucket, name)
				if err := os.RemoveAll(dir); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dir, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
		}

		// Replace the parent after stat and the delete-marker check, before open.
		putVersion(t, p, "dir/child", "")
		replaceFileParent := replaceDir("dir")
		orig := p.meta
		p.meta = partETagsMeta{removeAfterReadMeta{object: "dir/child", attribute: deleteMarkerKey, remove: &replaceFileParent}}
		check("dir/child")
		p.meta = orig

		// Replace the parent after stat and the delete-marker check, before isDirObject.
		putVersion(t, p, "dir2/sub/", "")
		replaceDirParent := replaceDir("dir2")
		p.meta = partETagsMeta{removeAfterReadMeta{object: "dir2/sub/", attribute: deleteMarkerKey, remove: &replaceDirParent}}
		check("dir2/sub/")
		p.meta = orig
	})
}
