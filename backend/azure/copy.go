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

package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/sas"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/service"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/internal/novaluesclient"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

const copyPollInterval = 500 * time.Millisecond

// copySourceAttempts is how many times UploadPartCopy checks and copies a
// source that other requests keep changing
const copySourceAttempts = 3

// errCopySourceChanged signals that the copy source was overwritten or deleted
// after its properties were checked
var errCopySourceChanged = errors.New("copy source changed")

// errServerSideCopyFallback signals that server-side copy could not be started
// and the caller should fall back to download+reupload. Failures before the
// copy is started are wrapped in this sentinel; once StartCopyFromURL has
// succeeded the destination blob has been written, so later failures are
// returned as-is rather than silently re-copying through the gateway.
var errServerSideCopyFallback = errors.New("server-side copy unavailable")

func (az *Azure) copySourceURL(ctx context.Context, srcBucket, srcObj string) (string, error) {
	if az.sharedkeyCreds != nil {
		now := time.Now().UTC()
		sasQueryParams, err := sas.BlobSignatureValues{
			Protocol:      sas.ProtocolHTTPS,
			Version:       az.copySASVersion,
			StartTime:     now.Add(-10 * time.Second),
			ExpiryTime:    now.Add(15 * time.Minute),
			Permissions:   (&sas.BlobPermissions{Read: true}).String(),
			ContainerName: srcBucket,
			BlobName:      srcObj,
		}.SignWithSharedKey(az.sharedkeyCreds)
		if err != nil {
			return "", err
		}

		return az.getBlobURL(srcBucket, srcObj) + "?" + sasQueryParams.Encode(), nil
	}

	if az.sasToken != "" {
		return az.getBlobURL(srcBucket, srcObj) + "?" + az.sasToken, nil
	}

	if az.defaultCreds != nil {
		now := time.Now().UTC()
		info := service.KeyInfo{
			Start:  backend.GetPtrFromString(now.Add(-10 * time.Second).Format(sas.TimeFormat)),
			Expiry: backend.GetPtrFromString(now.Add(48 * time.Hour).Format(sas.TimeFormat)),
		}

		udc, err := az.client.ServiceClient().GetUserDelegationCredential(ctx, info, nil)
		if err != nil {
			return "", fmt.Errorf("get user delegation credential: %w", err)
		}

		perms := &sas.BlobPermissions{Read: true}
		sasQueryParams, err := sas.BlobSignatureValues{
			Protocol:      sas.ProtocolHTTPS,
			Version:       az.copySASVersion,
			StartTime:     now.Add(-10 * time.Second),
			ExpiryTime:    now.Add(15 * time.Minute),
			Permissions:   perms.String(),
			ContainerName: srcBucket,
			BlobName:      srcObj,
		}.SignWithUserDelegation(udc)
		if err != nil {
			return "", fmt.Errorf("sign user delegation sas: %w", err)
		}

		return az.getBlobURL(srcBucket, srcObj) + "?" + sasQueryParams.Encode(), nil
	}

	return "", errors.New("no credentials available")
}

// checkCopySource checks the version id and the expected bucket owner of a copy
// source. Azure buckets have no versions, so only the "null" version exists.
func (az *Azure) checkCopySource(ctx context.Context, srcBucket, srcVersionId string, expectedOwner *string) error {
	if getString(expectedOwner) != "" {
		aclData, err := az.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: &srcBucket})
		if err != nil {
			return err
		}
		srcAcl, err := auth.ParseACL(aclData)
		if err != nil {
			return err
		}
		if srcAcl.Owner != *expectedOwner {
			return s3err.GetAPIError(s3err.ErrAccessDenied)
		}
	}

	if srcVersionId != "" && srcVersionId != "null" {
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, srcVersionId)
	}

	return nil
}

// stagePartCopy checks the copy source and stages the requested range of it as
// a block. The copy is conditional on the ETag of the checked blob, and returns
// errCopySourceChanged when that blob is no longer the current one.
func (az *Azure) stagePartCopy(ctx context.Context, input *s3.UploadPartCopyInput, srcBucket, srcObj string) error {
	srcClient, err := az.getBlobClient(srcBucket, srcObj)
	if err != nil {
		return err
	}
	props, err := srcClient.GetProperties(ctx, nil)
	if err != nil {
		return azureErrToS3Err(err)
	}

	if props.ETag != nil && props.LastModified != nil {
		err = backend.EvaluateCopySourcePreconditions(convertAzureEtag(props.ETag), *props.LastModified,
			backend.PreConditions{
				IfMatch:       input.CopySourceIfMatch,
				IfNoneMatch:   input.CopySourceIfNoneMatch,
				IfModSince:    input.CopySourceIfModifiedSince,
				IfUnmodeSince: input.CopySourceIfUnmodifiedSince,
			})
		if err != nil {
			return err
		}
	}

	var size int64
	if props.ContentLength != nil {
		size = *props.ContentLength
	}
	start, length, err := backend.ParseCopySourceRange(size, getString(input.CopySourceRange))
	if err != nil {
		return err
	}
	// a part is a single block, which Azure limits below the S3 part size
	limit := min(az.copyObjectThreshold, blockblob.MaxStageBlockBytes)
	if length > limit {
		return s3err.GetCopySourceObjectTooLargeErr(limit)
	}

	// as in UploadPart, an empty part is tracked instead of staged
	if length == 0 {
		return az.trackZeroBytePart(ctx, *input.Bucket, *input.Key, *input.UploadId, *input.PartNumber)
	}

	dstClient, err := az.getBlockBlobClient(*input.Bucket, *input.Key)
	if err != nil {
		return err
	}
	blockID := blockIDInt32ToBase64(*input.PartNumber)
	srcRange := blob.HTTPRange{Offset: start, Count: length}

	// Azure reads the source on its own, so it needs a signed URL of it
	srcURL, err := az.copySourceURL(ctx, srcBucket, srcObj)
	if err == nil {
		_, err = dstClient.StageBlockFromURL(ctx, blockID, srcURL, &blockblob.StageBlockFromURLOptions{
			Range: srcRange,
			SourceModifiedAccessConditions: &blob.SourceModifiedAccessConditions{
				SourceIfMatch: props.ETag,
			},
		})
		if isCopySourceChanged(err) {
			return errCopySourceChanged
		}
		if !bloberror.HasCode(err, bloberror.CannotVerifyCopySource) {
			return parseMpError(err)
		}
	}

	// As in CopyObject, the gateway copies a source that can't be signed, or
	// that Azure can't read, such as one behind a storage firewall
	debuglogger.Logf("falling back to download+reupload of part %v (%q/%q -> %q/%q): %v",
		*input.PartNumber, srcBucket, srcObj, *input.Bucket, *input.Key, err)
	return stagePartDownload(ctx, dstClient, blockID, &blobRangeReader{
		client: srcClient,
		rng:    srcRange,
		etag:   props.ETag,
	})
}

// isCopySourceChanged reports whether Put Block From URL failed because the
// source is not the checked blob anymore: it was overwritten, or it is gone.
func isCopySourceChanged(err error) bool {
	if bloberror.HasCode(err, bloberror.SourceConditionNotMet) {
		return true
	}
	var azErr *azcore.ResponseError
	return errors.As(err, &azErr) &&
		azErr.ErrorCode == string(bloberror.CannotVerifyCopySource) &&
		azErr.StatusCode == http.StatusNotFound
}

// stagePartDownload stages a block with the source range read through the
// gateway, for a source that Azure can't be given a signed URL of or can't read.
func stagePartDownload(ctx context.Context, dstClient *blockblob.Client, blockID string, src *blobRangeReader) error {
	// net/http may read the request body after StageBlock has returned, which
	// opens a new download: it must not call Value on the request context, and
	// it ends with cancel
	ctx, cancel := context.WithCancel(novaluesclient.WithoutValues(ctx))
	defer cancel()
	src.ctx = ctx

	// Open the download first, for its errors to be those of the source
	err := src.open()
	if bloberror.HasCode(err, bloberror.ConditionNotMet) {
		return errCopySourceChanged
	}
	if err != nil {
		return azureErrToS3Err(err)
	}
	defer src.Close()

	_, err = dstClient.StageBlock(ctx, blockID, src, nil)
	if bloberror.HasCode(err, bloberror.ConditionNotMet) {
		// the download was resumed after the source was overwritten
		return errCopySourceChanged
	}
	return parseMpError(err)
}

// blobRangeReader reads a range of a blob as the io.ReadSeekCloser that
// StageBlock takes, without holding the range in memory. StageBlock seeks to
// find the length of the body and to send it again on a retry: a read at
// another offset than the one of the open download starts a new download.
type blobRangeReader struct {
	ctx    context.Context
	client *blob.Client
	rng    blob.HTTPRange
	etag   *azcore.ETag

	// the HTTP transport may still read the body of a failed request
	mu         sync.Mutex
	offset     int64
	body       io.ReadCloser
	bodyOffset int64
}

func (r *blobRangeReader) open() error {
	if r.body != nil {
		r.body.Close()
		r.body = nil
	}

	resp, err := r.client.DownloadStream(r.ctx, &blob.DownloadStreamOptions{
		Range: blob.HTTPRange{Offset: r.rng.Offset + r.offset, Count: r.rng.Count - r.offset},
		AccessConditions: &blob.AccessConditions{
			ModifiedAccessConditions: &blob.ModifiedAccessConditions{IfMatch: r.etag},
		},
	})
	if err != nil {
		return err
	}
	r.body = resp.NewRetryReader(r.ctx, nil)
	r.bodyOffset = r.offset
	return nil
}

func (r *blobRangeReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.offset >= r.rng.Count {
		return 0, io.EOF
	}
	if r.body == nil || r.bodyOffset != r.offset {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.body.Read(p)
	r.offset += int64(n)
	r.bodyOffset = r.offset
	return n, err
}

func (r *blobRangeReader) Seek(offset int64, whence int) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch whence {
	case io.SeekCurrent:
		offset += r.offset
	case io.SeekEnd:
		offset += r.rng.Count
	}
	if offset < 0 {
		return 0, errors.New("seek before the start of the blob range")
	}
	r.offset = offset
	return offset, nil
}

func (r *blobRangeReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.body == nil {
		return nil
	}
	err := r.body.Close()
	r.body = nil
	return err
}

func (az *Azure) serverSideCopyObject(
	ctx context.Context,
	input s3response.CopyObjectInput,
	srcBucket, srcObj string,
	dstClient, srcClient *blob.Client,
	srcProps *blob.GetPropertiesResponse,
) (s3response.CopyObjectOutput, error) {
	srcURL, err := az.copySourceURL(ctx, srcBucket, srcObj)
	if err != nil {
		// Any failure to build a signed source URL means server-side copy can't
		// be started at all, so fall back instead of failing the request. This
		// notably covers GetUserDelegationCredential, which fails if the gateway
		// identity lacks the Storage Blob Delegator role or the endpoint doesn't
		// implement the delegation key API.
		return s3response.CopyObjectOutput{}, fmt.Errorf("%w: %v", errServerSideCopyFallback, err)
	}

	opts := &blob.StartCopyFromURLOptions{}

	// Copy Blob reads absent x-ms-meta-* headers as "inherit the source
	// metadata", so an empty opts.Metadata cannot express "no metadata". When
	// filtering empties the set, the destination metadata has to be cleared
	// after the copy instead.
	clearMetadata := false

	if input.MetadataDirective == types.MetadataDirectiveReplace {
		meta := input.Metadata
		if meta == nil {
			meta = make(map[string]string)
		}
		if getString(input.Expires) != "" {
			meta[string(keyExpires)] = *input.Expires
		}
		if getString(input.WebsiteRedirectLocation) != "" {
			meta[string(keyWebsiteRedirect)] = *input.WebsiteRedirectLocation
		}
		opts.Metadata = parseMetadata(meta)
	} else {
		// MetadataDirective COPY: StartCopyFromURL would otherwise copy the
		// source blob's metadata verbatim, including internal keys such as
		// the website redirect and the multipart metadata. Set the metadata
		// explicitly so those keys are dropped from the destination, matching
		// the download+reupload fallback.
		if srcProps == nil {
			return s3response.CopyObjectOutput{}, fmt.Errorf(
				"%w: source properties required to filter metadata", errServerSideCopyFallback)
		}
		if meta := parseAzMetadata(srcProps.Metadata); meta != nil {
			deleteUncopiedMetadata(meta)
			opts.Metadata = parseMetadata(meta)
			clearMetadata = len(meta) == 0
		}
	}

	if input.TaggingDirective == types.TaggingDirectiveReplace {
		tags, err := backend.ParseObjectTags(getString(input.Tagging))
		if err != nil {
			return s3response.CopyObjectOutput{}, err
		}
		opts.BlobTags = tags
	}

	startResp, err := dstClient.StartCopyFromURL(ctx, srcURL, opts)
	if err != nil {
		return s3response.CopyObjectOutput{}, fmt.Errorf("%w: %v", errServerSideCopyFallback, err)
	}

	finalProps, err := az.waitForCopy(ctx, dstClient, startResp.CopyStatus)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}

	if clearMetadata {
		res, err := dstClient.SetMetadata(ctx, nil, nil)
		if err != nil {
			return s3response.CopyObjectOutput{}, azureErrToS3Err(err)
		}
		if res.LastModified != nil {
			finalProps.LastModified = res.LastModified
		}
		if res.ETag != nil {
			finalProps.ETag = res.ETag
		}
	}

	if input.MetadataDirective == types.MetadataDirectiveReplace {
		res, err := dstClient.SetHTTPHeaders(ctx, blob.HTTPHeaders{
			BlobCacheControl:       input.CacheControl,
			BlobContentDisposition: input.ContentDisposition,
			BlobContentEncoding:    input.ContentEncoding,
			BlobContentLanguage:    input.ContentLanguage,
			BlobContentType:        input.ContentType,
		}, nil)
		if err != nil {
			return s3response.CopyObjectOutput{}, azureErrToS3Err(err)
		}
		if res.LastModified != nil {
			finalProps.LastModified = res.LastModified
		}
		if res.ETag != nil {
			finalProps.ETag = res.ETag
		}
	}

	if input.TaggingDirective == types.TaggingDirectiveCopy {
		res, err := srcClient.GetTags(ctx, nil)
		if err != nil {
			return s3response.CopyObjectOutput{}, azureErrToS3Err(err)
		}
		_, err = dstClient.SetTags(ctx, parseAzTags(res.BlobTagSet), nil)
		if err != nil {
			return s3response.CopyObjectOutput{}, azureErrToS3Err(err)
		}
	}

	if err := az.applyCopyObjectLock(ctx, *input.Bucket, *input.Key, input); err != nil {
		return s3response.CopyObjectOutput{}, err
	}

	var etag string
	if finalProps.ETag != nil {
		etag = convertAzureEtag(finalProps.ETag)
	} else if startResp.ETag != nil {
		etag = convertAzureEtag(startResp.ETag)
	}

	lastModified := finalProps.LastModified
	if lastModified == nil {
		lastModified = startResp.LastModified
	}

	return s3response.CopyObjectOutput{
		CopyObjectResult: &s3response.CopyObjectResult{
			LastModified: lastModified,
			ETag:         backend.GetPtrFromString(etag),
		},
	}, nil
}

func (az *Azure) waitForCopy(ctx context.Context, dstClient *blob.Client, initialStatus *blob.CopyStatusType) (*blob.GetPropertiesResponse, error) {
	status := initialStatus
	for status != nil && *status == blob.CopyStatusTypePending {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(copyPollInterval):
		}

		props, err := dstClient.GetProperties(ctx, nil)
		if err != nil {
			return nil, azureErrToS3Err(err)
		}
		status = props.CopyStatus
	}

	props, err := dstClient.GetProperties(ctx, nil)
	if err != nil {
		return nil, azureErrToS3Err(err)
	}

	if props.CopyStatus != nil {
		switch *props.CopyStatus {
		case blob.CopyStatusTypeFailed, blob.CopyStatusTypeAborted:
			return nil, fmt.Errorf("blob copy failed with status %s", *props.CopyStatus)
		}
	}

	return &props, nil
}

func (az *Azure) applyCopyObjectLock(ctx context.Context, bucket, key string, input s3response.CopyObjectInput) error {
	if input.ObjectLockLegalHoldStatus != "" {
		err := az.PutObjectLegalHold(ctx, bucket, key, "", input.ObjectLockLegalHoldStatus == types.ObjectLockLegalHoldStatusOn)
		if err != nil {
			if errors.Is(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)) {
				err = s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)
			}
			return azureErrToS3Err(err)
		}
	}

	// a copy without Object Lock parameters of its own gets the retention of
	// the bucket's default rule
	var retention []byte
	var err error
	switch {
	case input.ObjectLockMode != "" && input.ObjectLockRetainUntilDate != nil:
		retention, err = json.Marshal(s3response.PutObjectRetentionInput{
			Mode: types.ObjectLockRetentionMode(input.ObjectLockMode),
			RetainUntilDate: s3response.AmzDate{
				Time: *input.ObjectLockRetainUntilDate,
			},
		})
		if err != nil {
			return fmt.Errorf("parse object retention: %w", err)
		}
	case input.ObjectLockLegalHoldStatus == "" && input.ObjectLockMode == "":
		retention, err = az.bucketDefaultRetention(ctx, bucket)
		if err != nil {
			return err
		}
	}
	if retention == nil {
		return nil
	}

	err = az.PutObjectRetention(ctx, bucket, key, "", retention)
	if err != nil {
		if errors.Is(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)) {
			err = s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)
		}
		return azureErrToS3Err(err)
	}

	return nil
}

// deleteUncopiedMetadata removes from the metadata of a copy's source the
// keys the copy doesn't take with the COPY metadata directive: the website
// redirect and the Object Lock settings, which are the source's own, and the
// parts of the multipart upload the source was completed from, as a copy is
// an object of a single part that no upload wrote.
func deleteUncopiedMetadata(meta map[string]string) {
	delete(meta, string(keyWebsiteRedirect))
	delete(meta, string(keyObjRetention))
	delete(meta, string(keyObjLegalHold))
	delete(meta, string(keyMpMetadata))
}
