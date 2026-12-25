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

package controllers

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3api/middlewares"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3event"
	"github.com/versity/versitygw/s3response"
)

func (c S3ApiController) PutObjectTagging(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	versionId := ctx.Query("versionId")
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	IsBucketPublic := utils.ContextKeyPublicBucket.IsSet(ctx)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)

	if err := utils.ValidateVersionId(ctx); err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	action := auth.PutObjectTaggingAction
	if versionId != "" {
		action = auth.PutObjectVersionTaggingAction
	}

	err := c.verifyAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionWrite,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{action},
		IsPublicRequest: IsBucketPublic,
	})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	tagging, err := utils.ParseTagging(ctx.BodyRaw(), backend.ObjectTagSet)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = c.be.PutObjectTagging(ctx.RequestCtx(), bucket, key, versionId, tagging)
	return &Response{
		Headers: map[string]*string{
			"x-amz-version-id": &versionId,
		},
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
			EventName:   s3event.EventObjectTaggingPut,
		},
	}, err
}

func (c S3ApiController) PutObjectRetention(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	versionId := ctx.Query("versionId")
	bypass := strings.EqualFold(ctx.Get("X-Amz-Bypass-Governance-Retention"), "true")
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	IsBucketPublic := utils.ContextKeyPublicBucket.IsSet(ctx)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)

	if err := utils.ValidateVersionId(ctx); err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err := c.verifyAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionWrite,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{auth.PutObjectRetentionAction},
		IsPublicRequest: IsBucketPublic,
	})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	// parse the request body bytes into a go struct and validate
	retention, err := auth.ParseObjectLockRetentionInput(ctx.BodyRaw())
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	// check if the operation is allowed
	err = auth.IsObjectLockRetentionPutAllowed(ctx, c.be, c.iam, bucket, key, versionId, acct, retention, bypass)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	// parse the retention to JSON
	data, err := auth.ParseObjectLockRetentionInputToJSON(retention)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = c.be.PutObjectRetention(ctx.RequestCtx(), bucket, key, versionId, data)
	return &Response{
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}, err
}

func (c S3ApiController) PutObjectLegalHold(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	versionId := ctx.Query("versionId")
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	IsBucketPublic := utils.ContextKeyPublicBucket.IsSet(ctx)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)

	if err := utils.ValidateVersionId(ctx); err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err := c.verifyAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionWrite,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{auth.PutObjectLegalHoldAction},
		IsPublicRequest: IsBucketPublic,
	})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	var legalHold types.ObjectLockLegalHold
	if err := xml.Unmarshal(ctx.BodyRaw(), &legalHold); err != nil {
		debuglogger.Logf("failed to parse request body: %v", err)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetAPIError(s3err.ErrMalformedXML)
	}

	if legalHold.Status != types.ObjectLockLegalHoldStatusOff && legalHold.Status != types.ObjectLockLegalHoldStatusOn {
		debuglogger.Logf("invalid legal hold status: %v", legalHold.Status)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetAPIError(s3err.ErrMalformedXML)
	}

	err = c.be.PutObjectLegalHold(ctx.RequestCtx(), bucket, key, versionId, legalHold.Status == types.ObjectLockLegalHoldStatusOn)
	return &Response{
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}, err
}

func (c S3ApiController) UploadPart(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	partNumber := int32(fiber.Query(ctx, "partNumber", -1))
	uploadId := ctx.Query("uploadId")
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	IsBucketPublic := utils.ContextKeyPublicBucket.IsSet(ctx)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)

	contentLengthStr := ctx.Get("Content-Length")
	if contentLengthStr == "" {
		contentLengthStr = "0"
	}
	decodedLength := ctx.Get("X-Amz-Decoded-Content-Length")

	// A malformed upload ID is rejected before access is verified and
	// before the part number, the x-amz-checksum headers or the body are
	// checked.
	err := c.be.ValidateUploadID(uploadId)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	ssec, err := c.parseSSECHeaders(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = c.verifyAccess(ctx,
		auth.AccessOptions{
			Acl:             parsedAcl,
			AclPermission:   auth.PermissionWrite,
			IsRoot:          isRoot,
			Acc:             acct,
			Bucket:          bucket,
			Object:          key,
			Actions:         []auth.Action{auth.PutObjectAction},
			IsPublicRequest: IsBucketPublic,
			Encryption:      auth.NewMultipartEncryption(uploadId, ssec.Algorithm),
		})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	if partNumber < minPartNumber || partNumber > int32(c.effectiveMpMaxParts()) {
		debuglogger.Logf("invalid part number: %d", partNumber)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, ctx.Query("partNumber"))
	}
	contentLength, err := strconv.ParseInt(contentLengthStr, 10, 64)
	if err != nil {
		debuglogger.Logf("error parsing content length %q: %v", contentLengthStr, err)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetAPIError(s3err.ErrInvalidRequest)
	}

	algorithm, checksums, err := utils.ParseChecksumHeadersAndSdkAlgo(ctx)
	if err != nil {
		debuglogger.Logf("err parsing checksum headers: %v", err)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	var body io.Reader
	bodyi := utils.ContextKeyBodyReader.Get(ctx)
	if bodyi != nil {
		body = bodyi.(io.Reader)
	} else {
		body = bytes.NewReader([]byte{})
	}
	_, chunked := body.(middlewares.ChecksumReader)
	if chunked && decodedLength != "" {
		contentLength, err = strconv.ParseInt(decodedLength, 10, 64)
		if err != nil {
			debuglogger.Logf("error parsing content length %q: %v", decodedLength, err)
			return &Response{
				MetaOpts: &MetaOptions{
					BucketOwner: parsedAcl.Owner,
				},
			}, s3err.GetAPIError(s3err.ErrInvalidRequest)
		}
	}
	// aws-chunked bodies are framed and length-checked by the chunk readers
	// (the ones implementing middlewares.ChecksumReader). A plain body has
	// nothing but Content-Length to tell a finished upload from an aborted one.
	if !chunked && contentLength > 0 {
		body = utils.NewContentLengthReader(body, contentLength)
	}

	res, err := c.be.UploadPart(ctx.RequestCtx(),
		&s3.UploadPartInput{
			Bucket:               &bucket,
			Key:                  &key,
			UploadId:             &uploadId,
			PartNumber:           &partNumber,
			ContentLength:        &contentLength,
			SSECustomerAlgorithm: ssec.Algorithm,
			SSECustomerKey:       ssec.Key,
			SSECustomerKeyMD5:    ssec.KeyMD5,
			ContentMD5:           utils.GetStringPtr(ctx.Get("Content-MD5")),
			Body:                 body,
			ChecksumAlgorithm:    algorithm,
			ChecksumCRC32:        utils.GetStringPtr(checksums[types.ChecksumAlgorithmCrc32]),
			ChecksumCRC32C:       utils.GetStringPtr(checksums[types.ChecksumAlgorithmCrc32c]),
			ChecksumSHA1:         utils.GetStringPtr(checksums[types.ChecksumAlgorithmSha1]),
			ChecksumSHA256:       utils.GetStringPtr(checksums[types.ChecksumAlgorithmSha256]),
			ChecksumCRC64NVME:    utils.GetStringPtr(checksums[types.ChecksumAlgorithmCrc64nvme]),
			ChecksumSHA512:       utils.GetStringPtr(checksums[types.ChecksumAlgorithmSha512]),
			ChecksumMD5:          utils.GetStringPtr(checksums[types.ChecksumAlgorithmMd5]),
			ChecksumXXHASH64:     utils.GetStringPtr(checksums[types.ChecksumAlgorithmXxhash64]),
			ChecksumXXHASH3:      utils.GetStringPtr(checksums[types.ChecksumAlgorithmXxhash3]),
			ChecksumXXHASH128:    utils.GetStringPtr(checksums[types.ChecksumAlgorithmXxhash128]),
		})
	var headers map[string]*string
	if err == nil {
		headers = map[string]*string{
			"ETag":                                            res.ETag,
			"x-amz-checksum-crc32":                            res.ChecksumCRC32,
			"x-amz-checksum-crc32c":                           res.ChecksumCRC32C,
			"x-amz-checksum-crc64nvme":                        res.ChecksumCRC64NVME,
			"x-amz-checksum-sha1":                             res.ChecksumSHA1,
			"x-amz-checksum-sha256":                           res.ChecksumSHA256,
			"x-amz-checksum-sha512":                           res.ChecksumSHA512,
			"x-amz-checksum-md5":                              res.ChecksumMD5,
			"x-amz-checksum-xxhash64":                         res.ChecksumXXHASH64,
			"x-amz-checksum-xxhash3":                          res.ChecksumXXHASH3,
			"x-amz-checksum-xxhash128":                        res.ChecksumXXHASH128,
			"x-amz-server-side-encryption":                    utils.ConvertToStringPtr(res.ServerSideEncryption),
			"x-amz-server-side-encryption-aws-kms-key-id":     res.SSEKMSKeyId,
			"x-amz-server-side-encryption-bucket-key-enabled": utils.ConvertPtrToStringPtr(res.BucketKeyEnabled),
			"x-amz-server-side-encryption-customer-algorithm": res.SSECustomerAlgorithm,
			"x-amz-server-side-encryption-customer-key-MD5":   res.SSECustomerKeyMD5,
		}
	}
	return &Response{
		Headers: headers,
		MetaOpts: &MetaOptions{
			ContentLength: contentLength,
			BucketOwner:   parsedAcl.Owner,
		},
	}, err

}

func (c S3ApiController) UploadPartCopy(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	copySource := ctx.Get("X-Amz-Copy-Source")
	copySrcRange := ctx.Get("X-Amz-Copy-Source-Range")
	expectedSrcBucketOwnerUPC := ctx.Get("X-Amz-Source-Expected-Bucket-Owner")
	partNumber := int32(fiber.Query(ctx, "partNumber", -1))
	uploadId := ctx.Query("uploadId")
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	IsBucketPublic := utils.ContextKeyPublicBucket.IsSet(ctx)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)

	// A malformed upload ID is rejected before access is verified and
	// before the part number or anything about the copy source is checked.
	err := c.be.ValidateUploadID(uploadId)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = utils.ValidateCopySource(copySource, c.be)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	srcSSEC, err := c.parseCopySourceSSECHeaders(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	ssec, err := c.parseSSECHeaders(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = c.verifyObjectCopyAccess(ctx, copySource,
		auth.AccessOptions{
			Acl:             parsedAcl,
			AclPermission:   auth.PermissionWrite,
			IsRoot:          isRoot,
			Acc:             acct,
			Bucket:          bucket,
			Object:          key,
			Actions:         []auth.Action{auth.PutObjectAction},
			IsPublicRequest: IsBucketPublic,
			Encryption:      auth.NewMultipartEncryption(uploadId, ssec.Algorithm),
		})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	if partNumber < minPartNumber || partNumber > int32(c.effectiveMpMaxParts()) {
		debuglogger.Logf("invalid part number: %d", partNumber)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, ctx.Query("partNumber"))
	}

	preconditionHdrs := utils.ParsePreconditionHeaders(ctx, utils.WithCopySource())

	resp, err := c.be.UploadPartCopy(ctx.RequestCtx(),
		&s3.UploadPartCopyInput{
			SSECustomerAlgorithm:           ssec.Algorithm,
			SSECustomerKey:                 ssec.Key,
			SSECustomerKeyMD5:              ssec.KeyMD5,
			CopySourceSSECustomerAlgorithm: srcSSEC.Algorithm,
			CopySourceSSECustomerKey:       srcSSEC.Key,
			CopySourceSSECustomerKeyMD5:    srcSSEC.KeyMD5,
			Bucket:                         &bucket,
			Key:                            &key,
			CopySource:                     &copySource,
			PartNumber:                     &partNumber,
			UploadId:                       &uploadId,
			CopySourceRange:                &copySrcRange,
			CopySourceIfMatch:              preconditionHdrs.IfMatch,
			CopySourceIfNoneMatch:          preconditionHdrs.IfNoneMatch,
			CopySourceIfModifiedSince:      preconditionHdrs.IfModSince,
			CopySourceIfUnmodifiedSince:    preconditionHdrs.IfUnmodeSince,
			ExpectedSourceBucketOwner:      &expectedSrcBucketOwnerUPC,
		})
	var headers map[string]*string
	if err == nil {
		headers = map[string]*string{
			"x-amz-copy-source-version-id":                    &resp.CopySourceVersionId,
			"x-amz-server-side-encryption":                    utils.ConvertToStringPtr(resp.ServerSideEncryption),
			"x-amz-server-side-encryption-aws-kms-key-id":     resp.SSEKMSKeyId,
			"x-amz-server-side-encryption-bucket-key-enabled": utils.ConvertPtrToStringPtr(resp.BucketKeyEnabled),
			"x-amz-server-side-encryption-customer-algorithm": resp.SSECustomerAlgorithm,
			"x-amz-server-side-encryption-customer-key-MD5":   resp.SSECustomerKeyMD5,
		}
	}
	return &Response{
		Headers: headers,
		Data:    resp,
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}, err
}

func (c S3ApiController) PutObjectAcl(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	acl := ctx.Get("X-Amz-Acl")
	grantFullControl := ctx.Get("X-Amz-Grant-Full-Control")
	grantRead := ctx.Get("X-Amz-Grant-Read")
	grantReadACP := ctx.Get("X-Amz-Grant-Read-Acp")
	grantWrite := ctx.Get("X-Amz-Grant-Write")
	grantWriteACP := ctx.Get("X-Amz-Grant-Write-Acp")
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)

	err := c.verifyAccess(ctx,
		auth.AccessOptions{
			Acl:           parsedAcl,
			AclPermission: auth.PermissionWrite,
			IsRoot:        isRoot,
			Acc:           acct,
			Bucket:        bucket,
			Object:        key,
			Actions:       []auth.Action{auth.PutObjectAclAction},
		})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = c.be.PutObjectAcl(ctx.RequestCtx(), &s3.PutObjectAclInput{
		Bucket:           &bucket,
		Key:              &key,
		GrantFullControl: &grantFullControl,
		GrantRead:        &grantRead,
		GrantWrite:       &grantWrite,
		ACL:              types.ObjectCannedACL(acl),
		GrantReadACP:     &grantReadACP,
		GrantWriteACP:    &grantWriteACP,
	})
	return &Response{
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
			EventName:   s3event.EventObjectAclPut,
		},
	}, err
}

func (c S3ApiController) CopyObject(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	copySource := ctx.Get("X-Amz-Copy-Source")
	expectedSrcBucketOwner := ctx.Get("X-Amz-Source-Expected-Bucket-Owner")
	metaDirective := types.MetadataDirective(ctx.Get("X-Amz-Metadata-Directive", string(types.MetadataDirectiveCopy)))
	taggingDirective := types.TaggingDirective(ctx.Get("X-Amz-Tagging-Directive", string(types.TaggingDirectiveCopy)))
	contentType := ctx.Get("Content-Type", defaultContentType)
	contentEncoding := utils.ParseContentEncoding(ctx)
	contentDisposition := ctx.Get("Content-Disposition")
	contentLanguage := ctx.Get("Content-Language")
	cacheControl := ctx.Get("Cache-Control")
	expires := ctx.Get("Expires")
	websiteRedirectLocation := ctx.Get("X-Amz-Website-Redirect-Location")
	tagging := ctx.Get("x-amz-tagging")
	storageClass := ctx.Get("X-Amz-Storage-Class")
	legalHoldHdr := ctx.Get("X-Amz-Object-Lock-Legal-Hold")
	lockModeHdr := ctx.Get("X-Amz-Object-Lock-Mode")
	objLockDate := ctx.Get("X-Amz-Object-Lock-Retain-Until-Date")
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)

	err := utils.ValidateCopyObjectRangeHeaders(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = utils.ValidateCopySource(copySource, c.be)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	actions := auth.ObjectUploadActions(tagging, legalHoldHdr, lockModeHdr, objLockDate)

	srcSSEC, err := c.parseCopySourceSSECHeaders(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	sse, ssec, err := c.parseEncryptionHeaders(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = c.verifyObjectCopyAccess(ctx, copySource,
		auth.AccessOptions{
			Acl:           parsedAcl,
			AclPermission: auth.PermissionWrite,
			IsRoot:        isRoot,
			Acc:           acct,
			Bucket:        bucket,
			Object:        key,
			Actions:       actions,
			Encryption:    auth.NewUploadEncryption(sse.Algorithm, sse.KMSKeyID, ssec.Algorithm),
		})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	metadata, err := utils.GetUserMetaData(&ctx.Request().Header)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	if metaDirective != "" && metaDirective != types.MetadataDirectiveCopy && metaDirective != types.MetadataDirectiveReplace {
		debuglogger.Logf("invalid metadata directive: %v", metaDirective)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidArgumentErr(s3err.InvalidArgMetadataDirective, string(metaDirective))
	}

	if taggingDirective != "" && taggingDirective != types.TaggingDirectiveCopy && taggingDirective != types.TaggingDirectiveReplace {
		debuglogger.Logf("invalid tagging directive: %v", taggingDirective)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidArgumentErr(s3err.InvalidArgTaggingDirective, string(taggingDirective))
	}

	err = utils.ValidateWebsiteRedirectLocation(websiteRedirectLocation)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	checksumAlgorithm := types.ChecksumAlgorithm(ctx.Get("x-amz-checksum-algorithm"))
	err = utils.IsChecksumAlgorithmValid(checksumAlgorithm)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	objLock, err := utils.ParsObjectLockHdrs(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	// A copy needs no integrity check of its own, but its lock headers still
	// need a bucket with Object Lock
	if objLock.LegalHoldStatus != "" || objLock.ObjectLockMode != "" {
		if _, err := auth.VerifyWriteObjectLock(ctx.RequestCtx(), c.be, bucket, true); err != nil {
			return &Response{
				MetaOpts: &MetaOptions{
					BucketOwner: parsedAcl.Owner,
				},
			}, err
		}
	}

	preconditionHdrs := utils.ParsePreconditionHeaders(ctx, utils.WithCopySource())
	ifMatch, ifNoneMatch := utils.ParsePreconditionMatchHeaders(ctx)

	err = auth.CheckObjectAccess(ctx, bucket, acct, []types.ObjectIdentifier{{Key: &key}}, auth.BypassOverwrite, false, c.be, c.iam, true)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	res, err := c.be.CopyObject(ctx.RequestCtx(),
		s3response.CopyObjectInput{
			ServerSideEncryption:           sse.Algorithm,
			SSEKMSKeyId:                    sse.KMSKeyID,
			SSEKMSEncryptionContext:        sse.KMSContext,
			BucketKeyEnabled:               sse.BucketKeyEnabled,
			SSECustomerAlgorithm:           ssec.Algorithm,
			SSECustomerKey:                 ssec.Key,
			SSECustomerKeyMD5:              ssec.KeyMD5,
			CopySourceSSECustomerAlgorithm: srcSSEC.Algorithm,
			CopySourceSSECustomerKey:       srcSSEC.Key,
			CopySourceSSECustomerKeyMD5:    srcSSEC.KeyMD5,
			Bucket:                         &bucket,
			Key:                            &key,
			ContentType:                    &contentType,
			ContentDisposition:             &contentDisposition,
			ContentEncoding:                &contentEncoding,
			ContentLanguage:                &contentLanguage,
			CacheControl:                   &cacheControl,
			Expires:                        &expires,
			WebsiteRedirectLocation:        &websiteRedirectLocation,
			Tagging:                        &tagging,
			TaggingDirective:               taggingDirective,
			CopySource:                     &copySource,
			CopySourceIfMatch:              preconditionHdrs.IfMatch,
			CopySourceIfNoneMatch:          preconditionHdrs.IfNoneMatch,
			CopySourceIfModifiedSince:      preconditionHdrs.IfModSince,
			CopySourceIfUnmodifiedSince:    preconditionHdrs.IfUnmodeSince,
			IfMatch:                        ifMatch,
			IfNoneMatch:                    ifNoneMatch,
			ExpectedBucketOwner:            &acct.Access,
			ExpectedSourceBucketOwner:      &expectedSrcBucketOwner,
			Metadata:                       metadata,
			MetadataDirective:              metaDirective,
			StorageClass:                   types.StorageClass(storageClass),
			ChecksumAlgorithm:              checksumAlgorithm,
			ObjectLockRetainUntilDate:      &objLock.RetainUntilDate,
			ObjectLockLegalHoldStatus:      objLock.LegalHoldStatus,
			ObjectLockMode:                 objLock.ObjectLockMode,
		})

	var etag *string
	if err == nil {
		etag = res.CopyObjectResult.ETag
	}

	return &Response{
		Headers: map[string]*string{
			"x-amz-version-id":                                res.VersionId,
			"x-amz-copy-source-version-id":                    res.CopySourceVersionId,
			"x-amz-server-side-encryption":                    utils.ConvertToStringPtr(res.ServerSideEncryption),
			"x-amz-server-side-encryption-aws-kms-key-id":     res.SSEKMSKeyId,
			"x-amz-server-side-encryption-context":            res.SSEKMSEncryptionContext,
			"x-amz-server-side-encryption-bucket-key-enabled": utils.ConvertPtrToStringPtr(res.BucketKeyEnabled),
			"x-amz-server-side-encryption-customer-algorithm": res.SSECustomerAlgorithm,
			"x-amz-server-side-encryption-customer-key-MD5":   res.SSECustomerKeyMD5,
		},
		Data: res.CopyObjectResult,
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
			ObjectETag:  etag,
			VersionId:   res.VersionId,
			EventName:   s3event.EventObjectCreatedCopy,
		},
	}, err
}

func (c S3ApiController) PutObject(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	contentType := ctx.Get("Content-Type", defaultContentType)
	contentEncoding := utils.ParseContentEncoding(ctx)
	contentDisposition := ctx.Get("Content-Disposition")
	contentLanguage := ctx.Get("Content-Language")
	cacheControl := ctx.Get("Cache-Control")
	expires := ctx.Get("Expires")
	websiteRedirectLocation := ctx.Get("X-Amz-Website-Redirect-Location")
	tagging := ctx.Get("x-amz-tagging")
	storageClass := ctx.Get("X-Amz-Storage-Class")
	legalHoldHdr := ctx.Get("X-Amz-Object-Lock-Legal-Hold")
	lockModeHdr := ctx.Get("X-Amz-Object-Lock-Mode")
	objLockDate := ctx.Get("X-Amz-Object-Lock-Retain-Until-Date")
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)
	IsBucketPublic := utils.ContextKeyPublicBucket.IsSet(ctx)

	// Content Length
	contentLengthStr := ctx.Get("Content-Length")
	if contentLengthStr == "" {
		contentLengthStr = "0"
	}
	decodedLength := ctx.Get("X-Amz-Decoded-Content-Length")

	actions := auth.ObjectUploadActions(tagging, legalHoldHdr, lockModeHdr, objLockDate)

	sse, ssec, err := c.parseEncryptionHeaders(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = c.verifyAccess(ctx,
		auth.AccessOptions{
			Acl:             parsedAcl,
			AclPermission:   auth.PermissionWrite,
			IsRoot:          isRoot,
			Acc:             acct,
			Bucket:          bucket,
			Object:          key,
			Actions:         actions,
			IsPublicRequest: IsBucketPublic,
			Encryption:      auth.NewUploadEncryption(sse.Algorithm, sse.KMSKeyID, ssec.Algorithm),
		})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	// load the meta headers
	metadata, err := utils.GetUserMetaData(&ctx.Request().Header)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = utils.ValidateWebsiteRedirectLocation(websiteRedirectLocation)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = auth.CheckObjectAccess(ctx, bucket, acct, []types.ObjectIdentifier{{Key: &key}}, auth.BypassOverwrite, IsBucketPublic, c.be, c.iam, true)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}
	contentLength, err := strconv.ParseInt(contentLengthStr, 10, 64)
	if err != nil {
		debuglogger.Logf("error parsing content length %q: %v", contentLengthStr, err)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetAPIError(s3err.ErrInvalidRequest)
	}

	objLock, err := utils.ParsObjectLockHdrs(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	algorithm, checksums, err := utils.ParseChecksumHeadersAndSdkAlgo(ctx)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	// An upload with Object Lock parameters, its own or the bucket's
	// default retention, needs an integrity check of its body. The lookup
	// is skipped when it could reject nothing: no lock headers, and an
	// integrity check present. An anonymous upload's lock parameters were
	// already settled before it was authorized.
	explicitLock := objLock.LegalHoldStatus != "" || objLock.ObjectLockMode != ""
	hasIntegrityCheck := utils.HasPayloadIntegrityCheck(ctx)
	if !IsBucketPublic && (explicitLock || !hasIntegrityCheck) {
		locked, err := auth.VerifyWriteObjectLock(ctx.RequestCtx(), c.be, bucket, explicitLock)
		if err == nil && locked && !hasIntegrityCheck {
			err = s3err.GetAPIError(s3err.ErrObjectLockChecksumRequired)
		}
		if err != nil {
			return &Response{
				MetaOpts: &MetaOptions{
					BucketOwner: parsedAcl.Owner,
				},
			}, err
		}
	}

	var body io.Reader
	bodyi := utils.ContextKeyBodyReader.Get(ctx)
	if bodyi != nil {
		body = bodyi.(io.Reader)
	} else {
		body = bytes.NewReader([]byte{})
	}
	_, chunked := body.(middlewares.ChecksumReader)
	if chunked && decodedLength != "" {
		contentLength, err = strconv.ParseInt(decodedLength, 10, 64)
		if err != nil {
			debuglogger.Logf("error parsing content length %q: %v", decodedLength, err)
			return &Response{
				MetaOpts: &MetaOptions{
					BucketOwner: parsedAcl.Owner,
				},
			}, s3err.GetAPIError(s3err.ErrInvalidRequest)
		}
	}
	// aws-chunked bodies are framed and length-checked by the chunk readers
	// (the ones implementing middlewares.ChecksumReader). A plain body has
	// nothing but Content-Length to tell a finished upload from an aborted one.
	if !chunked && contentLength > 0 {
		body = utils.NewContentLengthReader(body, contentLength)
	}

	ifMatch, ifNoneMatch := utils.ParsePreconditionMatchHeaders(ctx)

	res, err := c.be.PutObject(ctx.RequestCtx(),
		s3response.PutObjectInput{
			ServerSideEncryption:      sse.Algorithm,
			SSEKMSKeyId:               sse.KMSKeyID,
			SSEKMSEncryptionContext:   sse.KMSContext,
			BucketKeyEnabled:          sse.BucketKeyEnabled,
			SSECustomerAlgorithm:      ssec.Algorithm,
			SSECustomerKey:            ssec.Key,
			SSECustomerKeyMD5:         ssec.KeyMD5,
			Bucket:                    &bucket,
			Key:                       &key,
			ContentLength:             &contentLength,
			ContentMD5:                utils.GetStringPtr(ctx.Get("Content-MD5")),
			ContentType:               &contentType,
			ContentEncoding:           &contentEncoding,
			ContentDisposition:        &contentDisposition,
			ContentLanguage:           &contentLanguage,
			CacheControl:              &cacheControl,
			Expires:                   &expires,
			WebsiteRedirectLocation:   &websiteRedirectLocation,
			Metadata:                  metadata,
			Body:                      body,
			Tagging:                   &tagging,
			ObjectLockRetainUntilDate: &objLock.RetainUntilDate,
			ObjectLockMode:            objLock.ObjectLockMode,
			ObjectLockLegalHoldStatus: objLock.LegalHoldStatus,
			StorageClass:              types.StorageClass(storageClass),
			ChecksumAlgorithm:         algorithm,
			ChecksumCRC32:             utils.GetStringPtr(checksums[types.ChecksumAlgorithmCrc32]),
			ChecksumCRC32C:            utils.GetStringPtr(checksums[types.ChecksumAlgorithmCrc32c]),
			ChecksumSHA1:              utils.GetStringPtr(checksums[types.ChecksumAlgorithmSha1]),
			ChecksumSHA256:            utils.GetStringPtr(checksums[types.ChecksumAlgorithmSha256]),
			ChecksumCRC64NVME:         utils.GetStringPtr(checksums[types.ChecksumAlgorithmCrc64nvme]),
			ChecksumSHA512:            utils.GetStringPtr(checksums[types.ChecksumAlgorithmSha512]),
			ChecksumMD5:               utils.GetStringPtr(checksums[types.ChecksumAlgorithmMd5]),
			ChecksumXXHASH64:          utils.GetStringPtr(checksums[types.ChecksumAlgorithmXxhash64]),
			ChecksumXXHASH3:           utils.GetStringPtr(checksums[types.ChecksumAlgorithmXxhash3]),
			ChecksumXXHASH128:         utils.GetStringPtr(checksums[types.ChecksumAlgorithmXxhash128]),
			IfMatch:                   ifMatch,
			IfNoneMatch:               ifNoneMatch,
		})
	return &Response{
		Headers: map[string]*string{
			"ETag":                                            &res.ETag,
			"x-amz-checksum-crc32":                            res.ChecksumCRC32,
			"x-amz-checksum-crc32c":                           res.ChecksumCRC32C,
			"x-amz-checksum-crc64nvme":                        res.ChecksumCRC64NVME,
			"x-amz-checksum-sha1":                             res.ChecksumSHA1,
			"x-amz-checksum-sha256":                           res.ChecksumSHA256,
			"x-amz-checksum-sha512":                           res.ChecksumSHA512,
			"x-amz-checksum-md5":                              res.ChecksumMD5,
			"x-amz-checksum-xxhash64":                         res.ChecksumXXHASH64,
			"x-amz-checksum-xxhash3":                          res.ChecksumXXHASH3,
			"x-amz-checksum-xxhash128":                        res.ChecksumXXHASH128,
			"x-amz-checksum-type":                             utils.ConvertToStringPtr(res.ChecksumType),
			"x-amz-version-id":                                &res.VersionID,
			"x-amz-object-size":                               utils.ConvertPtrToStringPtr(res.Size),
			"x-amz-server-side-encryption":                    utils.ConvertToStringPtr(res.ServerSideEncryption),
			"x-amz-server-side-encryption-aws-kms-key-id":     res.SSEKMSKeyId,
			"x-amz-server-side-encryption-context":            res.SSEKMSEncryptionContext,
			"x-amz-server-side-encryption-bucket-key-enabled": utils.ConvertPtrToStringPtr(res.BucketKeyEnabled),
			"x-amz-server-side-encryption-customer-algorithm": res.SSECustomerAlgorithm,
			"x-amz-server-side-encryption-customer-key-MD5":   res.SSECustomerKeyMD5,
		},
		MetaOpts: &MetaOptions{
			ContentLength: contentLength,
			BucketOwner:   parsedAcl.Owner,
			ObjectETag:    &res.ETag,
			ObjectSize:    contentLength,
			EventName:     s3event.EventObjectCreatedPut,
		},
	}, err
}
