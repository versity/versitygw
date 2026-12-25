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
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func (c S3ApiController) GetObjectTagging(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	versionId := ctx.Query("versionId")
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)
	isPublicBucket := utils.ContextKeyPublicBucket.IsSet(ctx)

	if err := utils.ValidateVersionId(ctx); err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	action := auth.GetObjectTaggingAction
	if versionId != "" {
		action = auth.GetObjectVersionTaggingAction
	}

	err := c.verifyAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionRead,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{action},
		IsPublicRequest: isPublicBucket,
	})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	data, err := c.be.GetObjectTagging(ctx.RequestCtx(), bucket, key, versionId)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}
	tags := s3response.Tagging{
		TagSet: s3response.TagSet{Tags: []s3response.Tag{}},
	}

	for key, val := range data {
		tags.TagSet.Tags = append(tags.TagSet.Tags,
			s3response.Tag{Key: key, Value: val})
	}

	return &Response{
		Data: tags,
		Headers: map[string]*string{
			"x-amz-version-id": &versionId,
		},
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}, nil
}

func (c S3ApiController) GetObjectRetention(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	versionId := ctx.Query("versionId")
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)
	isPublicBucket := utils.ContextKeyPublicBucket.IsSet(ctx)

	if err := utils.ValidateVersionId(ctx); err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err := c.verifyAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionRead,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{auth.GetObjectRetentionAction},
		IsPublicRequest: isPublicBucket,
	})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	data, err := c.be.GetObjectRetention(ctx.RequestCtx(), bucket, key, versionId)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	retention, err := auth.ParseObjectLockRetentionOutput(data)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	result := s3response.GetObjectRetentionResult{
		Mode: retention.Mode,
	}
	if retention.RetainUntilDate != nil {
		result.RetainUntilDate = s3response.AmzDate{Time: *retention.RetainUntilDate}
	}

	return &Response{
		Data: result,
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}, nil
}

func (c S3ApiController) GetObjectLegalHold(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	versionId := ctx.Query("versionId")
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)
	isPublicBucket := utils.ContextKeyPublicBucket.IsSet(ctx)

	if err := utils.ValidateVersionId(ctx); err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err := c.verifyAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionRead,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{auth.GetObjectLegalHoldAction},
		IsPublicRequest: isPublicBucket,
	})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	data, err := c.be.GetObjectLegalHold(ctx.RequestCtx(), bucket, key, versionId)
	return &Response{
		Data: auth.ParseObjectLegalHoldOutput(data),
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}, err
}

func (c S3ApiController) GetObjectAcl(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)
	isPublicBucket := utils.ContextKeyPublicBucket.IsSet(ctx)

	err := c.verifyAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionReadAcp,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{auth.GetObjectAclAction},
		IsPublicRequest: isPublicBucket,
	})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}
	res, err := c.be.GetObjectAcl(ctx.RequestCtx(), &s3.GetObjectAclInput{
		Bucket: &bucket,
		Key:    &key,
	})
	return &Response{
		Data: res,
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}, err
}

func (c S3ApiController) ListParts(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	uploadId := ctx.Query("uploadId")
	partNumberMarker := ctx.Query("part-number-marker")
	maxPartsStr := ctx.Query("max-parts")
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)
	isPublicBucket := utils.ContextKeyPublicBucket.IsSet(ctx)

	// A part number marker or max parts that isn't an integer is rejected
	// first, then a malformed upload ID, both before access is verified.
	// Negative values are rejected after.
	err := utils.ValidateLimiterInteger(partNumberMarker, utils.LimiterTypePartNumberMarker)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = utils.ValidateLimiterInteger(maxPartsStr, utils.LimiterTypeMaxParts)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = c.be.ValidateUploadID(uploadId)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	err = c.verifyAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionRead,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{auth.ListMultipartUploadPartsAction},
		IsPublicRequest: isPublicBucket,
	})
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

	// parse/validate the part number marker
	_, err = utils.ParseMaxLimiter(partNumberMarker, utils.LimiterTypePartNumberMarker)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	// parse the max parts
	maxParts, err := utils.ParseMaxLimiter(maxPartsStr, utils.LimiterTypeMaxParts)
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	res, err := c.be.ListParts(ctx.RequestCtx(), &s3.ListPartsInput{
		Bucket:               &bucket,
		Key:                  &key,
		UploadId:             &uploadId,
		PartNumberMarker:     &partNumberMarker,
		MaxParts:             &maxParts,
		SSECustomerAlgorithm: ssec.Algorithm,
		SSECustomerKey:       ssec.Key,
		SSECustomerKeyMD5:    ssec.KeyMD5,
	})
	return &Response{
		Data: res,
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}, err
}

func (c S3ApiController) GetObjectAttributes(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	versionId := ctx.Query("versionId")
	maxPartsStr := ctx.Get("X-Amz-Max-Parts")
	partNumberMarker := ctx.Get("X-Amz-Part-Number-Marker")
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)
	isPublicBucket := utils.ContextKeyPublicBucket.IsSet(ctx)

	errResponse := &Response{
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}

	if err := utils.ValidateVersionId(ctx); err != nil {
		return errResponse, err
	}

	// The attributes action is checked before the object is looked up, and
	// the read action only once the object turns out to exist. Both are
	// evaluated in a single pass, and the read denial is held until then.
	attributesAction, readAction := auth.ObjectAttributesActions(versionId)
	accessOpts := auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionRead,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{attributesAction, readAction},
		IsPublicRequest: isPublicBucket,
	}
	denials, err := c.verifyActionsAccess(ctx, accessOpts)
	if err != nil {
		return errResponse, err
	}
	if denials[attributesAction] != nil {
		return errResponse, denials[attributesAction]
	}

	ssec, err := c.parseSSECHeaders(ctx)
	if err != nil {
		return errResponse, err
	}

	var maxParts *int32
	// parse max parts
	parsed, err := utils.ParseMaxLimiter(maxPartsStr, utils.LimiterTypeMaxParts)
	if err == nil {
		maxParts = &parsed
	}

	// parse the object attributes
	attrs, err := utils.ParseObjectAttributes(ctx)
	if err != nil {
		return errResponse, err
	}

	objAttrs := make([]types.ObjectAttributes, 0, len(attrs))
	for attr := range attrs {
		objAttrs = append(objAttrs, types.ObjectAttributes(attr))
	}

	res, err := c.be.GetObjectAttributes(ctx.RequestCtx(),
		&s3.GetObjectAttributesInput{
			ObjectAttributes:     objAttrs,
			SSECustomerAlgorithm: ssec.Algorithm,
			SSECustomerKey:       ssec.Key,
			SSECustomerKeyMD5:    ssec.KeyMD5,
			Bucket:               &bucket,
			Key:                  &key,
			PartNumberMarker:     &partNumberMarker,
			MaxParts:             maxParts,
			VersionId:            &versionId,
		})
	// A missing key or version, and a delete marker named by the versionId,
	// are reported as such to a caller allowed to list the bucket, whether
	// or not the read action is allowed, and as AccessDenied otherwise.
	// Anything else the backend returns needs the read action.
	if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) ||
		errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchVersion)) ||
		errors.Is(err, s3err.GetAPIError(s3err.ErrMethodNotAllowed)) {
		accessOpts.Object = ""
		accessOpts.Actions = []auth.Action{auth.ListBucketAction}
		if listErr := c.verifyAccess(ctx, accessOpts); listErr != nil {
			return errResponse, listErr
		}
	} else if denials[readAction] != nil {
		return errResponse, denials[readAction]
	}
	if err != nil {
		headers := map[string]*string{
			"x-amz-version-id": res.VersionId,
		}
		if res.DeleteMarker != nil && *res.DeleteMarker {
			headers["x-amz-delete-marker"] = utils.GetStringPtr("true")
		}
		return &Response{
			Headers: headers,
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	headers := map[string]*string{
		"x-amz-version-id": res.VersionId,
		"Last-Modified":    utils.FormatDatePtrToString(res.LastModified, iso8601TimeFormatExtended),
	}
	if res.DeleteMarker != nil && *res.DeleteMarker {
		headers["x-amz-delete-marker"] = utils.GetStringPtr("true")
	}

	return &Response{
		Headers: headers,
		Data:    utils.FilterObjectAttributes(attrs, res),
		MetaOpts: &MetaOptions{
			BucketOwner: parsedAcl.Owner,
		},
	}, err
}

func (c S3ApiController) GetObject(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	versionId := ctx.Query("versionId")
	acceptRange := ctx.Get("Range")
	checksumMode := types.ChecksumMode(strings.ToUpper(ctx.Get("x-amz-checksum-mode")))
	partNumberQuery := int32(fiber.Query[int](ctx, "partNumber", -1))

	// Extract response override query parameters
	responseOverrides := map[string]*string{
		"Cache-Control":       utils.GetQueryParam(ctx, "response-cache-control"),
		"Content-Disposition": utils.GetQueryParam(ctx, "response-content-disposition"),
		"Content-Encoding":    utils.GetQueryParam(ctx, "response-content-encoding"),
		"Content-Language":    utils.GetQueryParam(ctx, "response-content-language"),
		"Content-Type":        utils.GetQueryParam(ctx, "response-content-type"),
		"Expires":             utils.GetQueryParam(ctx, "response-expires"),
	}

	// Check if any response override parameters are present
	hasResponseOverrides := false
	for _, override := range responseOverrides {
		if override != nil {
			hasResponseOverrides = true
			break
		}
	}

	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)
	isPublicBucketRequest := utils.ContextKeyPublicBucket.IsSet(ctx)
	utils.ContextKeySkipResBodyLog.Set(ctx, true)

	// Validate that response override parameters are not used with anonymous requests
	if hasResponseOverrides && isPublicBucketRequest {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetAPIError(s3err.ErrAnonymousResponseHeaders)
	}

	if err := utils.ValidateVersionId(ctx); err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	action := auth.GetObjectAction
	if ctx.Request().URI().QueryArgs().Has("versionId") {
		action = auth.GetObjectVersionAction
	}

	err := c.verifyAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionRead,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{action},
		IsPublicRequest: isPublicBucketRequest,
	})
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

	var partNumber *int32
	if ctx.Request().URI().QueryArgs().Has("partNumber") {
		if partNumberQuery < minPartNumber || partNumberQuery > int32(c.effectiveMpMaxParts()) {
			debuglogger.Logf("invalid part number: %d", partNumberQuery)
			return &Response{
				MetaOpts: &MetaOptions{
					BucketOwner: parsedAcl.Owner,
				},
			}, s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, ctx.Query("partNumber"))
		}

		if acceptRange != "" {
			debuglogger.Logf("Range and partNumber cannot both be specified")
			return &Response{
				MetaOpts: &MetaOptions{
					BucketOwner: parsedAcl.Owner,
				},
			}, s3err.GetAPIError(s3err.ErrRangeAndPartNumber)
		}

		partNumber = &partNumberQuery
	}

	// validate the checksum mode
	if checksumMode != "" && checksumMode != types.ChecksumModeEnabled {
		debuglogger.Logf("invalid x-amz-checksum-mode header value: %v", checksumMode)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidChecksumHeaderErr("x-amz-checksum-mode")
	}

	conditionalHeaders := utils.ParsePreconditionHeaders(ctx)

	res, err := c.be.GetObject(ctx.RequestCtx(), &s3.GetObjectInput{
		SSECustomerAlgorithm: ssec.Algorithm,
		SSECustomerKey:       ssec.Key,
		SSECustomerKeyMD5:    ssec.KeyMD5,
		Bucket:               &bucket,
		Key:                  &key,
		Range:                &acceptRange,
		IfMatch:              conditionalHeaders.IfMatch,
		IfNoneMatch:          conditionalHeaders.IfNoneMatch,
		IfModifiedSince:      conditionalHeaders.IfModSince,
		IfUnmodifiedSince:    conditionalHeaders.IfUnmodeSince,
		VersionId:            &versionId,
		ChecksumMode:         checksumMode,
		PartNumber:           partNumber,
	})
	if err != nil {
		var headers map[string]*string
		switch {
		case res != nil && errors.Is(err, s3err.GetAPIError(s3err.ErrNotModified)):
			// a 304 repeats the 200's headers that describe the object,
			// but none about its content (RFC 9110 section 15.4.5)
			utils.SetMetaHeaders(ctx, res.Metadata)
			headers = map[string]*string{
				"ETag":                                res.ETag,
				"Last-Modified":                       utils.FormatDatePtrToString(res.LastModified, timefmt),
				"Cache-Control":                       utils.ApplyOverride(res.CacheControl, responseOverrides["Cache-Control"]),
				"Expires":                             utils.ApplyOverride(res.ExpiresString, responseOverrides["Expires"]),
				"x-amz-version-id":                    res.VersionId,
				"x-amz-storage-class":                 utils.ConvertToStringPtr(res.StorageClass),
				"x-amz-website-redirect-location":     res.WebsiteRedirectLocation,
				"x-amz-tagging-count":                 utils.ConvertPtrToStringPtr(res.TagCount),
				"x-amz-mp-parts-count":                utils.ConvertPtrToStringPtr(res.PartsCount),
				"x-amz-object-lock-mode":              utils.ConvertToStringPtr(res.ObjectLockMode),
				"x-amz-object-lock-legal-hold":        utils.ConvertToStringPtr(res.ObjectLockLegalHoldStatus),
				"x-amz-object-lock-retain-until-date": utils.FormatRetainUntilDate(res.ObjectLockRetainUntilDate),
				"x-amz-restore":                       res.Restore,
			}
		case res != nil && res.DeleteMarker != nil && *res.DeleteMarker:
			headers = map[string]*string{
				"x-amz-delete-marker": utils.GetStringPtr("true"),
				"x-amz-version-id":    res.VersionId,
				"Last-Modified":       utils.FormatDatePtrToString(res.LastModified, timefmt),
			}
		}
		return &Response{
			Headers: headers,
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	// S3 lets only a signed request read an object encrypted with a KMS key
	if isPublicBucketRequest && auth.ReadUsesKMS(ctx.RequestCtx(), c.be, bucket, res.ServerSideEncryption) {
		if res.Body != nil {
			res.Body.Close()
		}
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidArgumentErr(s3err.InvalidArgAnonymousKMSRequest, "")
	}

	// Set x-amz-meta-... headers
	utils.SetMetaHeaders(ctx, res.Metadata)

	status := http.StatusOK
	if res.ContentRange != nil && *res.ContentRange != "" {
		status = http.StatusPartialContent
	}

	if res.Body != nil {
		// -1 will stream response body until EOF if content length not set
		contentLen := -1
		if res.ContentLength != nil {
			if *res.ContentLength > int64(math.MaxInt) {
				debuglogger.Logf("content length %v int overflow",
					*res.ContentLength)
				return &Response{
					MetaOpts: &MetaOptions{
						ContentLength: utils.GetInt64(res.ContentLength),
						BucketOwner:   parsedAcl.Owner,
						Status:        status,
					},
				}, s3err.GetInvalidRangeErr("", *res.ContentLength)
			}
			contentLen = int(*res.ContentLength)
		}
		utils.StreamResponseBody(ctx, res.Body, contentLen)
	}

	return &Response{
		Headers: map[string]*string{
			"ETag":                                res.ETag,
			"x-amz-restore":                       res.Restore,
			"accept-ranges":                       res.AcceptRanges,
			"Content-Range":                       res.ContentRange,
			"Content-Disposition":                 utils.ApplyOverride(res.ContentDisposition, responseOverrides["Content-Disposition"]),
			"Content-Encoding":                    utils.ApplyOverride(res.ContentEncoding, responseOverrides["Content-Encoding"]),
			"Content-Language":                    utils.ApplyOverride(res.ContentLanguage, responseOverrides["Content-Language"]),
			"Cache-Control":                       utils.ApplyOverride(res.CacheControl, responseOverrides["Cache-Control"]),
			"Expires":                             utils.ApplyOverride(res.ExpiresString, responseOverrides["Expires"]),
			"x-amz-website-redirect-location":     res.WebsiteRedirectLocation,
			"x-amz-checksum-crc32":                res.ChecksumCRC32,
			"x-amz-checksum-crc64nvme":            res.ChecksumCRC64NVME,
			"x-amz-checksum-crc32c":               res.ChecksumCRC32C,
			"x-amz-checksum-sha1":                 res.ChecksumSHA1,
			"x-amz-checksum-sha256":               res.ChecksumSHA256,
			"x-amz-checksum-sha512":               res.ChecksumSHA512,
			"x-amz-checksum-md5":                  res.ChecksumMD5,
			"x-amz-checksum-xxhash64":             res.ChecksumXXHASH64,
			"x-amz-checksum-xxhash3":              res.ChecksumXXHASH3,
			"x-amz-checksum-xxhash128":            res.ChecksumXXHASH128,
			"Content-Type":                        utils.ApplyOverride(res.ContentType, responseOverrides["Content-Type"]),
			"x-amz-version-id":                    res.VersionId,
			"Content-Length":                      utils.ConvertPtrToStringPtr(res.ContentLength),
			"x-amz-mp-parts-count":                utils.ConvertPtrToStringPtr(res.PartsCount),
			"x-amz-tagging-count":                 utils.ConvertPtrToStringPtr(res.TagCount),
			"x-amz-object-lock-mode":              utils.ConvertToStringPtr(res.ObjectLockMode),
			"x-amz-object-lock-legal-hold":        utils.ConvertToStringPtr(res.ObjectLockLegalHoldStatus),
			"x-amz-storage-class":                 utils.ConvertToStringPtr(res.StorageClass),
			"x-amz-checksum-type":                 utils.ConvertToStringPtr(res.ChecksumType),
			"x-amz-object-lock-retain-until-date": utils.FormatRetainUntilDate(res.ObjectLockRetainUntilDate),
			"Last-Modified":                       utils.FormatDatePtrToString(res.LastModified, timefmt),

			"x-amz-server-side-encryption":                    utils.ConvertToStringPtr(res.ServerSideEncryption),
			"x-amz-server-side-encryption-aws-kms-key-id":     res.SSEKMSKeyId,
			"x-amz-server-side-encryption-bucket-key-enabled": utils.ConvertPtrToStringPtr(res.BucketKeyEnabled),
			"x-amz-server-side-encryption-customer-algorithm": res.SSECustomerAlgorithm,
			"x-amz-server-side-encryption-customer-key-MD5":   res.SSECustomerKeyMD5,
		},
		MetaOpts: &MetaOptions{
			ContentLength: utils.GetInt64(res.ContentLength),
			BucketOwner:   parsedAcl.Owner,
			Status:        status,
		},
	}, nil
}

func (c S3ApiController) GetPart(ctx fiber.Ctx) (*Response, error) {
	bucket := ctx.Params("bucket")
	key := strings.TrimPrefix(ctx.Path(), fmt.Sprintf("/%s/", bucket))
	uploadId := ctx.Query("uploadId")
	partNumberStr := ctx.Query("partNumber")
	acceptRange := ctx.Get("Range")
	checksumMode := types.ChecksumMode(strings.ToUpper(ctx.Get("x-amz-checksum-mode")))
	queryArgs := ctx.Request().URI().QueryArgs()
	// context locals
	acct := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	isRoot := utils.ContextKeyIsRoot.Get(ctx).(bool)
	parsedAcl := utils.ContextKeyParsedAcl.Get(ctx).(auth.ACL)
	isPublicBucket := utils.ContextKeyPublicBucket.IsSet(ctx)
	utils.ContextKeySkipResBodyLog.Set(ctx, true)

	if !queryArgs.Has("uploadId") {
		debuglogger.Logf("missing uploadId query parameter")
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetMissingQueryParamErr("uploadId")
	}
	if !queryArgs.Has("partNumber") {
		debuglogger.Logf("missing partNumber query parameter")
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetMissingQueryParamErr("partNumber")
	}

	parsed, err := strconv.ParseInt(partNumberStr, 10, 32)
	if err != nil || parsed < minPartNumber || parsed > int64(c.effectiveMpMaxParts()) {
		debuglogger.Logf("invalid part number: %q", partNumberStr)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, partNumberStr)
	}
	partNumber := int32(parsed)

	if err := utils.ValidateGetPartParams(ctx); err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	// unlike GetObject, a range that can't be parsed isn't ignored
	if acceptRange != "" && !backend.IsValidRange(acceptRange) {
		debuglogger.Logf("invalid range: %q", acceptRange)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidArgumentErr(s3err.InvalidArgRange, acceptRange)
	}

	if checksumMode != "" && checksumMode != types.ChecksumModeEnabled {
		debuglogger.Logf("invalid x-amz-checksum-mode header value: %v", checksumMode)
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidArgumentErr(s3err.InvalidArgChecksumMode, ctx.Get("x-amz-checksum-mode"))
	}

	// The actions a part is read with depend on its upload: whether it's
	// completed, and whether it has a version ID. All of them are
	// evaluated up front, and a caller allowed neither read action is
	// turned away before the backend is asked anything.
	denials, err := c.verifyActionsAccess(ctx, auth.AccessOptions{
		Acl:             parsedAcl,
		AclPermission:   auth.PermissionRead,
		IsRoot:          isRoot,
		Acc:             acct,
		Bucket:          bucket,
		Object:          key,
		Actions:         []auth.Action{auth.GetObjectAction, auth.GetObjectVersionAction, auth.GetIncompleteUploadAction},
		IsPublicRequest: isPublicBucket,
	})
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}
	// Either read action gets a caller past here, before it's known which one
	// the upload needs. So a caller allowed only s3:GetObjectVersion tells an
	// unknown upload (NoSuchUpload) from one without a version ID
	// (AccessDenied). That is intended: S3 answers NoSuchUpload for an
	// unknown upload to any caller, before it checks access.
	if denials[auth.GetObjectAction] != nil && denials[auth.GetObjectVersionAction] != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, denials[auth.GetObjectAction]
	}

	res, err := c.be.GetPart(ctx.RequestCtx(), &s3.GetPartInput{
		Bucket:       &bucket,
		Key:          &key,
		UploadId:     &uploadId,
		PartNumber:   &partNumber,
		Range:        utils.GetStringPtr(acceptRange),
		ChecksumMode: checksumMode,
	})

	// The backend returns the output whenever it finds the upload, so what
	// this upload needs is checked before any other error about the part
	// is reported.
	if res != nil {
		for _, action := range auth.GetPartActions(res.MultipartUploadStatus, backend.GetStringFromPtr(res.VersionId)) {
			if denials[action] == nil {
				continue
			}
			if res.Body != nil {
				res.Body.Close()
			}
			return &Response{
				MetaOpts: &MetaOptions{
					BucketOwner: parsedAcl.Owner,
				},
			}, denials[action]
		}
	}
	if err != nil {
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, err
	}

	if isPublicBucket && auth.ReadUsesKMS(ctx.RequestCtx(), c.be, bucket, res.ServerSideEncryption) {
		if res.Body != nil {
			res.Body.Close()
		}
		return &Response{
			MetaOpts: &MetaOptions{
				BucketOwner: parsedAcl.Owner,
			},
		}, s3err.GetInvalidArgumentErr(s3err.InvalidArgAnonymousKMSRequest, "")
	}

	status := http.StatusOK
	if res.ContentRange != nil && *res.ContentRange != "" {
		status = http.StatusPartialContent
	}

	// a part has no content type
	ctx.Response().Header.SetNoDefaultContentType(true)

	if res.Body != nil {
		// -1 will stream response body until EOF if content length not set
		contentLen := -1
		if res.ContentLength != nil {
			if *res.ContentLength > int64(math.MaxInt) {
				debuglogger.Logf("content length %v int overflow",
					*res.ContentLength)
				res.Body.Close()
				return &Response{
					MetaOpts: &MetaOptions{
						ContentLength: utils.GetInt64(res.ContentLength),
						BucketOwner:   parsedAcl.Owner,
						Status:        status,
					},
				}, s3err.GetInvalidRangeErr("", *res.ContentLength)
			}
			contentLen = int(*res.ContentLength)
		}
		utils.StreamResponseBody(ctx, res.Body, contentLen)
	}

	return &Response{
		Headers: map[string]*string{
			"ETag":                          res.ETag,
			"accept-ranges":                 res.AcceptRanges,
			"Content-Range":                 res.ContentRange,
			"Content-Length":                utils.ConvertPtrToStringPtr(res.ContentLength),
			"x-amz-multipart-upload-status": utils.ConvertToStringPtr(res.MultipartUploadStatus),
			"x-amz-storage-class":           utils.ConvertToStringPtr(res.StorageClass),
			"x-amz-version-id":              res.VersionId,
			"x-amz-server-side-encryption":  utils.ConvertToStringPtr(res.ServerSideEncryption),
			"x-amz-server-side-encryption-aws-kms-key-id":     res.SSEKMSKeyId,
			"x-amz-server-side-encryption-bucket-key-enabled": utils.ConvertPtrToStringPtr(res.BucketKeyEnabled),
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
		},
		MetaOpts: &MetaOptions{
			ContentLength: utils.GetInt64(res.ContentLength),
			BucketOwner:   parsedAcl.Owner,
			Status:        status,
		},
	}, nil
}
