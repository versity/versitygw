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

package middlewares

import (
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/internal/sigv4auth"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
)

const (
	iso8601Format   = "20060102T150405Z"
	maxObjSizeLimit = 5 * 1024 * 1024 * 1024 // 5gb
	defaultRegion   = "us-east-1"
)

type RootUserConfig struct {
	Access string
	Secret string
}

func VerifyV4Signature(root RootUserConfig, iam auth.IAMService, region string, streamBody, requireContentSha256, allowDefaultRegion bool) fiber.Handler {
	rootAccount := auth.Account{Access: root.Access, Secret: root.Secret, Role: auth.RoleAdmin}

	return func(ctx fiber.Ctx) error {
		// The bucket is public, no need to check this signature
		if utils.ContextKeyPublicBucket.IsSet(ctx) {
			return nil
		}
		// If ContextKeyAuthenticated is set in context locals, it means it was presigned url case
		if utils.ContextKeyAuthenticated.IsSet(ctx) {
			return nil
		}

		authorization := ctx.Get("Authorization")
		// SigV2 authorization is not supported by the gateway. SigV2 clients
		// send an HTTP date, which the date check below refuses, so this has
		// to come first for them to get the error that names the cause.
		if sigv4auth.IsAuthorizationV2(authorization) {
			return s3err.GetAPIError(s3err.ErrUnsupportedAuthorizationMechanism)
		}

		// Check X-Amz-Date header
		date := ctx.Get("X-Amz-Date")
		if date == "" {
			// Fall back to `Date` header if `X-Amz-Date` is not set
			date = ctx.Get("Date")
		}
		if date == "" {
			return s3err.GetAPIError(s3err.ErrMissingDateHeader)
		}

		// Parse the date and check the date validity
		tdate, err := time.Parse(iso8601Format, date)
		if err != nil {
			return s3err.GetAPIError(s3err.ErrMissingDateHeader)
		}

		// Validate the dates difference
		err = utils.ValidateDate(tdate)
		if err != nil {
			return err
		}

		if authorization == "" {
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgAuthHeader, authorization)
		}

		authData, err := utils.ParseAuthorization(authorization)
		if err != nil {
			return err
		}

		if !utils.ContextKeyAnyRegion.IsSet(ctx) && authData.Region != region && !(allowDefaultRegion && authData.Region == defaultRegion) {
			return s3err.MalformedAuth.IncorrectRegion(region, authData.Region)
		}

		utils.ContextKeyIsRoot.Set(ctx, authData.Access == root.Access)

		sessionToken := ctx.Get(sigv4auth.HeaderSecurityToken)

		derivedKey, account, err := auth.ResolveDerivedKey(iam, rootAccount, authData.Access, sessionToken, authData.Date, authData.Region, sigv4auth.ServiceS3)
		if err == auth.ErrNoSuchUser {
			return s3err.GetInvalidAccessKeyIdErr(authData.Access)
		}
		if errors.Is(err, auth.ErrInvalidSessionToken) {
			return s3err.GetAPIError(s3err.ErrInvalidToken)
		}
		if errors.Is(err, auth.ErrExpiredSessionToken) {
			return s3err.GetExpiredTokenErr(sessionToken)
		}
		if err != nil {
			return err
		}

		if date[:8] != authData.Date {
			return s3err.MalformedAuth.DateMismatch()
		}

		utils.ContextKeyAccount.Set(ctx, account)

		var contentLength int64
		contentLengthStr := ctx.Get("Content-Length")
		if contentLengthStr != "" {
			contentLength, err = strconv.ParseInt(contentLengthStr, 10, 64)
			//TODO: not sure if InvalidRequest should be returned in this case
			if err != nil {
				return s3err.GetAPIError(s3err.ErrInvalidRequest)
			}
		}

		hashPayload := ctx.Get("X-Amz-Content-Sha256")
		if requireContentSha256 && hashPayload == "" {
			return s3err.GetAPIError(s3err.ErrMissingContentSha256)
		}
		if !utils.IsValidSha256PayloadHeader(hashPayload) {
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgSHA256Payload, hashPayload)
		}
		// the streaming payload type is allowed only in PutObject and UploadPart
		// e.g. STREAMING-UNSIGNED-PAYLOAD-TRAILER
		if !streamBody && utils.IsStreamingPayload(hashPayload) {
			return s3err.GetAPIError(s3err.ErrInvalidSHA256PayloadUsage)
		}
		// aws-chunked frames the body, so it contradicts an unsigned payload,
		// which declares the body is sent as-is
		if utils.IsUnsignedPaylod(hashPayload) && utils.HasAwsChunkedEncoding(ctx.Get("Content-Encoding")) {
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgAwsChunkedUnsignedPayload, utils.AwsChunkedEncoding)
		}

		canonicalString, err := utils.CheckValidSignature(ctx, authData, derivedKey, hashPayload, tdate, contentLength)
		if err != nil {
			return err
		}

		utils.ContextKeySignature.Set(ctx, auth.Signature{AuthType: auth.AuthTypeHeader, SigningTime: tdate})

		if streamBody {
			// store the request body stream reader in context locals
			wrapBodyReader(ctx, func(r io.Reader) io.Reader {
				return r
			})
			// wrap the io.Reader with sha256 hex hash reader, if x-amz-content-sha256
			// is the content sha256 - not a special payload type
			if !utils.IsSpecialPayload(hashPayload) {
				wrapBodyReader(ctx, func(r io.Reader) io.Reader {
					var cr io.Reader
					cr, err = utils.NewHashReader(r, hashPayload, utils.HashTypeSha256Hex)
					return cr
				})
				if err != nil {
					return err
				}
			}
			// wrap the io.Reader with ChunkReader if x-amz-content-sha256
			// provide chunk encoding value
			if utils.IsStreamingPayload(hashPayload) {
				wrapBodyReader(ctx, func(r io.Reader) io.Reader {
					var cr io.Reader
					cr, err = utils.NewChunkReader(ctx, r, authData, canonicalString, derivedKey, tdate)
					return cr
				})
				if err != nil {
					return err
				}

				return nil
			}

			// Content-Length has to be set for data uploads: PutObject, UploadPart
			if contentLengthStr == "" {
				return s3err.GetAPIError(s3err.ErrMissingContentLength)
			}
			// the upload limit for big data actions: PutObject, UploadPart
			// is 5gb. If the size exceeds the limit, return 'EntityTooLarge' err
			if contentLength > maxObjSizeLimit {
				return s3err.GetEntityTooLargeErr(contentLength, maxObjSizeLimit)
			}

			return nil
		}

		// any other action reads its body, if it takes one, with
		// ReadRequestBody down the chain and never here: stack the payload
		// hash check for the body to be verified as it is read
		if !utils.IsSpecialPayload(hashPayload) {
			wrapBodyReader(ctx, func(r io.Reader) io.Reader {
				var cr io.Reader
				cr, err = utils.NewHashReader(r, hashPayload, utils.HashTypeSha256Hex)
				return cr
			})
			return err
		}

		return nil
	}
}
