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

package s3proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithyendpoints "github.com/aws/smithy-go/endpoints"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/versity/versitygw/internal/httpctx"
	"github.com/versity/versitygw/internal/novaluesclient"
)

func (s *S3Proxy) getClientWithCtx(ctx context.Context) (*s3.Client, error) {
	cfg, err := s.getConfig(ctx, s.access, s.secret)
	if err != nil {
		return nil, err
	}

	if s.endpoint != "" {
		return s3.NewFromConfig(cfg, pathStyleForClimbingKeys, func(o *s3.Options) {
			o.BaseEndpoint = &s.endpoint
			o.UsePathStyle = s.usePathStyle
			// The http body stream is not seekable, so most operations cannot
			// be retried. The error returned to the original client may be
			// retried by the client.
			o.Retryer = aws.NopRetryer{}
		}), nil
	}

	return s3.NewFromConfig(cfg, pathStyleForClimbingKeys), nil
}

func (s *S3Proxy) getConfig(ctx context.Context, access, secret string) (aws.Config, error) {
	if (access != "" && secret == "") || (access == "" && secret != "") {
		return aws.Config{}, fmt.Errorf("both access and secret must be set or none at all")
	}
	if s.anonymousCredentials && access != "" {
		return aws.Config{}, fmt.Errorf("anonymous credentials cannot be used with access and secret")
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: s.sslSkipVerify},
		Proxy:           http.ProxyFromEnvironment,
	}
	client := &http.Client{Transport: tr}

	opts := []func(*config.LoadOptions) error{
		config.WithRegion(s.awsRegion),
		// Keeps net/http from reading values of the backend call's context,
		// the *fasthttp.RequestCtx, after the call has returned. Wrapped here
		// rather than on the S3 client only, so the requests of the
		// credential providers are covered too. See package novaluesclient.
		config.WithHTTPClient(novaluesclient.Wrap(client)),
	}

	if access != "" {
		opts = append(opts, config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(access, secret, "")))
	} else if s.anonymousCredentials {
		opts = append(opts, config.WithCredentialsProvider(aws.AnonymousCredentials{}))
	}

	if s.disableChecksum {
		opts = append(opts,
			config.WithAPIOptions([]func(*middleware.Stack) error{v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware}))
	}

	if s.disableDataIntegrityCheck {
		opts = append(opts,
			config.WithRequestChecksumCalculation(aws.RequestChecksumCalculationWhenRequired))
	}

	if s.gcsCompatibility {
		opts = append(opts, config.WithAPIOptions([]func(*middleware.Stack) error{
			func(stack *middleware.Stack) error {
				if err := stack.Finalize.Insert(gcsIgnoreHeadersMiddleware(), "Signing", middleware.Before); err != nil {
					return err
				}
				return stack.Finalize.Insert(gcsRestoreHeadersMiddleware(), "Signing", middleware.After)
			},
		}))
	}

	if s.debug {
		opts = append(opts,
			config.WithClientLogMode(aws.LogSigning|aws.LogRetries|aws.LogRequest|aws.LogResponse|aws.LogRequestEventMessage|aws.LogResponseEventMessage))
	}

	return config.LoadDefaultConfig(ctx, opts...)
}

// climbingKeyCtxKey is the context key marking an upstream request whose object
// key climbs above the root of a virtual-hosted-style path.
type climbingKeyCtxKey struct{}

// pathStyleForClimbingKeys makes the client address path style, whatever style
// it is configured with, the object keys whose ".." segments climb above the
// root, like "../key". S3 takes such a key as it is in a path-style path, where
// it follows the bucket, but rejects the virtual-hosted-style path, which is
// the key alone.
//
// The key is read from the request path, which holds no bucket before the
// endpoint is resolved: the SDK sets the Key endpoint parameter for some of the
// object operations only.
func pathStyleForClimbingKeys(o *s3.Options) {
	o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
		return stack.Finalize.Add(middleware.FinalizeMiddlewareFunc("MarkClimbingKey",
			func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (
				middleware.FinalizeOutput, middleware.Metadata, error,
			) {
				req, ok := in.Request.(*smithyhttp.Request)
				if ok && httpctx.ClimbsAboveRoot(req.URL.Path) {
					ctx = middleware.WithStackValue(ctx, climbingKeyCtxKey{}, true)
				}
				return next.HandleFinalize(ctx, in)
			},
		), middleware.Before)
	})
	o.EndpointResolverV2 = climbingKeyResolver{o.EndpointResolverV2}
}

// climbingKeyResolver resolves a path-style endpoint for the requests marked by
// pathStyleForClimbingKeys.
type climbingKeyResolver struct {
	s3.EndpointResolverV2
}

func (r climbingKeyResolver) ResolveEndpoint(ctx context.Context, params s3.EndpointParameters) (smithyendpoints.Endpoint, error) {
	if climbs, _ := middleware.GetStackValue(ctx, climbingKeyCtxKey{}).(bool); climbs {
		params.ForcePathStyle = aws.Bool(true)
	}
	return r.EndpointResolverV2.ResolveEndpoint(ctx, params)
}

// gcsIgnoredHeadersKey is the context key for headers temporarily removed
// before signing to work around GCS SigV4 compatibility issue.
// See: https://github.com/aws/aws-sdk-go-v2/issues/1816
type gcsIgnoredHeadersKey struct{}

// gcsIgnoreHeadersMiddleware removes Accept-Encoding from the request before
// the Signing step so it is not included in signed headers. GCS rejects
// requests where Accept-Encoding is part of the signature because it rewrites
// that header internally.
func gcsIgnoreHeadersMiddleware() middleware.FinalizeMiddleware {
	return middleware.FinalizeMiddlewareFunc("GCSIgnoreHeaders",
		func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (
			out middleware.FinalizeOutput, metadata middleware.Metadata, err error,
		) {
			req, ok := in.Request.(*smithyhttp.Request)
			if !ok {
				return out, metadata, &v4.SigningError{
					Err: fmt.Errorf("(GCSIgnoreHeaders) unexpected request type %T", in.Request),
				}
			}

			const hdr = "Accept-Encoding"
			saved := req.Header.Get(hdr)
			req.Header.Del(hdr)
			ctx = middleware.WithStackValue(ctx, gcsIgnoredHeadersKey{}, saved)

			return next.HandleFinalize(ctx, in)
		},
	)
}

// gcsRestoreHeadersMiddleware restores the Accept-Encoding header that was
// removed by gcsIgnoreHeadersMiddleware so it is still sent on the wire.
func gcsRestoreHeadersMiddleware() middleware.FinalizeMiddleware {
	return middleware.FinalizeMiddlewareFunc("GCSRestoreHeaders",
		func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (
			out middleware.FinalizeOutput, metadata middleware.Metadata, err error,
		) {
			req, ok := in.Request.(*smithyhttp.Request)
			if !ok {
				return out, metadata, &v4.SigningError{
					Err: fmt.Errorf("(GCSRestoreHeaders) unexpected request type %T", in.Request),
				}
			}

			if saved, _ := middleware.GetStackValue(ctx, gcsIgnoredHeadersKey{}).(string); saved != "" {
				req.Header.Set("Accept-Encoding", saved)
			}

			return next.HandleFinalize(ctx, in)
		},
	)
}
