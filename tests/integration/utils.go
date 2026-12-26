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
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
	"maps"
	"math/big"
	"math/bits"
	rnd "math/rand"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/cespare/xxhash/v2"
	"github.com/versity/versitygw/iamapi/iamerr"
	"github.com/versity/versitygw/s3err"
	"github.com/zeebo/xxh3"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
)

const emptySHA256Hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

var (
	bcktCount        atomic.Uint64
	adminErrorPrefix = "XAdmin"
)

type user struct {
	access string
	secret string
	role   string
}

func getBucketName() string {
	val := bcktCount.Add(1)
	return fmt.Sprintf("test-bucket-%v", val)
}

func getUser(role string) user {
	return user{
		access: fmt.Sprintf("test-user-%v", genRandString(16)),
		secret: fmt.Sprintf("test-secret-%v", genRandString(16)),
		role:   role,
	}
}

func setup(s *S3Conf, bucket string, opts ...setupOpt) error {
	s3client := s.GetClient()

	cfg := new(setupCfg)
	for _, opt := range opts {
		opt(cfg)
	}

	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := s3client.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket:                     &bucket,
		ObjectLockEnabledForBucket: &cfg.LockEnabled,
		ObjectOwnership:            cfg.Ownership,
	})
	cancel()
	if err != nil {
		return err
	}

	if cfg.VersioningStatus != "" {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
			Bucket: &bucket,
			VersioningConfiguration: &types.VersioningConfiguration{
				Status: cfg.VersioningStatus,
			},
		})
		cancel()
		if err != nil {
			return err
		}
	}

	return nil
}

func teardown(s *S3Conf, bucket string) error {
	s3client := s.GetClient()

	deleteObject := func(bucket, key, versionId *string) error {
		var attempts int
		var err error
		for attempts < maxRetryAttempts {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:                    bucket,
				Key:                       key,
				VersionId:                 versionId,
				BypassGovernanceRetention: aws.Bool(true),
			})
			cancel()
			if err == nil {
				return nil
			}

			attempts++
			time.Sleep(time.Second)
		}

		return fmt.Errorf("delete object %s: %w", *key, err)
	}

	if s.versioningEnabled {
		in := &s3.ListObjectVersionsInput{Bucket: &bucket}
		for {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.ListObjectVersions(ctx, in)
			cancel()
			if err != nil {
				return fmt.Errorf("failed to list objects: %w", err)
			}

			for _, item := range out.Versions {
				err = deleteObject(&bucket, item.Key, item.VersionId)
				if err != nil {
					return err
				}
			}
			for _, item := range out.DeleteMarkers {
				err = deleteObject(&bucket, item.Key, item.VersionId)
				if err != nil {
					return err
				}
			}

			if out.IsTruncated != nil && *out.IsTruncated {
				in.KeyMarker = out.KeyMarker
				in.VersionIdMarker = out.NextVersionIdMarker
			} else {
				break
			}
		}
	} else {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket: &bucket,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("failed to list objects: %w", err)
			}

			for _, item := range out.Contents {
				err = deleteObject(&bucket, item.Key, nil)
				if err != nil {
					return err
				}
			}

			if out.IsTruncated != nil && *out.IsTruncated {
				continue
			}
			break
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := s3client.DeleteBucket(ctx, &s3.DeleteBucketInput{
		Bucket: &bucket,
	})
	cancel()
	return err
}

type setupCfg struct {
	LockEnabled      bool
	VersioningStatus types.BucketVersioningStatus
	Ownership        types.ObjectOwnership
	Anonymous        bool
	SkipTearDown     bool
}

type setupOpt func(*setupCfg)

func withLock() setupOpt {
	return func(s *setupCfg) { s.LockEnabled = true }
}
func withOwnership(o types.ObjectOwnership) setupOpt {
	return func(s *setupCfg) { s.Ownership = o }
}
func withVersioning(v types.BucketVersioningStatus) setupOpt {
	return func(s *setupCfg) { s.VersioningStatus = v }
}
func withAnonymousClient() setupOpt {
	return func(s *setupCfg) { s.Anonymous = true }
}
func withSkipTearDown() setupOpt {
	return func(s *setupCfg) { s.SkipTearDown = true }
}

func actionHandler(s *S3Conf, testName string, handler func(s3client *s3.Client, bucket string) error, opts ...setupOpt) error {
	runF(testName)
	bucketName := getBucketName()

	cfg := new(setupCfg)
	for _, opt := range opts {
		opt(cfg)
	}

	err := setup(s, bucketName, opts...)
	if err != nil {
		failF("%v: failed to create a bucket: %v", testName, err)
		return fmt.Errorf("%v: failed to create a bucket: %w", testName, err)
	}

	var client *s3.Client
	if cfg.Anonymous {
		client = s.GetAnonymousClient()
	} else {
		client = s.GetClient()
	}

	handlerErr := handler(client, bucketName)
	if handlerErr != nil {
		failF("%v: %v", testName, handlerErr)
	}

	if !cfg.SkipTearDown {
		err = teardown(s, bucketName)
		if err != nil {
			fmt.Printf(colorRed+"%v: failed to delete the bucket: %v", testName, err)
			if handlerErr == nil {
				return fmt.Errorf("%v: failed to delete the bucket: %w", testName, err)
			}
		}
	}
	if handlerErr == nil {
		passF(testName)
	}

	return handlerErr
}

func actionHandlerNoSetup(s *S3Conf, testName string, handler func(s3client *s3.Client, bucket string) error, _ ...setupOpt) error {
	runF(testName)
	client := s.GetClient()
	bucket := getBucketName()
	handlerErr := handler(client, bucket)
	if handlerErr != nil {
		failF("%v: %v", testName, handlerErr)
	}

	if handlerErr == nil {
		passF(testName)
	}

	return handlerErr
}

func iamActionHandler(s *S3Conf, testName string, handler func(client *iam.Client) error) error {
	runF(testName)

	err := handler(s.GetIAMClient())
	if err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}

	passF(testName)
	return nil
}

type authConfig struct {
	testName       string
	path           string
	method         string
	overrideSha256 string
	body           []byte
	service        string
	access         string
	secret         string
	region         string
	date           time.Time
	headers        map[string]string
}

func authHandler(s *S3Conf, cfg *authConfig, handler func(req *http.Request) error) error {
	runF(cfg.testName)
	access, secret, region := s.awsID, s.awsSecret, s.awsRegion
	if cfg.access != "" {
		access = cfg.access
	}
	if cfg.secret != "" {
		secret = cfg.secret
	}
	if cfg.region != "" {
		region = cfg.region
	}
	req, err := createSignedReq(cfg.method, s.endpoint, cfg.path, access, secret, cfg.service, region, cfg.overrideSha256, cfg.body, cfg.date, cfg.headers)
	if err != nil {
		failF("%v: %v", cfg.testName, err)
		return fmt.Errorf("%v: %w", cfg.testName, err)
	}

	err = handler(req)
	if err != nil {
		failF("%v: %v", cfg.testName, err)
		return fmt.Errorf("%v: %w", cfg.testName, err)
	}
	passF(cfg.testName)
	return nil
}

func presignedAuthHandler(s *S3Conf, testName string, handler func(client *s3.PresignClient, bucket string) error) error {
	runF(testName)
	bucket := getBucketName()
	err := setup(s, bucket)
	if err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}
	clt := s.GetPresignClient()

	err = handler(clt, bucket)
	if err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}

	err = teardown(s, bucket)
	if err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}

	passF(testName)
	return nil
}

func createSignedReq(method, endpoint, path, access, secret, service, region, overrideSha256 string, body []byte, date time.Time, headers map[string]string) (*http.Request, error) {
	header := http.Header{}
	for key, val := range headers {
		header.Add(key, val)
	}

	return createSignedReqWithHeader(method, endpoint, path, access, secret, service, region, overrideSha256, body, date, header)
}

// createSignedReqWithHeader is createSignedReq for requests which repeat a
// header line
func createSignedReqWithHeader(method, endpoint, path, access, secret, service, region, overrideSha256 string, body []byte, date time.Time, headers http.Header) (*http.Request, error) {
	req, err := http.NewRequest(method, fmt.Sprintf("%v/%v", endpoint, path), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to send the request: %w", err)
	}

	signer := v4.NewSigner()

	hexPayload := overrideSha256
	if hexPayload == "" {
		hashedPayload := sha256.Sum256(body)
		hexPayload = hex.EncodeToString(hashedPayload[:])
	}

	// x-amz-content-sha256 is an S3 signing header. Other services still use
	// hexPayload in the canonical request, but should not send or sign this
	// header unless the caller explicitly supplies it.
	if service == "s3" {
		req.Header.Set("X-Amz-Content-Sha256", hexPayload)
	}
	for key, vals := range headers {
		for _, val := range vals {
			req.Header.Add(key, val)
		}
	}

	signErr := signer.SignHTTP(req.Context(), aws.Credentials{AccessKeyID: access, SecretAccessKey: secret}, req, hexPayload, service, region, date)
	if signErr != nil {
		return nil, fmt.Errorf("failed to sign the request: %w", signErr)
	}

	return req, nil
}

// createPresignedReq presigns an S3 request for an operation the SDK's
// PresignClient doesn't cover. Every header passed is signed, and the returned
// request carries back exactly what the signer decided to sign.
func createPresignedReq(method, endpoint, path, access, secret, region string, date time.Time, headers map[string]string) (*http.Request, error) {
	req, err := http.NewRequest(method, fmt.Sprintf("%v/%v", endpoint, path), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create the request: %w", err)
	}
	// the signer doesn't add the expiration - the SDK's PresignClient puts it in
	// the query before signing - and S3 rejects a presigned URL without it
	query := req.URL.Query()
	query.Set("X-Amz-Expires", "900")
	req.URL.RawQuery = query.Encode()

	for key, val := range headers {
		req.Header.Set(key, val)
	}

	uri, signedHeaders, err := v4.NewSigner().PresignHTTP(req.Context(),
		aws.Credentials{AccessKeyID: access, SecretAccessKey: secret},
		req, "UNSIGNED-PAYLOAD", "s3", region, date)
	if err != nil {
		return nil, fmt.Errorf("failed to presign the request: %w", err)
	}

	presigned, err := http.NewRequest(method, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create the presigned request: %w", err)
	}
	presigned.Header = signedHeaders

	return presigned, nil
}

// sendRawRequest sends a request to the gateway endpoint with target written
// to the request line verbatim, which net/http can't do for an absolute-form
// target ("http://host/path") nor for an origin-form one starting with "//".
// host is sent as the Host header, whatever host target names.
func sendRawRequest(s *S3Conf, method, target, host string, header http.Header) (*http.Response, error) {
	endpoint, err := url.Parse(s.endpoint)
	if err != nil {
		return nil, fmt.Errorf("parse the endpoint: %w", err)
	}
	addr := endpoint.Host
	if endpoint.Port() == "" {
		port := "80"
		if endpoint.Scheme == "https" {
			port = "443"
		}
		addr = net.JoinHostPort(endpoint.Hostname(), port)
	}

	dialer := &net.Dialer{Timeout: shortTimeout}
	var conn net.Conn
	if endpoint.Scheme == "https" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName:         endpoint.Hostname(),
			InsecureSkipVerify: s.tlsStatus,
		})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to the endpoint: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(shortTimeout)); err != nil {
		return nil, err
	}

	var req strings.Builder
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, target, host)
	for key, vals := range header {
		for _, val := range vals {
			fmt.Fprintf(&req, "%s: %s\r\n", key, val)
		}
	}
	req.WriteString("Connection: close\r\n\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		return nil, fmt.Errorf("send the request: %w", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		return nil, fmt.Errorf("read the response: %w", err)
	}
	// the body is read off the connection before it's closed
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read the response body: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))

	return resp, nil
}

// requestTargetHandler runs a request-target test with two buckets: bucket,
// holding the object obj the test signs a request for, and otherBucket,
// holding the objects a request pointed at otherBucket's host could get
// instead, at obj and at bucket/obj. The data of each object is its own
// bucket/key, so the test can tell which object was served.
func requestTargetHandler(s *S3Conf, testName string, handler func(bucket, otherBucket, obj string) error) error {
	runF(testName)
	bucket, otherBucket, obj := getBucketName(), getBucketName(), "my-obj"

	err := setup(s, bucket)
	if err != nil {
		failF("%v: failed to create a bucket: %v", testName, err)
		return fmt.Errorf("%v: failed to create a bucket: %w", testName, err)
	}
	err = setup(s, otherBucket)
	if err != nil {
		err = errors.Join(err, teardown(s, bucket))
		failF("%v: failed to create a bucket: %v", testName, err)
		return fmt.Errorf("%v: failed to create a bucket: %w", testName, err)
	}

	client := s.GetClient()
	for _, o := range [][2]string{{bucket, obj}, {otherBucket, obj}, {otherBucket, bucket + "/" + obj}} {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &o[0],
			Key:    &o[1],
			Body:   strings.NewReader(o[0] + "/" + o[1]),
		})
		cancel()
		if err != nil {
			break
		}
	}
	if err == nil {
		err = handler(bucket, otherBucket, obj)
	}

	err = errors.Join(err, teardown(s, bucket), teardown(s, otherBucket))
	if err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}
	passF(testName)
	return nil
}

// presignPathStyleGetObject presigns a path-style GetObject of bucket/obj,
// whichever addressing style the gateway is tested with.
func presignPathStyleGetObject(s *S3Conf, bucket, obj string) (*url.URL, error) {
	client := s3.NewPresignClient(s3.NewFromConfig(s.Config(), func(o *s3.Options) {
		o.UsePathStyle = true
	}))
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	req, err := client.PresignGetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &obj})
	cancel()
	if err != nil {
		return nil, err
	}
	return url.Parse(req.URL)
}

// checkObjectResponse checks resp served the object whose data is want.
func checkObjectResponse(resp *http.Response, want string) error {
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read the response body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("expected the response status to be %v, instead got %v: %s", http.StatusOK, resp.StatusCode, body)
	}
	if string(body) != want {
		return fmt.Errorf("expected the object %q to be served, instead got %q", want, body)
	}
	return nil
}

type APIErrorResponse struct {
	XMLName                     xml.Name `xml:"Error"`
	Code                        string
	Message                     string
	ArgumentName                string `xml:"ArgumentName,omitempty"`
	ArgumentValue               string `xml:"ArgumentValue,omitempty"`
	Method                      string `xml:"Method,omitempty"`
	Resource                    string `xml:"Resource,omitempty"`
	ResourceType                s3err.ResourceType
	CalculatedDigest            string                     `xml:"CalculatedDigest,omitempty"`
	ExpectedDigest              string                     `xml:"ExpectedDigest,omitempty"`
	BucketName                  string                     `xml:"BucketName,omitempty"`
	ClientComputedContentSHA256 string                     `xml:"ClientComputedContentSHA256,omitempty"`
	S3ComputedContentSHA256     string                     `xml:"S3ComputedContentSHA256,omitempty"`
	ProposedSize                int64                      `xml:"ProposedSize,omitempty"`
	MaxSizeAllowed              int64                      `xml:"MaxSizeAllowed,omitempty"`
	MinSizeAllowed              int64                      `xml:"MinSizeAllowed,omitempty"`
	MaxPostPreDataLengthBytes   int64                      `xml:"MaxPostPreDataLengthBytes,omitempty"`
	MaxMessageLengthBytes       int64                      `xml:"MaxMessageLengthBytes,omitempty"`
	ServerTime                  string                     `xml:"ServerTime,omitempty"`
	XAmzExpires                 int                        `xml:"X-Amz-Expires,omitempty"`
	XAmzDate                    int64                      `xml:"X-Amz-Date,omitempty"`
	Expires                     string                     `xml:"Expires,omitempty"`
	AWSAccessKeyId              string                     `xml:"AWSAccessKeyId,omitempty"`
	Chunk                       int                        `xml:"Chunk,omitempty"`
	BadChunkSize                int64                      `xml:"BadChunkSize,omitempty"`
	ContentMD5                  string                     `xml:"Content-MD5,omitempty"`
	LocationConstraint          string                     `xml:"LocationConstraint,omitempty"`
	UploadId                    string                     `xml:"UploadId,omitempty"`
	PartNumber                  int32                      `xml:"PartNumber,omitempty"`
	ETag                        string                     `xml:"ETag,omitempty"`
	ActualPartCount             int32                      `xml:"ActualPartCount,omitempty"`
	PartNumberRequested         int32                      `xml:"PartNumberRequested,omitempty"`
	RangeRequested              string                     `xml:"RangeRequested,omitempty"`
	ActualObjectSize            int64                      `xml:"ActualObjectSize,omitempty"`
	TagKey                      *string                    `xml:"TagKey,omitempty"`
	TagValue                    string                     `xml:"TagValue,omitempty"`
	Size                        int64                      `xml:"Size,omitempty"`
	Header                      string                     `xml:"Header,omitempty"`
	AdditionalMessage           s3err.NmpAdditionalMessage `xml:"additionalMessage,omitempty"`
	Key                         string                     `xml:"Key,omitempty"`
	VersionId                   string                     `xml:"VersionId,omitempty"`
	Condition                   s3err.Condition            `xml:"Condition,omitempty"`
	RequestTime                 string                     `xml:"RequestTime,omitempty"`
	MaxAllowedSkewMilliseconds  int                        `xml:"MaxAllowedSkewMilliseconds,omitempty"`
	Region                      string                     `xml:"Region,omitempty"`
	StringToSign                string                     `xml:"StringToSign,omitempty"`
	SignatureProvided           string                     `xml:"SignatureProvided,omitempty"`
	StringToSignBytes           string                     `xml:"StringToSignBytes,omitempty"`
	CanonicalRequest            string                     `xml:"CanonicalRequest,omitempty"`
	CanonicalRequestBytes       string                     `xml:"CanonicalRequestBytes,omitempty"`
	HeadersNotSigned            string                     `xml:"HeadersNotSigned,omitempty"`
	RequestID                   string                     `xml:"RequestId,omitempty"`
	HostID                      string                     `xml:"HostId,omitempty"`
}

type IAMErrorResponse struct {
	XMLName xml.Name `xml:"ErrorResponse"`
	Error   struct {
		Type    string
		Code    string
		Message string
	}
	RequestID string `xml:"RequestId"`
}

func checkHTTPResponseApiErr(resp *http.Response, expected s3err.S3Error) error {
	apiErr := expected.BaseError()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	resp.Body.Close()

	if resp.StatusCode != apiErr.HTTPStatusCode {
		return fmt.Errorf("expected response status code to be %v, instead got %v: %s", apiErr.HTTPStatusCode, resp.StatusCode, body)
	}

	var errResp APIErrorResponse
	err = xml.Unmarshal(body, &errResp)
	if err != nil {
		return err
	}

	if err := checkRegionMismatchHeader(resp, expected); err != nil {
		return err
	}

	// the header map canonicalizes names, so a header sent twice under
	// different casings shows up here as two values
	for _, name := range []string{"x-amz-request-id", "x-amz-id-2"} {
		if got := len(resp.Header.Values(name)); got != 1 {
			return fmt.Errorf("expected exactly one %s header, got %v", name, got)
		}
	}

	return compareS3ApiError(expected, &errResp)
}

// checkRegionMismatchHeader verifies that a signing region mismatch reports the
// gateway region in the x-amz-bucket-region response header. HEAD requests
// carry no response body, so the header is the only channel through which a
// client can discover the region and retry against it.
func checkRegionMismatchHeader(resp *http.Response, expected s3err.S3Error) error {
	rerr, ok := expected.(s3err.RegionMismatchError)
	if !ok {
		return nil
	}

	region := rerr.ExpectedRegion()
	if region == "" {
		return nil
	}

	if got := resp.Header.Get("x-amz-bucket-region"); got != region {
		return fmt.Errorf("expected x-amz-bucket-region response header to be %v, instead got %v", region, got)
	}

	return nil
}

// testEmptyVersionId verifies an action rejects an empty versionId query
// parameter. The SDK drops empty query parameters, so the request has to be
// signed and sent by hand. subresource is the action's query flag, e.g.
// "tagging", and is empty for the actions addressed by the bare object path.
// body is required for the actions whose routes are guarded by the checksum
// middleware, which rejects empty bodies before the controller runs.
func testEmptyVersionId(s *S3Conf, testName, method, subresource string, body []byte) error {
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		var headers map[string]string
		if len(body) != 0 {
			sum := md5.Sum(body)
			headers = map[string]string{
				"Content-Md5": base64.StdEncoding.EncodeToString(sum[:]),
			}
		}

		query := "versionId="
		if subresource != "" {
			query = fmt.Sprintf("%v&%v", subresource, query)
		}

		req, err := createSignedReq(method, s.endpoint,
			fmt.Sprintf("%v/%v?%v", bucket, obj, query), s.awsID, s.awsSecret,
			"s3", s.awsRegion, "", body, time.Now(), headers)
		if err != nil {
			return err
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}

		expected := s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyVersionId, "")
		// HEAD responses carry no body: only the status code is verifiable
		if method == http.MethodHead {
			resp.Body.Close()
			if resp.StatusCode != expected.StatusCode() {
				return fmt.Errorf("expected response status code to be %v, instead got %v",
					expected.StatusCode(), resp.StatusCode)
			}

			return nil
		}

		return checkHTTPResponseApiErr(resp, expected)
	})
}

func checkIAMAuthRequest(s *S3Conf, req *http.Request, expected iamerr.APIError) error {
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}

	return checkHTTPResponseIAMErr(resp, expected)
}

func checkHTTPResponseIAMErr(resp *http.Response, expected iamerr.APIError) error {
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	resp.Body.Close()

	var errResp IAMErrorResponse
	err = xml.Unmarshal(body, &errResp)
	if err != nil {
		return err
	}

	if resp.StatusCode != expected.StatusCode() {
		return fmt.Errorf("expected response status code to be %v, instead got %v", expected.StatusCode(), resp.StatusCode)
	}
	if errResp.XMLName.Space != iamerr.Namespace {
		return fmt.Errorf("expected IAM error namespace, instead got %q", errResp.XMLName.Space)
	}
	if errResp.RequestID == "" {
		return fmt.Errorf("expected IAM error response request id")
	}

	expectedBody := expected.XMLBody(errResp.RequestID)
	if string(body) != string(expectedBody) {
		return fmt.Errorf("expected IAM error response body to be %q, instead got %q", expectedBody, body)
	}

	return nil
}

// isSuccessStatus returns true for 2xx HTTP status codes.
func isSuccessStatus(statusCode int) bool {
	return statusCode >= http.StatusOK && statusCode < http.StatusMultipleChoices
}

func checkIAMSuccess(resp *http.Response) error {
	defer resp.Body.Close()
	if !isSuccessStatus(resp.StatusCode) {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("expected response status code to be %v, instead got %v: %s", http.StatusOK, resp.StatusCode, body)
	}

	return nil
}

// websiteGet issues a plain HTTP GET to the dedicated website endpoint.
// The bucket is resolved from the request URL host. No S3 signing is applied.
func websiteGet(s *S3Conf, bucket, path string, headers map[string]string) (*http.Response, error) {
	return websiteRequest(s, http.MethodGet, bucket, path, headers)
}

func websiteHead(s *S3Conf, bucket, path string, headers map[string]string) (*http.Response, error) {
	return websiteRequest(s, http.MethodHead, bucket, path, headers)
}

func websiteOptions(s *S3Conf, bucket, path string, headers map[string]string) (*http.Response, error) {
	return websiteRequest(s, http.MethodOptions, bucket, path, headers)
}

func websiteRequest(s *S3Conf, method, bucket, path string, headers map[string]string) (*http.Response, error) {
	reqURL, err := websiteURL(s, bucket, path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create website request: %w", err)
	}
	for key, val := range headers {
		req.Header.Set(key, val)
	}

	return s.httpClient.Do(req)
}

func websiteHost(s *S3Conf, bucket string) string {
	_, domain, port := websiteEndpointParts(s)

	host := fmt.Sprintf("%s.%s", bucket, domain)
	if port != "" {
		host = fmt.Sprintf("%s:%s", host, port)
	}
	return host
}

func websiteURL(s *S3Conf, bucket, path string) (string, error) {
	return websiteAbsoluteURL(s, websiteHost(s, bucket), path)
}

func websiteAbsoluteURL(s *S3Conf, host, path string) (string, error) {
	scheme, _, _ := websiteEndpointParts(s)

	rel, err := url.Parse("/" + strings.TrimLeft(path, "/"))
	if err != nil {
		return "", fmt.Errorf("parse website request path: %w", err)
	}

	return (&url.URL{
		Scheme:   scheme,
		Host:     host,
		Path:     rel.Path,
		RawQuery: rel.RawQuery,
	}).String(), nil
}

func websiteEndpointParts(s *S3Conf) (scheme, domain, port string) {
	scheme = strings.ToLower(strings.TrimSpace(s.websiteScheme))
	domain = strings.TrimSpace(s.websiteDomain)
	port = strings.TrimPrefix(strings.TrimSpace(s.websitePort), ":")

	return scheme, domain, port
}

func putBucketWebsiteConfig(client *s3.Client, bucket string, config *types.WebsiteConfiguration) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := client.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
		Bucket:               &bucket,
		WebsiteConfiguration: config,
	})
	cancel()
	return err
}

func checkWebsiteResponse(resp *http.Response, expectedStatus int, expectedBody []byte) error {
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read website response body: %w", err)
	}

	if resp.StatusCode != expectedStatus {
		return fmt.Errorf("expected status %v, got %v; body: %s", expectedStatus, resp.StatusCode, body)
	}

	return compareBodySHA256(expectedBody, body)
}

func checkWebsiteErrorResponse(resp *http.Response, expected s3err.S3Error) error {
	apiErr := expected.BaseError()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read website error body: %w", err)
	}

	if resp.StatusCode != apiErr.HTTPStatusCode {
		return fmt.Errorf("expected status %v, got %v; body: %s", apiErr.HTTPStatusCode, resp.StatusCode, body)
	}
	if got := resp.Header.Get("x-amz-error-code"); got != apiErr.Code {
		return fmt.Errorf("expected x-amz-error-code %q, got %q", apiErr.Code, got)
	}
	if got := resp.Header.Get("x-amz-error-message"); got != apiErr.Description {
		return fmt.Errorf("expected x-amz-error-message %q, got %q", apiErr.Description, got)
	}
	requestID := resp.Header.Get("x-amz-request-id")
	if requestID == "" {
		return fmt.Errorf("expected x-amz-request-id header")
	}
	hostID := resp.Header.Get("x-amz-id-2")
	if hostID == "" {
		return fmt.Errorf("expected x-amz-id-2 header")
	}
	if got := resp.Header.Get("Content-Type"); !strings.Contains(got, "text/html") {
		return fmt.Errorf("expected html Content-Type, got %q", got)
	}
	if methodErr, ok := expected.(s3err.MethodNotAllowedError); ok && len(methodErr.AllowedMethods) != 0 {
		if got, want := resp.Header.Get("Allow"), methodErr.AllowedMethodsString(); got != want {
			return fmt.Errorf("expected Allow header %q, got %q", want, got)
		}
	}

	expectedBody := expected.HTMLBody(requestID, hostID)
	return compareBodySHA256(expectedBody, body)
}

func compareBodySHA256(expected, actual []byte) error {
	expectedSum := sha256.Sum256(expected)
	actualSum := sha256.Sum256(actual)
	if expectedSum != actualSum {
		return fmt.Errorf("body checksum mismatch: expected sha256 %x, got %x; expected body %q, got %q",
			expectedSum, actualSum, string(expected), string(actual))
	}

	return nil
}

func compareS3ApiError(expected s3err.S3Error, received *APIErrorResponse) error {
	apiErr := expected.BaseError()
	if received == nil {
		return fmt.Errorf("expected %w, received nil", apiErr)
	}

	if received.Code != apiErr.Code {
		return fmt.Errorf("expected error code to be %v, instead got %v", apiErr.Code, received.Code)
	}
	if received.Message != apiErr.Description {
		return fmt.Errorf("expected error message to be %v, instead got %v", apiErr.Description, received.Message)
	}

	return compareS3ApiErr(expected, received)
}

func compareS3ApiErr(expected s3err.S3Error, received *APIErrorResponse) error {
	switch err := expected.(type) {
	case s3err.APIError:
		return nil
	case s3err.AccessForbiddenError:
		return compareS3ApiErrFields(
			compareErrField("Method", err.Method, received.Method),
			compareErrField("ResourceType", err.ResourceType, received.ResourceType),
		)
	case s3err.BadDigestError:
		return compareS3ApiErrFields(
			compareErrField("CalculatedDigest", err.CalculatedDigest, received.CalculatedDigest),
			compareErrField("ExpectedDigest", err.ExpectedDigest, received.ExpectedDigest),
		)
	case s3err.BucketError:
		return compareErrField("BucketName", err.BucketName, received.BucketName)
	case s3err.ContentSHA256MismatchError:
		return compareS3ApiErrFields(
			compareErrField("ClientComputedContentSHA256", err.ClientComputedContentSHA256, received.ClientComputedContentSHA256),
			compareErrField("S3ComputedContentSHA256", err.S3ComputedContentSHA256, received.S3ComputedContentSHA256),
		)
	case s3err.EntityTooLargeError:
		return compareS3ApiErrFields(
			compareErrField("ProposedSize", err.ProposedSize, received.ProposedSize),
			compareErrField("MaxSizeAllowed", err.MaxSizeAllowed, received.MaxSizeAllowed),
		)
	case s3err.EntityTooSmallError:
		return compareS3ApiErrFields(
			compareErrField("ProposedSize", err.ProposedSize, received.ProposedSize),
			compareErrField("MinSizeAllowed", err.MinSizeAllowed, received.MinSizeAllowed),
		)
	case s3err.ExpiredPresignedURLError:
		return compareS3ApiErrFields(
			checkErrFieldEmptiness("ServerTime", received.ServerTime, true),
			compareErrField("X-Amz-Expires", err.XAmzExpires, received.XAmzExpires),
			checkErrFieldEmptiness("Expires", received.Expires, true),
		)
	case s3err.NotYetValidPresignedURLError:
		return compareS3ApiErrFields(
			compareErrField("X-Amz-Date", err.XAmzDate, received.XAmzDate),
			checkErrFieldEmptiness("Expires", received.Expires, true),
			checkErrFieldEmptiness("ServerTime", received.ServerTime, true),
		)
	case s3err.InvalidAccessKeyIdError:
		return compareErrField("AWSAccessKeyId", err.AWSAccessKeyId, received.AWSAccessKeyId)
	case s3err.InvalidArgumentError:
		return compareS3ApiErrFields(
			compareErrField("ArgumentName", err.ArgumentName, received.ArgumentName),
			compareErrField("ArgumentValue", err.ArgumentValue, received.ArgumentValue),
			compareErrField("Region", err.Region, received.Region),
		)
	case s3err.InvalidChunkSizeError:
		return compareS3ApiErrFields(
			compareErrField("Chunk", err.Chunk, received.Chunk),
			compareErrField("BadChunkSize", err.BadChunkSize, received.BadChunkSize),
		)
	case s3err.InvalidDigestError:
		return compareErrField("Content-MD5", err.ContentMD5, received.ContentMD5)
	case s3err.InvalidLocationConstraintError:
		return compareErrField("LocationConstraint", err.LocationConstraint, received.LocationConstraint)
	case s3err.InvalidPartError:
		return compareS3ApiErrFields(
			compareErrField("UploadId", err.UploadId, received.UploadId),
			compareErrField("PartNumber", err.PartNumber, received.PartNumber),
			compareErrField("ETag", err.ETag, received.ETag),
		)
	case s3err.InvalidPartNumberRangeError:
		return compareS3ApiErrFields(
			compareErrField("ActualPartCount", err.ActualPartCount, received.ActualPartCount),
			compareErrField("PartNumberRequested", err.PartNumberRequested, received.PartNumberRequested),
		)
	case s3err.InvalidRangeError:
		return compareS3ApiErrFields(
			compareErrField("RangeRequested", err.RangeRequested, received.RangeRequested),
			compareErrField("ActualObjectSize", err.ActualObjectSize, received.ActualObjectSize),
		)
	case s3err.InvalidTagError:
		// S3 sends the TagKey element even when the key is empty
		if received.TagKey == nil {
			return fmt.Errorf("expected error TagKey to be present")
		}
		return compareS3ApiErrFields(
			compareErrField("TagKey", err.TagKey, *received.TagKey),
			compareErrField("TagValue", err.TagValue, received.TagValue),
		)
	case s3err.KeyTooLongError:
		return compareS3ApiErrFields(
			compareErrField("Size", err.Size, received.Size),
			compareErrField("MaxSizeAllowed", err.MaxSizeAllowed, received.MaxSizeAllowed),
		)
	case s3err.MaxPostPreDataLengthExceededError:
		return compareErrField("MaxPostPreDataLengthBytes", err.MaxPostPreDataLengthBytes, received.MaxPostPreDataLengthBytes)
	case s3err.MaxMessageLengthExceeded:
		return compareErrField("MaxMessageLengthBytes", err.MaxMessageLengthBytes, received.MaxMessageLengthBytes)
	case s3err.MetadataTooLargeError:
		return compareS3ApiErrFields(
			compareErrField("Size", int64(err.Size), received.Size),
			compareErrField("MaxSizeAllowed", int64(err.MaxSizeAllowed), received.MaxSizeAllowed),
		)
	case s3err.RequestHeaderSectionTooLargeError:
		return compareErrField("MaxSizeAllowed", int64(err.MaxSizeAllowed), received.MaxSizeAllowed)
	case s3err.MethodNotAllowedError:
		return compareS3ApiErrFields(
			compareErrField("Method", err.Method, received.Method),
			compareErrField("ResourceType", err.ResourceType, received.ResourceType),
		)
	case s3err.MalformedAuthError:
		return compareErrField("Region", err.Region, received.Region)
	case s3err.AuthQueryParamError:
		return compareErrField("Region", err.Region, received.Region)
	case s3err.HeadersNotSignedError:
		return compareErrField("HeadersNotSigned", err.HeadersNotSigned, received.HeadersNotSigned)
	case s3err.NoSuchUploadError:
		return compareErrField("UploadId", err.UploadId, received.UploadId)
	case s3err.NoSuchPartError:
		return compareS3ApiErrFields(
			compareErrField("UploadId", err.UploadId, received.UploadId),
			compareErrField("PartNumber", err.PartNumber, received.PartNumber),
		)
	case s3err.InvalidPartOrderError:
		return compareErrField("UploadId", err.UploadId, received.UploadId)
	case s3err.NoSuchVersionError:
		return compareS3ApiErrFields(
			compareErrField("Key", err.Key, received.Key),
			compareErrField("VersionId", err.VersionId, received.VersionId),
		)
	case s3err.NotImplementedError:
		return compareS3ApiErrFields(
			compareErrField("Header", err.Header, received.Header),
			compareErrField("additionalMessage", err.AdditionalMessage, received.AdditionalMessage),
		)
	case s3err.PreconditionFailedError:
		return compareErrField("Condition", err.Condition, received.Condition)
	case s3err.RequestTimeTooSkewedError:
		return compareS3ApiErrFields(
			checkErrFieldEmptiness("RequestTime", received.RequestTime, true),
			checkErrFieldEmptiness("ServerTime", received.ServerTime, true),
			compareErrField("MaxAllowedSkewMilliseconds", err.MaxAllowedSkewMilliseconds, received.MaxAllowedSkewMilliseconds),
		)
	case s3err.SignatureDoesNotMatchError:
		return compareS3ApiErrFields(
			compareErrField("AWSAccessKeyId", err.AWSAccessKeyId, received.AWSAccessKeyId),
			checkErrFieldEmptiness("StringToSign", err.StringToSign, true),
			compareErrField("SignatureProvided", err.SignatureProvided, received.SignatureProvided),
			checkErrFieldEmptiness("StringToSignBytes", err.StringToSignBytes, true),
			checkErrFieldEmptiness("CanonicalRequest", err.CanonicalRequest, true),
			checkErrFieldEmptiness("CanonicalRequestBytes", err.CanonicalRequestBytes, true),
		)
	}

	return nil
}

func compareS3ApiErrFields(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}

	return nil
}

func compareErrField[T comparable](field string, expected, received T) error {
	if received != expected {
		return fmt.Errorf("expected error %s to be %v, instead got %v", field, expected, received)
	}

	return nil
}

func checkErrFieldEmptiness(field, received string, require bool) error {
	if require && received == "" {
		return fmt.Errorf("expected error %s to be non-empty", field)
	}
	if !require && received != "" {
		return fmt.Errorf("expected error %s to be empty, instead got %s", field, received)
	}

	return nil
}

func checkApiErr(err error, expected s3err.S3Error) error {
	apiErr := expected.BaseError()
	if err == nil {
		return fmt.Errorf("expected %v, instead got nil", apiErr.Code)
	}
	var ae smithy.APIError
	if errors.As(err, &ae) {
		if ae.ErrorCode() != apiErr.Code {
			return fmt.Errorf("expected error code to be %v, instead got %v", apiErr.Code, ae.ErrorCode())
		}

		if ae.ErrorMessage() != apiErr.Description {
			return fmt.Errorf("expected error message to be %v, instead got %v", apiErr.Description, ae.ErrorMessage())
		}

		return nil
	}

	return fmt.Errorf("expected aws api error, instead got: %w", err)
}

func checkSdkApiErr(err error, code string) error {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		if ae.ErrorCode() != code {
			return fmt.Errorf("expected %v, instead got %v", code, ae.ErrorCode())
		}
		return nil
	}
	return err
}

// checkNotModifiedValidators checks that a 304 Not Modified response carries
// the object's ETag and Last-Modified.
func checkNotModifiedValidators(err error, etag string, lastModified time.Time) error {
	var respErr *awshttp.ResponseError
	if !errors.As(err, &respErr) {
		return fmt.Errorf("expected an HTTP response error, instead got %w", err)
	}
	if got := respErr.Response.Header.Get("ETag"); got != etag {
		return fmt.Errorf("expected the ETag header to be %q, instead got %q", etag, got)
	}
	got, perr := http.ParseTime(respErr.Response.Header.Get("Last-Modified"))
	if perr != nil || !got.Equal(lastModified) {
		return fmt.Errorf("expected the Last-Modified header to be %v, instead got %q",
			lastModified, respErr.Response.Header.Get("Last-Modified"))
	}
	// a 304 has no content, so it carries no Content-Type
	if ct := respErr.Response.Header.Get("Content-Type"); ct != "" {
		return fmt.Errorf("expected no Content-Type header, instead got %q", ct)
	}
	return nil
}

// checkDeleteMarkerResponse checks that err is the GET or HEAD error S3
// sends for a delete marker. A request without a versionId for a key whose
// current version is a delete marker gets a 404 with x-amz-delete-marker and
// the marker's x-amz-version-id, but no Last-Modified. A request whose
// versionId names a delete marker (isVersion) gets a 405 that also carries
// the marker's Last-Modified and "Allow: DELETE".
func checkDeleteMarkerResponse(err error, versionId string, isVersion bool) error {
	var respErr *awshttp.ResponseError
	if !errors.As(err, &respErr) {
		return fmt.Errorf("expected an HTTP response error, instead got %w", err)
	}

	wantStatus := http.StatusNotFound
	if isVersion {
		wantStatus = http.StatusMethodNotAllowed
	}
	if status := respErr.HTTPStatusCode(); status != wantStatus {
		return fmt.Errorf("expected the response status code to be %v, instead got %v", wantStatus, status)
	}

	header := respErr.Response.Header
	if dm := header.Get("x-amz-delete-marker"); dm != "true" {
		return fmt.Errorf("expected the x-amz-delete-marker header to be true, instead got %q", dm)
	}
	if vId := header.Get("x-amz-version-id"); vId != versionId {
		return fmt.Errorf("expected the x-amz-version-id header to be %q, instead got %q", versionId, vId)
	}

	lastModified, allow := header.Get("Last-Modified"), header.Get("Allow")
	if !isVersion {
		if lastModified != "" {
			return fmt.Errorf("expected no Last-Modified header, instead got %q", lastModified)
		}
		if allow != "" {
			return fmt.Errorf("expected no Allow header, instead got %q", allow)
		}
		return nil
	}

	if _, err := http.ParseTime(lastModified); err != nil {
		return fmt.Errorf("expected a Last-Modified header, instead got %q", lastModified)
	}
	if allow != http.MethodDelete {
		return fmt.Errorf("expected the Allow header to be %q, instead got %q", http.MethodDelete, allow)
	}

	return nil
}

// perResponseHeaders differ between any two responses, whatever the object.
var perResponseHeaders = []string{"Date", "X-Amz-Request-Id", "X-Amz-Id-2", "Server",
	"Connection", "Keep-Alive", "Transfer-Encoding"}

// notModifiedHeaderKeys are the 200's headers a 304 repeats, with
// x-amz-meta-* headers: those describing the object, not its content.
// The keys are canonical, as in http.Header.
var notModifiedHeaderKeys = []string{"Etag", "Last-Modified", "Cache-Control", "Expires",
	"X-Amz-Version-Id", "X-Amz-Storage-Class", "X-Amz-Website-Redirect-Location",
	"X-Amz-Tagging-Count", "X-Amz-Mp-Parts-Count", "X-Amz-Object-Lock-Mode",
	"X-Amz-Object-Lock-Retain-Until-Date", "X-Amz-Object-Lock-Legal-Hold", "X-Amz-Restore"}

// checkNotModifiedHeaders checks that err is a 304 Not Modified carrying
// exactly the headers in notModifiedHeaderKeys and the x-amz-meta-* headers
// of ok200, the 200 to the same request, with the same values.
func checkNotModifiedHeaders(err error, ok200 http.Header) error {
	var respErr *awshttp.ResponseError
	if !errors.As(err, &respErr) || respErr.HTTPStatusCode() != http.StatusNotModified {
		return fmt.Errorf("expected a 304 Not Modified response, instead got %v", err)
	}
	got, want := respErr.Response.Header.Clone(), http.Header{}
	for _, key := range perResponseHeaders {
		got.Del(key)
	}
	for key, values := range ok200 {
		if slices.Contains(notModifiedHeaderKeys, key) || strings.HasPrefix(key, "X-Amz-Meta-") {
			want[key] = values
		}
	}
	keys := map[string]bool{}
	for key := range want {
		keys[key] = true
	}
	for key := range got {
		keys[key] = true
	}
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		if !slices.Equal(want[key], got[key]) {
			return fmt.Errorf("expected the 304's %s header to be %q, as the 200 sends it, instead got %q",
				key, want[key], got[key])
		}
	}
	return nil
}

// notModifiedHeadersCase is one request a 304 answers: an object read, with
// the read's options.
type notModifiedHeadersCase struct {
	key          string
	versionId    *string
	partNumber   *int32
	cacheControl *string
	expires      *time.Time
}

// notModifiedHeaders runs GetObject or HeadObject for each case, once
// without a condition and once with the object's ETag in If-None-Match, and
// checks that the 304 carries the 200's headers that describe the object.
func notModifiedHeaders(s3client *s3.Client, bucket string, head bool, cases []notModifiedHeadersCase) error {
	for i, c := range cases {
		// read returns the raw headers of the response, and the ETag
		read := func(ifNoneMatch *string) (http.Header, *string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			var etag *string
			var md middleware.Metadata
			if head {
				out, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket:               &bucket,
					Key:                  &c.key,
					VersionId:            c.versionId,
					PartNumber:           c.partNumber,
					ResponseCacheControl: c.cacheControl,
					ResponseExpires:      c.expires,
					ChecksumMode:         types.ChecksumModeEnabled,
					IfNoneMatch:          ifNoneMatch,
				})
				if err != nil {
					return nil, nil, err
				}
				etag, md = out.ETag, out.ResultMetadata
			} else {
				out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
					Bucket:               &bucket,
					Key:                  &c.key,
					VersionId:            c.versionId,
					PartNumber:           c.partNumber,
					ResponseCacheControl: c.cacheControl,
					ResponseExpires:      c.expires,
					ChecksumMode:         types.ChecksumModeEnabled,
					IfNoneMatch:          ifNoneMatch,
				})
				if err != nil {
					return nil, nil, err
				}
				out.Body.Close()
				etag, md = out.ETag, out.ResultMetadata
			}
			raw, ok := awsmiddleware.GetRawResponse(md).(*smithyhttp.Response)
			if !ok {
				return nil, nil, fmt.Errorf("no raw response in the result metadata")
			}
			return raw.Header, etag, nil
		}

		ok200, etag, err := read(nil)
		if err != nil {
			return fmt.Errorf("case %d: %w", i, err)
		}
		_, _, err = read(etag)
		if err := checkNotModifiedHeaders(err, ok200); err != nil {
			return fmt.Errorf("case %d: %w", i, err)
		}
	}
	return nil
}

// notModifiedHeadersTest checks the headers of a GetObject or HeadObject
// answered with 304 Not Modified, for an object with metadata, for a part
// of a multipart object and for a locked object.
func notModifiedHeadersTest(s *S3Conf, testName string, head bool) error {
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj, mpObj, lockedObj := "my-obj", "my-mp-obj", "my-locked-obj"
		expires := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
		_, err := putObjectWithData(10, &s3.PutObjectInput{
			Bucket:                  &bucket,
			Key:                     &obj,
			CacheControl:            getPtr("max-age=60"),
			Expires:                 &expires,
			ContentType:             getPtr("text/plain"),
			ContentLanguage:         getPtr("en"),
			ContentDisposition:      getPtr("inline"),
			WebsiteRedirectLocation: getPtr("/redirect"),
			Tagging:                 getPtr("key=value"),
			Metadata:                map[string]string{"foo": "bar"},
		}, s3client)
		if err != nil {
			return err
		}

		mp, err := createMp(s3client, bucket, mpObj)
		if err != nil {
			return err
		}
		parts, _, err := uploadParts(s3client, 10*1024*1024, 2, bucket, mpObj, *mp.UploadId)
		if err != nil {
			return err
		}
		compParts := make([]types.CompletedPart, len(parts))
		for i, p := range parts {
			compParts[i] = types.CompletedPart{ETag: p.ETag, PartNumber: p.PartNumber}
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:          &bucket,
			Key:             &mpObj,
			UploadId:        mp.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: compParts},
		})
		cancel()
		if err != nil {
			return err
		}

		_, err = putObjectWithData(10, &s3.PutObjectInput{
			Bucket:                    &bucket,
			Key:                       &lockedObj,
			ChecksumAlgorithm:         types.ChecksumAlgorithmCrc32,
			ObjectLockMode:            types.ObjectLockModeGovernance,
			ObjectLockRetainUntilDate: &expires,
			ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
		}, s3client)
		if err != nil {
			return err
		}

		overrideExpires := expires.Add(time.Hour)
		err = notModifiedHeaders(s3client, bucket, head, []notModifiedHeadersCase{
			{key: obj},
			{key: obj, cacheControl: getPtr("no-cache"), expires: &overrideExpires},
			{key: mpObj, partNumber: getPtr(int32(1))},
			{key: lockedObj},
		})
		if err != nil {
			return err
		}
		return cleanupLockedObjects(s3client, bucket, []objToDelete{{key: lockedObj, removeLegalHold: true}})
	}, withLock())
}

func checkIAMApiErr(err error, expected iamerr.APIError) error {
	if err == nil {
		return fmt.Errorf("expected IAM API error, instead got nil")
	}

	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return fmt.Errorf("expected IAM API error, instead got: %w", err)
	}

	expectedErr, ok := expected.(iamerr.Error)
	if !ok {
		return fmt.Errorf("expected concrete IAM error, got %T", expected)
	}
	if apiErr.ErrorCode() != expectedErr.Code {
		return fmt.Errorf("expected IAM error code to be %q, instead got %q", expectedErr.Code, apiErr.ErrorCode())
	}
	if apiErr.ErrorMessage() != expectedErr.Message {
		return fmt.Errorf("expected IAM error message to be %q, instead got %q", expectedErr.Message, apiErr.ErrorMessage())
	}

	var responseErr *awshttp.ResponseError
	if !errors.As(err, &responseErr) {
		return fmt.Errorf("expected IAM HTTP response error, instead got: %w", err)
	}
	if responseErr.HTTPStatusCode() != expected.StatusCode() {
		return fmt.Errorf("expected IAM response status code to be %v, instead got %v", expected.StatusCode(), responseErr.HTTPStatusCode())
	}
	if responseErr.ServiceRequestID() == "" {
		return fmt.Errorf("expected IAM error response request id")
	}

	return nil
}

type trustPolicyGrammarCase struct {
	name    string
	doc     string
	wantErr iamerr.APIError // nil means the document must be accepted
}

// trustPolicyGrammarCases covers the role trust-policy grammar
var trustPolicyGrammarCases = []trustPolicyGrammarCase{
	{"valid AWS principal", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"sts:AssumeRole"}]}`, nil},
	{"every action a trust policy may name", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":["sts:AssumeRole","sts:AssumeRoleWithSAML","sts:AssumeRoleWithWebIdentity","sts:TagSession","sts:SetSourceIdentity","sts:SetContext"]}]}`, nil},
	{"valid without version", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`, nil},
	{"valid Service principal", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, nil},
	{"valid multiple principal type keys together", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*","Service":"sts.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, nil},
	{"valid Federated non-cognito provider (looks suspicious, is valid)", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"bogus.example.com"},"Action":"sts:AssumeRole"}]}`, nil},
	{"valid non-AssumeRole sts action", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:TagSession"}]}`, nil},
	{"valid NotAction with sts prefix", `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"*"},"NotAction":"sts:AssumeRole"}]}`, nil},
	{"valid action array all sts prefixed", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":["sts:AssumeRole","sts:TagSession"]}]}`, nil},
	{"valid multiple unique sids", `{"Version":"2012-10-17","Statement":[{"Sid":"A","Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"},{"Sid":"B","Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`, nil},
	{"cognito federated with condition", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"us-east-1:abc"}}}]}`, nil},
	{"unrelated condition block ignored (looks suspicious, is valid)", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"123456789012"}}}]}`, nil},

	{"invalid json syntax", `{invalid json`, iamerr.MalformedPolicyDocument("This policy contains invalid Json")},
	{"invalid version", `{"Version":"2020-01-01","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("The policy must contain a valid version string")},
	{"empty statement array", `{"Version":"2012-10-17","Statement":[]}`, iamerr.MalformedPolicyDocument("Could not parse the policy: Statement is empty!")},
	{"missing statement", `{"Version":"2012-10-17"}`, iamerr.MalformedPolicyDocument("Could not parse the policy: Statement is empty!")},

	{"invalid effect value", `{"Version":"2012-10-17","Statement":[{"Effect":"Maybe","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("Invalid effect: Maybe")},
	{"missing effect field", `{"Version":"2012-10-17","Statement":[{"Principal":{"Service":"s3.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("Missing required field Effect")},

	{"missing principal (opposite of an identity policy, which forbids it)", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("Missing required field Principal")},
	{"empty principal object", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("Missing required field Principal cannot be empty!")},
	{"principal as bare string", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("Principal must be a JSON object.")},
	{"principal as array", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":["a"],"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("Syntax error in policy.")},
	{"principal has invalid key", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"CanonicalUser":"abc"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument(`Invalid principal in policy: "CanonicalUser"`)},
	{"principal key wrong case (looks like it should work, key match is case-sensitive)", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"service":"s3.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument(`Invalid principal in policy: "service"`)},
	{"principal has unrecognized service", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"invalid.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument(`Invalid principal in policy: "SERVICE":"invalid.amazonaws.com"`)},
	{"principal has ec2 service (valid on real AWS, unsupported by this gateway)", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument(`Invalid principal in policy: "SERVICE":"ec2.amazonaws.com"`)},

	{"allow with notprincipal", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("Allow with NotPrincipal is not allowed.")},
	{"deny with notprincipal", `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","NotPrincipal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy must not contain NotPrincipal field.")},

	{"missing action and notaction", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"}}]}`, iamerr.MalformedPolicyDocument("Missing required field Action")},
	{"bare wildcard action rejected (legal in an identity policy, not here)", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"*"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy may only specify STS AssumeRole actions.")},
	{"non-sts vendor action rejected", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:GetObject"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy may only specify STS AssumeRole actions.")},
	{"non-sts notaction rejected even on deny", `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"*"},"NotAction":"s3:GetObject"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy may only specify STS AssumeRole actions.")},
	{"one non-sts action in an otherwise-valid array rejected", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":["sts:AssumeRole","s3:GetObject"]}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy may only specify STS AssumeRole actions.")},
	{"sts wildcard action rejected (looks valid, trust actions are a fixed list)", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:*"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy may only specify STS AssumeRole actions.")},
	{"sts partial wildcard action rejected", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole*"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy may only specify STS AssumeRole actions.")},
	{"sts action in another case rejected (trust actions match case-sensitively)", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:assumerole"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy may only specify STS AssumeRole actions.")},
	{"sts action that assumes nothing rejected", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:GetCallerIdentity"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy may only specify STS AssumeRole actions.")},
	{"disallowed sts notaction rejected", `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"*"},"NotAction":"sts:*"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy may only specify STS AssumeRole actions.")},

	{"resource forbidden", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Resource":"*"}]}`, iamerr.MalformedPolicyDocument("Has prohibited field Resource")},
	{"notresource forbidden", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","NotResource":"*"}]}`, iamerr.MalformedPolicyDocument("AssumeRole policy must not contain resources.")},

	{"duplicate sid across statements", `{"Version":"2012-10-17","Statement":[{"Sid":"Dup","Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"},{"Sid":"Dup","Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("The Statement Ids in the policy are not unique")},

	{"cognito federated without condition (looks valid, Cognito needs a Condition)", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, iamerr.MalformedPolicyDocument("A condition block must be present for the Cognito provider")},
}

// runTrustPolicyAWSPrincipalCases runs check over the values a trust policy's
// Principal.AWS may and may not take. Only a value that resolves to
// something is accepted: every principal, the account, or an IAM user, role
// or role session that exists. A user and a role in a path of its own are
// created for the cases to name, and removed afterwards.
func runTrustPolicyAWSPrincipalCases(client *iam.Client, check func(doc string, wantErr iamerr.APIError) error) (err error) {
	userName := newIAMUserName()
	userOut, err := createIAMUser(client, &iam.CreateUserInput{UserName: aws.String(userName)})
	if err != nil {
		return fmt.Errorf("create user: %w", err)
	}
	defer func() {
		if deleteErr := deleteIAMUser(client, userName); deleteErr != nil {
			err = errors.Join(err, fmt.Errorf("cleanup: %w", deleteErr))
		}
	}()
	userArn := aws.ToString(userOut.User.Arn)

	roleName := newIAMRoleName()
	roleOut, err := createIAMRole(client, &iam.CreateRoleInput{
		RoleName:                 aws.String(roleName),
		Path:                     aws.String("/team/"),
		AssumeRolePolicyDocument: aws.String(validTrustPolicyDocument),
	})
	if err != nil {
		return fmt.Errorf("create role: %w", err)
	}
	defer func() {
		if deleteErr := deleteIAMRole(client, roleName); deleteErr != nil {
			err = errors.Join(err, fmt.Errorf("cleanup: %w", deleteErr))
		}
	}()
	roleArn := aws.ToString(roleOut.Role.Arn)

	accepted := []struct {
		name      string
		principal any
	}{
		{"every principal", "*"},
		{"account root arn", accountArn()},
		{"bare account id", testAccountID},
		{"existing user", userArn},
		{"existing role with its path", roleArn},
		{"session of an existing role", assumedRoleArnFor(roleName, "any-session")},
		{"several that all resolve", []string{accountArn(), userArn, roleArn}},
	}
	for _, tc := range accepted {
		if err := check(trustAllowingAWS(tc.principal), nil); err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
	}

	rejected := []struct {
		name      string
		principal string
	}{
		{"user that does not exist", userArnFor("does-not-exist")},
		{"role that does not exist", roleArnFor("does-not-exist")},
		{"role without its path (looks valid, a role's arn carries its path)", roleArnFor(roleName)},
		{"session of a role that does not exist", assumedRoleArnFor("does-not-exist", "any-session")},
		{"session name with a wildcard", assumedRoleArnFor(roleName, "*")},
		{"wildcard inside an arn", userArnFor("*")},
		{"another account's root", "arn:aws:iam::123456789012:root"},
		{"another account's id", "123456789012"},
		{"group arn", "arn:aws:iam::" + testAccountID + ":group/admins"},
		{"not an arn", "foo"},
		{"empty", ""},
	}
	for _, tc := range rejected {
		if err := check(trustAllowingAWS(tc.principal), iamerr.InvalidPrincipalInPolicy("AWS", tc.principal)); err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
	}

	// One unresolvable principal among resolvable ones, and one in a Deny
	// statement, are rejected just the same.
	missing := userArnFor("does-not-exist")
	if err := check(trustAllowingAWS([]string{userArn, missing}), iamerr.InvalidPrincipalInPolicy("AWS", missing)); err != nil {
		return fmt.Errorf("one of several that does not resolve: %w", err)
	}
	denyMissing := trustDoc(
		trustStatement{Effect: "Allow", Principal: map[string]any{"AWS": "*"}, Action: actSTSAssumeRole},
		trustStatement{Effect: "Deny", Principal: map[string]any{"AWS": missing}, Action: actSTSAssumeRole},
	)
	if err := check(denyMissing, iamerr.InvalidPrincipalInPolicy("AWS", missing)); err != nil {
		return fmt.Errorf("unresolvable principal in a deny statement: %w", err)
	}
	return nil
}

func putObjects(client *s3.Client, objs []string, bucket string) ([]types.Object, error) {
	var contents []types.Object
	var size int64
	for _, key := range objs {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := client.PutObject(ctx, &s3.PutObjectInput{
			Key:    &key,
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return nil, err
		}
		k := key
		contents = append(contents, types.Object{
			Key:          &k,
			ETag:         res.ETag,
			StorageClass: types.ObjectStorageClassStandard,
			Size:         &size,
		})
	}

	sort.SliceStable(contents, func(i, j int) bool {
		return *contents[i].Key < *contents[j].Key
	})

	return contents, nil
}

// putObjectAndGetETag uploads an object and returns its ETag as the wire
// carries it, quotes included, for the conditional-write tests that have to
// name a real ETag in an If-Match header or a policy condition.
func putObjectAndGetETag(client *s3.Client, bucket, key string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()

	res, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &bucket,
		Key:    &key,
		Body:   bytes.NewReader([]byte("data")),
	})
	if err != nil {
		return "", err
	}
	return getString(res.ETag), nil
}

// withRequestHeader sets a raw header on an SDK request, for the cases no
// input field reaches — an If-Match on a bucket-level write, say. The
// middleware runs right before signing so the header is signed like any
// other.
func withRequestHeader(key, value string) func(*s3.Options) {
	return func(o *s3.Options) {
		o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
			return stack.Finalize.Insert(
				middleware.FinalizeMiddlewareFunc("SetRequestHeader",
					func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (
						out middleware.FinalizeOutput, md middleware.Metadata, err error,
					) {
						if req, ok := in.Request.(*smithyhttp.Request); ok {
							req.Header.Set(key, value)
						}
						return next.HandleFinalize(ctx, in)
					}),
				"Signing",
				middleware.Before,
			)
		})
	}
}

// withRawResponse keeps a copy of the http response an SDK request gets back,
// for checking the error fields the SDK's error types don't expose. The
// request still goes through the client, so it is sent to the configured
// endpoint in the configured addressing style.
func withRawResponse(dst **http.Response) func(*s3.Options) {
	return func(o *s3.Options) {
		o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
			// added after the operation's own middlewares, it runs right above
			// the transport and reads the body before the SDK's deserializers
			// consume it
			return stack.Deserialize.Add(
				middleware.DeserializeMiddlewareFunc("CaptureRawResponse",
					func(ctx context.Context, in middleware.DeserializeInput, next middleware.DeserializeHandler) (
						out middleware.DeserializeOutput, md middleware.Metadata, err error,
					) {
						out, md, err = next.HandleDeserialize(ctx, in)
						resp, ok := out.RawResponse.(*smithyhttp.Response)
						if !ok {
							return out, md, err
						}
						body, readErr := io.ReadAll(resp.Body)
						resp.Body.Close()
						if readErr != nil {
							return out, md, errors.Join(err, readErr)
						}
						resp.Body = io.NopCloser(bytes.NewReader(body))
						raw := *resp.Response
						raw.Body = io.NopCloser(bytes.NewReader(body))
						*dst = &raw
						return out, md, err
					}),
				middleware.After,
			)
		})
	}
}

// headObjectETag re-reads an object's current ETag, which an overwrite may
// have changed.
func headObjectETag(client *s3.Client, bucket, key string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()

	res, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
	if err != nil {
		return "", err
	}
	return getString(res.ETag), nil
}

// testCopySourcePreconditions puts a copy source object and sends a copy of it
// to path, a CopyObject or an UploadPartCopy request URI, for every
// x-amz-copy-source-if-* precondition combination. S3 never answers a copy
// with 304 NotModified: a failed precondition is a 412 PreconditionFailed
// naming the copy-source header that decided it.
func testCopySourcePreconditions(s *S3Conf, s3client *s3.Client, bucket, path string) error {
	key := "my-obj"
	obj, err := putObjectWithData(10, &s3.PutObjectInput{
		Bucket: &bucket,
		Key:    &key,
	}, s3client)
	if err != nil {
		return err
	}

	// sleep one second to get dates before and after
	// the object creation
	time.Sleep(time.Second * 1)

	before := time.Now().AddDate(0, 0, -3)
	after := time.Now()
	// a date in the future is ignored
	future := time.Now().AddDate(0, 0, 3)
	// so is a date before the Unix epoch
	epoch := time.Unix(0, 0)
	preEpoch := time.Unix(-1, 0)
	etag := obj.res.ETag
	etagTrimmed := strings.Trim(*etag, `"`)
	listLast := `"invalid_etag", ` + *etag
	listFirst := *etag + `,"invalid_etag"`
	listNoMatch := `"invalid_etag", "other_etag"`
	listStar := `"invalid_etag", *`
	weak := `W/"` + etagTrimmed + `"`

	// the object hasn't been modified since its Last-Modified date
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	head, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &bucket,
		Key:    &key,
	})
	cancel()
	if err != nil {
		return err
	}
	lastModified := *head.LastModified

	errIfMatch := s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfMatch)
	errIfNoneMatch := s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfNoneMatch)
	errIfModSince := s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfModifiedSince)
	errIfUnmodSince := s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfUnmodifiedSince)

	for i, test := range []struct {
		ifmatch           *string
		ifnonematch       *string
		ifmodifiedsince   *time.Time
		ifunmodifiedsince *time.Time
		err               s3err.S3Error
	}{
		// all the cases when preconditions are either empty, true or false
		{getPtr("invalid_etag"), getPtr("invalid_etag"), &before, &before, errIfMatch},
		{getPtr("invalid_etag"), getPtr("invalid_etag"), &before, &after, errIfMatch},
		{getPtr("invalid_etag"), getPtr("invalid_etag"), &before, nil, errIfMatch},
		{getPtr("invalid_etag"), getPtr("invalid_etag"), &after, &before, errIfMatch},
		{getPtr("invalid_etag"), getPtr("invalid_etag"), &after, &after, errIfMatch},
		{getPtr("invalid_etag"), getPtr("invalid_etag"), &after, nil, errIfMatch},
		{getPtr("invalid_etag"), getPtr("invalid_etag"), nil, &before, errIfMatch},
		{getPtr("invalid_etag"), getPtr("invalid_etag"), nil, &after, errIfMatch},
		{getPtr("invalid_etag"), getPtr("invalid_etag"), nil, nil, errIfMatch},

		{getPtr("invalid_etag"), etag, &before, &before, errIfMatch},
		{getPtr("invalid_etag"), etag, &before, &after, errIfMatch},
		{getPtr("invalid_etag"), etag, &before, nil, errIfMatch},
		{getPtr("invalid_etag"), etag, &after, &before, errIfMatch},
		{getPtr("invalid_etag"), etag, &after, &after, errIfMatch},
		{getPtr("invalid_etag"), etag, &after, nil, errIfMatch},
		{getPtr("invalid_etag"), etag, nil, &before, errIfMatch},
		{getPtr("invalid_etag"), etag, nil, &after, errIfMatch},
		{getPtr("invalid_etag"), etag, nil, nil, errIfMatch},

		{getPtr("invalid_etag"), nil, &before, &before, errIfMatch},
		{getPtr("invalid_etag"), nil, &before, &after, errIfMatch},
		{getPtr("invalid_etag"), nil, &before, nil, errIfMatch},
		{getPtr("invalid_etag"), nil, &after, &before, errIfMatch},
		{getPtr("invalid_etag"), nil, &after, &after, errIfMatch},
		{getPtr("invalid_etag"), nil, &after, nil, errIfMatch},
		{getPtr("invalid_etag"), nil, nil, &before, errIfMatch},
		{getPtr("invalid_etag"), nil, nil, &after, errIfMatch},
		{getPtr("invalid_etag"), nil, nil, nil, errIfMatch},

		{etag, getPtr("invalid_etag"), &before, &before, nil},
		{etag, getPtr("invalid_etag"), &before, &after, nil},
		{etag, getPtr("invalid_etag"), &before, nil, nil},
		{etag, getPtr("invalid_etag"), &after, &before, nil},
		{etag, getPtr("invalid_etag"), &after, &after, nil},
		{etag, getPtr("invalid_etag"), &after, nil, nil},
		{etag, getPtr("invalid_etag"), nil, &before, nil},
		{etag, getPtr("invalid_etag"), nil, &after, nil},
		{etag, getPtr("invalid_etag"), nil, nil, nil},

		{etag, etag, &before, &before, errIfNoneMatch},
		{etag, etag, &before, &after, errIfNoneMatch},
		{etag, etag, &before, nil, errIfNoneMatch},
		{etag, etag, &after, &before, errIfNoneMatch},
		{etag, etag, &after, &after, errIfNoneMatch},
		{etag, etag, &after, nil, errIfNoneMatch},
		{etag, etag, nil, &before, errIfNoneMatch},
		{etag, etag, nil, &after, errIfNoneMatch},
		{etag, etag, nil, nil, errIfNoneMatch},

		{etag, nil, &before, &before, nil},
		{etag, nil, &before, &after, nil},
		{etag, nil, &before, nil, nil},
		{etag, nil, &after, &before, errIfModSince},
		{etag, nil, &after, &after, errIfModSince},
		{etag, nil, &after, nil, errIfModSince},
		{etag, nil, nil, &before, nil},
		{etag, nil, nil, &after, nil},
		{etag, nil, nil, nil, nil},

		{nil, getPtr("invalid_etag"), &before, &before, errIfUnmodSince},
		{nil, getPtr("invalid_etag"), &before, &after, nil},
		{nil, getPtr("invalid_etag"), &before, nil, nil},
		{nil, getPtr("invalid_etag"), &after, &before, errIfUnmodSince},
		{nil, getPtr("invalid_etag"), &after, &after, nil},
		{nil, getPtr("invalid_etag"), &after, nil, nil},
		{nil, getPtr("invalid_etag"), nil, &before, errIfUnmodSince},
		{nil, getPtr("invalid_etag"), nil, &after, nil},
		{nil, getPtr("invalid_etag"), nil, nil, nil},

		{nil, etag, &before, &before, errIfUnmodSince},
		{nil, etag, &before, &after, errIfNoneMatch},
		{nil, etag, &before, nil, errIfNoneMatch},
		{nil, etag, &after, &before, errIfUnmodSince},
		{nil, etag, &after, &after, errIfNoneMatch},
		{nil, etag, &after, nil, errIfNoneMatch},
		{nil, etag, nil, &before, errIfUnmodSince},
		{nil, etag, nil, &after, errIfNoneMatch},
		{nil, etag, nil, nil, errIfNoneMatch},

		{nil, nil, &before, &before, errIfUnmodSince},
		{nil, nil, &before, &after, nil},
		{nil, nil, &before, nil, nil},
		{nil, nil, &after, &before, errIfUnmodSince},
		{nil, nil, &after, &after, errIfModSince},
		{nil, nil, &after, nil, errIfModSince},
		{nil, nil, nil, &before, errIfUnmodSince},
		{nil, nil, nil, &after, nil},
		{nil, nil, nil, nil, nil},

		// if-match, if-non-match without quotes
		{&etagTrimmed, getPtr("invalid_etag"), &before, &before, nil},
		{&etagTrimmed, getPtr("invalid_etag"), &before, &after, nil},
		{&etagTrimmed, getPtr("invalid_etag"), &before, nil, nil},
		{&etagTrimmed, getPtr("invalid_etag"), &after, &before, nil},
		{&etagTrimmed, getPtr("invalid_etag"), &after, &after, nil},
		{&etagTrimmed, getPtr("invalid_etag"), &after, nil, nil},
		{&etagTrimmed, getPtr("invalid_etag"), nil, &before, nil},
		{&etagTrimmed, getPtr("invalid_etag"), nil, &after, nil},
		{&etagTrimmed, getPtr("invalid_etag"), nil, nil, nil},

		{&etagTrimmed, &etagTrimmed, &before, &before, errIfNoneMatch},
		{&etagTrimmed, &etagTrimmed, &before, &after, errIfNoneMatch},
		{&etagTrimmed, &etagTrimmed, &before, nil, errIfNoneMatch},
		{&etagTrimmed, &etagTrimmed, &after, &before, errIfNoneMatch},
		{&etagTrimmed, &etagTrimmed, &after, &after, errIfNoneMatch},
		{&etagTrimmed, &etagTrimmed, &after, nil, errIfNoneMatch},
		{&etagTrimmed, &etagTrimmed, nil, &before, errIfNoneMatch},
		{&etagTrimmed, &etagTrimmed, nil, &after, errIfNoneMatch},
		{&etagTrimmed, &etagTrimmed, nil, nil, errIfNoneMatch},

		{&etagTrimmed, nil, &before, &before, nil},
		{&etagTrimmed, nil, &before, &after, nil},
		{&etagTrimmed, nil, &before, nil, nil},
		{&etagTrimmed, nil, &after, &before, errIfModSince},
		{&etagTrimmed, nil, &after, &after, errIfModSince},
		{&etagTrimmed, nil, &after, nil, errIfModSince},
		{&etagTrimmed, nil, nil, &before, nil},
		{&etagTrimmed, nil, nil, &after, nil},
		{&etagTrimmed, nil, nil, nil, nil},

		{nil, &etagTrimmed, &before, &before, errIfUnmodSince},
		{nil, &etagTrimmed, &before, &after, errIfNoneMatch},
		{nil, &etagTrimmed, &before, nil, errIfNoneMatch},
		{nil, &etagTrimmed, &after, &before, errIfUnmodSince},
		{nil, &etagTrimmed, &after, &after, errIfNoneMatch},
		{nil, &etagTrimmed, &after, nil, errIfNoneMatch},
		{nil, &etagTrimmed, nil, &before, errIfUnmodSince},
		{nil, &etagTrimmed, nil, &after, errIfNoneMatch},
		{nil, &etagTrimmed, nil, nil, errIfNoneMatch},

		// if-match and if-none-match with asterisk
		{getPtr("*"), nil, nil, nil, nil},
		{getPtr("*"), nil, &after, nil, errIfModSince},
		{getPtr("*"), getPtr("invalid_etag"), nil, nil, nil},
		{getPtr("*"), etag, nil, nil, errIfNoneMatch},
		{getPtr("*"), getPtr("*"), nil, nil, errIfNoneMatch},
		{getPtr("*"), getPtr("*"), nil, &before, errIfNoneMatch},
		{nil, getPtr("*"), nil, nil, errIfNoneMatch},
		{nil, getPtr("*"), &before, nil, errIfNoneMatch},
		{nil, getPtr("*"), nil, &after, errIfNoneMatch},
		{nil, getPtr("*"), nil, &before, errIfUnmodSince},
		{getPtr("invalid_etag"), getPtr("*"), nil, nil, errIfMatch},

		// lists of ETags and weak validators
		{&listLast, nil, nil, nil, nil},
		{&listFirst, nil, nil, nil, nil},
		{&listNoMatch, nil, nil, nil, errIfMatch},
		{&listStar, nil, nil, nil, nil},
		{&weak, nil, nil, nil, nil},
		{nil, &listLast, nil, nil, errIfNoneMatch},
		{nil, &listFirst, nil, nil, errIfNoneMatch},
		{nil, &listNoMatch, nil, nil, nil},
		{nil, &listStar, nil, nil, errIfNoneMatch},
		{nil, &weak, nil, nil, errIfNoneMatch},
		{&listLast, getPtr("invalid_etag"), nil, nil, nil},
		{getPtr("invalid_etag"), &listLast, nil, nil, errIfMatch},
		{etag, &listLast, nil, nil, errIfNoneMatch},
		{&listLast, etag, nil, nil, errIfNoneMatch},
		{&listNoMatch, etag, nil, nil, errIfMatch},

		// dates equal to Last-Modified
		{nil, nil, nil, &lastModified, nil},
		{nil, nil, &lastModified, nil, errIfModSince},

		// a future if-modified-since is ignored
		{nil, nil, &future, nil, nil},
		{etag, nil, &future, nil, nil},
		{nil, etag, &future, nil, errIfNoneMatch},

		// an if-unmodified-since before the Unix epoch is ignored
		{nil, nil, nil, &preEpoch, nil},
		{nil, nil, nil, &epoch, errIfUnmodSince},
	} {
		headers := map[string]string{
			"X-Amz-Copy-Source": fmt.Sprintf("%s/%s", bucket, key),
		}
		if test.ifmatch != nil {
			headers["X-Amz-Copy-Source-If-Match"] = *test.ifmatch
		}
		if test.ifnonematch != nil {
			headers["X-Amz-Copy-Source-If-None-Match"] = *test.ifnonematch
		}
		if test.ifmodifiedsince != nil {
			headers["X-Amz-Copy-Source-If-Modified-Since"] = test.ifmodifiedsince.UTC().Format(http.TimeFormat)
		}
		if test.ifunmodifiedsince != nil {
			headers["X-Amz-Copy-Source-If-Unmodified-Since"] = test.ifunmodifiedsince.UTC().Format(http.TimeFormat)
		}

		req, err := createSignedReq(http.MethodPut, s.endpoint, path, s.awsID, s.awsSecret,
			"s3", s.awsRegion, "", nil, time.Now(), headers)
		if err != nil {
			return fmt.Errorf("test case %d: %w", i, err)
		}
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("test case %d: %w", i, err)
		}

		if test.err != nil {
			if err := checkHTTPResponseApiErr(resp, test.err); err != nil {
				return fmt.Errorf("test case %d failed: %w", i, err)
			}
			continue
		}

		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("test case %d: %w", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("test case %d failed: expected the copy to succeed, instead got %v: %s",
				i, resp.StatusCode, body)
		}
	}

	// the SDK sends a single header line, so sign raw requests repeating the
	// header, one ETag per line
	srcPath := fmt.Sprintf("%s/%s", bucket, key)
	for i, test := range []struct {
		header string
		status int
		err    s3err.S3Error
	}{
		{"X-Amz-Copy-Source-If-Match", http.StatusOK, nil},
		{"X-Amz-Copy-Source-If-None-Match", http.StatusPreconditionFailed, errIfNoneMatch},
	} {
		header := http.Header{}
		header.Set("X-Amz-Copy-Source", srcPath)
		header.Add(test.header, `"invalid_etag"`)
		header.Add(test.header, *etag)

		req, err := createSignedReqWithHeader(http.MethodPut, s.endpoint, path, s.awsID, s.awsSecret,
			"s3", s.awsRegion, "", nil, time.Now(), header)
		if err != nil {
			return fmt.Errorf("repeated header lines test case %d: %w", i, err)
		}
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("repeated header lines test case %d: %w", i, err)
		}

		if test.err != nil {
			if err := checkHTTPResponseApiErr(resp, test.err); err != nil {
				return fmt.Errorf("repeated header lines test case %d failed: %w", i, err)
			}
			continue
		}

		resp.Body.Close()
		if resp.StatusCode != test.status {
			return fmt.Errorf("repeated header lines test case %d failed: expected status %d, instead got %d",
				i, test.status, resp.StatusCode)
		}
	}

	return nil
}

func listObjects(client *s3.Client, bucket, prefix, delimiter string, maxKeys int32) ([]types.Object, []types.CommonPrefix, error) {
	var contents []types.Object
	var commonPrefixes []types.CommonPrefix

	var continuationToken *string

	for {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            &bucket,
			ContinuationToken: continuationToken,
			Prefix:            &prefix,
			Delimiter:         &delimiter,
			MaxKeys:           &maxKeys,
		})
		cancel()
		if err != nil {
			return nil, nil, err
		}
		contents = append(contents, res.Contents...)
		commonPrefixes = append(commonPrefixes, res.CommonPrefixes...)
		continuationToken = res.NextContinuationToken

		if !*res.IsTruncated {
			break
		}
	}

	return contents, commonPrefixes, nil
}

func constructObjectLocation(endpoint, bucket, object string, hostStyle bool) string {
	// Normalize endpoint (no trailing slash)
	endpoint = strings.TrimRight(endpoint, "/")

	if !hostStyle {
		// Path-style: http://endpoint/bucket/object
		return fmt.Sprintf("%s/%s/%s", endpoint, bucket, object)
	}

	// Host-style: http://bucket.endpoint/object
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		// Fallback for raw host:port endpoints (e.g. "127.0.0.1:7070")
		return fmt.Sprintf("http://%s.%s/%s", bucket, endpoint, object)
	}

	host := u.Host
	u.Host = fmt.Sprintf("%s.%s", bucket, host)

	return fmt.Sprintf("%s/%s", u.String(), object)
}

func hasObjNames(objs []types.Object, names []string) bool {
	if len(objs) != len(names) {
		return false
	}

	for _, obj := range objs {
		if slices.Contains(names, *obj.Key) {
			continue
		}
		return false
	}

	return true
}

func hasPrefixName(prefixes []types.CommonPrefix, names []string) bool {
	if len(prefixes) != len(names) {
		return false
	}

	for _, prefix := range prefixes {
		if slices.Contains(names, *prefix.Prefix) {
			continue
		}
		return false
	}

	return true
}

type putObjectCfg struct {
	checksumAlgorithm types.ChecksumAlgorithm
}

type putObjectOpt func(*putObjectCfg)

func withPutObjectChecksumAlgo(algo types.ChecksumAlgorithm) putObjectOpt {
	return func(poc *putObjectCfg) { poc.checksumAlgorithm = algo }
}

type putObjectOutput struct {
	csum [32]byte
	data []byte
	res  *s3.PutObjectOutput
}

func putObjectWithData(lgth int64, input *s3.PutObjectInput, client *s3.Client, opts ...putObjectOpt) (*putObjectOutput, error) {
	cfg := &putObjectCfg{}
	for _, opt := range opts {
		opt(cfg)
	}

	var csum [32]byte
	var data []byte
	if input.Body == nil {
		if lgth != 0 {
			data = make([]byte, lgth)
			rand.Read(data)
			input.Body = bytes.NewReader(data)
		}

		// an empty body has a checksum too
		if cfg.checksumAlgorithm != "" {
			hasher, err := NewHasher(cfg.checksumAlgorithm)
			if err != nil {
				return nil, err
			}

			hasher.Write(data)
			sum := base64.StdEncoding.EncodeToString(hasher.Sum(nil))
			setPutObjectChecksum(input, cfg.checksumAlgorithm, &sum)
		}
		csum = sha256.Sum256(data)
	}

	ctx, cancel := context.WithTimeout(context.Background(), longTimeout)
	res, err := client.PutObject(ctx, input, func(o *s3.Options) {
		// if input.Body is not nil, aws sdk hardcodes Content-Type: application/octet-stream
		// this adds a new middleware in the stack to remove the Content-Type header, if
		// it isn't explicitly provided as 'PutObject' input. Place the middleware
		// right before "Signing" middleware to avoid incorrect request signature calculation
		if input.ContentType == nil {
			o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
				return stack.Finalize.Insert(
					middleware.FinalizeMiddlewareFunc("UnsetContentType",
						func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (
							out middleware.FinalizeOutput, md middleware.Metadata, err error,
						) {
							if req, ok := in.Request.(*smithyhttp.Request); ok {
								req.Header.Del("Content-Type")
							}
							return next.HandleFinalize(ctx, in)
						}),
					"Signing",
					middleware.Before,
				)
			})
		}
	})
	cancel()
	if err != nil {
		return nil, err
	}

	return &putObjectOutput{
		csum: csum,
		data: data,
		res:  res,
	}, nil
}

type mpCfg struct {
	checksumAlgorithm types.ChecksumAlgorithm
	checksumType      types.ChecksumType
	metadata          map[string]string
}

type mpOpt func(*mpCfg)

func withChecksum(algo types.ChecksumAlgorithm) mpOpt {
	return func(mc *mpCfg) { mc.checksumAlgorithm = algo }
}
func withChecksumType(t types.ChecksumType) mpOpt {
	return func(mc *mpCfg) { mc.checksumType = t }
}
func withMetadata(m map[string]string) mpOpt {
	return func(mc *mpCfg) { mc.metadata = m }
}

func createMp(s3client *s3.Client, bucket, key string, opts ...mpOpt) (*s3.CreateMultipartUploadOutput, error) {
	cfg := new(mpCfg)
	for _, opt := range opts {
		opt(cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	out, err := s3client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:            &bucket,
		Key:               &key,
		ChecksumAlgorithm: cfg.checksumAlgorithm,
		ChecksumType:      cfg.checksumType,
		Metadata:          cfg.metadata,
	})
	cancel()
	return out, err
}

func isSameData(a, b []byte) bool {
	return bytes.Equal(a, b)
}

func compareMultipartUploads(list1, list2 []types.MultipartUpload) bool {
	if len(list1) != len(list2) {
		return false
	}
	for i, item := range list1 {
		if *item.Key != *list2[i].Key {
			return false
		}
		if *item.UploadId != *list2[i].UploadId {
			return false
		}
		if item.StorageClass != list2[i].StorageClass {
			return false
		}
		if item.ChecksumAlgorithm != list2[i].ChecksumAlgorithm {
			return false
		}
		if item.ChecksumType != list2[i].ChecksumType {
			return false
		}
	}

	return true
}

func compareParts(parts1, parts2 []types.Part) bool {
	if len(parts1) != len(parts2) {
		fmt.Printf("list length are not equal: %v != %v\n", len(parts1), len(parts2))
		return false
	}

	for i, prt := range parts1 {
		if *prt.PartNumber != *parts2[i].PartNumber {
			fmt.Printf("partNumbers are not equal, %v != %v\n", *prt.PartNumber, *parts2[i].PartNumber)
			return false
		}
		if *prt.ETag != *parts2[i].ETag {
			fmt.Printf("etags are not equal, %v != %v\n", *prt.ETag, *parts2[i].ETag)
			return false
		}
		if *prt.Size != *parts2[i].Size {
			fmt.Printf("sizes are not equal, %v != %v\n", *prt.Size, *parts2[i].Size)
			return false
		}
		if prt.ChecksumCRC32 != nil {
			if *prt.ChecksumCRC32 != getString(parts2[i].ChecksumCRC32) {
				fmt.Printf("crc32 checksums are not equal, %v != %v\n", *prt.ChecksumCRC32, getString(parts2[i].ChecksumCRC32))
				return false
			}
		}
		if prt.ChecksumCRC32C != nil {
			if *prt.ChecksumCRC32C != getString(parts2[i].ChecksumCRC32C) {
				fmt.Printf("crc32c checksums are not equal, %v != %v\n", *prt.ChecksumCRC32C, getString(parts2[i].ChecksumCRC32C))
				return false
			}
		}
		if prt.ChecksumSHA1 != nil {
			if *prt.ChecksumSHA1 != getString(parts2[i].ChecksumSHA1) {
				fmt.Printf("sha1 checksums are not equal, %v != %v\n", *prt.ChecksumSHA1, getString(parts2[i].ChecksumSHA1))
				return false
			}
		}
		if prt.ChecksumSHA256 != nil {
			if *prt.ChecksumSHA256 != getString(parts2[i].ChecksumSHA256) {
				fmt.Printf("sha256 checksums are not equal, %v != %v\n", *prt.ChecksumSHA256, getString(parts2[i].ChecksumSHA256))
				return false
			}
		}
		if prt.ChecksumCRC64NVME != nil {
			if *prt.ChecksumCRC64NVME != getString(parts2[i].ChecksumCRC64NVME) {
				fmt.Printf("crc64nvme checksums are not equal, %v != %v\n", *prt.ChecksumCRC64NVME, getString(parts2[i].ChecksumCRC64NVME))
				return false
			}
		}
		if prt.ChecksumSHA512 != nil {
			if *prt.ChecksumSHA512 != getString(parts2[i].ChecksumSHA512) {
				fmt.Printf("sha512 checksums are not equal, %v != %v\n", *prt.ChecksumSHA512, getString(parts2[i].ChecksumSHA512))
				return false
			}
		}
		if prt.ChecksumMD5 != nil {
			if *prt.ChecksumMD5 != getString(parts2[i].ChecksumMD5) {
				fmt.Printf("md5 checksums are not equal, %v != %v\n", *prt.ChecksumMD5, getString(parts2[i].ChecksumMD5))
				return false
			}
		}
		if prt.ChecksumXXHASH64 != nil {
			if *prt.ChecksumXXHASH64 != getString(parts2[i].ChecksumXXHASH64) {
				fmt.Printf("xxhash64 checksums are not equal, %v != %v\n", *prt.ChecksumXXHASH64, getString(parts2[i].ChecksumXXHASH64))
				return false
			}
		}
		if prt.ChecksumXXHASH3 != nil {
			if *prt.ChecksumXXHASH3 != getString(parts2[i].ChecksumXXHASH3) {
				fmt.Printf("xxhash3 checksums are not equal, %v != %v\n", *prt.ChecksumXXHASH3, getString(parts2[i].ChecksumXXHASH3))
				return false
			}
		}
		if prt.ChecksumXXHASH128 != nil {
			if *prt.ChecksumXXHASH128 != getString(parts2[i].ChecksumXXHASH128) {
				fmt.Printf("xxhash128 checksums are not equal, %v != %v\n", *prt.ChecksumXXHASH128, getString(parts2[i].ChecksumXXHASH128))
				return false
			}
		}
	}
	return true
}

func areTagsSame(tags1, tags2 []types.Tag) bool {
	if len(tags1) != len(tags2) {
		return false
	}

	for _, tag := range tags1 {
		if !containsTag(tag, tags2) {
			return false
		}
	}
	return true
}

func containsTag(tag types.Tag, list []types.Tag) bool {
	for _, item := range list {
		if *item.Key == *tag.Key && *item.Value == *tag.Value {
			return true
		}
	}
	return false
}

// allUsersGroupURI names the AllUsers group in a grant
const allUsersGroupURI = "http://acs.amazonaws.com/groups/global/AllUsers"

// compareGrants reports whether two grant lists are equal, grantees named by
// ID or by URI alike
func compareGrants(grts1, grts2 []types.Grant) bool {
	if len(grts1) != len(grts2) {
		return false
	}

	for i, grt := range grts1 {
		if grt.Permission != grts2[i].Permission {
			return false
		}
		if getString(grt.Grantee.ID) != getString(grts2[i].Grantee.ID) {
			return false
		}
		if getString(grt.Grantee.URI) != getString(grts2[i].Grantee.URI) {
			return false
		}
		if grt.Grantee.Type != grts2[i].Grantee.Type {
			return false
		}
	}
	return true
}

func execCommand(args ...string) ([]byte, error) {
	cmd := exec.Command("./versitygw", args...)

	return cmd.CombinedOutput()
}

func getString(str *string) string {
	if str == nil {
		return ""
	}
	return *str
}

func getPtr[T any](str T) *T {
	return &str
}

// getNonEmptyPtr returns nil for an empty string, rather than a pointer to
// the empty string.
func getNonEmptyPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func checksumHeaderName(algo types.ChecksumAlgorithm) string {
	return fmt.Sprintf("x-amz-checksum-%s", strings.ToLower(string(algo)))
}

type checksumFields struct {
	CRC32     **string
	CRC32C    **string
	SHA1      **string
	SHA256    **string
	CRC64NVME **string
	SHA512    **string
	MD5       **string
	XXHASH64  **string
	XXHASH3   **string
	XXHASH128 **string
}

func selectChecksum(algo types.ChecksumAlgorithm, fields checksumFields) **string {
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		return fields.CRC32
	case types.ChecksumAlgorithmCrc32c:
		return fields.CRC32C
	case types.ChecksumAlgorithmSha1:
		return fields.SHA1
	case types.ChecksumAlgorithmSha256:
		return fields.SHA256
	case types.ChecksumAlgorithmCrc64nvme:
		return fields.CRC64NVME
	case types.ChecksumAlgorithmSha512:
		return fields.SHA512
	case types.ChecksumAlgorithmMd5:
		return fields.MD5
	case types.ChecksumAlgorithmXxhash64:
		return fields.XXHASH64
	case types.ChecksumAlgorithmXxhash3:
		return fields.XXHASH3
	case types.ChecksumAlgorithmXxhash128:
		return fields.XXHASH128
	default:
		return nil
	}
}

func getChecksum(algo types.ChecksumAlgorithm, fields checksumFields) *string {
	if checksum := selectChecksum(algo, fields); checksum != nil {
		return *checksum
	}
	return nil
}

func setChecksum(algo types.ChecksumAlgorithm, fields checksumFields, checksum *string) {
	if selected := selectChecksum(algo, fields); selected != nil {
		*selected = checksum
	}
}

func getPartChecksum(part types.Part, algo types.ChecksumAlgorithm) *string {
	return getChecksum(algo, checksumFields{
		CRC32:     &part.ChecksumCRC32,
		CRC32C:    &part.ChecksumCRC32C,
		SHA1:      &part.ChecksumSHA1,
		SHA256:    &part.ChecksumSHA256,
		CRC64NVME: &part.ChecksumCRC64NVME,
		SHA512:    &part.ChecksumSHA512,
		MD5:       &part.ChecksumMD5,
		XXHASH64:  &part.ChecksumXXHASH64,
		XXHASH3:   &part.ChecksumXXHASH3,
		XXHASH128: &part.ChecksumXXHASH128,
	})
}

func setPartChecksum(part *types.Part, algo types.ChecksumAlgorithm, checksum *string) {
	setChecksum(algo, checksumFields{
		CRC32:     &part.ChecksumCRC32,
		CRC32C:    &part.ChecksumCRC32C,
		SHA1:      &part.ChecksumSHA1,
		SHA256:    &part.ChecksumSHA256,
		CRC64NVME: &part.ChecksumCRC64NVME,
		SHA512:    &part.ChecksumSHA512,
		MD5:       &part.ChecksumMD5,
		XXHASH64:  &part.ChecksumXXHASH64,
		XXHASH3:   &part.ChecksumXXHASH3,
		XXHASH128: &part.ChecksumXXHASH128,
	}, checksum)
}

func getCompletedPartChecksum(part types.CompletedPart, algo types.ChecksumAlgorithm) *string {
	return getChecksum(algo, checksumFields{
		CRC32:     &part.ChecksumCRC32,
		CRC32C:    &part.ChecksumCRC32C,
		SHA1:      &part.ChecksumSHA1,
		SHA256:    &part.ChecksumSHA256,
		CRC64NVME: &part.ChecksumCRC64NVME,
		SHA512:    &part.ChecksumSHA512,
		MD5:       &part.ChecksumMD5,
		XXHASH64:  &part.ChecksumXXHASH64,
		XXHASH3:   &part.ChecksumXXHASH3,
		XXHASH128: &part.ChecksumXXHASH128,
	})
}

func completedPartFromPart(part types.Part) types.CompletedPart {
	return types.CompletedPart{
		ETag:              part.ETag,
		PartNumber:        part.PartNumber,
		ChecksumCRC32:     part.ChecksumCRC32,
		ChecksumCRC32C:    part.ChecksumCRC32C,
		ChecksumSHA1:      part.ChecksumSHA1,
		ChecksumSHA256:    part.ChecksumSHA256,
		ChecksumCRC64NVME: part.ChecksumCRC64NVME,
		ChecksumSHA512:    part.ChecksumSHA512,
		ChecksumMD5:       part.ChecksumMD5,
		ChecksumXXHASH64:  part.ChecksumXXHASH64,
		ChecksumXXHASH3:   part.ChecksumXXHASH3,
		ChecksumXXHASH128: part.ChecksumXXHASH128,
	}
}

func getPutObjectChecksum(out *s3.PutObjectOutput, algo types.ChecksumAlgorithm) *string {
	return getChecksum(algo, checksumFields{
		CRC32:     &out.ChecksumCRC32,
		CRC32C:    &out.ChecksumCRC32C,
		SHA1:      &out.ChecksumSHA1,
		SHA256:    &out.ChecksumSHA256,
		CRC64NVME: &out.ChecksumCRC64NVME,
		SHA512:    &out.ChecksumSHA512,
		MD5:       &out.ChecksumMD5,
		XXHASH64:  &out.ChecksumXXHASH64,
		XXHASH3:   &out.ChecksumXXHASH3,
		XXHASH128: &out.ChecksumXXHASH128,
	})
}

func setPutObjectChecksum(in *s3.PutObjectInput, algo types.ChecksumAlgorithm, checksum *string) {
	setChecksum(algo, checksumFields{
		CRC32:     &in.ChecksumCRC32,
		CRC32C:    &in.ChecksumCRC32C,
		SHA1:      &in.ChecksumSHA1,
		SHA256:    &in.ChecksumSHA256,
		CRC64NVME: &in.ChecksumCRC64NVME,
		SHA512:    &in.ChecksumSHA512,
		MD5:       &in.ChecksumMD5,
		XXHASH64:  &in.ChecksumXXHASH64,
		XXHASH3:   &in.ChecksumXXHASH3,
		XXHASH128: &in.ChecksumXXHASH128,
	}, checksum)
}

func getGetObjectChecksum(out *s3.GetObjectOutput, algo types.ChecksumAlgorithm) *string {
	return getChecksum(algo, checksumFields{
		CRC32:     &out.ChecksumCRC32,
		CRC32C:    &out.ChecksumCRC32C,
		SHA1:      &out.ChecksumSHA1,
		SHA256:    &out.ChecksumSHA256,
		CRC64NVME: &out.ChecksumCRC64NVME,
		SHA512:    &out.ChecksumSHA512,
		MD5:       &out.ChecksumMD5,
		XXHASH64:  &out.ChecksumXXHASH64,
		XXHASH3:   &out.ChecksumXXHASH3,
		XXHASH128: &out.ChecksumXXHASH128,
	})
}

func getGetPartChecksum(out *s3.GetPartOutput, algo types.ChecksumAlgorithm) *string {
	return getChecksum(algo, checksumFields{
		CRC32:     &out.ChecksumCRC32,
		CRC32C:    &out.ChecksumCRC32C,
		SHA1:      &out.ChecksumSHA1,
		SHA256:    &out.ChecksumSHA256,
		CRC64NVME: &out.ChecksumCRC64NVME,
		SHA512:    &out.ChecksumSHA512,
		MD5:       &out.ChecksumMD5,
		XXHASH64:  &out.ChecksumXXHASH64,
		XXHASH3:   &out.ChecksumXXHASH3,
		XXHASH128: &out.ChecksumXXHASH128,
	})
}

func getHeadObjectChecksum(out *s3.HeadObjectOutput, algo types.ChecksumAlgorithm) *string {
	return getChecksum(algo, checksumFields{
		CRC32:     &out.ChecksumCRC32,
		CRC32C:    &out.ChecksumCRC32C,
		SHA1:      &out.ChecksumSHA1,
		SHA256:    &out.ChecksumSHA256,
		CRC64NVME: &out.ChecksumCRC64NVME,
		SHA512:    &out.ChecksumSHA512,
		MD5:       &out.ChecksumMD5,
		XXHASH64:  &out.ChecksumXXHASH64,
		XXHASH3:   &out.ChecksumXXHASH3,
		XXHASH128: &out.ChecksumXXHASH128,
	})
}

func getObjectAttributesChecksum(out *types.Checksum, algo types.ChecksumAlgorithm) *string {
	if out == nil {
		return nil
	}
	return getChecksum(algo, checksumFields{
		CRC32:     &out.ChecksumCRC32,
		CRC32C:    &out.ChecksumCRC32C,
		SHA1:      &out.ChecksumSHA1,
		SHA256:    &out.ChecksumSHA256,
		CRC64NVME: &out.ChecksumCRC64NVME,
		SHA512:    &out.ChecksumSHA512,
		MD5:       &out.ChecksumMD5,
		XXHASH64:  &out.ChecksumXXHASH64,
		XXHASH3:   &out.ChecksumXXHASH3,
		XXHASH128: &out.ChecksumXXHASH128,
	})
}

func getUploadPartChecksum(out *s3.UploadPartOutput, algo types.ChecksumAlgorithm) *string {
	return getChecksum(algo, checksumFields{
		CRC32:     &out.ChecksumCRC32,
		CRC32C:    &out.ChecksumCRC32C,
		SHA1:      &out.ChecksumSHA1,
		SHA256:    &out.ChecksumSHA256,
		CRC64NVME: &out.ChecksumCRC64NVME,
		SHA512:    &out.ChecksumSHA512,
		MD5:       &out.ChecksumMD5,
		XXHASH64:  &out.ChecksumXXHASH64,
		XXHASH3:   &out.ChecksumXXHASH3,
		XXHASH128: &out.ChecksumXXHASH128,
	})
}

func setUploadPartChecksum(in *s3.UploadPartInput, algo types.ChecksumAlgorithm, checksum *string) {
	setChecksum(algo, checksumFields{
		CRC32:     &in.ChecksumCRC32,
		CRC32C:    &in.ChecksumCRC32C,
		SHA1:      &in.ChecksumSHA1,
		SHA256:    &in.ChecksumSHA256,
		CRC64NVME: &in.ChecksumCRC64NVME,
		SHA512:    &in.ChecksumSHA512,
		MD5:       &in.ChecksumMD5,
		XXHASH64:  &in.ChecksumXXHASH64,
		XXHASH3:   &in.ChecksumXXHASH3,
		XXHASH128: &in.ChecksumXXHASH128,
	}, checksum)
}

func getCompleteMultipartUploadChecksum(out *s3.CompleteMultipartUploadOutput, algo types.ChecksumAlgorithm) *string {
	return getChecksum(algo, checksumFields{
		CRC32:     &out.ChecksumCRC32,
		CRC32C:    &out.ChecksumCRC32C,
		SHA1:      &out.ChecksumSHA1,
		SHA256:    &out.ChecksumSHA256,
		CRC64NVME: &out.ChecksumCRC64NVME,
		SHA512:    &out.ChecksumSHA512,
		MD5:       &out.ChecksumMD5,
		XXHASH64:  &out.ChecksumXXHASH64,
		XXHASH3:   &out.ChecksumXXHASH3,
		XXHASH128: &out.ChecksumXXHASH128,
	})
}

func setCompleteMultipartUploadChecksum(in *s3.CompleteMultipartUploadInput, algo types.ChecksumAlgorithm, checksum *string) {
	setChecksum(algo, checksumFields{
		CRC32:     &in.ChecksumCRC32,
		CRC32C:    &in.ChecksumCRC32C,
		SHA1:      &in.ChecksumSHA1,
		SHA256:    &in.ChecksumSHA256,
		CRC64NVME: &in.ChecksumCRC64NVME,
		SHA512:    &in.ChecksumSHA512,
		MD5:       &in.ChecksumMD5,
		XXHASH64:  &in.ChecksumXXHASH64,
		XXHASH3:   &in.ChecksumXXHASH3,
		XXHASH128: &in.ChecksumXXHASH128,
	}, checksum)
}

func getCopyObjectChecksum(result *types.CopyObjectResult, algo types.ChecksumAlgorithm) *string {
	if result == nil {
		return nil
	}
	return getChecksum(algo, checksumFields{
		CRC32:     &result.ChecksumCRC32,
		CRC32C:    &result.ChecksumCRC32C,
		SHA1:      &result.ChecksumSHA1,
		SHA256:    &result.ChecksumSHA256,
		CRC64NVME: &result.ChecksumCRC64NVME,
		SHA512:    &result.ChecksumSHA512,
		MD5:       &result.ChecksumMD5,
		XXHASH64:  &result.ChecksumXXHASH64,
		XXHASH3:   &result.ChecksumXXHASH3,
		XXHASH128: &result.ChecksumXXHASH128,
	})
}

func getUploadPartCopyChecksum(result *types.CopyPartResult, algo types.ChecksumAlgorithm) *string {
	if result == nil {
		return nil
	}
	return getChecksum(algo, checksumFields{
		CRC32:     &result.ChecksumCRC32,
		CRC32C:    &result.ChecksumCRC32C,
		SHA1:      &result.ChecksumSHA1,
		SHA256:    &result.ChecksumSHA256,
		CRC64NVME: &result.ChecksumCRC64NVME,
		SHA512:    &result.ChecksumSHA512,
		MD5:       &result.ChecksumMD5,
		XXHASH64:  &result.ChecksumXXHASH64,
		XXHASH3:   &result.ChecksumXXHASH3,
		XXHASH128: &result.ChecksumXXHASH128,
	})
}

// mp1 needs to be the response from the server
// mp2 needs to be the expected values
// The keys from the server are always converted to lowercase
func areMapsSame(mp1, mp2 map[string]string) bool {
	if len(mp1) != len(mp2) {
		return false
	}
	for key, val := range mp2 {
		if mp1[key] != val {
			return false
		}
	}
	return true
}

// sortedBuckets returns a copy of buckets sorted by name, the order
// ListBuckets lists them in. Bucket names don't sort in the order they're
// made in: "test-bucket-1000" comes before "test-bucket-999".
func sortedBuckets(buckets []types.Bucket) []types.Bucket {
	sorted := slices.Clone(buckets)
	slices.SortFunc(sorted, func(a, b types.Bucket) int {
		return strings.Compare(*a.Name, *b.Name)
	})
	return sorted
}

func compareBuckets(list1 []types.Bucket, list2 []types.Bucket, ignore ...string) bool {
	if len(ignore) > 0 {
		ignoreSet := make(map[string]struct{}, len(ignore))
		for _, name := range ignore {
			ignoreSet[name] = struct{}{}
		}
		filtered := make([]types.Bucket, 0, len(list1))
		for _, b := range list1 {
			if _, skip := ignoreSet[*b.Name]; !skip {
				filtered = append(filtered, b)
			}
		}
		list1 = filtered
	}

	if len(list1) != len(list2) {
		return false
	}

	for i, elem := range list1 {
		if *elem.Name != *list2[i].Name {
			fmt.Printf("bucket names are not equal: %s != %s\n", *elem.Name, *list2[i].Name)
			return false
		}
		if *elem.BucketRegion != *list2[i].BucketRegion {
			fmt.Printf("bucket regions are not equal: %s != %s\n", *elem.BucketRegion, *list2[i].BucketRegion)
			return false
		}
	}

	return true
}

func compareObjects(list1, list2 []types.Object) bool {
	if len(list1) != len(list2) {
		fmt.Println("list lengths are not equal")
		return false
	}

	for i, obj := range list1 {
		if *obj.Key != *list2[i].Key {
			fmt.Printf("keys are not equal: %q != %q\n", *obj.Key, *list2[i].Key)
			return false
		}
		if *obj.ETag != *list2[i].ETag {
			fmt.Printf("etags are not equal: (%q %q)  %q != %q\n",
				*obj.Key, *list2[i].Key, *obj.ETag, *list2[i].ETag)
			return false
		}
		if *obj.Size != *list2[i].Size {
			fmt.Printf("sizes are not equal: (%q %q)  %v != %v\n",
				*obj.Key, *list2[i].Key, *obj.Size, *list2[i].Size)
			return false
		}
		if obj.StorageClass != list2[i].StorageClass {
			fmt.Printf("storage classes are not equal: (%q %q)  %v != %v\n",
				*obj.Key, *list2[i].Key, obj.StorageClass, list2[i].StorageClass)
			return false
		}
		if len(obj.ChecksumAlgorithm) != 0 {
			if obj.ChecksumAlgorithm[0] != list2[i].ChecksumAlgorithm[0] {
				fmt.Printf("checksum algorithms are not equal: (%q %q) %v != %v\n",
					*obj.Key, *list2[i].Key, obj.ChecksumAlgorithm[0], list2[i].ChecksumAlgorithm[0])
				return false
			}
		}
		if obj.ChecksumType != "" {
			if obj.ChecksumType[0] != list2[i].ChecksumType[0] {
				fmt.Printf("checksum types are not equal: (%q %q) %v != %v\n",
					*obj.Key, *list2[i].Key, obj.ChecksumType, list2[i].ChecksumType)
				return false
			}
		}
		if obj.Owner != nil {
			if *obj.Owner.ID != *list2[i].Owner.ID {
				fmt.Printf("object owner IDs not equal: (%q %q) %v != %v\n",
					*obj.Key, *list2[i].Key, *obj.Owner.ID, *list2[i].Owner.ID)
			}
		}
	}

	return true
}

func comparePrefixes(list1 []string, list2 []types.CommonPrefix) bool {
	if len(list1) != len(list2) {
		return false
	}

	for i, prefix := range list1 {
		if list2[i].Prefix == nil {
			fmt.Printf("unexpected nil prefix on index %v", i)
			return false
		}
		if *list2[i].Prefix != prefix {
			fmt.Printf("prefix mismatch on index %v: expected %s, got %v", i, prefix, *list2[i].Prefix)
			return false
		}
	}

	return true
}

func compareDelObjects(list1, list2 []types.DeletedObject) bool {
	if len(list1) != len(list2) {
		return false
	}

	for i, obj := range list1 {
		if *obj.Key != *list2[i].Key {
			return false
		}

		if obj.VersionId != nil {
			if list2[i].VersionId == nil {
				return false
			}
			if *obj.VersionId != *list2[i].VersionId {
				return false
			}
		}
		if obj.DeleteMarkerVersionId != nil {
			if list2[i].DeleteMarkerVersionId == nil {
				return false
			}
			if *obj.DeleteMarkerVersionId != *list2[i].DeleteMarkerVersionId {
				return false
			}
		}
		if obj.DeleteMarker != nil {
			if list2[i].DeleteMarker == nil {
				return false
			}
			if *obj.DeleteMarker != *list2[i].DeleteMarker {
				return false
			}
		}
	}

	return true
}

func uploadParts(client *s3.Client, size, partCount int64, bucket, key, uploadId string, opts ...mpOpt) (parts []types.Part, csum string, err error) {
	partSize := size / partCount

	var objHasher hash.Hash
	var partHasher hash.Hash

	cfg := new(mpCfg)
	for _, opt := range opts {
		opt(cfg)
	}

	switch cfg.checksumAlgorithm {
	case types.ChecksumAlgorithmCrc32:
		objHasher = crc32.NewIEEE()
	case types.ChecksumAlgorithmCrc32c:
		objHasher = crc32.New(crc32.MakeTable(crc32.Castagnoli))
	case types.ChecksumAlgorithmMd5:
		objHasher = md5.New()
	case types.ChecksumAlgorithmSha1:
		objHasher = sha1.New()
	case types.ChecksumAlgorithmSha256:
		objHasher = sha256.New()
	case types.ChecksumAlgorithmSha512:
		objHasher = sha512.New()
	case types.ChecksumAlgorithmCrc64nvme:
		objHasher = crc64.New(crc64.MakeTable(bits.Reverse64(0xad93d23594c93659)))
	case types.ChecksumAlgorithmXxhash64:
		objHasher = xxhash.New()
	case types.ChecksumAlgorithmXxhash3:
		objHasher = xxh3.New()
	case types.ChecksumAlgorithmXxhash128:
		objHasher = xxh3.New128()
	default:
		objHasher = sha256.New()
	}

	if cfg.checksumAlgorithm != "" {
		partHasher, err = NewHasher(cfg.checksumAlgorithm)
		if err != nil {
			return nil, "", err
		}
	}

	for partNumber := int64(1); partNumber <= partCount; partNumber++ {
		partStart := (partNumber - 1) * partSize
		partEnd := partStart + partSize - 1
		if partEnd > size-1 {
			partEnd = size - 1
		}

		partBuffer := make([]byte, partEnd-partStart+1)
		rand.Read(partBuffer)
		objHasher.Write(partBuffer)
		if partHasher != nil {
			partHasher.Write(partBuffer)
		}

		pn := int32(partNumber)
		input := &s3.UploadPartInput{
			Bucket:            &bucket,
			Key:               &key,
			UploadId:          &uploadId,
			Body:              bytes.NewReader(partBuffer),
			PartNumber:        &pn,
			ChecksumAlgorithm: cfg.checksumAlgorithm,
		}
		if partHasher != nil {
			partChecksum := base64.StdEncoding.EncodeToString(partHasher.Sum(nil))
			setUploadPartChecksum(input, cfg.checksumAlgorithm, &partChecksum)
			partHasher.Reset()
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := client.UploadPart(ctx, input)
		cancel()
		if err != nil {
			return parts, "", err
		}

		part := types.Part{
			ETag:       out.ETag,
			PartNumber: &pn,
			Size:       &partSize,
		}

		setPartChecksum(&part, cfg.checksumAlgorithm, getUploadPartChecksum(out, cfg.checksumAlgorithm))

		parts = append(parts, part)
	}
	sum := objHasher.Sum(nil)

	if cfg.checksumAlgorithm == "" {
		csum = hex.EncodeToString(sum[:])
	} else {
		csum = base64.StdEncoding.EncodeToString(sum[:])
	}

	return parts, csum, err
}

func createUsers(s *S3Conf, users []user) error {
	for _, usr := range users {
		out, err := execCommand(s.getAdminCommand("-a", s.awsID, "-s", s.awsSecret, "-er", s.endpoint, "create-user", "-a", usr.access, "-s", usr.secret, "-r", usr.role)...)
		if err != nil {
			return err
		}
		if strings.Contains(string(out), adminErrorPrefix) {
			return fmt.Errorf("failed to create user account: %s", out)
		}
	}
	return nil
}

func changeBucketsOwner(s *S3Conf, buckets []string, owner string) error {
	for _, bucket := range buckets {
		out, err := execCommand(s.getAdminCommand("-a", s.awsID, "-s", s.awsSecret, "-er", s.endpoint, "change-bucket-owner", "-b", bucket, "-o", owner)...)
		if err != nil {
			return err
		}
		if strings.Contains(string(out), adminErrorPrefix) {
			return fmt.Errorf("failed to change the bucket owner: %s", out)
		}
	}

	return nil
}

func listBuckets(s *S3Conf) error {
	out, err := execCommand(s.getAdminCommand("-a", s.awsID, "-s", s.awsSecret, "-er", s.endpoint, "list-buckets")...)
	if err != nil {
		return err
	}
	if strings.Contains(string(out), adminErrorPrefix) {
		return fmt.Errorf("failed to list buckets, %s", out)
	}

	return nil
}

const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// randCounter is an atomic counter used by genRandString. It is seeded once
// with time.Now().UnixNano() so that values are unique even when many goroutines
// call genRandString concurrently on systems with low-resolution clocks.
var randCounter = atomic.Uint64{}

func init() {
	randCounter.Store(uint64(time.Now().UnixNano()))
}

func genRandString(length int) string {
	source := rnd.NewSource(int64(randCounter.Add(1)))
	random := rnd.New(source)
	result := make([]byte, length)
	for i := range result {
		result[i] = charset[random.Intn(len(charset))]
	}
	return string(result)
}

// waitUntilPast returns once the clock has passed t.
func waitUntilPast(t time.Time) {
	if d := time.Until(t); d >= 0 {
		time.Sleep(d + 100*time.Millisecond)
	}
}

const (
	credAccess int = iota
	credDate
	credRegion
	credService
	credTerminator
)

func changeAuthCred(uri, newVal string, index int) (string, error) {
	urlParsed, err := url.Parse(uri)
	if err != nil {
		return "", err
	}

	queries := urlParsed.Query()
	creds := strings.Split(queries.Get("X-Amz-Credential"), "/")
	creds[index] = newVal
	queries.Set("X-Amz-Credential", strings.Join(creds, "/"))
	urlParsed.RawQuery = queries.Encode()

	return urlParsed.String(), nil
}

func genPolicyDoc(effect, principal, action, resource string) string {
	jsonTemplate := `{
		"Statement": [
			{
				"Effect":  "%s",
				"Principal": %s,
				"Action":  %s,
				"Resource":  %s
			}
		]
	}
	`

	return fmt.Sprintf(jsonTemplate, effect, principal, action, resource)
}

type policyType string

const (
	policyTypeBucket policyType = "bucket"
	policyTypeObject policyType = "object"
	policyTypeFull   policyType = "full"
)

func grantPublicBucketPolicy(client *s3.Client, bucket string, tp policyType) error {
	var doc string

	switch tp {
	case policyTypeBucket:
		doc = genPolicyDoc("Allow", `"*"`, `"s3:*"`, fmt.Sprintf(`"arn:aws:s3:::%s"`, bucket))
	case policyTypeObject:
		doc = genPolicyDoc("Allow", `"*"`, `"s3:*"`, fmt.Sprintf(`"arn:aws:s3:::%s/*"`, bucket))
	case policyTypeFull:
		template := `{
			"Statement": [
				{
					"Effect":  "Allow",
					"Principal": "*",
					"Action":  "s3:*",
					"Resource":  "arn:aws:s3:::%s"
				},
				{
					"Effect":  "Allow",
					"Principal": "*",
					"Action":  "s3:*",
					"Resource":  "arn:aws:s3:::%s/*"
				}
			]
		}
		`
		doc = fmt.Sprintf(template, bucket, bucket)
	}
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
		Bucket: &bucket,
		Policy: &doc,
	})
	cancel()
	return err
}

func getMalformedPolicyError(msg string) s3err.APIError {
	return s3err.APIError{
		Code:           "MalformedPolicy",
		Description:    msg,
		HTTPStatusCode: http.StatusBadRequest,
	}
}

func putBucketVersioningStatus(client *s3.Client, bucket string, status types.BucketVersioningStatus) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: &bucket,
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: status,
		},
	})
	cancel()

	return err
}

// checkBucketVersioningStatus verifies the bucket reports the expected
// versioning status.
func checkBucketVersioningStatus(client *s3.Client, bucket string, expected types.BucketVersioningStatus) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	res, err := client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
		Bucket: &bucket,
	})
	cancel()
	if err != nil {
		return err
	}

	if res.Status != expected {
		return fmt.Errorf("expected the bucket versioning status to be %v, instead got %v",
			expected, res.Status)
	}

	return nil
}

// checkErrStatusCode verifies the HTTP status code of a failed request.
// checkApiErr compares against the gateway's own error table, so a wrong
// status code in that table can only be caught by a hard-coded expectation.
func checkErrStatusCode(err error, expected int) error {
	var respErr *awshttp.ResponseError
	if !errors.As(err, &respErr) {
		return fmt.Errorf("expected an http response error, instead got %v", err)
	}

	if respErr.HTTPStatusCode() != expected {
		return fmt.Errorf("expected response status code to be %v, instead got %v",
			expected, respErr.HTTPStatusCode())
	}

	return nil
}

func checkWORMProtection(s *S3Conf, client *s3.Client, bucket, object string) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &bucket,
		Key:    &object,
	})
	cancel()
	if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrObjectLocked)); err != nil {
		return err
	}

	resp, err := sendPostObject(PostRequestConfig{
		bucket:      bucket,
		key:         object,
		s3Conf:      s,
		fileContent: []byte("overwrite"),
	})
	if err != nil {
		return err
	}
	if err := checkHTTPResponseApiErr(resp, s3err.GetAPIError(s3err.ErrObjectLocked)); err != nil {
		return fmt.Errorf("POST object overwrite: %w", err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: &bucket,
		Key:    &object,
	})
	cancel()
	if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrObjectLocked)); err != nil {
		return err
	}

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	out, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: &bucket,
		Delete: &types.Delete{
			Objects: []types.ObjectIdentifier{
				{
					Key: &object,
				},
			},
		},
	})
	cancel()
	if err != nil {
		return fmt.Errorf("expected DeleteObjects to succeed with a per-object denial, not fail outright: %w", err)
	}
	if len(out.Errors) != 1 {
		return fmt.Errorf("expected exactly 1 per-object error, got %+v", out.Errors)
	}
	if err := checkDeleteObjectsErr(out.Errors[0], object, s3err.GetAPIError(s3err.ErrObjectLocked)); err != nil {
		return err
	}

	return nil
}

func objStrings(objs []types.Object) []string {
	objStrs := make([]string, len(objs))
	for i, obj := range objs {
		objStrs[i] = *obj.Key
	}
	return objStrs
}

func pfxStrings(pfxs []types.CommonPrefix) []string {
	pfxStrs := make([]string, len(pfxs))
	for i, pfx := range pfxs {
		pfxStrs[i] = *pfx.Prefix
	}
	return pfxStrs
}

type versCfg struct {
	checksumAlgorithm types.ChecksumAlgorithm
}

type versOpt func(*versCfg)

func withChecksumAlgo(algo types.ChecksumAlgorithm) versOpt {
	return func(vc *versCfg) { vc.checksumAlgorithm = algo }
}

func createObjVersions(client *s3.Client, bucket, object string, count int, opts ...versOpt) ([]types.ObjectVersion, error) {
	cfg := new(versCfg)
	for _, o := range opts {
		o(cfg)
	}

	versions := []types.ObjectVersion{}
	for i := range count {
		rNumber, err := rand.Int(rand.Reader, big.NewInt(100000))
		if err != nil {
			return nil, err
		}
		dataLength := objDataLen(object, rNumber.Int64())

		r, err := putObjectWithData(dataLength, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &object,
		}, client, withPutObjectChecksumAlgo(cfg.checksumAlgorithm))
		if err != nil {
			return nil, err
		}

		isLatest := i == count-1
		version := types.ObjectVersion{
			ETag:         r.res.ETag,
			IsLatest:     &isLatest,
			Key:          &object,
			Size:         &dataLength,
			VersionId:    r.res.VersionId,
			StorageClass: types.ObjectVersionStorageClassStandard,
			ChecksumType: r.res.ChecksumType,
		}

		switch {
		case r.res.ChecksumCRC32 != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmCrc32,
			}
		case r.res.ChecksumCRC32C != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmCrc32c,
			}
		case r.res.ChecksumCRC64NVME != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmCrc64nvme,
			}
		case r.res.ChecksumSHA1 != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmSha1,
			}
		case r.res.ChecksumSHA256 != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmSha256,
			}
		case r.res.ChecksumSHA512 != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmSha512,
			}
		case r.res.ChecksumMD5 != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmMd5,
			}
		case r.res.ChecksumXXHASH64 != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmXxhash64,
			}
		case r.res.ChecksumXXHASH3 != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmXxhash3,
			}
		case r.res.ChecksumXXHASH128 != nil:
			version.ChecksumAlgorithm = []types.ChecksumAlgorithm{
				types.ChecksumAlgorithmXxhash128,
			}
		}

		versions = append(versions, version)
	}

	versions = reverseSlice(versions)

	return versions, nil
}

// putNoncurrentNullVersion puts v1 with versioning enabled, the null version
// while versioning is suspended, and v3 with versioning enabled again, which
// archives the null version. It then switches versioning back to suspended for
// the delete that follows and returns the versions expected after that delete:
// v3, then v1.
func putNoncurrentNullVersion(client *s3.Client, bucket, obj string) ([]types.ObjectVersion, error) {
	if err := putBucketVersioningStatus(client, bucket, types.BucketVersioningStatusEnabled); err != nil {
		return nil, err
	}

	v1Len := objDataLen(obj, 1000)
	v1, err := putObjectWithData(v1Len, &s3.PutObjectInput{
		Bucket: &bucket,
		Key:    &obj,
	}, client)
	if err != nil {
		return nil, err
	}

	if err := putBucketVersioningStatus(client, bucket, types.BucketVersioningStatusSuspended); err != nil {
		return nil, err
	}
	_, err = putObjectWithData(objDataLen(obj, 2000), &s3.PutObjectInput{
		Bucket: &bucket,
		Key:    &obj,
	}, client)
	if err != nil {
		return nil, err
	}

	if err := putBucketVersioningStatus(client, bucket, types.BucketVersioningStatusEnabled); err != nil {
		return nil, err
	}
	v3Len := objDataLen(obj, 3000)
	v3, err := putObjectWithData(v3Len, &s3.PutObjectInput{
		Bucket: &bucket,
		Key:    &obj,
	}, client)
	if err != nil {
		return nil, err
	}

	if err := putBucketVersioningStatus(client, bucket, types.BucketVersioningStatusSuspended); err != nil {
		return nil, err
	}

	version := func(out *putObjectOutput, size int64) types.ObjectVersion {
		return types.ObjectVersion{
			ETag:         out.res.ETag,
			IsLatest:     getBoolPtr(false),
			Key:          &obj,
			Size:         &size,
			VersionId:    out.res.VersionId,
			StorageClass: types.ObjectVersionStorageClassStandard,
		}
	}
	return []types.ObjectVersion{version(v3, v3Len), version(v1, v1Len)}, nil
}

// createDeleteMarker deletes object without a version id, making the
// resulting delete marker the current version, and returns its version id.
func createDeleteMarker(client *s3.Client, bucket, object string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	out, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: &bucket,
		Key:    &object,
	})
	cancel()
	if err != nil {
		return "", err
	}
	if out.DeleteMarker == nil || !*out.DeleteMarker {
		return "", fmt.Errorf("expected a delete marker to be created for %v", object)
	}
	if getString(out.VersionId) == "" {
		return "", fmt.Errorf("expected non empty delete marker versionId for %v", object)
	}

	return *out.VersionId, nil
}

// createDeletedVersions puts versions of obj, deletes some of them and returns
// the version ids which don't refer to any version of obj anymore.
func createDeletedVersions(s3client *s3.Client, bucket, obj, otherObj string) ([]string, error) {
	versions, err := createObjVersions(s3client, bucket, obj, 3)
	if err != nil {
		return nil, err
	}
	otherVersions, err := createObjVersions(s3client, bucket, otherObj, 1)
	if err != nil {
		return nil, err
	}

	deleteObj := func(versionId *string) (*s3.DeleteObjectOutput, error) {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		defer cancel()
		return s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket:    &bucket,
			Key:       &obj,
			VersionId: versionId,
		})
	}

	// a non-latest version and the latest one
	nonLatest, latest := versions[0].VersionId, versions[2].VersionId
	for _, versionId := range []*string{nonLatest, latest} {
		if _, err := deleteObj(versionId); err != nil {
			return nil, err
		}
	}

	// a delete marker
	markerId, err := createDeleteMarker(s3client, bucket, obj)
	if err != nil {
		return nil, err
	}
	if _, err := deleteObj(&markerId); err != nil {
		return nil, err
	}

	return []string{
		getString(nonLatest),
		getString(latest),
		markerId,
		// obj has no null version
		"null",
		// a version id of another key
		getString(otherVersions[0].VersionId),
	}, nil
}

func listAllObjVersions(s3client *s3.Client, bucket string) (*s3.ListObjectVersionsOutput, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	return s3client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
		Bucket: &bucket,
	})
}

func checkObjVersionsUnchanged(s3client *s3.Client, bucket string, before *s3.ListObjectVersionsOutput) error {
	after, err := listAllObjVersions(s3client, bucket)
	if err != nil {
		return err
	}
	if !compareVersions(before.Versions, after.Versions) {
		return fmt.Errorf("expected the object versions to be %v, instead got %v",
			before.Versions, after.Versions)
	}
	if !compareDelMarkers(before.DeleteMarkers, after.DeleteMarkers) {
		return fmt.Errorf("expected the delete markers to be %v, instead got %v",
			before.DeleteMarkers, after.DeleteMarkers)
	}
	return nil
}

// objDataLen returns the data length to upload for key: a directory
// object can't hold data
func objDataLen(key string, lgth int64) int64 {
	if strings.HasSuffix(key, "/") {
		return 0
	}
	return lgth
}

// forEachKey runs fn for each of the keys and prefixes a returned error
// with the key it failed for. Tests use it to run the same scenario for
// a regular object and a directory object.
func forEachKey(keys []string, fn func(key string) error) error {
	for _, key := range keys {
		if err := fn(key); err != nil {
			return fmt.Errorf("%v: %w", key, err)
		}
	}
	return nil
}

// ReverseSlice reverses a slice of any type
func reverseSlice[T any](s []T) []T {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
	return s
}

func compareVersions(v1, v2 []types.ObjectVersion) bool {
	if len(v1) != len(v2) {
		return false
	}

	for i, version := range v1 {
		if version.Key == nil || v2[i].Key == nil {
			return false
		}
		if *version.Key != *v2[i].Key {
			return false
		}

		if version.VersionId == nil || v2[i].VersionId == nil {
			return false
		}
		if *version.VersionId != *v2[i].VersionId {
			return false
		}

		if version.IsLatest == nil || v2[i].IsLatest == nil {
			return false
		}
		if *version.IsLatest != *v2[i].IsLatest {
			return false
		}

		if version.Size == nil || v2[i].Size == nil {
			return false
		}
		if *version.Size != *v2[i].Size {
			return false
		}

		if version.ETag == nil || v2[i].ETag == nil {
			return false
		}
		if *version.ETag != *v2[i].ETag {
			return false
		}

		if version.StorageClass != v2[i].StorageClass {
			return false
		}
		if version.ChecksumType != "" {
			if version.ChecksumType != v2[i].ChecksumType {
				return false
			}
		}
		if len(version.ChecksumAlgorithm) != 0 {
			if len(v2[i].ChecksumAlgorithm) == 0 {
				return false
			}
			if version.ChecksumAlgorithm[0] != v2[i].ChecksumAlgorithm[0] {
				return false
			}
		}
	}

	return true
}

func compareDelMarkers(d1, d2 []types.DeleteMarkerEntry) bool {
	if len(d1) != len(d2) {
		return false
	}

	for i, dEntry := range d1 {
		if dEntry.Key == nil || d2[i].Key == nil {
			return false
		}
		if *dEntry.Key != *d2[i].Key {
			return false
		}

		if dEntry.IsLatest == nil || d2[i].IsLatest == nil {
			return false
		}
		if *dEntry.IsLatest != *d2[i].IsLatest {
			return false
		}

		if dEntry.VersionId == nil || d2[i].VersionId == nil {
			return false
		}
		if *dEntry.VersionId != *d2[i].VersionId {
			return false
		}
	}

	return true
}

// checkSuspendedDeleteNullVersion checks the state after a suspended delete
// removed a noncurrent null version: v3 and v1 are the only listed versions,
// the single null delete marker is the latest version, getting versionId
// null names the delete marker (405), and MaxKeys 1 paging finishes on the
// third page.
func checkSuspendedDeleteNullVersion(client *s3.Client, bucket, obj string, versions []types.ObjectVersion) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	res, err := client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
		Bucket: &bucket,
		Prefix: &obj,
	})
	cancel()
	if err != nil {
		return err
	}

	if !compareVersions(versions, res.Versions) {
		return fmt.Errorf("expected the versions to be %v, instead got %v",
			sprintVersions(versions), sprintVersions(res.Versions))
	}
	delMarkers := []types.DeleteMarkerEntry{
		{
			IsLatest:  getBoolPtr(true),
			Key:       &obj,
			VersionId: getPtr(nullVersionId),
		},
	}
	if !compareDelMarkers(delMarkers, res.DeleteMarkers) {
		return fmt.Errorf("expected the delete markers to be %v, instead got %v",
			sprintDelMarkers(delMarkers), sprintDelMarkers(res.DeleteMarkers))
	}

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	_, err = client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:    &bucket,
		Key:       &obj,
		VersionId: getPtr(nullVersionId),
	})
	cancel()
	if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrMethodNotAllowed)); err != nil {
		return err
	}

	// With MaxKeys 1 each of the three entries takes its own page: the null
	// delete marker, then v3 and v1.
	wantPages := len(versions) + 1
	var keyMarker, versionIdMarker *string
	var versionIds, markerIds []string
	for page := 1; ; page++ {
		if page > wantPages {
			return fmt.Errorf("expected the version listing to finish within %d pages, got page %d",
				wantPages, page)
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
			Bucket:          &bucket,
			Prefix:          &obj,
			MaxKeys:         getPtr(int32(1)),
			KeyMarker:       keyMarker,
			VersionIdMarker: versionIdMarker,
		})
		cancel()
		if err != nil {
			return fmt.Errorf("page %d: %w", page, err)
		}

		for _, v := range out.Versions {
			versionIds = append(versionIds, getString(v.VersionId))
		}
		for _, dm := range out.DeleteMarkers {
			markerIds = append(markerIds, getString(dm.VersionId))
		}
		if out.IsTruncated == nil {
			return fmt.Errorf("page %d: expected IsTruncated to be set", page)
		}
		if !*out.IsTruncated {
			if page != wantPages {
				return fmt.Errorf("expected the listing to finish after %d pages, finished after %d",
					wantPages, page)
			}
			break
		}

		if out.NextKeyMarker == nil || out.NextVersionIdMarker == nil {
			return fmt.Errorf("page %d: expected the next markers to be set", page)
		}
		if keyMarker != nil && versionIdMarker != nil &&
			*out.NextKeyMarker == *keyMarker && *out.NextVersionIdMarker == *versionIdMarker {
			return fmt.Errorf("page %d: expected the next markers to advance", page)
		}
		keyMarker, versionIdMarker = out.NextKeyMarker, out.NextVersionIdMarker
	}

	if len(versionIds) != 2 || versionIds[0] != getString(versions[0].VersionId) ||
		versionIds[1] != getString(versions[1].VersionId) {
		return fmt.Errorf("expected the paged versions to be %v, instead got %v",
			sprintVersions(versions), versionIds)
	}
	if len(markerIds) != 1 || markerIds[0] != nullVersionId {
		return fmt.Errorf("expected the paged delete markers to be [%v], instead got %v",
			nullVersionId, markerIds)
	}

	return nil
}

type ObjectMetaProps struct {
	ContentLength           int64
	ContentType             string
	ContentEncoding         string
	ContentDisposition      string
	ContentLanguage         string
	CacheControl            string
	ExpiresString           string
	WebsiteRedirectLocation string
	Metadata                map[string]string
}

func checkObjectMetaProps(client *s3.Client, bucket, object string, o ObjectMetaProps) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	out, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &bucket,
		Key:    &object,
	})
	cancel()
	if err != nil {
		return err
	}

	if o.Metadata != nil {
		if !areMapsSame(out.Metadata, o.Metadata) {
			return fmt.Errorf("expected the object metadata to be %v, instead got %v", o.Metadata, out.Metadata)
		}
	}
	if out.ContentLength == nil {
		return fmt.Errorf("expected Content-Length %v, instead got nil", o.ContentLength)
	}
	if *out.ContentLength != o.ContentLength {
		return fmt.Errorf("expected Content-Length %v, instead got %v", o.ContentLength, *out.ContentLength)
	}
	if o.ContentType != "" && getString(out.ContentType) != o.ContentType {
		return fmt.Errorf("expected Content-Type %v, instead got %v", o.ContentType, getString(out.ContentType))
	}
	if o.ContentDisposition != "" && getString(out.ContentDisposition) != o.ContentDisposition {
		return fmt.Errorf("expected Content-Disposition %v, instead got %v", o.ContentDisposition, getString(out.ContentDisposition))
	}
	if o.ContentEncoding != "" && getString(out.ContentEncoding) != o.ContentEncoding {
		return fmt.Errorf("expected Content-Encoding %v, instead got %v", o.ContentEncoding, getString(out.ContentEncoding))
	}
	if o.ContentLanguage != "" && getString(out.ContentLanguage) != o.ContentLanguage {
		return fmt.Errorf("expected Content-Language %v, instead got %v", o.ContentLanguage, getString(out.ContentLanguage))
	}
	if o.CacheControl != "" && getString(out.CacheControl) != o.CacheControl {
		return fmt.Errorf("expected Cache-Control %v, instead got %v", o.CacheControl, getString(out.CacheControl))
	}
	if o.ExpiresString != "" && getString(out.ExpiresString) != o.ExpiresString {
		return fmt.Errorf("expected Expires %v, instead got %v", o.ExpiresString, getString(out.ExpiresString))
	}
	if o.WebsiteRedirectLocation != "" && getString(out.WebsiteRedirectLocation) != o.WebsiteRedirectLocation {
		return fmt.Errorf("expected WebsiteRedirectLocation %v, instead got %v", o.WebsiteRedirectLocation, getString(out.WebsiteRedirectLocation))
	}
	if out.StorageClass != types.StorageClassStandard {
		return fmt.Errorf("expected the storage class to be %v, instead got %v", types.StorageClassStandard, out.StorageClass)
	}

	return nil
}

func getBoolPtr(b bool) *bool {
	return &b
}

type PublicBucketTestCase struct {
	Action      string
	Call        func(ctx context.Context) error
	ExpectedErr error
}

// randomizeCase randomizes the provided string latters case
func randomizeCase(s string) string {
	var b strings.Builder

	for _, ch := range s {
		if rnd.Intn(2) == 0 {
			b.WriteRune(unicode.ToLower(ch))
		} else {
			b.WriteRune(unicode.ToUpper(ch))
		}
	}

	return b.String()
}

func headObject_zero_len_with_range_helper(testName, obj string, s *S3Conf) error {
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		objLength := int64(0)
		_, err := putObjectWithData(objLength, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		}, s3client)
		if err != nil {
			return err
		}

		testRange := func(rg, contentRange string, cLength int64, expectErr bool) error {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			res, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &obj,
				Range:  &rg,
			})
			cancel()
			if err == nil && expectErr {
				return fmt.Errorf("%v: expected err 'RequestedRangeNotSatisfiable' error, instead got nil", rg)
			}
			if err != nil {
				if !expectErr {
					return err
				}
				var ae smithy.APIError
				if errors.As(err, &ae) {
					if ae.ErrorCode() != "RequestedRangeNotSatisfiable" {
						return fmt.Errorf("%v: expected RequestedRangeNotSatisfiable, instead got %v", rg, ae.ErrorCode())
					}
					if ae.ErrorMessage() != "Requested Range Not Satisfiable" {
						return fmt.Errorf("%v: expected the error message to be 'Requested Range Not Satisfiable', instead got %v", rg, ae.ErrorMessage())
					}
					return nil
				}
				return fmt.Errorf("%v: invalid error got %w", rg, err)
			}

			if getString(res.AcceptRanges) != "bytes" {
				return fmt.Errorf("%v: expected accept ranges to be 'bytes', instead got %v", rg, getString(res.AcceptRanges))
			}
			if res.ContentLength == nil {
				return fmt.Errorf("%v: expected non nil content-length", rg)
			}
			if *res.ContentLength != cLength {
				return fmt.Errorf("%v: expected content-length to be %v, instead got %v", rg, cLength, *res.ContentLength)
			}
			if getString(res.ContentRange) != contentRange {
				return fmt.Errorf("%v: expected content-range to be %v, instead got %v", rg, contentRange, getString(res.ContentRange))
			}
			return nil
		}

		// Reference server expectations for a 0-byte object.
		for _, el := range []struct {
			objRange      string
			contentRange  string
			contentLength int64
			expectedErr   bool
		}{
			{"bytes=abc", "", objLength, false},
			{"bytes=a-z", "", objLength, false},
			{"bytes=,", "", objLength, false},
			{"bytes=0-0,1-2", "", objLength, false},
			{"foo=0-1", "", objLength, false},
			{"bytes=--1", "", objLength, false},
			{"bytes=0--1", "", objLength, false},
			{"bytes= -1", "", objLength, false},
			{"bytes=0 -1", "", objLength, false},
			{"bytes=-1", "", objLength, false},   // reference server returns no error, empty Content-Range
			{"bytes=00-01", "", objLength, true}, // RequestedRangeNotSatisfiable
			{"bytes=-0", "", 0, true},
			{"bytes=0-0", "", 0, true},
			{"bytes=0-", "", 0, true},
		} {
			if err := testRange(el.objRange, el.contentRange, el.contentLength, el.expectedErr); err != nil {
				return err
			}
		}
		return nil
	})
}

func getObject_zero_len_with_range_helper(testName, obj string, s *S3Conf) error {
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		objLength := int64(0)
		res, err := putObjectWithData(objLength, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		}, s3client)
		if err != nil {
			return err
		}

		testGetObjectRange := func(rng, contentRange string, cLength int64, expData []byte, expErr error) error {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: &bucket,
				Key:    &obj,
				Range:  &rng,
			})
			if err == nil && expErr != nil {
				return fmt.Errorf("%v: expected err %v, instead got nil", rng, expErr)
			}
			if err != nil {
				if expErr == nil {
					return err
				}
				parsedErr, ok := expErr.(s3err.APIError)
				if !ok {
					return fmt.Errorf("invalid error type provided, expected s3err.APIError")
				}
				return checkApiErr(err, parsedErr)
			}

			if out.ContentLength == nil {
				return fmt.Errorf("%v: expected non nil content-length", rng)
			}
			if *out.ContentLength != cLength {
				return fmt.Errorf("%v: expected content-length to be %v, instead got %v", rng, cLength, *out.ContentLength)
			}
			if getString(out.AcceptRanges) != "bytes" {
				return fmt.Errorf("%v: expected accept-ranges to be 'bytes', instead got %v", rng, getString(out.AcceptRanges))
			}
			if getString(out.ContentRange) != contentRange {
				return fmt.Errorf("%v: expected content-range to be %v, instead got %v", rng, contentRange, getString(out.ContentRange))
			}

			data, err := io.ReadAll(out.Body)
			if err != nil {
				return fmt.Errorf("%v: read object data: %w", rng, err)
			}
			out.Body.Close()
			if !isSameData(data, expData) {
				return fmt.Errorf("%v: incorrect data retrieved", rng)
			}
			return nil
		}

		for _, el := range []struct {
			rng          string
			contentRange string
			cLength      int64
			expData      []byte
			expErr       error
		}{
			{"bytes=abc", "", objLength, res.data, nil},
			{"bytes=a-z", "", objLength, res.data, nil},
			{"bytes=,", "", objLength, res.data, nil},
			{"bytes=0-0,1-2", "", objLength, res.data, nil},
			{"foo=0-1", "", objLength, res.data, nil},
			{"bytes=--1", "", objLength, res.data, nil},
			{"bytes=0--1", "", objLength, res.data, nil},
			{"bytes= -1", "", objLength, res.data, nil},
			{"bytes=0 -1", "", objLength, res.data, nil},
			{"bytes=-1", "", objLength, res.data, nil},
			// error (RequestedRangeNotSatisfiable)
			{"bytes=00-01", "", objLength, nil, s3err.GetAPIError(s3err.ErrInvalidRange)},
			{"bytes=-0", "", 0, nil, s3err.GetAPIError(s3err.ErrInvalidRange)},
			{"bytes=0-0", "", 0, nil, s3err.GetAPIError(s3err.ErrInvalidRange)},
			{"bytes=0-", "", 0, nil, s3err.GetAPIError(s3err.ErrInvalidRange)},
		} {
			if err := testGetObjectRange(el.rng, el.contentRange, el.cLength, el.expData, el.expErr); err != nil {
				return err
			}
		}
		return nil
	})
}

func getInt32(ptr *int32) int32 {
	if ptr == nil {
		return 0
	}

	return *ptr
}

func putBucketCors(client *s3.Client, input *s3.PutBucketCorsInput) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := client.PutBucketCors(ctx, input)
	cancel()
	return err
}

func compareCorsConfig(expected, got []types.CORSRule) error {
	if expected == nil && got == nil {
		return nil
	}
	if got == nil {
		return errors.New("nil CORS config")
	}

	if len(expected) != len(got) {
		return fmt.Errorf("expected CORS rules length to be %v, instead got %v", len(expected), len(got))
	}

	for i, r := range expected {
		rule := got[i]
		if !slices.Equal(r.AllowedOrigins, rule.AllowedOrigins) {
			return fmt.Errorf("expected the allowed origins to be %v, instead got %v", r.AllowedOrigins, rule.AllowedOrigins)
		}
		if !slices.Equal(r.AllowedMethods, rule.AllowedMethods) {
			return fmt.Errorf("expected the allowed methods to be %v, instead got %v", r.AllowedMethods, rule.AllowedMethods)
		}
		if !slices.Equal(r.AllowedHeaders, rule.AllowedHeaders) {
			return fmt.Errorf("expected the allowed headers to be %v, instead got %v", r.AllowedHeaders, rule.AllowedHeaders)
		}
		if !slices.Equal(r.ExposeHeaders, rule.ExposeHeaders) {
			return fmt.Errorf("expected the allowed origins to be %v, instead got %v", r.ExposeHeaders, rule.ExposeHeaders)
		}
		if getInt32(r.MaxAgeSeconds) != getInt32(rule.MaxAgeSeconds) {
			return fmt.Errorf("expected the max age seconds to be %v, instead got %v", getInt32(r.MaxAgeSeconds), getInt32(rule.MaxAgeSeconds))
		}
		if getString(r.ID) != getString(rule.ID) {
			return fmt.Errorf("expected ID to be %v, instead got %v", getString(r.ID), getString(rule.ID))
		}
	}

	return nil
}

type PreflightResult struct {
	Origin           string
	Methods          string
	AllowHeaders     string
	ExposeHeaders    string
	MaxAge           string
	AllowCredentials string
	Vary             string
	err              error
}

func extractCORSHeaders(resp *http.Response) (*PreflightResult, error) {
	if resp.StatusCode >= 400 {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("read response body: %w", err)
		}

		var errResp smithy.GenericAPIError
		err = xml.Unmarshal(body, &errResp)
		if err != nil {
			return nil, fmt.Errorf("unmarshal response body: %w", err)
		}

		return &PreflightResult{
			err: &errResp,
		}, nil
	}

	return &PreflightResult{
		Origin:           resp.Header.Get("Access-Control-Allow-Origin"),
		Methods:          resp.Header.Get("Access-Control-Allow-Methods"),
		ExposeHeaders:    resp.Header.Get("Access-Control-Expose-Headers"),
		MaxAge:           resp.Header.Get("Access-Control-Max-Age"),
		AllowHeaders:     resp.Header.Get("Access-Control-Allow-Headers"),
		AllowCredentials: resp.Header.Get("Access-Control-Allow-Credentials"),
		Vary:             resp.Header.Get("Vary"),
	}, nil
}

func makeOPTIONSRequest(s *S3Conf, bucket, origin, method string, headers string) (*PreflightResult, error) {
	req, err := http.NewRequest(http.MethodOptions, fmt.Sprintf("%s/%s/object", s.endpoint, bucket), nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	req.Header.Add("Origin", origin)
	req.Header.Add("Access-Control-Request-Method", method)
	req.Header.Add("Access-Control-Request-Headers", headers)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}

	return extractCORSHeaders(resp)
}

func comparePreflightResult(expected, got *PreflightResult) error {
	if expected == nil {
		return fmt.Errorf("nil expected preflight request result")
	}
	if got == nil {
		return fmt.Errorf("expected the preflights result to be %v, instead got nil", *expected)
	}

	if expected.err != nil {
		if got.err == nil {
			return fmt.Errorf("expected %w error, instaed got nil", expected.err)
		}

		apiErr, ok := expected.err.(s3err.APIError)
		if !ok {
			return fmt.Errorf("expected s3err.APIError, instead got %w", expected.err)
		}

		return checkApiErr(got.err, apiErr)
	}

	if got.err != nil {
		return fmt.Errorf("expected no error, instaed got %w", got.err)
	}

	if expected.Origin != got.Origin {
		return fmt.Errorf("expected the origin to be %v, instead got %v", expected.Origin, got.Origin)
	}
	if expected.Methods != got.Methods {
		return fmt.Errorf("expected the allowed methods to be %v, instead got %v", expected.Methods, got.Methods)
	}
	if expected.AllowHeaders != got.AllowHeaders {
		return fmt.Errorf("expected the allow headers to be %v, instead got %v", expected.AllowHeaders, got.AllowHeaders)
	}
	if expected.ExposeHeaders != got.ExposeHeaders {
		return fmt.Errorf("expected the expose headers to be %v, instead got %v", expected.ExposeHeaders, got.ExposeHeaders)
	}
	if expected.MaxAge != got.MaxAge {
		return fmt.Errorf("expected the max age to be %v, instead got %v", expected.MaxAge, got.MaxAge)
	}
	if expected.AllowCredentials != got.AllowCredentials {
		return fmt.Errorf("expected the allow credentials to be %v, instead got %v", expected.AllowCredentials, got.AllowCredentials)
	}
	if expected.Vary != got.Vary {
		return fmt.Errorf("expected the Vary header to be %v, instead got %v", expected.Vary, got.Vary)
	}

	return nil
}

func testOPTIONSEdnpoint(s *S3Conf, bucket, origin, method string, headers string, expected *PreflightResult) error {
	result, err := makeOPTIONSRequest(s, bucket, origin, method, headers)
	if err != nil {
		return err
	}

	return comparePreflightResult(expected, result)
}

func calculateEtag(data []byte) (string, error) {
	h := md5.New()
	_, err := h.Write(data)
	if err != nil {
		return "", err
	}
	dataSum := h.Sum(nil)
	return fmt.Sprintf("\"%s\"", hex.EncodeToString(dataSum[:])), nil
}

func sprintBuckets(buckets []types.Bucket) string {
	if len(buckets) == 0 {
		return ""
	}

	names := make([]string, len(buckets))
	for i, bucket := range buckets {
		names[i] = *bucket.Name
	}

	return strings.Join(names, ",")
}

func sprintPrefixes(cpfx []types.CommonPrefix) string {
	if len(cpfx) == 0 {
		return ""
	}

	names := make([]string, len(cpfx))
	for i, pfx := range cpfx {
		names[i] = *pfx.Prefix
	}

	return strings.Join(names, ",")
}

func sprintVersions(objects []types.ObjectVersion) string {
	if len(objects) == 0 {
		return ""
	}

	names := make([]string, len(objects))
	for i, obj := range objects {
		names[i] = fmt.Sprintf("%v/%v", *obj.Key, obj.VersionId)
	}

	return strings.Join(names, ",")
}

func sprintDelMarkers(markers []types.DeleteMarkerEntry) string {
	if len(markers) == 0 {
		return ""
	}

	names := make([]string, len(markers))
	for i, marker := range markers {
		names[i] = fmt.Sprintf("%v/%v", getString(marker.Key), getString(marker.VersionId))
	}

	return strings.Join(names, ",")
}

// objToDelete represents the metadata of an object that needs to be deleted.
// It holds details like the key, version, and legal/compliance lock flags.
type objToDelete struct {
	key                string // Object key (name) in the bucket
	versionId          string // Specific object version ID
	removeLegalHold    bool   // Whether to remove legal hold before deletion
	removeOnlyLeglHold bool   // Whether to only remove legal hold, without deletion
	isCompliance       bool   // Whether the object is under Compliance mode retention
}

// Worker and retry configuration for deleting locked objects
const (
	maxDelObjWorkers int64         = 20              // Maximum number of concurrent delete workers
	maxRetryAttempts int           = 3               // Maximum retries for object deletion
	lockWaitTime     time.Duration = time.Second * 3 // Wait time for lock expiration before retrying delete

	// complianceTestRetention is how far out a test should set a COMPLIANCE
	// retention it means to clean up afterwards. A COMPLIANCE retention can
	// never be shortened or removed — by anyone, with any permission, which
	// is the whole point of the mode — so the only way to release the object
	// is to outlast it, which cleanupLockedObjects does. Long enough for the
	// test body to run against a genuinely locked object, short enough to
	// wait out.
	complianceTestRetention time.Duration = time.Second * 10
	// maxComplianceCleanupWait bounds that wait, so a test that locks an
	// object for hours fails quickly and clearly instead of hanging.
	maxComplianceCleanupWait time.Duration = time.Second * 30
)

// cleanupLockedObjects removes objects from a bucket that may be protected by
// Object Lock (legal hold or retention).
// It handles both Governance and Compliance retention modes and retries deletions
// when necessary.
func cleanupLockedObjects(client *s3.Client, bucket string, objs []objToDelete) error {
	eg, ctx := errgroup.WithContext(context.Background())

	// Semaphore to limit the number of concurrent workers
	sem := semaphore.NewWeighted(maxDelObjWorkers)

	for _, obj := range objs {

		// Acquire worker slot before processing an object
		if err := sem.Acquire(ctx, 1); err != nil {
			return fmt.Errorf("failed to acquire worker space: %w", err)
		}

		defer sem.Release(1)

		eg.Go(func() error {
			// Remove legal hold if required
			if obj.removeLegalHold || obj.removeOnlyLeglHold {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				_, err := client.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
					Bucket:    &bucket,
					Key:       &obj.key,
					VersionId: getNonEmptyPtr(obj.versionId),
					LegalHold: &types.ObjectLockLegalHold{
						Status: types.ObjectLockLegalHoldStatusOff, // Disable legal hold
					},
				})
				cancel()
				// If object was already deleted, ignore the error
				if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
					return nil
				}
				if err != nil {
					return err
				}

				// If only the legal hold needs to be removed, stop here
				if obj.removeOnlyLeglHold {
					return nil
				}
			}

			// A COMPLIANCE retention can only be waited out — it cannot be
			// shortened or removed by anyone. Tests that mean to clean up
			// therefore lock for complianceTestRetention, and this sleeps
			// until that has passed.
			if obj.isCompliance {
				return waitOutComplianceRetention(client, bucket, obj)
			}

			// A GOVERNANCE retention can be weakened with the bypass
			// permission and header, so shorten it to a few seconds out
			// rather than waiting for the original date. The margin absorbs
			// network delay, and a stall longer than that is retried.
			err := retryOnPastRetainDate(func() error {
				retDate := time.Now().Add(lockWaitTime)

				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				_, err := client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
					Bucket:                    &bucket,
					Key:                       &obj.key,
					VersionId:                 getNonEmptyPtr(obj.versionId),
					BypassGovernanceRetention: getBoolPtr(true),
					Retention: &types.ObjectLockRetention{
						Mode:            types.ObjectLockRetentionModeGovernance,
						RetainUntilDate: &retDate,
					},
				})
				cancel()
				return err
			})

			// If object was already deleted, ignore the error
			if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
				return nil
			}

			if err != nil {
				return err
			}

			// Wait until retention lock expires before attempting delete
			time.Sleep(lockWaitTime)

			// Return last error if all retries failed
			return nil
		})
	}

	// Wait for all goroutines to finish, return any error encountered
	return eg.Wait()
}

// waitOutComplianceRetention blocks until obj's retention has passed, the
// only way to release a COMPLIANCE-locked object. A retention further out
// than maxComplianceCleanupWait is reported as an error rather than waited
// on: such an object cannot be cleaned up within a test run at all, and the
// test that locked it should either use complianceTestRetention or skip
// teardown.
func waitOutComplianceRetention(client *s3.Client, bucket string, obj objToDelete) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	out, err := client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket:    &bucket,
		Key:       &obj.key,
		VersionId: getNonEmptyPtr(obj.versionId),
	})
	cancel()

	// Already deleted: nothing to wait for.
	if err != nil && checkSdkApiErr(err, "NoSuchKey") == nil {
		return nil
	}

	// No retention: nothing to wait for.
	if err != nil && checkSdkApiErr(err, "NoSuchObjectLockConfiguration") == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if out.Retention == nil || out.Retention.RetainUntilDate == nil {
		return nil
	}

	// The extra second absorbs clock skew between this process and the
	// gateway, which compares the retention against its own clock.
	wait := time.Until(*out.Retention.RetainUntilDate) + time.Second
	if wait > maxComplianceCleanupWait {
		return fmt.Errorf("object %q is under COMPLIANCE retention until %v, too far out to wait for: use complianceTestRetention, or skip teardown",
			obj.key, out.Retention.RetainUntilDate)
	}
	if wait > 0 {
		time.Sleep(wait)
	}
	return nil
}

// retryOnPastRetainDate calls req, a request carrying a retain until date
// only seconds out, again for as long as the gateway rejects that date as
// already passed, up to maxRetryAttempts times. A loaded host can stall
// a request for longer than such a margin, which expires the date in transit,
// and the gateway then answers InvalidArgument instead of whatever the request
// was meant to exercise. req must compute its date from time.Now() on
// every call for a retry to help.
func retryOnPastRetainDate(req func() error) error {
	pastDate := s3err.GetInvalidArgumentErr(s3err.InvalidArgPastObjectLockRetainDate, "")

	var err error
	for range maxRetryAttempts {
		err = req()
		if checkApiErr(err, pastDate) != nil {
			return err
		}
	}
	return err
}

type objectLockMode string

const (
	objectLockModeLegalHold  = "legal-hold"
	objectLockModeGovernance = "governance"
	objectLockModeCompliance = "compliance"
)

func lockObject(client *s3.Client, mode objectLockMode, bucket, object, versionId string) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	var m types.ObjectLockRetentionMode
	switch mode {
	case objectLockModeLegalHold:
		_, err := client.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
			Bucket:    &bucket,
			Key:       &object,
			VersionId: getNonEmptyPtr(versionId),
			LegalHold: &types.ObjectLockLegalHold{
				Status: types.ObjectLockLegalHoldStatusOn,
			},
		})
		return err
	case objectLockModeCompliance:
		m = types.ObjectLockRetentionModeCompliance
	case objectLockModeGovernance:
		m = types.ObjectLockRetentionModeGovernance
	default:
		return fmt.Errorf("invalid object lock mode: %s", mode)
	}

	date := time.Now().Add(time.Hour * 3)
	_, err := client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:    &bucket,
		Key:       &object,
		VersionId: getNonEmptyPtr(versionId),
		Retention: &types.ObjectLockRetention{
			Mode:            m,
			RetainUntilDate: &date,
		},
	})
	return err
}

func NewHasher(algo types.ChecksumAlgorithm) (hash.Hash, error) {
	var hasher hash.Hash
	switch algo {
	case types.ChecksumAlgorithmMd5:
		hasher = md5.New()
	case types.ChecksumAlgorithmSha256:
		hasher = sha256.New()
	case types.ChecksumAlgorithmSha512:
		hasher = sha512.New()
	case types.ChecksumAlgorithmSha1:
		hasher = sha1.New()
	case types.ChecksumAlgorithmCrc32:
		hasher = crc32.NewIEEE()
	case types.ChecksumAlgorithmCrc32c:
		hasher = crc32.New(crc32.MakeTable(crc32.Castagnoli))
	case types.ChecksumAlgorithmCrc64nvme:
		hasher = crc64.New(crc64.MakeTable(bits.Reverse64(0xad93d23594c93659)))
	case types.ChecksumAlgorithmXxhash64:
		hasher = xxhash.New()
	case types.ChecksumAlgorithmXxhash3:
		hasher = xxh3.New()
	case types.ChecksumAlgorithmXxhash128:
		hasher = xxh3.New128()
	default:
		return nil, fmt.Errorf("unsupported hash algorithm: %s", algo)
	}

	return hasher, nil
}

func wrongChecksumForAlgorithm(algo types.ChecksumAlgorithm) (string, error) {
	var size int
	switch algo {
	case types.ChecksumAlgorithmCrc32, types.ChecksumAlgorithmCrc32c:
		size = 4
	case types.ChecksumAlgorithmCrc64nvme, types.ChecksumAlgorithmXxhash64, types.ChecksumAlgorithmXxhash3:
		size = 8
	case types.ChecksumAlgorithmMd5, types.ChecksumAlgorithmXxhash128:
		size = 16
	case types.ChecksumAlgorithmSha1:
		size = 20
	case types.ChecksumAlgorithmSha256:
		size = 32
	case types.ChecksumAlgorithmSha512:
		size = 64
	default:
		return "", fmt.Errorf("unsupported hash algorithm: %s", algo)
	}

	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, size)), nil
}

func processCompositeChecksum(hasher hash.Hash, checksum string) error {
	data, err := base64.StdEncoding.DecodeString(checksum)
	if err != nil {
		return fmt.Errorf("base64 decode: %w", err)
	}

	_, err = hasher.Write(data)
	if err != nil {
		return fmt.Errorf("hash write: %w", err)
	}

	return nil
}

type mpinfo struct {
	uploadId *string
	parts    []types.CompletedPart
}

func putBucketPolicy(client *s3.Client, bucket, policy string) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
		Bucket: &bucket,
		Policy: &policy,
	})
	cancel()
	return err
}

func sendSignedRequest(s *S3Conf, req *http.Request, cancel context.CancelFunc) (map[string]string, *APIErrorResponse, error) {
	signer := v4.NewSigner()
	signErr := signer.SignHTTP(req.Context(), aws.Credentials{AccessKeyID: s.awsID, SecretAccessKey: s.awsSecret}, req, "STREAMING-UNSIGNED-PAYLOAD-TRAILER", "s3", s.awsRegion, time.Now())
	if signErr != nil {
		cancel()
		return nil, nil, fmt.Errorf("failed to sign the request: %w", signErr)
	}

	resp, err := s.httpClient.Do(req)
	cancel()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to send the request: %w", err)
	}

	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		bodyBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read the request body: %w", err)
		}

		var errResp APIErrorResponse
		err = xml.Unmarshal(bodyBytes, &errResp)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to unmarshal response body: %w", err)
		}

		return nil, &errResp, nil
	}

	headers := map[string]string{}
	for key, val := range resp.Header {
		headers[strings.ToLower(key)] = val[0]
	}

	return headers, nil, nil
}

func testUnsignedStreamingPayloadTrailerObjectPut(s *S3Conf, bucket, object string, body []byte, reqHeaders map[string]string) (map[string]string, *APIErrorResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.endpoint+"/"+bucket+"/"+object, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("failed to create a request: %w", err)
	}

	req.Header.Add("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
	for key, val := range reqHeaders {
		req.Header.Add(key, val)
	}

	return sendSignedRequest(s, req, cancel)
}

func testUnsignedStreamingPayloadTrailerUploadPart(s *S3Conf, bucket, object string, uploadId *string, body []byte, reqHeaders map[string]string) (map[string]string, *APIErrorResponse, error) {
	if uploadId == nil {
		return nil, nil, fmt.Errorf("empty upload id")
	}

	uri := fmt.Sprintf("%s/%s/%s?uploadId=%s&partNumber=%v", s.endpoint, bucket, object, *uploadId, 1)
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, uri, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("failed to create a request: %w", err)
	}

	req.Header.Add("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
	for key, val := range reqHeaders {
		req.Header.Add(key, val)
	}

	return sendSignedRequest(s, req, cancel)
}

// constructUnsignedPaylod constructs an unsigned streaming upload payload
// and returns the decoded content length and the payload
func constructUnsignedPaylod(chunkSizes ...int64) (int64, []byte, error) {
	var cLength int64
	buffer := bytes.NewBuffer([]byte{})

	for _, chunkSize := range chunkSizes {
		cLength += chunkSize
		_, err := buffer.WriteString(fmt.Sprintf("%x\r\n", chunkSize))
		if err != nil {
			return 0, nil, err
		}
		_, err = buffer.WriteString(strings.Repeat("a", int(chunkSize)))
		if err != nil {
			return 0, nil, err
		}
		_, err = buffer.WriteString("\r\n")
		if err != nil {
			return 0, nil, err
		}
	}

	return cLength, buffer.Bytes(), nil
}

type signedReqCfg struct {
	headers          map[string]string
	chunkSize        int64
	modifFrom        *int
	modifTo          *int
	modifPayload     []byte
	trailingChecksum *string
	isTrailer        bool
}

type signedReqOpt func(*signedReqCfg)

func withCustomHeaders(h map[string]string) signedReqOpt {
	return func(src *signedReqCfg) { src.headers = h }
}

func withChunkSize(s int64) signedReqOpt {
	return func(src *signedReqCfg) { src.chunkSize = s }
}

func withModifyPayload(from int, to int, p []byte) signedReqOpt {
	return func(src *signedReqCfg) {
		src.modifPayload = p
		src.modifFrom = &from
		src.modifTo = &to
	}
}

func withTrailingChecksum(checksum string) signedReqOpt {
	return func(src *signedReqCfg) {
		src.trailingChecksum = &checksum
		src.isTrailer = true
	}
}

func testSignedStreamingObjectPut(s *S3Conf, bucket, object string, payload []byte, opts ...signedReqOpt) (map[string]string, *APIErrorResponse, error) {
	cfg := &signedReqCfg{
		chunkSize: 8192, // minimal valid chunk size
	}

	for _, opt := range opts {
		opt(cfg)
	}

	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	// create a request with no body
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("%s/%s/%s", s.endpoint, bucket, object), nil)
	if err != nil {
		return nil, nil, cancelAndError(fmt.Errorf("failed to create a request: %w", err), cancel)
	}

	var payloadOffset int64
	var trailerLength int

	// any planned modification which is going to affect the
	// Content-Length header value
	if cfg.modifFrom != nil && cfg.modifTo != nil {
		diff := len(cfg.modifPayload) - *cfg.modifTo + *cfg.modifFrom
		payloadOffset = int64(diff)
	}
	if cfg.isTrailer {
		trailerLength = len(*cfg.trailingChecksum)
	}
	// precalculated the Content-Length header to correctly sign the request
	req.ContentLength = calculateSignedReqContentLength(int64(len(payload)), cfg.chunkSize, payloadOffset, cfg.isTrailer, int64(trailerLength))
	sha256Header := "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	if cfg.isTrailer {
		sha256Header = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	}
	req.Header.Set("x-amz-decoded-content-length", fmt.Sprint(len(payload)))
	req.Header.Set("x-amz-content-sha256", sha256Header)

	// set custom request headers
	for key, val := range cfg.headers {
		req.Header.Set(key, val)
	}

	signer := v4.NewSigner()
	signingTime := time.Now().UTC()

	// sign the request
	err = signer.SignHTTP(ctx, aws.Credentials{AccessKeyID: s.awsID, SecretAccessKey: s.awsSecret}, req, sha256Header, "s3", s.awsRegion, signingTime)
	if err != nil {
		return nil, nil, cancelAndError(fmt.Errorf("failed to sign the request: %w", err), cancel)
	}

	// extract the seed signature
	seedSignature, err := extractSignature(req)
	if err != nil {
		return nil, nil, cancelAndError(fmt.Errorf("failed to extract seed signature: %w", err), cancel)
	}

	// initialize v4 stream signed
	streamSigner := v4.NewStreamSigner(aws.Credentials{AccessKeyID: s.awsID, SecretAccessKey: s.awsSecret}, "s3", s.awsRegion, seedSignature)
	// create the signed payload
	body, err := constructSignedStreamingPayload(ctx, streamSigner, signingTime, payload, cfg.chunkSize, cfg.trailingChecksum, s.awsRegion, s.awsSecret)
	if err != nil {
		return nil, nil, cancelAndError(fmt.Errorf("failed to encode req body: %w", err), cancel)
	}

	// overwrite body bytes by configuration
	if cfg.modifFrom != nil && cfg.modifTo != nil {
		body, err = replaceRange(body, cfg.modifPayload, *cfg.modifFrom, *cfg.modifTo)
		if err != nil {
			return nil, nil, cancelAndError(fmt.Errorf("failed replace body bytes: %w", err), cancel)
		}
	}

	// assign req.Body and req.GetBody for the http client
	// to handle the request
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}

	// send the request
	resp, err := s.httpClient.Do(req)
	cancel()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to send the request: %w", err)
	}

	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		bodyBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read the response body: %w", err)
		}

		var errResp APIErrorResponse
		err = xml.Unmarshal(bodyBytes, &errResp)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to unmarshal response body: %w", err)
		}
		return nil, &errResp, nil
	}

	headers := map[string]string{}
	for key, val := range resp.Header {
		headers[strings.ToLower(key)] = val[0]
	}

	return headers, nil, nil
}

func cancelAndError(err error, cancel context.CancelFunc) error {
	cancel()
	return err
}

const (
	chunkSigHdrLength int64 = 81
	trailerSigLength  int64 = 88
)

// calculateSignedReqContentLength calculates the value of `Content-Length` header
// sizeOffset marks any planned changes on the body, which will affect the size
func calculateSignedReqContentLength(decPayloadSize int64, chunkSize int64, sizeOffset int64, withTrailer bool, trailerLength int64) int64 {
	payloadSize := decPayloadSize
	var chunkHeadersLength int64

	if withTrailer {
		chunkHeadersLength += trailerLength + 4 + trailerSigLength
	}

	// special case when chunk size is greater or equal than decoded content length
	if chunkSize >= decPayloadSize {
		chSizeLgth := len(fmt.Sprintf("%x", decPayloadSize))
		return decPayloadSize + sizeOffset + int64(chSizeLgth) + 2*chunkSigHdrLength + 9 + chunkHeadersLength
	}

	for {
		if payloadSize == 0 {
			chunkHeadersLength += chunkSigHdrLength + 5
			break
		}
		if payloadSize < chunkSize {
			chunkHeadersLength += 2*chunkSigHdrLength + 9 + int64(len(fmt.Sprintf("%x", payloadSize)))
			break
		}
		chSizeLgth := len(fmt.Sprintf("%x", chunkSize))
		chunkHeadersLength += int64(chSizeLgth) + chunkSigHdrLength + 4

		payloadSize -= chunkSize
	}

	return chunkHeadersLength + decPayloadSize + sizeOffset
}

// constructSignedStreamingPayload creates chunk encoded payload with signatures.
func constructSignedStreamingPayload(ctx context.Context, signer *v4.StreamSigner, signingTime time.Time, payload []byte, chunkSize int64, trailer *string, region, secret string) ([]byte, error) {
	buf := bytes.NewBuffer(nil)
	payloadLen := int64(len(payload))

	if chunkSize > payloadLen {
		chunkSize = payloadLen
	}

	for i := int64(0); i < payloadLen; i += chunkSize {
		if i+chunkSize > payloadLen {
			offset := payloadLen - i
			sig, err := signer.GetSignature(ctx, nil, payload[i:i+offset], signingTime)
			if err != nil {
				return nil, err
			}

			_, err = buf.WriteString(fmt.Sprintf("%x;chunk-signature=%x\r\n%s\r\n", offset, sig, payload[i:i+offset]))
			if err != nil {
				return nil, err
			}
			break
		}

		sig, err := signer.GetSignature(ctx, nil, payload[i:i+chunkSize], signingTime)
		if err != nil {
			return nil, err
		}

		_, err = buf.WriteString(fmt.Sprintf("%x;chunk-signature=%x\r\n%s\r\n", chunkSize, sig, payload[i:i+chunkSize]))
		if err != nil {
			return nil, err
		}
	}

	sig, err := signer.GetSignature(ctx, nil, nil, signingTime)
	if err != nil {
		return nil, err
	}

	if trailer != nil {
		_, err = buf.WriteString(fmt.Sprintf("0;chunk-signature=%x\r\n", sig))
		if err != nil {
			return nil, err
		}

		sigKey := getSigningKey(secret, signingTime.Format("20060102"), region)
		trailerSig, err := getAWS4StreamingTrailer(sigKey, sig, signingTime, region, *trailer)
		if err != nil {
			return nil, err
		}

		_, err = buf.WriteString(fmt.Sprintf("%s\r\nx-amz-trailer-signature:%s\r\n\r\n", *trailer, trailerSig))
		if err != nil {
			return nil, err
		}

		return buf.Bytes(), nil
	}

	_, err = buf.WriteString(fmt.Sprintf("0;chunk-signature=%x\r\n\r\n", sig))
	if err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

// extractSignature extracts the signature from Authorization header
func extractSignature(req *http.Request) ([]byte, error) {
	const key = "Signature="

	authHdr := req.Header.Get("Authorization")

	_, after, ok := strings.Cut(authHdr, key)
	if !ok {
		return nil, errors.New("signature not found")
	}

	sig := after

	return hex.DecodeString(sig)
}

// replaceRange replaces dst[start:end] with src and returns the modified slice.
// Used for custom overwrite of request payload bytes.
func replaceRange(dst, src []byte, start, end int) ([]byte, error) {
	if start < 0 || end < start || end > len(dst) {
		return nil, fmt.Errorf("invalid start/end indexes")
	}

	newLen := len(dst) - (end - start) + len(src)

	// Fast path: reuse dst capacity if possible
	if cap(dst) >= newLen {
		// Extend or shrink dst
		dst = dst[:newLen]

		// Move the tail if sizes differ
		copy(dst[start+len(src):], dst[end:])

		// Copy replacement
		copy(dst[start:], src)
		return dst, nil
	}

	// Fallback: allocate new slice
	out := make([]byte, newLen)
	copy(out, dst[:start])
	copy(out[start:], src)
	copy(out[start+len(src):], dst[end:])
	return out, nil
}

func getAWS4StreamingTrailer(
	signingKey,
	lastSignature []byte,
	signingTime time.Time,
	awsRegion,
	trailer string,
) (string, error) {

	// yyyyMMdd
	yearMonthDay := signingTime.Format("20060102")

	// ISO8601 basic format: yyyyMMdd'T'HHmmss'Z'
	currentDateTime := signingTime.Format("20060102T150405Z")

	// <date>/<region>/<service>/aws4_request
	serviceString := fmt.Sprintf(
		"%s/%s/s3/aws4_request",
		yearMonthDay,
		awsRegion,
	)

	// Trailer must be newline-terminated for hashing/signing
	trailerWithNL := trailer + "\n"

	// Hash of trailer
	trailerHash := sha256.Sum256([]byte(trailerWithNL))
	trailerHashHex := hex.EncodeToString(trailerHash[:])

	// String-to-sign prefix
	stringToSignPrefix := fmt.Sprintf(
		"%s\n%s\n%s",
		"AWS4-HMAC-SHA256-TRAILER",
		currentDateTime,
		serviceString,
	)

	// Full string-to-sign
	stringToSign := fmt.Sprintf(
		"%s\n%x\n%s",
		stringToSignPrefix,
		lastSignature,
		trailerHashHex,
	)

	// Final trailer signature
	finalSignature := hex.EncodeToString(
		hmacSHA256(signingKey, stringToSign),
	)

	return finalSignature, nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func getSigningKey(secret, yearMonthDay, region string) []byte {
	dateKey := hmacSHA256([]byte("AWS4"+secret), yearMonthDay)
	dateRegionKey := hmacSHA256(dateKey, region)
	dateRegionServiceKey := hmacSHA256(dateRegionKey, "s3")
	return hmacSHA256(dateRegionServiceKey, "aws4_request")
}

// buildPostObjectBody builds a multipart/form-data body for a POST object request.
// Fields are written first, except those named in fieldsAfterFile, which
// follow the file part in that order. A nil fileHeader sends the file as
// upload.bin.
// Returns (body bytes, boundary string, error).
func buildPostObjectBody(fields, extraFields map[string]string, fileContent []byte, fileHeader textproto.MIMEHeader, fieldsAfterFile []string) ([]byte, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	afterFile := map[string]string{}
	writeField := func(key, value string) error {
		if slices.Contains(fieldsAfterFile, key) {
			afterFile[key] = value
			return nil
		}
		return w.WriteField(key, value)
	}

	for key, value := range fields {
		v, ok := extraFields[key]
		if ok {
			delete(extraFields, key)
			if v == "" {
				continue
			}
			value = v
		}
		if err := writeField(key, value); err != nil {
			return nil, "", err
		}
	}

	for key, value := range extraFields {
		if err := writeField(key, value); err != nil {
			return nil, "", err
		}
	}

	var fw io.Writer
	var err error
	if fileHeader == nil {
		fw, err = w.CreateFormFile("file", "upload.bin")
	} else {
		fw, err = w.CreatePart(fileHeader)
	}
	if err != nil {
		return nil, "", err
	}
	if _, err = fw.Write(fileContent); err != nil {
		return nil, "", err
	}

	for _, key := range fieldsAfterFile {
		if value, ok := afterFile[key]; ok {
			if err := w.WriteField(key, value); err != nil {
				return nil, "", err
			}
		}
	}

	if err := w.Close(); err != nil {
		return nil, "", err
	}

	return buf.Bytes(), w.Boundary(), nil
}

// encodePostPolicy base64-encodes a POST policy JSON document.
// optionally it omits some fields based on the input configuration
func encodePostPolicy(conditions []any, expiration time.Time, fields map[string]string, omitConditions map[string]struct{}) (string, error) {
	for key, value := range fields {
		if _, ok := omitConditions[key]; ok {
			continue
		}

		conditions = append(conditions, map[string]string{
			key: value,
		})
	}

	if expiration.IsZero() {
		expiration = time.Now().UTC().Add(15 * time.Minute)
	}

	policy := map[string]any{
		"expiration": expiration.UTC().Format(time.RFC3339),
		"conditions": conditions,
	}

	b, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(b), nil
}

// signPostPolicy computes the AWS SigV4 HMAC-SHA256 signature over a base64-encoded
// POST policy document.
func signPostPolicy(policyB64, dateShort, region, secret string) string {
	signingKey := getSigningKey(secret, dateShort, region)
	sig := hmacSHA256(signingKey, policyB64)
	return hex.EncodeToString(sig)
}

// buildSignedPostFields returns the complete set of AWS authentication form fields
// for a signed POST object request.
// - key
// - x-amz-algorithm
// - x-amz-credential
// - x-amz-date
func buildSignedPostFields(bucket, key, access, region string, date time.Time) map[string]string {
	dateShort := date.Format("20060102")
	dateLong := date.Format(iso8601Format)
	credential := fmt.Sprintf("%s/%s/%s/s3/aws4_request", access, dateShort, region)

	return map[string]string{
		"bucket":           bucket,
		"key":              key,
		"x-amz-algorithm":  "AWS4-HMAC-SHA256",
		"x-amz-credential": credential,
		"x-amz-date":       dateLong,
	}
}

type PostRequestConfig struct {
	bucket               string
	key                  string
	access               string
	secret               string
	region               string
	extraFields          map[string]string
	fieldsAfterFile      []string
	fileHeader           textproto.MIMEHeader
	fileContent          []byte
	rawPolicy            *string
	date                 time.Time
	policyExpiration     time.Time
	policyConditions     []any
	omitPolicyConditions map[string]struct{}
	s3Conf               *S3Conf
}

// sendPostObject sends a POST multipart/form-data request to /{bucket}.
// Returns the raw *http.Response for flexible per-test assertions.
func sendPostObject(input PostRequestConfig) (*http.Response, error) {
	req, _, err := newPostObjectRequest(input)
	if err != nil {
		return nil, err
	}

	return input.s3Conf.httpClient.Do(req)
}

// sendAnonymousPostObject sends an unauthenticated POST object request to
// /{bucket}: the form carries key and the file, but none of the five
// form-based auth fields.
func sendAnonymousPostObject(s *S3Conf, bucket, key string, fileContent []byte) (*http.Response, error) {
	return sendPostObject(PostRequestConfig{
		bucket:      bucket,
		key:         key,
		s3Conf:      s,
		fileContent: fileContent,
		extraFields: map[string]string{
			"x-amz-algorithm":  "",
			"x-amz-credential": "",
			"x-amz-date":       "",
			"policy":           "",
			"x-amz-signature":  "",
		},
	})
}

// checkPostObjectSuccess checks that resp is the 204 No Content a POST
// object upload returns by default, reporting the response body otherwise.
func checkPostObjectSuccess(resp *http.Response) error {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("expected status 204, instead got %d: %s", resp.StatusCode, body)
	}
	return nil
}

func newPostObjectRequest(input PostRequestConfig) (*http.Request, map[string]string, error) {
	if input.date.IsZero() {
		input.date = time.Now().UTC()
	}
	if input.policyExpiration.IsZero() {
		input.policyExpiration = time.Now().UTC().AddDate(0, 0, 1)
	}
	if input.access == "" {
		input.access = input.s3Conf.awsID
	}
	if input.secret == "" {
		input.secret = input.s3Conf.awsSecret
	}
	if input.region == "" {
		input.region = input.s3Conf.awsRegion
	}

	fields := buildSignedPostFields(input.bucket, input.key, input.access, input.region, input.date)

	var policy string
	if input.rawPolicy == nil {
		var err error
		policy, err = encodePostPolicy(input.policyConditions, input.policyExpiration, fields, input.omitPolicyConditions)
		if err != nil {
			return nil, nil, err
		}
	} else {
		policy = *input.rawPolicy
	}

	fields["policy"] = policy
	fields["x-amz-signature"] = signPostPolicy(policy, input.date.Format("20060102"), input.region, input.secret)

	body, boundary, err := buildPostObjectBody(fields, input.extraFields, input.fileContent, input.fileHeader, input.fieldsAfterFile)
	if err != nil {
		return nil, nil, err
	}

	endpoint := fmt.Sprintf("%s/%s", input.s3Conf.endpoint, input.bucket)
	if input.s3Conf.hostStyle {
		u, err := url.Parse(input.s3Conf.endpoint)
		if err != nil {
			return nil, nil, err
		}

		u.Host = input.bucket + "." + u.Host
		endpoint = u.String()
	}

	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}

	req.Header.Set("Content-Type", fmt.Sprintf("multipart/form-data; boundary=%s", boundary))
	req.ContentLength = int64(len(body))

	return req, fields, nil
}

// newPostObjectRequestClosing returns the request for input with a body that
// ends with closing(boundary), in place of the final boundary and its CRLF. It
// also returns the body in two parts, to send with a pause between them. The
// first part ends within the bytes that the gateway reads ahead of the file: as
// many bytes after the start of the content of the file as the boundary has.
// The second holds the rest of the form.
func newPostObjectRequestClosing(input PostRequestConfig, closing func(boundary string) string) (*http.Request, [2][]byte, error) {
	var parts [2][]byte

	req, _, err := newPostObjectRequest(input)
	if err != nil {
		return nil, parts, err
	}

	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, parts, err
	}

	_, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil {
		return nil, parts, err
	}
	boundary := params["boundary"]

	body, ok := bytes.CutSuffix(body, []byte("\r\n--"+boundary+"--\r\n"))
	if !ok {
		return nil, parts, fmt.Errorf("the form does not end with its final boundary")
	}
	split := len(body) - len(input.fileContent) + len("\r\n--"+boundary)
	body = append(body, closing(boundary)...)

	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))

	return req, [2][]byte{body[:split], body[split:]}, nil
}

// sendInParts sends req with its body in two writes and a pause between them,
// as a client does that is slow to send the end of the form. The gateway reads
// the first 8 KiB of a body before it handles the request, so the first part
// must be longer than that for the gateway to handle the request before it has
// the second.
func sendInParts(s *S3Conf, req *http.Request, parts [2][]byte) (*http.Response, error) {
	pr, pw := io.Pipe()
	req.Body = pr

	go func() {
		_, err := pw.Write(parts[0])
		if err == nil {
			time.Sleep(time.Second)
			_, err = pw.Write(parts[1])
		}
		pw.CloseWithError(err)
	}()

	return s.httpClient.Do(req)
}

func getEtagBytes(etag string) ([]byte, error) {
	return hex.DecodeString(strings.ReplaceAll(etag, string('"'), ""))
}

func md5String(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

func base64ToHexString(s string) string {
	data, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(data)
}

func hexBytes(s string) string {
	data := []byte(s)
	parts := make([]string, len(data))
	for i, b := range data {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, " ")
}

// keyDenial pairs a DeleteObjects key with the error its response entry is
// expected to carry.
type keyDenial struct {
	key string
	err s3err.S3Error
}

// checkDeleteObjectsErrsInOrder checks that got names exactly the (key,
// error) pairs in want, in that order — DeleteObjects preserves the order
// objects were requested in across both the Deleted and Error lists.
func checkDeleteObjectsErrsInOrder(got []types.Error, want []keyDenial) error {
	if len(got) != len(want) {
		return fmt.Errorf("expected %d per-object errors, got %d: %+v", len(want), len(got), got)
	}
	for i, w := range want {
		if err := checkDeleteObjectsErr(got[i], w.key, w.err); err != nil {
			return fmt.Errorf("error %d: %w", i, err)
		}
	}
	return nil
}

// checkObjectTaggingErr checks that getting, putting and deleting the
// tagging of the version versionId of key fail with expected. An empty
// versionId selects the current version.
func checkObjectTaggingErr(client *s3.Client, bucket, key, versionId string, expected s3err.S3Error) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
		Bucket:    &bucket,
		Key:       &key,
		VersionId: getNonEmptyPtr(versionId),
	})
	cancel()
	if err := checkApiErr(err, expected); err != nil {
		return fmt.Errorf("get object tagging: %w", err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	_, err = client.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
		Bucket:    &bucket,
		Key:       &key,
		VersionId: getNonEmptyPtr(versionId),
		Tagging: &types.Tagging{
			TagSet: []types.Tag{{Key: getPtr("other-key"), Value: getPtr("other-value")}},
		},
	})
	cancel()
	if err := checkApiErr(err, expected); err != nil {
		return fmt.Errorf("put object tagging: %w", err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	_, err = client.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{
		Bucket:    &bucket,
		Key:       &key,
		VersionId: getNonEmptyPtr(versionId),
	})
	cancel()
	if err := checkApiErr(err, expected); err != nil {
		return fmt.Errorf("delete object tagging: %w", err)
	}

	return nil
}

// checkObjectLockErr checks that getting and putting the legal hold and the
// retention of the version versionId of key fail with expected. An empty
// versionId selects the current version.
func checkObjectLockErr(client *s3.Client, bucket, key, versionId string, expected s3err.S3Error) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
		Bucket:    &bucket,
		Key:       &key,
		VersionId: getNonEmptyPtr(versionId),
	})
	cancel()
	if err := checkApiErr(err, expected); err != nil {
		return fmt.Errorf("get object legal hold: %w", err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	_, err = client.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket:    &bucket,
		Key:       &key,
		VersionId: getNonEmptyPtr(versionId),
		LegalHold: &types.ObjectLockLegalHold{
			Status: types.ObjectLockLegalHoldStatusOff,
		},
	})
	cancel()
	if err := checkApiErr(err, expected); err != nil {
		return fmt.Errorf("put object legal hold: %w", err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	_, err = client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket:    &bucket,
		Key:       &key,
		VersionId: getNonEmptyPtr(versionId),
	})
	cancel()
	if err := checkApiErr(err, expected); err != nil {
		return fmt.Errorf("get object retention: %w", err)
	}

	rDate := time.Now().Add(time.Hour * 2)
	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	_, err = client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:    &bucket,
		Key:       &key,
		VersionId: getNonEmptyPtr(versionId),
		Retention: &types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionModeGovernance,
			RetainUntilDate: &rDate,
		},
	})
	cancel()
	if err := checkApiErr(err, expected); err != nil {
		return fmt.Errorf("put object retention: %w", err)
	}

	return nil
}

// checkObjectLock checks that the version versionId of key is under legal
// hold and has a governance retention until rDate. An empty versionId
// selects the current version.
func checkObjectLock(client *s3.Client, bucket, key, versionId string, rDate time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	lHold, err := client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
		Bucket:    &bucket,
		Key:       &key,
		VersionId: getNonEmptyPtr(versionId),
	})
	cancel()
	if err != nil {
		return err
	}
	if lHold.LegalHold == nil || lHold.LegalHold.Status != types.ObjectLockLegalHoldStatusOn {
		return fmt.Errorf("expected the legal hold status to be %q, instead got %v",
			types.ObjectLockLegalHoldStatusOn, lHold.LegalHold)
	}

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	ret, err := client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket:    &bucket,
		Key:       &key,
		VersionId: getNonEmptyPtr(versionId),
	})
	cancel()
	if err != nil {
		return err
	}
	if ret.Retention == nil || ret.Retention.Mode != types.ObjectLockRetentionModeGovernance ||
		ret.Retention.RetainUntilDate == nil || ret.Retention.RetainUntilDate.Unix() != rDate.Unix() {
		return fmt.Errorf("expected a %q retention until %v, instead got %+v",
			types.ObjectLockRetentionModeGovernance, rDate.Format(time.RFC3339), ret.Retention)
	}

	return nil
}

// checkAndAbortUpload checks that the upload uploadId of key is the only
// multipart upload in the bucket and aborts it
func checkAndAbortUpload(client *s3.Client, bucket, key, uploadId string) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	res, err := client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
		Bucket: &bucket,
	})
	cancel()
	if err != nil {
		return err
	}
	if len(res.Uploads) != 1 || getString(res.Uploads[0].Key) != key ||
		getString(res.Uploads[0].UploadId) != uploadId {
		return fmt.Errorf("expected the upload %v of %v to be listed, instead got %+v",
			uploadId, key, res.Uploads)
	}

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	_, err = client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket:   &bucket,
		Key:      &key,
		UploadId: &uploadId,
	})
	cancel()
	return err
}

// getStoredContentEncoding returns the Content-Encoding stored for an object,
// reporting an absent header as the empty string.
func getStoredContentEncoding(s3client *s3.Client, bucket, object string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	out, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &bucket,
		Key:    &object,
	})
	cancel()
	if err != nil {
		return "", err
	}
	if out.ContentEncoding == nil {
		return "", nil
	}

	return *out.ContentEncoding, nil
}

// multipartFormBody returns a multipart/form-data body with a text field and
// a file part, as a browser or fetch(FormData) builds one, and its
// Content-Type, boundary included.
func multipartFormBody() ([]byte, string, error) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	if err := w.WriteField("key", "value"); err != nil {
		return nil, "", err
	}
	part, err := w.CreateFormFile("file", "file.bin")
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write([]byte("file content")); err != nil {
		return nil, "", err
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}

	return body.Bytes(), w.FormDataContentType(), nil
}

// checkObjectDataAndContentType checks that an object holds data and that its
// stored Content-Type is contentType.
func checkObjectDataAndContentType(s3client *s3.Client, bucket, key string, data []byte, contentType string) error {
	if err := checkObjectData(s3client, bucket, key, "", data); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	out, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &bucket,
		Key:    &key,
	})
	cancel()
	if err != nil {
		return err
	}
	if got := getString(out.ContentType); got != contentType {
		return fmt.Errorf("expected the stored Content-Type of %v to be %q, instead got %q",
			key, contentType, got)
	}

	return nil
}

// Settings of the races between uploads and deletes of objects that share
// their parent directories. A delete only removes a directory that no other
// object is in, so the workers share their directories in pairs: with more
// workers to a directory, it would hardly ever be empty.
const (
	siblingRaceWorkers    = 32
	siblingRaceIterations = 50
)

// parentRaceGroupSize is the number of workers that share a parent key in
// PutObject_race_with_parent_object_deletes: one uploads the object at the
// key, the rest upload objects under it.
const parentRaceGroupSize = 2

// siblingRaceKey returns the key of an iteration of a worker: it shares its
// parent directories with the keys of one other worker, and the top level
// one with the keys of all workers.
func siblingRaceKey(worker, iteration int) string {
	return fmt.Sprintf("race/%d/a/b/c/d/e/w%d-%d", worker/2, worker, iteration)
}

// raceWorkers runs fn for each iteration of each of the workers, the
// workers concurrently with each other.
func raceWorkers(workers, iterations int, fn func(worker, iteration int) error) error {
	eg := errgroup.Group{}
	for w := range workers {
		eg.Go(func() error {
			for i := range iterations {
				if err := fn(w, i); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return eg.Wait()
}

// deleteKeyVersions deletes every version and delete marker of key
func deleteKeyVersions(s3client *s3.Client, bucket, key string) error {
	for range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
			Bucket: &bucket,
			Prefix: &key,
		})
		cancel()
		if err != nil {
			return fmt.Errorf("list object versions %v: %w", key, err)
		}
		var versionIds []*string
		for _, v := range out.Versions {
			if getString(v.Key) == key {
				versionIds = append(versionIds, v.VersionId)
			}
		}
		for _, v := range out.DeleteMarkers {
			if getString(v.Key) == key {
				versionIds = append(versionIds, v.VersionId)
			}
		}
		if len(versionIds) == 0 {
			return nil
		}
		for _, versionId := range versionIds {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:    &bucket,
				Key:       &key,
				VersionId: versionId,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("delete %v version %v: %w", key, getString(versionId), err)
			}
		}
	}
	return fmt.Errorf("versions of %v are still listed after their deletes", key)
}

// siblingRaceData returns the data uploaded at key: it differs per key, so
// that reading back another object is told apart.
func siblingRaceData(key string) []byte {
	return bytes.Repeat([]byte(key+"\n"), 16)
}

// checkObjectData checks that the object at key holds data. An upload that
// succeeded must be readable right away.
func checkObjectData(s3client *s3.Client, bucket, key, versionId string, data []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	input := &s3.GetObjectInput{
		Bucket: &bucket,
		Key:    &key,
	}
	if versionId != "" {
		input.VersionId = &versionId
	}
	out, err := s3client.GetObject(ctx, input)
	if err != nil {
		return fmt.Errorf("get %v after a successful upload: %w", key, err)
	}
	defer out.Body.Close()
	got, err := io.ReadAll(out.Body)
	if err != nil {
		return fmt.Errorf("read %v: %w", key, err)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("get %v: expected the uploaded data %q, instead got %q", key, data, got)
	}
	return nil
}

// putGetDeleteRace runs workers that each upload an object with upload, read
// it back and delete it, over and over. keyFn gives the key of an iteration of
// a worker: the keys are distinct, but share their parent directories. A
// delete removes the parent directories of its object that hold no other
// object, while other uploads are about to place their objects there.
func putGetDeleteRace(s3client *s3.Client, bucket string, keyFn func(worker, iteration int) string, upload func(key string, data []byte) error) error {
	return raceWorkers(siblingRaceWorkers, siblingRaceIterations, func(w, i int) error {
		key := keyFn(w, i)
		data := siblingRaceData(key)
		if err := upload(key, data); err != nil {
			return fmt.Errorf("upload %v: %w", key, err)
		}
		if err := checkObjectData(s3client, bucket, key, "", data); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &key,
		})
		cancel()
		if err != nil {
			return fmt.Errorf("delete %v: %w", key, err)
		}
		return nil
	})
}

// requestBodyLimit is the limit S3 sets the body of an action that takes it
// whole, with the request that reaches the action.
type requestBodyLimit struct {
	method string
	// object addresses the request to an object rather than the bucket
	object bool
	query  string
	// headers route the request to the action
	headers map[string]string
	// limit is the largest body accepted, in bytes
	limit int
	// err is the error a larger body is refused with, MaxMessageLengthExceeded
	// when nil
	err s3err.S3Error
}

func (l requestBodyLimit) path(bucket string) string {
	path := bucket
	if l.object {
		path += "/my-obj"
	}
	if l.query != "" {
		path += "?" + l.query
	}

	return path
}

func (l requestBodyLimit) tooLarge() s3err.S3Error {
	if l.err != nil {
		return l.err
	}

	return s3err.GetMaxMessageLengthExceeded(int64(l.limit))
}

// checkRequestBodyLimit checks that the action takes a body of exactly its
// limit, and refuses one byte more. The size check comes before anything the
// action does with the body, so neither the object nor the upload the requests
// name has to exist.
func checkRequestBodyLimit(s *S3Conf, bucket string, l requestBodyLimit) error {
	// a blank document of the limit passes the size check, to be refused by
	// the action for what it is
	resp, err := sendBodyLimitRequest(s, l, bucket, bytes.Repeat([]byte(" "), l.limit), false)
	if err != nil {
		return err
	}
	if err := checkNotHTTPResponseApiErr(resp, l.tooLarge()); err != nil {
		return fmt.Errorf("a body of the limit: %w", err)
	}

	return checkRequestBodyRefused(s, bucket, l)
}

// checkRequestBodyRefused checks that the action refuses a body one byte past
// its limit, sent with a Content-Length, chunked, and as the head of a body
// its Content-Length declares far larger.
func checkRequestBodyRefused(s *S3Conf, bucket string, l requestBodyLimit) error {
	body := bytes.Repeat([]byte(" "), l.limit+1)
	for _, chunked := range []bool{false, true} {
		resp, err := sendBodyLimitRequest(s, l, bucket, body, chunked)
		if err != nil {
			return err
		}
		if err := checkHTTPResponseApiErr(resp, l.tooLarge()); err != nil {
			return fmt.Errorf("a body past the limit (chunked: %v): %w", chunked, err)
		}
	}

	req, err := createSignedReq(l.method, s.endpoint, l.path(bucket), s.awsID, s.awsSecret,
		"s3", s.awsRegion, "UNSIGNED-PAYLOAD", nil, time.Now(), l.headers)
	if err != nil {
		return err
	}
	// the gateway reads up to 8 KiB of a body ahead of the handlers, whatever
	// its limit, and waits for it
	resp, err := sendPartialBody(s, req, 1<<30, bytes.Repeat([]byte(" "), max(l.limit+1, 8<<10)))
	if err != nil {
		return err
	}
	if err := checkHTTPResponseApiErr(resp, l.tooLarge()); err != nil {
		return fmt.Errorf("a body declared past the limit: %w", err)
	}

	return nil
}

// sendBodyLimitRequest sends the action a signed request carrying body. A
// chunked body is sent with UNSIGNED-PAYLOAD, as a client that does not know
// the length of its body up front does not know its hash either.
func sendBodyLimitRequest(s *S3Conf, l requestBodyLimit, bucket string, body []byte, chunked bool) (*http.Response, error) {
	payloadHash := ""
	signedBody := body
	if chunked {
		payloadHash = "UNSIGNED-PAYLOAD"
		signedBody = nil
	}
	req, err := createSignedReq(l.method, s.endpoint, l.path(bucket), s.awsID, s.awsSecret,
		"s3", s.awsRegion, payloadHash, signedBody, time.Now(), l.headers)
	if err != nil {
		return nil, err
	}
	if chunked {
		// an unknown length makes net/http frame the body as chunked
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = -1
		req.GetBody = nil
	}

	return s.httpClient.Do(req)
}

// sendPartialBody sends req declaring a body of declared bytes, but carries
// only body, then shuts down the write side of the connection and reads the
// response.
func sendPartialBody(s *S3Conf, req *http.Request, declared int64, body []byte) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()

	addr := req.URL.Host
	if req.URL.Port() == "" {
		port := "80"
		if req.URL.Scheme == "https" {
			port = "443"
		}
		addr = net.JoinHostPort(req.URL.Hostname(), port)
	}

	var conn net.Conn
	var err error
	if req.URL.Scheme == "https" {
		dialer := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: s.tlsStatus}}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to %v: %w", addr, err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}

	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = declared
	// Request.Write sends the headers and the body, then fails because the
	// body is shorter than ContentLength. That failure is the point, so only
	// a failed flush counts.
	bw := bufio.NewWriter(conn)
	_ = req.Write(bw)
	if err := bw.Flush(); err != nil {
		return nil, fmt.Errorf("send the request: %w", err)
	}

	// Both *net.TCPConn and *tls.Conn can shut down just their write side.
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		return nil, fmt.Errorf("close the write side: %w", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return nil, fmt.Errorf("read the response: %w", err)
	}
	// the body is read off the connection before it's closed
	respBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read the response body: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(respBody))

	return resp, nil
}

// checkNotHTTPResponseApiErr fails if resp is the error unexpected.
func checkNotHTTPResponseApiErr(resp *http.Response, unexpected s3err.S3Error) error {
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return err
	}

	var errResp APIErrorResponse
	if xml.Unmarshal(body, &errResp) != nil {
		// not an error response at all
		return nil
	}
	apiErr := unexpected.BaseError()
	if errResp.Code == apiErr.Code && errResp.Message == apiErr.Description {
		return fmt.Errorf("unexpected %v error: %s", apiErr.Code, body)
	}

	return nil
}

// httpDateFormat writes a date in one format, and tells whether S3 parses
// that format in the header the date is sent in.
type httpDateFormat struct {
	name   string
	format func(time.Time) string
	parsed bool
}

// conditionalReadDateFormats are the If-Modified-Since and
// If-Unmodified-Since date formats: the three HTTP-date forms and the
// IMF-fixdate with a UTC zone or a numeric offset are parsed, an RFC 3339
// date and a value that isn't a date are ignored, so the precondition
// doesn't apply.
var conditionalReadDateFormats = []httpDateFormat{
	{"IMF-fixdate", func(t time.Time) string { return t.UTC().Format(http.TimeFormat) }, true},
	{"RFC 850", func(t time.Time) string { return t.UTC().Format("Monday, 02-Jan-06 15:04:05 GMT") }, true},
	{"asctime", func(t time.Time) string { return t.UTC().Format(time.ANSIC) }, true},
	{"IMF-fixdate UTC zone", func(t time.Time) string { return t.UTC().Format("Mon, 02 Jan 2006 15:04:05 UTC") }, true},
	{"IMF-fixdate numeric offset", func(t time.Time) string { return t.In(time.FixedZone("", 3600)).Format(time.RFC1123Z) }, true},
	{"RFC 3339", func(t time.Time) string { return t.UTC().Format(time.RFC3339) }, false},
	{"not a date", func(time.Time) string { return "not-a-date" }, false},
}

// testCopySourceDateFormats copies to path with an
// x-amz-copy-source-if-modified-since equal to the source Last-Modified and
// an x-amz-copy-source-if-unmodified-since a second before it, in each of
// the conditionalReadDateFormats. A parsed date fails the copy, an ignored
// one lets it through.
func testCopySourceDateFormats(s *S3Conf, s3client *s3.Client, bucket, path string) error {
	key := "my-obj"
	_, err := putObjectWithData(10, &s3.PutObjectInput{
		Bucket: &bucket,
		Key:    &key,
	}, s3client)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	head, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &bucket,
		Key:    &key,
	})
	cancel()
	if err != nil {
		return err
	}
	lastModified := *head.LastModified

	for _, format := range conditionalReadDateFormats {
		for _, test := range []struct {
			header string
			date   time.Time
			err    s3err.S3Error
		}{
			{"X-Amz-Copy-Source-If-Modified-Since", lastModified,
				s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfModifiedSince)},
			{"X-Amz-Copy-Source-If-Unmodified-Since", lastModified.Add(-time.Second),
				s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfUnmodifiedSince)},
		} {
			value := format.format(test.date)
			req, err := createSignedReq(http.MethodPut, s.endpoint, path, s.awsID, s.awsSecret,
				"s3", s.awsRegion, "", nil, time.Now(), map[string]string{
					"X-Amz-Copy-Source": fmt.Sprintf("%s/%s", bucket, key),
					test.header:         value,
				})
			if err != nil {
				return err
			}
			resp, err := s.httpClient.Do(req)
			if err != nil {
				return err
			}

			if format.parsed {
				if err := checkHTTPResponseApiErr(resp, test.err); err != nil {
					return fmt.Errorf("%s %s %q: %w", format.name, test.header, value, err)
				}
				continue
			}

			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return err
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("%s %s %q: expected the date to be ignored, instead got %v: %s",
					format.name, test.header, value, resp.StatusCode, body)
			}
		}
	}

	return nil
}

// uploadPartsWithData creates a multipart upload of key and uploads a part
// of random data for each of sizes. It returns the upload ID, the uploaded
// parts and their data.
func uploadPartsWithData(client *s3.Client, bucket, key string, sizes []int64, opts ...mpOpt) (string, []types.Part, [][]byte, error) {
	cfg := new(mpCfg)
	for _, opt := range opts {
		opt(cfg)
	}

	mp, err := createMp(client, bucket, key, opts...)
	if err != nil {
		return "", nil, nil, err
	}
	uploadId := *mp.UploadId

	var partHasher hash.Hash
	if cfg.checksumAlgorithm != "" {
		partHasher, err = NewHasher(cfg.checksumAlgorithm)
		if err != nil {
			return uploadId, nil, nil, err
		}
	}

	parts := make([]types.Part, 0, len(sizes))
	data := make([][]byte, 0, len(sizes))
	for i, size := range sizes {
		body := make([]byte, size)
		rand.Read(body)

		partNumber := int32(i + 1)
		input := &s3.UploadPartInput{
			Bucket:            &bucket,
			Key:               &key,
			UploadId:          &uploadId,
			PartNumber:        &partNumber,
			Body:              bytes.NewReader(body),
			ChecksumAlgorithm: cfg.checksumAlgorithm,
		}
		if partHasher != nil {
			partHasher.Reset()
			partHasher.Write(body)
			checksum := base64.StdEncoding.EncodeToString(partHasher.Sum(nil))
			setUploadPartChecksum(input, cfg.checksumAlgorithm, &checksum)
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := client.UploadPart(ctx, input)
		cancel()
		if err != nil {
			return uploadId, nil, nil, err
		}

		part := types.Part{
			ETag:       out.ETag,
			PartNumber: &partNumber,
			Size:       &size,
		}
		setPartChecksum(&part, cfg.checksumAlgorithm, getUploadPartChecksum(out, cfg.checksumAlgorithm))

		parts = append(parts, part)
		data = append(data, body)
	}

	return uploadId, parts, data, nil
}

// completeMp completes the multipart upload with the given parts
func completeMp(client *s3.Client, bucket, key, uploadId string, parts []types.Part) (*s3.CompleteMultipartUploadOutput, error) {
	completed := make([]types.CompletedPart, 0, len(parts))
	for _, part := range parts {
		completed = append(completed, completedPartFromPart(part))
	}

	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	return client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   &bucket,
		Key:      &key,
		UploadId: &uploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: completed,
		},
	})
}

// getPart sends a GetPart request and reads the part it returns
func getPart(client *s3.Client, input *s3.GetPartInput, optFns ...func(*s3.Options)) (*s3.GetPartOutput, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()

	out, err := client.GetPart(ctx, input, optFns...)
	if err != nil {
		return nil, nil, err
	}
	defer out.Body.Close()

	body, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("read the part: %w", err)
	}

	return out, body, nil
}

// checkPart checks that a GetPart response is the whole uploaded part: its
// data, its ETag and the status of its upload
func checkPart(out *s3.GetPartOutput, body []byte, part types.Part, data []byte, status types.MultipartUploadStatus) error {
	if !isSameData(body, data) {
		return fmt.Errorf("part %v: the data differs from what was uploaded: got %v bytes, expected %v", getInt32(part.PartNumber), len(body), len(data))
	}
	if getString(out.ETag) != getString(part.ETag) {
		return fmt.Errorf("part %v: expected the ETag to be %v, instead got %v", getInt32(part.PartNumber), getString(part.ETag), getString(out.ETag))
	}
	if out.MultipartUploadStatus != status {
		return fmt.Errorf("part %v: expected the upload status to be %v, instead got %v", getInt32(part.PartNumber), status, out.MultipartUploadStatus)
	}
	if out.ContentLength == nil || *out.ContentLength != int64(len(data)) {
		return fmt.Errorf("part %v: expected the content length to be %v, instead got %v", getInt32(part.PartNumber), len(data), out.ContentLength)
	}
	if out.ContentRange != nil {
		return fmt.Errorf("part %v: expected no content range, instead got %v", getInt32(part.PartNumber), *out.ContentRange)
	}
	if getString(out.AcceptRanges) != "bytes" {
		return fmt.Errorf("part %v: expected accept ranges to be bytes, instead got %q", getInt32(part.PartNumber), getString(out.AcceptRanges))
	}
	if out.StorageClass != types.StorageClassStandard {
		return fmt.Errorf("part %v: expected the storage class to be %v, instead got %v", getInt32(part.PartNumber), types.StorageClassStandard, out.StorageClass)
	}

	return nil
}

// ifMatchTimeResult is what S3 makes of an x-amz-if-match-*-time date.
type ifMatchTimeResult int

const (
	// ifMatchTimeExact parses to the instant written.
	ifMatchTimeExact ifMatchTimeResult = iota
	// ifMatchTimeYearAsWritten parses with its two-digit year read as
	// written, so the date never matches and its precondition fails.
	ifMatchTimeYearAsWritten
	// ifMatchTimeInvalid fails the request with Invalid Date.
	ifMatchTimeInvalid
)

// ifMatchTimeFormat writes an x-amz-if-match-*-time date in one format.
type ifMatchTimeFormat struct {
	name   string
	format func(time.Time) string
	result ifMatchTimeResult
}

// ifMatchTimeDateFormats are x-amz-if-match-last-modified-time and
// x-amz-if-match-initiated-time date formats, as S3 reads them: RFC 2822
// dates with names in any case, RFC 822 zones and comments, full day and
// month names with a GMT or Z zone, RFC 850 and asctime dates.
var ifMatchTimeDateFormats = []ifMatchTimeFormat{
	{"IMF-fixdate", func(t time.Time) string { return t.UTC().Format(http.TimeFormat) }, ifMatchTimeExact},
	{"RFC 850", func(t time.Time) string { return t.UTC().Format("Monday, 02-Jan-06 15:04:05 GMT") }, ifMatchTimeExact},
	{"asctime", func(t time.Time) string { return t.UTC().Format(time.ANSIC) }, ifMatchTimeExact},
	{"IMF-fixdate lowercase", func(t time.Time) string { return strings.ToLower(t.UTC().Format(http.TimeFormat)) }, ifMatchTimeExact},
	{"IMF-fixdate numeric offset", func(t time.Time) string { return t.In(time.FixedZone("", 3600)).Format(time.RFC1123Z) }, ifMatchTimeExact},
	{"IMF-fixdate PST zone", func(t time.Time) string {
		return t.In(time.FixedZone("PST", -8*3600)).Format("Mon, 02 Jan 2006 15:04:05 MST")
	}, ifMatchTimeExact},
	{"IMF-fixdate lowercase EDT zone", func(t time.Time) string {
		return strings.ToLower(t.In(time.FixedZone("EDT", -4*3600)).Format("Mon, 02 Jan 2006 15:04:05 MST"))
	}, ifMatchTimeExact},
	{"IMF-fixdate two-digit year", func(t time.Time) string { return t.UTC().Format("Mon, 02 Jan 06 15:04:05 GMT") }, ifMatchTimeExact},
	{"IMF-fixdate no weekday", func(t time.Time) string { return t.UTC().Format("02 Jan 2006 15:04:05 GMT") }, ifMatchTimeExact},
	{"IMF-fixdate full weekday", func(t time.Time) string { return t.UTC().Format("Monday, 02 Jan 2006 15:04:05 GMT") }, ifMatchTimeExact},
	{"IMF-fixdate full month", func(t time.Time) string { return t.UTC().Format("Mon, 02 January 2006 15:04:05 GMT") }, ifMatchTimeExact},
	{"IMF-fixdate comment", func(t time.Time) string { return t.UTC().Format(http.TimeFormat) + " (comment)" }, ifMatchTimeExact},
	{"IMF-fixdate repeated spaces", func(t time.Time) string { return t.UTC().Format("Mon,  02  Jan  2006  15:04:05  GMT") }, ifMatchTimeExact},
	{"RFC 850 four-digit year", func(t time.Time) string { return t.UTC().Format("Monday, 02-Jan-2006 15:04:05 GMT") }, ifMatchTimeExact},
	{"RFC 850 abbreviated weekday", func(t time.Time) string { return t.UTC().Format("Mon, 02-Jan-06 15:04:05 GMT") }, ifMatchTimeExact},
	{"RFC 850 one-digit day", func(t time.Time) string { return t.UTC().Format("Monday, 2-Jan-06 15:04:05 GMT") }, ifMatchTimeExact},
	{"RFC 850 no comma", func(t time.Time) string { return t.UTC().Format("Monday 02-Jan-2006 15:04:05 GMT") }, ifMatchTimeExact},
	{"RFC 850 Z zone", func(t time.Time) string { return t.UTC().Format("Monday, 02-Jan-2006 15:04:05 Z") }, ifMatchTimeExact},
	{"asctime lowercase", func(t time.Time) string { return strings.ToLower(t.UTC().Format(time.ANSIC)) }, ifMatchTimeExact},
	{"asctime full names", func(t time.Time) string { return t.UTC().Format("Monday January _2 15:04:05 2006") }, ifMatchTimeExact},
	{"IMF-fixdate full weekday two-digit year", func(t time.Time) string {
		return t.UTC().Format("Monday, 02 Jan 06 15:04:05 GMT")
	}, ifMatchTimeYearAsWritten},
	{"RFC 850 Z zone two-digit year", func(t time.Time) string { return t.UTC().Format("Monday, 02-Jan-06 15:04:05 Z") }, ifMatchTimeYearAsWritten},
	{"asctime two-digit year", func(t time.Time) string { return t.UTC().Format("Mon Jan _2 15:04:05 06") }, ifMatchTimeYearAsWritten},
	{"IMF-fixdate UTC zone", func(t time.Time) string { return t.UTC().Format("Mon, 02 Jan 2006 15:04:05 UTC") }, ifMatchTimeInvalid},
	{"IMF-fixdate wrong weekday", func(t time.Time) string {
		return t.UTC().Add(24*time.Hour).Format("Mon") + t.UTC().Format(", 02 Jan 2006 15:04:05 GMT")
	}, ifMatchTimeInvalid},
	{"IMF-fixdate comment before the zone", func(t time.Time) string {
		return t.UTC().Format("Mon, 02 Jan 2006 15:04:05") + " (comment) GMT"
	}, ifMatchTimeInvalid},
	{"IMF-fixdate full weekday PST zone", func(t time.Time) string {
		return t.In(time.FixedZone("PST", -8*3600)).Format("Monday, 02 Jan 2006 15:04:05 MST")
	}, ifMatchTimeInvalid},
	{"RFC 850 PST zone", func(t time.Time) string {
		return t.In(time.FixedZone("PST", -8*3600)).Format("Monday, 02-Jan-06 15:04:05 MST")
	}, ifMatchTimeInvalid},
	{"RFC 850 lowercase gmt", func(t time.Time) string { return t.UTC().Format("Monday, 02-Jan-06 15:04:05") + " gmt" }, ifMatchTimeInvalid},
	{"RFC 3339", func(t time.Time) string { return t.UTC().Format(time.RFC3339) }, ifMatchTimeInvalid},
	{"not a date", func(time.Time) string { return "not-a-date" }, ifMatchTimeInvalid},
	{"empty", func(time.Time) string { return "" }, ifMatchTimeInvalid},
}

// sendGetPartRequest sends a signed GET of the object with the query string
// and the headers as given, for the GetPart requests the SDK can't build
func sendGetPartRequest(s *S3Conf, bucket, key, query string, headers map[string]string) (*http.Response, error) {
	req, err := createSignedReq(http.MethodGet, s.endpoint,
		fmt.Sprintf("%v/%v?%v", bucket, key, query), s.awsID, s.awsSecret,
		"s3", s.awsRegion, "", nil, time.Now(), headers)
	if err != nil {
		return nil, err
	}

	return s.httpClient.Do(req)
}

// overLimitTags returns 51 bucket tags, the last one with the given key
func overLimitTags(key string) []types.Tag {
	tags := make([]types.Tag, 0, 51)
	for i := range 50 {
		tags = append(tags, types.Tag{Key: getPtr(fmt.Sprintf("key-%v", i)), Value: getPtr("value")})
	}

	return append(tags, types.Tag{Key: &key, Value: getPtr("value")})
}
