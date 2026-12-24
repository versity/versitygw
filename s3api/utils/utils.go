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

package utils

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

var (
	bucketNameRegexp   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]+[a-z0-9]$`)
	bucketNameIpRegexp = regexp.MustCompile(`^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$`)
	// AWS region codes, such as us-east-1, us-gov-west-1 or eusc-de-east-1
	awsRegionRegexp = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]+)+-[0-9]+$`)
)

var strictBucketNameValidation atomic.Bool

func init() {
	strictBucketNameValidation.Store(true)
}

func SetBucketNameValidationStrict(strict bool) {
	strictBucketNameValidation.Store(strict)
}

// maximum allowed size (2 KB) for all user-defined
// object metadata combined, excluded the 'x-amz-meta-' prefix
const maxMetadataSize = 2048

func ValidateWebsiteRedirectLocation(location string) error {
	if location == "" || strings.HasPrefix(location, "http://") ||
		strings.HasPrefix(location, "https://") || strings.HasPrefix(location, "/") {
		return nil
	}

	debuglogger.Logf("invalid website redirect location: %q", location)
	return s3err.GetAPIError(s3err.ErrInvalidRedirectLocation)
}

// GetUserMetaData extracts user metadata from headers with the "x-amz-meta-" prefix.
// Keys are normalized to lowercase and duplicate headers are merged as
// comma-separated values. The total metadata size is validated against the
// 2 KB S3 limit.
func GetUserMetaData(headers *fasthttp.RequestHeader) (map[string]string, error) {
	metadata := make(map[string]string)
	var metadataSize int

	headers.DisableNormalizing()
	defer headers.EnableNormalizing()

	for key, value := range headers.AllInOrder() {
		hKey := string(key)
		if strings.HasPrefix(strings.ToLower(hKey), "x-amz-meta-") {
			trimmedKey := strings.ToLower(hKey[11:])
			headerValue := string(value)

			if existingVal, ok := metadata[trimmedKey]; ok {
				// S3 combines multiple metadata headers with the same key.
				// For example:
				//   x-amz-meta-Key: value1
				//   x-amz-meta-kEy: value2
				//   x-amz-meta-keY: value3
				//
				// These are merged into a single lowercased key with the values
				// joined as a comma-separated list:
				//   key: value1,value2,value3
				metadataSize += len(headerValue) + 1
				metadata[trimmedKey] = existingVal + "," + headerValue
			} else {
				metadataSize += len(trimmedKey) + len(headerValue)
				metadata[trimmedKey] = headerValue
			}

			if metadataSize > maxMetadataSize {
				debuglogger.Logf("total meta headers size exceeded the maximum allowed: (size): %v, (max): %v", metadataSize, maxMetadataSize)
				return nil, s3err.GetMetadataTooLargeErr(metadataSize, maxMetadataSize)
			}
		}
	}

	return metadata, nil
}

func ExtractMetadataFromFields(fields map[string]string) (map[string]string, error) {
	metadata := make(map[string]string)
	var metadataSize int

	for key, value := range fields {
		if !strings.HasPrefix(key, "x-amz-meta-") {
			continue
		}

		trimmedKey := key[11:]
		metadataSize += len(trimmedKey) + len(value)
		if metadataSize > maxMetadataSize {
			debuglogger.Logf("total meta headers size exceeded the maximum allowed: (size): %v, (max): %v", metadataSize, maxMetadataSize)
			return nil, s3err.GetMetadataTooLargeErr(metadataSize, maxMetadataSize)
		}

		metadata[trimmedKey] = value
	}

	return metadata, nil
}

func SetMetaHeaders(ctx fiber.Ctx, meta map[string]string) {
	ctx.Response().Header.DisableNormalizing()
	for key, val := range meta {
		ctx.Response().Header.Set(fmt.Sprintf("x-amz-meta-%s", key), val)
	}
	ctx.Response().Header.EnableNormalizing()
}

// LimiterType represents the name of a pagination limiter parameter.
type LimiterType string

const (
	// Standard S3 limiters
	LimiterTypeMaxKeys          = "max-keys"           // ListObjects, ListObjectVersions
	LimiterTypeMaxParts         = "max-parts"          // ListParts
	LimiterTypeMaxUploads       = "max-uploads"        // ListMultipartUploads
	LimiterTypePartNumberMarker = "part-number-marker" // ListParts(partNumberMarker)
	LimiterTypeVersionsMaxKeys  = "versions_max_keys"  // ListObjectVersions (internal alias mapped to max-keys)
	LimiterTypeMaxBuckets       = "max-buckets"        // ListBuckets
)

const (
	// Default values applied when the limiter is missing.
	defaultMaxBuckets = int32(10000)
	defaultMaxLimiter = int32(1000)
)

// ParseMaxLimiter parses and validates the pagination limiter
//   - Empty value → return default depending on limiter type.
//   - Non-numeric or out-of-range → return the corresponding InvalidArgument error.
//   - Negative values → return specific negative-value errors per limiter type.
//   - Values above defaultMaxLimiter are clamped.
//   - The versions_max_keys limiter is normalized to max-keys for validation.
func ParseMaxLimiter(limiter string, lt LimiterType) (int32, error) {
	if limiter == "" {
		// Use per-type default when no limiter is provided.
		if lt == LimiterTypeMaxBuckets {
			return defaultMaxBuckets, nil
		}
		return defaultMaxLimiter, nil
	}

	num, err := parseLimiterInt(limiter, lt)
	if err != nil {
		return 0, err
	}

	// max-buckets has distinct range rules and errors.
	if lt == LimiterTypeMaxBuckets {
		if num < 1 || num > int64(defaultMaxBuckets) {
			debuglogger.Logf("invalid max-buckets: %v", num)
			return 0, s3err.GetInvalidArgumentErr(s3err.InvalidArgMaxBuckets, limiter)
		}
		return int32(num), nil
	}

	// Negative values violate limiter semantics.
	if num < 0 {
		logArg := lt
		if logArg == LimiterTypeVersionsMaxKeys {
			logArg = LimiterTypeMaxKeys
		}

		debuglogger.Logf("negative %s provided: %v\n", logArg, num)

		// versions_max_keys uses the MaxKeys negative error.
		if lt == LimiterTypeVersionsMaxKeys {
			return 0, s3err.GetInvalidArgumentErr(s3err.InvalidArgNegativeMaxKeys, limiter)
		}

		return 0, s3err.GetInvalidArgNegativeMaxLimiter(string(lt), limiter)
	}

	// Clamp excessive limiters to defaultMaxLimiter.
	if num > int64(defaultMaxLimiter) {
		num = int64(defaultMaxLimiter)
	}
	return int32(num), nil
}

// ValidateLimiterInteger returns the InvalidArgument error ParseMaxLimiter
// gives a limiter that is set but isn't a 32-bit integer, without checking
// its range.
func ValidateLimiterInteger(limiter string, lt LimiterType) error {
	if limiter == "" {
		return nil
	}
	_, err := parseLimiterInt(limiter, lt)
	return err
}

func parseLimiterInt(limiter string, lt LimiterType) (int64, error) {
	num, err := strconv.ParseInt(limiter, 10, 32)
	if err != nil {
		// versions_max_keys follows max-keys error semantics.
		if lt == LimiterTypeVersionsMaxKeys {
			lt = LimiterTypeMaxKeys
		}
		debuglogger.Logf("invalid %s provided: %s\n", lt, limiter)
		return 0, s3err.GetInvalidArgMaxLimiter(string(lt), limiter)
	}
	return num, nil
}

type CustomHeader struct {
	Key   string
	Value string
}

func SetResponseHeaders(ctx fiber.Ctx, headers []CustomHeader) {
	for _, header := range headers {
		ctx.Set(header.Key, header.Value)
	}
}

// Streams the response body by chunks
func StreamResponseBody(ctx fiber.Ctx, rdr io.ReadCloser, bodysize int) {
	if ctx.RequestCtx().IsTLS() {
		if f, ok := rdr.(*os.File); ok && bodysize >= 0 {
			// fasthttp gives a file to the write buffer's ReadFrom, which is
			// the small copy, and never calls the file's WriteTo. So send
			// the file as a plain reader. It stops at bodysize, as fasthttp
			// does for a file, which may have grown since its size was
			// measured.
			rdr = &backend.FileSectionReadCloser{R: io.LimitReader(f, int64(bodysize)), F: f}
		}
		// A body with its own WriteTo already writes large chunks, but
		// fasthttp only calls it when the size is known.
		if _, ok := rdr.(io.WriterTo); !ok || bodysize < 0 {
			rdr = &tlsBody{rdr}
		}
	}
	// SetBodyStream will call Close() on the reader when the stream is done
	// since rdr is a ReadCloser
	ctx.RequestCtx().SetBodyStream(rdr, bodysize)
}

// DefaultTLSBodyBufferSize is the default size in bytes of the buffer a
// response body is copied through over TLS. Reads from a filesystem with an
// empty page cache, and most of all from NFS, are faster in 1 MiB reads than
// in smaller ones; larger buffers gained no more and used more memory.
const DefaultTLSBodyBufferSize = 1024 * 1024

// bodyBufPool holds the copy buffers of one size.
type bodyBufPool struct {
	size int
	pool sync.Pool
}

func newBodyBufPool(size int) *bodyBufPool {
	p := &bodyBufPool{size: size}
	p.pool.New = func() any {
		b := make([]byte, size)
		return &b
	}
	return p
}

var tlsBodyBufs atomic.Pointer[bodyBufPool]

func init() {
	tlsBodyBufs.Store(newBodyBufPool(DefaultTLSBodyBufferSize))
}

// SetTLSBodyBufferSize sets the size in bytes of the buffer each response body
// sent over TLS is copied through: the size of each read from the body and of
// each write to the TLS connection. Each body being sent holds one buffer. A
// size of zero or less restores DefaultTLSBodyBufferSize. A body already being
// sent keeps the buffer it has.
func SetTLSBodyBufferSize(size int) {
	if size <= 0 {
		size = DefaultTLSBodyBufferSize
	}
	if tlsBodyBufs.Load().size != size {
		tlsBodyBufs.Store(newBodyBufPool(size))
	}
}

// tlsBody is a response body sent over TLS. A TLS connection has no ReadFrom,
// so fasthttp copies the body through the connection's write buffer, 8 KiB at
// a time by default. fasthttp calls WriteTo instead when a body has one, and
// a write larger than that buffer goes straight to the connection.
type tlsBody struct {
	io.ReadCloser
}

// SupportsBodyWriteTo lets fasthttp use WriteTo for a body of unknown size
// too, which it only does for a body that says WriteTo reads as Read does.
func (*tlsBody) SupportsBodyWriteTo() bool { return true }

// WriteTo is a plain read/write loop because io.CopyBuffer would hand the copy
// to w's ReadFrom, which is the write buffer's small copy again.
func (b *tlsBody) WriteTo(w io.Writer) (int64, error) {
	bufs := tlsBodyBufs.Load()
	bufp := bufs.pool.Get().(*[]byte)
	defer bufs.pool.Put(bufp)

	var written int64
	for {
		n, err := b.Read(*bufp)
		if n > 0 {
			nw, werr := w.Write((*bufp)[:n])
			written += int64(nw)
			if werr != nil {
				return written, werr
			}
			if nw != n {
				return written, io.ErrShortWrite
			}
		}
		if err == io.EOF {
			return written, nil
		}
		if err != nil {
			return written, err
		}
	}
}

func IsValidBucketName(bucket string) bool {
	if !strictBucketNameValidation.Load() {
		return true
	}

	if len(bucket) < 3 || len(bucket) > 63 {
		debuglogger.Logf("bucket name length should be in 3-63 range, got: %v\n", len(bucket))
		return false
	}
	// Checks to contain only digits, lowercase letters, dot, hyphen.
	// Checks to start and end with only digits and lowercase letters.
	if !bucketNameRegexp.MatchString(bucket) {
		debuglogger.Logf("invalid bucket name: %v\n", bucket)
		return false
	}
	// Checks not to be a valid IP address
	if bucketNameIpRegexp.MatchString(bucket) {
		debuglogger.Logf("bucket name is an ip address: %v\n", bucket)
		return false
	}
	return true
}

// expiration time window
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/RESTAuthentication.html#RESTAuthenticationTimeStamp
const timeExpirationSec = 15 * 60 // seconds

func ValidateDate(date time.Time) error {
	now := time.Now().UTC()
	diff := date.Unix() - now.Unix()

	// Checks the dates difference to be within allotted window
	if diff > timeExpirationSec || diff < -timeExpirationSec {
		return s3err.GetRequestTimeTooSkewedErr(date.Format(iso8601Format), now.Format(time.RFC3339), timeExpirationSec*1000)
	}

	return nil
}

func ParseDeleteObjects(objs []types.ObjectIdentifier) (result []string) {
	for _, obj := range objs {
		result = append(result, *obj.Key)
	}

	return
}

func FilterObjectAttributes(attrs map[s3response.ObjectAttributes]struct{}, output s3response.GetObjectAttributesResponse) s3response.GetObjectAttributesResponse {
	// These properties shouldn't appear in the final response body
	output.LastModified = nil
	output.VersionId = nil
	output.DeleteMarker = nil

	if _, ok := attrs[s3response.ObjectAttributesEtag]; !ok {
		output.ETag = nil
	}
	if _, ok := attrs[s3response.ObjectAttributesObjectParts]; !ok {
		output.ObjectParts = nil
	}
	if _, ok := attrs[s3response.ObjectAttributesObjectSize]; !ok {
		output.ObjectSize = nil
	}
	if _, ok := attrs[s3response.ObjectAttributesStorageClass]; !ok {
		output.StorageClass = ""
	}
	if _, ok := attrs[s3response.ObjectAttributesChecksum]; !ok {
		output.Checksum = nil
	}

	return output
}

func ParseObjectAttributes(ctx fiber.Ctx) (map[s3response.ObjectAttributes]struct{}, error) {
	attrs := map[s3response.ObjectAttributes]struct{}{}
	var err error
	for key, value := range ctx.Request().Header.All() {
		if string(key) == "X-Amz-Object-Attributes" {
			if len(value) == 0 {
				break
			}
			oattrs := strings.SplitSeq(string(value), ",")
			for a := range oattrs {
				attr := s3response.ObjectAttributes(a)
				if !attr.IsValid() {
					debuglogger.Logf("invalid object attribute: %v\n", attr)
					err = s3err.GetInvalidArgumentErr(s3err.InvalidArgObjectAttributes, string(value))
					break
				}
				attrs[attr] = struct{}{}
			}
		}
	}

	if err != nil {
		return nil, err
	}

	if len(attrs) == 0 {
		debuglogger.Logf("empty get object attributes")
		return nil, s3err.GetAPIError(s3err.ErrObjectAttributesInvalidHeader)
	}

	return attrs, nil
}

type objLockCfg struct {
	RetainUntilDate time.Time
	ObjectLockMode  types.ObjectLockMode
	LegalHoldStatus types.ObjectLockLegalHoldStatus
}

// ParsObjectLockHdrs parses and validates the Object Lock headers of an
// object write. A header sent with an empty value is validated, not ignored.
// Whether a header is sent is told by its name: fasthttp may hold an empty
// value as a nil slice, so Peek returning nil doesn't mean it is absent.
func ParsObjectLockHdrs(ctx fiber.Ctx) (*objLockCfg, error) {
	return parseObjectLockParams(func(name string) (string, bool) {
		values := ctx.Request().Header.PeekAll(name)
		if len(values) == 0 {
			return "", false
		}
		return string(values[0]), true
	})
}

// ParseObjectLockFields parses and validates the Object Lock fields of a
// browser-based POST upload form, whose field names are lowercase. A field
// sent with an empty value is validated, not ignored.
func ParseObjectLockFields(fields map[string]string) (*objLockCfg, error) {
	return parseObjectLockParams(func(name string) (string, bool) {
		value, ok := fields[name]
		return value, ok
	})
}

// parseObjectLockParams validates the Object Lock parameters get returns, in
// the order S3 checks them: the mode and the retain until date are set
// together or not at all, then the legal hold, the date and the mode values.
// The date is kept to the millisecond, the precision S3 stores.
func parseObjectLockParams(get func(name string) (string, bool)) (*objLockCfg, error) {
	legalHold, hasLegalHold := get("x-amz-object-lock-legal-hold")
	mode, hasMode := get("x-amz-object-lock-mode")
	date, hasDate := get("x-amz-object-lock-retain-until-date")

	if hasDate && !hasMode {
		debuglogger.Logf("the missing x-amz-object-lock-mode is required with x-amz-object-lock-retain-until-date")
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgMissingObjectLockMode, "")
	}
	if hasMode && !hasDate {
		debuglogger.Logf("the missing x-amz-object-lock-retain-until-date is required with x-amz-object-lock-mode")
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgMissingObjectLockRetainDate, "")
	}

	legalHoldStatus := types.ObjectLockLegalHoldStatus(legalHold)
	if hasLegalHold && legalHoldStatus != types.ObjectLockLegalHoldStatusOff && legalHoldStatus != types.ObjectLockLegalHoldStatusOn {
		debuglogger.Logf("invalid object lock legal hold status: %q", legalHold)
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgLegalHoldStatus, legalHold)
	}

	var retainUntilDate time.Time
	if hasDate {
		// the date and time separator and the UTC designator are case
		// insensitive
		rDate, err := time.Parse(time.RFC3339, strings.ToUpper(date))
		if err != nil {
			debuglogger.Logf("failed to parse retain until date: %v", err)
			return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgRetainUntilDate, date)
		}
		if rDate.Before(time.Now()) {
			debuglogger.Logf("expired retain until date: %v", rDate.Format(time.RFC3339))
			return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgPastObjectLockRetainDate, date)
		}
		retainUntilDate = rDate.UTC().Truncate(time.Millisecond)
	}

	lockMode := types.ObjectLockMode(mode)
	if hasMode && lockMode != types.ObjectLockModeCompliance && lockMode != types.ObjectLockModeGovernance {
		debuglogger.Logf("invalid object lock mode: %q", mode)
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgObjectLockMode, mode)
	}

	return &objLockCfg{
		RetainUntilDate: retainUntilDate,
		ObjectLockMode:  lockMode,
		LegalHoldStatus: legalHoldStatus,
	}, nil
}

func IsValidOwnership(val types.ObjectOwnership) bool {
	switch val {
	case types.ObjectOwnershipBucketOwnerEnforced:
		return true
	case types.ObjectOwnershipBucketOwnerPreferred:
		return true
	case types.ObjectOwnershipObjectWriter:
		return true
	default:
		debuglogger.Logf("invalid object ownership: %v\n", val)
		return false
	}
}

type ChecksumValues map[types.ChecksumAlgorithm]string

// Headers concatinates checksum algorithm by prefixing each
// with 'x-amz-checksum-'
// e.g.
// "x-amz-checksum-crc64nvme, x-amz-checksum-sha1"
func (cv ChecksumValues) Headers() string {
	var result strings.Builder
	isFirst := false

	for key := range cv {
		if !isFirst {
			result.WriteString(", ")
		}
		result.WriteString(fmt.Sprintf("x-amz-checksum-%v", strings.ToLower(string(key))))
	}
	return result.String()
}

// ParseCalculatedChecksumHeaders parses and validates x-amz-checksum-x header keys
// e.g x-amz-checksum-crc32, x-amz-checksum-sha256 ...
func ParseCalculatedChecksumHeaders(ctx fiber.Ctx) (ChecksumValues, error) {
	checksums := ChecksumValues{}

	var hdrErr error
	// Parse and validate checksum headers
	for key, value := range ctx.Request().Header.All() {
		// only check the headers with 'X-Amz-Checksum-' prefix
		if !strings.HasPrefix(string(key), "X-Amz-Checksum-") {
			continue
		}
		//  "X-Amz-Checksum-Type" and "X-Amz-Checksum-Algorithm" aren't considered
		// as invalid values, even if the s3 action doesn't expect these headers
		switch string(key) {
		case "X-Amz-Checksum-Type", "X-Amz-Checksum-Algorithm":
			continue
		}

		algo := types.ChecksumAlgorithm(strings.ToUpper(strings.TrimPrefix(string(key), "X-Amz-Checksum-")))
		err := IsChecksumAlgorithmValid(algo)
		if err != nil {
			debuglogger.Logf("invalid checksum header: %s\n", key)
			hdrErr = s3err.GetAPIError(s3err.ErrInvalidChecksumHeader)
			break
		}

		checksums[algo] = string(value)
	}

	if hdrErr != nil {
		return checksums, hdrErr
	}

	if len(checksums) > 1 {
		debuglogger.Logf("multiple checksum headers provided: %v\n", checksums.Headers())
		return checksums, s3err.GetAPIError(s3err.ErrMultipleChecksumHeaders)
	}

	return checksums, nil
}

// HasPayloadIntegrityCheck reports whether an upload carries an integrity
// check of its body: a Content-MD5 header, an x-amz-checksum-* header, or an
// x-amz-checksum-* trailer. A payload hash, signed or not, and chunk
// signatures don't count as one.
func HasPayloadIntegrityCheck(ctx fiber.Ctx) bool {
	if len(ctx.Request().Header.Peek("Content-Md5")) != 0 {
		return true
	}
	if strings.HasPrefix(strings.ToLower(ctx.Get("X-Amz-Trailer")), "x-amz-checksum-") {
		return true
	}
	for key := range ctx.Request().Header.All() {
		switch k := string(key); {
		case k == "X-Amz-Checksum-Type", k == "X-Amz-Checksum-Algorithm":
		case strings.HasPrefix(k, "X-Amz-Checksum-"):
			return true
		}
	}
	return false
}

// ParseCalculatedChecksumFields parses and validates object POST checksum fields
func ParseCalculatedChecksumFields(fields map[string]string) (ChecksumValues, error) {
	checksums := ChecksumValues{}

	var hdrErr error
	// Parse and validate checksum headers
	for key, value := range fields {
		// only check the headers with 'X-Amz-Checksum-' prefix
		if !strings.HasPrefix(key, "x-amz-checksum-") {
			continue
		}
		//  "x-amz-checksum-type" and "x-amz-checksum-algorithm" aren't considered
		// as invalid values, even if the s3 action doesn't expect these headers
		switch key {
		case "x-amz-checksum-type", "x-amz-checksum-algorithm":
			continue
		}

		algo := types.ChecksumAlgorithm(strings.ToUpper(strings.TrimPrefix(key, "x-amz-checksum-")))
		err := IsChecksumAlgorithmValid(algo)
		if err != nil {
			debuglogger.Logf("invalid checksum field: %s\n", key)
			hdrErr = s3err.GetAPIError(s3err.ErrInvalidChecksumHeader)
			break
		}

		checksums[algo] = value
	}

	if hdrErr != nil {
		return checksums, hdrErr
	}

	if len(checksums) > 1 {
		debuglogger.Logf("multiple checksum headers provided: %v\n", checksums.Headers())
		return checksums, s3err.GetAPIError(s3err.ErrMultipleChecksumHeaders)
	}

	for al, val := range checksums {
		if !IsValidChecksum(val, al) {
			return checksums, s3err.GetInvalidChecksumHeaderErr(fmt.Sprintf("x-amz-checksum-%v", strings.ToLower(string(al))))
		}
	}

	return checksums, nil
}

// ParseCompleteMpChecksumHeaders parses and validates
// the 'CompleteMultipartUpload' x-amz-checksum-x headers
// by supporting both 'checksum' and 'checksum-<part_length>' formats
func ParseCompleteMpChecksumHeaders(ctx fiber.Ctx) (ChecksumValues, error) {
	// first parse/validate 'x-amz-checksum-x' headers
	checksums, err := ParseCalculatedChecksumHeaders(ctx)
	if err != nil {
		return checksums, err
	}

	for al, val := range checksums {
		algo := strings.ToLower(string(al))
		if al != types.ChecksumAlgorithmCrc64nvme {
			chParts := strings.Split(val, "-")
			if len(chParts) > 2 {
				debuglogger.Logf("invalid checksum header: x-amz-checksum-%s: %s", algo, val)
				return checksums, s3err.GetInvalidChecksumHeaderErr(fmt.Sprintf("x-amz-checksum-%v", algo))
			}
			if len(chParts) == 2 {
				_, err := strconv.ParseInt(chParts[1], 10, 32)
				if err != nil {
					debuglogger.Logf("invalid checksum header: x-amz-checksum-%s: %s", algo, val)
					return checksums, s3err.GetInvalidChecksumHeaderErr(fmt.Sprintf("x-amz-checksum-%v", algo))
				}
				val = chParts[0]
			}
		}
		if !IsValidChecksum(val, al) {
			return checksums, s3err.GetInvalidChecksumHeaderErr(fmt.Sprintf("x-amz-checksum-%v", algo))
		}
	}

	return checksums, nil
}

// ParseChecksumHeadersAndSdkAlgo parses/validates 'x-amz-sdk-checksum-algorithm' and
// 'x-amz-checksum-x' precalculated request headers
func ParseChecksumHeadersAndSdkAlgo(ctx fiber.Ctx) (types.ChecksumAlgorithm, ChecksumValues, error) {
	sdkAlgorithm := types.ChecksumAlgorithm(strings.ToUpper(ctx.Get("X-Amz-Sdk-Checksum-Algorithm")))
	err := IsChecksumAlgorithmValid(sdkAlgorithm)
	if err != nil {
		debuglogger.Logf("invalid checksum algorithm: %v\n", sdkAlgorithm)
		return "", nil, err
	}

	checksums, err := ParseCalculatedChecksumHeaders(ctx)
	if err != nil {
		return sdkAlgorithm, checksums, err
	}

	trailer := strings.ToUpper(ctx.Get("X-Amz-Trailer"))

	if len(checksums) != 0 && trailer != "" {
		// both x-amz-trailer and one of x-amz-checksum-* is not allowed
		debuglogger.Logf("x-amz-checksum-* header is used with x-amz-trailer: trailer: %s", trailer)
		return sdkAlgorithm, checksums, s3err.GetAPIError(s3err.ErrMultipleChecksumHeaders)
	}

	trailerAlgo := strings.TrimPrefix(trailer, "X-AMZ-CHECKSUM-")

	if sdkAlgorithm != "" {
		if len(checksums) == 0 && trailerAlgo == "" {
			// in case x-amz-sdk-algorithm is specified, but no corresponging
			// x-amz-checksum-* or x-amz-trailer is sent
			debuglogger.Logf("'x-amz-sdk-checksum-algorithm : %s' is used without corresponding x-amz-checksum-* header", sdkAlgorithm)
			return sdkAlgorithm, checksums, s3err.GetAPIError(s3err.ErrChecksumSDKAlgoMismatch)
		}

		if trailerAlgo != "" && string(sdkAlgorithm) != trailerAlgo {
			// x-amz-sdk-checksum-algorithm and x-amz-trailer should match
			debuglogger.Logf("x-amz-sdk-checksum-algorithm: (%s) and x-amz-trailer: (%s) doesn't match", sdkAlgorithm, trailerAlgo)
			return sdkAlgorithm, checksums, s3err.GetInvalidChecksumHeaderErr("x-amz-sdk-checksum-algorithm")
		}
	}

	if trailerAlgo != "" {
		sdkAlgorithm = types.ChecksumAlgorithm(trailerAlgo)
	}

	for al, val := range checksums {
		if !IsValidChecksum(val, al) {
			return sdkAlgorithm, checksums, s3err.GetInvalidChecksumHeaderErr(fmt.Sprintf("x-amz-checksum-%v", strings.ToLower(string(al))))
		}

		// If any other checksum value is provided,
		// rather than x-amz-sdk-checksum-algorithm
		if sdkAlgorithm != "" && sdkAlgorithm != al {
			return sdkAlgorithm, checksums, s3err.GetInvalidChecksumHeaderErr("x-amz-sdk-checksum-algorithm")
		}
		sdkAlgorithm = al
	}

	return sdkAlgorithm, checksums, nil
}

var checksumLengths = map[types.ChecksumAlgorithm]int{
	types.ChecksumAlgorithmCrc32:     4,
	types.ChecksumAlgorithmCrc32c:    4,
	types.ChecksumAlgorithmCrc64nvme: 8,
	types.ChecksumAlgorithmMd5:       16,
	types.ChecksumAlgorithmSha1:      20,
	types.ChecksumAlgorithmSha256:    32,
	types.ChecksumAlgorithmSha512:    64,
	types.ChecksumAlgorithmXxhash64:  8,
	types.ChecksumAlgorithmXxhash3:   8,
	types.ChecksumAlgorithmXxhash128: 16,
}

func IsValidChecksum(checksum string, algorithm types.ChecksumAlgorithm) bool {
	decoded, err := base64.StdEncoding.DecodeString(checksum)
	if err != nil {
		debuglogger.Logf("failed to parse checksum base64: %v\n", err)
		return false
	}

	expectedLength, exists := checksumLengths[algorithm]
	if !exists {
		debuglogger.Logf("unknown checksum algorithm: %v\n", algorithm)
		return false
	}

	isValid := len(decoded) == expectedLength
	if !isValid {
		debuglogger.Logf("decoded checksum length: (expected): %v, (got): %v\n", expectedLength, len(decoded))
	}

	return isValid
}

func IsChecksumAlgorithmValid(alg types.ChecksumAlgorithm) error {
	alg = types.ChecksumAlgorithm(strings.ToUpper(string(alg)))
	if alg != "" &&
		alg != types.ChecksumAlgorithmCrc32 &&
		alg != types.ChecksumAlgorithmCrc32c &&
		alg != types.ChecksumAlgorithmSha1 &&
		alg != types.ChecksumAlgorithmSha256 &&
		alg != types.ChecksumAlgorithmCrc64nvme &&
		alg != types.ChecksumAlgorithmSha512 &&
		alg != types.ChecksumAlgorithmMd5 &&
		alg != types.ChecksumAlgorithmXxhash64 &&
		alg != types.ChecksumAlgorithmXxhash3 &&
		alg != types.ChecksumAlgorithmXxhash128 {
		debuglogger.Logf("invalid checksum algorithm: %v\n", alg)
		return s3err.GetAPIError(s3err.ErrInvalidChecksumAlgorithm)
	}

	return nil
}

// Validates the provided checksum type
func IsChecksumTypeValid(t types.ChecksumType) error {
	if t != "" &&
		t != types.ChecksumTypeComposite &&
		t != types.ChecksumTypeFullObject {
		debuglogger.Logf("invalid checksum type: %v\n", t)
		return s3err.GetInvalidChecksumHeaderErr("x-amz-checksum-type")
	}
	return nil
}

type checksumTypeSchema map[types.ChecksumType]struct{}
type checksumSchema map[types.ChecksumAlgorithm]checksumTypeSchema

// A table defining the checksum algorithm/type support
var checksumMap checksumSchema = checksumSchema{
	types.ChecksumAlgorithmCrc32: checksumTypeSchema{
		types.ChecksumTypeComposite:  struct{}{},
		types.ChecksumTypeFullObject: struct{}{},
		"":                           struct{}{},
	},
	types.ChecksumAlgorithmCrc32c: checksumTypeSchema{
		types.ChecksumTypeComposite:  struct{}{},
		types.ChecksumTypeFullObject: struct{}{},
		"":                           struct{}{},
	},
	types.ChecksumAlgorithmSha1: checksumTypeSchema{
		types.ChecksumTypeComposite: struct{}{},
		"":                          struct{}{},
	},
	types.ChecksumAlgorithmSha256: checksumTypeSchema{
		types.ChecksumTypeComposite: struct{}{},
		"":                          struct{}{},
	},
	types.ChecksumAlgorithmCrc64nvme: checksumTypeSchema{
		types.ChecksumTypeFullObject: struct{}{},
		"":                           struct{}{},
	},
	types.ChecksumAlgorithmSha512: checksumTypeSchema{
		types.ChecksumTypeComposite: struct{}{},
		"":                          struct{}{},
	},
	types.ChecksumAlgorithmMd5: checksumTypeSchema{
		types.ChecksumTypeComposite: struct{}{},
		"":                          struct{}{},
	},
	types.ChecksumAlgorithmXxhash64: checksumTypeSchema{
		types.ChecksumTypeComposite: struct{}{},
		"":                          struct{}{},
	},
	types.ChecksumAlgorithmXxhash3: checksumTypeSchema{
		types.ChecksumTypeComposite: struct{}{},
		"":                          struct{}{},
	},
	types.ChecksumAlgorithmXxhash128: checksumTypeSchema{
		types.ChecksumTypeComposite: struct{}{},
		"":                          struct{}{},
	},
	// Both could be empty
	"": checksumTypeSchema{
		"": struct{}{},
	},
}

// Checks if checksum type and algorithm are supported together
func checkChecksumTypeAndAlgo(algo types.ChecksumAlgorithm, t types.ChecksumType) error {
	typeSchema := checksumMap[algo]
	_, ok := typeSchema[t]
	if !ok {
		debuglogger.Logf("checksum type and algorithm mismatch: (type): %v, (algorithm): %v\n", t, algo)
		return s3err.GetChecksumSchemaMismatchErr(algo, t)
	}

	return nil
}

// Parses and validates the x-amz-checksum-algorithm and x-amz-checksum-type headers
func ParseCreateMpChecksumHeaders(ctx fiber.Ctx) (types.ChecksumAlgorithm, types.ChecksumType, error) {
	algo := types.ChecksumAlgorithm(strings.ToUpper(ctx.Get("x-amz-checksum-algorithm")))
	if err := IsChecksumAlgorithmValid(algo); err != nil {
		return "", "", err
	}

	chType := types.ChecksumType(strings.ToUpper(ctx.Get("x-amz-checksum-type")))
	if err := IsChecksumTypeValid(chType); err != nil {
		return "", "", err
	}

	// Verify if checksum algorithm is provided, if
	// checksum type is specified
	if chType != "" && algo == "" {
		debuglogger.Logf("checksum type can only be used with checksum algorithm: (type): %v\n", chType)
		return algo, chType, s3err.GetAPIError(s3err.ErrChecksumTypeWithAlgo)
	}

	// Verify if the checksum type is supported for
	// the provided checksum algorithm
	if err := checkChecksumTypeAndAlgo(algo, chType); err != nil {
		return algo, chType, err
	}

	// x-amz-checksum-type defaults to COMPOSITE
	// if x-amz-checksum-algorithm is set except
	// for the CRC64NVME algorithm: it defaults to FULL_OBJECT
	if algo != "" && chType == "" {
		if algo == types.ChecksumAlgorithmCrc64nvme {
			chType = types.ChecksumTypeFullObject
		} else {
			chType = types.ChecksumTypeComposite
		}
	}

	return algo, chType, nil
}

// Parses and validates tagging
func ParseTagging(data []byte, kind backend.TagSetKind) (map[string]string, error) {
	// the tags are decoded as pointers to tell a missing
	// Key or Value element from an empty one
	var tagging struct {
		Tags []types.Tag `xml:"TagSet>Tag"`
	}
	err := xml.Unmarshal(data, &tagging)
	if err != nil {
		debuglogger.Logf("invalid taggging: %s", data)
		return nil, s3err.GetAPIError(s3err.ErrMalformedXML)
	}

	tagSet, err := backend.ParseTagSet(tagging.Tags, kind)
	if err != nil {
		debuglogger.Logf("invalid tagging: %v", err)
		return nil, err
	}

	return tagSet, nil
}

// ConvertTaggingXMLToQueryString parses object tagging XML and converts it into the
// x-amz-tagging query-string form expected by PutObject requests.
func ConvertTaggingXMLToQueryString(data []byte) (string, error) {
	tags, err := ParseTagging(data, backend.ObjectTagSet)
	if err != nil {
		return "", err
	}

	values := url.Values{}
	for key, value := range tags {
		values.Set(key, value)
	}

	return values.Encode(), nil
}

// Returns the provided string pointer
func GetStringPtr(str string) *string {
	if str == "" {
		return nil
	}

	return &str
}

// Converts any type to a string pointer
func ConvertToStringPtr[T any](val T) *string {
	str := fmt.Sprint(val)
	if str == "" {
		return nil
	}
	return &str
}

// Converts any pointer to a string pointer
func ConvertPtrToStringPtr[T any](val *T) *string {
	if val == nil {
		return nil
	}
	str := fmt.Sprint(*val)
	return &str
}

// FormatRetainUntilDate formats an Object Lock retain until date for a
// response header: in UTC to the millisecond, with the milliseconds left
// out when they are zero.
func FormatRetainUntilDate(date *time.Time) *string {
	if date == nil || date.IsZero() {
		return nil
	}

	d := date.UTC().Truncate(time.Millisecond)
	layout := "2006-01-02T15:04:05.000Z"
	if d.Nanosecond() == 0 {
		layout = "2006-01-02T15:04:05Z"
	}

	formatted := d.Format(layout)
	return &formatted
}

// Formats the date with the given formatting and returns a string pointer
func FormatDatePtrToString(date *time.Time, format string) *string {
	if date == nil {
		return nil
	}
	if date.IsZero() {
		return nil
	}

	formatted := date.UTC().Format(format)
	return &formatted
}

// GetInt64 returns the value of int64 pointer
func GetInt64(n *int64) int64 {
	if n == nil {
		return 0
	}

	return *n
}

// ValidateCopySource parses and validates the copy-source of be
func ValidateCopySource(input string, be backend.Backend) error {
	bucket, object, _, err := backend.ParseCopySource(input)
	if err != nil {
		debuglogger.Logf("invalid copy source %q: %v", input, err)
		return err
	}

	if !IsValidBucketName(bucket) {
		debuglogger.Logf("invalid copy source bucket: %s", bucket)
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceBucket, input)
	}

	if !IsObjectNameValid(object, be) {
		debuglogger.Logf("invalid copy source object: %s", object)
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceObject, object)
	}

	return nil
}

// GetQueryParam returns a pointer to the query parameter value if it exists
func GetQueryParam(ctx fiber.Ctx, key string) *string {
	value := ctx.Query(key)
	if value == "" {
		return nil
	}
	return &value
}

// ValidateVersionId ensures the versionId query parameter, if specified, isn't
// empty. S3 rejects both "?versionId=" and the valueless "?versionId" form, and
// rejects the request if any of the repeated values is empty.
func ValidateVersionId(ctx fiber.Ctx) error {
	for _, val := range ctx.Request().URI().QueryArgs().PeekMulti("versionId") {
		if len(val) == 0 {
			debuglogger.Logf("empty versionId query parameter")
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyVersionId, "")
		}
	}

	return nil
}

// getPartUnsupportedHeaders are the request headers GetPart rejects: it
// takes no preconditions and no encryption parameters
var getPartUnsupportedHeaders = []string{
	"if-match",
	"if-modified-since",
	"if-none-match",
	"if-unmodified-since",
	"if-range",
	"x-amz-server-side-encryption",
	"x-amz-server-side-encryption-aws-kms-key-id",
	"x-amz-server-side-encryption-bucket-key-enabled",
	"x-amz-server-side-encryption-context",
	"x-amz-server-side-encryption-customer-algorithm",
	"x-amz-server-side-encryption-customer-key",
	"x-amz-server-side-encryption-customer-key-md5",
	"x-amz-copy-source",
}

// getPartUnsupportedQueryParams are the query parameters GetPart rejects: a
// part is addressed by its upload, and its response headers can't be
// overridden
var getPartUnsupportedQueryParams = []string{
	"response-cache-control",
	"response-content-disposition",
	"response-content-encoding",
	"response-content-language",
	"response-content-type",
	"response-expires",
	"versionId",
}

// ValidateGetPartParams rejects the request headers and the query
// parameters GetPart doesn't take, sent with an empty value too. A header is
// reported before a query parameter.
func ValidateGetPartParams(ctx fiber.Ctx) error {
	for _, header := range getPartUnsupportedHeaders {
		// fasthttp may hold an empty value as a nil slice, so whether the
		// header is sent is told by the values sent with its name
		values := ctx.Request().Header.PeekAll(header)
		if len(values) != 0 {
			debuglogger.Logf("unsupported request header: %v", header)
			return s3err.GetUnsupportedHeaderErr(header, string(values[0]))
		}
	}

	queryArgs := ctx.Request().URI().QueryArgs()
	for _, param := range getPartUnsupportedQueryParams {
		if queryArgs.Has(param) {
			debuglogger.Logf("unsupported query parameter: %v", param)
			return s3err.GetUnsupportedQueryParamErr(param, ctx.Query(param))
		}
	}

	return nil
}

// ValidateCopyObjectRangeHeaders returns the error S3 gives a CopyObject
// sent with a range header, an empty one included: CopyObject copies a whole
// object, and a part of an object is copied with UploadPartCopy.
// x-amz-copy-source-range is reported before Range, with the first value sent.
func ValidateCopyObjectRangeHeaders(ctx fiber.Ctx) error {
	for _, hdr := range []struct {
		name string
		code s3err.InvalidArgErrorCode
	}{
		{"X-Amz-Copy-Source-Range", s3err.InvalidArgCopyObjectCopySourceRangeHeader},
		{"Range", s3err.InvalidArgCopyObjectRangeHeader},
	} {
		// fasthttp may hold an empty value as a nil slice, so whether the
		// header is sent is told by the values sent with its name
		values := ctx.Request().Header.PeekAll(hdr.name)
		if len(values) != 0 {
			debuglogger.Logf("copy object with a %v header: %s", hdr.name, values[0])
			return s3err.GetInvalidArgumentErr(hdr.code, string(values[0]))
		}
	}
	return nil
}

// ApplyOverride returns the override value if it exists and status is 200, otherwise returns original
func ApplyOverride(original, override *string) *string {
	if override != nil {
		return override
	}
	return original
}

// GenerateObjectLocation generates the object location path-styled or host-styled
// depending on the gateway configuration
func GenerateObjectLocation(ctx fiber.Ctx, virtualDomain, bucket, object string) string {
	scheme := ctx.Scheme()
	host := ctx.Host()

	// escape the object name
	obj := url.PathEscape(object)

	if virtualDomain != "" && strings.Contains(host, virtualDomain) && strings.Contains(host, bucket) {
		// the host already contains the bucket name
		return fmt.Sprintf("%s://%s/%s", scheme, host, obj)
	}

	return fmt.Sprintf(
		"%s://%s/%s/%s",
		scheme,
		host,
		bucket,
		obj,
	)
}

func NewTLSListener(network string, address string, getCertificateFunc func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (net.Listener, error) {
	config := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: getCertificateFunc,
	}

	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(ln, config), nil
}

// MergeDeleteObjectsResult builds the final DeleteObjects response,
// preserving the order objects were requested in across both the Deleted
// and Error lists. objects is the full request; checkErrs is
// VerifyObjectsAccess's per-object result for it (nil entries were sent to
// the backend); backendResult is the backend's response for just those.
//
// The backend's own Deleted/Error order is not assumed to match the order
// its objects were sent in, so objects are matched back to their backend
// result by identity (key + version) rather than by position, with a FIFO
// queue per identity to keep duplicate keys in the same request each paired
// with their own result. versionID is "" for a keyed (unversioned) delete,
// matching how both the request and every backend's response represent "no
// version specified" — as a nil pointer.
func MergeDeleteObjectsResult(objects []types.ObjectIdentifier, checkErrs []error, backendResult s3response.DeleteResult) s3response.DeleteResult {
	type objectKey struct{ key, versionID string }

	deletedByKey := make(map[objectKey][]types.DeletedObject, len(backendResult.Deleted))
	for _, d := range backendResult.Deleted {
		k := objectKey{backend.GetStringFromPtr(d.Key), backend.GetStringFromPtr(d.VersionId)}
		deletedByKey[k] = append(deletedByKey[k], d)
	}
	errorByKey := make(map[objectKey][]types.Error, len(backendResult.Error))
	for _, e := range backendResult.Error {
		k := objectKey{backend.GetStringFromPtr(e.Key), backend.GetStringFromPtr(e.VersionId)}
		errorByKey[k] = append(errorByKey[k], e)
	}

	var result s3response.DeleteResult
	for i, obj := range objects {
		if checkErrs[i] != nil {
			result.Error = append(result.Error, s3err.ObjectDeleteError(obj.Key, obj.VersionId, checkErrs[i]))
			continue
		}

		k := objectKey{backend.GetStringFromPtr(obj.Key), backend.GetStringFromPtr(obj.VersionId)}
		if queue := deletedByKey[k]; len(queue) > 0 {
			result.Deleted = append(result.Deleted, queue[0])
			deletedByKey[k] = queue[1:]
			continue
		}
		if queue := errorByKey[k]; len(queue) > 0 {
			result.Error = append(result.Error, queue[0])
			errorByKey[k] = queue[1:]
		}
	}

	return result
}

func DetectResourceType(ctx fiber.Ctx) s3err.ResourceType {
	path := ctx.Path()
	if path == "" || path == "/" {
		return s3err.ResourceTypeService
	}

	path = strings.TrimPrefix(path, "/")
	_, rest, found := strings.Cut(path, "/")
	if !found {
		return s3err.ResourceTypeBucket
	}
	if rest == "" {
		return s3err.ResourceTypeBucket
	}

	return s3err.ResourceTypeObject
}

// SetRegionMismatchHeader reports the region the request should have been
// signed for in the x-amz-bucket-region response header, when err is a signing
// region mismatch. HEAD requests carry no response body, so the header is the
// only channel through which a client can discover the gateway region and
// retry against it, which is how the aws sdks recover from the mismatch.
func SetRegionMismatchHeader(ctx fiber.Ctx, err error) {
	rerr, ok := err.(s3err.RegionMismatchError)
	if !ok {
		return
	}

	region := rerr.ExpectedRegion()
	if region == "" {
		return
	}

	ctx.Response().Header.Set("x-amz-bucket-region", region)
}

// ValidateLocationConstraint checks a CreateBucket location constraint. The
// global endpoint serves us-east-1 and takes no constraint; any other
// region is a region specific endpoint and requires the constraint to name it.
func ValidateLocationConstraint(constraint *string, region string) error {
	if region == "us-east-1" {
		if constraint != nil {
			debuglogger.Logf("invalid location constraint: %s", *constraint)
			return s3err.GetInvalidLocationConstraintErr(*constraint)
		}

		return nil
	}

	if constraint == nil {
		debuglogger.Logf("missing location constraint for region %s", region)
		return s3err.GetIllegalLocationConstraintErr("")
	}

	if *constraint != region {
		debuglogger.Logf("illegal location constraint %s for region %s", *constraint, region)
		return s3err.GetIllegalLocationConstraintErr(*constraint)
	}

	return nil
}

// ValidateBucketRegion checks a ListBuckets bucket-region value. Every bucket
// lives in the gateway region, so like an S3 regional endpoint the gateway
// rejects any other region, matching it case-insensitively.
func ValidateBucketRegion(bucketRegion, region string) error {
	if strings.EqualFold(bucketRegion, region) {
		return nil
	}
	if !awsRegionRegexp.MatchString(strings.ToLower(bucketRegion)) {
		return s3err.GetInvalidArgBucketRegion(bucketRegion)
	}
	return s3err.GetInvalidArgumentErr(s3err.InvalidArgBucketRegionEndpoint, "")
}

// AwsChunkedEncoding is the coding a client announces when it frames a body in
// aws-chunked, as the SDKs do to carry a trailing checksum.
const AwsChunkedEncoding = "aws-chunked"

// HasAwsChunkedEncoding reports whether a Content-Encoding value carries the
// aws-chunked token.
func HasAwsChunkedEncoding(contentEncoding string) bool {
	for _, coding := range strings.Split(contentEncoding, ",") {
		if strings.EqualFold(strings.TrimSpace(coding), AwsChunkedEncoding) {
			return true
		}
	}

	return false
}

// ParseContentEncoding returns the Content-Encoding to store for a request,
// dropping the aws-chunked token unless the request declares a non streaming
// payload type in x-amz-content-sha256.
//
// S3 keys this on the declaration alone. A streaming payload type frames the
// body in aws-chunked, and a request that declares no payload type - a
// presigned URL, signed as UNSIGNED-PAYLOAD and carrying no header - may frame
// it too, so both drop the token. A declared hex digest or UNSIGNED-PAYLOAD
// says the body is sent as-is, so there the token is a coding the client chose
// and is stored as sent.
//
// S3 applies this to the Content-Encoding header itself, before any API sees
// it, so every controller that reads the header inherits it - including
// CopyObject and CreateMultipartUpload, which carry no body to frame. POSTObject
// takes its value from a form field and ignores the header, so it stores the
// token as sent and must not call this.
func ParseContentEncoding(ctx fiber.Ctx) string {
	contentEncoding := ctx.Get("Content-Encoding")
	payloadType := ctx.Get("X-Amz-Content-Sha256")
	if payloadType != "" && !IsStreamingPayload(payloadType) {
		return contentEncoding
	}

	codings := strings.Split(contentEncoding, ",")
	kept := make([]string, 0, len(codings))
	for _, coding := range codings {
		trimmed := strings.TrimSpace(coding)
		if trimmed == "" || strings.EqualFold(trimmed, AwsChunkedEncoding) {
			continue
		}

		kept = append(kept, trimmed)
	}

	return strings.Join(kept, ",")
}

// ParseEncodingType validates the encoding-type query parameter of the object
// listing operations. S3 accepts "url" in any letter case and echoes the value
// as sent. Any other value, including an empty one, is rejected.
func ParseEncodingType(ctx fiber.Ctx) (types.EncodingType, error) {
	if !ctx.Request().URI().QueryArgs().Has("encoding-type") {
		return "", nil
	}
	value := ctx.Query("encoding-type")
	if !strings.EqualFold(value, string(types.EncodingTypeUrl)) {
		debuglogger.Logf("invalid encoding-type: %q", value)
		return "", s3err.GetInvalidArgumentErr(s3err.InvalidArgEncodingType, value)
	}
	return types.EncodingType(value), nil
}

// s3KeyNameEscaper adjusts url.QueryEscape output to the encoding S3 uses for
// encoding-type=url: "/" and "*" stay literal and "~" is escaped. Every "%" in
// the QueryEscape output starts a full escape, so "%2A" can only come from "*".
var s3KeyNameEscaper = strings.NewReplacer("%2F", "/", "%2A", "*", "~", "%7E")

// urlEncodeString encodes a key name the way S3 does for encoding-type=url:
// as a query component, so a space becomes "+" and "+" becomes "%2B", with "/"
// and "*" left as is and "~" escaped as "%7E".
func urlEncodeString(name string) string {
	return s3KeyNameEscaper.Replace(url.QueryEscape(name))
}

// urlEncodeKeyName is the nil-safe variant of urlEncodeString.
func urlEncodeKeyName(name *string) *string {
	if name == nil {
		return nil
	}
	encoded := urlEncodeString(*name)
	return &encoded
}

// urlEncodeCommonPrefixes returns a copy of prefixes with each prefix encoded.
func urlEncodeCommonPrefixes(prefixes []types.CommonPrefix) []types.CommonPrefix {
	if prefixes == nil {
		return nil
	}
	encoded := make([]types.CommonPrefix, len(prefixes))
	for i, cp := range prefixes {
		cp.Prefix = urlEncodeKeyName(cp.Prefix)
		encoded[i] = cp
	}
	return encoded
}

// urlEncodeObjectKeys returns a copy of objects with each key encoded.
func urlEncodeObjectKeys(objects []s3response.Object) []s3response.Object {
	if objects == nil {
		return nil
	}
	encoded := make([]s3response.Object, len(objects))
	for i, obj := range objects {
		obj.Key = urlEncodeKeyName(obj.Key)
		encoded[i] = obj
	}
	return encoded
}

// urlEncodeVersionKeys returns a copy of versions with each key encoded.
func urlEncodeVersionKeys(versions []s3response.ObjectVersion) []s3response.ObjectVersion {
	if versions == nil {
		return nil
	}
	encoded := make([]s3response.ObjectVersion, len(versions))
	for i, v := range versions {
		v.Key = urlEncodeKeyName(v.Key)
		encoded[i] = v
	}
	return encoded
}

// urlEncodeDeleteMarkerKeys returns a copy of markers with each key encoded.
func urlEncodeDeleteMarkerKeys(markers []s3response.DeleteMarkerEntry) []s3response.DeleteMarkerEntry {
	if markers == nil {
		return nil
	}
	encoded := make([]s3response.DeleteMarkerEntry, len(markers))
	for i, m := range markers {
		m.Key = urlEncodeKeyName(m.Key)
		encoded[i] = m
	}
	return encoded
}

// urlEncodeUploadKeys returns a copy of uploads with each key encoded.
func urlEncodeUploadKeys(uploads []s3response.Upload) []s3response.Upload {
	if uploads == nil {
		return nil
	}
	encoded := make([]s3response.Upload, len(uploads))
	for i, u := range uploads {
		u.Key = urlEncodeString(u.Key)
		encoded[i] = u
	}
	return encoded
}

// urlEncodeUploadPrefixes returns a copy of prefixes with each prefix encoded.
func urlEncodeUploadPrefixes(prefixes []s3response.CommonPrefix) []s3response.CommonPrefix {
	if prefixes == nil {
		return nil
	}
	encoded := make([]s3response.CommonPrefix, len(prefixes))
	for i, cp := range prefixes {
		cp.Prefix = urlEncodeString(cp.Prefix)
		encoded[i] = cp
	}
	return encoded
}

// URLEncodeListObjectsResult returns res as S3 answers a ListObjects request
// with encoding-type=url: EncodingType set to the value as sent and the
// Delimiter, Marker, Prefix, NextMarker, Key and CommonPrefixes values encoded.
// The backend's values are left untouched.
func URLEncodeListObjectsResult(res s3response.ListObjectsResult, encodingType types.EncodingType) s3response.ListObjectsResult {
	res.EncodingType = encodingType
	res.Delimiter = urlEncodeKeyName(res.Delimiter)
	res.Marker = urlEncodeKeyName(res.Marker)
	res.Prefix = urlEncodeKeyName(res.Prefix)
	res.NextMarker = urlEncodeKeyName(res.NextMarker)
	res.Contents = urlEncodeObjectKeys(res.Contents)
	res.CommonPrefixes = urlEncodeCommonPrefixes(res.CommonPrefixes)
	return res
}

// URLEncodeListObjectsV2Result returns res as S3 answers a ListObjectsV2
// request with encoding-type=url: EncodingType set to the value as sent and the
// Delimiter, Prefix, StartAfter, Key and CommonPrefixes values encoded. The
// continuation tokens are opaque and stay as they are.
func URLEncodeListObjectsV2Result(res s3response.ListObjectsV2Result, encodingType types.EncodingType) s3response.ListObjectsV2Result {
	res.EncodingType = encodingType
	res.Delimiter = urlEncodeKeyName(res.Delimiter)
	res.Prefix = urlEncodeKeyName(res.Prefix)
	res.StartAfter = urlEncodeKeyName(res.StartAfter)
	res.Contents = urlEncodeObjectKeys(res.Contents)
	res.CommonPrefixes = urlEncodeCommonPrefixes(res.CommonPrefixes)
	return res
}

// xmlContinuationTokenPrefix marks a ListObjectsV2 continuation token rewritten
// because encoding/xml cannot carry the key. It is distinct from the azure
// backend's "vgw1." prefix (azTokenPrefix), so azure tokens are left unchanged.
const xmlContinuationTokenPrefix = "vgwxml1."

// EncodeContinuationToken returns token unchanged when it is valid UTF-8,
// every rune is an XML 1.0 character, and token does not already start with
// xmlContinuationTokenPrefix. Otherwise it returns that prefix plus the raw
// URL base64 of the token bytes. encoding/xml replaces invalid UTF-8 and
// non-XML-1.0 characters with U+FFFD, which is a different key, and a token
// that already has the prefix has to be wrapped so decoding it once yields
// the same text.
func EncodeContinuationToken(token string) string {
	if xml10Text(token) && !strings.HasPrefix(token, xmlContinuationTokenPrefix) {
		return token
	}
	return xmlContinuationTokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(token))
}

// DecodeContinuationToken reverses EncodeContinuationToken. A token that
// EncodeContinuationToken cannot have returned is left unchanged, so a client
// that sends an object key directly resumes after that key — except when the
// key itself is what EncodeContinuationToken returns for another key, which is
// decoded.
func DecodeContinuationToken(token string) string {
	rest, ok := strings.CutPrefix(token, xmlContinuationTokenPrefix)
	if !ok {
		return token
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	if err != nil {
		return token
	}
	// Strict still ignores CR and LF, and the payload can be a key that is
	// sent as is, so check that encoding it gives the same token.
	if EncodeContinuationToken(string(raw)) != token {
		return token
	}
	return string(raw)
}

// xml10Text reports whether encoding/xml can emit s without substituting
// U+FFFD. The ranges are the XML 1.0 Char production.
func xml10Text(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0x9 || r == 0xA || r == 0xD ||
			(r >= 0x20 && r <= 0xD7FF) ||
			(r >= 0xE000 && r <= 0xFFFD) ||
			(r >= 0x10000 && r <= 0x10FFFF) {
			continue
		}
		return false
	}
	return true
}

// URLEncodeListVersionsResult returns res as S3 answers a ListObjectVersions
// request with encoding-type=url: EncodingType set to the value as sent and the
// Delimiter, KeyMarker, NextKeyMarker, Prefix, Key (of versions and delete
// markers) and CommonPrefixes values encoded. The backend's values are left
// untouched.
func URLEncodeListVersionsResult(res s3response.ListVersionsResult, encodingType types.EncodingType) s3response.ListVersionsResult {
	res.EncodingType = encodingType
	res.Delimiter = urlEncodeKeyName(res.Delimiter)
	res.KeyMarker = urlEncodeKeyName(res.KeyMarker)
	res.NextKeyMarker = urlEncodeKeyName(res.NextKeyMarker)
	res.Prefix = urlEncodeKeyName(res.Prefix)
	res.CommonPrefixes = urlEncodeCommonPrefixes(res.CommonPrefixes)
	res.Versions = urlEncodeVersionKeys(res.Versions)
	res.DeleteMarkers = urlEncodeDeleteMarkerKeys(res.DeleteMarkers)
	return res
}

// URLEncodeListMultipartUploadsResult returns res as S3 answers a
// ListMultipartUploads request with encoding-type=url: EncodingType set to the
// value as sent and the Delimiter, KeyMarker, NextKeyMarker, Prefix, Key and
// CommonPrefixes values encoded. The backend's values are left untouched.
func URLEncodeListMultipartUploadsResult(res s3response.ListMultipartUploadsResult, encodingType types.EncodingType) s3response.ListMultipartUploadsResult {
	res.EncodingType = string(encodingType)
	res.Delimiter = urlEncodeString(res.Delimiter)
	res.KeyMarker = urlEncodeString(res.KeyMarker)
	res.NextKeyMarker = urlEncodeString(res.NextKeyMarker)
	res.Prefix = urlEncodeString(res.Prefix)
	res.Uploads = urlEncodeUploadKeys(res.Uploads)
	res.CommonPrefixes = urlEncodeUploadPrefixes(res.CommonPrefixes)
	return res
}
