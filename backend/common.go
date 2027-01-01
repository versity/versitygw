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

package backend

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/pkg/xattr"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

const (
	// this is the media type for directories in AWS and Nextcloud
	DirContentType = "application/x-directory"

	// this is the minimum allowed size for mp parts
	MinPartSize = 5 * 1024 * 1024
)

func IsValidBucketName(name string) bool { return true }

type ByBucketName []s3response.ListAllMyBucketsEntry

func (d ByBucketName) Len() int           { return len(d) }
func (d ByBucketName) Swap(i, j int)      { d[i], d[j] = d[j], d[i] }
func (d ByBucketName) Less(i, j int) bool { return d[i].Name < d[j].Name }

type ByObjectName []types.Object

func (d ByObjectName) Len() int           { return len(d) }
func (d ByObjectName) Swap(i, j int)      { d[i], d[j] = d[j], d[i] }
func (d ByObjectName) Less(i, j int) bool { return *d[i].Key < *d[j].Key }

func GetPtrFromString(str string) *string {
	if str == "" {
		return nil
	}
	return &str
}

func GetStringFromPtr(str *string) string {
	if str == nil {
		return ""
	}
	return *str
}

// HasSSEC reports whether any of the given SSE-C
// (customer-provided key) values are set.
func HasSSEC(vals ...*string) bool {
	for _, v := range vals {
		if v != nil && *v != "" {
			return true
		}
	}
	return false
}

func GetTimePtr(t time.Time) *time.Time {
	return &t
}

func TrimEtag(etag *string) *string {
	if etag == nil {
		return nil
	}

	return GetPtrFromString(strings.Trim(*etag, "\""))
}

var (
	errNotModified = s3err.GetAPIError(s3err.ErrNotModified)
)

// IsValidRange reports whether rng is a single byte range: bytes=first-last,
// bytes=first- or bytes=-suffix
func IsValidRange(rng string) bool {
	spec, ok := strings.CutPrefix(rng, "bytes=")
	if !ok {
		return false
	}
	first, last, ok := strings.Cut(spec, "-")
	if !ok || first == "" && last == "" {
		return false
	}

	var start, end int64
	var err error
	if first != "" {
		start, err = parseRangeOffset(first)
		if err != nil {
			return false
		}
	}
	if last != "" {
		end, err = parseRangeOffset(last)
		if err != nil {
			return false
		}
	}

	return first == "" || last == "" || start <= end
}

// parseRangeOffset parses an offset of a byte range, which is digits only
func parseRangeOffset(s string) (int64, error) {
	if strings.TrimLeft(s, "0123456789") != "" {
		return 0, strconv.ErrSyntax
	}
	return strconv.ParseInt(s, 10, 64)
}

// ParseObjectRange parses input range header and returns startoffset, length, isValid
// and error. If no endoffset specified, then length is set to the object size
// for invalid inputs, it returns isValid=false and error=nil
// `InvalidRange` error is returned only if startoffset is greater than the object size
func ParseObjectRange(size int64, acceptRange string) (int64, int64, bool, error) {
	// Return full object (invalid range, no error) if header empty
	if acceptRange == "" {
		return 0, size, false, nil
	}

	rangeKv := strings.Split(acceptRange, "=")
	if len(rangeKv) != 2 {
		return 0, size, false, nil
	}
	if rangeKv[0] != "bytes" { // unsupported unit -> ignore
		return 0, size, false, nil
	}

	bRange := strings.Split(rangeKv[1], "-")
	if len(bRange) != 2 { // malformed / multi-range
		return 0, size, false, nil
	}

	// Parse start; empty start indicates a suffix-byte-range-spec (e.g. bytes=-100)
	startOffset, err := strconv.ParseInt(bRange[0], 10, strconv.IntSize)
	if startOffset > int64(math.MaxInt) || startOffset < int64(math.MinInt) {
		return 0, size, false, s3err.GetInvalidRangeErr(acceptRange, size)
	}
	if err != nil && bRange[0] != "" { // invalid numeric start (non-empty) -> ignore range
		return 0, size, false, nil
	}

	// If end part missing (e.g. bytes=100-)
	if bRange[1] == "" {
		if bRange[0] == "" { // bytes=- (meaningless) -> ignore
			return 0, size, false, nil
		}
		// start beyond or at size is unsatisfiable -> error (RequestedRangeNotSatisfiable)
		if startOffset >= size {
			return 0, 0, false, s3err.GetInvalidRangeErr(acceptRange, size)
		}
		// bytes=100- => from start to end
		return startOffset, size - startOffset, true, nil
	}

	endOffset, err := strconv.ParseInt(bRange[1], 10, strconv.IntSize)
	if endOffset > int64(math.MaxInt) {
		return 0, size, false, s3err.GetInvalidRangeErr(acceptRange, size)
	}
	if err != nil { // invalid numeric end -> ignore range
		return 0, size, false, nil
	}

	// Suffix range handling (bRange[0] == "")
	if bRange[0] == "" {
		// Disallow -0 (always unsatisfiable)
		if endOffset == 0 {
			return 0, 0, false, s3err.GetInvalidRangeErr(acceptRange, size)
		}
		// For zero-sized objects any positive suffix is treated as invalid (ignored, no error)
		if size == 0 {
			return 0, size, false, nil
		}
		// Clamp to object size (request more bytes than exist -> entire object)
		endOffset = min(endOffset, size)
		return size - endOffset, endOffset, true, nil
	}

	// Normal range (start-end)
	if startOffset > endOffset { // start > end -> ignore
		return 0, size, false, nil
	}
	// Start beyond or at end of object -> error
	if startOffset >= size {
		return 0, 0, false, s3err.GetInvalidRangeErr(acceptRange, size)
	}
	// Adjust end beyond object size (trim)
	if endOffset >= size {
		endOffset = size - 1
	}
	return startOffset, endOffset - startOffset + 1, true, nil
}

// ParseCopySourceRangeSyntax parses the x-amz-copy-source-range header without
// checking it against the size of the source, and returns the first and the
// last offset. S3 rejects a malformed range before it evaluates the copy-source
// conditional headers. An empty header is valid and returns zero offsets.
func ParseCopySourceRangeSyntax(acceptRange string) (int64, int64, error) {
	if acceptRange == "" {
		return 0, 0, nil
	}

	errInvalidCopySourceRange := s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceRange, acceptRange)
	rangeKv := strings.Split(acceptRange, "=")

	if len(rangeKv) != 2 {
		return 0, 0, errInvalidCopySourceRange
	}

	if rangeKv[0] != "bytes" {
		return 0, 0, errInvalidCopySourceRange
	}

	bRange := strings.Split(rangeKv[1], "-")
	if len(bRange) != 2 {
		return 0, 0, errInvalidCopySourceRange
	}

	startOffset, err := strconv.ParseInt(bRange[0], 10, 64)
	if err != nil {
		return 0, 0, errInvalidCopySourceRange
	}

	// unlike the Range header, S3 takes no open-ended "bytes=N-" here
	endOffset, err := strconv.ParseInt(bRange[1], 10, 64)
	if err != nil {
		return 0, 0, errInvalidCopySourceRange
	}

	if endOffset < startOffset {
		return 0, 0, errInvalidCopySourceRange
	}

	return startOffset, endOffset, nil
}

// ParseCopySourceRange parses input range header and returns startoffset, length
// and error. If no range specified, then length is set to the object size
func ParseCopySourceRange(size int64, acceptRange string) (int64, int64, error) {
	if acceptRange == "" {
		return 0, size, nil
	}

	startOffset, endOffset, err := ParseCopySourceRangeSyntax(acceptRange)
	if err != nil {
		return 0, 0, err
	}

	if startOffset >= size {
		return 0, 0, s3err.GetInvalidArgExceedingRange(size)
	}

	if endOffset >= size {
		return 0, 0, s3err.GetInvalidArgExceedingRange(size)
	}

	return startOffset, endOffset - startOffset + 1, nil
}

// ParseCopySource parses the x-amz-copy-source header and returns the source
// bucket, object key and versionId, in that order. The request validation,
// the source authorization and the backend all parse the header with it, so
// the object authorized is the object read.
//
// The header is "bucket/key", optionally preceded by a "/" and followed by a
// "?versionId=" query. It is split at its first "?" before anything is
// percent-decoded, so an encoded "%3F" is part of the key and never starts
// the query. The query may only hold a single, non-empty versionId. The
// bucket and the key are percent-decoded after the split, so "%2F" separates
// them as "/" does. A header without a key returns an empty key for the
// caller to reject.
func ParseCopySource(copySourceHeader string) (string, string, string, error) {
	if copySourceHeader == "" {
		return "", "", "", s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceBucket, copySourceHeader)
	}

	source, query, hasQuery := strings.Cut(strings.TrimPrefix(copySourceHeader, "/"), "?")

	var versionId string
	if hasQuery {
		rawVersionId, ok := strings.CutPrefix(query, "versionId=")
		if !ok || strings.ContainsAny(rawVersionId, "?&") {
			return "", "", "", s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, copySourceHeader)
		}
		if rawVersionId == "" {
			return "", "", "", s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEmptyVersionId, "")
		}
		var err error
		versionId, err = url.QueryUnescape(rawVersionId)
		if err != nil {
			return "", "", "", s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, copySourceHeader)
		}
	}

	decoded, err := url.QueryUnescape(source)
	if err != nil {
		return "", "", "", s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, copySourceHeader)
	}

	srcBucket, srcObject, _ := strings.Cut(decoded, "/")
	return srcBucket, srcObject, versionId, nil
}

// UploadPartHasIntegrityCheck reports whether a part upload carries an
// integrity check of its body: Content-MD5, an x-amz-checksum-* header, or
// an x-amz-checksum-* trailer, which the body reader then carries. A part of
// a multipart upload with Object Lock parameters must carry one.
func UploadPartHasIntegrityCheck(input *s3.UploadPartInput) bool {
	if input.ContentMD5 != nil && *input.ContentMD5 != "" {
		return true
	}
	if tr, ok := input.Body.(interface{ Algorithm() string }); ok && tr.Algorithm() != "" {
		return true
	}
	for _, sum := range []*string{
		input.ChecksumCRC32,
		input.ChecksumCRC32C,
		input.ChecksumCRC64NVME,
		input.ChecksumSHA1,
		input.ChecksumSHA256,
		input.ChecksumSHA512,
		input.ChecksumMD5,
		input.ChecksumXXHASH64,
		input.ChecksumXXHASH3,
		input.ChecksumXXHASH128,
	} {
		if sum != nil && *sum != "" {
			return true
		}
	}
	return false
}

// ParseObjectTags parses the url encoded input string into
// map[string]string with unescaped key/value pair
func ParseObjectTags(tagging string) (map[string]string, error) {
	if tagging == "" {
		return nil, nil
	}

	tagSet := make(map[string]string)

	// the errors echo the whole header, so 'tagging' is left intact
	for rest := tagging; rest != ""; {
		var tag string
		tag, rest, _ = strings.Cut(rest, "&")
		// if 'tag' before the first appearance of '&' is empty continue
		if tag == "" {
			continue
		}

		key, value, found := strings.Cut(tag, "=")
		// if key is empty, but "=" is present, return invalid url encoding err
		if found && key == "" {
			return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgURLEncodedTagging, tagging)
		}

		// query unescape tag key
		key, err := url.QueryUnescape(key)
		if err != nil {
			return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgURLEncodedTagging, tagging)
		}

		// query unescape tag value
		value, err = url.QueryUnescape(value)
		if err != nil {
			return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgURLEncodedTagging, tagging)
		}

		// the tag limits apply to the unescaped key and value
		if err := validateTag(key, value, ObjectTagSet); err != nil {
			return nil, err
		}

		// duplicate keys are not allowed: return invalid url encoding err
		_, ok := tagSet[key]
		if ok {
			return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgURLEncodedTagging, tagging)
		}

		tagSet[key] = value
	}

	if len(tagSet) > 10 {
		return nil, s3err.GetAPIError(s3err.ErrObjectTaggingLimited)
	}

	return tagSet, nil
}

// ParseCreateBucketTags parses and validates the bucket
// tagging from CreateBucket input
func ParseCreateBucketTags(tagging []types.Tag) (map[string]string, error) {
	if len(tagging) == 0 {
		return nil, nil
	}

	return ParseTagSet(tagging, CreateBucketTagSet)
}

// TagSetKind is the kind of tag set being validated. S3 applies the
// reserved "aws:" key prefix differently to each of them.
type TagSetKind int

const (
	// ObjectTagSet is the tag set of an object
	ObjectTagSet TagSetKind = iota
	// BucketTagSet is the tag set of PutBucketTagging
	BucketTagSet
	// CreateBucketTagSet is the tag set of CreateBucket
	CreateBucketTagSet
)

// ParseTagSet validates the tags of an XML tag set (Tagging or
// CreateBucketConfiguration) and returns them as a key/value map.
// The tag count limit depends on the kind of the tag set.
func ParseTagSet(tags []types.Tag, kind TagSetKind) (map[string]string, error) {
	limit, limitErr := 50, s3err.ErrBucketTaggingLimited
	if kind == ObjectTagSet {
		limit, limitErr = 10, s3err.ErrObjectTaggingLimited
	}

	// a Tag without a Key or Value element fails the schema
	// validation, which precedes the checks on the tags
	for _, tag := range tags {
		if tag.Key == nil || tag.Value == nil {
			return nil, s3err.GetAPIError(s3err.ErrMalformedXML)
		}
	}

	tagSet := make(map[string]string, len(tags))

	for _, tag := range tags {
		if err := validateTag(*tag.Key, *tag.Value, kind); err != nil {
			return nil, err
		}

		// make sure there are no duplicate keys
		if _, ok := tagSet[*tag.Key]; ok {
			return nil, s3err.GetInvalidTagErr(s3err.ErrDuplicateTagKey, *tag.Key, "")
		}

		tagSet[*tag.Key] = *tag.Value
	}

	// the exact-case "aws:" prefix of bucket tag keys is checked only
	// after the whole tag set is valid, but before the tag count
	if kind != ObjectTagSet {
		for _, tag := range tags {
			if !strings.HasPrefix(*tag.Key, awsTagPrefix) {
				continue
			}

			if kind == CreateBucketTagSet {
				return nil, s3err.GetAPIError(s3err.ErrCreateBucketTagKeyAWSPrefix)
			}

			return nil, s3err.GetInvalidTagErr(s3err.ErrBucketSystemTag, *tag.Key, "")
		}
	}

	if len(tags) > limit {
		return nil, s3err.GetAPIError(limitErr)
	}

	return tagSet, nil
}

// awsTagPrefix is the tag key prefix reserved for AWS-generated tags
const awsTagPrefix = "aws:"

// validateTag validates a tag key and value against the S3 tag rules
func validateTag(key, value string, kind TagSetKind) error {
	if l := utf16Len(key); l == 0 || l > 128 || !isValidTagComponent(key) {
		return s3err.GetInvalidTagErr(s3err.ErrInvalidTagKey, key, "")
	}

	// for object tags the reserved prefix check is case sensitive and
	// precedes the value check
	if kind == ObjectTagSet && strings.HasPrefix(key, awsTagPrefix) {
		return s3err.GetInvalidTagErr(s3err.ErrObjectTagKeyAWSPrefix, key, "")
	}

	if utf16Len(value) > 256 || !isValidTagComponent(value) {
		return s3err.GetInvalidTagErr(s3err.ErrInvalidTagValue, key, value)
	}

	// bucket tag keys with the prefix in any other letter case are
	// rejected tag by tag
	if kind != ObjectTagSet && !strings.HasPrefix(key, awsTagPrefix) &&
		len(key) >= len(awsTagPrefix) && strings.EqualFold(key[:len(awsTagPrefix)], awsTagPrefix) {
		return s3err.GetInvalidTagErr(s3err.ErrBucketTagKeyAWSPrefix, key, "")
	}

	return nil
}

// utf16Len returns the length of str in UTF-16 code units, the
// unit S3 measures the tag key and value length limits in
func utf16Len(str string) int {
	var l int
	for _, r := range str {
		l += utf16.RuneLen(r)
	}
	return l
}

// tag component (key/value) name rule regexp
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_Tag.html
var validTagComponent = regexp.MustCompile(`^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$`)

// isValidTagComponent validates the tag component(key/value) name
func isValidTagComponent(str string) bool {
	return validTagComponent.Match([]byte(str))
}

// ComputeMultipartETagFromPartETags computes the S3 multipart ETag
// ("<md5>-<partCount>") from the completed-part ETags. uploadID is only
// used to report the upload in an InvalidPart error.
func ComputeMultipartETagFromPartETags(uploadID string, parts []types.CompletedPart) (string, error) {
	var partsEtagBytes []byte
	for _, part := range parts {
		if part.ETag == nil {
			return "", s3err.GetAPIError(s3err.ErrMalformedXML)
		}
		if part.PartNumber == nil {
			return "", s3err.GetAPIError(s3err.ErrMalformedXML)
		}
		bts, err := getEtagBytes(*part.ETag)
		if err != nil {
			return "", s3err.GetInvalidPartErr(uploadID, *part.PartNumber, *part.ETag)
		}
		partsEtagBytes = append(partsEtagBytes, bts...)
	}

	return fmt.Sprintf("\"%s-%d\"", md5String(partsEtagBytes), len(parts)), nil
}

func getEtagBytes(etag string) ([]byte, error) {
	return hex.DecodeString(strings.ReplaceAll(etag, string('"'), ""))
}

func md5String(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// MpUploadMetadata is stored alongside the final object after a multipart
// upload completes. It records the uploadId and the cumulative byte offsets
// of each part: parts[i] = sum of sizes of parts 1..i+1. This allows O(1)
// total size lookup (parts[last]) and O(1) part-start/size derivation for
// GetObject/HeadObject part-number requests. Consecutive is set when the
// upload was completed with the part numbers 1..len(parts), the only ones
// the offsets alone can be matched with. It's false for an upload completed
// with other part numbers, and for metadata stored before it was recorded,
// whose part numbers are unknown. ETags holds the ETag each part was
// uploaded with, for GetPart: it's optional, and left out where the metadata
// is stored with a size limit it wouldn't fit in.
type MpUploadMetadata struct {
	UploadID    string   `json:"uploadId"`
	Parts       []int64  `json:"parts"`
	Consecutive bool     `json:"consecutive,omitempty"`
	ETags       []string `json:"etags,omitempty"`
}

// MarshalMpUploadMetadata returns a compressed representation of multipart
// metadata. When base64Encode is true, the compressed bytes are base64-encoded
// so they can be sent in azure string-only metadata headers
func MarshalMpUploadMetadata(mpMeta MpUploadMetadata, base64Encode bool) ([]byte, error) {
	mpMetaJSON, err := json.Marshal(mpMeta)
	if err != nil {
		return nil, fmt.Errorf("marshal mp metadata: %w", err)
	}

	compressed, err := CompressData(mpMetaJSON)
	if err != nil {
		return nil, fmt.Errorf("compress mp metadata: %w", err)
	}

	if !base64Encode {
		return compressed, nil
	}

	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(compressed)))
	base64.StdEncoding.Encode(encoded, compressed)
	return encoded, nil
}

// UnmarshalMpUploadMetadata decodes metadata produced by MarshalMpUploadMetadata.
// It also accepts the legacy raw JSON form so existing multipart objects remain readable
func UnmarshalMpUploadMetadata(data []byte, base64Decode bool) (MpUploadMetadata, error) {
	if base64Decode {
		compressed, err := base64.StdEncoding.DecodeString(string(data))
		if err == nil {
			if mpMeta, err := unmarshalCompressedMpUploadMetadata(compressed); err == nil {
				return mpMeta, nil
			}
		}
	} else if mpMeta, err := unmarshalCompressedMpUploadMetadata(data); err == nil {
		return mpMeta, nil
	}

	var mpMeta MpUploadMetadata
	if err := json.Unmarshal(data, &mpMeta); err != nil {
		return mpMeta, fmt.Errorf("unmarshal mp metadata: %w", err)
	}
	return mpMeta, nil
}

// MarshalWebsiteConfig returns a compressed representation of a website
// configuration. When base64Encode is true, the compressed bytes are
// base64-encoded so they can be stored in azure string-only metadata values.
func MarshalWebsiteConfig(website []byte, base64Encode bool) ([]byte, error) {
	compressed, err := CompressData(website)
	if err != nil {
		return nil, fmt.Errorf("compress website config: %w", err)
	}

	if !base64Encode {
		return compressed, nil
	}

	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(compressed)))
	base64.StdEncoding.Encode(encoded, compressed)
	return encoded, nil
}

// UnmarshalWebsiteConfig decodes data produced by MarshalWebsiteConfig.
func UnmarshalWebsiteConfig(data []byte, base64Decode bool) ([]byte, error) {
	if base64Decode {
		compressed, err := base64.StdEncoding.DecodeString(string(data))
		if err != nil {
			return nil, fmt.Errorf("decode website config: %w", err)
		}
		data = compressed
	}

	website, err := DecompressData(data)
	if err != nil {
		return nil, fmt.Errorf("decompress website config: %w", err)
	}

	return website, nil
}

func CompressData(data []byte) ([]byte, error) {
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(data); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}

func DecompressData(data []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	decompressed, err := io.ReadAll(gz)
	closeErr := gz.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}

	return decompressed, nil
}

func unmarshalCompressedMpUploadMetadata(compressed []byte) (MpUploadMetadata, error) {
	var mpMeta MpUploadMetadata
	decompressed, err := DecompressData(compressed)
	if err != nil {
		return mpMeta, fmt.Errorf("decompress mp metadata: %w", err)
	}

	if err := json.Unmarshal(decompressed, &mpMeta); err != nil {
		return mpMeta, fmt.Errorf("unmarshal mp metadata: %w", err)
	}
	return mpMeta, nil
}

type FileSectionReadCloser struct {
	R io.Reader
	F *os.File
}

func (f *FileSectionReadCloser) Read(p []byte) (int, error) {
	return f.R.Read(p)
}

func (f *FileSectionReadCloser) Close() error {
	return f.F.Close()
}

// MoveFile moves a file from source to destination. When the move has to fall
// back to a copy, fsync makes the copy durable before the source is removed.
func MoveFile(source, destination string, perm os.FileMode, fsync bool) error {
	// We use Rename as the atomic operation for object puts. The upload is
	// written to a temp file to not conflict with any other simultaneous
	// uploads. The final operation is to move the temp file into place for
	// the object. This ensures the object semantics of last upload completed
	// wins and is not some combination of writes from simultaneous uploads.
	err := os.Rename(source, destination)
	if err == nil || !errors.Is(err, syscall.EXDEV) {
		return err
	}

	// Rename can fail if the source and destination are not on the same
	// filesystem. The fallback is to copy the file next to the destination
	// under a hidden temporary name, with its attributes, and then rename the
	// copy into place. The destination therefore never appears without the
	// attributes (such as Object Lock) that the staged file carries, and
	// simultaneous writers cannot interleave.
	sourceFile, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open source: %w", err)
	}
	defer sourceFile.Close()

	var destFile *os.File
	var tmpName string
	for retries := 1; ; retries++ {
		tmpName = filepath.Join(filepath.Dir(destination),
			fmt.Sprintf(".%s.sgwtmp.%d", filepath.Base(destination), time.Now().UnixNano()))
		destFile, err = os.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if errors.Is(err, fs.ErrExist) && retries < 10 {
			continue
		}
		if err != nil {
			return fmt.Errorf("create temporary destination: %w", err)
		}
		break
	}
	published := false
	defer func() {
		destFile.Close()
		if !published {
			os.Remove(tmpName)
		}
	}()

	_, err = io.Copy(destFile, sourceFile)
	if err != nil {
		return fmt.Errorf("copy data: %w", err)
	}

	// The staged file carries the object's attributes (etag, checksums, tags,
	// Object Lock), which rename keeps and a copy does not.
	err = copyUserXattrs(sourceFile, destFile)
	if err != nil {
		return fmt.Errorf("copy attributes: %w", err)
	}

	if fsync {
		// Make the copy durable before the only other copy is removed.
		err = destFile.Sync()
		if err != nil {
			return fmt.Errorf("sync destination: %w", err)
		}
	}

	// Close before publishing: on NFS a failed write-back can surface only at
	// close(), and the copy must not go live with missing data.
	err = destFile.Close()
	if err != nil {
		return fmt.Errorf("close temporary destination: %w", err)
	}

	err = os.Rename(tmpName, destination)
	if err != nil {
		return fmt.Errorf("publish destination: %w", err)
	}
	published = true

	err = os.Remove(source)
	if err != nil {
		return fmt.Errorf("remove source: %w", err)
	}

	return nil
}

// copyUserXattrs copies the user extended attributes of src onto dst. A
// filesystem without xattr support has none to copy.
func copyUserXattrs(src, dst *os.File) error {
	attrs, err := xattr.FList(src)
	if err != nil {
		if errors.Is(err, syscall.ENOTSUP) {
			return nil
		}
		return fmt.Errorf("list: %w", err)
	}
	for _, attr := range attrs {
		// the gateway's own attributes; FreeBSD lists the user namespace unprefixed
		if runtime.GOOS != "freebsd" && !strings.HasPrefix(attr, "user.") {
			continue
		}
		value, err := xattr.FGet(src, attr)
		if err != nil {
			return fmt.Errorf("get %q: %w", attr, err)
		}
		if err := xattr.FSet(dst, attr, value); err != nil {
			return fmt.Errorf("set %q: %w", attr, err)
		}
	}
	return nil
}

// IsPermissionErr reports whether err is a filesystem permission failure,
// EACCES or EPERM. Windows ERROR_ACCESS_DENIED is left out: Windows also
// returns it for transient states, such as a name whose delete is still
// pending.
func IsPermissionErr(err error) bool {
	return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

// MapPermissionErr replaces a filesystem permission failure in *err with
// AccessDenied; filesystem backend methods that write defer it. The gateway
// process lacking a permission is not transient: a retry fails the same way,
// while the InternalError it would otherwise become has S3 clients retry it
// several times before giving up. The cause is logged at debug level, since
// the gateway's filesystem permissions denied the request, not its
// authorization.
func MapPermissionErr(err *error) {
	if err != nil && IsPermissionErr(*err) {
		debuglogger.Logf("filesystem permission denied, reporting AccessDenied: %v", *err)
		*err = s3err.GetAPIError(s3err.ErrAccessDenied)
	}
}

// GenerateEtag generates a new quoted etag from the provided hash.Hash
func GenerateEtag(h hash.Hash) string {
	dataSum := h.Sum(nil)
	return fmt.Sprintf("\"%s\"", hex.EncodeToString(dataSum[:]))
}

// AreEtagsSame compares 2 etags by ignoring quotes
func AreEtagsSame(e1, e2 string) bool {
	return strings.Trim(e1, `"`) == strings.Trim(e2, `"`)
}

func getBoolPtr(b bool) *bool {
	return &b
}

type PreConditions struct {
	IfMatch       *string
	IfNoneMatch   *string
	IfModSince    *time.Time
	IfUnmodeSince *time.Time
}

// failedPrecondition names the precondition that decided a failed
// precondition evaluation
type failedPrecondition int

const (
	preconditionsHold failedPrecondition = iota
	failedIfMatch
	failedIfNoneMatch
	failedIfModifiedSince
	failedIfUnmodifiedSince
)

// EvaluatePreconditions takes the object ETag, the last modified time and
// evaluates the read preconditions:
// - if-match,
// - if-none-match
// - if-modified-since
// - if-unmodified-since
// if-match and if-none-match are ETag comparisons, each taking a single ETag or
// a list of them
// if-match "*" matches any ETag, and if-none-match "*" matches no ETag
// if-modified-since and if-unmodified-since are last modifed time comparisons
// A failed if-match or if-unmodified-since is a 412 PreconditionFailed, and
// a failed if-none-match or if-modified-since is a 304 NotModified.
func EvaluatePreconditions(etag string, modTime time.Time, preconditions PreConditions) error {
	switch evaluatePreconditions(etag, modTime, preconditions) {
	case failedIfMatch:
		return s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)
	case failedIfUnmodifiedSince:
		return s3err.GetPreconditionFailedErr(s3err.ConditionIfUnmodifiedSince)
	case failedIfNoneMatch, failedIfModifiedSince:
		return errNotModified
	}

	return nil
}

// EvaluateCopySourcePreconditions evaluates the CopyObject and UploadPartCopy
// x-amz-copy-source-if-* preconditions against the copy source ETag and last
// modified time. They are decided the same way as the read preconditions, but
// S3 never answers a copy with 304 NotModified: every failed precondition is
// a 412 PreconditionFailed that names the copy-source header.
func EvaluateCopySourcePreconditions(etag string, modTime time.Time, preconditions PreConditions) error {
	switch evaluatePreconditions(etag, modTime, preconditions) {
	case failedIfMatch:
		return s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfMatch)
	case failedIfNoneMatch:
		return s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfNoneMatch)
	case failedIfModifiedSince:
		return s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfModifiedSince)
	case failedIfUnmodifiedSince:
		return s3err.GetPreconditionFailedErr(s3err.ConditionCopySourceIfUnmodifiedSince)
	}

	return nil
}

// etagListMatches reports whether the if-match or if-none-match header
// value, which can be a list of ETags, matches etag. As S3 does, it takes any
// token between quotes, commas and white space that is "*" or the ETag, so
// weak (W/"...") validators match too.
// It applies only to the read and copy-source preconditions: the object put
// and delete preconditions compare the whole value.
func etagListMatches(list, etag string) bool {
	isSeparator := func(r rune) bool {
		return r == '"' || r == ',' || r == ' ' || r == '\t'
	}
	for _, v := range strings.FieldsFunc(list, isSeparator) {
		if v == "*" || v == etag {
			return true
		}
	}
	return false
}

func evaluatePreconditions(etag string, modTime time.Time, preconditions PreConditions) failedPrecondition {
	if preconditions.IfMatch == nil && preconditions.IfNoneMatch == nil && preconditions.IfModSince == nil && preconditions.IfUnmodeSince == nil {
		return preconditionsHold
	}

	etag = strings.Trim(etag, `"`)

	// convert all conditions to *bool to evaluate the conditions
	var ifMatch, ifNoneMatch, ifModSince, ifUnmodeSince *bool
	if preconditions.IfMatch != nil {
		ifMatch = getBoolPtr(etagListMatches(*preconditions.IfMatch, etag))
	}
	if preconditions.IfNoneMatch != nil {
		ifNoneMatch = getBoolPtr(!etagListMatches(*preconditions.IfNoneMatch, etag))
	}
	// the dates are compared in seconds, the precision of Last-Modified, so a
	// date equal to the object Last-Modified means it hasn't been modified since
	if preconditions.IfModSince != nil {
		ifModSince = getBoolPtr(preconditions.IfModSince.Unix() < modTime.Unix())
	}
	if preconditions.IfUnmodeSince != nil {
		ifUnmodeSince = getBoolPtr(preconditions.IfUnmodeSince.Unix() >= modTime.Unix())
	}

	if ifMatch != nil {
		if !*ifMatch {
			return failedIfMatch
		}

		// with a matching `if-match`, `if-none-match` decides alone
		// and both dates are ignored
		if ifNoneMatch != nil {
			if !*ifNoneMatch {
				return failedIfNoneMatch
			}
			return preconditionsHold
		}

		if ifModSince != nil && !*ifModSince {
			return failedIfModifiedSince
		}

		// ignore `if-unmodified-since` as `if-match` is true
		return preconditionsHold
	}

	// without `if-match`, a false `if-unmodified-since` wins over the
	// `if-none-match` and `if-modified-since` results
	if ifUnmodeSince != nil && !*ifUnmodeSince {
		return failedIfUnmodifiedSince
	}

	if ifNoneMatch != nil {
		if !*ifNoneMatch {
			return failedIfNoneMatch
		}

		// ignore `if-modified-since` as `if-none-match` is true
		return preconditionsHold
	}

	if ifModSince != nil && !*ifModSince {
		return failedIfModifiedSince
	}

	return preconditionsHold
}

// EvaluateObjectPutPreconditions evaluates if-match and if-none-match preconditions
// for object PUT(PutObject, CompleteMultipartUpload, CopyObject) actions.
// The unsupported header combinations and values are rejected first, in
// this order, whether or not the object exists.
func EvaluateObjectPutPreconditions(etag string, ifMatch, ifNoneMatch *string, objExists bool) error {
	if ifMatch == nil && ifNoneMatch == nil {
		return nil
	}

	if err := ValidateObjectPutPreconditionHeaders(ifMatch, ifNoneMatch); err != nil {
		return err
	}

	if ifNoneMatch != nil && objExists {
		return s3err.GetPreconditionFailedErr(s3err.ConditionIfNoneMatch)
	}

	if ifMatch != nil && !objExists {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	etag = strings.Trim(etag, `"`)

	if ifMatch != nil && *ifMatch != etag {
		return s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)
	}

	return nil
}

// ValidateUUIDUploadID returns NoSuchUpload for an upload ID that isn't a
// UUID in canonical form, the form uuid.New().String() generates.
func ValidateUUIDUploadID(uploadID string) error {
	id, err := uuid.Parse(uploadID)
	if err != nil || id.String() != uploadID {
		return s3err.GetNoSuchUploadErr(uploadID)
	}
	return nil
}

// ValidateObjectPutPreconditionHeaders rejects the if-match and
// if-none-match header combinations and values an object PUT doesn't
// support. It depends on the headers alone.
func ValidateObjectPutPreconditionHeaders(ifMatch, ifNoneMatch *string) error {
	if ifNoneMatch != nil && ifMatch != nil {
		return s3err.GetNotImplementedErr("If-Match,If-None-Match", s3err.NmpAdditionalMessageMultipleCondHeaders)
	}

	if ifNoneMatch != nil && *ifNoneMatch != "*" {
		return s3err.GetNotImplementedErr("If-None-Match", s3err.NmpAdditionalMessageIfNoneMatch)
	}

	if ifMatch != nil && *ifMatch == "*" {
		return s3err.GetNotImplementedErr("If-Match", s3err.NmpAdditionalMessageIfMatch)
	}

	return nil
}

type ObjectDeletePreconditions struct {
	IfMatch            *string
	IfMatchLastModTime *time.Time
	IfMatchSize        *int64
}

// IsSet reports whether the delete has any condition. A conditional delete
// of a key with no current version, including one whose current version is
// a delete marker, fails with NoSuchKey instead of succeeding.
func (p ObjectDeletePreconditions) IsSet() bool {
	return p.IfMatch != nil || p.IfMatchLastModTime != nil || p.IfMatchSize != nil
}

// EvaluateObjectDeletePreconditions evaluates the DeleteObject conditions
// against an existing object. If-Match "*" matches any object.
func EvaluateObjectDeletePreconditions(etag string, modTime time.Time, size int64, preconditions ObjectDeletePreconditions) error {
	etag = strings.Trim(etag, `"`)
	if preconditions.IfMatch != nil {
		ifMatch := strings.Trim(*preconditions.IfMatch, `"`)
		if ifMatch != "*" && ifMatch != etag {
			return s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)
		}
	}

	ifMatchTime := preconditions.IfMatchLastModTime
	if ifMatchTime != nil && ifMatchTime.Unix() != modTime.Unix() {
		return s3err.GetPreconditionFailedErr(s3err.ConditionIfMatchLastModTime)
	}

	ifMatchSize := preconditions.IfMatchSize
	if ifMatchSize != nil && *ifMatchSize != size {
		return s3err.GetPreconditionFailedErr(s3err.ConditionIfMatchSize)
	}

	return nil
}

// IsValidDirectoryName returns true if the string is a valid name
// for a directory
func IsValidDirectoryName(name string) bool {
	// directories may not contain a path separator
	if strings.ContainsRune(name, '/') {
		return false
	}

	// directories may not contain null character
	if strings.ContainsRune(name, 0) {
		return false
	}

	return true
}
