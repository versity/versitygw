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

package s3err

import (
	"bytes"
	"cmp"
	"encoding/xml"
	"fmt"
	"net/http"
)

type InvalidArgErrorCode int

const (
	InvalidArgMaxBuckets InvalidArgErrorCode = iota
	InvalidArgNegativeMaxKeys
	InvalidArgStartAfter
	InvalidArgContinuationToken
	InvalidArgObjectAttributes
	InvalidArgPartNumber
	InvalidArgCompleteMpPartNumber
	InvalidArgCopySourceRange
	InvalidArgCopySourceBucket
	InvalidArgCopySourceObject
	InvalidArgCopySourceEncoding
	InvalidArgCopySourceURI
	InvalidArgCopySourceEmptyVersionId
	InvalidArgURLEncodedTagging
	InvalidArgAuthHeader
	InvalidArgAuthorizationType
	InvalidArgPOSTFileRequired
	InvalidArgSHA256Payload
	InvalidArgCopySource
	InvalidArgRetainUntilDate
	InvalidArgPastObjectLockRetainDate
	InvalidArgObjectLockRetentionDays
	InvalidArgObjectLockRetentionYears
	InvalidArgObjectLockRetentionDaysTooLarge
	InvalidArgObjectLockRetentionYearsTooLarge
	InvalidArgMissingObjectLockRetainDate
	InvalidArgMissingObjectLockMode
	InvalidArgLegalHoldStatus
	InvalidArgObjectLockMode
	InvalidArgAnonymousObjectLock
	InvalidArgMetadataDirective
	InvalidArgTaggingDirective
	InvalidArgVersionId
	InvalidArgEmptyVersionId
	InvalidArgChecksumPart
	InvalidArgMissingUploadId
	InvalidArgUploadIdMarker
	InvalidArgCannedAcl
	InvalidArgOnlyAws4HmacSha256
	InvalidArgDateHeader
	InvalidArgIndexDocumentSuffix
	InvalidArgMissingIndexDocumentSuffix
	InvalidArgErrorDocumentKey
	InvalidArgAwsChunkedUnsignedPayload
	InvalidArgSSECMissingAlgorithm
	InvalidArgSSECMissingKey
	InvalidArgSSECMissingKeyMD5
	InvalidArgSSECInvalidKey
	InvalidArgSSECKeyMD5Mismatch
	InvalidArgSSECInvalidAlgorithm
	InvalidArgSSECIncompatibleEncryption
	InvalidArgSSEInvalidEncryptionMethod
	InvalidArgSSEKMSRequiresMethod
	InvalidArgSSEBucketKeyEnabled
	InvalidArgSSECRequiresTLS
	InvalidArgUploadIdWithUploads
	InvalidArgBucketRegionEndpoint
	InvalidArgEmptyETag
	InvalidArgEncodingType
	InvalidArgRange
	InvalidArgChecksumMode
	InvalidArgCopyObjectRangeHeader
	InvalidArgCopyObjectCopySourceRangeHeader
	InvalidArgGroupURI
	InvalidArgKMSKeyNotApplicable
	InvalidArgEmptyKMSKey
	InvalidArgKMSContext
	InvalidArgKMSContextARN
	InvalidArgEmptyBlockedEncryptionTypes
	InvalidArgBlockedEncryptionTypeNone
	InvalidArgAnonymousPutBucketEncryption
	InvalidArgAnonymousKMSRequest
)

var invalidArgErrResponses = map[InvalidArgErrorCode]InvalidArgumentError{
	InvalidArgBucketRegionEndpoint: {
		Description:  "Requests with bucket-region specified must be made to the corresponding regional endpoint",
		ArgumentName: "bucket-region",
	},
	InvalidArgMaxBuckets: {
		Description:  "Argument max-buckets must be an integer between 1 and 10000.",
		ArgumentName: "max-buckets",
	},
	InvalidArgNegativeMaxKeys: {
		Description:  "max-keys cannot be negative",
		ArgumentName: "maxKeys",
	},
	InvalidArgStartAfter: {
		Description:  "startAfter only supported in REST.GET.BUCKET with list-type=2",
		ArgumentName: "start-after",
	},
	InvalidArgContinuationToken: {
		Description:  "continuation-token only supported in REST.GET.BUCKET with list-type=2",
		ArgumentName: "continuation-token",
	},
	InvalidArgObjectAttributes: {
		Description:  "Invalid attribute name specified.",
		ArgumentName: "x-amz-object-attributes",
	},
	InvalidArgPartNumber: {
		Description:  "Part number must be an integer between 1 and 10000, inclusive",
		ArgumentName: "partNumber",
	},
	InvalidArgCompleteMpPartNumber: {
		Description:  "PartNumber must be >= 1",
		ArgumentName: "PartNumber",
	},
	InvalidArgCopySourceRange: {
		Description:  "The x-amz-copy-source-range value must be of the form bytes=first-last where first and last are the zero-based offsets of the first and last bytes to copy",
		ArgumentName: "x-amz-copy-source-range",
	},
	InvalidArgCopySourceBucket: {
		Description:  "Invalid copy source bucket name",
		ArgumentName: "x-amz-copy-source",
	},
	InvalidArgCopySourceObject: {
		Description:  "Invalid copy source object key",
		ArgumentName: "x-amz-copy-source",
	},
	InvalidArgCopySourceEncoding: {
		Description:  "Invalid copy source encoding",
		ArgumentName: "x-amz-copy-source",
	},
	InvalidArgCopySourceURI: {
		Description:  "Invalid copy source URI.",
		ArgumentName: "x-amz-copy-source",
	},
	InvalidArgCopySourceEmptyVersionId: {
		Description:  "Version id cannot be the empty string",
		ArgumentName: "x-amz-copy-source",
	},
	InvalidArgURLEncodedTagging: {
		Description:  "The header 'x-amz-tagging' shall be encoded as UTF-8 then URLEncoded URL query parameters without tag name duplicates.",
		ArgumentName: "x-amz-tagging",
	},
	InvalidArgAuthHeader: {
		Description:  "Authorization header is invalid -- one and only one ' ' (space) required",
		ArgumentName: "Authorization",
	},
	InvalidArgAuthorizationType: {
		Description:  "Unsupported Authorization Type",
		ArgumentName: "Authorization",
	},
	InvalidArgPOSTFileRequired: {
		Description:  "POST requires exactly one file upload per request.",
		ArgumentName: "file",
	},
	InvalidArgSHA256Payload: {
		Description:  "x-amz-content-sha256 must be UNSIGNED-PAYLOAD, STREAMING-UNSIGNED-PAYLOAD-TRAILER, STREAMING-AWS4-HMAC-SHA256-PAYLOAD, STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER, STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD, STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER or a valid sha256 value.",
		ArgumentName: "x-amz-content-sha256",
	},
	InvalidArgAwsChunkedUnsignedPayload: {
		Description:  "aws-chunked encoding is not supported when x-amz-content-sha256 UNSIGNED-PAYLOAD is supplied.",
		ArgumentName: "Content-Encoding",
	},
	InvalidArgEncodingType: {
		Description:  "Invalid Encoding Method specified in Request",
		ArgumentName: "encoding-type",
	},
	InvalidArgRange: {
		Description:  "The requested range is not valid.",
		ArgumentName: "range",
	},
	InvalidArgChecksumMode: {
		Description:  "Value for x-amz-checksum-mode is invalid.",
		ArgumentName: "x-amz-checksum-mode",
	},
	InvalidArgCopyObjectRangeHeader: {
		Description:  "RANGE is not supported in Copy!",
		ArgumentName: "Range",
	},
	InvalidArgCopyObjectCopySourceRangeHeader: {
		Description:  "Illegal copy header",
		ArgumentName: "x-amz-copy-source-range",
	},
	InvalidArgCopySource: {
		Description:  "You can only specify a copy source header for copy requests.",
		ArgumentName: "x-amz-copy-source",
	},
	InvalidArgRetainUntilDate: {
		Description:  "The retain until date must be provided in ISO 8601 format",
		ArgumentName: "x-amz-object-lock-retain-until-date",
	},
	InvalidArgPastObjectLockRetainDate: {
		Description:  "The retain until date must be in the future!",
		ArgumentName: "x-amz-object-lock-retain-until-date",
	},
	InvalidArgMissingObjectLockRetainDate: {
		Description:  "x-amz-object-lock-retain-until-date and x-amz-object-lock-mode must both be supplied",
		ArgumentName: "x-amz-object-lock-retain-until-date",
	},
	InvalidArgMissingObjectLockMode: {
		Description:  "x-amz-object-lock-retain-until-date and x-amz-object-lock-mode must both be supplied",
		ArgumentName: "x-amz-object-lock-mode",
	},
	InvalidArgObjectLockRetentionDays: {
		Description:  "Default retention period must be a positive integer value.",
		ArgumentName: "Days",
	},
	InvalidArgObjectLockRetentionYears: {
		Description:  "Default retention period must be a positive integer value.",
		ArgumentName: "Years",
	},
	InvalidArgObjectLockRetentionDaysTooLarge: {
		Description:  "Default retention period too large.",
		ArgumentName: "Days",
	},
	InvalidArgObjectLockRetentionYearsTooLarge: {
		Description:  "Default retention period too large.",
		ArgumentName: "Years",
	},
	InvalidArgLegalHoldStatus: {
		Description:  "Legal Hold must be either of 'ON' or 'OFF'",
		ArgumentName: "x-amz-object-lock-legal-hold",
	},
	InvalidArgObjectLockMode: {
		Description:  "Unknown wormMode directive.",
		ArgumentName: "x-amz-object-lock-mode",
	},
	InvalidArgAnonymousObjectLock: {
		Description:  "Put Object requests with Object Lock parameters require AWS Signature Version 4",
		ArgumentName: "Authorization",
	},
	InvalidArgMetadataDirective: {
		Description:  "Unknown metadata directive.",
		ArgumentName: "x-amz-metadata-directive",
	},
	InvalidArgTaggingDirective: {
		Description:  "Unknown tagging directive.",
		ArgumentName: "x-amz-tagging-directive",
	},
	InvalidArgVersionId: {
		Description:  "Invalid version id specified",
		ArgumentName: "versionId",
	},
	InvalidArgEmptyVersionId: {
		Description:  "Version id cannot be the empty string",
		ArgumentName: "versionId",
	},
	InvalidArgEmptyETag: {
		Description:  "The value provided for the ETag field cannot be empty for this API.",
		ArgumentName: "ETag",
	},
	InvalidArgChecksumPart: {
		Description:  "Invalid Base64 or multiple checksums present in request",
		ArgumentName: "Checksum",
	},
	InvalidArgMissingUploadId: {
		Description:  "This operation does not accept partNumber without uploadId",
		ArgumentName: "partNumber",
	},
	InvalidArgUploadIdMarker: {
		Description:  "Invalid uploadId marker",
		ArgumentName: "upload-id-marker",
	},
	InvalidArgUploadIdWithUploads: {
		Description:  "Conflicting query string parameters: uploadId, uploads",
		ArgumentName: "ResourceType",
	},
	InvalidArgCannedAcl: {
		Description:  "",
		ArgumentName: "x-amz-acl",
	},
	InvalidArgGroupURI: {
		Description:  "Invalid group uri",
		ArgumentName: "Group/URI",
	},
	InvalidArgOnlyAws4HmacSha256: {
		Description:  "Only AWS4-HMAC-SHA256 is supported",
		ArgumentName: "X-Amz-Algorithm",
	},
	InvalidArgDateHeader: {
		Description:  "X-Amz-Date must be formated via ISO8601 Long format",
		ArgumentName: "X-Amz-Date",
	},
	InvalidArgIndexDocumentSuffix: {
		Description:  "The IndexDocument Suffix is not well formed",
		ArgumentName: "IndexDocument",
	},
	InvalidArgMissingIndexDocumentSuffix: {
		Description:  "A value for IndexDocument Suffix must be provided if RedirectAllRequestsTo is empty",
		ArgumentName: "IndexDocument",
	},
	InvalidArgErrorDocumentKey: {
		Description:  "The ErrorDocument Key is not well formed",
		ArgumentName: "ErrorDocument",
	},
	InvalidArgSSECMissingAlgorithm: {
		Description:  "Requests specifying Server Side Encryption with Customer provided keys must provide a valid encryption algorithm.",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgSSECMissingKey: {
		Description:  "Requests specifying Server Side Encryption with Customer provided keys must provide an appropriate secret key.",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgSSECMissingKeyMD5: {
		Description:  "Requests specifying Server Side Encryption with Customer provided keys must provide the client calculated MD5 of the secret key.",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgSSECInvalidKey: {
		Description:  "The secret key was invalid for the specified algorithm.",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgSSECKeyMD5Mismatch: {
		Description:  "The calculated MD5 hash of the key did not match the hash that was provided.",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgSSECInvalidAlgorithm: {
		// S3 has a code of its own for this invalid argument
		code:         "InvalidEncryptionAlgorithmError",
		Description:  "The Encryption request you specified is not valid. Supported value: AES256.",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgSSECIncompatibleEncryption: {
		Description:  "Server Side Encryption with Customer provided key is incompatible with the encryption method specified",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgSSEInvalidEncryptionMethod: {
		Description:  "The encryption method specified is not supported",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgSSEKMSRequiresMethod: {
		Description:  "Server Side Encryption with AWS KMS managed key requires HTTP header x-amz-server-side-encryption : aws:kms",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgSSEBucketKeyEnabled: {
		Description:  "Value should be either 'true' or 'false'",
		ArgumentName: "x-amz-server-side-encryption-bucket-key-enabled",
	},
	InvalidArgSSECRequiresTLS: {
		Description:  "Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection.",
		ArgumentName: "x-amz-server-side-encryption",
	},
	InvalidArgKMSKeyNotApplicable: {
		Description:  "a KMSMasterKeyID is not applicable if the default sse algorithm is not aws:kms or aws:kms:dsse",
		ArgumentName: "ApplyServerSideEncryptionByDefault",
	},
	InvalidArgEmptyKMSKey: {
		Description:  "if the default sse algorithm is aws:kms or aws:kms:dsse and a KMSMasterKeyID is specified, it must be non-empty",
		ArgumentName: "ApplyServerSideEncryptionByDefault",
	},
	InvalidArgKMSContext: {
		Description:  "The header 'x-amz-server-side-encryption-context' shall be Base64-encoded UTF-8 string holding JSON which represents a string-string map",
		ArgumentName: "x-amz-server-side-encryption-context",
	},
	InvalidArgKMSContextARN: {
		Description:  "The context value for 'aws:s3:arn' shall be equal to object's ARN",
		ArgumentName: "x-amz-server-side-encryption-context",
	},
	InvalidArgEmptyBlockedEncryptionTypes: {
		Description:  "if BlockedEncryptionTypes is specified, it must contain at least one encryption type",
		ArgumentName: "BlockedEncryptionTypes must contain at least one encryption type when specified",
	},
	InvalidArgBlockedEncryptionTypeNone: {
		Description:  "if NONE is specified as a blocked encryption type, it must be the only entry in the list",
		ArgumentName: "BlockedEncryptionTypes cant have any other field if NONE is present",
	},
	InvalidArgAnonymousPutBucketEncryption: {
		Description:  "Requests modifying Server Side Encryption configuration require AWS Signature Version 4.",
		ArgumentName: "Authorization",
	},
	InvalidArgAnonymousKMSRequest: {
		Description:  "Requests specifying Server Side Encryption with AWS KMS managed keys require AWS Signature Version 4.",
		ArgumentName: "Authorization",
	},
}

// InvalidArgumentError is returned when a request argument is invalid.
// Produces <ArgumentName> and <ArgumentValue> fields in the XML response, and
// a <Region> field when the expected gateway region is known.
type InvalidArgumentError struct {
	// code is InvalidArgument when it's empty
	code          string
	Description   string
	ArgumentName  string
	ArgumentValue string
	Region        string `xml:",omitempty"`
}

func (e InvalidArgumentError) BaseError() APIError {
	return APIError{
		Code:           cmp.Or(e.code, "InvalidArgument"),
		Description:    e.Description,
		HTTPStatusCode: http.StatusBadRequest,
	}
}

// InvalidArgumentError http status code is always 400
func (e InvalidArgumentError) StatusCode() int { return http.StatusBadRequest }

func (e InvalidArgumentError) Error() string {
	var bytesBuffer bytes.Buffer
	bytesBuffer.WriteString(xml.Header)
	enc := xml.NewEncoder(&bytesBuffer)
	_ = enc.Encode(e)
	return bytesBuffer.String()
}

func (e InvalidArgumentError) XMLBody(requestID, hostID string) []byte {
	return encodeResponse(struct {
		XMLName       xml.Name `xml:"Error"`
		Code          string
		Message       string
		ArgumentName  string `xml:"ArgumentName,omitempty"`
		ArgumentValue string `xml:"ArgumentValue,omitempty"`
		Region        string `xml:"Region,omitempty"`
		RequestId     string `xml:"RequestId,omitempty"`
		HostId        string `xml:"HostId,omitempty"`
	}{
		Code:          e.BaseError().Code,
		Message:       e.Description,
		ArgumentName:  e.ArgumentName,
		ArgumentValue: e.ArgumentValue,
		Region:        e.Region,
		RequestId:     requestID,
		HostId:        hostID,
	})
}

func (e InvalidArgumentError) HTMLBody(requestID, hostID string) []byte {
	fields := []ErrorField{
		{Name: "ArgumentName", Value: e.ArgumentName},
		{Name: "ArgumentValue", Value: e.ArgumentValue},
	}
	// Region is only set for the credential region mismatch; every other
	// invalid argument error leaves it out.
	if e.Region != "" {
		fields = append(fields, ErrorField{Name: "Region", Value: e.Region})
	}

	return e.BaseError().encodeHTMLResponse(requestID, hostID, fields...)
}

// ExpectedRegion implements RegionMismatchError. Only the credential region
// mismatch sets Region; every other invalid argument error returns "".
func (e InvalidArgumentError) ExpectedRegion() string { return e.Region }

func GetInvalidArgumentErr(code InvalidArgErrorCode, value string) InvalidArgumentError {
	err := invalidArgErrResponses[code]
	err.ArgumentValue = value
	return err
}

// GetUnsupportedHeaderErr is returned for a request header the action
// doesn't take
func GetUnsupportedHeaderErr(header, value string) InvalidArgumentError {
	return InvalidArgumentError{
		ArgumentName:  header,
		ArgumentValue: value,
		Description:   fmt.Sprintf("%s header is not supported for this operation.", header),
	}
}

// GetUnsupportedQueryParamErr is returned for a query parameter the action
// doesn't take
func GetUnsupportedQueryParamErr(param, value string) InvalidArgumentError {
	return InvalidArgumentError{
		ArgumentName:  param,
		ArgumentValue: value,
		Description:   fmt.Sprintf("%s query parameter is not supported for this operation.", param),
	}
}

func GetInvalidArgMaxLimiter(name, value string) InvalidArgumentError {
	return InvalidArgumentError{
		ArgumentName:  name,
		ArgumentValue: value,
		Description:   fmt.Sprintf("Provided %s not an integer or within integer range", value),
	}
}

func GetInvalidArgNegativeMaxLimiter(name, value string) InvalidArgumentError {
	return InvalidArgumentError{
		ArgumentName:  name,
		ArgumentValue: value,
		Description:   fmt.Sprintf("Argument %s must be an integer between 0 and 2147483647", value),
	}
}

func GetInvalidArgExceedingRange(size int64) InvalidArgumentError {
	return InvalidArgumentError{
		ArgumentName:  "x-amz-copy-source-range",
		ArgumentValue: fmt.Sprint(size),
		Description:   fmt.Sprintf("Range specified is not valid for source object of size: %d", size),
	}
}

func GetInvalidArgObjectOwnership(value string) InvalidArgumentError {
	return InvalidArgumentError{
		ArgumentName: "x-amz-object-ownership",
		// no ArgumentValue is returned for this error
		Description: fmt.Sprintf("Invalid x-amz-object-ownership header: %s", value),
	}
}

func GetInvalidArgBucketRegion(value string) InvalidArgumentError {
	description := fmt.Sprintf("Argument value %s is not a valid AWS Region", value)
	if value == "" {
		description = "Argument value is not a valid AWS Region"
	}
	return InvalidArgumentError{
		ArgumentName: "bucket-region",
		// no ArgumentValue is returned for this error
		Description: description,
	}
}

func GetInvalidArgDuplicateBlockedEncryptionType(encryptionType string) InvalidArgumentError {
	return InvalidArgumentError{
		ArgumentName: "BlockedEncryptionTypes cannot have duplicate fields",
		Description:  fmt.Sprintf("duplicate blocked encryption type: %s", encryptionType),
	}
}
