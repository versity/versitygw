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
	"bytes"
	"io"

	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/cumiddleware"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
)

// ChecksumReader extends io.Reader with checksum-related metadata.
// It is used to differentiate normal readers from readers that can
// report a checksum and the algorithm used to produce it.
type ChecksumReader interface {
	io.Reader
	Algorithm() string
	Checksum() string
}

// NewChecksumReader wraps a stackedReader and returns a reader that
// preserves checksum behavior when the *original* bodyReader implemented
// ChecksumReader.
//
// If bodyReader already supports ChecksumReader, we wrap stackedReader
// with MockChecksumReader so that reading continues from stackedReader
// (keeping any validation it performs), while Algorithm() and Checksum()
// delegate to bodyReader, which stackedReader is expected to consume.
//
// If bodyReader is not a ChecksumReader, we simply return stackedReader.
func NewChecksumReader(bodyReader io.Reader, stackedReader io.Reader) io.Reader {
	cr, ok := bodyReader.(ChecksumReader)
	if ok {
		return &MockChecksumReader{rdr: stackedReader, meta: cr}
	}

	return stackedReader
}

// MockChecksumReader reads from the stacked reader and reports checksum
// metadata from the original ChecksumReader it wraps.
type MockChecksumReader struct {
	rdr  io.Reader
	meta ChecksumReader
}

// Read simply forwards data reads to the stacked reader.
func (rr *MockChecksumReader) Read(buffer []byte) (int, error) {
	return rr.rdr.Read(buffer)
}

// Algorithm returns the checksum algorithm of the original reader.
func (rr *MockChecksumReader) Algorithm() string {
	return rr.meta.Algorithm()
}

// Checksum returns the checksum value of the original reader.
func (rr *MockChecksumReader) Checksum() string {
	return rr.meta.Checksum()
}

var _ ChecksumReader = &MockChecksumReader{}

func wrapBodyReader(ctx fiber.Ctx, wr func(io.Reader) io.Reader) {
	rdr := requestBodyReader(ctx)
	r := wr(rdr)
	// Ensure checksum behavior is stacked if the original body reader had it.
	r = NewChecksumReader(rdr, r)

	utils.ContextKeyBodyReader.Set(ctx, r)
}

// requestBodyReader returns the reader the request body is read through: the
// one the middlewares stacked their checks on, or the bare body if they
// stacked none.
func requestBodyReader(ctx fiber.Ctx) io.Reader {
	if rdr, ok := utils.ContextKeyBodyReader.Get(ctx).(io.Reader); ok {
		return rdr
	}
	if rdr := requestBodyStream(ctx); rdr != nil {
		return rdr
	}

	// a body that is not streamed was read whole before the handlers ran,
	// and an absent one reads as empty
	return bytes.NewReader(ctx.Request().Body())
}

// checkContentLength checks the length announced for the body of a PutObject or
// UploadPart that isn't aws-chunked. The headers are looked up as they were
// received, because fasthttp drops "Transfer-Encoding: identity" and reports a
// missing Content-Length as 0.
func checkContentLength(ctx fiber.Ctx) error {
	header := &ctx.Request().Header

	// an RDMA upload has no HTTP body and may leave the length out
	_, hasLength := cumiddleware.GetRDMADescriptor(ctx.RequestCtx())
	for line := range bytes.Lines(header.RawHeaders()) {
		name, _, _ := bytes.Cut(line, []byte(":"))
		if bytes.EqualFold(name, []byte("Transfer-Encoding")) {
			// only an aws-chunked upload may be sent with it
			return s3err.GetNotImplementedErr("Transfer-Encoding", "")
		}
		if bytes.EqualFold(name, []byte("Content-Length")) {
			hasLength = true
		}
	}
	if !hasLength {
		return s3err.GetAPIError(s3err.ErrMissingContentLength)
	}

	// the upload limit is 5gb
	if length := int64(header.ContentLength()); length > maxObjSizeLimit {
		return s3err.GetEntityTooLargeErr(length, maxObjSizeLimit)
	}

	return nil
}
