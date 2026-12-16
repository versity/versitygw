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

package utils

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
)

// connWrites records the size of each write that reaches the connection.
// Like a TLS connection, it has no ReadFrom.
type connWrites struct {
	buf     bytes.Buffer
	largest int
}

func (c *connWrites) Write(p []byte) (int, error) {
	c.largest = max(c.largest, len(p))
	return c.buf.Write(p)
}

type writerToBody struct{ io.ReadCloser }

func (writerToBody) WriteTo(io.Writer) (int64, error) { return 0, nil }

func streamBodyFile(t *testing.T, size int) (*os.File, []byte) {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "obj")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f, data
}

// streamBody sends rdr the way the server does, through a write buffer of
// fiber's default size, and returns the body that reached the connection.
func streamBody(t *testing.T, useTLS bool, rdr io.ReadCloser, bodysize int) ([]byte, *connWrites, io.Reader) {
	t.Helper()
	body, out, stream, err := streamBodyErr(t, useTLS, rdr, bodysize)
	if err != nil {
		t.Fatalf("write response: %v", err)
	}
	return body, out, stream
}

func streamBodyErr(t *testing.T, useTLS bool, rdr io.ReadCloser, bodysize int) ([]byte, *connWrites, io.Reader, error) {
	t.Helper()
	srv, cli := net.Pipe()
	t.Cleanup(func() { srv.Close(); cli.Close() })
	var conn net.Conn = srv
	if useTLS {
		conn = tls.Server(srv, &tls.Config{})
	}
	var rc fasthttp.RequestCtx
	rc.Init2(conn, nil, false)
	ctx := fiber.New().AcquireCtx(&rc)

	StreamResponseBody(ctx, rdr, bodysize)
	stream := rc.Response.BodyStream()

	var out connWrites
	bw := bufio.NewWriterSize(&out, fiber.DefaultWriteBufferSize)
	if err := rc.Response.Write(bw); err != nil {
		return nil, &out, stream, err
	}
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	_, body, ok := bytes.Cut(out.buf.Bytes(), []byte("\r\n\r\n"))
	if !ok {
		t.Fatal("no end of headers in the response")
	}
	return body, &out, stream, nil
}

// plainBody is a body with no WriteTo that records its Close.
type plainBody struct {
	io.Reader
	closed bool
}

func (b *plainBody) Close() error {
	b.closed = true
	return nil
}

func TestStreamResponseBodyOverTLSWritesLargeChunks(t *testing.T) {
	const size = 3*DefaultTLSBodyBufferSize + 17
	f, data := streamBodyFile(t, size)

	body, out, _ := streamBody(t, true, f, size)
	if !bytes.Equal(body, data) {
		t.Fatalf("body differs: got %d bytes, want %d", len(body), len(data))
	}
	if out.largest <= fiber.DefaultWriteBufferSize {
		t.Fatalf("largest write to the connection was %d bytes, want more than the %d byte write buffer",
			out.largest, fiber.DefaultWriteBufferSize)
	}
}

func TestSetTLSBodyBufferSize(t *testing.T) {
	t.Cleanup(func() { SetTLSBodyBufferSize(0) })

	for _, size := range []int{2 * fiber.DefaultWriteBufferSize, 2 * DefaultTLSBodyBufferSize} {
		SetTLSBodyBufferSize(size)
		f, data := streamBodyFile(t, 3*size+17)

		body, out, _ := streamBody(t, true, f, len(data))
		if !bytes.Equal(body, data) {
			t.Fatalf("buffer size %d: body differs: got %d bytes, want %d", size, len(body), len(data))
		}
		if out.largest != size {
			t.Fatalf("buffer size %d: largest write to the connection was %d bytes, want %d",
				size, out.largest, size)
		}
	}

	// sizes outside the range the gateway warns about still send the body: a
	// buffer smaller than the write buffer, and one larger than the body
	for _, size := range []int{1, 100, 65 * 1024 * 1024} {
		SetTLSBodyBufferSize(size)
		f, data := streamBodyFile(t, 3*fiber.DefaultWriteBufferSize+17)

		body, _, _ := streamBody(t, true, f, len(data))
		if !bytes.Equal(body, data) {
			t.Fatalf("buffer size %d: body differs: got %d bytes, want %d", size, len(body), len(data))
		}
	}

	for _, size := range []int{0, -1} {
		SetTLSBodyBufferSize(12345)
		SetTLSBodyBufferSize(size)
		if got := tlsBodyBufs.Load().size; got != DefaultTLSBodyBufferSize {
			t.Fatalf("SetTLSBodyBufferSize(%d) set a %d byte buffer, want the default %d",
				size, got, DefaultTLSBodyBufferSize)
		}
	}
}

func TestStreamResponseBodyOverTLSStopsAtFileSize(t *testing.T) {
	// the file grew after its size was measured
	const size = DefaultTLSBodyBufferSize + 5
	f, data := streamBodyFile(t, size+100)

	body, _, _ := streamBody(t, true, f, size)
	if !bytes.Equal(body, data[:size]) {
		t.Fatalf("body differs: got %d bytes, want %d", len(body), size)
	}
}

func TestStreamResponseBodyWrapsOnlyOverTLS(t *testing.T) {
	f, _ := streamBodyFile(t, 10)
	if _, _, stream := streamBody(t, false, f, 10); stream != io.Reader(f) {
		t.Fatalf("plain HTTP: body stream is %T, want the file so sendfile still applies", stream)
	}

	wt := writerToBody{io.NopCloser(bytes.NewReader(nil))}
	if _, _, stream := streamBody(t, true, wt, 0); stream != io.Reader(wt) {
		t.Fatalf("TLS: body stream is %T, want the body's own WriteTo kept", stream)
	}

	plain := io.NopCloser(io.LimitReader(bytes.NewReader([]byte("abc")), 3))
	body, _, stream := streamBody(t, true, plain, 3)
	if _, ok := stream.(*tlsBody); !ok {
		t.Fatalf("TLS: body stream is %T, want *tlsBody", stream)
	}
	if string(body) != "abc" {
		t.Fatalf("body = %q, want %q", body, "abc")
	}
}

func TestStreamResponseBodyOverTLSUnknownSize(t *testing.T) {
	data := make([]byte, 3*DefaultTLSBodyBufferSize+17)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	src := &plainBody{Reader: bytes.NewReader(data)}

	body, out, _ := streamBody(t, true, src, -1)
	if out.largest <= fiber.DefaultWriteBufferSize {
		t.Fatalf("largest write to the connection was %d bytes, want more than the %d byte write buffer",
			out.largest, fiber.DefaultWriteBufferSize)
	}
	got, err := io.ReadAll(httputil.NewChunkedReader(bytes.NewReader(body)))
	if err != nil {
		t.Fatalf("read chunked body: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("body differs: got %d bytes, want %d", len(got), len(data))
	}
	if !src.closed {
		t.Fatal("the body was not closed")
	}
}

func TestStreamResponseBodyOverTLSRejectsLongStream(t *testing.T) {
	// only a file is cut at its size; any other body that is too long is an error
	src := &plainBody{Reader: bytes.NewReader(make([]byte, 100))}

	_, _, _, err := streamBodyErr(t, true, src, 90)
	if err == nil || !strings.Contains(err.Error(), "body stream exceeds content-length") {
		t.Fatalf("write response error = %v, want body stream exceeds content-length", err)
	}
	if !src.closed {
		t.Fatal("the body was not closed")
	}
}

func TestStreamResponseBodyOverTLSUnknownSizeHidesWriteTo(t *testing.T) {
	// fasthttp does not call a body's own WriteTo when the size is unknown
	f, data := streamBodyFile(t, 3*DefaultTLSBodyBufferSize+17)

	body, out, _ := streamBody(t, true, f, -1)
	if out.largest <= fiber.DefaultWriteBufferSize {
		t.Fatalf("largest write to the connection was %d bytes, want more than the %d byte write buffer",
			out.largest, fiber.DefaultWriteBufferSize)
	}
	got, err := io.ReadAll(httputil.NewChunkedReader(bytes.NewReader(body)))
	if err != nil {
		t.Fatalf("read chunked body: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("body differs: got %d bytes, want %d", len(got), len(data))
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestTLSBodyWriteToShortWrite(t *testing.T) {
	b := &tlsBody{io.NopCloser(strings.NewReader("abc"))}

	n, err := b.WriteTo(shortWriter{})
	if err != io.ErrShortWrite {
		t.Fatalf("WriteTo error = %v, want %v", err, io.ErrShortWrite)
	}
	if n != 2 {
		t.Fatalf("WriteTo wrote %d bytes, want 2", n)
	}
}
