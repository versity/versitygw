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

package sse

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/internal/keyring"
)

func newKeys(t *testing.T) *keyring.Set {
	t.Helper()
	line, err := keyring.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	set, err := keyring.Parse("test", []byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// The data is encrypted in one layer with AES256, and in two with
// aws:kms:dsse.
var algorithms = []types.ServerSideEncryption{
	types.ServerSideEncryptionAes256,
	types.ServerSideEncryptionAwsKmsDsse,
}

func newDataKey(t *testing.T, keys *keyring.Set, algorithm types.ServerSideEncryption) *DataKey {
	t.Helper()
	key, err := NewDataKey(Envelope{
		Algorithm: algorithm,
		KeyID:     keys.First().ID(),
	}, keys.First(), keys.First())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func randomData(size int) []byte {
	data := make([]byte, size)
	rand.Read(data)
	return data
}

// encrypt returns the file of an object, or of a part of an upload.
func encrypt(t *testing.T, key *DataKey, keys *keyring.Set, data []byte, part bool) []byte {
	t.Helper()
	e, err := key.Encrypt(bytes.NewReader(data), keys.First(), part)
	if err != nil {
		t.Fatal(err)
	}
	file, err := io.ReadAll(e)
	if err != nil {
		t.Fatal(err)
	}
	if e.Size() != int64(len(data)) {
		t.Fatalf("Size = %d, want %d", e.Size(), len(data))
	}
	want, err := key.Envelope().FileSize(int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(file)) != want || want%BlockSize != 0 {
		t.Fatalf("file of %d bytes has %d bytes, FileSize says %d", len(data), len(file), want)
	}
	return file
}

// concat returns the file of an object made of the files of its parts.
func concat(t *testing.T, env Envelope, keys *keyring.Set, parts ...[]byte) []byte {
	t.Helper()
	l := &Layout{Envelope: env}
	var file []byte
	for _, part := range parts {
		pl, err := ReadLayout(bytes.NewReader(part), int64(len(part)), keys, true)
		if err != nil || pl == nil {
			t.Fatalf("read part layout: %v, %v", pl, err)
		}
		l.AppendFile(pl, int64(len(part)))
		file = append(file, part...)
	}
	footer, err := l.Footer(keys.First())
	if err != nil {
		t.Fatal(err)
	}
	return append(file, footer...)
}

// decrypt reads a range of the object, and fails the test if it reads outside
// of the part of the file it asked for.
func decrypt(keys *keyring.Set, file []byte, off, length int64) ([]byte, error) {
	l, err := ReadLayout(bytes.NewReader(file), int64(len(file)), keys, false)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return nil, errors.New("file is not encrypted")
	}
	key, err := l.Envelope.Open(keys.First(), keys.First())
	if err != nil {
		return nil, err
	}
	r, err := l.NewReader(key, off, length, func(off, length int64) (io.ReadCloser, error) {
		return io.NopCloser(io.NewSectionReader(bytes.NewReader(file), off, length)), nil
	})
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func TestRoundTrip(t *testing.T) {
	keys := newKeys(t)
	for _, algorithm := range algorithms {
		for _, size := range []int{0, 1, 4095, 4096, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3*ChunkSize + 100} {
			t.Run(fmt.Sprintf("%v/%d", algorithm, size), func(t *testing.T) {
				data := randomData(size)
				file := encrypt(t, newDataKey(t, keys, algorithm), keys, data, false)
				if size > 16 && bytes.Contains(file, data[:16]) {
					t.Error("the file has plaintext")
				}
				got, err := decrypt(keys, file, 0, int64(size))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, data) {
					t.Error("decrypted data differs")
				}
			})
		}
	}
}

func TestRanges(t *testing.T) {
	for _, algorithm := range algorithms {
		t.Run(string(algorithm), func(t *testing.T) { testRanges(t, algorithm) })
	}
}

func testRanges(t *testing.T, algorithm types.ServerSideEncryption) {
	keys := newKeys(t)
	key := newDataKey(t, keys, algorithm)

	var data []byte
	var parts [][]byte
	for _, size := range []int{2*ChunkSize + 10, 1, 0, ChunkSize, 5000, 0} {
		part := randomData(size)
		data = append(data, part...)
		parts = append(parts, encrypt(t, key, keys, part, true))
	}
	file := concat(t, *key.Envelope(), keys, parts...)
	if len(file)%BlockSize != 0 {
		t.Errorf("file has %d bytes, not a multiple of %d", len(file), BlockSize)
	}

	size := int64(len(data))
	edges := []int64{0, 1, ChunkSize - 1, ChunkSize, 2*ChunkSize + 9, 2*ChunkSize + 10, 2*ChunkSize + 11,
		2*ChunkSize + 12, 3*ChunkSize + 11, size - 1, size}
	for _, start := range edges {
		for _, end := range edges {
			if end < start {
				continue
			}
			got, err := decrypt(keys, file, start, end-start)
			if err != nil {
				t.Fatalf("read [%d, %d): %v", start, end, err)
			}
			if !bytes.Equal(got, data[start:end]) {
				t.Errorf("read [%d, %d): data differs", start, end)
			}
		}
	}

	for _, r := range [][2]int64{{0, size + 1}, {size, 1}, {-1, 1}} {
		if _, err := decrypt(keys, file, r[0], r[1]); err == nil {
			t.Errorf("read %d bytes from %d: no error", r[1], r[0])
		}
	}
}

func TestManyParts(t *testing.T) {
	keys := newKeys(t)
	key := newDataKey(t, keys, types.ServerSideEncryptionAes256)

	part := encrypt(t, key, keys, []byte("part"), true)
	parts := make([][]byte, 1000)
	for i := range parts {
		parts[i] = part
	}
	got, err := decrypt(keys, concat(t, *key.Envelope(), keys, parts...), 0, 4000)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bytes.Repeat([]byte("part"), 1000)) {
		t.Error("decrypted data differs")
	}
}

func TestDamagedFile(t *testing.T) {
	for _, algorithm := range algorithms {
		t.Run(string(algorithm), func(t *testing.T) { testDamagedFile(t, algorithm) })
	}
}

func testDamagedFile(t *testing.T, algorithm types.ServerSideEncryption) {
	keys := newKeys(t)
	data := randomData(2*ChunkSize + 100)
	key := newDataKey(t, keys, algorithm)
	file := encrypt(t, key, keys, data, false)
	sealedChunkSize := ChunkSize + int(key.Envelope().tagSize())

	tests := map[string]func(f []byte) []byte{
		"data": func(f []byte) []byte {
			f[ChunkSize+500] ^= 1
			return f
		},
		"chunk tag": func(f []byte) []byte {
			f[magicSize+sealedChunkSize-1] ^= 1
			return f
		},
		"swapped chunks": func(f []byte) []byte {
			chunks := f[magicSize:]
			first := bytes.Clone(chunks[:sealedChunkSize])
			copy(chunks, chunks[sealedChunkSize:2*sealedChunkSize])
			copy(chunks[sealedChunkSize:], first)
			return f
		},
		"footer body": func(f []byte) []byte {
			f[len(f)-trailerSize-1] ^= 1
			return f
		},
		"footer tag": func(f []byte) []byte {
			f[len(f)-trailerSize] ^= 1
			return f
		},
		"key id": func(f []byte) []byte {
			f[len(f)-magicSize-5] ^= 1
			return f
		},
		"body size": func(f []byte) []byte {
			f[len(f)-magicSize-4] = 0xff
			return f
		},
		"missing block": func(f []byte) []byte {
			return append(f[:BlockSize], f[2*BlockSize:]...)
		},
		"magic": func(f []byte) []byte {
			f[len(f)-1] ^= 1
			return f
		},
		"missing last byte": func(f []byte) []byte {
			return f[:len(f)-1]
		},
		"missing last block": func(f []byte) []byte {
			return f[:len(f)-BlockSize]
		},
		"only the start": func(f []byte) []byte {
			return f[:100]
		},
	}
	for name, damage := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := decrypt(keys, damage(bytes.Clone(file)), 0, int64(len(data)))
			if !errors.Is(err, ErrInvalidFile) {
				t.Errorf("err = %v, want %v", err, ErrInvalidFile)
			}
			if len(got) > 0 && !bytes.HasPrefix(data, got) {
				t.Error("read data that the object doesn't have")
			}
		})
	}

	t.Run("other key file", func(t *testing.T) {
		if _, err := decrypt(newKeys(t), file, 0, 1); !errors.Is(err, ErrInvalidFile) {
			t.Errorf("err = %v, want %v", err, ErrInvalidFile)
		}
	})
}

// An object that was cut after its first part, or replaced with one, is not
// taken for a complete object.
func TestPartIsNotObject(t *testing.T) {
	keys := newKeys(t)
	key := newDataKey(t, keys, types.ServerSideEncryptionAes256)
	part := encrypt(t, key, keys, []byte("part"), true)
	object := concat(t, *key.Envelope(), keys, part, part)
	if !bytes.HasPrefix(object, part) {
		t.Fatal("the object doesn't start with its first part")
	}
	for name, test := range map[string]struct {
		file []byte
		part bool
	}{
		"part as object": {part, false},
		"object as part": {object, true},
	} {
		_, err := ReadLayout(bytes.NewReader(test.file), int64(len(test.file)), keys, test.part)
		if !errors.Is(err, ErrInvalidFile) {
			t.Errorf("%s: err = %v, want %v", name, err, ErrInvalidFile)
		}
	}
}

// readSizes records the largest read of a file.
type readSizes struct {
	io.ReaderAt
	largest int
}

func (r *readSizes) ReadAt(p []byte, off int64) (int, error) {
	r.largest = max(r.largest, len(p))
	return r.ReaderAt.ReadAt(p, off)
}

// A file that is not from the gateway can claim a footer of any size, which is
// not read if no footer has that size.
func TestOversizedFooter(t *testing.T) {
	keys := newKeys(t)
	file := make([]byte, 4*maxBodySize)
	copy(file, magic)
	copy(file[len(file)-magicSize:], magic)
	binary.BigEndian.PutUint32(file[len(file)-magicSize-4:], maxBodySize+1)

	r := &readSizes{ReaderAt: bytes.NewReader(file)}
	_, err := ReadLayout(r, int64(len(file)), keys, false)
	if !errors.Is(err, ErrInvalidFile) {
		t.Errorf("err = %v, want %v", err, ErrInvalidFile)
	}
	if r.largest > BlockSize {
		t.Errorf("read %d bytes at once, want at most %d", r.largest, BlockSize)
	}

	l := &Layout{segments: make([]segment, maxBodySize/segmentSize+1)}
	if _, err := l.Footer(keys.First()); err == nil {
		t.Error("built a footer that ReadLayout doesn't read")
	}
}

// A footer that a key of the key file sealed is still checked.
func TestFooterBody(t *testing.T) {
	keys := newKeys(t)
	const env = `{"algorithm":"AES256"}`
	header := func(version byte, envSize int) []byte {
		return binary.BigEndian.AppendUint32([]byte{version, 0}, uint32(envSize))
	}
	seg := binary.BigEndian.AppendUint64(make([]byte, saltSize), 5)
	seg = binary.BigEndian.AppendUint64(seg, BlockSize)

	tests := map[string]struct {
		body  []byte
		valid bool
	}{
		"one segment":           {slices.Concat(header(formatVersion, len(env)), []byte(env), seg), true},
		"unknown version":       {slices.Concat(header(formatVersion+1, len(env)), []byte(env), seg), false},
		"shorter than a header": {header(formatVersion, 0)[:bodyHeaderSize-1], false},
		"envelope past the end": {slices.Concat(header(formatVersion, len(env)+1), []byte(env)), false},
		"part of a segment":     {slices.Concat(header(formatVersion, len(env)), []byte(env), seg[:segmentSize-1]), false},
		"envelope is not JSON":  {slices.Concat(header(formatVersion, 1), []byte("{"), seg), false},
		"no segments":           {slices.Concat(header(formatVersion, len(env)), []byte(env)), false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			tag, err := keys.First().Seal(nil, test.body)
			if err != nil {
				t.Fatal(err)
			}
			id := keys.First().ID()
			file := make([]byte, BlockSize-len(test.body)-trailerSize, BlockSize)
			copy(file, magic)
			file = append(file, test.body...)
			file = append(file, tag...)
			file = append(file, id[:]...)
			file = binary.BigEndian.AppendUint32(file, uint32(len(test.body)))
			file = append(file, magic...)

			l, err := ReadLayout(bytes.NewReader(file), int64(len(file)), keys, false)
			if !test.valid {
				if !errors.Is(err, ErrInvalidFile) {
					t.Errorf("err = %v, want %v", err, ErrInvalidFile)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if l.Size() != 5 || l.Envelope.Algorithm != types.ServerSideEncryptionAes256 {
				t.Errorf("layout of %d bytes with the envelope %+v", l.Size(), l.Envelope)
			}
		})
	}
}

// A file that is shorter than its footer says, or than the size it is read
// with, is an error and not the end of the data.
func TestShortFile(t *testing.T) {
	keys := newKeys(t)
	key := newDataKey(t, keys, types.ServerSideEncryptionAes256)
	data := [][]byte{randomData(ChunkSize + 10), randomData(100)}
	first := encrypt(t, key, keys, data[0], true)
	file := concat(t, *key.Envelope(), keys, first, encrypt(t, key, keys, data[1], true))
	plain := bytes.Join(data, nil)
	l, err := ReadLayout(bytes.NewReader(file), int64(len(file)), keys, false)
	if err != nil {
		t.Fatal(err)
	}

	const sealedChunkSize = ChunkSize + gcmTagSize
	for name, left := range map[string]int{
		"inside a chunk":   magicSize + 100,
		"between chunks":   magicSize + sealedChunkSize,
		"after a segment":  magicSize + sealedChunkSize + 10 + gcmTagSize,
		"before a segment": len(first) + magicSize,
	} {
		t.Run(name, func(t *testing.T) {
			r, err := l.NewReader(key, 0, l.Size(), func(off, length int64) (io.ReadCloser, error) {
				return io.NopCloser(io.NewSectionReader(bytes.NewReader(file[:left]), off, length)), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("err = %v, want %v", err, io.ErrUnexpectedEOF)
			}
			if len(got) == len(plain) || !bytes.HasPrefix(plain, got) {
				t.Errorf("read %d bytes that are not the start of the data", len(got))
			}
		})
	}

	for name, left := range map[string]int{"first block": 100, "last block": len(file) - BlockSize} {
		_, err := ReadLayout(bytes.NewReader(file[:left]), int64(len(file)), keys, false)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("layout without the %s: err = %v, want %v", name, err, io.ErrUnexpectedEOF)
		}
	}
}

// A range is read from the chunks that hold it, and from nothing else of the
// file.
func TestRangeLocality(t *testing.T) {
	for _, algorithm := range algorithms {
		t.Run(string(algorithm), func(t *testing.T) { testRangeLocality(t, algorithm) })
	}
}

func testRangeLocality(t *testing.T, algorithm types.ServerSideEncryption) {
	keys := newKeys(t)
	key := newDataKey(t, keys, algorithm)
	data := [][]byte{randomData(3 * ChunkSize), randomData(2 * ChunkSize)}
	first := encrypt(t, key, keys, data[0], true)
	file := concat(t, *key.Envelope(), keys, first, encrypt(t, key, keys, data[1], true))
	plain := bytes.Join(data, nil)
	l, err := ReadLayout(bytes.NewReader(file), int64(len(file)), keys, false)
	if err != nil {
		t.Fatal(err)
	}

	sealed := ChunkSize + key.Envelope().tagSize()
	// where the chunks of the second segment start
	second := int64(len(first)) + magicSize
	for name, test := range map[string]struct{ off, length, start, end int64 }{
		"inside a chunk":       {ChunkSize + 10, 100, magicSize + sealed, magicSize + 2*sealed},
		"a chunk":              {ChunkSize, ChunkSize, magicSize + sealed, magicSize + 2*sealed},
		"across chunks":        {ChunkSize - 1, 2, magicSize, magicSize + 2*sealed},
		"across segments":      {3*ChunkSize - 1, 2, magicSize + 2*sealed, second + sealed},
		"in the last segment":  {4 * ChunkSize, 1, second + sealed, second + 2*sealed},
		"the last segment":     {3 * ChunkSize, 2 * ChunkSize, second, second + 2*sealed},
		"nothing":              {100, 0, 0, 0},
		"nothing at the end":   {5 * ChunkSize, 0, 0, 0},
		"everything":           {0, 5 * ChunkSize, magicSize, second + 2*sealed},
		"end of first segment": {3*ChunkSize - 1, 1, magicSize + 2*sealed, magicSize + 3*sealed},
	} {
		t.Run(name, func(t *testing.T) {
			var start, end int64
			r, err := l.NewReader(key, test.off, test.length, func(off, length int64) (io.ReadCloser, error) {
				start, end = off, off+length
				return io.NopCloser(io.NewSectionReader(bytes.NewReader(file), off, length)), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plain[test.off:test.off+test.length]) {
				t.Error("data differs")
			}
			if start != test.start || end != test.end {
				t.Errorf("read [%d, %d) of the file, want [%d, %d)", start, end, test.start, test.end)
			}
		})
	}
}

// Every file has a salt of its own: the same data is not stored the same way
// twice, also not with one data key, which the parts of an upload share.
func TestSaltPerFile(t *testing.T) {
	keys := newKeys(t)
	for _, algorithm := range algorithms {
		key := newDataKey(t, keys, algorithm)
		data := randomData(ChunkSize + 100)
		first, second := encrypt(t, key, keys, data, true), encrypt(t, key, keys, data, true)
		if bytes.Equal(first[magicSize:2*magicSize], second[magicSize:2*magicSize]) {
			t.Errorf("%v: two files of the same data start with the same bytes", algorithm)
		}
		got, err := decrypt(keys, concat(t, *key.Envelope(), keys, first, second), 0, int64(2*len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, slices.Concat(data, data)) {
			t.Errorf("%v: decrypted data differs", algorithm)
		}
	}
}

func TestNotEncrypted(t *testing.T) {
	keys := newKeys(t)
	for _, data := range [][]byte{nil, []byte("text"), randomData(BlockSize), randomData(BlockSize + 1)} {
		l, err := ReadLayout(bytes.NewReader(data), int64(len(data)), keys, false)
		if l != nil || err != nil {
			t.Errorf("ReadLayout of %d plain bytes = %v, %v", len(data), l, err)
		}
	}
}

func TestEnvelopeIsBound(t *testing.T) {
	keys := newKeys(t)
	env := *newDataKey(t, keys, types.ServerSideEncryptionAes256).Envelope()
	env.Algorithm = types.ServerSideEncryptionAwsKms
	if _, err := env.Open(keys.First(), keys.First()); !errors.Is(err, keyring.ErrOpen) {
		t.Errorf("err = %v, want %v", err, keyring.ErrOpen)
	}
}

// What the outer layer seals is still encrypted, and neither key opens the
// data alone.
func TestDualLayer(t *testing.T) {
	keys, otherKeys := newKeys(t), newKeys(t)
	key := newDataKey(t, keys, types.ServerSideEncryptionAwsKmsDsse)
	if bytes.Equal(key.secret, key.outer) {
		t.Fatal("both layers have the same key")
	}
	data := randomData(1000)
	file := encrypt(t, key, keys, data, false)
	l, err := ReadLayout(bytes.NewReader(file), int64(len(file)), keys, false)
	if err != nil {
		t.Fatal(err)
	}

	seg := l.segments[0]
	outer, err := seg.layer(key.outer, "versitygw sse outer segment")
	if err != nil {
		t.Fatal(err)
	}
	inside, err := outer.Open(nil, chunkNonce(0), file[magicSize:magicSize+key.Envelope().sealedSize(1000)], nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(inside, data[:16]) {
		t.Error("the outer layer holds plaintext")
	}

	// damage under an intact outer layer is found by the inner one
	inside[0] ^= 1
	damaged := bytes.Clone(file)
	outer.Seal(damaged[:magicSize], chunkNonce(0), inside, nil)
	if _, err := decrypt(keys, damaged, 0, 1000); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("damaged inner layer: err = %v, want %v", err, ErrInvalidFile)
	}

	for name, k := range map[string][2]*keyring.Set{"inner": {otherKeys, keys}, "outer": {keys, otherKeys}} {
		if _, err := l.Envelope.Open(k[0].First(), k[1].First()); !errors.Is(err, keyring.ErrOpen) {
			t.Errorf("another %s key: err = %v, want %v", name, err, keyring.ErrOpen)
		}
	}
}

// lastReader returns its error together with the end of the data, as a hash
// reader does for a checksum mismatch.
type lastReader struct {
	data []byte
	err  error
}

func (r *lastReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		return n, r.err
	}
	return n, nil
}

func TestEncryptSourceError(t *testing.T) {
	keys := newKeys(t)
	mismatch := errors.New("checksum mismatch")
	for _, size := range []int{0, 10, ChunkSize, ChunkSize + 1} {
		e, err := newDataKey(t, keys, types.ServerSideEncryptionAes256).Encrypt(&lastReader{data: randomData(size), err: mismatch}, keys.First(), false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, e); !errors.Is(err, mismatch) {
			t.Errorf("%d bytes: err = %v, want %v", size, err, mismatch)
		}
	}
}
