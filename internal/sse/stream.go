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
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/versity/versitygw/internal/keyring"
)

// Encrypter reads the encrypted file of the plaintext it wraps.
type Encrypter struct {
	src       io.Reader
	key       *DataKey
	footerKey *keyring.Key
	part      bool
	aead      cipher.AEAD
	seg       segment
	chunks    int64
	buf       []byte
	// out is the part of buf, or the magic or footer, that wasn't read yet
	out  []byte
	done bool
}

// Encrypt returns a reader of the encrypted file of r, whose footer is sealed
// with footerKey. part is set for a part of a multipart upload.
func (k *DataKey) Encrypt(r io.Reader, footerKey *keyring.Key, part bool) (*Encrypter, error) {
	e := &Encrypter{
		src:       r,
		key:       k,
		footerKey: footerKey,
		part:      part,
		buf:       make([]byte, ChunkSize+k.envelope.tagSize()),
		out:       []byte(magic),
	}
	if _, err := rand.Read(e.seg.salt[:]); err != nil {
		return nil, err
	}
	aead, err := e.seg.aead(k)
	if err != nil {
		return nil, err
	}
	e.aead = aead
	return e, nil
}

// Size returns how much plaintext was read.
func (e *Encrypter) Size() int64 {
	return e.seg.size
}

func (e *Encrypter) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(e.out) == 0 {
		if e.done {
			return 0, io.EOF
		}
		if err := e.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, e.out)
	e.out = e.out[n:]
	return n, nil
}

// next seals the next chunk, and the footer after the last one.
func (e *Encrypter) next() error {
	// io.ReadFull drops an error that comes with a full buffer, which is how
	// a checksum mismatch is reported
	var n int
	var err error
	for n < ChunkSize && err == nil {
		var nn int
		nn, err = e.src.Read(e.buf[n:ChunkSize])
		n += nn
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}

	if n > 0 {
		e.out = e.aead.Seal(e.buf[:0], chunkNonce(e.chunks), e.buf[:n], nil)
		e.chunks++
		e.seg.size += int64(n)
	}
	if err == nil {
		return nil
	}

	e.done = true
	e.seg.stored = magicSize + e.key.envelope.sealedSize(e.seg.size)
	l := &Layout{Envelope: e.key.envelope, part: e.part, segments: []segment{e.seg}}
	footer, err := l.Footer(e.footerKey)
	if err != nil {
		return err
	}
	e.out = append(e.out, footer...)
	return nil
}

// decrypter reads a range of the plaintext of an encrypted file.
type decrypter struct {
	src io.ReadCloser
	key *DataKey
	// segs are the segments that were not finished yet
	segs  []segment
	aead  cipher.AEAD
	chunk int64
	buf   []byte
	// out is the part of the opened chunk that wasn't read yet
	out []byte
	// skip is what comes before the range in its first chunk
	skip      int64
	remaining int64
}

// NewReader returns a reader of length bytes of the plaintext from off. It
// reads the part of the file that holds them from what open returns.
func (l *Layout) NewReader(key *DataKey, off, length int64, open func(off, length int64) (io.ReadCloser, error)) (io.ReadCloser, error) {
	if off < 0 || length < 0 || off+length > l.Size() {
		return nil, errors.New("range is outside of the object")
	}

	d := &decrypter{key: key, remaining: length}
	sealedChunkSize := ChunkSize + l.Envelope.tagSize()
	var start, end int64
	// where the data of the segment starts in the plaintext and in the file
	var plain int64
	stored := int64(magicSize)
	for i, s := range l.segments {
		if length == 0 {
			break
		}
		if d.segs == nil && off < plain+s.size {
			d.segs = l.segments[i:]
			d.chunk = (off - plain) / ChunkSize
			d.skip = (off - plain) % ChunkSize
			start = stored + d.chunk*sealedChunkSize
		}
		if off+length <= plain+s.size {
			last := (off + length - 1 - plain) / ChunkSize
			end = stored + min((last+1)*sealedChunkSize, l.Envelope.sealedSize(s.size))
			break
		}
		plain += s.size
		stored += s.stored
	}

	src, err := open(start, end-start)
	if err != nil {
		return nil, err
	}
	d.src = src
	d.buf = make([]byte, min(sealedChunkSize, end-start))
	return d, nil
}

func (d *decrypter) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if d.remaining == 0 {
		return 0, io.EOF
	}
	if len(d.out) == 0 {
		if err := d.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, d.out)
	d.out = d.out[n:]
	d.remaining -= int64(n)
	return n, nil
}

// next opens the next chunk.
func (d *decrypter) next() error {
	for d.chunk*ChunkSize >= d.segs[0].size {
		// the end of this segment and the magic of the next one
		rest := d.segs[0].stored - d.key.envelope.sealedSize(d.segs[0].size)
		if _, err := io.CopyN(io.Discard, d.src, rest); err != nil {
			return fmt.Errorf("skip to the next segment: %w", noEOF(err))
		}
		d.segs, d.aead, d.chunk = d.segs[1:], nil, 0
	}

	seg := d.segs[0]
	if d.aead == nil {
		aead, err := seg.aead(d.key)
		if err != nil {
			return err
		}
		d.aead = aead
	}

	sealed := d.buf[:min(ChunkSize, seg.size-d.chunk*ChunkSize)+d.key.envelope.tagSize()]
	if _, err := io.ReadFull(d.src, sealed); err != nil {
		return fmt.Errorf("read encrypted data: %w", noEOF(err))
	}
	out, err := d.aead.Open(sealed[:0], chunkNonce(d.chunk), sealed, nil)
	if err != nil {
		return fmt.Errorf("%w: chunk %d: %w", ErrInvalidFile, d.chunk, err)
	}
	d.chunk++
	d.out = out[d.skip:]
	d.skip = 0
	d.out = d.out[:min(int64(len(d.out)), d.remaining)]
	return nil
}

func (d *decrypter) Close() error {
	return d.src.Close()
}

// noEOF keeps a file that is too short from looking like the end of the data.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
