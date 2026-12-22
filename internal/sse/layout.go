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
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/versity/versitygw/internal/keyring"
)

const (
	// ChunkSize is how much plaintext is sealed at once
	ChunkSize = 64 << 10
	// BlockSize divides the size of every encrypted file
	BlockSize = 4096

	gcmTagSize    = 16
	gcmNonceSize  = 12
	saltSize      = 16
	segmentSize   = saltSize + 8 + 8
	formatVersion = 1
	// version, whether it's a part, and envelope size
	bodyHeaderSize = 1 + 1 + 4
	// maxBodySize bounds what is read of a footer before it is
	// authenticated. The segments of 10,000 parts take a third of it.
	maxBodySize = 1 << 20
	// tag, key id, body size and magic
	trailerSize = keyring.Overhead + keyring.IDSize + 4 + magicSize
	magicSize   = 16

	magic = "\xd3vgw-sse\x8e\x1b\xf6\x07\xa9\x5c\xe2\x0a"
)

// ErrInvalidFile is returned for a file that is encrypted but was damaged, is a
// part where an object is expected or the other way round, or was encrypted
// with a key that is not in the key file.
var ErrInvalidFile = errors.New("invalid encrypted file")

// Layout tells where the data of an encrypted file is.
type Layout struct {
	Envelope Envelope
	// part is set for the file of a part of a multipart upload
	part     bool
	segments []segment
}

// Size returns the size of the plaintext.
func (l *Layout) Size() int64 {
	var size int64
	for _, s := range l.segments {
		size += s.size
	}
	return size
}

// AppendFile adds the data of an encrypted file of fileSize bytes to the
// layout of the file it is appended to.
func (l *Layout) AppendFile(file *Layout, fileSize int64) {
	l.segments = append(l.segments, file.segments...)
	stored := fileSize
	for _, s := range file.segments[:len(file.segments)-1] {
		stored -= s.stored
	}
	l.segments[len(l.segments)-1].stored = stored
}

// Footer returns what ends a file that has the layout, sealed with key.
func (l *Layout) Footer(key *keyring.Key) ([]byte, error) {
	env, err := json.Marshal(l.Envelope)
	if err != nil {
		return nil, err
	}

	body := []byte{formatVersion, 0}
	if l.part {
		body[1] = 1
	}
	body = binary.BigEndian.AppendUint32(body, uint32(len(env)))
	body = append(body, env...)
	var stored int64
	for _, s := range l.segments {
		body = append(body, s.salt[:]...)
		body = binary.BigEndian.AppendUint64(body, uint64(s.size))
		body = binary.BigEndian.AppendUint64(body, uint64(s.stored))
		stored += s.stored
	}
	if len(body) > maxBodySize {
		return nil, fmt.Errorf("footer of %d bytes is larger than %d", len(body), maxBodySize)
	}

	tag, err := key.Seal(nil, body)
	if err != nil {
		return nil, fmt.Errorf("seal footer: %w", err)
	}
	id := key.ID()

	footer := make([]byte, padding(stored+int64(len(body)+trailerSize)), BlockSize+len(body)+trailerSize)
	footer = append(footer, body...)
	footer = append(footer, tag...)
	footer = append(footer, id[:]...)
	footer = binary.BigEndian.AppendUint32(footer, uint32(len(body)))
	return append(footer, magic...), nil
}

// ReadLayout reads the footer of a file of size bytes, which is expected to be
// a part of a multipart upload if part is set, and an object if not. It returns
// nil for a file that is not encrypted. Only whole blocks are read.
func ReadLayout(f io.ReaderAt, size int64, keys *keyring.Set, part bool) (*Layout, error) {
	head, err := readBlocks(f, 0, min(size, BlockSize))
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(head, []byte(magic)) {
		return nil, nil
	}
	if size%BlockSize != 0 {
		return nil, fmt.Errorf("%w: the size is not a multiple of %d", ErrInvalidFile, BlockSize)
	}

	tail, err := readBlocks(f, size-BlockSize, BlockSize)
	if err != nil {
		return nil, err
	}
	if !bytes.HasSuffix(tail, []byte(magic)) {
		return nil, fmt.Errorf("%w: no footer", ErrInvalidFile)
	}

	sizeAt := len(tail) - magicSize - 4
	bodySize := int64(binary.BigEndian.Uint32(tail[sizeAt:]))
	footerSize := bodySize + trailerSize
	if bodySize < bodyHeaderSize || bodySize > maxBodySize || footerSize > size {
		return nil, fmt.Errorf("%w: bad footer size", ErrInvalidFile)
	}
	if footerSize > int64(len(tail)) {
		n := footerSize + padding(footerSize)
		tail, err = readBlocks(f, size-n, n)
		if err != nil {
			return nil, err
		}
	}

	footer := tail[int64(len(tail))-footerSize:]
	body, trailer := footer[:bodySize], footer[bodySize:]
	tag, id := trailer[:keyring.Overhead], keyring.ID(trailer[keyring.Overhead:])
	key, ok := keys.Lookup(id)
	if !ok {
		return nil, fmt.Errorf("%w: no key %s in the key file", ErrInvalidFile, id)
	}
	if _, err := key.Open(tag, body); err != nil {
		return nil, fmt.Errorf("%w: footer: %w", ErrInvalidFile, err)
	}

	l, err := parseBody(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFile, err)
	}
	if l.part != part {
		return nil, fmt.Errorf("%w: part of an upload: %v, expected: %v", ErrInvalidFile, l.part, part)
	}
	return l, nil
}

// readBlocks reads the blocks of the file that hold the n bytes from off, and
// returns the n bytes.
func readBlocks(f io.ReaderAt, off, n int64) ([]byte, error) {
	b := make([]byte, n+padding(n))
	read, err := f.ReadAt(b, off)
	if int64(read) < n {
		return nil, fmt.Errorf("read %d bytes from %d: %w", n, off, noEOF(err))
	}
	return b[:n], nil
}

// parseBody parses the body of a footer, which the tag authenticated.
func parseBody(body []byte) (*Layout, error) {
	if body[0] != formatVersion {
		return nil, fmt.Errorf("unknown format version %d", body[0])
	}
	envSize := int64(binary.BigEndian.Uint32(body[2:]))
	rest := body[bodyHeaderSize:]
	if envSize > int64(len(rest)) || (int64(len(rest))-envSize)%segmentSize != 0 {
		return nil, errors.New("bad envelope size")
	}

	l := &Layout{part: body[1] != 0}
	if err := json.Unmarshal(rest[:envSize], &l.Envelope); err != nil {
		return nil, fmt.Errorf("parse envelope: %w", err)
	}
	for rest = rest[envSize:]; len(rest) > 0; rest = rest[segmentSize:] {
		l.segments = append(l.segments, segment{
			salt:   [saltSize]byte(rest),
			size:   int64(binary.BigEndian.Uint64(rest[saltSize:])),
			stored: int64(binary.BigEndian.Uint64(rest[saltSize+8:])),
		})
	}
	// an empty object has a segment as well
	if len(l.segments) == 0 {
		return nil, errors.New("no segments")
	}
	return l, nil
}

// padding returns how many bytes n is short of a multiple of BlockSize.
func padding(n int64) int64 {
	return (BlockSize - n%BlockSize) % BlockSize
}

// segment is the encrypted data of one part of an object.
type segment struct {
	salt [saltSize]byte
	// size is the size of the plaintext
	size int64
	// stored is the distance in the file to the next segment
	stored int64
}

// aead returns the cipher of the segment's chunks.
func (s segment) aead(key *DataKey) (cipher.AEAD, error) {
	inner, err := s.layer(key.secret, "versitygw sse segment")
	if err != nil || !key.envelope.isDualLayer() {
		return inner, err
	}
	outer, err := s.layer(key.outer, "versitygw sse outer segment")
	if err != nil {
		return nil, err
	}
	return dualLayer{inner, outer}, nil
}

func (s segment) layer(secret []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, s.salt[:], info, dataKeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// dualLayer seals with inner, and what that returns with outer.
type dualLayer struct {
	inner, outer cipher.AEAD
}

func (d dualLayer) NonceSize() int {
	return d.inner.NonceSize()
}

func (d dualLayer) Overhead() int {
	return d.inner.Overhead() + d.outer.Overhead()
}

func (d dualLayer) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	sealed := d.inner.Seal(dst, nonce, plaintext, additionalData)
	return d.outer.Seal(sealed[:len(dst)], nonce, sealed[len(dst):], additionalData)
}

func (d dualLayer) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	sealed, err := d.outer.Open(dst, nonce, ciphertext, additionalData)
	if err != nil {
		return nil, err
	}
	return d.inner.Open(sealed[:len(dst)], nonce, sealed[len(dst):], additionalData)
}

// chunkNonce is the nonce of a chunk: no two chunks of a segment, which has a
// key of its own, share one.
func chunkNonce(index int64) []byte {
	nonce := make([]byte, gcmNonceSize)
	binary.BigEndian.PutUint64(nonce[gcmNonceSize-8:], uint64(index))
	return nonce
}
