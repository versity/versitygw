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

// Package sessiontoken seals an STS session into its own session token, so
// that the IAM service can issue a session without storing anything and
// resolve it from the token alone.
//
// A sealed token is
//
//	"vgw1." || base64url( key id || nonce || ciphertext || tag )
//
// with no base64 padding. "vgw1." marks the token as sealed and names the
// format, version 1. The 4-byte key id names the key that sealed the token,
// so that keys can be rotated. The 24-byte nonce, the ciphertext and the
// 16-byte tag are XAES-256-GCM (see package keyring) of the session, with the marker
// and the key id as additional data. So the whole session is encrypted, and
// every byte of the token is authenticated: changing the marker, the key
// id, the nonce or the ciphertext, or cutting the token short, makes it
// invalid.
//
// The format is fixed by its version. There is nothing to negotiate inside
// a token, and a later format gets another marker and is told apart by it.
// The marker is part of what the key authenticates, so a token cannot be
// relabelled as another version's.
//
// A session token that the IAM service stores instead is unpadded base64url
// (see iamutil.GenerateSessionToken), which has no "." in it. IsSealed tells
// the two kinds apart on that alone, before any key is involved, so a token
// of one kind is never tried as the other.
package sessiontoken

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/versity/versitygw/iamapi/types"
)

const (
	// Prefix starts every sealed token of this format version.
	Prefix = "vgw1."

	// MaxSize is the largest token Seal returns, in bytes: the most STS
	// lets a session token take.
	MaxSize = 4096

	// maxPolicySize bounds the session policy a token carries, so that
	// opening a token never inflates more than this. It is far above the
	// 2048 bytes the STS API accepts.
	maxPolicySize = 1 << 16

	// flagPolicyDeflated says the policy field holds a raw DEFLATE stream
	// instead of the policy itself.
	flagPolicyDeflated = 1 << 0
	knownFlags         = flagPolicyDeflated
)

// ErrInvalidToken is returned by Open for a token that is not one this
// keyring sealed: one of another format, one that was changed or cut short,
// or one sealed with a key the keyring does not hold.
var ErrInvalidToken = errors.New("invalid sealed session token")

// TooLargeError is returned by Seal for a session whose token would be
// larger than MaxSize. Size is the size the token would have had.
type TooLargeError struct {
	Size int
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("sealed session token of %d bytes exceeds the maximum of %d bytes", e.Size, MaxSize)
}

// encoding is the base64 the token body uses. Strict refuses a body whose
// unused trailing bits are set, so that one sealed token has one spelling.
var encoding = base64.RawURLEncoding.Strict()

// IsSealed reports whether token claims to be a sealed token of any format
// version, as opposed to the token of a stored session. A stored token is
// unpadded base64url, which never contains a ".", and a sealed token always
// does. It says nothing about whether the token is valid: Open decides that.
func IsSealed(token string) bool {
	return strings.Contains(token, ".")
}

// Seal returns a token carrying session, sealed with the keyring's first
// key. The session's own SessionToken is not part of what is sealed.
//
// The token is at least minSize bytes long, as STS's
// MinimumSessionTokenSize asks. A minSize the token already reaches changes
// nothing. A larger one makes the token exactly minSize rounded up to a
// multiple of 4, which is what STS returns. The padding is zero bytes after
// the session, inside the ciphertext, so a padded token cut back to its
// natural length is invalid like any other truncated token.
//
// A session too large for MaxSize is a *TooLargeError.
func (k *Keyring) Seal(session types.Session, minSize int) (string, error) {
	plaintext, err := encodeSession(session)
	if err != nil {
		return "", err
	}

	overhead := keyIDSize + xaesOverhead
	natural := len(Prefix) + encoding.EncodedLen(overhead+len(plaintext))
	if natural > MaxSize {
		return "", &TooLargeError{Size: natural}
	}
	if minSize > natural {
		// Every 3 bytes encode to 4 characters and 2 more bytes to another
		// 3, which with the 5 of the prefix make a multiple of 4.
		size := (minSize + 3) / 4 * 4
		rawSize := (size-len(Prefix)-3)/4*3 + 2
		if size > MaxSize || len(Prefix)+encoding.EncodedLen(rawSize) != size || rawSize < overhead+len(plaintext) {
			return "", fmt.Errorf("sessiontoken: cannot pad a %d-byte token to %d bytes", natural, minSize)
		}
		plaintext = append(plaintext, make([]byte, rawSize-overhead-len(plaintext))...)
	}

	key := k.ring.Keys().First()
	sealed, err := key.Seal(plaintext, additionalData(key))
	if err != nil {
		return "", fmt.Errorf("sessiontoken: seal: %w", err)
	}

	id := key.ID()
	raw := make([]byte, 0, keyIDSize+len(sealed))
	raw = append(raw, id[:]...)
	raw = append(raw, sealed...)
	return Prefix + encoding.EncodeToString(raw), nil
}

// Open returns the session token carries, with SessionToken set to token
// itself. Any token the keyring's keys did not seal is ErrInvalidToken. Open
// does not look at the session's Expiration: an expired session's token is
// still a valid token, and telling its holder that it has expired is the
// caller's business.
func (k *Keyring) Open(token string) (*types.Session, error) {
	if !strings.HasPrefix(token, Prefix) {
		return nil, fmt.Errorf("%w: not a %q token", ErrInvalidToken, Prefix)
	}
	if len(token) > MaxSize {
		return nil, fmt.Errorf("%w: %d bytes long", ErrInvalidToken, len(token))
	}
	body := token[len(Prefix):]
	// The decoder skips line breaks, which would give one token several
	// spellings.
	if strings.ContainsAny(body, "\r\n") {
		return nil, fmt.Errorf("%w: malformed base64", ErrInvalidToken)
	}
	raw, err := encoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed base64", ErrInvalidToken)
	}
	if len(raw) < keyIDSize+xaesOverhead {
		return nil, fmt.Errorf("%w: too short", ErrInvalidToken)
	}

	key, ok := k.ring.Keys().Lookup(keyID(raw[:keyIDSize]))
	if !ok {
		return nil, fmt.Errorf("%w: sealed with key %x, which is not loaded", ErrInvalidToken, raw[:keyIDSize])
	}
	plaintext, err := key.Open(raw[keyIDSize:], additionalData(key))
	if err != nil {
		return nil, fmt.Errorf("%w: key %s did not seal it", ErrInvalidToken, key.ID())
	}

	session, err := decodeSession(plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	session.SessionToken = token
	return session, nil
}

// encodeSession serializes everything of session but its token:
//
//	flags          1 byte
//	CreateDate     uvarint, Unix seconds
//	Expiration     uvarint, Unix seconds
//	AccessKeyId, SecretAccessKey, RoleArn, RoleID, RoleSessionName,
//	Provider, Audience, Subject, Policy
//	               each a uvarint length and that many bytes
//	padding        zero bytes, to the end
//
// RoleName is left out, being the last segment of RoleArn. The policy is
// stored deflated when that is smaller. It is the only field compressed,
// and the caller that chose it is the one handed the token, so the length
// of the token tells nobody anything about another field.
func encodeSession(session types.Session) ([]byte, error) {
	switch {
	case session.AccessKeyId == "" || session.SecretAccessKey == "":
		return nil, errors.New("sessiontoken: session has no credentials")
	case session.RoleArn == "" || session.RoleID == "" || session.RoleSessionName == "":
		return nil, errors.New("sessiontoken: session has no role")
	case session.RoleName != roleNameOf(session.RoleArn):
		return nil, fmt.Errorf("sessiontoken: role name %q is not the name in role ARN %q", session.RoleName, session.RoleArn)
	case len(session.Policy) > maxPolicySize:
		return nil, fmt.Errorf("sessiontoken: session policy of %d bytes is too large", len(session.Policy))
	}
	created, err := unixSeconds(session.CreateDate)
	if err != nil {
		return nil, fmt.Errorf("sessiontoken: session create date: %w", err)
	}
	expires, err := unixSeconds(session.Expiration)
	if err != nil {
		return nil, fmt.Errorf("sessiontoken: session expiration: %w", err)
	}

	var flags byte
	policy := []byte(session.Policy)
	if deflated := deflate(policy); len(deflated) < len(policy) {
		flags |= flagPolicyDeflated
		policy = deflated
	}

	b := make([]byte, 0, 256+len(policy))
	b = append(b, flags)
	b = binary.AppendUvarint(b, created)
	b = binary.AppendUvarint(b, expires)
	for _, field := range []string{
		session.AccessKeyId, session.SecretAccessKey, session.RoleArn, session.RoleID,
		session.RoleSessionName, session.Provider, session.Audience, session.Subject,
	} {
		b = binary.AppendUvarint(b, uint64(len(field)))
		b = append(b, field...)
	}
	b = binary.AppendUvarint(b, uint64(len(policy)))
	b = append(b, policy...)
	return b, nil
}

// decodeSession reverses encodeSession. It runs only on what a key has
// authenticated, and still takes nothing on trust: a serialization it does
// not fully understand is an error, never a partly filled session.
func decodeSession(b []byte) (*types.Session, error) {
	r := fieldReader{b: b}
	flags := r.byte()
	created := r.uvarint()
	expires := r.uvarint()

	var session types.Session
	for _, field := range []*string{
		&session.AccessKeyId, &session.SecretAccessKey, &session.RoleArn, &session.RoleID,
		&session.RoleSessionName, &session.Provider, &session.Audience, &session.Subject,
	} {
		*field = string(r.bytes())
	}
	policy := r.bytes()

	switch {
	case r.failed:
		return nil, errors.New("truncated session")
	case flags&^knownFlags != 0:
		return nil, fmt.Errorf("unknown flags %#x", flags)
	case created > maxUnixSeconds || expires > maxUnixSeconds:
		return nil, errors.New("time out of range")
	case bytes.ContainsFunc(r.b, func(c rune) bool { return c != 0 }):
		return nil, errors.New("data after the session")
	}

	if flags&flagPolicyDeflated != 0 {
		var err error
		if policy, err = inflate(policy); err != nil {
			return nil, err
		}
	}
	session.Policy = string(policy)
	session.RoleName = roleNameOf(session.RoleArn)
	session.CreateDate = time.Unix(int64(created), 0).UTC()
	session.Expiration = time.Unix(int64(expires), 0).UTC()
	return &session, nil
}

// maxUnixSeconds is the last second of the year 9999, the latest time that
// formats as RFC 3339.
const maxUnixSeconds = 253402300799

// unixSeconds returns t as seconds since the Unix epoch. A session's times
// are whole seconds (see iamutil.NewSession), and one that is not would come
// back from its token as a different time than was sealed, so it is refused.
func unixSeconds(t time.Time) (uint64, error) {
	if t.Nanosecond() != 0 || t.Unix() < 0 || t.Unix() > maxUnixSeconds {
		return 0, fmt.Errorf("%s is not a whole second since 1970", t.Format(time.RFC3339Nano))
	}
	return uint64(t.Unix()), nil
}

// roleNameOf returns the role name a role ARN ends with: what follows the
// path in arn:aws:iam::<account>:role<path><name>.
func roleNameOf(roleArn string) string {
	return roleArn[strings.LastIndexByte(roleArn, '/')+1:]
}

// deflate returns policy as a raw DEFLATE stream. The token's tag covers
// it, so it needs no checksum of its own.
func deflate(policy []byte) []byte {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		// Only an invalid level fails.
		panic(err)
	}
	// Neither call fails writing to a bytes.Buffer.
	w.Write(policy)
	w.Close()
	return buf.Bytes()
}

func inflate(deflated []byte) ([]byte, error) {
	src := bytes.NewReader(deflated)
	policy, err := io.ReadAll(io.LimitReader(flate.NewReader(src), maxPolicySize+1))
	switch {
	case err != nil:
		return nil, errors.New("corrupt session policy")
	case len(policy) > maxPolicySize:
		return nil, errors.New("session policy too large")
	case src.Len() != 0:
		return nil, errors.New("data after the session policy")
	}
	return policy, nil
}

// fieldReader reads encodeSession's fields off the front of b. A read past
// the end sets failed and returns a zero value, so a caller checks once
// after reading everything.
type fieldReader struct {
	b      []byte
	failed bool
}

func (r *fieldReader) byte() byte {
	if len(r.b) == 0 {
		r.failed = true
		return 0
	}
	c := r.b[0]
	r.b = r.b[1:]
	return c
}

func (r *fieldReader) uvarint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.failed = true
		r.b = nil
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *fieldReader) bytes() []byte {
	n := r.uvarint()
	if n > uint64(len(r.b)) {
		r.failed = true
		r.b = nil
		return nil
	}
	field := r.b[:n]
	r.b = r.b[n:]
	return field
}
