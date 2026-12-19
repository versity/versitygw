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

package sessiontoken

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/versity/versitygw/iamapi/types"
)

// testKeyring returns a keyring holding fresh keys, and the keys as key
// file lines.
func testKeyring(t testing.TB, keys int) (*Keyring, []string) {
	t.Helper()
	lines := make([]string, keys)
	for i := range lines {
		line, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		lines[i] = line
	}
	ring, err := NewKeyring(func() ([]byte, error) {
		return []byte(strings.Join(lines, "\n")), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return ring, lines
}

func testSession() types.Session {
	created := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	return types.Session{
		AccessKeyId:     "ASIAQWERTYUIOPASDFGHJ",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		RoleArn:         "arn:aws:iam::000000000000:role/reader",
		RoleName:        "reader",
		RoleID:          "AROAQWERTYUIOPASDFGHJ",
		RoleSessionName: "session1",
		CreateDate:      created,
		Expiration:      created.Add(time.Hour),
	}
}

func webIdentitySession() types.Session {
	s := testSession()
	s.Provider = "arn:aws:iam::000000000000:oidc-provider/token.actions.githubusercontent.com"
	s.Audience = "sts.amazonaws.com"
	s.Subject = "repo:versity/versitygw:ref:refs/heads/main"
	return s
}

const typicalPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::reports/2026/*"},{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::reports","Condition":{"StringLike":{"s3:prefix":"2026/*"}}}]}`

// randomText returns n characters that do not compress: base64 of random
// bytes, 6 bits of entropy in each.
func randomText(t testing.TB, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)[:n]
}

// tokenKeyID returns the id of the key that sealed token, read from the
// token's cleartext header.
func tokenKeyID(t testing.TB, token string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, Prefix))
	if err != nil || len(raw) < keyIDSize {
		t.Fatalf("token %q has no key id", token)
	}
	return keyID(raw[:keyIDSize]).String()
}

var tokenPattern = regexp.MustCompile(`^vgw1\.[A-Za-z0-9_-]+$`)

func TestSealOpenRoundTrip(t *testing.T) {
	ring, _ := testKeyring(t, 1)

	withPolicy := func(s types.Session, policy string) types.Session {
		s.Policy = policy
		return s
	}
	longNames := testSession()
	longNames.RoleArn = "arn:aws:iam::000000000000:role/" + strings.Repeat("p", 510) + "/" + strings.Repeat("r", 64)
	longNames.RoleName = strings.Repeat("r", 64)
	longNames.RoleSessionName = strings.Repeat("n", 64)
	unicode := webIdentitySession()
	unicode.Subject = "user:Ünïcödé/名前\x00\xff"
	farFuture := testSession()
	farFuture.Expiration = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

	for _, tc := range []struct {
		name    string
		session types.Session
	}{
		{"AssumeRole session", testSession()},
		{"web identity session", webIdentitySession()},
		{"session policy", withPolicy(testSession(), typicalPolicy)},
		{"policy that does not compress", withPolicy(testSession(), randomText(t, 1500))},
		{"one-byte policy", withPolicy(testSession(), "x")},
		{"longest role path and names", longNames},
		{"non-ASCII subject", unicode},
		{"expiration in the year 9999", farFuture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := ring.Seal(tc.session, 0)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			if !tokenPattern.MatchString(token) {
				t.Errorf("token %q is not %s followed by base64url", token, Prefix)
			}
			if !IsSealed(token) {
				t.Errorf("IsSealed(%q) = false", token)
			}
			if len(token) > MaxSize {
				t.Errorf("token is %d bytes, more than %d", len(token), MaxSize)
			}

			got, err := ring.Open(token)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			want := tc.session
			want.SessionToken = token
			if !reflect.DeepEqual(*got, want) {
				t.Errorf("Open returned\n%+v\nwant\n%+v", *got, want)
			}
		})
	}
}

// What the session's own SessionToken holds when it is sealed makes no
// difference: it is not part of what is sealed.
func TestSealIgnoresSessionToken(t *testing.T) {
	ring, _ := testKeyring(t, 1)
	session := testSession()
	session.SessionToken = "left over"

	token, err := ring.Seal(session, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ring.Open(token)
	if err != nil {
		t.Fatal(err)
	}
	if got.SessionToken != token {
		t.Errorf("SessionToken = %q, want the token itself", got.SessionToken)
	}
}

func TestSealIsRandomized(t *testing.T) {
	ring, _ := testKeyring(t, 1)
	seen := make(map[string]bool)
	for range 100 {
		token, err := ring.Seal(testSession(), 0)
		if err != nil {
			t.Fatal(err)
		}
		if seen[token] {
			t.Fatalf("token %q sealed twice", token)
		}
		seen[token] = true
	}
}

// The token sizes the design depends on. A typical token is a fraction of
// what AWS's own take. A session minted by AssumeRole always fits within
// MaxSize, whatever the caller sends: its largest fields are the role ARN
// and the session policy, and both are bounded. One minted from a web
// identity token carries that token's subject as well, which is not.
func TestTokenSizes(t *testing.T) {
	ring, _ := testKeyring(t, 1)
	size := func(s types.Session) int {
		t.Helper()
		token, err := ring.Seal(s, 0)
		if err != nil {
			t.Fatal(err)
		}
		return len(token)
	}
	withPolicy := func(s types.Session, policy string) types.Session {
		s.Policy = policy
		return s
	}
	// The largest a session policy can be, 2048 bytes, and of bytes that
	// do not compress at all.
	random := make([]byte, 2048)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}

	// The longest role path, role name and session name IAM accepts.
	longNames := testSession()
	longNames.RoleArn = "arn:aws:iam::000000000000:role/" + strings.Repeat("p", 510) + "/" + strings.Repeat("r", 64)
	longNames.RoleName = strings.Repeat("r", 64)
	longNames.RoleSessionName = strings.Repeat("n", 64)

	// And the longest provider URL and client id, with a subject as long as
	// STS documents one to be.
	longWebIdentity := longNames
	longWebIdentity.Provider = "arn:aws:iam::000000000000:oidc-provider/" + strings.Repeat("u", 255)
	longWebIdentity.Audience = strings.Repeat("a", 255)
	longWebIdentity.Subject = strings.Repeat("s", 255)

	for _, tc := range []struct {
		name    string
		session types.Session
		max     int
	}{
		{"AssumeRole, no policy", testSession(), 300},
		{"web identity, no policy", webIdentitySession(), 500},
		{"AssumeRole, typical policy", withPolicy(testSession(), typicalPolicy), 500},
		{"web identity, typical policy", withPolicy(webIdentitySession(), typicalPolicy), 700},
		{"AssumeRole, 2048 random bytes of policy", withPolicy(testSession(), string(random)), 3100},
		{"AssumeRole, longest names", longNames, 1200},
		{"AssumeRole, longest names, 2048 random bytes of policy", withPolicy(longNames, string(random)), MaxSize},
		{"web identity, longest names", longWebIdentity, 2200},
	} {
		got := size(tc.session)
		t.Logf("%-56s %4d bytes", tc.name, got)
		if got > tc.max {
			t.Errorf("%s: token is %d bytes, more than the %d expected", tc.name, got, tc.max)
		}
	}

	// A web identity session with everything at its largest does not fit.
	var tooLarge *TooLargeError
	if _, err := ring.Seal(withPolicy(longWebIdentity, string(random)), 0); !errors.As(err, &tooLarge) {
		t.Errorf("Seal of the largest web identity session: %v, want a TooLargeError", err)
	} else {
		t.Logf("%-56s %4d bytes, refused", "web identity, longest names, 2048 random bytes of policy", tooLarge.Size)
	}

	// A policy that compresses makes a much smaller token than one of the
	// same length that does not.
	repetitive := strings.Repeat(`{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/*"},`, 27)[:2048]
	if compressed, incompressible := size(withPolicy(testSession(), repetitive)), size(withPolicy(testSession(), string(random))); compressed >= incompressible/4 {
		t.Errorf("a repetitive 2048-byte policy made a %d-byte token, a random one %d bytes", compressed, incompressible)
	}
}

func TestSealPadsToMinimumSize(t *testing.T) {
	ring, _ := testKeyring(t, 1)
	session := webIdentitySession()
	session.Policy = typicalPolicy

	natural, err := ring.Seal(session, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := len(natural)

	sizes := []int{-1, 0, 1, n - 1, n, 1000, 1001, 1002, 1003, 1004, 2048, 4093, 4094, 4095, 4096}
	for size := n + 1; size <= n+64; size++ {
		sizes = append(sizes, size)
	}
	for _, minSize := range sizes {
		token, err := ring.Seal(session, minSize)
		if err != nil {
			t.Fatalf("Seal(minSize %d): %v", minSize, err)
		}
		want := n
		if minSize > n {
			want = (minSize + 3) / 4 * 4
		}
		if len(token) != want {
			t.Errorf("Seal(minSize %d) returned %d bytes, want %d", minSize, len(token), want)
		}
		if !tokenPattern.MatchString(token) {
			t.Errorf("Seal(minSize %d) returned %q", minSize, token)
		}

		got, err := ring.Open(token)
		if err != nil {
			t.Fatalf("Open(minSize %d): %v", minSize, err)
		}
		wantSession := session
		wantSession.SessionToken = token
		if !reflect.DeepEqual(*got, wantSession) {
			t.Errorf("Open(minSize %d) returned %+v", minSize, *got)
		}

		// A padded token cut back to any shorter length is invalid, the
		// natural length included.
		if len(token) > n {
			for _, cut := range []int{n, len(token) - 4, len(token) - 1} {
				if _, err := ring.Open(token[:cut]); !errors.Is(err, ErrInvalidToken) {
					t.Errorf("Open of a %d-byte token cut to %d bytes: %v", len(token), cut, err)
				}
			}
		}
	}
}

// The padding is the plaintext's, not the token's: after the session come
// zero bytes, and anything else there is not a session Seal wrote.
func TestOpenRejectsNonZeroPadding(t *testing.T) {
	ring, _ := testKeyring(t, 1)
	key := ring.ring.Keys().First()
	id := key.ID()

	plaintext, err := encodeSession(testSession())
	if err != nil {
		t.Fatal(err)
	}
	sealPlaintext := func(plaintext []byte) string {
		sealed, err := key.Seal(plaintext, additionalData(key))
		if err != nil {
			t.Fatal(err)
		}
		return Prefix + encoding.EncodeToString(append(id[:], sealed...))
	}

	if _, err := ring.Open(sealPlaintext(append(plaintext[:len(plaintext):len(plaintext)], 0, 0, 0))); err != nil {
		t.Errorf("Open with zero padding: %v", err)
	}
	if _, err := ring.Open(sealPlaintext(append(plaintext[:len(plaintext):len(plaintext)], 0, 1, 0))); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Open with non-zero padding: %v", err)
	}
}

func TestSealRefusesTooLargeSession(t *testing.T) {
	ring, _ := testKeyring(t, 1)

	// Find the longest subject that still fits: every byte of it is a byte
	// of plaintext, so the token grows 4 characters for every 3.
	fits := func(subjectLen int) (int, error) {
		session := webIdentitySession()
		session.Subject = strings.Repeat("s", subjectLen)
		token, err := ring.Seal(session, 0)
		return len(token), err
	}
	longest := 0
	for n := 2500; n < 3200; n++ {
		if _, err := fits(n); err != nil {
			break
		}
		longest = n
	}
	if longest == 0 || longest == 3199 {
		t.Fatalf("no size limit found, longest subject tried that fits: %d", longest)
	}
	if size, err := fits(longest); err != nil || size > MaxSize || size < MaxSize-3 {
		t.Errorf("the largest session that fits makes a %d-byte token (%v), want one within 3 of %d", size, err, MaxSize)
	}

	_, err := fits(longest + 1)
	var tooLarge *TooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("Seal of a session one byte larger: %v, want a TooLargeError", err)
	}
	if tooLarge.Size <= MaxSize || tooLarge.Size > MaxSize+4 {
		t.Errorf("TooLargeError.Size = %d, want just over %d", tooLarge.Size, MaxSize)
	}

	// Asking for padding does not change the answer, and the size reported
	// is the unpadded one.
	session := webIdentitySession()
	session.Subject = strings.Repeat("s", 5000)
	_, err = ring.Seal(session, MaxSize)
	if !errors.As(err, &tooLarge) || tooLarge.Size < 6000 {
		t.Errorf("Seal of an oversized session with padding: %v", err)
	}
}

func TestSealRefusesInvalidSession(t *testing.T) {
	ring, _ := testKeyring(t, 1)
	for _, tc := range []struct {
		name   string
		change func(*types.Session)
	}{
		{"no access key", func(s *types.Session) { s.AccessKeyId = "" }},
		{"no secret", func(s *types.Session) { s.SecretAccessKey = "" }},
		{"no role ARN", func(s *types.Session) { s.RoleArn = "" }},
		{"no role id", func(s *types.Session) { s.RoleID = "" }},
		{"no session name", func(s *types.Session) { s.RoleSessionName = "" }},
		{"role name that is not the ARN's", func(s *types.Session) { s.RoleName = "writer" }},
		{"role name in another case", func(s *types.Session) { s.RoleName = "Reader" }},
		{"create date with a fraction of a second", func(s *types.Session) { s.CreateDate = s.CreateDate.Add(time.Millisecond) }},
		{"expiration with a fraction of a second", func(s *types.Session) { s.Expiration = s.Expiration.Add(time.Nanosecond) }},
		{"create date before 1970", func(s *types.Session) { s.CreateDate = time.Date(1969, 12, 31, 23, 59, 59, 0, time.UTC) }},
		{"zero expiration", func(s *types.Session) { s.Expiration = time.Time{} }},
		{"oversized policy", func(s *types.Session) { s.Policy = strings.Repeat(" ", maxPolicySize+1) }},
	} {
		session := testSession()
		tc.change(&session)
		if token, err := ring.Seal(session, 0); err == nil {
			t.Errorf("%s: Seal returned %q", tc.name, token)
		}
	}
}

func TestOpenRejectsChangedToken(t *testing.T) {
	ring, _ := testKeyring(t, 1)
	session := webIdentitySession()
	session.Policy = typicalPolicy
	token, err := ring.Seal(session, 0)
	if err != nil {
		t.Fatal(err)
	}

	rejected := func(name, changed string) {
		t.Helper()
		if got, err := ring.Open(changed); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: Open returned %+v, %v", name, got, err)
		}
	}

	// Every character replaced by another of the alphabet: the marker, the
	// key id, the nonce, the ciphertext and the tag.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i := range token {
		for _, c := range []byte{alphabet[(strings.IndexByte(alphabet, token[i])+1)%len(alphabet)], 'A', '_', '.'} {
			if c == token[i] {
				continue
			}
			rejected(fmt.Sprintf("character %d replaced by %q", i, c), token[:i]+string(c)+token[i+1:])
		}
	}
	// Every truncation, and every extension by one character.
	for n := range len(token) {
		rejected(fmt.Sprintf("cut to %d bytes", n), token[:n])
	}
	for i := range len(alphabet) {
		rejected("one character appended", token+alphabet[i:i+1])
	}

	body := strings.TrimPrefix(token, Prefix)
	for name, changed := range map[string]string{
		"empty":                       "",
		"marker only":                 Prefix,
		"another version's marker":    "vgw2." + body,
		"no marker":                   body,
		"marker twice":                Prefix + token,
		"upper-case marker":           "VGW1." + body,
		"padded base64":               token + "=",
		"line break in the body":      token[:40] + "\n" + token[40:],
		"carriage return at the end":  token + "\r",
		"space at the end":            token + " ",
		"standard base64 alphabet":    Prefix + strings.NewReplacer("-", "+", "_", "/").Replace(body),
		"a stored session's token":    base64.RawURLEncoding.EncodeToString(make([]byte, 128)),
		"larger than the largest one": Prefix + strings.Repeat("A", MaxSize),
	} {
		if changed == token {
			continue
		}
		rejected(name, changed)
	}

	// The same bytes spelled with the unused bits of the last character
	// set, which a lenient base64 decoder accepts.
	raw, err := encoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw)%3 == 0 {
		t.Skip("token body has no unused bits")
	}
	last := strings.IndexByte(alphabet, body[len(body)-1])
	respelled := Prefix + body[:len(body)-1] + alphabet[last+1:last+2]
	if again, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(respelled, Prefix)); err != nil || !reflect.DeepEqual(again, raw) {
		t.Fatalf("respelled token does not decode to the same bytes: %v", err)
	}
	rejected("unused base64 bits set", respelled)
}

func TestOpenRejectsUnknownKey(t *testing.T) {
	ring, _ := testKeyring(t, 1)
	other, _ := testKeyring(t, 2)

	token, err := ring.Seal(testSession(), 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.Open(token)
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("Open with other keys: %v", err)
	}
	if id := tokenKeyID(t, token); !strings.Contains(err.Error(), id) {
		t.Errorf("error %q does not name the key id %s", err, id)
	}

	// A token relabelled with a key the keyring does hold fails on the tag.
	raw, err := encoding.DecodeString(strings.TrimPrefix(token, Prefix))
	if err != nil {
		t.Fatal(err)
	}
	theirs := other.ring.Keys().First().ID()
	copy(raw, theirs[:])
	if _, err := other.Open(Prefix + encoding.EncodeToString(raw)); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Open of a token relabelled with a held key: %v", err)
	}
}

// decodeSession takes nothing on trust even from an authenticated
// plaintext.
func TestDecodeSessionRejects(t *testing.T) {
	session := testSession()
	session.Policy = strings.Repeat(typicalPolicy, 2)
	valid, err := encodeSession(session)
	if err != nil {
		t.Fatal(err)
	}
	if valid[0]&flagPolicyDeflated == 0 {
		t.Fatal("test policy was not deflated")
	}
	if _, err := decodeSession(valid); err != nil {
		t.Fatalf("decodeSession of a valid session: %v", err)
	}

	changed := func(change func([]byte) []byte) []byte {
		return change(append([]byte(nil), valid...))
	}
	// A session whose policy field is the given bytes, flagged as deflated.
	withPolicyBytes := func(policy []byte) []byte {
		plain, err := encodeSession(testSession())
		if err != nil {
			t.Fatal(err)
		}
		// The policy is the last field, and empty: one zero length byte.
		plain = plain[:len(plain)-1]
		plain[0] |= flagPolicyDeflated
		plain = binary.AppendUvarint(plain, uint64(len(policy)))
		return append(plain, policy...)
	}

	for name, b := range map[string][]byte{
		"empty":                  nil,
		"flags only":             {0},
		"unknown flag":           changed(func(b []byte) []byte { b[0] |= 0x80; return b }),
		"cut short":              valid[:len(valid)-1],
		"cut in the first field": valid[:14],
		"data after the session": append(append([]byte(nil), valid...), 1),
		"field longer than the rest": changed(func(b []byte) []byte {
			// The access key id's length follows the flags and two 5-byte
			// times.
			b[11] = 0xff
			return b
		}),
		"create date out of range":       append([]byte{0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, valid[6:]...),
		"corrupt deflate stream":         withPolicyBytes([]byte{0xff, 0xff, 0xff}),
		"data after the deflate stream":  withPolicyBytes(append(deflate([]byte(typicalPolicy)), 0)),
		"policy that inflates too large": withPolicyBytes(deflate(make([]byte, maxPolicySize+1))),
	} {
		if got, err := decodeSession(b); err == nil {
			t.Errorf("%s: decodeSession returned %+v", name, got)
		}
	}

	if got, err := decodeSession(withPolicyBytes(deflate(make([]byte, maxPolicySize)))); err != nil || len(got.Policy) != maxPolicySize {
		t.Errorf("a policy of the largest size: %v", err)
	}
}

func TestIsSealed(t *testing.T) {
	for token, want := range map[string]bool{
		"":             false,
		"vgw1.AAAA":    true,
		"vgw2.AAAA":    true,
		".":            true,
		"AAAA.BBBB":    true,
		"vgw1":         false,
		"AAAA-BBBB_CC": false,
		base64.RawURLEncoding.EncodeToString([]byte("any stored token \xff\xfe\xfd")): false,
	} {
		if got := IsSealed(token); got != want {
			t.Errorf("IsSealed(%q) = %v, want %v", token, got, want)
		}
	}
}

func FuzzOpen(f *testing.F) {
	ring, _ := testKeyring(f, 2)
	token, err := ring.Seal(webIdentitySession(), 0)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(token)
	f.Add(Prefix)
	f.Add("")
	f.Add(token[:len(token)/2])

	f.Fuzz(func(t *testing.T, candidate string) {
		session, err := ring.Open(candidate)
		if err != nil {
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("Open(%q): %v", candidate, err)
			}
			return
		}
		// Nothing but a token Seal returned opens.
		if candidate != token || session.SessionToken != token {
			t.Fatalf("Open(%q) succeeded", candidate)
		}
	})
}

func FuzzDecodeSession(f *testing.F) {
	plain, err := encodeSession(webIdentitySession())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(plain)
	withPolicy := webIdentitySession()
	withPolicy.Policy = typicalPolicy
	plain, err = encodeSession(withPolicy)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(plain)
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, b []byte) {
		session, err := decodeSession(b)
		if err != nil {
			return
		}
		// Whatever decodes is a session encodeSession accepts or refuses,
		// and one it accepts decodes to itself again.
		again, err := encodeSession(*session)
		if err != nil {
			return
		}
		back, err := decodeSession(again)
		if err != nil {
			t.Fatalf("re-encoded session does not decode: %v", err)
		}
		if !reflect.DeepEqual(session, back) {
			t.Fatalf("session changed in a round trip:\n%+v\n%+v", session, back)
		}
	})
}
