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

package netutil

import (
	"crypto/fips140"
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
)

// TLSPolicy restricts what a server-side TLS listener negotiates. The zero
// value keeps the defaults: TLS 1.2 minimum and Go's default key exchanges.
type TLSPolicy struct {
	// MinVersion is the lowest protocol version accepted, tls.VersionTLS12
	// or tls.VersionTLS13. Zero, or anything below TLS 1.2, keeps TLS 1.2.
	MinVersion uint16
	// Groups is the set of key exchange groups a handshake may use. It is
	// an allow-list, not a preference: a client offering none of them is
	// refused. Go picks among them by its own preference order, so the
	// order here does not matter. Empty keeps Go's defaults.
	Groups []tls.CurveID
}

// apply tightens config by p. It never lowers config.MinVersion.
func (p TLSPolicy) apply(config *tls.Config) {
	if p.MinVersion > config.MinVersion {
		config.MinVersion = p.MinVersion
	}
	if len(p.Groups) > 0 {
		config.CurvePreferences = slices.Clone(p.Groups)
	}
}

// TLS12Unusable reports whether every allowed group is a TLS 1.3-only key
// exchange (the post-quantum ones) while TLS 1.2 is still allowed, so a TLS
// 1.2 client can never complete a handshake.
func (p TLSPolicy) TLS12Unusable() bool {
	if p.MinVersion >= tls.VersionTLS13 || len(p.Groups) == 0 {
		return false
	}
	for _, id := range p.Groups {
		if g, ok := lookupTLSGroupID(id); !ok || !g.tls13Only {
			return false
		}
	}
	return true
}

type tlsGroup struct {
	id        tls.CurveID
	name      string // IANA TLS Supported Groups name
	tls13Only bool
	aliases   []string
}

// tlsGroups lists the key exchanges crypto/tls implements. Go silently
// ignores CurvePreferences entries it does not implement, so only these are
// accepted, to fail startup on a typo instead of at handshake time.
var tlsGroups = []tlsGroup{
	{id: tls.X25519MLKEM768, name: "X25519MLKEM768", tls13Only: true},
	{id: tls.SecP256r1MLKEM768, name: "SecP256r1MLKEM768", tls13Only: true},
	{id: tls.SecP384r1MLKEM1024, name: "SecP384r1MLKEM1024", tls13Only: true},
	{id: tls.MLKEM1024, name: "MLKEM1024", tls13Only: true},
	{id: tls.X25519, name: "x25519"},
	{id: tls.CurveP256, name: "secp256r1", aliases: []string{"P-256", "P256", "prime256v1"}},
	{id: tls.CurveP384, name: "secp384r1", aliases: []string{"P-384", "P384"}},
	{id: tls.CurveP521, name: "secp521r1", aliases: []string{"P-521", "P521"}},
}

func lookupTLSGroupID(id tls.CurveID) (tlsGroup, bool) {
	for _, g := range tlsGroups {
		if g.id == id {
			return g, true
		}
	}
	return tlsGroup{}, false
}

// lookupTLSGroupName matches name case-insensitively against the IANA name,
// the crypto/tls constant name (e.g. CurveP256), and the common aliases.
func lookupTLSGroupName(name string) (tlsGroup, bool) {
	for _, g := range tlsGroups {
		if strings.EqualFold(name, g.name) || strings.EqualFold(name, g.id.String()) {
			return g, true
		}
		for _, alias := range g.aliases {
			if strings.EqualFold(name, alias) {
				return g, true
			}
		}
	}
	return tlsGroup{}, false
}

// TLSGroupNames returns the canonical names ParseTLSPolicy recognizes.
func TLSGroupNames() []string {
	names := make([]string, len(tlsGroups))
	for i, g := range tlsGroups {
		names[i] = g.name
	}
	return names
}

// SupportedTLSGroups lets gateway clients connect to peers that require any
// supported key exchange, including MLKEM1024, which Go omits by default.
func SupportedTLSGroups() []tls.CurveID {
	ids := make([]tls.CurveID, len(tlsGroups))
	for i, g := range tlsGroups {
		ids[i] = g.id
	}
	return ids
}

// parseTLSMinVersion parses a minimum TLS version such as "1.3", "TLS1.3"
// or "TLSv1.3". An empty string returns 0, keeping the default.
func parseTLSMinVersion(s string) (uint16, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "" {
		return 0, nil
	}
	v = strings.TrimPrefix(v, "tls")
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimSpace(v)
	switch v {
	case "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("invalid TLS minimum version %q: must be 1.2 or 1.3", s)
	}
}

// parseTLSGroups parses key exchange group names (see TLSGroupNames).
// Blank entries are skipped and duplicates dropped. No names returns nil,
// keeping Go's defaults.
func parseTLSGroups(names []string) ([]tls.CurveID, error) {
	var ids []tls.CurveID
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		g, ok := lookupTLSGroupName(name)
		if !ok {
			return nil, fmt.Errorf("unsupported TLS key exchange group %q: must be one of %s",
				name, strings.Join(TLSGroupNames(), ", "))
		}
		if g.id == tls.X25519 && fips140.Enabled() {
			return nil, fmt.Errorf("unsupported TLS key exchange group %q in FIPS 140 mode", name)
		}
		if !slices.Contains(ids, g.id) {
			ids = append(ids, g.id)
		}
	}
	return ids, nil
}

// ParseTLSPolicy builds a TLSPolicy from a minimum version string and a list
// of key exchange group names; empty values keep the defaults.
func ParseTLSPolicy(minVersion string, groups []string) (TLSPolicy, error) {
	v, err := parseTLSMinVersion(minVersion)
	if err != nil {
		return TLSPolicy{}, err
	}
	ids, err := parseTLSGroups(groups)
	if err != nil {
		return TLSPolicy{}, err
	}
	return TLSPolicy{MinVersion: v, Groups: ids}, nil
}
