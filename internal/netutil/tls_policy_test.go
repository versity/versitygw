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
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTLSPolicyEnforcedOnHandshake(t *testing.T) {
	cert := issueTestCert(t, generateTestCA(t), "localhost")
	listen := func(t *testing.T, policy TLSPolicy) string {
		t.Helper()
		ln, err := NewMultiAddrTLSListenerWithOptions("tcp", "127.0.0.1:0", TLSOptions{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
			Policy:         policy,
		}, ListenerOptions{})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { ln.Close() })
		go serveTestTLS(ln)
		return ln.Addr().String()
	}

	pqOnly := TLSPolicy{MinVersion: tls.VersionTLS13, Groups: []tls.CurveID{tls.X25519MLKEM768}}
	tests := []struct {
		name        string
		policy      TLSPolicy
		client      *tls.Config
		wantErr     bool
		wantVersion uint16
		wantGroup   tls.CurveID
	}{
		{
			name:        "default policy still accepts a classical TLS 1.2 client",
			client:      &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}},
			wantVersion: tls.VersionTLS12,
			wantGroup:   tls.CurveP256,
		},
		{
			name:    "min version 1.3 refuses a TLS 1.2 client",
			policy:  TLSPolicy{MinVersion: tls.VersionTLS13},
			client:  &tls.Config{MaxVersion: tls.VersionTLS12},
			wantErr: true,
		},
		{
			name:    "groups refuse a client offering only other groups",
			policy:  pqOnly,
			client:  &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
			wantErr: true,
		},
		{
			name:        "groups accept a client offering an allowed group",
			policy:      pqOnly,
			client:      &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
			wantVersion: tls.VersionTLS13,
			wantGroup:   tls.X25519MLKEM768,
		},
		{
			name:        "explicit groups are honored over Go's defaults",
			policy:      TLSPolicy{Groups: []tls.CurveID{tls.MLKEM1024}},
			client:      &tls.Config{CurvePreferences: []tls.CurveID{tls.MLKEM1024}},
			wantVersion: tls.VersionTLS13,
			wantGroup:   tls.MLKEM1024,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := listen(t, tt.policy)
			client := tt.client.Clone()
			client.InsecureSkipVerify = true //nolint:gosec // test certificate
			conn, err := tls.Dial("tcp", addr, client)
			if tt.wantErr {
				if err == nil {
					conn.Close()
					t.Fatal("handshake succeeded, want it refused")
				}
				return
			}
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			defer conn.Close()
			state := conn.ConnectionState()
			if state.Version != tt.wantVersion || state.CurveID != tt.wantGroup {
				t.Fatalf("negotiated %s with %s, want %s with %s",
					tls.VersionName(state.Version), state.CurveID, tls.VersionName(tt.wantVersion), tt.wantGroup)
			}
		})
	}
}

// The mTLS listener hands each handshake a per-connection config clone, which
// must carry the policy too.
func TestTLSPolicyEnforcedOnMTLSListener(t *testing.T) {
	ca := generateTestCA(t)
	serverCert := issueTestCert(t, ca, "server")
	clientCert := issueTestCert(t, ca, "client")
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	writeTestCAFile(t, caFile, ca)
	clientCAs := NewCAPoolStorage()
	if err := clientCAs.SetCAPool(caFile); err != nil {
		t.Fatalf("load client CA: %v", err)
	}

	ln, err := NewMultiAddrTLSListenerWithOptions("tcp", "127.0.0.1:0", TLSOptions{
		GetCertificate:    func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &serverCert, nil },
		GetClientCAs:      clientCAs.GetCAPool,
		RequireClientCert: true,
		Policy:            TLSPolicy{Groups: []tls.CurveID{tls.CurveP384}},
	}, ListenerOptions{})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go serveTestTLS(ln)

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	dial := func(groups ...tls.CurveID) (tls.ConnectionState, error) {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			RootCAs:          roots,
			ServerName:       "server",
			Certificates:     []tls.Certificate{clientCert},
			CurvePreferences: groups,
		})
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}

	if _, err := dial(tls.CurveP256); err == nil {
		t.Fatal("handshake with a disallowed group succeeded")
	}
	state, err := dial(tls.CurveP256, tls.CurveP384)
	if err != nil {
		t.Fatalf("handshake with an allowed group: %v", err)
	}
	if state.CurveID != tls.CurveP384 {
		t.Fatalf("negotiated %s, want %s", state.CurveID, tls.CurveP384)
	}
}

func TestParseTLSPolicy(t *testing.T) {
	tests := []struct {
		name          string
		minVersion    string
		groups        []string
		want          TLSPolicy
		wantErr       bool
		tls12Unusable bool
	}{
		{name: "empty keeps defaults"},
		{name: "plain version", minVersion: "1.3", want: TLSPolicy{MinVersion: tls.VersionTLS13}},
		{name: "prefixed version", minVersion: " TLSv1.2 ", want: TLSPolicy{MinVersion: tls.VersionTLS12}},
		{name: "TLS 1.1 rejected", minVersion: "1.1", wantErr: true},
		{name: "garbage version rejected", minVersion: "1.3.1", wantErr: true},
		{
			name:   "IANA, Go, and OpenSSL spellings, any case, blanks and duplicates dropped",
			groups: []string{"x25519mlkem768", " SecP256r1MLKEM768", "", "P-256", "CurveP384", "secp521r1", "X25519MLKEM768"},
			want: TLSPolicy{Groups: []tls.CurveID{
				tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.CurveP256, tls.CurveP384, tls.CurveP521,
			}},
		},
		{name: "unknown group rejected", groups: []string{"X448"}, wantErr: true},
		{
			name:          "post-quantum only groups leave TLS 1.2 unusable",
			groups:        []string{"X25519MLKEM768", "MLKEM1024"},
			want:          TLSPolicy{Groups: []tls.CurveID{tls.X25519MLKEM768, tls.MLKEM1024}},
			tls12Unusable: true,
		},
		{
			name:       "post-quantum only groups with TLS 1.3 minimum",
			minVersion: "1.3",
			groups:     []string{"X25519MLKEM768"},
			want:       TLSPolicy{MinVersion: tls.VersionTLS13, Groups: []tls.CurveID{tls.X25519MLKEM768}},
		},
		{
			name:   "a classical fallback keeps TLS 1.2 usable",
			groups: []string{"X25519MLKEM768", "secp256r1"},
			want:   TLSPolicy{Groups: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTLSPolicy(tt.minVersion, tt.groups)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseTLSPolicy() = %+v, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseTLSPolicy() error = %v", err)
			}
			if got.MinVersion != tt.want.MinVersion || !slices.Equal(got.Groups, tt.want.Groups) {
				t.Fatalf("ParseTLSPolicy() = %+v, want %+v", got, tt.want)
			}
			if got.TLS12Unusable() != tt.tls12Unusable {
				t.Fatalf("TLS12Unusable() = %v, want %v", got.TLS12Unusable(), tt.tls12Unusable)
			}
		})
	}
}

func TestParseTLSPolicyFIPS(t *testing.T) {
	if !fips140.Enabled() {
		if os.Getenv("GODEBUG") == "fips140=on" {
			t.Fatal("expected FIPS 140 mode to be enabled")
		}
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestParseTLSPolicyFIPS$", "-test.timeout=15s")
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=on")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("run TLS policy test in FIPS mode: %v\n%s", err, output)
		}
		return
	}

	if _, err := ParseTLSPolicy("1.3", []string{"X25519"}); err == nil || !strings.Contains(err.Error(), "FIPS 140 mode") {
		t.Fatalf("ParseTLSPolicy with X25519 in FIPS mode = %v, want FIPS error", err)
	}
	if _, err := ParseTLSPolicy("1.3", []string{"X25519MLKEM768", "secp256r1"}); err != nil {
		t.Fatalf("ParseTLSPolicy with approved groups in FIPS mode: %v", err)
	}
}
