// Copyright 2026 Versity Software
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gwcli_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/urfave/cli/v2"
	"github.com/versity/versitygw/cmd/internal/gwcli"
)

func TestAdminTLSGroups(t *testing.T) {
	for _, tt := range []struct {
		name   string
		groups []tls.CurveID
		want   tls.CurveID
	}{
		{name: "default server", want: tls.X25519MLKEM768},
		{name: "MLKEM1024 only", groups: []tls.CurveID{tls.MLKEM1024}, want: tls.MLKEM1024},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS.CurveID != tt.want {
					t.Errorf("negotiated %s, want %s", r.TLS.CurveID, tt.want)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: tt.groups}
			srv.StartTLS()
			defer srv.Close()

			app := &cli.App{Commands: []*cli.Command{gwcli.AdminCommand()}}
			if err := app.RunContext(t.Context(), []string{
				"versitygw", "admin", "--endpoint-url", srv.URL, "--access", "root",
				"--secret", "secret", "--allow-insecure", "delete-user", "--access", "alice",
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
