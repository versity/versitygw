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

package website

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/internal/httpctx"
)

// TestServerRejectsUnknownClientIPHeader has no error-returning constructor to
// report the invalid value, so ServeMultiPort must surface it at startup
// instead of silently logging the socket address.
func TestServerRejectsUnknownClientIPHeader(t *testing.T) {
	server := NewServer(backend.BackendUnsupported{}, "", WithQuiet(), WithClientIPHeader("Forwarded"))

	err := server.ServeMultiPort([]string{"127.0.0.1:0"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid client IP header")
}

// shutdownBackend holds GetBucketWebsite back until the server shuts down.
type shutdownBackend struct {
	backend.BackendUnsupported
	entered chan struct{}
}

func (b *shutdownBackend) GetBucketWebsite(ctx context.Context, _ string) ([]byte, error) {
	rctx, ok := httpctx.RequestCtx(ctx)
	if !ok {
		return nil, assert.AnError
	}
	b.entered <- struct{}{}
	// fasthttp cancels the RequestCtx when the shutdown starts
	<-rctx.Done()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return []byte(`<WebsiteConfiguration><RedirectAllRequestsTo><HostName>example.com</HostName></RedirectAllRequestsTo></WebsiteConfiguration>`), nil
}

// TestShutdownFinishesOpenRequests checks that a request that is open when a
// shutdown starts isn't canceled.
func TestShutdownFinishesOpenRequests(t *testing.T) {
	be := &shutdownBackend{entered: make(chan struct{}, 1)}
	listening := make(chan string, 1)
	server := NewServer(be, "", WithQuiet(), WithWrapListener(func(ln net.Listener) net.Listener {
		listening <- ln.Addr().String()
		return ln
	}))
	go server.ServeMultiPort([]string{"127.0.0.1:0"}) //nolint:errcheck

	type result struct {
		status   int
		location string
		err      error
	}
	addr := <-listening
	done := make(chan result, 1)
	go func() {
		// the transport doesn't follow redirects
		transport := &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 10 * time.Second}
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/page", nil)
		if err != nil {
			done <- result{err: err}
			return
		}
		req.Host = "site.test"
		resp, err := transport.RoundTrip(req)
		if err != nil {
			done <- result{err: err}
			return
		}
		resp.Body.Close()
		done <- result{status: resp.StatusCode, location: resp.Header.Get("Location")}
	}()

	select {
	case <-be.entered:
	case got := <-done:
		t.Fatalf("the request ended before the shutdown: %+v", got)
	}
	require.NoError(t, server.Shutdown())
	assert.Equal(t, result{status: http.StatusMovedPermanently, location: "http://example.com/page"}, <-done)
}
