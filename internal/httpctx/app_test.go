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

package httpctx

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

const testTimeout = 10 * time.Second

type testKey struct{}

func TestCtxContext(t *testing.T) {
	for _, tt := range []struct {
		name string
		app  *fiber.App
	}{
		{"app of a server", NewApp(fiber.Config{})},
		{"NewCtx", fiber.NewWithCustomCtx(NewCtx)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.app.Get("/", func(ctx fiber.Ctx) error {
				ContextKeyAccount.Set(ctx, "acct")
				got := ctx.Context()
				// set after Context was called, like the admin
				// CreateBucket sets the bucket owner
				ctx.RequestCtx().SetUserValue("bucket-owner", "owner")

				assert.Equal(t, "acct", got.Value("account"))
				assert.Equal(t, "owner", got.Value("bucket-owner"))
				assert.Nil(t, got.Value("missing"))
				assert.NoError(t, got.Err())

				derived, cancel := context.WithCancel(got)
				assert.Equal(t, "acct", derived.Value("account"))
				cancel()
				assert.ErrorIs(t, derived.Err(), context.Canceled)
				assert.NoError(t, got.Err())

				rctx, ok := RequestCtx(got)
				assert.True(t, ok)
				assert.Same(t, ctx.RequestCtx(), rctx)

				ctx.SetContext(context.WithValue(got, testKey{}, "set"))
				assert.Equal(t, "set", ctx.Context().Value(testKey{}))
				assert.Equal(t, "acct", ctx.Context().Value("account"))
				return nil
			})

			resp, err := tt.app.Test(httptest.NewRequest(http.MethodGet, "/", nil))
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
		})
	}
}

func TestRequestCtx(t *testing.T) {
	want := &fasthttp.RequestCtx{}
	got, ok := RequestCtx(want)
	assert.True(t, ok)
	assert.Same(t, want, got)

	_, ok = RequestCtx(t.Context())
	assert.False(t, ok)
}

// TestShutdownWaitsForOpenRequests checks that a request open when a shutdown
// starts keeps its context, in the handler and in the response body streamed
// after it, and that the context is canceled once the shutdown is over.
func TestShutdownWaitsForOpenRequests(t *testing.T) {
	entered := make(chan context.Context, 1)
	app := NewApp(fiber.Config{})
	app.Get("/", func(ctx fiber.Ctx) error {
		reqCtx := ctx.Context()
		entered <- reqCtx
		if err := errAfterShutdownStarts(t, reqCtx); err != nil {
			return err
		}
		return ctx.SendStream(io.MultiReader(readerFunc(func([]byte) (int, error) {
			if err := reqCtx.Err(); err != nil {
				return 0, err
			}
			return 0, io.EOF
		}), &io.LimitedReader{R: zeros{}, N: 1 << 20}))
	})

	url := serve(t, app)
	result := get(url)
	reqCtx := receive(t, entered)

	require.NoError(t, app.ShutdownWithTimeout(testTimeout))
	res := receive(t, result)
	require.NoError(t, res.err)
	assert.Equal(t, http.StatusOK, res.status)
	assert.Len(t, res.body, 1<<20)
	assert.ErrorIs(t, reqCtx.Err(), context.Canceled)
}

// TestShutdownTimeoutCancelsOpenRequests checks that a request that outlives
// the shutdown timeout is canceled for good: every context it asks for after
// the timeout is canceled too, even once the app is served again. The requests
// of an app served again aren't canceled.
func TestShutdownTimeoutCancelsOpenRequests(t *testing.T) {
	entered := make(chan context.Context, 1)
	resume := make(chan struct{})
	later := make(chan error)
	app := NewApp(fiber.Config{})
	app.Get("/", func(ctx fiber.Ctx) error {
		reqCtx := ctx.Context()
		entered <- reqCtx
		return reqCtx.Err()
	})
	app.Get("/open", func(ctx fiber.Ctx) error {
		entered <- ctx.Context()
		for range resume {
			later <- ctx.Context().Err()
		}
		return ctx.Context().Err()
	})

	result := get(serve(t, app) + "/open")
	reqCtx := receive(t, entered)

	const timeout = 300 * time.Millisecond
	start := time.Now()
	stop := context.AfterFunc(reqCtx, func() {
		assert.GreaterOrEqual(t, time.Since(start), timeout)
	})
	defer stop()
	assert.ErrorIs(t, app.ShutdownWithTimeout(timeout), context.DeadlineExceeded)
	assert.ErrorIs(t, reqCtx.Err(), context.Canceled)
	resume <- struct{}{}
	assert.ErrorIs(t, receive(t, later), context.Canceled)

	again := get(serve(t, app))
	assert.NoError(t, receive(t, entered).Err())
	res := receive(t, again)
	require.NoError(t, res.err)
	assert.Equal(t, http.StatusOK, res.status)

	resume <- struct{}{}
	assert.ErrorIs(t, receive(t, later), context.Canceled)
	close(resume)
	res = receive(t, result)
	require.NoError(t, res.err)
	assert.Equal(t, http.StatusInternalServerError, res.status)
	require.NoError(t, app.ShutdownWithTimeout(testTimeout))
}

// TestShutdownTimeoutCancelsLateRequests checks that a request that starts
// after the shutdown timeout, on a connection left open, is canceled.
func TestShutdownTimeoutCancelsLateRequests(t *testing.T) {
	app := NewApp(fiber.Config{})
	entered := make(chan context.Context, 1)
	app.Get("/", func(ctx fiber.Ctx) error {
		entered <- ctx.Context()
		return nil
	})

	conn, err := net.Dial("tcp", strings.TrimPrefix(serve(t, app), "http://"))
	require.NoError(t, err)
	defer conn.Close()
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\n")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return app.Server().GetOpenConnectionsCount() == 1 },
		testTimeout, time.Millisecond)

	assert.ErrorIs(t, app.ShutdownWithTimeout(100*time.Millisecond), context.DeadlineExceeded)
	_, err = io.WriteString(conn, "Host: localhost\r\n\r\n")
	require.NoError(t, err)
	assert.ErrorIs(t, receive(t, entered).Err(), context.Canceled)
}

// errAfterShutdownStarts waits until the server of the request of ctx begins
// to shut down, which is when fasthttp cancels the RequestCtx, and returns the
// error of ctx.
func errAfterShutdownStarts(t *testing.T, ctx context.Context) error {
	rctx, ok := RequestCtx(ctx)
	assert.True(t, ok)
	select {
	case <-rctx.Done():
	case <-time.After(testTimeout):
		t.Error("the shutdown did not start")
	}
	return ctx.Err()
}

func serve(t *testing.T, app *fiber.App) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) //nolint:errcheck
	return "http://" + ln.Addr().String()
}

type response struct {
	status int
	body   []byte
	err    error
}

// get sends a GET request to url on a connection of its own.
func get(url string) <-chan response {
	result := make(chan response, 1)
	go func() {
		client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: testTimeout}
		resp, err := client.Get(url)
		if err != nil {
			result <- response{err: err}
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		result <- response{status: resp.StatusCode, body: body, err: err}
	}()
	return result
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testTimeout):
		t.Fatal("timed out")
		panic("unreachable")
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
