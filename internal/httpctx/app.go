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
	"sync/atomic"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
)

// NewApp returns the fiber app of a gateway server. Its requests are served
// with a Ctx, whose Context stays alive while a shutdown waits for the open
// requests and is canceled when that wait is over: when they are all done, or
// when the shutdown timeout expires. It stays canceled for a request that is
// still running then, or that starts later on a connection left open.
func NewApp(cfg fiber.Config) *fiber.App {
	open := newOpenRequests()
	app := fiber.NewWithCustomCtx(func(app *fiber.App) fiber.CustomCtx {
		return &Ctx{DefaultCtx: fiber.NewDefaultCtx(app), open: open}
	}, cfg)
	app.Hooks().OnListen(func(fiber.ListenData) error {
		open.renew()
		return nil
	})
	app.Hooks().OnPostShutdown(func(error) error {
		open.cancel()
		return nil
	})
	return app
}

// Context returns the context to call a backend with, unless SetContext set
// another. It has the values of the RequestCtx, the request locals included,
// but not its cancellation: fasthttp cancels every RequestCtx at the start of
// a shutdown, before it waits for the open requests, so all of those that use
// it would fail. See NewApp for when this one is canceled.
//
// Unlike the Ctx, it can be used after the handler returned, by a response
// body that is still being streamed. Its Value must not be called once the
// response is sent, as fasthttp reuses the RequestCtx.
func (c *Ctx) Context() context.Context {
	if ctx := c.DefaultCtx.Context(); ctx != context.Background() {
		return ctx
	}
	parent := c.parent
	if parent == nil {
		parent = context.Background()
	}
	return requestContext{Context: parent, rctx: c.RequestCtx()}
}

// RequestCtx returns the fasthttp context of the request ctx is the context
// of, as Ctx.Context returned it, or ctx itself if it is one.
func RequestCtx(ctx context.Context) (*fasthttp.RequestCtx, bool) {
	switch c := ctx.(type) {
	case requestContext:
		return c.rctx, true
	case *fasthttp.RequestCtx:
		return c, true
	}
	return nil, false
}

// requestContext has the cancellation of the context it embeds and the values
// of rctx.
type requestContext struct {
	context.Context
	rctx *fasthttp.RequestCtx
}

func (c requestContext) Value(key any) any {
	// The embedded context has no values of its own, only what the context
	// package looks up to find a cancelable parent.
	if val := c.Context.Value(key); val != nil {
		return val
	}
	return c.rctx.Value(key)
}

// openRequests holds the parent context of the open requests of an app.
type openRequests struct {
	current atomic.Pointer[cancelableContext]
}

type cancelableContext struct {
	context.Context
	cancel context.CancelFunc
}

func newOpenRequests() *openRequests {
	r := &openRequests{}
	r.current.Store(newCancelableContext())
	return r
}

func newCancelableContext() *cancelableContext {
	ctx, cancel := context.WithCancel(context.Background())
	return &cancelableContext{Context: ctx, cancel: cancel}
}

func (r *openRequests) context() context.Context {
	return r.current.Load().Context
}

// cancel cancels the open requests, and those that start before renew.
func (r *openRequests) cancel() {
	r.current.Load().cancel()
}

// renew replaces the context a shutdown canceled, for the requests of an app
// that is served again.
func (r *openRequests) renew() {
	if old := r.current.Load(); old.Err() != nil {
		r.current.CompareAndSwap(old, newCancelableContext())
	}
}
