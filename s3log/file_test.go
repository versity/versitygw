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

package s3log

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

var fileLoggers = map[string]func(string) (AuditLogger, error){
	"access log": InitFileLogger,
	"admin log":  InitAdminFileLogger,
}

// requestLogger returns a function that serves one request and logs it with
// the given action.
func requestLogger(logger AuditLogger) func(action string) {
	app := fiber.New()
	app.Get("/", func(ctx fiber.Ctx) error {
		logger.Log(ctx, nil, nil, LogMeta{Action: ctx.Query("action")})
		return nil
	})
	handler := app.Handler()

	return func(action string) {
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod(fasthttp.MethodGet)
		ctx.Request.SetRequestURI("/?action=" + action)
		handler(&ctx)
	}
}

// TestFileLoggerHangUpDuringRequests verifies that every request served while
// the log is being rotated is logged.
func TestFileLoggerHangUpDuringRequests(t *testing.T) {
	const workers, requests = 8, 200

	for name, initLogger := range fileLoggers {
		t.Run(name, func(t *testing.T) {
			logfile := filepath.Join(t.TempDir(), "access.log")
			logger, err := initLogger(logfile)
			require.NoError(t, err)
			defer logger.Shutdown()
			logRequest := requestLogger(logger)

			var wg sync.WaitGroup
			for range workers {
				wg.Go(func() {
					for range requests {
						logRequest("during")
					}
				})
			}
			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()

			for rotating := true; rotating; {
				select {
				case <-done:
					rotating = false
				default:
					assert.NoError(t, logger.HangUp())
				}
			}

			content, err := os.ReadFile(logfile)
			require.NoError(t, err)
			assert.Equal(t, workers*requests, strings.Count(string(content), " during "), "logged requests")
		})
	}
}

// TestFileLoggerHangUpAfterWriteError verifies that a write error, such as a
// full disk, stops the logging only until the next rotation.
func TestFileLoggerHangUpAfterWriteError(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("needs /dev/full")
	}

	for name, initLogger := range fileLoggers {
		t.Run(name, func(t *testing.T) {
			logfile := filepath.Join(t.TempDir(), "access.log")
			require.NoError(t, os.Symlink("/dev/full", logfile))
			logger, err := initLogger(logfile)
			require.NoError(t, err)
			defer logger.Shutdown()
			logRequest := requestLogger(logger)

			logRequest("before")
			require.NoError(t, os.Remove(logfile))
			require.NoError(t, logger.HangUp())
			logRequest("after")

			content, err := os.ReadFile(logfile)
			require.NoError(t, err)
			assert.Contains(t, string(content), " after ")
		})
	}
}

func TestFileLoggerHangUpAfterCloseError(t *testing.T) {
	for name, initLogger := range fileLoggers {
		t.Run(name, func(t *testing.T) {
			logfile := filepath.Join(t.TempDir(), "access.log")
			logger, err := initLogger(logfile)
			require.NoError(t, err)

			// Force Close in HangUp to fail without requiring a full NFS export.
			require.NoError(t, logger.Shutdown())
			require.NoError(t, logger.HangUp())
			defer logger.Shutdown()
			requestLogger(logger)("after")

			content, err := os.ReadFile(logfile)
			require.NoError(t, err)
			assert.Contains(t, string(content), " after ")
		})
	}
}
