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

// Package iamtest holds what the tests of the iamapi packages share.
package iamtest

import (
	"time"

	"github.com/gofiber/fiber/v3"
)

// AppConfig is the config the tests call fiber's App.Test with. Its default
// timeout is one second, which a request can exceed on a busy CI runner with the
// race detector on.
var AppConfig = fiber.TestConfig{
	Timeout:       10 * time.Second,
	FailOnTimeout: true,
}
