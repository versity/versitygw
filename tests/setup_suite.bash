#!/usr/bin/env bats

# Copyright 2026 Versity Software
# This file is licensed under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http:#www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

setup_suite() {
  if [ -z "${TEST_RUN_ID:-}" ]; then
    local uuid
    uuid="$(uuidgen)"
    TEST_RUN_ID="$(date -u '+%Y%m%dT%H%M%SZ')-${uuid:0:8}" || return 1
  fi

  export TEST_RUN_ID
}