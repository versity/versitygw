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

source ./tests/setup_common.sh

export UNIT_TEST=true

setup() {
  local start_timestamp
  start_timestamp=$(monotonic_sec)

  if ! setup_env; then
    log 1 "error with env setup"
    return 1
  fi
  if ! setup_time_logging_if_enabled "$start_timestamp" "$TIME_LOG_LEVEL"; then
    log 1 "error setting up time logging"
    return 1
  fi
  record_multiple_event_times "$TIME_LOG_PHASE_IDX" "setup" "$TIME_LOG_END_IDX" "$TIME_LOG_PHASE_IDX" "main" "$TIME_LOG_START_IDX"
  return 0
}

teardown() {
  record_multiple_event_times "$TIME_LOG_PHASE_IDX" "main" "$TIME_LOG_END_IDX" "$TIME_LOG_PHASE_IDX" "teardown" "$TIME_LOG_START_IDX"
  if ! teardown_logs; then
    echo "log teardown errors" >&2
    return 1
  fi
  return 0
}