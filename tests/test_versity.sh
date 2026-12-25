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

load ./bats-support/load
load ./bats-assert/load

source ./tests/logger.sh
source ./tests/drivers/params.sh
source ./tests/env.sh
source ./tests/versity.sh
source ./tests/setup_unit.sh

# tags: unit
@test "stop versity process - stops the process it is given" {
  local pid start_time

  sleep 60 3>&- &
  pid="$!"
  start_time="$(get_process_start_time "$pid")"
  assert [ -n "$start_time" ]

  run stop_versity_process "$pid" "$start_time"
  assert_success

  run is_process_running "$pid" "$start_time"
  assert_failure
}

# tags: unit
@test "stop versity process - leaves a process that reuses the PID running" {
  local pid start_time

  sleep 60 3>&- &
  pid="$!"
  start_time="$(get_process_start_time "$pid")"

  # a gateway that exited had this PID, but another start time
  run stop_versity_process "$pid" "1"
  assert_success

  run is_process_running "$pid" "$start_time"
  assert_success
  kill "$pid"
}

# tags: unit
@test "process start time - stays the same and is empty after exit" {
  local pid start_time

  sleep 60 3>&- &
  pid="$!"
  start_time="$(get_process_start_time "$pid")"
  sleep 1.1

  run get_process_start_time "$pid"
  assert_success
  assert_output "$start_time"

  kill "$pid"
  wait "$pid" || true

  run get_process_start_time "$pid"
  assert_success
  assert_output ""
}
