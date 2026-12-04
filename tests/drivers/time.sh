#!/usr/bin/env bash

# Copyright 2024 Versity Software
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

monotonic_ns() {
  python3 -c 'import time; print(time.monotonic_ns() / 1000000000)'
}

write_timing() {
  local duration_ms="$1" outcome="$2" categories_and_subcategories=("${3:@}")

  [ -n "${TIME_LOG:-}" ] || return 0

  printf '%s\t%s\t%s\t%s\n' \
    "$TEST_ID" "$category" "$duration_ms" "$outcome" >> "$TIME_LOG"
}

record_event() {
  if ! check_param_count_gt "event" "categories and subcategories" 2 $#; then
    return 1
  fi
  current_time=$(monotonic_ns)
}
