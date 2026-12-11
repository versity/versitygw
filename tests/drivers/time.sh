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

TIME_LOG_TEST_IDX=1
TIME_LOG_PHASE_IDX=2
TIME_LOG_FUNCTION_IDX=3
TIME_LOG_COMMAND_IDX=4
TIME_LOG_DEBUG_IDX=5

TIME_LOG_TEST_STRING="test"
TIME_LOG_PHASE_STRING="phase"
TIME_LOG_FUNCTION_STRING="function"
TIME_LOG_COMMAND_STRING="command"
TIME_LOG_DEBUG_STRING="debug"

TIME_LOG_START_IDX=1
TIME_LOG_END_IDX=2
TIME_LOG_WHOLE_IDX=3

TIME_LOG_START_STRING="start"
TIME_LOG_END_STRING="end"
TIME_LOG_WHOLE_STRING="whole"

TIME_LOG_LEVEL_IDX=2

monotonic_sec() {
  python3 -c 'import time; print(time.monotonic_ns() / 1000000000)'
}

set_time_log_level() {
  if ! check_param_count_v2 "level" 1 $#; then
    return 1
  fi
  local time_log_level="$1"
  if [ "$time_log_level" -lt "$TIME_LOG_TEST_IDX" ] || [ "$time_log_level" -gt "$TIME_LOG_DEBUG_IDX" ]; then
    log 1 "invalid time log level: '$time_log_level'"
    return 1
  fi
  export TIME_LOG_LEVEL_IDX="$time_log_level"
  return 0
}

write_timing() {
  local duration_ms="$1" outcome="$2" categories_and_subcategories=("${3:@}")

  [ -n "${TIME_LOG:-}" ] || return 0

  printf '%s\t%s\t%s\t%s\n' \
    "$TEST_ID" "$category" "$duration_ms" "$outcome" >> "$TIME_LOG"
}

record_event() {
  [ -n "${TIME_LOG:-}" ] || return 0
  if ! check_param_count_gt "pairs of categories and start/end" 2 $#; then
    return 1
  fi
  if [ $(($# % 2)) -ne 0 ]; then
    log 2 "record_event requires even number of parameters"
    return 1
  fi
  current_time=$(monotonic_sec)
  while [ $# -ge 2 ]; do
    printf '%s\t%s\t%s\t%s\n' "$current_time" "$TEST_ID" "$1" "$2" >> "$TIME_LOG"
    shift 2
  done
  return 0
}

get_time_level_text() {
  if ! check_param_count_v2 "level" 1 $#; then
    return 1
  fi
  local level="$1"
  case $level in
    "$TIME_LOG_TEST_IDX")
      printf '%s\n' "$TIME_LOG_TEST_STRING"
      return 0
      ;;
    "$TIME_LOG_PHASE_IDX")
      printf '%s\n' "$TIME_LOG_PHASE_STRING"
      return 0
      ;;
    "$TIME_LOG_FUNCTION_IDX")
      printf '%s\n' "$TIME_LOG_FUNCTION_STRING"
      return 0
      ;;
    "$TIME_LOG_COMMAND_IDX")
      printf '%s\n' "$TIME_LOG_COMMAND_STRING"
      return 0
      ;;
    "$TIME_LOG_DEBUG_IDX")
      printf '%s\n' "$TIME_LOG_DEBUG_STRING"
      return 0
      ;;
  esac
  log 2 "no matching time log level string for '$level'"
  return 1
}

get_time_event_type_text() {
  if ! check_param_count_v2 "level" 1 $#; then
    return 1
  fi
  local event="$1"
  case $event in
    "$TIME_LOG_START_IDX")
      printf '%s\n' "$TIME_LOG_START_STRING"
      return 0
      ;;
    "$TIME_LOG_END_IDX")
      printf '%s\n' "$TIME_LOG_END_STRING"
      return 0
      ;;
    "$TIME_LOG_WHOLE_IDX")
      printf '%s\n' "$TIME_LOG_WHOLE_STRING"
      return 0
      ;;
  esac
  log 2 "no matching time log event string for '$event'"
  return 1
}

record_command_time() {
  [ -n "${TIME_LOG:-}" ] || return 0
  if ! check_param_count_v2 "command description, duration in sec" 2 $#; then
    return 1
  fi
  local event="$1" duration_in_sec="$2"

  if ! record_single_event_time_with_timestamp $TIME_LOG_COMMAND_IDX "$event" $TIME_LOG_WHOLE_IDX "$duration_in_sec"; then
    return 1
  fi
  return 0
}

record_single_event_time() {
  [ -n "${TIME_LOG:-}" ] || return 0
  if ! check_param_count_v2 "log level, event, event type" 3 $#; then
    return 1
  fi
  local log_level="$1" event="$2" event_type="$3"
  local timestamp

  timestamp=$(monotonic_sec)
  if ! record_single_event_time_with_timestamp "$log_level" "$event" "$event_type" "$timestamp"; then
    return 1
  fi
  return 0
}

record_single_event_time_with_timestamp() {
  if ! check_param_count_v2 "log level, event, event_type, timestamp" 4 $#; then
    return 1
  fi
  local log_level="$1" event="$2" event_type="$3" timestamp="$4"
  if [ -z "$event" ] || [ -z "$timestamp" ]; then
    log 2 "event and/or timestamp cannot be empty"
    return 1
  fi
  if [ "$log_level" -lt "$TIME_LOG_TEST_IDX" ] || [ "$log_level" -gt "$TIME_LOG_DEBUG_IDX" ]; then
    log 2 "invalid log level: '$log_level'"
    return 1
  fi
  [ "$log_level" -le "$TIME_LOG_LEVEL_IDX" ] || return 0
  if [ "$event_type" -lt "$TIME_LOG_START_IDX" ] || [ "$event_type" -gt "$TIME_LOG_END_IDX" ]; then
    log 2 "invalid event type: '$event_type"
    return 1
  fi
  if ! response=$(get_time_level_text "$log_level" 2>&1); then
    log 2 "error getting log level string: $response"
    return 1
  fi
  log_level_string="$response"
  if ! response=$(get_time_event_type_text "$event_type" 2>&1); then
    log 2 "error getting event type string: $response"
    return 1
  fi
  event_type_string="$response"
  printf '%s\t%s\t%s\t%s\n' "$timestamp" "$log_level_string" "$event" "$event_type_string" >> "$TIME_LOG"
  return 0
}

record_multiple_event_times() {
  [ -n "${TIME_LOG:-}" ] || return 0
  if ! check_param_count_gt "log level, event, event type" 3 $#; then
    return 1
  fi
  local timestamp

  timestamp=$(monotonic_sec)
  while [ "$#" -gt 0 ]; do
    local log_level="$1" event="$2" event_type="$3"
    if ! record_single_event_time_with_timestamp "$log_level" "$event" "$event_type" "$timestamp"; then
      return 1
    fi
    shift 3
  done
  return 0
}
