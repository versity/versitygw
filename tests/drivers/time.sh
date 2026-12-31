#!/usr/bin/env bash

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

setup_time_logging_if_enabled() {
  if ! check_param_count_ge_le "timestamp, log level (optional)" 1 2 $#; then
    return 1
  fi
  local timestamp="$1" log_level="$2"

  if ! setup_log_folders_and_file "TIME_LOG_PATTERN" "TIME_LOG"; then
    log 2 "error setting up main log folder and file"
    return 1
  fi
  if [ -n "$log_level" ] && ! set_time_log_level "$log_level"; then
    log 2 "error setting time log level"
    return 1
  fi
  if ! record_multiple_event_times_with_timestamp "$timestamp" "$TIME_LOG_TEST_IDX" "$TEST_ID" "$TIME_LOG_START_IDX" "$TIME_LOG_PHASE_IDX" "$TEST_ID startup" "$TIME_LOG_START_IDX"; then
    log 2 "error recording test start time"
    return 1
  fi
  return 0
}

set_time_log_level() {
  [ -n "${TIME_LOG:-}" ] || return 0
  if ! check_param_count_v2 "level" 1 $#; then
    return 1
  fi
  local time_log_level="$1"
  if [[ ! "$time_log_level" =~ ^[1-5]$ ]]; then
    log 1 "time log level must be integer from '$TIME_LOG_TEST_IDX' to '$TIME_LOG_DEBUG_IDX', value given: '$time_log_level'"
    return 1
  fi
  export TIME_LOG_LEVEL_IDX="$time_log_level"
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
  log 2 "no matching time log event type string for '$event'"
  return 1
}

record_command_time() {
  [ -n "${TIME_LOG:-}" ] || return 0
  if ! check_param_count_v2 "command description, duration in sec" 2 $#; then
    return 1
  fi
  local event="$1" duration_in_sec="$2"

  if ! record_single_event_time_with_timestamp "$TIME_LOG_COMMAND_IDX" "$event" "$TIME_LOG_WHOLE_IDX" "$duration_in_sec"; then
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
  [ -n "${TIME_LOG:-}" ] || return 0
  if ! check_param_count_v2 "log level, event, event_type, timestamp" 4 $#; then
    return 1
  fi
  local time_log_level="$1" event="$2" event_type="$3" timestamp="$4"
  local time_log_level_string event_type_string

  if [ -z "$event" ] || [ -z "$timestamp" ]; then
    log 2 "event and/or timestamp cannot be empty"
    return 1
  fi
  # command also checks if time_log_level is valid integer
  if ! response=$(get_time_level_text "$time_log_level" 2>&1); then
    log 2 "error getting log level string: $response"
    return 1
  fi
  time_log_level_string="$response"
  [ "$time_log_level" -le "$TIME_LOG_LEVEL_IDX" ] || return 0
  if ! response=$(get_time_event_type_text "$event_type" 2>&1); then
    log 2 "error getting event type string: $response"
    return 1
  fi
  event_type_string="$response"
  if ! printf '%s\t%s\t%s\t%s\n' "$timestamp" "$time_log_level_string" "$event" "$event_type_string" >> "$TIME_LOG"; then
    log 2 "error writing to time log"
    return 1
  fi
  return 0
}

record_multiple_event_times() {
  [ -n "${TIME_LOG:-}" ] || return 0
  if ! check_param_count_ge "groups of log level, event, event type" 3 $#; then
    return 1
  fi
  if (( $# % 3 != 0 )); then
    log 2 "parameter count must be a multiple of 3"
    return 1
  fi
  local timestamp

  timestamp=$(monotonic_sec)
  record_multiple_event_times_with_timestamp "$timestamp" "$@"
  return $?
}

record_multiple_event_times_with_timestamp() {
  [ -n "${TIME_LOG:-}" ] || return 0
  if ! check_param_count_ge "timestamp, groups of log level, event, event type" 4 $#; then
    return 1
  fi
  if (( $# % 3 != 1 )); then
    log 2 "parameter count must be timestamp, then multiples of 3"
    return 1
  fi
  local timestamp="$1" no_errors=0 at_least_one_success=1 response_code
  shift 1
  while [ "$#" -gt 0 ]; do
    local time_log_level="$1" event="$2" event_type="$3"
    response_code=0
    record_single_event_time_with_timestamp "$time_log_level" "$event" "$event_type" "$timestamp" || response_code=$?
    if [ "$response_code" -eq 0 ]; then
      at_least_one_success=0
    else
      no_errors=1
    fi
    shift 3
  done
  if [ "$at_least_one_success" -eq 1 ]; then
    return 2
  fi
  return "$no_errors"
}
