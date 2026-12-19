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
source ./tests/drivers/time.sh
source ./tests/env.sh
source ./tests/setup_unit.sh

monotonic_secs=1

monotonic_sec() {
  printf '%.9f\n' "$monotonic_secs"
}

# tags: unit
@test "time.sh - set time log level" {
  local idx response_code response="$BATS_TEST_TMPDIR/error"
  local -a export_time_log test_levels expected_response_codes expected_level_set
  export_time_log=(0 0 0 1 0 0 0)
  test_levels=("a" "0" "6" "1" "1" "5" "3")
  expected_response_codes=(1 1 1 0 0 0 0)
  expected_level_set=("2" "2" "2" "2" "1" "5" "3")

  for ((idx=0; idx<${#test_levels[@]}; idx++)); do

    if [ "${export_time_log[$idx]}" -eq 0 ]; then
      export TIME_LOG="$BATS_TEST_TMPDIR/log-$(uuidgen)"
    else
      unset TIME_LOG
    fi
    response_code=0
    set_time_log_level "${test_levels[$idx]}" 2>"$response" || response_code=$?
    assert [ "${expected_response_codes[$idx]}" -eq ${response_code} ]
    assert [ "$response_code" -eq "${expected_response_codes[$idx]}" ]
    if [ "$response_code" -ne 0 ]; then
      assert [ "$TIME_LOG_LEVEL_IDX" == 2 ]
      rm -f "${response:-}"
    fi
    assert [ "$TIME_LOG_LEVEL_IDX" == "${expected_level_set[$idx]}" ]
  done
  return 0
}

# tags: unit
@test "time.sh - get_time_level_text" {
  local -a input_levels expected_response_codes expected_output

  input_levels=(0 1 2 3 4 5 6)
  expected_response_codes=(1 0 0 0 0 0 1)
  expected_output=("" "test" "phase" "function" "command" "debug" "")

  for ((idx=0; idx<"${#input_levels[@]}"; idx++)); do
    run get_time_level_text "${input_levels[$idx]}"
    if [ "${expected_response_codes[$idx]}" -eq 0 ]; then
      assert_success
      assert_output "${expected_output[$idx]}"
    else
      assert_failure
      assert_output -p "time log level string for '${input_levels[$idx]}'"
    fi
  done
  return 0
}

# tags: unit
@test "time.sh - get_time_event_type_text" {
  local -a input_levels expected_response_codes expected_output

  input_levels=(0 1 2 3 4 )
  expected_response_codes=(1 0 0 0 1)
  expected_output=("" "start" "end" "whole" "")

  for ((idx=0; idx<"${#input_levels[@]}"; idx++)); do
    run get_time_event_type_text "${input_levels[$idx]}"
    if [ "${expected_response_codes[$idx]}" -eq 0 ]; then
      assert_success
      assert_output "${expected_output[$idx]}"
    else
      assert_failure
      assert_output -p "time log event type string for '${input_levels[$idx]}'"
    fi
  done
  return 0
}

time_log_setup() {
  assert [ $# -eq 3 ]
  local set_time_log="$1" time_log_file="$2" time_log_level="$3"
  local response_code

  if [ "$set_time_log" -eq 0 ]; then
    export TIME_LOG="$time_log_file"
  else
    unset TIME_LOG
  fi
  response_code=0
  set_time_log_level "$time_log_level" || response_code=$?
  assert [ "$response_code" -eq 0 ]
}

check_log_output_or_error() {
  assert [ $# -eq 4 ]
  local expected_response_code="$1" log_file="$2" expected_log_part="$3" expected_error_part="$4"
  local log_output

  if [ "$expected_response_code" -eq 0 ]; then
    assert_success
    if [ -f "$log_file" ]; then
      log_output=$(cat "$log_file")
    else
      log_output=""
    fi
    assert_equal "$log_output" "$expected_log_part"
  else
    assert_failure
    assert_output -p "$expected_error_part"
  fi
  if [ -f "$log_file" ]; then
    rm -f "$log_file"
  fi
  return 0
}

# tags: unit
@test "time.sh - record single event with timestamp" {
  local -a time_log_set time_log_level command_log_level event event_type timestamp expected_response_codes \
    expected_error_part expected_log_part
  local time_log_file

  time_log_set=(1 0 0 0 0 0 0 0 0)
  time_log_level=(1 1 1 1 2 2 3 5 5)
  command_log_level=(1 1 1 2 2 2 3 4 5)
  event=("event 1" "" "event 3" "event 4" "event 5" "event 6" "event 7" "event 8" "event 9")
  event_type=(1 1 1 1 4 1 2 3 1)
  timestamp=("100.000000000" "100.000000000" "" "100.000000000" "100.000000000" "200.000000000" "300.000000123" \
    "412.345678901" "500.000000000")
  expected_response_codes=(0 1 1 0 1 0 0 0 0)
  expected_error_part=("" "cannot be empty" "cannot be empty" "" "string for '4'" "" "" "" "")
  expected_log_part=("" "" "" "" "" \
    $'200.000000000\tphase\tevent 6\tstart'
    $'300.000000123\tfunction\tevent 7\tend'
    $'412.345678901\tcommand\tevent 8\twhole'
    $'500.000000000\tdebug\tevent 9\tstart')

  time_log_file="$BATS_TEST_TMPDIR/log-$(uuidgen)"
  for ((idx=0; idx<${#time_log_set[@]}; idx++)); do
    time_log_setup "${time_log_set[$idx]}" "$time_log_file" "${time_log_level[$idx]}"

    log 5 "$TIME_LOG_LEVEL_IDX, ${command_log_level[$idx]}"
    run record_single_event_time_with_timestamp "${command_log_level[$idx]}" "${event[$idx]}" "${event_type[$idx]}" "${timestamp[$idx]}"
    check_log_output_or_error "${expected_response_codes[$idx]}" "$time_log_file" "${expected_log_part[$idx]}" "${expected_error_part[$idx]}"
  done
  return 0
}

# tags: unit
@test "time.sh - record_command_time" {
  local -a time_log_set command_description duration expected_response expected_record expected_error_part
  local time_log_file

  time_log_set=(1 0 0 0)
  command_description=("command 1" "" "command 3" "command 4")
  duration=("100.00" "200.00" "" "400.00")
  expected_response=(0 1 1 0)
  expected_record=("" "" "" $'400.00\tcommand\tcommand 4\twhole')
  expected_error_part=("" "cannot be empty" "cannot be empty" "")

  time_log_file="$BATS_TEST_TMPDIR/log-$(uuidgen)"
  for ((idx=0; idx<${#time_log_set[@]}; idx++)); do
    time_log_setup "${time_log_set[$idx]}" "$time_log_file" 5

    run record_command_time "${command_description[$idx]}" "${duration[$idx]}"
    check_log_output_or_error "${expected_response[$idx]}" "$time_log_file" "${expected_record[$idx]}" "${expected_error_part[$idx]}"
  done
  return 0
}

# tags: unit
@test "time.sh - record single event time" {
  local -a time_log_set time_log_level command_log_level event_name event_type expected_response expected_record \
    expected_error_part
  local time_log_file

  time_log_set=(1 0 0 0 0 0 0 0 0)
  time_log_level=(1 1 2 2 2 2 3 5 4)
  command_log_level=(1 2 "" 2 2 2 3 5 4)
  event_name=("se1" "se2" "se3" "" "se5" "se6" "se7" "se8" "se9")
  event_type=(1 1 1 1 "" 1 2 3 1)
  expected_response=(0 0 1 1 1 0 0 0 0)
  expected_record=("" "" "" "" "" $'6.000000000\tphase\tse6\tstart' $'7.000000000\tfunction\tse7\tend' \
    $'8.000000000\tdebug\tse8\twhole' $'9.000000000\tcommand\tse9\tstart')
  expected_error_part=("" "" "no matching time log level string" "cannot be empty" "time log event type string" "" "" "" "")

  time_log_file="$BATS_TEST_TMPDIR/log-$(uuidgen)"
  for ((idx=0; idx<${#time_log_set[@]}; idx++)); do
    time_log_setup "${time_log_set[$idx]}" "$time_log_file" "${time_log_level[$idx]}"

    run record_single_event_time "${command_log_level[$idx]}" "${event_name[$idx]}" "${event_type[$idx]}"
    check_log_output_or_error "${expected_response[$idx]}" "$time_log_file" "${expected_record[$idx]}" "${expected_error_part[$idx]}"

    ((monotonic_secs++))
  done
  return 0
}

check_multiple_log_output() {
  assert [ $# -eq 2 ]
  local log_file="$1" expected_log_segment="$2"
  local log_output

  if [ -f "$log_file" ]; then
    log_output=$(cat "$log_file")
  else
    log_output=""
  fi
  assert_equal "$log_output" "$expected_log_segment"
  if [ -f "$log_file" ]; then
    rm "$log_file"
  fi
}

# tags: unit
@test "time.sh - record multiple event times" {
  local -a time_log_set time_log_level command_one_log_level command_two_log_level event_one_name event_two_name \
    event_one_type event_two_type expected_response expected_record expected_error_part all_params
  local time_log_file

  time_log_set=(1 0 0 0 0 0)
  time_log_level=(1 1 1 3 4 4)
  command_one_log_level=(1 2 1 2 3 3)
  command_two_log_level=(1 3 1 2 4 4)
  event_one_name=("1e1" "1e2" "" "1e4" "1e5" "1e6")
  event_two_name=("2e1" "2e2" "2e3" "2e4" "2e5" "2e6")
  event_one_type=(1 1 1 1 2 1)
  event_two_type=(1 1 2 "" 3 1)
  expected_response=(0 0 1 1 0 1)
  all_params=(0 0 0 0 0 1)
  expected_record=("" "" $'3.000000000\ttest\t2e3\tend' $'4.000000000\tphase\t1e4\tstart' \
    $'5.000000000\tfunction\t1e5\tend\n5.000000000\tcommand\t2e5\twhole' "")
  expected_error_part=("" "" "cannot be empty" "time log event type string" "" "multiple of 3")

  time_log_file="$BATS_TEST_TMPDIR/log-$(uuidgen)"
  for ((idx=0; idx<${#time_log_set[@]}; idx++)); do
    time_log_setup "${time_log_set[$idx]}" "$time_log_file" "${time_log_level[$idx]}"

    if [ "${all_params[$idx]}" -eq 0 ]; then
      run record_multiple_event_times "${command_one_log_level[$idx]}" "${event_one_name[$idx]}" "${event_one_type[$idx]}" \
        "${command_two_log_level[$idx]}" "${event_two_name[$idx]}" "${event_two_type[$idx]}"
    else
      run record_multiple_event_times "${command_one_log_level[$idx]}" "${event_one_name[$idx]}" "${event_one_type[$idx]}" \
        "${command_two_log_level[$idx]}" "${event_two_name[$idx]}"
    fi
    if [ "${expected_response[$idx]}" -eq 0 ]; then
      assert_success
    else
      assert_failure
      assert_output -p "${expected_error_part[$idx]}"
    fi
    check_multiple_log_output "$time_log_file" "${expected_record[$idx]}"
    ((monotonic_secs++))
  done
  return 0
}

# tags: unit
@test "time.sh - write to bad file" {
  if [ "$(id -u)" -eq 0 ]; then
    skip "chmod 400 does not prevent writes when running as root"
  fi
  (
    local time_log_file

    time_log_file="$BATS_TEST_TMPDIR/log-$(uuidgen)"
    time_log_setup 0 "$time_log_file" 5

    run touch "$time_log_file"
    assert_success

    # shellcheck disable=SC2064
    trap "chmod 644 '$time_log_file'" EXIT
    run chmod 400 "$time_log_file"
    assert_success

    run record_command_time "test command" "100.000000000"
    assert_failure
    assert_output -p "Permission denied"
    assert_output -p "error writing to time log"
  )
}