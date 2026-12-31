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
source ./tests/setup_unit.sh

# tags: unit
@test "setup test logging - creates run directory before the first log write" {
  local TEST_LOG_FILE="" TEST_RUN_ID="logging-run" LOG_LEVEL_INT=5
  local TEST_LOG_FILE_PATTERN="$BATS_TEST_TMPDIR/logs/{test_run_id}/test-{filename}.log"
  local suite="${BATS_TEST_FILENAME##*/}" expected
  expected="$BATS_TEST_TMPDIR/logs/logging-run/test-${suite%.*}.log"

  run setup_test_logging

  assert_success
  assert_output ""
  assert [ -f "${expected}.${TEST_ID}" ]
  cat "$expected.$TEST_ID"
  run command grep -F "logging 'TEST_LOG_FILE' data to '$expected" "${expected}.${TEST_ID}"
  assert_success
}

# tags: unit
@test "docker log path - properly translates guest log path to host log path" {
  TEST_LOG_FOLDER_GUEST_MOUNT_FOLDER="/container/logs/"
  HOST_LOG_FOLDER="/host/logs/"
  TEST_LOG_FILE="/container/logs/nested/test.log"

  run print_correct_docker_host_log_path_on_failure
  unset TEST_LOG_FILE

  assert_success
  assert_output "Failure log info written to '/host/logs/nested/test.log'"
}

# tags: unit
@test "docker host log path - rejects embedded and lookalike prefixes" {
  local path
  TEST_LOG_FOLDER_GUEST_MOUNT_FOLDER="/container/logs"
  HOST_LOG_FOLDER="/host/logs"

  for path in /other/container/logs/test.log /container/logs-other/test.log; do
    TEST_LOG_FILE="$path"
    run print_correct_docker_host_log_path_on_failure
    unset TEST_LOG_FILE

    assert_success
    assert_output -p "is not inside guest log mount"
    assert_output -p "Failure log info written to '$path'"
    refute_output -p "/host/logs/"
  done
}

# tags: unit
@test "docker host log path - defaults to the standard container mount" {
  unset TEST_LOG_FOLDER_GUEST_MOUNT_FOLDER
  HOST_LOG_FOLDER="/host/logs"
  TEST_LOG_FILE="/home/tester/log/test.log"

  run print_correct_docker_host_log_path_on_failure
  unset TEST_LOG_FILE

  assert_success
  assert_output -p "will assume /home/tester/log"
  assert_output -p "Failure log info written to '/host/logs/test.log'"
}

@test "fast teardown - deletes contents but preserves user/versioning/bucket root directories and symlink targets" {
  local BACKEND=posix RUN_VERSITYGW=true VERSITYGW_PID_1= VERSITYGW_PID_2=
  local LOCAL_FOLDER="$BATS_TEST_TMPDIR/posix" VERSIONING_DIR="$BATS_TEST_TMPDIR/versions"
  local USERS_FOLDER="$BATS_TEST_TMPDIR/users" folder
  mkdir -p "$BATS_TEST_TMPDIR/outside"
  touch "$BATS_TEST_TMPDIR/outside/keep"
  for folder in "$LOCAL_FOLDER" "$VERSIONING_DIR" "$USERS_FOLDER"; do
    mkdir -p "$folder/nested" "$folder/.hidden-dir"
    touch "$folder/file" "$folder/.hidden" "$folder/nested/file" "$folder/.hidden-dir/file"
    ln -s "$BATS_TEST_TMPDIR/outside" "$folder/link"
  done

  run fast_teardown
  assert_success

  for folder in "$LOCAL_FOLDER" "$VERSIONING_DIR" "$USERS_FOLDER"; do
    assert [ -d "$folder" ]
    run find "$folder" -mindepth 1 -print
    assert_success
    assert_output ""
  done
  assert [ -f "$BATS_TEST_TMPDIR/outside/keep" ]
}

# tags: unit
@test "fast teardown - validates all folders before deleting anything" {
  local BACKEND=posix RUN_VERSITYGW=true VERSITYGW_PID_1= VERSITYGW_PID_2=
  local LOCAL_FOLDER="$BATS_TEST_TMPDIR/posix" VERSIONING_DIR USERS_FOLDER= unsafe
  mkdir -p "$LOCAL_FOLDER"
  touch "$LOCAL_FOLDER/keep"
  mkdir -p "$LOCAL_FOLDER/versions"
  ln -s "$LOCAL_FOLDER" "$BATS_TEST_TMPDIR/link"

  for unsafe in / "$PWD" "$HOME" "$BATS_TEST_TMPDIR/missing" "$BATS_TEST_TMPDIR/link" "$LOCAL_FOLDER/versions"; do
    VERSIONING_DIR="$unsafe"
    run fast_teardown
    assert_failure 1
    assert [ -f "$LOCAL_FOLDER/keep" ]
  done
}

@test "fast teardown - refuses a running gateway" {
  local BACKEND=posix RUN_VERSITYGW=true VERSITYGW_PID_1="$$" VERSITYGW_PID_2=
  local LOCAL_FOLDER="$BATS_TEST_TMPDIR/posix" VERSIONING_DIR= USERS_FOLDER=
  mkdir -p "$LOCAL_FOLDER"
  touch "$LOCAL_FOLDER/keep"

  run fast_teardown
  assert_failure 1
  assert_output -p "before fast teardown"
  assert [ -f "$LOCAL_FOLDER/keep" ]
}

# tags: unit
@test "fast teardown - rejects non-POSIX backends and reports deletion failure" {
  local BACKEND=s3 RUN_VERSITYGW=true VERSITYGW_PID_1= VERSITYGW_PID_2=
  local LOCAL_FOLDER="$BATS_TEST_TMPDIR/posix" VERSIONING_DIR= USERS_FOLDER=
  mkdir -p "$LOCAL_FOLDER"
  touch "$LOCAL_FOLDER/keep"

  run fast_teardown
  assert_failure 1
  assert [ -f "$LOCAL_FOLDER/keep" ]

  BACKEND=posix
  find() { return 1; }
  run fast_teardown
  unset -f find
  assert_failure 1
  assert_output -p "error deleting contents"
  assert [ -f "$LOCAL_FOLDER/keep" ]
}

# tags: unit
@test "teardown time log - test-level start and end written" {
  local TIME_LOG="$BATS_TEST_TMPDIR/time.tsv"
  local TIME_LOG_LEVEL_IDX="$TIME_LOG_TEST_IDX" START_TIME
  START_TIME=$(date +%s)

  run record_single_event_time "$TIME_LOG_TEST_IDX" "$TEST_ID" "$TIME_LOG_START_IDX"
  assert_success

  run teardown_time_log

  assert_success
  assert [ -f "$TIME_LOG" ]
  run awk -F '\t' '
    $2 == "test" {
      if (NF != 4 || $1 !~ /^[0-9]+([.][0-9]+)?$/) exit 1
      printf "%s\t%s\t%s\n", $2, $3, $4
    }
  ' "$TIME_LOG"
  assert_success
  assert_output "$(printf 'test\t%s\tstart\ntest\t%s\tend' "$TEST_ID" "$TEST_ID")"
}

# tags: unit
@test "teardown time log - succeeds without TIME_LOG" {
  unset TIME_LOG
  BATS_TEST_NAME="time log unset test"
  START_TIME=$(date +%s)

  run teardown_time_log

  assert_success
  assert_output ""
}

# tags: unit
@test "teardown appended log - appends to existing test log" {
  local test_log appended_log contents

  TEST_ID="appended-log-$(uuidgen)"
  TEST_LOG_FILE="$TEST_FILE_FOLDER/test-$(uuidgen).log"
  appended_log="$TEST_FILE_FOLDER/appended-$(uuidgen).log"
  test_log="${TEST_LOG_FILE}.${TEST_ID}"
  printf '%s\n' "existing test log" > "$test_log"
  printf '%s\n' "appended log entry" > "$appended_log"

  run teardown_appended_log "$appended_log"

  assert_success
  assert_output ""
  assert [ ! -f "$appended_log" ]
  contents=$(<"$test_log")
  [[ "$contents" == *"existing test log"* ]]
  [[ "$contents" == *"appended log entry"* ]]
  [[ "$contents" == *"**********************************************************************************"* ]]
}

# tags: unit
@test "teardown appended log - prints when test log is missing and test fails" {
  local appended_log

  TEST_ID="appended-log-missing-$(uuidgen)"
  TEST_LOG_FILE="$TEST_FILE_FOLDER/test-$(uuidgen).log"
  BATS_TEST_COMPLETED=0
  appended_log="$TEST_FILE_FOLDER/appended-$(uuidgen).log"
  printf '%s\n' "failed appended log entry" > "$appended_log"

  run teardown_appended_log "$appended_log"

  assert_success
  assert_output -p "failed appended log entry"
  assert_output -p "**********************************************************************************"
  assert [ ! -f "$appended_log" ]
  assert [ ! -f "${TEST_LOG_FILE}.${TEST_ID}" ]
}

# tags: unit
@test "teardown appended log - deletes only when test log is missing and test passes" {
  local appended_log

  TEST_ID="appended-log-complete-$(uuidgen)"
  TEST_LOG_FILE="$TEST_FILE_FOLDER/test-$(uuidgen).log"
  BATS_TEST_COMPLETED=1
  appended_log="$TEST_FILE_FOLDER/appended-$(uuidgen).log"
  printf '%s\n' "completed appended log entry" > "$appended_log"

  run teardown_appended_log "$appended_log"

  assert_success
  assert_output ""
  assert [ ! -f "$appended_log" ]
  assert [ ! -f "${TEST_LOG_FILE}.${TEST_ID}" ]
}

# tags: unit
@test "teardown appended log - fails when delete fails" {
  local fake_bin test_log appended_log contents

  fake_bin="$TEST_FILE_FOLDER/bin-$(uuidgen)"
  TEST_ID="appended-log-delete-fail-$(uuidgen)"
  TEST_LOG_FILE="$TEST_FILE_FOLDER/test-$(uuidgen).log"
  test_log="${TEST_LOG_FILE}.${TEST_ID}"
  appended_log="$TEST_FILE_FOLDER/appended-$(uuidgen).log"
  mkdir -p "$fake_bin"
  printf '%s\n' "existing test log" > "$test_log"
  printf '%s\n' "appended log entry" > "$appended_log"
  cat > "$fake_bin/rm" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "fake rm failure" >&2
exit 1
EOF
  chmod +x "$fake_bin/rm"

  PATH="$fake_bin:$PATH" run teardown_appended_log "$appended_log"

  assert_failure 1
  assert_output ""
  assert [ -f "$appended_log" ]
  contents=$(<"$test_log")
  [[ "$contents" == *"error deleting log file"* ]]
  [[ "$contents" == *"fake rm failure"* ]]
}

# tags: unit
@test "teardown command log - uses COMMAND_LOG" {
  local test_log contents

  TEST_ID="command-log-$(uuidgen)"
  TEST_LOG_FILE="$TEST_FILE_FOLDER/test-$(uuidgen).log"
  COMMAND_LOG="$TEST_FILE_FOLDER/command-$(uuidgen).log"
  test_log="${TEST_LOG_FILE}.${TEST_ID}"
  printf '%s\n' "existing test log" > "$test_log"
  printf '%s\n' "command log entry" > "$COMMAND_LOG"

  run teardown_command_log

  assert_success
  assert_output ""
  assert [ ! -f "$COMMAND_LOG" ]
  contents=$(<"$test_log")
  [[ "$contents" == *"command log entry"* ]]
}

# tags: unit
@test "main log cleanup - fails when appending temp log fails" {
  local main_log temp_log

  TEST_ID="main-log-append-fail-$(uuidgen)"
  TEST_LOG_FILE="$TEST_FILE_FOLDER/main-log-$(uuidgen)"
  BATS_TEST_COMPLETED=0
  main_log="$TEST_LOG_FILE"
  temp_log="${TEST_LOG_FILE}.${TEST_ID}"
  # induce failure by making main log a folder rather than a file
  mkdir -p "$main_log"
  printf '%s\n' "temp test log entry" > "$temp_log"

  run main_log_cleanup

  TEST_LOG_FILE=

  assert_failure 1
  assert_output -p "error appending temp log to main log"
  assert [ -d "$main_log" ]
  assert [ -f "$temp_log" ]
}

# tags: unit
@test "main log cleanup - skips append when LOG_ON_SUCCESS is false" {
  local main_log temp_log contents

  TEST_ID="main-log-success-skip-$(uuidgen)"
  TEST_LOG_FILE="$TEST_FILE_FOLDER/main-log-$(uuidgen).log"
  BATS_TEST_COMPLETED=1
  LOG_ON_SUCCESS=false
  main_log="$TEST_LOG_FILE"
  temp_log="${TEST_LOG_FILE}.${TEST_ID}"
  printf '%s\n' "existing main log" > "$main_log"
  printf '%s\n' "successful temp log entry" > "$temp_log"

  run main_log_cleanup

  assert_success
  assert_output ""
  assert [ ! -f "$temp_log" ]
  contents=$(<"$main_log")
  [[ "$contents" == *"existing main log"* ]]
  [[ "$contents" != *"successful temp log entry"* ]]
}

# tags: unit
@test "teardown versity log - uses provided log name" {
  local test_log versity_log contents

  TEST_ID="versity-log-$(uuidgen)"
  TEST_LOG_FILE="$TEST_FILE_FOLDER/test-$(uuidgen).log"
  test_log="${TEST_LOG_FILE}.${TEST_ID}"
  versity_log="$TEST_FILE_FOLDER/versity-$(uuidgen).log"
  printf '%s\n' "existing test log" > "$test_log"
  printf '%s\n' "versity log entry" > "$versity_log"

  run teardown_versity_log "$versity_log"

  assert_success
  assert_output ""
  assert [ ! -f "$versity_log" ]
  contents=$(<"$test_log")
  [[ "$contents" == *"versity log entry"* ]]
}
