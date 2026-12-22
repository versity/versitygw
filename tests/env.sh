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

source ./tests/versity.sh

if [ -n "$BASH_VERSION" ] && [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
  echo "ERROR: This test suite requires bash 4.0 or later. Current: $BASH_VERSION" >&2
  echo "On macOS: brew install bash && add to PATH" >&2
  exit 1
fi

get_log_name_from_placeholders() {
  local test_log_file_string="$TEST_LOG_FILE_PATTERN" timestamp test_filename filename_root

  if [[ "$test_log_file_string" == *"{timestamp}"* ]]; then
    timestamp="$(date '+%Y%m%dT%H%M%S')"
    test_log_file_string="${test_log_file_string//\{timestamp\}/$timestamp}"
  fi
  if [[ "$test_log_file_string" == *"{filename}"* ]]; then
    test_filename="$(basename "$BATS_TEST_FILENAME")"
    filename_root="${test_filename%.*}"
    test_log_file_string="${test_log_file_string//\{filename\}/$filename_root}"
  fi
  export TEST_LOG_FILE="$test_log_file_string"
}

get_log_name() {
  if [ -n "$TEST_LOG_FILE_PATTERN" ]; then
    if [ -n "$TEST_LOG_FILE" ]; then
      echo "both TEST_LOG_FILE_PATTERN and TEST_LOG_FILE cannot be defined" >&2
      return 1
    fi
    if [[ ( "$TEST_LOG_FILE_PATTERN" == *'{'* ) || ( "$TEST_LOG_FILE_PATTERN" == *'}'* ) ]]; then
      get_log_name_from_placeholders
    else
      export TEST_LOG_FILE="$TEST_LOG_FILE_PATTERN"
    fi
  fi
}

setup_test_logging() {
  if [ -n "$TEST_LOG_FILE" ] || [ -n "$TEST_LOG_FILE_PATTERN" ]; then
    if ! get_log_name; then
      echo "error getting log file name" >&2
      return 1
    fi
    if ! error=$(touch "$TEST_LOG_FILE.$TEST_ID" 2>&1); then
      echo "error creating test log file: $error" >&2
      return 1
    fi
    export TEST_LOG_FILE
  fi
  if [ -z "$LOG_ON_SUCCESS" ]; then
    LOG_ON_SUCCESS="true"
  elif [ "$LOG_ON_SUCCESS" != "true" ] && [ "$LOG_ON_SUCCESS" != "false" ]; then
    log 1 "LOG_ON_SUCCESS must be unset (default: true), true, or false"
    return 1
  fi
  if [ -z "$LOG_TO_STDOUT" ]; then
    LOG_TO_STDOUT="true"
  elif [ "$LOG_TO_STDOUT" != "true" ] && [ "$LOG_TO_STDOUT" != "false" ]; then
    log 1 "LOG_TO_STDOUT must be unset (default: true), true, or false"
    return 1
  fi
  return 0
}

remove_test_file_folder_if_desired() {
  if [ "$REMOVE_TEST_FILE_FOLDER" == "true" ]; then
    log 6 "removing test file folder"
    if ! error=$(rm -rf "${TEST_FILE_FOLDER:?}" 2>&1); then
      log 3 "unable to remove test file folder: $error"
    fi
  fi
  return 0
}

check_env_vars() {
  if ! check_universal_vars; then
    log 1 "error checking universal env vars"
    return 1
  fi
  if [[ $RUN_VERSITYGW == "true" ]]; then
    if ! check_versity_vars; then
      log 1 "error checking versitygw-related env vars"
      return 1
    fi
  fi
  if [[ $RUN_S3CMD == "true" ]]; then
    if [ -z "$S3CMD_CONFIG" ]; then
      log 1 "S3CMD_CONFIG param missing"
      return 1
    fi
    export S3CMD_CONFIG
  fi
  if [[ $RUN_MC == "true" ]]; then
    if [ -z "$MC_ALIAS" ]; then
      log 1 "MC_ALIAS param missing"
      return 1
    fi
    export MC_ALIAS
  fi
  return 0
}

source_config_file() {
  if [ -z "$VERSITYGW_TEST_ENV" ]; then
    if [ -r tests/.env ]; then
      source tests/.env
    else
      echo "Warning: no .env file found in tests folder" >&2
    fi
  else
    # shellcheck source=./tests/.env.default
    source "$VERSITYGW_TEST_ENV"
  fi
  return 0
}

check_aws_vars() {
  if [ -z "$AWS_ACCESS_KEY_ID" ]; then
    log 1 "AWS_ACCESS_KEY_ID missing"
    return 1
  fi
  if [ -z "$AWS_SECRET_ACCESS_KEY" ]; then
    log 1 "AWS_SECRET_ACCESS_KEY missing"
    return 1
  fi
  if [ -z "$AWS_REGION" ]; then
    log 1 "AWS_REGION missing"
    return 1
  fi
  if [ -z "$AWS_PROFILE" ]; then
    log 1 "AWS_PROFILE missing"
    return 1
  fi
  if ! check_user_profile_and_add_if_needed; then
    log 1 "user profile '$AWS_PROFILE' not found and unable to be added"
    return 1
  fi
  if [ "$DIRECT" != "true" ]; then
    if [ -z "$AWS_ENDPOINT_URL" ]; then
      log 1 "AWS_ENDPOINT_URL missing"
      return 1
    fi
    export SERVER_NAME="versitygw"
  else
    if [ -z "$SERVER_NAME" ]; then
      export SERVER_NAME="amazonS3"
    else
      export SERVER_NAME
    fi
  fi
  if [ -n "$TEMPLATE_MATRIX_FILE" ]; then
    export TEMPLATE_MATRIX_FILE
  fi
  # exporting these since they're needed for subshells
  export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_REGION AWS_PROFILE AWS_ENDPOINT_URL
  if [ -n "$AWS_CANONICAL_ID" ]; then
    export AWS_CANONICAL_ID
  fi
  return 0
}

check_bucket_vars() {
  if [ -z "$BUCKET_ONE_NAME" ]; then
    log 1 "BUCKET_ONE_NAME missing"
    return 1
  fi
  if [ -z "$BUCKET_TWO_NAME" ]; then
    log 1 "BUCKET_TWO_NAME missing"
    return 1
  fi
  if [ "$RECREATE_BUCKETS" != "true" ] && [ "$RECREATE_BUCKETS" != "false" ]; then
    log 1 "RECREATE_BUCKETS must be 'true' or 'false'"
    return 1
  fi
  if [ "$DELETE_BUCKETS_AFTER_TEST" != "true" ] && [ "$DELETE_BUCKETS_AFTER_TEST" != "false" ]; then
    log 1 "DELETE_BUCKETS_AFTER_TEST must be 'true' or 'false'"
    return 1
  fi
  if [ "$RECREATE_BUCKETS" == "false" ] && [ "$DELETE_BUCKETS_AFTER_TEST" == "true" ]; then
    log 1 "cannot set DELETE_BUCKETS_AFTER_TEST to 'true' if RECREATE_BUCKETS is 'false'"
    return 1
  fi
  return 0
}

check_universal_vars() {
  if [[ $BYPASS_ENV_FILE != "true" ]]; then
    source_config_file
  fi
  if [[ -n "$LOG_LEVEL" ]]; then
    if [[ $LOG_LEVEL -lt 2 ]]; then
      log 1 "log level must be 2 or greater"
      return 1
    fi
    export LOG_LEVEL_INT=$LOG_LEVEL
  fi
  if [ -z "$TEST_FILE_FOLDER" ]; then
    log 1 "TEST_FILE_FOLDER missing"
    return 1
  fi
  if [ ! -d "$TEST_FILE_FOLDER" ]; then
    if ! error=$(mkdir -p "$TEST_FILE_FOLDER" 2>&1); then
      log 1 "error creating test folder: $error"
      return 1
    fi
  fi
  if [ -n "$TEST_LOG_FILE" ]; then
    local test_log_path test_file_dir
    test_log_path="$(cd "$(dirname "$TEST_LOG_FILE")" && pwd)/$(basename "$TEST_LOG_FILE")"
    test_file_dir="$(cd "$TEST_FILE_FOLDER" && pwd)"

    case "$test_log_path" in
      "$test_file_dir"/*)
        log 1 "TEST_LOG_FILE is inside TEST_FILE_FOLDER"
        return 1
        ;;
    esac
  fi

  export TEST_FILE_FOLDER
  if ! init_command_log; then
    log 1 "error initializing command log"
    return 1
  fi
  if [ "$GITHUB_ACTIONS" != "true" ] && [ -r "$SECRETS_FILE" ]; then
    # shellcheck source=./tests/.secrets
    source "$SECRETS_FILE"
  else
    log 3 "Warning: no secrets file found"
  fi
  if [ "$DIRECT" == "true" ]; then
    if [ -z "$DIRECT_POST_COMMAND_DELAY" ]; then
      DIRECT_POST_COMMAND_DELAY=0
    fi
    export DIRECT_POST_COMMAND_DELAY
  elif [ "$DIRECT" != "false" ]; then
    log 1 "'DIRECT' env var must be 'true' or 'false'"
    return 1
  fi
  if [ -n "$MAX_FILE_DOWNLOAD_CHUNK_SIZE" ]; then
    export MAX_FILE_DOWNLOAD_CHUNK_SIZE
  fi
  if [ -n "$COVERAGE_LOG" ]; then
    export COVERAGE_LOG
  fi
  if [ -n "$QUICK_COMPARE_SIZE" ]; then
    export QUICK_COMPARE_SIZE
  fi
  if [ -n "$GENERATE_COMMAND_EXECUTABLE" ]; then
    export GENERATE_COMMAND_EXECUTABLE
  fi

  if ! check_aws_vars; then
    log 1 "error checking AWS-related env vars"
    return 1
  fi

  if [ "$RUN_VERSITYGW" != "true" ] && [ "$RUN_VERSITYGW" != "false" ]; then
    log 1 "RUN_VERSITYGW must be 'true' or 'false'"
    return 1
  fi

  if ! check_bucket_vars; then
    log 1 "error checking bucket-related env vars"
    return 1
  fi
  return 0
}

check_versity_vars() {
  if [ -z "$LOCAL_FOLDER" ]; then
    log 1 "LOCAL_FOLDER missing"
    return 1
  fi
  if [ ! -d "$LOCAL_FOLDER" ]; then
    if ! error=$(mkdir -p "$LOCAL_FOLDER"); then
      log 2 "error creating local posix folder: $error"
      return 1
    fi
  fi
  if [ -n "$VERSIONING_DIR" ] && [ ! -d "$VERSIONING_DIR" ]; then
    if ! error=$(mkdir -p "$VERSIONING_DIR"); then
      log 2 "error creating versioning folder: $error"
      return 1
    fi
  fi
  if [ -z "$VERSITY_EXE" ]; then
    log 1 "VERSITY_EXE missing"
    return 1
  fi
  if [ -z "$BACKEND" ]; then
    log 1 "BACKEND missing"
    return 1
  fi
  export LOCAL_FOLDER VERSITY_EXE BACKEND

  if [ "$BACKEND" == 's3' ]; then
    if [ -z "$AWS_ACCESS_KEY_ID_TWO" ]; then
      log 1 "AWS_ACCESS_KEY_ID_TWO missing"
      return 1
    fi
    if [ -z "$AWS_SECRET_ACCESS_KEY_TWO" ]; then
      log 1 "AWS_SECRET_ACCESS_KEY_TWO missing"
      return 1
    fi
    export AWS_ACCESS_KEY_ID_TWO AWS_SECRET_ACCESS_KEY_TWO
  fi

  if [[ -n $GOCOVERDIR ]]; then
    export GOCOVERDIR=$GOCOVERDIR
  fi

  if [[ $RUN_USERS == "true" ]] && ! check_user_vars; then
    log 2 "error checking versitygw users env vars"
    return 1
  fi
  return 0
}

check_user_vars() {
  if [ -z "$USERNAME_ONE" ]; then
    log 1 "USERNAME_ONE missing"
    return 1
  fi
  if [ -z "$PASSWORD_ONE" ]; then
    log 1 "PASSWORD_ONE missing"
    return 1
  fi
  if [ -z "$USERNAME_TWO" ]; then
    log 1 "USERNAME_TWO missing"
    return 1
  fi
  if [ -z "$PASSWORD_TWO" ]; then
    log 1 "PASSWORD_TWO missing"
    return 1
  fi
  if [ "$AUTOGENERATE_USERS" != "true" ] && [ "$AUTOGENERATE_USERS" != "false" ]; then
    log 1 "AUTOGENERATE_USERS must be 'true' or 'false'"
    return 1
  fi
  if [ "$AUTOGENERATE_USERS" == "true" ] && [ "$USER_AUTOGENERATION_PREFIX" == "" ]; then
    log 1 "USER_AUTOGENERATION_PREFIX is required if AUTOGENERATE_USERS is 'true'"
    return 1
  fi
  if [ "$AUTOGENERATE_USERS" == "false" ] && [ "$CREATE_STATIC_USERS_IF_NONEXISTENT" != "true" ] && [ "$CREATE_STATIC_USERS_IF_NONEXISTENT" != "false" ]; then
    log 1 "If AUTOGENERATE_USERS is 'false', 'CREATE_STATIC_USERS_IF_NONEXISTENT' must be true or false"
    return 1
  fi

  if [[ -z "$IAM_TYPE" ]]; then
    export IAM_TYPE="folder"
  fi
  if [[ "$IAM_TYPE" == "folder" ]]; then
    if [ -z "$USERS_FOLDER" ]; then
      log 1 "USERS_FOLDER missing"
      return 1
    fi
    if [ ! -d "$USERS_FOLDER" ]; then
      if ! mkdir_error=$(mkdir "$USERS_FOLDER" 2>&1); then
        log 1 "error creating users folder: $mkdir_error"
        return 1
      fi
    fi
    IAM_PARAMS="--iam-dir=$USERS_FOLDER"
    export IAM_PARAMS
    return 0
  fi
  if [[ $IAM_TYPE == "s3" ]]; then
    if [ -z "$USERS_BUCKET" ]; then
      log 1 "error creating USERS_BUCKET"
      return 1
    fi
    IAM_PARAMS="--s3-iam-access $AWS_ACCESS_KEY_ID --s3-iam-secret $AWS_SECRET_ACCESS_KEY \
      --s3-iam-region $AWS_REGION --s3-iam-bucket $USERS_BUCKET --s3-iam-endpoint $AWS_ENDPOINT_URL \
      --s3-iam-noverify"
    export IAM_PARAMS
    return 0
  fi
  log 1 "unrecognized IAM_TYPE value: $IAM_TYPE"
  return 1
}

check_user_profile_and_add_if_needed() {
  local response profile aws_profiles=()

  if ! response=$(aws configure list-profiles 2>&1); then
    log 2 "error listing aws profiles: $response"
    return 1
  fi
  mapfile -t aws_profiles <<< "$response"
  for profile in "${aws_profiles[@]}"; do
    if [ "$profile" != "" ] && [ "$AWS_PROFILE" == "$profile" ]; then
      return 0
    fi
  done
  if ! response=$(aws configure set aws_access_key_id "$AWS_ACCESS_KEY_ID" --profile "$AWS_PROFILE" 2>&1); then
    log 2 "error adding aws access key id to profile '$AWS_PROFILE': $response"
    return 1
  fi
  if ! response=$(aws configure set aws_secret_access_key "$AWS_SECRET_ACCESS_KEY" --profile "$AWS_PROFILE" 2>&1); then
    log 2 "error adding aws secret access key to profile '$AWS_PROFILE': $response"
    return 1
  fi
  if ! response=$(aws configure set aws_region "$AWS_REGION" --profile "$AWS_PROFILE" 2>&1); then
    log 2 "error adding aws region to profile '$AWS_PROFILE': $response"
    return 1
  fi
  return 0
}

get_test_log_folder() {
  if [ -n "$TEST_LOG_FILE" ]; then
    dirname "$TEST_LOG_FILE"
    return 0
  fi
  printf '%s\n' "${TMPDIR:-/tmp}"
}

init_command_log() {
  COMMAND_LOG="$(get_test_log_folder)/command-$(uuidgen).log"
  log 5 "command log: $COMMAND_LOG"

  export COMMAND_LOG
  if ! echo "******** $(date +"%Y-%m-%d %H:%M:%S") $BATS_TEST_NAME COMMANDS ********" >> "$COMMAND_LOG"; then
    log 1 "fatal error:  unable to write to file '$COMMAND_LOG'"
    return 1
  fi
  return 0
}

print_correct_docker_host_log_path_on_failure() {
  local guest_test_log_mount_path display_log_path
  if [ -z "${TEST_LOG_FOLDER_GUEST_MOUNT_FOLDER:-}" ]; then
    echo "WARNING: no docker guest log mount path provided, will assume /home/tester/log" >&2
    guest_test_log_mount_path="/home/tester/log"
  else
    guest_test_log_mount_path="$TEST_LOG_FOLDER_GUEST_MOUNT_FOLDER"
  fi
  guest_test_log_mount_path="${guest_test_log_mount_path%/}"
  case "$TEST_LOG_FILE" in
    "$guest_test_log_mount_path"/*)
      display_log_path="${HOST_LOG_FOLDER%/}/${TEST_LOG_FILE#"$guest_test_log_mount_path/"}"
      ;;
    *)
      echo "WARNING: test log '$TEST_LOG_FILE' is not inside guest log mount '$guest_test_log_mount_path/', will print guest path" >&2
      display_log_path="$TEST_LOG_FILE"
      ;;
  esac
  echo "Failure log info written to '$display_log_path'" >&2
  return 0
}

append_to_main_log_and_print_log_location_on_failure() {
  local error

  if ! error=$(cat "${TEST_LOG_FILE}.${TEST_ID}" 2>&1 >> "$TEST_LOG_FILE"); then
    echo "error appending temp log to main log '$TEST_LOG_FILE': $error" >&2
    return 1
  fi
  # for docker
  if [ "$BATS_TEST_COMPLETED" != "1" ]; then
    if [ -n "${HOST_LOG_FOLDER:-}" ]; then
      print_correct_docker_host_log_path_on_failure
    else
      echo "Log info written to '$TEST_LOG_FILE'" >&2
    fi
  fi
  return 0
}

main_log_cleanup() {
  local error

  if [ -f "${TEST_LOG_FILE}.${TEST_ID}" ]; then
    if [ "$LOG_ON_SUCCESS" == "true" ] || [ "$BATS_TEST_COMPLETED" != "1" ]; then
      if ! append_to_main_log_and_print_log_location_on_failure; then
        echo "error appending to main log and printing if there's a test failure"
        return 1
      fi
      # for docker
      if [ "$BATS_TEST_COMPLETED" != "1" ]; then
        if [ -n "${HOST_LOG_FOLDER:-}" ]; then
          case "$TEST_LOG_FILE" in
            /home/tester/log/*)
              display_log_path="${HOST_LOG_FOLDER%/}/${TEST_LOG_FILE#/home/tester/log/}"
              echo "Log info written to '$display_log_path'"
              ;;
          esac
        else
          echo "Log info written to '$TEST_LOG_FILE'" >&2
        fi
      fi
    fi
    if ! error=$(rm "${TEST_LOG_FILE}.${TEST_ID}" 2>&1); then
      echo "error deleting temp log: $error" >&2
      return 1
    fi
  fi
  return 0
}

teardown_logs() {
  local response teardown_result=0

  log 5 "tearing down logs"
  if [[ -f "${TEST_LOG_FILE}.${TEST_ID}" ]]; then
    echo "********************************** END TEST LOG **********************************" >> "${TEST_LOG_FILE}.${TEST_ID}"
  fi
  if [[ -f "$COMMAND_LOG" ]]; then
    log 5 "tearing down command log"
    teardown_command_log || teardown_result=$?
  fi
  if [ -f "$VERSITY_LOG_FILE_1" ]; then
    log 5 "tearing down versitygw 1 log"
    teardown_versity_log "$VERSITY_LOG_FILE_1" || teardown_result=$?
  fi
  if [ -f "$VERSITY_LOG_FILE_2" ]; then
    log 5 "tearing down versitygw 2 log"
    teardown_versity_log "$VERSITY_LOG_FILE_2" || teardown_result=$?
  fi
  if [ -f "${TEST_LOG_FILE}.${TEST_ID}" ] && [ "$BATS_TEST_COMPLETED" != "1" ] && [ "$LOG_TO_STDOUT" != "false" ]; then
    cat "${TEST_LOG_FILE}.${TEST_ID}"
  fi
  main_log_cleanup || teardown_result=$?
  if [[ $LOG_LEVEL -ge 4 ]] || [[ -n "$TIME_LOG" ]]; then
    teardown_time_log || teardown_result=$?
  fi
  return $teardown_result
}

teardown_time_log() {
  local end_time total_time

  end_time=$(date +%s)
  total_time=$((end_time - START_TIME))
  log 4 "Total test time: $total_time"
  if [[ -n "$TIME_LOG" ]]; then
    if ! echo "$BATS_TEST_NAME: ${total_time}s" >> "$TIME_LOG"; then
      log 3 "unable to write to '$TIME_LOG', check permissions"
      return 1
    fi
  fi
  record_multiple_event_times "$TIME_LOG_PHASE_IDX" "teardown" "$TIME_LOG_END_IDX" "$TIME_LOG_TEST_IDX" "$TEST_ID" "$TIME_LOG_END_IDX"
  return 0
}

teardown_command_log() {
  teardown_appended_log "$COMMAND_LOG"
}

teardown_versity_log() {
  if ! check_param_count_v2 "log name" 1 $#; then
    return 1
  fi
  teardown_appended_log "$1"
}

teardown_appended_log() {
  if ! check_param_count_v2 "log name" 1 $#; then
    return 1
  fi
  local log_name="$1" response

  echo "**********************************************************************************" >> "$log_name"
  if [ -f "${TEST_LOG_FILE}.${TEST_ID}" ]; then
    cat "$log_name" >> "${TEST_LOG_FILE}.${TEST_ID}"
  elif [ "$BATS_TEST_STATUS" != 0 ]; then
    cat "$log_name"
  fi
  if ! response=$(rm "$log_name" 2>&1); then
    log 3 "error deleting log file '$log_name': $response"
    return 1
  fi
  return 0
}
