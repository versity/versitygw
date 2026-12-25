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

source ./tests/commands/list_buckets.sh

# seconds a gateway gets to answer each request of its status check
STATUS_CHECK_TIMEOUT=10

start_versity_process() {
  if ! check_param_count_ge "versity app index, command array" 2 $#; then
    exit 1
  fi
  local versity_app_index="$1" command_array=("${@:2}")
  local log_file_name response process_id start_time

  log_file_name="$(get_test_log_folder)/versity-${TEST_ID}-${versity_app_index}-$(uuidgen)"
  printf -v "VERSITY_LOG_FILE_${versity_app_index}" '%s' "$log_file_name"
  export VERSITY_LOG_FILE_"${versity_app_index}"

  if ! response=$(build_run_and_log_command "$versity_app_index" "$log_file_name" "${command_array[@]}" 2>&1); then
    log 2 "error building, logging, and/or running 'versitygw' executable: $response"
    return 1
  fi
  read -r process_id start_time <<< "$response"

  printf -v "VERSITYGW_PID_${versity_app_index}" '%s' "$process_id"
  printf -v "VERSITYGW_START_TIME_${versity_app_index}" '%s' "$start_time"
  log 4 "versitygw PID for ${versity_app_index}:  $process_id"
  export VERSITYGW_PID_"${versity_app_index}" VERSITYGW_START_TIME_"${versity_app_index}"

  return 0
}

build_run_and_log_command() {
  if ! check_param_count_ge "versitygw process number (1 or 2), log file, command array" 3 $#; then
    return 1
  fi
  local process_number="$1" log_file="$2" command_array=("${@:3}")
  local response full_command pid start_time

  IFS=' ' read -r -a full_command <<< "${command_array[@]}"
  log 5 "versity command: ${full_command[*]}"
  if [ -n "$COMMAND_LOG" ]; then
    if ! response=$(mask_args "${full_command[*]}" 2>&1); then
      log 2 "error masking versitygw command"
      return 1
    fi
    # shellcheck disable=SC2154
    echo "$response" >> "$COMMAND_LOG"
  fi
  printf '****************************** VERSITYGW %s LOG \***********************************\n' "$process_number" >> "$log_file"
  "${full_command[@]}" >> "$log_file" 2>&1 &

  pid="$!"
  start_time=$(get_process_start_time "$pid")
  if ! verify_process_started "$process_number" "$pid" "$log_file"; then
    # the caller doesn't get the PID of a gateway that failed to start, so
    # one that is only slow has to be stopped here
    stop_versity_process "$pid" "$start_time"
    return 1
  fi

  echo "$pid $start_time"
  return 0
}

get_app_two_endpoint_url() {
  local endpoint="http://localhost"

  if [ -n "$PORT_TWO" ]; then
    endpoint+="$PORT_TWO"
  else
    endpoint+=":7071"
  fi
  printf '%s\n' "$endpoint"
  return 0
}

verify_process_started() {
  if ! check_param_count_ge_le "app ID, pid, log file (if any)" 2 3 $#; then
    return 1
  fi
  local app_id="$1" pid="$2" log_file="$3"
  local check_result process_running="false" proc_state endpoint_url
  local params="MAX_TIME=$STATUS_CHECK_TIMEOUT"

  for ((check_num=1; check_num<=3; check_num++)); do
    sleep 1
    if [ "$process_running" == "false" ] && check_result=$(kill -0 "$pid" 2>&1); then
      process_running="true"
    fi
    if [ "$process_running" == "true" ]; then
      proc_state=$(ps -p "$pid" -o state= 2>/dev/null | tr -d ' ')
      if [ "$app_id" == 2 ]; then
        endpoint_url="$(get_app_two_endpoint_url)"
        params="MAX_TIME=$STATUS_CHECK_TIMEOUT AWS_ACCESS_KEY_ID=$AWS_ACCESS_KEY_ID_TWO AWS_SECRET_ACCESS_KEY=$AWS_SECRET_ACCESS_KEY_TWO AWS_ENDPOINT_URL=$endpoint_url"
      fi
      # the error is only reported if every check fails: the caller reads the
      # PID from the output of a gateway that passed
      if [ "$proc_state" != "Z" ] && check_result=$(list_buckets_rest "$params" "" 2>&1); then
        return 0
      fi
    fi
  done

  if [ "$process_running" == "false" ]; then
    log 1 "versitygw failed to start or crashed: $check_result"
  elif [[ "$proc_state" == "Z" ]]; then
    log 1 "versitygw process running in zombie state"
  else
    log 1 "process running in state '$proc_state', but not communicating properly: $check_result"
  fi
  if [[ -n "$log_file" ]]; then
    log 1 "log data: '$(cat "$log_file")'"
  fi
  return 1
}

run_versity_app_posix() {
  if ! check_param_count_ge "access ID, secret key, versitygw app index, optional params" 3 $#; then
    return 1
  fi
  local access_id="$1" secret_key="$2" versitygw_app_index="$3" optional_params=("${@:4}")
  local -a base_command
  local response process_id

  base_command=("$VERSITY_EXE" --access="$access_id" --secret="$secret_key" --region="$AWS_REGION")
  if [ -n "$RUN_USERS" ]; then
    # shellcheck disable=SC2153
    IFS=' ' read -r -a iam_array <<< "$IAM_PARAMS"
  fi
  base_command+=("${iam_array[@]}")
  if [ "$BACKEND" == "s3ToPosix" ]; then
    if [ -n "$PORT_TWO" ]; then
      base_command+=(--port ":$PORT_TWO")
    else
      base_command+=(--port ":7071")
    fi
  else
    if [ -n "$CERT" ] && [ -n "$KEY" ]; then
      base_command+=(--cert "$CERT" --key "$KEY")
    fi
    if [ -n "$PORT" ]; then
      base_command+=(--port ":$PORT")
    fi
  fi
  if [ -n "$WEBSITE" ]; then
    base_command+=(--website "$WEBSITE")
  fi
  if [ -n "$WEBSITE_DOMAIN" ]; then
    base_command+=(--website-domain "$WEBSITE_DOMAIN")
  fi
  base_command+=("${optional_params[@]}")
  base_command+=(posix)
  if [ -n "$VERSIONING_DIR" ]; then
    base_command+=(--versioning-dir "$VERSIONING_DIR")
  fi
  base_command+=("$LOCAL_FOLDER")
  log 5 "base command: ${base_command[*]}"

  if ! start_versity_process "$versitygw_app_index" "${base_command[@]}"; then
    log 1 "error starting versity process"
    return 1
  fi
  return 0
}

run_versity_app_scoutfs() {
  if ! check_param_count "run_versity_app_scoutfs" "access ID, secret key, versityid app index" 3 $#; then
    return 1
  fi
  local access_id="$1" secret_key="$2" app_index="$3"
  local -a base_command
  local response process_id

  base_command=("$VERSITY_EXE" --access="$access_id" --secret="$secret_key" --region="$AWS_REGION"  --iam-dir="$USERS_FOLDER")
  if [ -n "$CERT" ] && [ -n "$KEY" ]; then
    base_command+=(--cert "$CERT" --key "$KEY")
  fi
  if [ -n "$PORT" ]; then
    base_command+=(--port ":$PORT")
  fi
  base_command+=(scoutfs "$LOCAL_FOLDER")

  if ! start_versity_process "$app_index" "${base_command[@]}"; then
    log 1 "error starting versity process: $response"
    return 1
  fi
  return 0
}

run_versity_app_s3() {
  if ! check_param_count "run_versity_app_s3" "server key ID, server access key, dest key ID, dest access key, app index" 5 $#; then
    return 1
  fi
  local server_key_id="$1" server_access_key="$2" dest_key_id="$3" dest_access_key="$4" app_index="$5"
  local -a base_command
  local endpoint_url

  base_command=("$VERSITY_EXE" --access="$server_key_id" --secret="$server_access_key" --region="$AWS_REGION")
  if [ -n "$CERT" ] && [ -n "$KEY" ]; then
    base_command+=(--cert "$CERT" --key "$KEY")
  fi
  if [ -n "$PORT" ]; then
    base_command+=(--port ":$PORT")
  fi
  if [ "$BACKEND" == "s3ToPosix" ]; then
    endpoint_url=$(get_app_two_endpoint_url)
  else
    endpoint_url="$S3_AWS_ENDPOINT_URL"
  fi
  base_command+=(s3 --access="$dest_key_id" --secret="$dest_access_key" --region="$AWS_REGION" --endpoint="$endpoint_url")

  if ! start_versity_process "$app_index" "${base_command[@]}"; then
    log 2 "error starting versity process"
    return 1
  fi
  return 0
}

run_versity_app() {
  local additional_params=("$@")
  local response process_id

  if [[ $BACKEND == 'posix' ]]; then
    if ! run_versity_app_posix "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" "1" "${additional_params[@]}"; then
      log 2 "error running POSIX versity app: $response"
      return 1
    fi
  elif [[ $BACKEND == 'scoutfs' ]]; then
    if ! run_versity_app_scoutfs "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" "1"; then
      log 2 "error running scoutfs versity app: $response"
      return 1
    fi
  elif [[ $BACKEND == 's3' ]] || [ "$BACKEND" == "s3ToPosix" ]; then
    # start in reverse order to check with ListBuckets for both
    if [ "$BACKEND" == 's3ToPosix' ]; then
      if ! run_versity_app_posix "$AWS_ACCESS_KEY_ID_TWO" "$AWS_SECRET_ACCESS_KEY_TWO" "2"; then
        log 2 "error running versitygw with posix backend in s3 config"
        return 1
      fi
    fi
    if ! run_versity_app_s3 "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" "$AWS_ACCESS_KEY_ID_TWO" "$AWS_SECRET_ACCESS_KEY_TWO" "1"; then
      log 2 "error running versitygw with s3 backend in s3 config"
      return 1
    fi
  else
    log 1 "unrecognized backend type $BACKEND"
    return 1
  fi
  printf '%s %s %s %s\n' "$VERSITYGW_PID_1" "$VERSITYGW_START_TIME_1" "$VERSITYGW_PID_2" "$VERSITYGW_START_TIME_2"
  if [[ $IAM_TYPE != "s3" ]]; then
    return 0
  fi
  if bucket_exists "$USERS_BUCKET" >/dev/null; then
    return 0
  fi
  if ! create_bucket "s3api" "$USERS_BUCKET"; then
    log 1 "error creating IAM bucket"
    teardown
    return 1
  fi
  return 0
}

# stop_versity_process stops a gateway and waits for it to exit, so that its
# ports are free for the next one. It polls, as the gateway usually isn't a child
# of this shell and can't be waited for. The gateway gets 15 seconds, more than
# the 10 it gives requests to finish, before it is killed. A process that started
# at another time only reuses the PID of a gateway that has exited, and gets no
# signal.
stop_versity_process() {
  if ! check_param_count "stop_versity_process" "versitygw PID, start time" 2 $#; then
    return 1
  fi
  local pid="$1" start_time="$2" signal check_num

  log 5 "stop process with ID: $pid"
  for signal in TERM KILL; do
    if ! is_process_running "$pid" "$start_time"; then
      return 0
    fi
    kill -s "$signal" "$pid" 2>/dev/null || true
    for ((check_num=1; check_num<=150; check_num++)); do
      if ! is_process_running "$pid" "$start_time"; then
        return 0
      fi
      sleep 0.1
    done
    log 3 "versitygw process $pid is still running after SIG$signal"
  done
  return 1
}

# is_process_running fails if the process has exited, or is a zombie. The start
# time tells it apart from a later process with the same PID.
is_process_running() {
  if ! check_param_count "is_process_running" "PID, start time" 2 $#; then
    return 1
  fi
  local pid="$1" start_time="$2" proc_state

  if [ -z "$start_time" ] || [ "$(get_process_start_time "$pid")" != "$start_time" ]; then
    return 1
  fi
  proc_state=$(ps -p "$pid" -o state= 2>/dev/null | tr -d ' ')
  [[ -n "$proc_state" && "$proc_state" != Z* ]]
}

# get_process_start_time prints when a process started, without spaces, or
# nothing if it doesn't exist. Linux keeps the start time in clock ticks since
# boot, which unlike the date ps prints doesn't move when the clock is set.
get_process_start_time() {
  if ! check_param_count "get_process_start_time" "PID" 1 $#; then
    return 1
  fi
  local proc_stat
  local -a fields

  if [ -r "/proc/$1/stat" ]; then
    proc_stat=$(cat "/proc/$1/stat" 2>/dev/null)
    # field 22, counted after the command name, which can contain spaces
    read -r -a fields <<< "${proc_stat##*) }"
    echo "${fields[19]}"
  else
    TZ=UTC LC_ALL=C ps -p "$1" -o lstart= 2>/dev/null | tr -d ' '
  fi
  return 0
}

check_versity_process_status() {
  local status_one="" status_two=""

  status_one="none"
  status_two="none"
  if [ "$RUN_VERSITYGW" == "true" ]; then
    if [[ -n "$VERSITYGW_PID_1" ]] && verify_process_started "1" "$VERSITYGW_PID_1" >/dev/null 2>&1; then
      status_one="running"
    else
      status_one="failed"
    fi
    if [ "$BACKEND" == "s3ToPosix" ]; then
      if [ -n "$VERSITYGW_PID_2" ] && verify_process_started "2" "$VERSITYGW_PID_2" >/dev/null 2>&1; then
        status_two="running"
      else
        status_two="failed"
      fi
    fi
  fi
  echo "$status_one $status_two"
  return 0
}
