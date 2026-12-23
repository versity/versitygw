#!/usr/bin/env bats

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

write_raw_transport_command_to_command_log() {
  if ! check_param_count_v2 "command file" 1 $#; then
    return 1
  fi
  local command_file="$1"
  local max_chars=1024 response file_size log_data

  if [ -n "$MAX_RAW_TRANSPORT_COMMAND_LOG_BYTES" ]; then
    max_chars="$MAX_RAW_TRANSPORT_COMMAND_LOG_BYTES"
  fi

  if ! response=$(get_file_size "$command_file" 2>&1); then
    log 2 "error getting file size: $response"
    return 1
  fi
  file_size="$response"

  if [ "$max_chars" -eq -1 ] || [ "$file_size" -lt "$max_chars" ]; then
    log_data=$(perl -pe 's/\x00/<NULL>/g' "$command_file" | perl -pe 's/\r/<CR>/g')
  else
    log_data=$(head -c "$max_chars" "$command_file" | perl -pe 's/\x00/<NULL>/g' | perl -pe 's/\r/<CR>/g')
    log_data+="<TRUNC>"
  fi

  while IFS=$' ' read -r -a line_words; do
    if [ "${#line_words[@]}" -eq 0 ]; then
      masked_words=""
    elif ! response=$(mask_arg_array "${line_words[@]}" 2>&1); then
      echo "error masking args: $response"
      return 1
    else
      masked_words="$response"
    fi
    # shellcheck disable=SC2154
    echo "$masked_words" >> "$COMMAND_LOG"
  done <<< "$log_data"
  return 0
}

get_ssl_host_and_port() {
  local ssl=false host port

  case "$AWS_ENDPOINT_URL" in
    https://*) ssl=true; port=443 ;;
    http://*) port=80 ;;
    *) log 2 "raw transport requires an http:// or https:// endpoint"; return 1 ;;
  esac
  host="${AWS_ENDPOINT_URL#*://}"
  host="${host%%[/?#]*}"
  if [[ ( "$host" != \[*\] ) && ( "$host" == *:* ) ]]; then
    port="${host##*:}"
    host="${host%:*}"
  fi
  if [ -z "$host" ] || ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    log 2 "invalid raw transport host or port (host: '$host', port: '$port')"
    return 1
  fi
  printf '%s %s %s\n' "$ssl" "$host" "$port"
  return 0
}

send_via_raw_transport_with_timeout() {
  if ! check_param_count_v2 "command file, timeout" 2 $#; then
    return 1
  fi
  local command_file="$1" timeout="$2"
  local -a transport
  local response ssl host port

  if ! response=$(get_ssl_host_and_port 2>&1); then
    log 2 "error getting SSL, host, and port: $response"
    return 1
  fi
  read -r ssl host port <<< "$response"

  log 5 "connecting to $host:$port"
  if [ -n "$COMMAND_LOG" ]; then
    if ! response=$(write_raw_transport_command_to_command_log "$command_file" 2>&1); then
      log 2 "error writing raw transport command to command log: $response"
      return 1
    fi
  fi
  if ! record_raw_transport_command "$command_file"; then
    log 3 "error recording raw transport command"
  fi
  if [ "$ssl" == "true" ]; then
    transport=(timeout "$timeout" openssl s_client -connect "$host:$port" -ign_eof)
  else
    host="${host#\[}"
    host="${host%\]}"
    transport=(timeout "$timeout" nc -w 5 "$host" "$port")
  fi
  if ! response=$("${transport[@]}" < "$command_file" 2>&1); then
    log 2 "error sending raw transport command: $response"
    return 1
  fi
  log 5 "response: $response"

  echo "$response"
  return 0
}

send_via_raw_transport() {
  if ! check_param_count_v2 "command file" 1 $#; then
    return 1
  fi
  local command_file="$1"

  if ! send_via_raw_transport_with_timeout "$command_file" 0; then
    log 2 "error sending command via raw transport"
    return 1
  fi
  return 0
}

check_http_response_code() {
  if ! check_param_count_v2 "raw data, expected code" 2 $#; then
    return 1
  fi
  local raw_data="$1" expected_code="$2"
  local response_code

  response_code="$(echo "$raw_data" | grep "HTTP/" | awk '{print $2}')"
  if [ "$response_code" != "$expected_code" ]; then
    log 2 "expected '$expected_code', actual '$response_code' (error response:  '$http_response')"
    return 1
  fi
  return 0
}

send_via_raw_transport_and_check_code() {
  if ! check_param_count_v2 "command file, expected code" 2 $#; then
    return 1
  fi
  local command_file="$1" expected_code="$2"
  local response http_response

  if ! response=$(send_via_raw_transport "$command_file" 2>&1); then
    log 2 "error sending command via raw transport: $response"
    return 1
  fi
  http_response="$response"

  if ! check_http_response_code "$http_response" "$expected_code"; then
    log 2 "error checking http response code"
    return 1
  fi
  echo "$http_response"
  return 0
}

send_via_raw_transport_get_xml_data() {
  if ! check_param_count_v2 "command file, expected HTTP code" 2 $#; then
    return 1
  fi
  local command_file="$1" expected_http_code="$2"
  local response response_file xml_file

  if ! response=$(get_file_names 2 2>&1); then
    log 2 "error getting file names: $response"
    return 1
  fi
  read -r response_file xml_file <<< "$response"

  if ! response=$(send_via_raw_transport_and_check_code "$command_file" "$expected_http_code" 2>&1); then
    log 2 "error sending and checking code: $response"
    return 1
  fi
  echo -n "$response" > "$TEST_FILE_FOLDER/$response_file"
  if ! response=$(get_xml_data "$TEST_FILE_FOLDER/$response_file" "$TEST_FILE_FOLDER/$xml_file" 2>&1); then
    log 2 "error parsing XML data from result: $response"
    return 1
  fi
  printf '%s\n' "$TEST_FILE_FOLDER/$xml_file"
  return 0
}

send_via_raw_transport_check_code_error_contains() {
  if ! check_param_count_v2 "command file, expected code, error, message" 4 $#; then
    return 1
  fi
  local command_file="$1" expected_http_code="$2" expected_error="$3" message="$4"
  local response xml_file

  if ! response=$(send_via_raw_transport_get_xml_data "$command_file" "$expected_http_code" 2>&1); then
    log 2 "error sending openssl command and getting XML data: $response"
    return 1
  fi
  xml_file="$response"

  if ! check_xml_error_contains "$xml_file" "$expected_error" "$message"; then
    log 2 "error checking xml error, message"
    return 1
  fi
  return 0
}
