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

send_via_raw_transport() {
  if ! check_param_count_v2 "command file" 1 $#; then
    return 1
  fi
  local command_file="$1"
  local -a transport
  local host port response ssl=false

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
    log 2 "invalid raw transport host or port"
    return 1
  fi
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
    transport=(openssl s_client -connect "$host:$port" -ign_eof)
  else
    host="${host#\[}"
    host="${host%\]}"
    transport=(nc -w 5 "$host" "$port")
  fi
  if ! response=$("${transport[@]}" < "$command_file" 2>&1); then
    log 2 "error sending raw transport command: $response"
    return 1
  fi
  log 5 "response: $response"

  echo "$response"
  return 0
}

send_via_raw_transport_and_check_code() {
  if ! check_param_count_v2 "command file, expected code" 2 $#; then
    return 1
  fi
  local command_file="$1" expected_code="$2"
  local response http_response response_code

  if ! response=$(send_via_raw_transport "$command_file" 2>&1); then
    log 2 "error sending command via raw transport: $response"
    return 1
  fi
  http_response="$response"

  response_code="$(echo "$http_response" | grep "HTTP/" | awk '{print $2}')"
  if [ "$response_code" != "$expected_code" ]; then
    log 2 "expected '$expected_code', actual '$response_code' (error response:  '$http_response')"
    return 1
  fi
  echo "$http_response"
  return 0
}
