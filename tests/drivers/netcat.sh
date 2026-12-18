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

send_via_netcat() {
  if ! check_param_count_v2 "command file" 1 $#; then
    return 1
  fi
  local host response

  host="${AWS_ENDPOINT_URL#http*://}"
  if [[ "$host" =~ s3\..*amazonaws\.com ]]; then
    host+=":443"
  fi
  log 5 "connecting to $host"
  if [ -n "$COMMAND_LOG" ]; then
    if ! response=$(write_openssl_command_to_command_log "$1" 2>&1); then
      log 2 "error writing OpenSSL command to command log: $response"
      return 1
    fi
  fi
  if ! record_openssl_command "$1"; then
    log 3 "error recording openssl command"
  fi
  log 5 "sending openssl command file '$1'"
  if ! response=$(openssl s_client -connect "$host" -ign_eof < "$1" 2>&1); then
    log 2 "error sending openssl command: $response"
    return 1
  fi
  log 5 "response: $response"

  echo "$response"
  return 0
}
