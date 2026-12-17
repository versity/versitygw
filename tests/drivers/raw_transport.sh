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

  local max_chars=1024 response file_size log_data

  if [ -n "$MAX_OPENSSL_COMMAND_LOG_BYTES" ]; then
    max_chars="$MAX_OPENSSL_COMMAND_LOG_BYTES"
  fi

  if ! response=$(get_file_size "$1" 2>&1); then
    log 2 "error getting file size: $response"
    return 1
  fi
  file_size="$response"

  if [ "$max_chars" -eq -1 ] || [ "$file_size" -lt "$max_chars" ]; then
    log_data=$(perl -pe 's/\x00/<NULL>/g' "$1" | perl -pe 's/\r/<CR>/g')
  else
    log_data=$(head -c "$max_chars" "$1" | perl -pe 's/\x00/<NULL>/g' | perl -pe 's/\r/<CR>/g')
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
