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

source ./tests/drivers/raw_transport.sh
source ./tests/drivers/xml.sh
source ./tests/report.sh

send_via_openssl_and_check_code() {
  if ! check_param_count_v2 "command file, expected code" 2 $#; then
    return 1
  fi
  local command_file="$1" expected_code="$2"
  send_via_raw_transport_and_check_code "$command_file" "$expected_code"
}

send_via_openssl_and_check_code_header() {
  if ! check_param_count_v2 "command file, expected code, header key, expected value" 4 $#; then
    return 1
  fi
  local response http_response header_line header_value

  if ! response=$(send_via_openssl_and_check_code "$1" "$2" 2>&1); then
    log 2 "error sending via openssl and checking code: $response"
    return 1
  fi
  http_response="$response"

  header_line="$(echo "$http_response" | grep "$3")"
  if [ "$header_line" == "" ]; then
    log 2 "header key '$3' not found in header data"
    return 1
  fi
  header_value="$(echo "$header_line" | awk '{print $2}' | tr -d '\r')"
  if [ "$header_value" != "$4" ]; then
    log 2 "expected header value of '$4', was '$header_value'"
    return 1
  fi
  return 0
}

send_via_openssl_get_xml_data() {
  if ! check_param_count_v2 "command file, expected HTTP code" 2 $#; then
    return 1
  fi
  local command_file="$1" expected_http_code="$2"
  send_via_raw_transport_get_xml_data "$command_file" "$expected_http_code"
}

send_via_openssl() {
  if ! check_param_count_v2 "command file" 1 $#; then
    return 1
  fi
  local command_file="$1"
  send_via_raw_transport "$command_file"
}

send_via_openssl_check_code_error() {
  if ! check_param_count_v2 "command file, expected code, error" 3 $#; then
    return 1
  fi
  local command_file="$1" expected_http_code="$2" expected_error="$3"
  local response xml_file

  if ! response=$(send_via_openssl_get_xml_data "$command_file" "$expected_http_code" 2>&1); then
    log 2 "error sending openssl command and getting XML data: $response"
    return 1
  fi
  xml_file="$response"

  if ! check_xml_error "$xml_file" "$expected_error"; then
    log 2 "error checking XML error code"
    return 1
  fi
  return 0
}

send_via_openssl_check_code_error_contains() {
  if ! check_param_count_v2 "command file, expected code, error, message" 4 $#; then
    return 1
  fi
  local command_file="$1" expected_http_code="$2" expected_error="$3" message="$4"
  send_via_raw_transport_check_code_error_contains "$command_file" "$expected_http_code" "$expected_error" "$message"
}

send_via_openssl_with_timeout() {
  if ! check_param_count_v2 "command file" 1 $#; then
    return 1
  fi
  local command_file="$1"
  send_via_raw_transport_with_timeout "$command_file" 60
}

send_openssl_go_command_expect_error() {
  if ! check_param_count_ge "expected HTTP code, expected error code, expected message, params" 4 $#; then
    return 1
  fi
  if ! result=$(go run "./tests/rest_scripts/generateCommand.go" "-awsAccessKeyId" "$AWS_ACCESS_KEY_ID" "-awsSecretAccessKey" \
      "$AWS_SECRET_ACCESS_KEY" "-url" "$AWS_ENDPOINT_URL" "-awsRegion" "$AWS_REGION" "-client" "openssl" "-filePath" "$TEST_FILE_FOLDER/openssl_command.txt" "${@:4}" 2>&1); then
    log 2 "error sending go command and checking error: $result"
    return 1
  fi
  if ! send_via_openssl_check_code_error_contains "$TEST_FILE_FOLDER/openssl_command.txt" "$1" "$2" "$3"; then
    log 2 "error sending via openssl"
    return 1
  fi
  return 0
}

send_openssl_go_command_expect_error_code() {
  if ! check_param_count_ge "expected HTTP code, expected error code, params" 3 $#; then
    return 1
  fi
  local http_code="$1" error_code="$2" params=("${@:3}")
  local result file_name

  if ! result=$(get_file_name 2>&1); then
    log 2 "error getting file name: $result"
    return 1
  fi
  file_name="$result"

  if ! result=$(go run "./tests/rest_scripts/generateCommand.go" "-awsAccessKeyId" "$AWS_ACCESS_KEY_ID" "-awsSecretAccessKey" \
      "$AWS_SECRET_ACCESS_KEY" "-url" "$AWS_ENDPOINT_URL" "-awsRegion" "$AWS_REGION" "-client" "openssl" "-filePath" "$TEST_FILE_FOLDER/$file_name" "${params[@]}" 2>&1); then
    log 2 "error sending go command and checking error: $result"
    return 1
  fi
  if ! send_via_openssl_check_code_error "$TEST_FILE_FOLDER/$file_name" "$http_code" "$error_code"; then
    log 2 "error sending via openssl"
    return 1
  fi
  return 0
}

send_openssl_go_command() {
  if ! check_param_count_ge "expected HTTP code, params" 2 $#; then
    return 1
  fi
  local response openssl_file

  if ! response=$(get_file_name 2>&1); then
    log 2 "error getting response file name: $response"
    return 1
  fi
  openssl_file="$response"

  if ! response=$(go run "./tests/rest_scripts/generateCommand.go" "-awsAccessKeyId" "$AWS_ACCESS_KEY_ID" "-awsSecretAccessKey" "$AWS_SECRET_ACCESS_KEY" "-awsRegion" "$AWS_REGION" "-url" "$AWS_ENDPOINT_URL" "-client" "openssl" "-filePath" "$TEST_FILE_FOLDER/$openssl_file" "${@:2}" 2>&1); then
    log 2 "error sending go command and checking error: $response"
    return 1
  fi
  if ! response=$(send_via_openssl_and_check_code "$TEST_FILE_FOLDER/$openssl_file" "$1" 2>&1); then
    log 2 "error sending via openssl and checking code: $response"
    return 1
  fi
  return 0
}

send_openssl_go_command_check_header() {
  if ! check_param_count_ge "expected HTTP code, header key, value, params" 4 $#; then
    return 1
  fi
  local response openssl_file

  if ! response=$(get_file_name 2>&1); then
    log 2 "error getting response file name: $response"
    return 1
  fi
  openssl_file="$response"

  if ! result=$(go run "./tests/rest_scripts/generateCommand.go" "-awsAccessKeyId" "$AWS_ACCESS_KEY_ID" "-awsSecretAccessKey" "$AWS_SECRET_ACCESS_KEY" \
      "-awsRegion" "$AWS_REGION" "-url" "$AWS_ENDPOINT_URL" "-client" "openssl" "-filePath" "$TEST_FILE_FOLDER/$openssl_file" "${@:4}" 2>&1); then
    log 2 "error sending go command and checking error: $result"
    return 1
  fi
  if ! send_via_openssl_and_check_code_header "$TEST_FILE_FOLDER/$openssl_file" "$1" "$2" "$3"; then
    log 2 "error sending command, checking code and header value"
    return 1
  fi
  return 0
}
