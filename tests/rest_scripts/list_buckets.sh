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

source ./tests/rest_scripts/rest.sh

# shellcheck disable=SC2153
prefix="$PREFIX"
# shellcheck disable=SC2153
max_buckets="$MAX_BUCKETS"
# shellcheck disable=SC2153
continuation_token="$CONTINUATION_TOKEN"
# shellcheck disable=SC2153
max_time="$MAX_TIME"

current_date_time=$(date -u +"%Y%m%dT%H%M%SZ")

canonical_request_data=("GET" "/")
queries=""
if [ "$continuation_token" != "" ]; then
  queries=$(add_parameter "$queries" "continuation-token=$continuation_token")
fi
if [ "$max_buckets" != "" ]; then
  queries=$(add_parameter "$queries" "max-buckets=$max_buckets")
fi
if [ "$prefix" != "" ]; then
  queries=$(add_parameter "$queries" "prefix=$prefix")
fi
canonical_request_data+=("$queries")
canonical_request_data+=("host:$host" "x-amz-content-sha256:UNSIGNED-PAYLOAD" "x-amz-date:$current_date_time")
if ! build_canonical_request "${canonical_request_data[@]}"; then
  log_rest 2 "error building request"
  exit 1
fi

# shellcheck disable=SC2119
create_canonical_hash_sts_and_signature

curl_command+=(curl -ksS -w "\"%{http_code}\"")
if [ "$max_time" != "" ]; then
  curl_command+=(--max-time "$max_time")
fi
url="'$AWS_ENDPOINT_URL"
if [ "$queries" != "" ]; then
  url+="?$queries"
fi
url+="'"
curl_command+=("$url")
curl_command+=(-H "\"Authorization: AWS4-HMAC-SHA256 Credential=$aws_access_key_id/$year_month_day/$aws_region/s3/aws4_request,SignedHeaders=$param_list,Signature=$signature\"")
curl_command+=("${header_fields[@]}")
curl_command+=(-o "$OUTPUT_FILE")
# shellcheck disable=SC2154
eval "${curl_command[*]}" 2>&1
