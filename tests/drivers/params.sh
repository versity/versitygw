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

source ./tests/logger.sh

check_param_count() {
  if [ $# -ne 4 ]; then
    log 2 "'check_param_count' requires function name, params list, expected, actual"
    return 1
  fi
  if [ "$3" -ne "$4" ]; then
    log_with_stack_ref 2 "function $1 requires $2" 2
    return 1
  fi
  return 0
}

check_param_count_v2() {
  if [ $# -ne 3 ]; then
    log 2 "'check_param_count_v2' requires params list, expected, actual"
    return 1
  fi
  if [ "$2" -ne "$3" ]; then
    log_with_stack_ref 2 "function '${FUNCNAME[1]}' requires $1" 2
    return 1
  fi
  return 0
}

assert_param_count() {
  if [ $# -ne 3 ]; then
    log 2 "'assert_param_count' requires params list, expected, actual"
    return 1
  fi
  if [ "$2" -ne "$3" ]; then
    log_with_stack_ref 2 "function '${FUNCNAME[3]}' requires $1" 4
    return 1
  fi
  return 0
}

check_param_count_ge() {
  if [ $# -lt 3 ]; then
    log 2 "'check_param_count_ge' requires params list, expected minimum, actual"
    return 1
  fi
  if [ "$2" -gt "$3" ]; then
    log_with_stack_ref 2 "function '${FUNCNAME[1]}' requires $1" 2
    return 1
  fi
  return 0
}

check_param_count_le() {
  if [ $# -lt 3 ]; then
    log 2 "'check_param_count_le' requires params list, expected maximum, actual"
    return 1
  fi
  if [ "$2" -lt "$3" ]; then
    log_with_stack_ref 2 "function '${FUNCNAME[1]}' has maximum param count of $2 ($1)"
    return 1
  fi
  return 0
}

check_param_count_ge_le() {
  if [ $# -ne 4 ]; then
    log 2 "'check_param_count_ge_le' requires params list, expected minimum, expected maximum, actual"
    return 1
  fi
  if [ "$2" -gt "$4" ] || [ "$3" -lt "$4" ]; then
    log_with_stack_ref 2 "function '${FUNCNAME[1]}' requires $1" 2
    return 1
  fi
  return 0
}

check_param_count_zero() {
  if [ $# -ne 1 ]; then
    log 2 "'check_param_count_zero' requires param count"
    return 1
  fi
  local param_count="$1"

  if [ "$param_count" -ne 0 ]; then
    log_with_stack_ref 2 "function '${FUNCNAME[1]}' requires no parameters, but $param_count were passed"
    return 1
  fi
  return 0
}
