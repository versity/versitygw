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

source ./tests/commands/command.sh
source ./tests/logger.sh
source ./tests/setup_unit.sh

# tags: unit
@test "check_for_and_or_build_go_executable" {
  export GO_COMMAND_GENERATOR_EXECUTABLE=
  run check_for_and_or_build_go_executable
  assert_failure 1

  export GO_COMMAND_GENERATOR_EXECUTABLE="/dev/null/dummy"
  run check_for_and_or_build_go_executable
  assert_failure 1
  assert_output -p "error building generateCommand executable"

  command_executable="$TEST_FILE_FOLDER/$(uuidgen)"
  export GO_COMMAND_GENERATOR_EXECUTABLE="$command_executable"
  run check_for_and_or_build_go_executable
  assert_success
  assert [ -f "$command_executable" ]

  run check_for_and_or_build_go_executable
  assert_success
}

# tags: unit
@test "run parallel - HTML footer retains the original report path" {
  local unset_param
  for unset_param in false true; do
    local report="$BATS_TEST_TMPDIR/report's file with unset $unset_param.html"
    local html_report_file_name="shouldnt exist with unset $unset_param.html"
    local contents

    run bash -c '
      docker() { return 0; }
      export -f docker
      source ./tests/run_parallel.sh --config-folder "$1/config" \
        --log-folder "$1" --html-report "$2" fake-image suite || exit 1
      # Verify the EXIT trap uses the captured path even if the html_report_file variable is unset.
      html_report_file="$1/$3"
      if [ "$4" == "true" ]; then
        unset html_report_file
      fi
    ' bash "$BATS_TEST_TMPDIR" "$report" "$html_report_file_name" "$unset_param"

    assert_success
    contents=$(<"$report")
    if [ "$unset_param" == "false" ]; then
      assert [ ! -e "$BATS_TEST_TMPDIR/$html_report_file_name" ]
    fi
    [[ "$contents" == *"</ul></body></html>" ]]
  done
}

@test "Run parallel test, print log on failure" {
  local fake_bin config_folder log_folder matching_logs

  fake_bin="$TEST_FILE_FOLDER/bin"
  config_folder="$BATS_TEST_TMPDIR/config"
  log_folder="$TEST_FILE_FOLDER/run_parallel_logs"
  mkdir -p "$fake_bin" "$config_folder" "$log_folder"

  cat > "$fake_bin/docker" <<'EOF'
#!/usr/bin/env bash

if [ "$1" == "image" ] && [ "$2" == "inspect" ]; then
  exit 0
fi
if [ "$1" == "run" ]; then
  printf '%s\n' "fake test failure"
  exit 7
fi
printf 'unexpected docker args: %s\n' "$*" >&2
exit 1
EOF
  chmod +x "$fake_bin/docker"

  PATH="$fake_bin:$PATH" run ./tests/run_parallel.sh --config-folder "$config_folder" --log-folder "$log_folder" --max-parallel-jobs 1 --build-mode use-tag "fake-image" "failing-suite"

  assert_failure
  assert_output -p "finished with status '7'"
  assert_output -p "log file:  $log_folder/failing-suite-"
  matching_logs=("$log_folder"/failing-suite-*.log)
  assert [ -f "${matching_logs[0]}" ]
}
