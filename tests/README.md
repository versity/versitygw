# Command-Line Tests

## Table of Contents

[Instructions - Running Locally](#instructions---running-locally)<br>
[* Posix Backend](#posix-backend)<br>
[* Static Bucket Mode](#static-bucket-mode)<br>
[* S3 Backend](#s3-backend)<br>
[* Direct Mode](#direct-mode)<br>
[Instructions - Running With Docker](#instructions---running-with-docker)<br>
[Instructions - Running With Docker-Compose](#instructions---running-with-docker-compose)<br>
[Environment Parameters](#environment-parameters)<br>
[* Secret](#secret)<br>
[* Non-Secret](#non-secret)<br>
[REST Scripts](#rest-scripts)<br>

## Instructions - Running Locally

### Posix Backend

> **Note**:  many of the required libraries, and a good rundown of the installation procedure, can be found in the `Dockerfile_test_bats` dockerfile in the root folder, as well as `system.yml` in the `.github/workflows` folder.

#### Automatic

Run `tests/install_test.sh` to automatically run steps 1 through 5 below.  Then proceed with manual setup.

#### Manual

1. Build the `versitygw` binary.
2. Install the command-line interface(s) you want to test if unavailable on your machine.  
   * **aws cli**: Instructions are [here](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html).
   * **s3cmd**:  Instructions are [here](https://github.com/s3tools/s3cmd/blob/master/INSTALL.md).
   * **mc**:  Instructions are [here](https://min.io/docs/minio/linux/reference/minio-mc.html).
3. Install **BATS**.  Instructions are [here](https://bats-core.readthedocs.io/en/stable/installation.html).
4. Install **bats-support** and **bats-assert**.  This can be done by saving the root folder of each repo (https://github.com/bats-core/bats-support and https://github.com/ztombol/bats-assert) in the `tests` folder.
5. If running on Mac OS, install **jq** with the command `brew install jq`.
6. Create a `.secrets` file in the `tests` folder, and add the `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, and `AWS_PROFILE` values to the file.
7. Create a local AWS profile for connection to S3, and add the `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_REGION` values for your account to the profile.  Example:
```
    export AWS_PROFILE=versity-test
    export AWS_ACCESS_KEY_ID=<your account ID>
    export AWS_SECRET_ACCESS_KEY=<your account key>
    export AWS_REGION=<your account region>
    aws configure set aws_access_key_id $AWS_ACCESS_KEY_ID --profile $AWS_PROFILE
    aws configure set aws_secret_access_key $AWS_SECRET_ACCESS_KEY --profile $AWS_PROFILE
    aws configure set aws_region $AWS_REGION --profile $AWS_PROFILE
```
8. Create an environment file (`.env`) similar to the ones in this folder, setting the `AWS_PROFILE` parameter to the name of the profile you created.
9. If using SSL, create a local private key and certificate, such as with the commands below.  Afterwards, set the `KEY` and `CERT` fields in the `.env` file to these, respectively.
```
    openssl genpkey -algorithm RSA -out versitygw.pem -pkeyopt rsa_keygen_bits:2048
    openssl req -new -x509 -key versitygw.pem -out cert.pem -days 365
```
10. The program uses two environment values for the bucket names (or prefixes):  `BUCKET_ONE_NAME` and `BUCKET_TWO_NAME`.  Originally, and for static and some older tests, these are the full bucket names.  In later, non-static tests, these are prefixes, and bucket suffixes are auto-generated.  Set `BUCKET_ONE_NAME` and `BUCKET_TWO_NAME` to the desired names of your buckets, for older and static bucket tests, or prefixes, for newer and non-static bucket tests.  If you want static buckets, i.e. you don't want them to be re-created each test, set `RECREATE_BUCKETS` to `false`.
11. In the root repo folder, run single test group with `VERSITYGW_TEST_ENV=<env file> tests/run.sh <options>`.  To print options, run `tests/run.sh -h`.  To run all tests, technically, the user can run `VERSITYGW_TEST_ENV=<env file> tests/run_all.sh`, but this is not recommended due to long running time.  Instead, see the docker section below to run tests in parallel.
12. BATS tests can also be run directly with the format `VERSIYTGW_TEST_ENV=<env file> tests/<test file name>`, or for single tests, `VERSIYTGW_TEST_ENV=<env file> tests/<file name> -f <test name>`.  Example:  `VERSITYGW_TEST_ENV=tests/.env tests/test_rest_bucket.sh -f "REST - HeadBucket"`.

#### Tags

The bats tests have tag headers to allow the test user to easily find tests that check against a certain client, feature, header value, query, etc.  More info can be found in `README.md` in `tests/tags/README.md`.

### Static Bucket Mode

The `fast_teardown` helper in `tests/setup_common.sh` is available for disposable, locally managed POSIX data after the gateway is stopped. It deletes all contents (including hidden entries) of `LOCAL_FOLDER`, and of `VERSIONING_DIR` and `USERS_FOLDER` when configured, while preserving those directories. It rejects protected paths, symlink roots, overlapping directories, and tracked gateway processes that are still running. Use only dedicated test directories; this bypasses S3 deletion semantics and removes bucket/user state. It is not enabled or called by the normal teardown flow.

To preserve buckets while running tests, set `RECREATE_BUCKETS` to `false`.  Two utility functions are included, if needed, to create, and delete buckets for this:  `tests/setup_static.sh` and `tests/remove_static.sh`.  Note that this creates a bucket with object lock enabled, and some tests may fail if the bucket being tested doesn't have object lock enabled.

### S3 Backend

The S3 backend mode allows versitygw to connect to another S3 endpoint.  For example, this can connect to S3 itself in a proxy configuration, or can connect to another versitygw instance with a posix backend.  This can be done for applications such as local authorization, distributed deployments, testing, etc.

To set up S3 as a proxy:
1. Create a new AWS profile with ID and key values set to dummy 20-char allcaps and 40-char alphabetical values respectively.
2. In the `.secrets` file being used, create the fields `AWS_ACCESS_KEY_ID_TWO` and `AWS_SECRET_ACCESS_KEY_TWO`.  Set these values to the actual AWS ID and key.  
3. Set the values for `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` the same dummy values set in the AWS profile, and set `AWS_PROFILE` to the profile you just created.
4. Create a new AWS profile with these dummy values.  In the `.env` file being used, set the `AWS_PROFILE` parameter to the name of this new profile, and the ID and key fields to the dummy values.  
5. Set `BACKEND` to `s3`.  Also, change the `MC_ALIAS` value if testing **mc** in this configuration.

### Direct Mode

To communicate directly with s3, in order to compare the gateway results to direct results:
1.  Create an AWS profile with the direct connection info.  Set `AWS_PROFILE` to this.
2.  Set `RUN_VERSITYGW` to **false**.
3.  Set `AWS_ENDPOINT_URL` to the typical endpoint location (usually `https://s3.amazonaws.com`).
4.  If testing **s3cmd**, create a new `s3cfg.local` file with `host_base` and `host_bucket` set to `s3.amazonaws.com`.
5.  If testing **mc**, change the `MC_ALIAS` value to a new value such as `versity-direct`.

## Instructions - Running With Docker

1.  Copy `.secrets.default` to `.secrets` in the `tests` folder and change the parameters and add the additional s3 fields explained in the **S3 Backend** section above if running with the s3 backend.
2.  By default, the dockerfile uses the **arm** architecture (usually modern Mac).  If using **amd** (usually earlier Mac or Linux), you can either replace the corresponding `ARG` values directly, or with `arg="<param>=<amd library or folder>"`  Also, you can determine which is used by your OS with `uname -a`.
3.  Build and run the `Dockerfile_test_bats` file.  Change the `SECRETS_FILE` and `CONFIG_FILE` parameters to point to your secrets and config file, respectively, if not using the defaults.  Example:  `docker build -t <tag> --build-arg="SECRETS_FILE=<file>" --build-arg="CONFIG_FILE=<file>" -f tests/Dockerfile_test_bats .`.  Also, default docker parameters, such as `TARGETARCH`, at the top of the Dockerfile can be changed by the user if needed.
4.  To run the entire suite, run `docker run -it <image name>`.  This is not recommended due to the sheer amount of tests.  To run an individual suite, pass in the name of the suite as defined in `tests/run.sh` (e.g. REST bucket tests -> `docker run -it <image tag or ID> rest-bucket`).  Also, multiple specific suites can be run, if separated by comma.  
5.  To list all suites available, the `-h` tag can be passed.  Example:  `docker run -t <image tag or ID> -h`.
6.  By default, the config is placed in the `/home/tester/config` folder inside the container.  Logs are printed to `/home/tester/log`.  To overwrite and easily be able to change the config, the `.env` and `.secrets` files can be placed in a mounted host folder. To view the logs on the host and keep them persistent, a mounted folder can also be used here.  Example:  `docker run -v $PWD/runtime/config:/home/tester/config -v $PWD/runtime/log:/home/tester/log -t bats_test s3`
6.  To use tag functionality, the `--tags` parameter can be passed to the container.
7.  To troubleshoot the Docker container, use `docker run -it --entrypoint /bin/bash <image tag or ID>` to use the shell and examine the container.

### In Parallel

The script `run_parallel.sh` is provided to allow users to more quickly run tests in parallel on the local machine. To use this script, first build and tag a Docker image with the desired configuration. Run the script with options first, followed by the image tag and the desired tests (find with `./tests/run.sh -l`) separated by comma. Set the suite log directory with `--log-folder <path>` (default `$PWD/runtime/log`). Set the maximum number of concurrent suites with `--max-parallel-jobs <count>` (default 4); the count must be a positive integer.

To also append runner status messages to a file, add `--log-file <path>`, for example: `./tests/run_parallel.sh --log-folder runtime/log --max-parallel-jobs 4 --log-file parallel.log bats_test s3`. Relative paths are resolved under `--log-folder` (this example writes `runtime/log/parallel.log`); absolute paths are used unchanged. The log folder is created automatically, but any additional parent directories in the report path must already exist. Per-suite Docker output continues to be written separately in the specified log folder.

Use `./tests/run_parallel.sh -l` (or `--list`) to list available suites without running Docker.

The manually triggered `Parallel Runner Smoke Test` workflow (`.github/workflows/run-parallel.yml`) checks the runner with real Docker containers and small passing/failing BATS fixtures. It verifies exit codes, config/log mounts, and text/HTML reports without running versitygw or contacting S3. Reports are uploaded as an Actions artifact even when a smoke step fails.

Use `--config-folder <path>` to select the host directory containing the test `.env` file (default `$PWD/runtime/config`). It is mounted at `/home/tester/config` inside each container. For example: `./tests/run_parallel.sh --config-folder "$PWD/runtime/aws-config" bats_test s3`.

Host config and log directories are created if missing and normalized to absolute physical paths before Docker runs. The `HOST_LOG_FOLDER` passed into each container uses this absolute log directory so reported host log locations are unambiguous.

Use `--build-mode <mode>` to choose image preparation: `rebuild` always builds before testing, `build-if-missing` builds only if the image tag is absent, and `use-tag` requires an existing image without building (the default).

Use `all` as the suite argument to run every suite returned by `./tests/run.sh -l`, with a separate container per suite and the configured parallel job limit: `./tests/run_parallel.sh --log-folder runtime/log --max-parallel-jobs 4 --build-mode rebuild bats_test all`. `all` must be used alone, not in a list such as `s3,all`. Suite discovery uses the host checkout, so rebuild the image to ensure it contains the same suites. Discovery failure or an empty suite list stops execution before Docker is invoked.

Add `--html-report index.html` to write an HTML report of runner status messages, durations, and links to every suite's Docker log. As with `--log-file`, relative paths are resolved under `--log-folder` and absolute paths are used unchanged, regardless of option order. An existing HTML report is rejected. For example: `./tests/run_parallel.sh --log-folder runtime/log --max-parallel-jobs 4 --html-report index.html bats_test s3`. This option can be combined with `--log-file` using a different file. Links are relative to the report; keep the report and suite logs together when moving or sharing them. Docker log contents remain plain text.

To also append runner status messages to a file, add `--log-file <path>`, for example: `./tests/run_parallel.sh --log-folder runtime/log --max-parallel-jobs 4 --log-file parallel.log bats_test s3`. Relative paths are resolved under `--log-folder` (this example writes `runtime/log/parallel.log`); absolute paths are used unchanged. The log folder is created automatically, but any additional parent directories in the report path must already exist. Per-suite Docker output continues to be written separately in the specified log folder.

Use `./tests/run_parallel.sh -l` (or `--list`) to list available suites without running Docker.

The manually triggered `Parallel Runner Smoke Test` workflow (`.github/workflows/run-parallel.yml`) checks the runner with real Docker containers and small passing/failing BATS fixtures. It verifies exit codes, config/log mounts, and text/HTML reports without running versitygw or contacting S3. Reports are uploaded as an Actions artifact even when a smoke step fails.

Use `--config-folder <path>` to select the host directory containing the test `.env` file (default `$PWD/runtime/config`). It is mounted at `/home/tester/config` inside each container. For example: `./tests/run_parallel.sh --config-folder "$PWD/runtime/aws-config" bats_test s3`.

Use `--build-mode <mode>` to choose image preparation: `rebuild` always builds before testing, `build-if-missing` builds only if the image tag is absent, and `use-tag` requires an existing image without building (the default).

Use `all` as the suite argument to run every suite returned by `./tests/run.sh -l`, with a separate container per suite and the configured parallel job limit: `./tests/run_parallel.sh --log-folder runtime/log --max-parallel-jobs 4 --build-mode rebuild bats_test all`. `all` must be used alone, not in a list such as `s3,all`. Suite discovery uses the host checkout, so rebuild the image to ensure it contains the same suites. Discovery failure or an empty suite list stops execution before Docker is invoked.

Add `--html-report index.html` to write an HTML report of runner status messages, durations, and links to every suite's Docker log. As with `--log-file`, relative paths are resolved under `--log-folder` and absolute paths are used unchanged, regardless of option order. An existing HTML report is rejected. For example: `./tests/run_parallel.sh --log-folder runtime/log --max-parallel-jobs 4 --html-report index.html bats_test s3`. This option can be combined with `--log-file` using a different file. Links are relative to the report; keep the report and suite logs together when moving or sharing them. Docker log contents remain plain text.

## Instructions - Running with docker-compose

A file named `docker-compose-bats.yml` is provided in the root folder.  A few configurations are provided, and you can also create your own provided you have a secrets and config file:
* insecure (without certificates), with creation/removal of buckets
* secure, posix backend, with static buckets
* secure, posix backend, with creation/removal of buckets
* secure, s3 backend, with creation/removal of buckets
* direct mode

To use each of these, creating a separate `.env` file for each is suggested.  How to do so is explained below.

To run in insecure mode, comment out the `CERT` and `KEY` parameters in the `.env` file, and change the prefix for the `AWS_ENDPOINT_URL` parameter to `http://`.  Also, set `S3CMD_CONFIG` to point to a copy of the default s3cmd config file that has `use_https` set to false.  Finally, change `MC_ALIAS` to something new to avoid overwriting the secure `MC_ALIAS` values.

To use static buckets set the `RECREATE_BUCKETS` value to `false`.

For the s3 backend, see the **S3 Backend** instructions above.

If using AMD rather than ARM architecture, add the corresponding **args** values matching those in the Dockerfile for **amd** libraries.

A single instance can be run with `docker-compose -f docker-compose-bats.yml up <service name>`

## Environment Parameters

### Secret

**AWS_PROFILE**, **AWS_ENDPOINT_URL**, **AWS_REGION**, **AWS_ACCESS_KEY_ID**, **AWS_SECRET_ACCESS_KEY**:  identical to the same parameters in **s3**.

**AWS_CANONICAL_ID**:  for direct mode, the canonical ID for the main user (owner)

**ACL_AWS_CANONICAL_ID**:  for direct mode, the canonical ID for the user to test ACL changes and access by non-owners

**ACL_AWS_ACCESS_KEY_ID**, **ACL_AWS_SECRET_ACCESS_KEY**:  for direct mode, the ID and key for the S3 user in the **ACL_AWS_CANONICAL_ID** account.

**ACL_AWS_ACCESS_KEY_ID_TWO**, **ACL_AWS_SECRET_ACCESS_KEY_TWO**:  if running a second versitygw application, the user ID and secret key for this application.

**USER_ID_{role}_{id}**, **USERNAME_{role}_{id}**, **PASSWORD_{role}_{id}**:  for setup_user_v2 non-autocreated users, the format for the user.
* example:  USER_ID_USER_1={name}:  user ID corresponding to the first user with **user** permissions in the test.

### Non-Secret

**VERSITY_EXE**:  location of the versity executable relative to test folder.

**RUN_VERSITYGW**:  whether to run the versitygw executable, should be set to **false** when running tests directly against **s3**, or testing against another S3-compatible endpoint.

**PORT**:  port to run the versity app on, if not specified, defaults to **7070**.

**PORT_TWO**:  port to run the second versity app on, if running two versity applications simultaneously.  If not specified, defaults to **7071**.

**BACKEND**:  the storage backend type for the gateway, e.g. **posix** or **s3**.

**LOCAL_FOLDER**:  if running with a **posix** backend, the backend storage folder.

**BUCKET_ONE_NAME**, **BUCKET_TWO_NAME**:  test bucket names.  In newer tests and when `RECREATE_BUCKETS` is set to **true**, these are prefixes and the suffixes are autogenerated.

**RECREATE_BUCKETS**:  whether to delete buckets between tests.  If set to false, the bucket will be restored to an original state for the purpose of ensuring consistent tests, but not deleted.

**CERT**, **KEY**:  certificate and key locations if using SSL.

**S3CMD_CONFIG**:  location of **s3cmd** config file if running **s3cmd** tests.

**SECRETS_FILE**:  file where sensitive values, such as **AWS_SECRET_ACCESS_KEY**, should be stored.

**MC_ALIAS**:  Minio MC alias if running MC tests.

**LOG_LEVEL**:  level for test logger (1 - only critical, 2 - errors, 3 - warnings, 4 - info, 5 - debug info, 6 - tracing)

**GOCOVERDIR**:  folder to put golang coverage info in, if checking coverage info.

**USERS_FOLDER**:  folder to use if storing IAM data in a folder.

**USERS_BUCKET**:  bucket to use if storing IAM data in an S3 bucket

**IAM_TYPE**:  how to store IAM data (**s3** or **folder**).

**TEST_LOG_FILE**:  log file location for these bats tests.

**TEST_LOG_FOLDER_GUEST_MOUNT_FOLDER**: container-side log mount directory used to translate failed-test log locations when `HOST_LOG_FOLDER` is set. Defaults to `/home/tester/log`. Translation requires `TEST_LOG_FILE` to begin with this directory followed by `/`; unmatched paths are reported unchanged with a warning.

**DIRECT**:  if **true**, bypass versitygw and run directly against s3, for comparison and validity-checking purposes.  This parameter disables the `AWS_ENDPOINT_URL` parameter.

**DIRECT_DISPLAY_NAME**:  AWS ACL main user display name if **DIRECT** is set to **true**.

**DIRECT_AWS_USER_ID**:  AWS policy 12-digit user ID if **DIRECT** is set to **true**.

**USERNAME_ONE**, **PASSWORD_ONE**, **USERNAME_TWO**, **PASSWORD_TWO**:  setup_user (v1), credentials for users created and tested for non-root user **versitygw** operations (non-setup_user_v2).

**TEST_FILE_FOLDER**:  where to put temporary test files.

**REMOVE_TEST_FILE_FOLDER**:  whether to delete the test file folder between tests, should be set to **true** unless checking the files after a single test, or not yet sure that the test folder is in a safe location to avoid deleting other files.

**VERSIONING_DIR**:  where to put gateway file versioning info.

**TIME_LOG**:  optional log to show duration of individual tests

Run `python3 ./tests/calculate_test_times.py <time-log-file>` to print a TSV report with `scope`, `test_id`, and `duration_seconds` columns. The `run` row measures earliest test start to latest test end; `test` rows contain individual durations, not a share of the run total. The input is unchanged. Errors go to stderr with exit status 1 and no partial report; missing arguments return 2. Use `--help` for usage.

For TSV timing events emitted by `tests/drivers/time.sh`, run `bash ./tests/calculate_test_times.sh <time-log-file>` to print `test_id` and `duration_seconds` columns. The script pairs test-level `start` and `end` events by test ID, ignores other levels and legacy summary lines, and leaves the input unchanged. Missing/duplicate events, invalid timestamps, or negative durations return an error instead of printing partial results. Use logs from one run with unique test IDs; durations are shown in seconds to six decimal places.

**DIRECT_S3_ROOT_ACCOUNT_NAME**:  for direct mode, S3 username for user with root permissions

**DELETE_BUCKETS_AFTER_TEST**:  whether or not to delete buckets after individual tests, useful for debugging if the post-test bucket state needs to be checked

**AUTOGENERATE_USERS**:  setup_user_v2, whether or not to autocreate users for tests.  If set to **false**, users must be pre-created (see `Secret` section above).

**USER_AUTOGENERATION_PREFIX**:  setup_user_v2, if **AUTOGENERATE_USERS** is set to **true**, the prefix for the autocreated username. 

**CREATE_STATIC_USERS_IF_NONEXISTENT**:  setup_user_v2, if **AUTOGENERATE_USERS** is set to **false**, generate non-existing users if they don't exist, but don't delete them, as with user autogeneration

**DIRECT_POST_COMMAND_DELAY**:  in v1 direct mode, time to wait before sending new commands to try to prevent propagation delay issues

**SKIP_ACL_TESTING**:  avoid ACL tests for systems which do not use ACLs

**MAX_FILE_DOWNLOAD_CHUNK_SIZE**:  when set, will divide the download of large files with GetObject into chunks of the given size.  Useful for direct testing with slower connections.

**SKIP_USERS_TESTS**:  skip versitygw-specific users tests, set to **false** to test against other S3 gateways

**MAX_OPENSSL_COMMAND_LOG_BYTES**:  number of OpenSSL command bytes to display in command log, can prevent the display of too many chars in the case of large payload commands, -1 means display whole command

**COVERAGE_LOG**:  if set, where to write test or test suite coverage data

**PYTHON_ENV_FOLDER**:  where to place or use the python environment to calculate certain AWS checksums.  The default is `env` in the `TEST_FILE_FOLDER`.

**TEMPLATE_MATRIX_FILE**:  YAML file location used to retrieve the templates for expected responses, in some cases

**SKIP_POLICY**:  set to **true** to skip tests involving policies

**SKIP_BUCKET_OWNERSHIP_CONTROLS**:  set to **true** to avoid bucket ownership operations.  This is needed to properly set up and clean the buckets if these operations are not supported by the server.

**BYPASS_ENV_FILE**:  skip loading `.env` file on startup, default is **false**

**DIRECT_CLOUDFRONT_TAG**:  if communicating directly with S3, name of tag used for HTTPS cloudfront distributions for bucket websites

**GO_COMMAND_GENERATOR_EXECUTABLE**:  location to set executable for go REST command generation.  If not used, program will run `go run ...` each time rather than compiling.  However, if using, user must ensure that executable is removed and recompiled on go code updates.

**QUICK_COMPARE_SIZE**:  for some comparisons between local and endpoint files to verify correct transfer, use checksum rather than full download to compare if file or part is above this size.  If not used, then just download and compare.

**WEBSITE**:  website port, if using versitygw website functionality

**WEBSITE_ENDPOINT**:  website endpoint, if using versitygw website functionality

**LOG_ON_SUCCESS**:  set to `false` to delete log on test success

**LOG_TO_STDOUT**:  set to `false` to avoid logging to stdout, e.g. to make Dockerfile output more clear

## REST Scripts

REST scripts are included for calls to S3's REST API in the `./tests/rest_scripts/` folder.  To call a script, the following parameters are needed:
* **AWS_ACCESS_KEY_ID**, **AWS_SECRET_ACCESS_KEY**, etc.
* **AWS_ENDPOINT_URL** (default:  `https://localhost:7070`)
* **OUTPUT_FILE**:  file where the command's response data is written
* Any other parameters specified at the top of the script file, such as payloads and variables.  Sometimes, defaults are included.

Upon success, the script will return a response code, and write the data to the **OUTPUT_FILE** location.

Example:  `AWS_ACCESS_KEY_ID={id} AWS_SECRET_ACCESS_KEY={key} AWS_ENDPOINT_URL=https://s3.amazonaws.com OUTPUT_FILE=./output_file.xml ./tests/rest_scripts/list_buckets.sh`
