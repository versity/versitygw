#!/bin/bash

# parse options
USE_SIDECAR=false
RUN_DATA_INTEGRITY_ETAG_TESTS=true
for arg in "$@"; do
  case "$arg" in
    --sidecar) USE_SIDECAR=true ;;
	--skip-data-integrity-etag-tests) RUN_DATA_INTEGRITY_ETAG_TESTS=false ;;
  esac
done

# build sidecar flag for versitygw invocations
SIDECAR_FLAG=""
SIDECAR_TEST_FLAG=""
if $USE_SIDECAR; then
  rm -rf /tmp/sidecar
  mkdir /tmp/sidecar
  SIDECAR_FLAG="--sidecar /tmp/sidecar"
  SIDECAR_TEST_FLAG="--sidecar"
fi

# make temp dirs
rm -rf /tmp/gw
mkdir /tmp/gw
rm -rf /tmp/covdata
mkdir /tmp/covdata
rm -rf /tmp/https.covdata
mkdir /tmp/https.covdata
rm -rf /tmp/versioning.covdata
mkdir /tmp/versioning.covdata
rm -rf /tmp/versioning.https.covdata
mkdir /tmp/versioning.https.covdata
rm -rf /tmp/noacl.covdata
mkdir /tmp/noacl.covdata

rm -rf /tmp/versioningdir
mkdir /tmp/versioningdir

# setup tls certificate and key
ECHO "Generating TLS certificate and key in the cert.pem and key.pem files"

# ECDSA P-256 rather than RSA: the gateway signs every TLS handshake with
# this key, and an ECDSA signature costs a fraction of an RSA one.
openssl genpkey -algorithm EC -out key.pem -pkeyopt ec_paramgen_curve:P-256
openssl req -new -x509 -key key.pem -out cert.pem -days 365 -subj "/C=US/ST=California/L=San Francisco/O=Versity/OU=Software/CN=versity.com"

ECHO "Running the sdk test over http"
# run server in background not versioning-enabled
# port: 7070(default)
GOCOVERDIR=/tmp/covdata ./versitygw -a user -s pass --iam-dir /tmp/gw posix $SIDECAR_FLAG /tmp/gw &
GW_PID=$!

sleep 1

# check if gateway process is still running
if ! kill -0 $GW_PID; then
	echo "server no longer running"
	exit 1
fi

# run tests
# full flow tests
if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7070 full-flow --parallel $SIDECAR_TEST_FLAG; then
	echo "full flow tests failed"
	kill $GW_PID
	exit 1
fi
# posix tests
if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7070 posix $SIDECAR_TEST_FLAG; then
	echo "posix tests failed"
	kill $GW_PID
	exit 1
fi
# gateway iam tests
if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7070 gw-iam; then
	echo "gateway iam tests failed"
	kill $GW_PID
	exit 1
fi

kill $GW_PID

ECHO "Running the sdk test over https"

# run server in background with TLS certificate
# port: 7071(default)
# The gateway closes the connection after every response unless keep-alive
# is enabled, and over TLS each new connection costs a full handshake. The
# http stages keep the default, the https ones run with keep-alive.
GOCOVERDIR=/tmp/https.covdata ./versitygw --cert "$PWD/cert.pem" --key "$PWD/key.pem" --tls-min-version 1.3 --tls-groups secp256r1 --keep-alive -p :7071 -a user -s pass --iam-dir /tmp/gw posix $SIDECAR_FLAG /tmp/gw &
GW_HTTPS_PID=$!

sleep 1

# check if https gateway process is still running
if ! kill -0 $GW_HTTPS_PID; then
	echo "server no longer running"
	exit 1
fi

# run tests
# full flow tests
if ! ./versitygw test --allow-insecure -a user -s pass -e https://127.0.0.1:7071 full-flow --parallel $SIDECAR_TEST_FLAG; then
	echo "full flow tests failed"
	kill $GW_HTTPS_PID
	exit 1
fi
# posix tests
if ! ./versitygw test --allow-insecure -a user -s pass -e https://127.0.0.1:7071 posix $SIDECAR_TEST_FLAG; then
	echo "posix tests failed"
	kill $GW_HTTPS_PID
	exit 1
fi
# gateway iam tests
if ! ./versitygw test --allow-insecure -a user -s pass -e https://127.0.0.1:7071 gw-iam; then
	echo "gateway iam tests failed"
	kill $GW_HTTPS_PID
	exit 1
fi

kill $GW_HTTPS_PID

ECHO "Running the sdk test over http against the versioning-enabled gateway"
# run server in background versioning-enabled
# port: 7072
GOCOVERDIR=/tmp/versioning.covdata ./versitygw -p :7072 -a user -s pass --iam-dir /tmp/gw posix $SIDECAR_FLAG --versioning-dir /tmp/versioningdir /tmp/gw &
GW_VS_PID=$!

# wait a second for server to start up
sleep 1

# check if versioning-enabled gateway process is still running
if ! kill -0 $GW_VS_PID; then
	echo "versioning-enabled server no longer running"
	exit 1
fi

# run tests
# full flow tests
if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7072 full-flow -vs --parallel $SIDECAR_TEST_FLAG; then
	echo "versioning-enabled full-flow tests failed"
	kill $GW_VS_PID
	exit 1
fi
# posix tests
if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7072 posix -vs $SIDECAR_TEST_FLAG; then
	echo "versiongin-enabled posix tests failed"
	kill $GW_VS_PID
	exit 1
fi

# kill off server
kill $GW_VS_PID

ECHO "Running the sdk test over https against the versioning-enabled gateway"
# run server in background versioning-enabled
# port: 7073
GOCOVERDIR=/tmp/versioning.https.covdata ./versitygw --cert "$PWD/cert.pem" --key "$PWD/key.pem" --keep-alive -p :7073 -a user -s pass --iam-dir /tmp/gw posix $SIDECAR_FLAG --versioning-dir /tmp/versioningdir /tmp/gw &
GW_VS_HTTPS_PID=$!

# wait a second for server to start up
sleep 1

# check if versioning-enabled gateway process is still running
if ! kill -0 $GW_VS_HTTPS_PID; then
	echo "versioning-enabled server no longer running"
	exit 1
fi

# run tests
# full flow tests
if ! ./versitygw test --allow-insecure -a user -s pass -e https://127.0.0.1:7073 full-flow -vs --parallel $SIDECAR_TEST_FLAG; then
	echo "versioning-enabled full-flow tests failed"
	kill $GW_VS_HTTPS_PID
	exit 1
fi
# posix tests
if ! ./versitygw test --allow-insecure -a user -s pass -e https://127.0.0.1:7073 posix -vs $SIDECAR_TEST_FLAG; then
	echo "versiongin-enabled posix tests failed"
	kill $GW_VS_HTTPS_PID
	exit 1
fi

# kill off server
kill $GW_VS_HTTPS_PID

if $RUN_DATA_INTEGRITY_ETAG_TESTS; then
ECHO "Running data-integrity-etag integration tests"
# run server in background with data-integrity-etag enabled
# port: 7075
GOCOVERDIR=/tmp/covdata ./versitygw -p :7075 -a user -s pass --iam-dir /tmp/gw posix $SIDECAR_FLAG --data-integrity-etag /tmp/gw &
GW_DI_ETAG_PID=$!

# wait a second for server to start up
sleep 1

# check if data-integrity-etag gateway process is still running
if ! kill -0 $GW_DI_ETAG_PID; then
	echo "data-integrity-etag server no longer running"
	exit 1
fi

if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7075 data-integrity-etag; then
	echo "data-integrity-etag tests failed"
	kill $GW_DI_ETAG_PID
	exit 1
fi

kill $GW_DI_ETAG_PID
fi

ECHO "Running No ACL integration tests"
# run server in background versioning-enabled
# port: 7073
GOCOVERDIR=/tmp/noacl.covdata ./versitygw -p :7074 -a user -s pass -noacl --iam-dir /tmp/gw posix $SIDECAR_FLAG /tmp/gw &
GW_NO_ACL_PID=$!

# wait a second for server to start up
sleep 1

# check if noacl gateway process is still running
if ! kill -0 $GW_NO_ACL_PID; then
	echo "noacl server no longer running"
	exit 1
fi

if ! ./versitygw test --allow-insecure -a user -s pass -e http://127.0.0.1:7074 noacl; then
	echo "No ACL integration tests failed"
	kill $GW_NO_ACL_PID
	exit 1
fi

# kill off server
kill $GW_NO_ACL_PID

ECHO "Running list-buckets-scope accessible integration tests"
# port: 7076
GOCOVERDIR=/tmp/covdata ./versitygw -p :7076 -a user -s pass --list-buckets-scope accessible --iam-dir /tmp/gw posix $SIDECAR_FLAG /tmp/gw &
GW_LB_ACCESSIBLE_PID=$!

sleep 1

if ! kill -0 $GW_LB_ACCESSIBLE_PID; then
	echo "list-buckets-scope accessible server no longer running"
	exit 1
fi

if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7076 list-buckets-accessible; then
	echo "list-buckets-scope accessible integration tests failed"
	kill $GW_LB_ACCESSIBLE_PID
	exit 1
fi

kill $GW_LB_ACCESSIBLE_PID

ECHO "Running list-buckets-scope all integration tests"
# port: 7077
GOCOVERDIR=/tmp/covdata ./versitygw -p :7077 -a user -s pass --list-buckets-scope all --iam-dir /tmp/gw posix $SIDECAR_FLAG /tmp/gw &
GW_LB_ALL_PID=$!

sleep 1

if ! kill -0 $GW_LB_ALL_PID; then
	echo "list-buckets-scope all server no longer running"
	exit 1
fi

if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7077 list-buckets-all; then
	echo "list-buckets-scope all integration tests failed"
	kill $GW_LB_ALL_PID
	exit 1
fi

kill $GW_LB_ALL_PID

ECHO "Running the full flow tests with server side encryption"
# The gateway accepts customer keys only over TLS.
# port: 7079
openssl rand -base64 32 > /tmp/sse.keys
echo "test-kms-key $(openssl rand -base64 32)" > /tmp/sse-kms.keys
rm -rf /tmp/sse-versioningdir
mkdir /tmp/sse-versioningdir

GOCOVERDIR=/tmp/covdata ./versitygw --cert "$PWD/cert.pem" --key "$PWD/key.pem" -p :7079 -a user -s pass --iam-dir /tmp/gw posix $SIDECAR_FLAG --sse-keys /tmp/sse.keys --sse-kms-keys /tmp/sse-kms.keys --versioning-dir /tmp/sse-versioningdir /tmp/gw &
GW_SSE_PID=$!

sleep 1

if ! kill -0 $GW_SSE_PID; then
	echo "server side encryption server no longer running"
	exit 1
fi

if ! ./versitygw test --allow-insecure -a user -s pass -e https://127.0.0.1:7079 full-flow -vs --sse --sse-kms-key test-kms-key --parallel $SIDECAR_TEST_FLAG; then
	echo "full flow tests with server side encryption failed"
	kill $GW_SSE_PID
	exit 1
fi
if ! ./versitygw test --allow-insecure -a user -s pass -e https://127.0.0.1:7079 posix -vs --sse --sse-kms-key test-kms-key $SIDECAR_TEST_FLAG; then
	echo "posix tests with server side encryption failed"
	kill $GW_SSE_PID
	exit 1
fi

kill $GW_SSE_PID

ECHO "Running the full flow tests with server side encryption over http"
# Without TLS, versioning and KMS keys, the gateway encrypts with its own keys
# and refuses customer keys.
# port: 7083
GOCOVERDIR=/tmp/covdata ./versitygw -p :7083 -a user -s pass --iam-dir /tmp/gw posix $SIDECAR_FLAG --sse-keys /tmp/sse.keys /tmp/gw &
GW_SSE_HTTP_PID=$!

sleep 1

if ! kill -0 $GW_SSE_HTTP_PID; then
	echo "server side encryption http server no longer running"
	exit 1
fi

if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7083 full-flow --sse --parallel $SIDECAR_TEST_FLAG; then
	echo "full flow tests with server side encryption over http failed"
	kill $GW_SSE_HTTP_PID
	exit 1
fi

kill $GW_SSE_HTTP_PID

ECHO "Running the gateway iam tests with an encrypted internal IAM"
# The internal IAM service keeps its accounts file encrypted. It gets an IAM
# directory of its own, since the other stages share an unencrypted one, and
# starts on an accounts file that is not encrypted yet, which it has to
# encrypt before it serves anything.
# port: 7078
rm -rf /tmp/gw-iam-encrypted
mkdir /tmp/gw-iam-encrypted
openssl rand -base64 32 > /tmp/gw-iam-encrypted.keys
echo '{"accessAccounts":{}}' > /tmp/gw-iam-encrypted/users.json

GOCOVERDIR=/tmp/covdata ./versitygw -p :7078 -a user -s pass --iam-dir /tmp/gw-iam-encrypted --iam-encryption-keys /tmp/gw-iam-encrypted.keys --iam-encryption-migrate posix $SIDECAR_FLAG /tmp/gw &
GW_IAM_ENCRYPTED_PID=$!

sleep 1

if ! kill -0 $GW_IAM_ENCRYPTED_PID; then
	echo "encrypted internal IAM server no longer running"
	exit 1
fi

if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7078 gw-iam; then
	echo "gateway iam tests with an encrypted internal IAM failed"
	kill $GW_IAM_ENCRYPTED_PID
	exit 1
fi

kill $GW_IAM_ENCRYPTED_PID

# The accounts file and its backup are each one line in the encrypted format,
# which leaves room for nothing but a key id and the ciphertext, and decrypt
# with the key, in a copy of the directory, to the JSON of the accounts.
for IAM_FILE in /tmp/gw-iam-encrypted/users.json /tmp/gw-iam-encrypted/users.json.backup; do
	if [ "$(wc -l < "$IAM_FILE")" -ne 1 ] || ! grep -qxE 'vgwiam1\.[A-Za-z0-9_-]+' "$IAM_FILE"; then
		echo "$IAM_FILE is not encrypted"
		exit 1
	fi
done
rm -rf /tmp/gw-iam-decrypted
cp -R /tmp/gw-iam-encrypted /tmp/gw-iam-decrypted
if ! ./versitygw utils decrypt-iam --iam-dir /tmp/gw-iam-decrypted --iam-encryption-keys /tmp/gw-iam-encrypted.keys; then
	echo "the encrypted internal IAM directory does not decrypt"
	exit 1
fi
for IAM_FILE in /tmp/gw-iam-decrypted/users.json /tmp/gw-iam-decrypted/users.json.backup; do
	if ! grep -q '"accessAccounts"' "$IAM_FILE"; then
		echo "$IAM_FILE does not decrypt to the accounts"
		exit 1
	fi
done

ECHO "Running the s3 + standalone IAM access control tests"
# This stage is the only one that runs two versitygw processes at once: a
# standalone IAM service holding every user, policy and secret, and an s3
# gateway that reaches it over mTLS for signing keys and policy decisions.
# ports: 7080 IAM control plane, 7081 IAM private endpoint, 7082 s3 gateway
#
# It runs twice. First the IAM service stores every session it issues, which
# is its default. Then it issues stateless sessions, which live only in their
# sealed session tokens: the service gets a session token key and
# --stateless-sessions, and the tests are told which key file it uses, which
# turns on the tests that only apply to stateless sessions.
rm -rf /tmp/s3iamcerts /tmp/s3iam.covdata /tmp/s3iamgw.covdata
mkdir -p /tmp/s3iam.covdata /tmp/s3iamgw.covdata

# The gateway verifies the IAM service's certificate normally, with no
# hostname override, so the server certificate needs an IP SAN matching the
# --iam-standalone-endpoint host.
./genmtlscerts.sh /tmp/s3iamcerts 127.0.0.1

openssl rand -base64 32 > /tmp/s3iamcerts/session-token.keys
openssl rand -base64 32 > /tmp/s3iamcerts/sse.keys
echo "test-kms-key $(openssl rand -base64 32)" > /tmp/s3iamcerts/sse-kms.keys

for S3IAM_SESSIONS in stored stateless; do
	echo "Running them with $S3IAM_SESSIONS sessions"
	S3IAM_SESSION_FLAGS=""
	S3IAM_TEST_FLAGS=""
	if [ "$S3IAM_SESSIONS" = "stateless" ]; then
		S3IAM_SESSION_FLAGS="--session-token-keys /tmp/s3iamcerts/session-token.keys --stateless-sessions"
		S3IAM_TEST_FLAGS="--iam-session-token-keys /tmp/s3iamcerts/session-token.keys"
	fi

	rm -rf /tmp/s3iam /tmp/s3iamgw
	mkdir -p /tmp/s3iam /tmp/s3iamgw

	GOCOVERDIR=/tmp/s3iam.covdata ./versitygw --health /healthz -p :7080 -a user -s pass iam \
		--dir /tmp/s3iam \
		--private-ports 127.0.0.1:7081 \
		--private-cert /tmp/s3iamcerts/iam-server.pem \
		--private-cert-key /tmp/s3iamcerts/iam-server.key \
		--private-client-ca /tmp/s3iamcerts/ca.pem \
		$S3IAM_SESSION_FLAGS &
	IAM_PID=$!

	sleep 2

	if ! kill -0 $IAM_PID; then
		echo "standalone IAM service no longer running"
		exit 1
	fi

	# The tests change access keys and policies and expect the very next request
	# to see the change, which a cached signing key or policy decision would hide.
	# The gateway encrypts, for the tests of the encryption condition keys.
	GOCOVERDIR=/tmp/s3iamgw.covdata ./versitygw -p :7082 -a user -s pass \
		--iam-cache-disable \
		--iam-standalone-endpoint 127.0.0.1:7081 \
		--iam-standalone-client-cert /tmp/s3iamcerts/gw-client.pem \
		--iam-standalone-client-cert-key /tmp/s3iamcerts/gw-client.key \
		--iam-standalone-server-ca /tmp/s3iamcerts/ca.pem \
		posix $SIDECAR_FLAG --sse-keys /tmp/s3iamcerts/sse.keys --sse-kms-keys /tmp/s3iamcerts/sse-kms.keys /tmp/s3iamgw &
	GW_S3IAM_PID=$!

	sleep 2

	if ! kill -0 $GW_S3IAM_PID; then
		echo "s3 gateway backed by standalone IAM no longer running"
		kill $IAM_PID
		exit 1
	fi

	if ! ./versitygw test -a user -s pass -e http://127.0.0.1:7082 --iam-endpoint http://127.0.0.1:7080 $S3IAM_TEST_FLAGS s3-iam --sse --sse-kms-key test-kms-key; then
		echo "s3 + standalone IAM access control tests failed with $S3IAM_SESSIONS sessions"
		kill $GW_S3IAM_PID
		kill $IAM_PID
		exit 1
	fi

	# Both must be gone before the next round binds the same ports.
	kill $GW_S3IAM_PID
	kill $IAM_PID
	wait $GW_S3IAM_PID $IAM_PID
done

exit 0

# -----------------------------------------------------------------------------
# Coverage Reports (Go 1.20+ Runtime Coverage)
#
# The servers above were started with GOCOVERDIR=<dir>, which causes Go to write
# raw coverage artifacts into those directories (covmeta + covcounters.* files).
# These raw files must be processed with "go tool covdata" to generate
# human-readable coverage reports.
#
# You may generate *per-environment* coverage or a *merged full-suite* report.
#
# -----------------------------------------------------------------------------
# 1) INDIVIDUAL COVERAGE REPORTS
#
# Example for a single environment (e.g. /tmp/covdata):
#
#   go tool covdata percent -i=/tmp/covdata
#   go tool covdata textfmt -i=/tmp/covdata -o /tmp/profile.txt
#   go tool cover -html=/tmp/profile.txt
#
# Repeat using:
#   /tmp/covdata
#   /tmp/https.covdata
#   /tmp/versioning.covdata
#   /tmp/versioning.https.covdata
#   /tmp/noacl.covdata
#   /tmp/s3iam.covdata      (standalone IAM service)
#   /tmp/s3iamgw.covdata    (s3 gateway backed by it)
#
# This gives you coverage metrics isolated per test suite / server mode.
#
# -----------------------------------------------------------------------------
# 2) MERGED COVERAGE REPORT (RECOMMENDED)
#
# If you want a unified report combining all environments:
#
#   go tool covdata merge \
#     -i=/tmp/covdata,/tmp/https.covdata,/tmp/versioning.covdata,/tmp/versioning.https.covdata,/tmp/noacl.covdata,/tmp/s3iam.covdata,/tmp/s3iamgw.covdata \
#     -o /tmp/allcovdata
#
#   go tool covdata percent -i=/tmp/allcovdata
#   go tool covdata textfmt -i=/tmp/allcovdata -o /tmp/all_profile.txt
#   go tool cover -html=/tmp/all_profile.txt
#
# This produces the full aggregate coverage across all HTTP/HTTPS,
# versioning-enabled, non-versioning, and no-ACL test runs.
#
# -----------------------------------------------------------------------------
