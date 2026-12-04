#!/bin/sh
# Generate a local post-quantum CA, server certificate, and one client
# credential. Intended for development and evaluation; production CAs should be
# kept offline and issued through your normal credential process.
#
# Usage: scripts/gen-certs.sh [DIR] [SERVER_NAME] [CLIENT_NAME]
# Defaults: dev-certs irc.example.com alice
set -eu

DIR=${1:-dev-certs}
SERVER_NAME=${2:-irc.example.com}
CLIENT_NAME=${3:-alice}

if ! command -v openssl >/dev/null 2>&1; then
    echo "error: openssl is required" >&2
    exit 1
fi

run_cert() {
    cargo run --quiet -p ircd-cert -- "$@"
}

if ! openssl list -signature-algorithms 2>/dev/null | grep -q 'ML-DSA-65'; then
    echo "error: OpenSSL does not support ML-DSA-65; install OpenSSL 4.x or >= 3.5" >&2
    exit 1
fi

umask 077

run_cert init-ca --dir "$DIR" --name "Local IRC CA"
run_cert issue-server --dir "$DIR" --name "$SERVER_NAME" --san IP:127.0.0.1
run_cert issue-client --dir "$DIR" --name "$CLIENT_NAME"

echo
echo "Generated credentials in $DIR:"
echo "  CA certificate      $DIR/ca.pem"
echo "  Server certificate  $DIR/server.pem"
echo "  Server key          $DIR/server-key.pem (keep private)"
echo "  Client certificate  $DIR/$CLIENT_NAME.pem"
echo "  Client key          $DIR/$CLIENT_NAME-key.pem (keep private)"
echo
echo "Connect with:"
echo "  openssl s_client -connect 127.0.0.1:6697 -tls1_3 -groups X25519MLKEM768 \\"
echo "      -cert $DIR/$CLIENT_NAME.pem -key $DIR/$CLIENT_NAME-key.pem \\"
echo "      -CAfile $DIR/ca.pem -verify_return_error"
