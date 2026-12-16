#!/bin/sh
# Generate the per-run test PKI into the directory $1 on the host: a CA
# certificate (ca.crt) and a certificate and key for the server's network
# alias `server` (server.crt, server.key). The harness copies them into a
# Docker volume of the run; the keys are never committed.
set -eu
cd "$1"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ca.key -out ca.crt -days 2 -subj '/CN=whitetext-e2e CA' \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout server.key -out server.csr -subj '/CN=server' 2>/dev/null
printf '%s\n' 'subjectAltName=DNS:server' 'extendedKeyUsage=serverAuth' \
  > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 2 -out server.crt -extfile server.ext 2>/dev/null
rm -f ca.key ca.srl server.csr server.ext
# Readable by the unprivileged worker processes of the peer servers.
chmod 0644 ca.crt server.crt server.key
