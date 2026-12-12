# curl, the reference client of every suite (HTTP/1.1, h2c and h2 through
# nghttp2, and WebSocket over HTTP/1.1). The test PKI is mounted at /pki
# at run time.
FROM curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c
