# The Alpine Linux image that scripts/ci/alpine.sh runs the musl builds and
# tests in. Only its FROM line is used: alpine.sh starts this image directly.
# The digest pin lives here so that Dependabot updates it.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
