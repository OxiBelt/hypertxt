# nginx peer server: HTTP/1.1, h2c with prior knowledge, and h2 and
# HTTP/1.1 over TLS (ALPN). The ports are the `nginx` suite's in
# tests/e2e/e2e.py; the test PKI is mounted at /pki at run time.
FROM nginx:1.30-alpine@sha256:f0727776f9401cbf050049551a438f4a5343b007220b14c9432af54a0bb9a849
COPY nginx.conf /etc/nginx/hypertxt-e2e.conf
COPY nginx-fields.conf /etc/nginx/hypertxt-e2e-fields.conf
CMD ["nginx", "-c", "/etc/nginx/hypertxt-e2e.conf", "-g", "daemon off;"]
