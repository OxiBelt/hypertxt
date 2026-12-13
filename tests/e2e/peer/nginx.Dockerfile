# nginx peer server: HTTP/1.1, h2c with prior knowledge, h2 and HTTP/1.1
# over TLS (ALPN), and a WebSocket proxy to the hypertxt-e2e server. The
# ports are the `nginx` suite's in tests/e2e/e2e.py; the test PKI is
# mounted at /pki at run time.
FROM nginx:1.30-alpine@sha256:f0727776f9401cbf050049551a438f4a5343b007220b14c9432af54a0bb9a849
COPY nginx.conf /etc/nginx/hypertxt-e2e.conf
COPY nginx-dav.conf /etc/nginx/hypertxt-e2e-dav.conf
# The WebDAV tree; the workers run as `nginx`, the default user of the build.
RUN mkdir -p /var/lib/hypertxt-e2e/dav && chown nginx:nginx /var/lib/hypertxt-e2e/dav
COPY nginx-fields.conf /etc/nginx/hypertxt-e2e-fields.conf
# The authentication scenarios: `Basic` for the test user (no secret).
COPY nginx-auth.conf /etc/nginx/hypertxt-e2e-auth.conf
COPY htpasswd /etc/nginx/hypertxt-e2e.htpasswd
COPY e2e.txt /usr/share/hypertxt-e2e/e2e.txt
CMD ["nginx", "-c", "/etc/nginx/hypertxt-e2e.conf", "-g", "daemon off;"]
