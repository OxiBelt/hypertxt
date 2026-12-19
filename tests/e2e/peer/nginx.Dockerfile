# nginx peer server: HTTP/1.1, h2c with prior knowledge, h2 and HTTP/1.1
# over TLS (ALPN), and a WebSocket proxy to the whitetext-e2e server. The
# ports are the `nginx` suite's in tests/e2e/e2e.py; the test PKI is
# mounted at /pki at run time.
FROM nginx:1.31-alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8
COPY nginx.conf /etc/nginx/whitetext-e2e.conf
COPY nginx-dav.conf /etc/nginx/whitetext-e2e-dav.conf
# The WebDAV tree; the workers run as `nginx`, the default user of the build.
RUN mkdir -p /var/lib/whitetext-e2e/dav && chown nginx:nginx /var/lib/whitetext-e2e/dav
COPY nginx-fields.conf /etc/nginx/whitetext-e2e-fields.conf
COPY nginx-cookies.conf /etc/nginx/whitetext-e2e-cookies.conf
COPY e2e.txt /usr/share/whitetext-e2e/e2e.txt
# The authentication scenarios: `Basic` for the test user (no secret).
COPY nginx-auth.conf /etc/nginx/whitetext-e2e-auth.conf
COPY htpasswd /etc/nginx/whitetext-e2e.htpasswd
CMD ["nginx", "-c", "/etc/nginx/whitetext-e2e.conf", "-g", "daemon off;"]
