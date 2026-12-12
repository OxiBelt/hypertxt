# Apache httpd peer server: HTTP/1.1 and h2c (prior knowledge and the
# HTTP/1.1 `Upgrade: h2c` of RFC 7540), and h2 and HTTP/1.1 over TLS
# (ALPN), and a WebSocket proxy (RFC 6455 and RFC 8441) to the hypertxt-e2e
# server. The ports are the `httpd` suite's in tests/e2e/e2e.py; the test
# PKI is mounted at /pki at run time.
FROM httpd:2.4-alpine@sha256:a974601d1fc8ff8bb5e4e0dd5533b059d87ff42888ec95706638710958f61f8e
COPY httpd.conf /usr/local/apache2/conf/hypertxt-e2e.conf
COPY e2e.txt /usr/local/apache2/hypertxt-e2e/e2e.txt
# The body of the header-field scenarios, served with their fields.
COPY e2e.txt /usr/local/apache2/hypertxt-e2e/fields
CMD ["httpd-foreground", "-f", "/usr/local/apache2/conf/hypertxt-e2e.conf"]
