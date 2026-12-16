# Apache httpd peer server: HTTP/1.1 and h2c (prior knowledge and the
# HTTP/1.1 `Upgrade: h2c` of RFC 7540), and h2 and HTTP/1.1 over TLS
# (ALPN), and a WebSocket proxy (RFC 6455 and RFC 8441) to the whitetext-e2e
# server. The ports are the `httpd` suite's in tests/e2e/e2e.py; the test
# PKI is mounted at /pki at run time. The Debian image, not the Alpine one:
# mod_dav_fs keeps dead properties in a database of the default DBM driver
# of APR, which the Alpine image does not have.
FROM httpd:2.4@sha256:4824ff345b79cc64bcbde06c90f01437cd1bf3bb017d50b407080c873a3a95a5
COPY httpd.conf /usr/local/apache2/conf/whitetext-e2e.conf
COPY e2e.txt /usr/local/apache2/whitetext-e2e/e2e.txt
COPY e2e.txt /usr/local/apache2/whitetext-e2e/hints
# The WebDAV tree and the lock database of mod_dav_fs.
RUN mkdir /usr/local/apache2/whitetext-e2e/dav /usr/local/apache2/whitetext-e2e-dav-lock \
    && chown daemon:daemon /usr/local/apache2/whitetext-e2e/dav \
        /usr/local/apache2/whitetext-e2e-dav-lock
# The body of the header-field scenarios, served with their fields.
COPY e2e.txt /usr/local/apache2/whitetext-e2e/fields
# The authentication scenarios: `Basic` and `Digest` for the test user (no
# secret).
COPY htpasswd /usr/local/apache2/conf/whitetext-e2e.htpasswd
COPY htdigest /usr/local/apache2/conf/whitetext-e2e.htdigest
CMD ["httpd-foreground", "-f", "/usr/local/apache2/conf/whitetext-e2e.conf"]
