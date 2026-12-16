# The whitetext end-to-end peer image: the statically linked `whitetext-e2e`
# binary and nothing else. `tests/e2e/e2e.py build` compiles the binary on
# the host and builds this file in a temporary context.
FROM scratch
COPY whitetext-e2e /usr/local/bin/whitetext-e2e
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/whitetext-e2e"]
