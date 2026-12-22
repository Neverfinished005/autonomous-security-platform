# autosp Node test image (Task 100, D-101): a digest-pinned node base plus autosp's own files
# (reporters and hooks) in /opt/autosp/node. No npm package is installed. Built by
# scripts/setup-test-images.sh with network, never with customer code in the context.
# BASE is a node:<major>-bookworm-slim@sha256 reference from config/node_images.toml.
ARG BASE
FROM ${BASE}
COPY autosp/ /opt/autosp/node/
