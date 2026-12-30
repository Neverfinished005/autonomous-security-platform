# autosp Node test image (Task 100, D-101): a digest-pinned node base plus autosp's own files
# (reporters and hooks) in /opt/autosp/node. No npm package is installed. Built by
# scripts/setup-test-images.sh with network, never with customer code in the context.
# BASE is a node:<major>-trixie-slim@sha256 reference from config/node_images.toml.
# Task 104 (D-110): pinned pnpm and yarn 1 in /opt/autosp/pm, checked by integrity, for upgrades.
ARG BASE
FROM ${BASE}
# Task 116 (D-126): the pinned JavaScript parser in /opt/autosp/tools, checked the same way.
COPY managers.json managers.mjs tools.json /tmp/pm/
RUN node /tmp/pm/managers.mjs /tmp/pm/managers.json /opt/autosp/pm \
 && node /tmp/pm/managers.mjs /tmp/pm/tools.json /opt/autosp/tools && rm -rf /tmp/pm
COPY autosp/ /opt/autosp/node/
