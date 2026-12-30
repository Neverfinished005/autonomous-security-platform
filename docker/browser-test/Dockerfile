# autosp browser test image (Task 116 part 5, D-127): the pinned headless Chromium, with Node and
# the pinned JavaScript parser copied from autosp's own Node image. Built by
# scripts/setup-test-images.sh, never with customer code in the context. NODE is a local
# autosp-node:<tag>; BASE is a digest-pinned reference from config/browser_image.toml.
ARG NODE
ARG BASE
FROM ${NODE} AS node
FROM ${BASE}
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /opt/autosp/tools /opt/autosp/tools
COPY autosp/ /opt/autosp/browser/
ENTRYPOINT []
CMD ["node", "--version"]
