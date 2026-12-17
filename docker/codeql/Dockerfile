# autosp CodeQL image (Task 062, D-052): a digest-pinned python base (the CodeQL Python extractor
# needs python3) plus the official CodeQL bundle, its sha256 checked against config/codeql.toml
# before the build. Built by scripts/setup-codeql.sh with `--network none`; the build context holds
# only this file and the bundle, never customer code. Local only: never pushed (CodeQL terms forbid
# distributing the software); the sandbox runs autosp-* images with --pull never.
# Two stages so the bundle archive stays out of the final image, without needing BuildKit.
# BASE is a python:3.X-slim-bookworm@sha256 reference from config/python_images.toml.
ARG BASE
FROM ${BASE} AS unpack
COPY codeql-bundle-linux64.tar.gz /tmp/codeql-bundle.tar.gz
RUN tar -xzf /tmp/codeql-bundle.tar.gz -C /opt && /opt/codeql/codeql version --format=terse

FROM ${BASE}
COPY --from=unpack /opt/codeql /opt/codeql
ENV PATH=/opt/codeql:${PATH}
