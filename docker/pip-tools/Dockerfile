# autosp pip-tools image (Task 061, D-052): a digest-pinned python base plus hash-pinned pip-tools,
# used only for `pip-compile` lock upgrades (the resolver run, with network, builds off) and their
# range checks (no network). One per Python: pip-compile resolves for the Python it runs on.
# Built by scripts/setup-test-images.sh with network, never with customer code in the context.
# BASE is a python:3.X-slim-bookworm@sha256 reference from config/python_images.toml.
ARG BASE
FROM ${BASE}
COPY requirements.txt /tmp/autosp-requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary=:all: --no-deps -r /tmp/autosp-requirements.txt \
    && rm /tmp/autosp-requirements.txt
