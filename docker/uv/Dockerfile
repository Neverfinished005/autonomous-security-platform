# autosp uv image (Task 054, D-048): a digest-pinned python base plus hash-pinned uv, used only
# for `uv export --frozen` with no network.
# Built by scripts/setup-test-images.sh with network, never with customer code in the context.
# BASE is a python:3.X-slim-bookworm@sha256 reference from config/python_images.toml.
ARG BASE
FROM ${BASE}
COPY requirements.txt /tmp/autosp-requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary=:all: --no-deps -r /tmp/autosp-requirements.txt \
    && rm /tmp/autosp-requirements.txt
