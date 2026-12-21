# autosp poetry image (Task 061, D-052): a digest-pinned python base plus hash-pinned poetry, used
# for `poetry update --lock` (the resolver run, the only one with network) and `poetry export`
# (no network). poetry always runs through autosp_poetry.py, which switches source builds off.
# Built by scripts/setup-test-images.sh with network, never with customer code in the context.
# BASE is a python:3.X-slim-bookworm@sha256 reference from config/python_images.toml.
ARG BASE
FROM ${BASE}
COPY requirements.txt /tmp/autosp-requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary=:all: --no-deps -r /tmp/autosp-requirements.txt \
    && rm /tmp/autosp-requirements.txt
COPY autosp_poetry.py /opt/autosp/autosp_poetry.py
