"""Reports the build tooling version. Test target only."""

import setuptools


def tooling_version() -> str:
    return str(setuptools.__version__)
