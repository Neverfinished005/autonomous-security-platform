# sca_app: dependency-upgrade test target

DO NOT DEPLOY. `requirements.txt` pins an outdated version so autosp can practise a deterministic
upgrade. Nothing is installed from this file during tests; the advisory in the test fixture is
synthetic (`TEST-ADVISORY-0001`). The app's tests import `setuptools`, which is present in the
sandbox image, so the regression suite exercises the pinned package.
