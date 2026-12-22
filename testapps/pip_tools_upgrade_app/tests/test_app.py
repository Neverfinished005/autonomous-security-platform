import unittest

import setuptools
from app.build_info import tooling_version


class BuildInfoTests(unittest.TestCase):
    def test_reports_installed_setuptools_version(self) -> None:
        print("installed setuptools", setuptools.__version__)  # the regression log shows which
        self.assertEqual(tooling_version(), setuptools.__version__)


if __name__ == "__main__":
    unittest.main()
