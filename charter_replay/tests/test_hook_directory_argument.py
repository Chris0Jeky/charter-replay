import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from charter_replay.hooks import parse_hook_command


class DirectoryArgumentTest(unittest.TestCase):
    def setUp(self):
        self._old = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)
        os.mkdir("rules")

    def tearDown(self):
        os.chdir(self._old)
        self._tmp.cleanup()

    def test_relative_directory_argument_is_made_absolute(self):
        argv = parse_hook_command("python3 ./rules")
        self.assertTrue(Path(argv[1]).is_absolute(), argv)
        self.assertEqual(Path(argv[1]), Path("rules").resolve())


if __name__ == "__main__":
    unittest.main()
