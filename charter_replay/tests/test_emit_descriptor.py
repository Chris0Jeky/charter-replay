import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from charter_replay import app


class _Buf:
    def write(self, data):
        raise BrokenPipeError()

    def flush(self):
        pass


class _Out:
    def __init__(self, fd):
        self._fd = fd
        self.buffer = _Buf()

    def flush(self):
        pass

    def write(self, s):
        return len(s)

    def fileno(self):
        return self._fd


class EmitFdLeakTest(unittest.TestCase):
    def test_devnull_fd_closed_after_broken_pipe(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        target = os.open(os.path.join(tmp.name, "out"), os.O_WRONLY | os.O_CREAT)
        self.addCleanup(os.close, target)
        opened = []
        real_open = os.open

        def tracking_open(*a, **k):
            fd = real_open(*a, **k)
            opened.append(fd)
            return fd

        with (
            mock.patch.object(sys, "stdout", _Out(target)),
            mock.patch.object(app.os, "open", tracking_open),
        ):
            app._emit("hello")
        self.assertEqual(len(opened), 1)
        fd = opened[0]
        still_open = True
        try:
            os.fstat(fd)
        except OSError:
            still_open = False
        if still_open:
            os.close(fd)
        self.assertFalse(still_open, "devnull descriptor was leaked")


if __name__ == "__main__":
    unittest.main()
