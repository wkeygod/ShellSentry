from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from shellsentry.events import events
from shellsentry.audit import follow


class TestEvents(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_recursive(self):
        import time
        scans = events(self.root, 3, ())
        self.addCleanup(scans.close)
        next(scans)
        start = time.monotonic()
        folder = self.root / 'sub'
        folder.mkdir()
        next(scans)
        (folder / 'file').write_text('test')
        next(scans)
        self.assertLess(time.monotonic() - start, 2)

    def test_rotation_and_restart(self):
        log = self.root / 'audit.log'
        state = self.root / 'state'
        log.write_bytes(b'old\n')
        watcher = Mock()
        def rotate(timeout):
            with log.open('ab') as stream:
                stream.write(b'one\n')
            log.rename(self.root / 'audit.log.1')
            log.write_bytes(b'two\npart')
        with patch('shellsentry.audit.Inotify.wait', side_effect=rotate):
            watcher.tick.side_effect = [None, StopIteration]
            with self.assertRaises(StopIteration):
                follow(watcher, log, state)
        with log.open('ab') as stream:
            stream.write(b'ial\n')
        log.rename(self.root / 'audit.log.1')
        log.write_bytes(b'three\n')
        watcher.tick.side_effect = StopIteration
        with self.assertRaises(StopIteration):
            follow(watcher, log, state)
        self.assertEqual([c.args[0] for c in watcher.feed.call_args_list],
                         ['one\n', 'two\n', 'partial\n', 'three\n'])
