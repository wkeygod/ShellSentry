import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from shellsentry import backup


class TestBackup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)

    def test_lock(self):
        with backup.locked(self.state), self.assertRaises(BlockingIOError):
            with backup.locked(self.state):
                self.fail()

    def test_missing_input(self):
        with self.assertRaises(ValueError):
            backup.create([self.state / 'missing'], self.state / 'out', '1'*40, '')

    def test_verify(self):
        with self.assertRaises(FileNotFoundError):
            backup.verify(self.state)
        out = self.state / 'snapshot-1.gpg'
        out.write_bytes(b'ciphertext')
        backup.checksum(out).write_text(backup.digest(out))
        self.assertEqual(backup.verify(self.state), 1)
        for data in (b'ciphertexT', b''):
            out.write_bytes(data)
            with self.assertRaises(ValueError):
                backup.verify(self.state)

    @patch('shellsentry.backup.subprocess.run')
    def test_publish(self, run):
        def encrypt(args, **kwargs):
            kwargs['stdin'].read()
            Path(args[args.index('--output') + 1]).write_bytes(b'ciphertext')
        run.side_effect = encrypt
        with tempfile.TemporaryDirectory() as source:
            backup.create([source], self.state / 'snapshot-2.gpg', '1'*40, '')
        self.assertEqual(backup.verify(self.state), 1)
