import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from shellsentry.notify import Dispatcher
from shellsentry.scanner import snapshot
from shellsentry.diff import changes


@patch.dict(os.environ, {'NOTICE_EMAIL':'admin@example.invalid','NOTICE_BOT_TOKEN':'placeholder',
                         'NOTICE_CHAT_ID':'1'}, clear=True)
class Resilience(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)

    def test_replay_after_process_loss(self):
        subprocess.run([sys.executable, '-c', """
import os, sys
from pathlib import Path
from shellsentry.notify import Dispatcher
worker = Dispatcher(state=Path(sys.argv[1]), window=3600)
worker.send('subject', 'payload')
os._exit(0)
""", self.state], check=True)
        with patch('shellsentry.notify._email') as mail, patch('shellsentry.notify._telegram',
                side_effect=OSError) as bot, self.assertLogs('shellsentry.notify'):
            Dispatcher(state=self.state, window=60).close()
            mail.assert_called_once_with('subject', 'payload')
            bot.assert_called_once()
        with patch('shellsentry.notify._email') as mail, patch('shellsentry.notify._telegram') as bot:
            Dispatcher(state=self.state, window=60).close()
            Dispatcher(state=self.state, window=60).close()
            mail.assert_not_called()
            bot.assert_called_once_with('subject', 'payload')

    def test_bounded_queue(self):
        with patch('shellsentry.notify._email') as mail, patch('shellsentry.notify._telegram'):
            worker = Dispatcher(state=self.state, window=60, capacity=1)
            for _ in range(500):
                self.assertTrue(worker.send('alert','event'))
            with self.assertLogs(level='ERROR'):
                self.assertFalse(worker.send('new','event'))
            worker.close()
            mail.assert_called_once_with('ShellSentry: 500 events', '[500x] alert\nevent')

    def test_burst(self):
        for i in range(1000):
            (self.state / str(i)).write_text('initial')
        first = snapshot(self.state)
        for i in range(500):
            (self.state / str(i)).write_text('changed')
        self.assertEqual(changes(first, snapshot(self.state)),
                         {str(i):'modified' for i in range(500)})

    def test_storage_failure_suppresses_health_ping(self):
        import sqlite3
        with patch.dict(os.environ, {'NOTICE_HEARTBEAT_URL':'https://example.invalid'}), \
                patch('shellsentry.notify._ping') as ping:
            worker = Dispatcher(state=self.state)
            with patch.object(worker.outbox, 'put', side_effect=sqlite3.OperationalError), \
                    self.assertLogs(level='ERROR'):
                self.assertFalse(worker.send('a', 'b'))
            worker.heartbeat()
            worker.close()
            ping.assert_not_called()
