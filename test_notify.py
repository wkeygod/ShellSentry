import os
import unittest
from unittest.mock import patch
from shellsentry import notify


class DeliveryTests(unittest.TestCase):
    @patch.dict(os.environ, {}, clear=True)
    @patch.object(notify, '_deliver')
    def test_grouping(self, deliver):
        dispatcher = notify.Dispatcher(window=60, capacity=1)
        for i in range(500):
            dispatcher.send('changed', 'file')
        self.assertFalse(dispatcher.send('another', 'path'))
        dispatcher.close()
        deliver.assert_called_once_with('ShellSentry: 501 events (1 distinct, 1 dropped)',
                                        '[500x] changed\nfile', 3)

    @patch.dict(os.environ, {'NOTICE_EMAIL':'a@example.invalid','NOTICE_CHAT_ID':'1'}, clear=True)
    @patch.object(notify.time, 'sleep')
    @patch.object(notify, '_telegram', side_effect=[OSError('sensitive'), None])
    @patch.object(notify, '_email')
    def test_partial_retry(self, email, telegram, sleep):
        with self.assertLogs(notify.log) as logs:
            self.assertTrue(notify._deliver('title', 'msg', 3))
        self.assertNotIn('sensitive', str(logs.output))
        email.assert_called_once()
        self.assertEqual(telegram.call_count, 2)
        sleep.assert_called_once_with(2)

    @patch.dict(os.environ, {'NOTICE_HEARTBEAT_URL':'https://example.invalid'}, clear=True)
    @patch.object(notify, '_ping')
    def test_heartbeat(self, ping):
        dispatcher = notify.Dispatcher()
        dispatcher.heartbeat()
        dispatcher.ping.join()
        dispatcher.heartbeat()
        dispatcher.close()
        ping.assert_called_once()
