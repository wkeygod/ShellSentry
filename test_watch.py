import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import watch


class TestNotice(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / 'sample'
        self.root.mkdir()
        self.state = self.base / 'state'
        self.env = {k: v for k, v in os.environ.items() if not k.startswith('NOTICE_')}

    def run_once(self, state):
        return subprocess.run([sys.executable, 'watch.py', self.root, '--state', state, '--once'],
                              env=self.env, capture_output=True, text=True)

    def test_change(self):
        f = self.root / 'file'
        f.write_text('first')
        (self.root / 'old').touch()
        self.assertEqual(self.run_once(self.state).returncode, 0)
        f.write_text('second')
        (self.root / 'old').unlink()
        (self.root / 'new').mkdir()
        result = self.run_once(self.state)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout), {'file':'modified','old':'deleted','new':'added'})

    def test_link(self):
        (self.root / 'link').symlink_to(self.base)
        self.assertEqual(list(watch.snapshot(self.root)), ['link'])

    def test_nested_state(self):
        self.assertEqual(self.run_once(self.root / 'state').returncode, 2)

    def test_warning(self):
        commands = """FOLDER_NOTICE_DIR=sample
source "$HOOK"
cd sample
pwd
cd ..
cd sample-other
cd ../sample
exit
"""
        (self.base / 'sample-other').mkdir()
        result = subprocess.run(['bash','--norc','--noprofile','-i'], input=commands,
                                cwd=self.base, env={'HOOK':str(Path('notice.bash').resolve()),'PATH':'/usr/bin:/bin'},
                                capture_output=True, text=True)
        self.assertEqual(result.stderr.count('\x1b[1;31m[PRIVATE DIRECTORY]'), 2, result.stderr)

    def test_delivery(self):
        env = {'NOTICE_EMAIL':'admin@example.invalid','NOTICE_BOT_TOKEN':'123:example','NOTICE_CHAT_ID':'123'}
        with patch.dict(os.environ,env,clear=True), patch('shellsentry.notify.subprocess.run') as mail, patch('shellsentry.notify.urllib.request.urlopen') as bot:
            bot.return_value.__enter__.return_value.read.return_value = b'{"ok":true}'
            watch.notify('1 modified')
            mail.assert_called_once()
            bot.assert_called_once()

    def test_cooldown(self):
        self.state.mkdir(mode=0o700)
        (self.state / 'snapshot-1.gpg').touch()
        with patch('shellsentry.backup.subprocess.Popen') as proc:
            watch.backup(self.root,self.state,'A'*40)
            proc.assert_not_called()


class TestSmtp(unittest.TestCase):
    def test_smtp_account(self):
        env = {'NOTICE_EMAIL': 'admin@example.invalid', 'NOTICE_SMTP_HOST': 'smtp.example.invalid',
               'NOTICE_SMTP_USER': 'sender@example.invalid', 'NOTICE_SMTP_PASSWORD': 'x'}
        with patch.dict(os.environ, env, clear=True), patch('shellsentry.notify.smtplib.SMTP_SSL') as smtp, \
                patch('shellsentry.notify.subprocess.run') as sendmail:
            self.assertTrue(watch.notify('hello', 'Subject'))
            server = smtp.return_value
            server.login.assert_called_once_with('sender@example.invalid', 'x')
            server.send_message.assert_called_once()
            sendmail.assert_not_called()
