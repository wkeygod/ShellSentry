"""Access alerts from a made-up audit log (example addresses only)."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import access

DIR = '/srv/project'


def conf(**extra):
    cfg = {'NAME': 'Project', 'WATCH_DIRS': DIR + ':/srv/backups', 'TRUSTED_ADDRS': '192.0.2.10'}
    cfg.update(extra)
    return access.Config(cfg)


def log(ses='5', addr='198.51.100.9', commands=(), opened=None, close=True):
    n = [100]

    def rec(*records):
        n[0] += 1
        out = [r.replace('@', f'msg=audit(1765900000.000:{n[0]}):') for r in records]
        return out + [f'type=EOE msg=audit(1765900000.000:{n[0]}): ']

    lines = rec(f"type=USER_START @ pid=900 uid=0 auid=1000 ses={ses} msg='op=PAM:session_open acct=\"root\" "
                f"exe=\"/usr/sbin/sshd\" hostname={addr} addr={addr} terminal=ssh res=success'")
    for cmd, cwd in commands:
        args = cmd.split()
        lines += rec(f'type=SYSCALL @ arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=2 auid=1000 uid=0 '
                     f'tty=pts0 ses={ses} comm="x" exe="/usr/bin/x" key="shellsentry_cmd"',
                     f'type=EXECVE @ argc={len(args)} ' + ' '.join(f'a{i}="{a}"' for i, a in enumerate(args)),
                     f'type=CWD @ cwd="{cwd}"')
    if opened:
        lines += rec(f'type=SYSCALL @ arch=c000003e syscall=257 success=yes exit=3 ppid=1 pid=3 auid=1000 uid=0 '
                     f'tty=pts0 ses={ses} comm="cp" exe="/usr/bin/cp" key="shellsentry_read"',
                     f'type=PATH @ item=0 name="{opened}" nametype=NORMAL')
    if close:
        lines += rec(f"type=USER_END @ pid=900 uid=0 auid=1000 ses={ses} msg='op=PAM:session_close acct=\"root\" "
                     f"exe=\"/usr/sbin/sshd\" addr={addr} res=success'")
    return lines


class Access(unittest.TestCase):
    def run_log(self, lines, c=None):
        sent = []
        w = access.Watcher(c or conf(), send=lambda s, t: sent.append((s, t)), live=False)
        for line in lines:
            w.feed(line)
        w.finish()
        return sent

    def test_quiet_when_folder_not_reached(self):
        self.assertEqual(self.run_log(log(commands=[('ls /etc', '/root'), ('uptime', '/root')])), [])

    def test_alert_then_commands_then_signed_out(self):
        sent = self.run_log(log(commands=[('uptime', '/root'), ('cd x', '/root'), ('ls', DIR),
                                          ('mysql -pSecret1 db', DIR)]))
        self.assertEqual(len(sent), 2, sent)
        self.assertIn('Project reached: root from 198.51.100.9', sent[0][0])
        self.assertIn('uptime', sent[0][1])                  # the commands just before
        self.assertIn('mysql -p***', sent[1][1])
        self.assertNotIn('Secret1', sent[1][1])
        self.assertTrue(sent[1][1].endswith('Signed out.'))

    def test_file_opened_and_folder_named(self):
        self.assertTrue(self.run_log(log(opened=DIR + '/app.db')))
        self.assertTrue(self.run_log(log(commands=[('tar czf /tmp/x.tgz /srv/backups', '/root')])))

    def test_warning_hook_line(self):
        sent = self.run_log(log(commands=[('logger -t ShellSentry folder', '/root')]))
        self.assertIn('red warning fired', sent[0][1])

    def test_trusted_computer(self):
        cmds = [('ls', DIR)]
        self.assertEqual(self.run_log(log(addr='192.0.2.10', commands=cmds)), [])
        with_keys = conf(TRUSTED_KEYS='SHA256:good')
        with patch('access.key_of', return_value='SHA256:good'):
            self.assertEqual(self.run_log(log(addr='192.0.2.10', commands=cmds), with_keys), [])
        with patch('access.key_of', return_value=None):         # same address, password sign-in
            self.assertTrue(self.run_log(log(addr='192.0.2.10', commands=cmds), with_keys))

    def test_rules_and_config(self):
        rules = conf().rules()
        self.assertIn('-F dir=/srv/project ', rules)
        self.assertIn('-S execve', rules)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'access.conf'
            path.write_text('WATCH_DIRS=/srv/project\n')
            path.chmod(0o644)
            with self.assertRaises(SystemExit):
                access.read_config(path)
            path.chmod(0o600)
            self.assertEqual(access.read_config(path)['WATCH_DIRS'], '/srv/project')

    def test_mask(self):
        for text in ('--password=abc', 'curl -u me:abc', 'https://me:abc@host', 'TOKEN=abc'):
            self.assertNotIn('abc', access.mask(text), text)


if __name__ == '__main__':
    unittest.main()
