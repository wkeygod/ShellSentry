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


def log(ses='5', addr='198.51.100.9', commands=(), opened=None, close=True, trap=None):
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
    if trap:
        lines += rec(f'type=SYSCALL @ arch=c000003e syscall=257 success=yes exit=3 ppid=1 pid=4 auid=1000 uid=0 '
                     f'tty=pts7 ses={ses} comm="bash" exe="/usr/bin/bash" key="shellsentry_trap"',
                     f'type=PATH @ item=0 name="{trap}" nametype=NORMAL')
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


class Extras(unittest.TestCase):
    run_log = Access.run_log

    def test_details_of_the_person(self):
        s = {'addr': '198.51.100.9', 'acct': 'root', 'start': '2026-12-16 17:00:00', 'remote': True,
             'sshd': '900', 'port': None, 'tty': '/dev/pts/7'}
        login = {'method': 'publickey', 'port': '47800', 'key_type': 'ED25519', 'key': 'SHA256:abc'}
        with patch('access.signin', return_value=login), patch('access.computer_name', return_value='Someone.local'), \
                patch('access.mac_of', return_value='90:e8:68:00:00:01'), patch('access.maker_of', return_value='Maker Inc'), \
                patch('access.key_label', return_value='someone@laptop'):
            text = '\n'.join(access.details(s))
        self.assertIn('Computer: Someone.local | SSH client: 198.51.100.9 port 47800 | TTY: /dev/pts/7', text)
        self.assertIn('90:e8:68:00:00:01 (Maker Inc)', text)
        self.assertIn('ED25519 key SHA256:abc (someone@laptop)', text)
        with patch('access.signin', return_value={'method': 'password', 'port': '5'}), \
                patch('access.computer_name', return_value=''), patch('access.mac_of', return_value=''):
            self.assertIn('Signed in with: password', '\n'.join(access.details(s)))

    def test_disconnect_never_touches_services(self):
        self.assertEqual(access.disconnect(access.UNSET), 0)
        self.assertEqual(access.disconnect(''), 0)
        cmds = [('ls', DIR)]
        sent = self.run_log(log(commands=cmds), conf(DISCONNECT='1'))
        self.assertIn('Disconnected', sent[0][1])
        sent = self.run_log(log(commands=[('logger -t ShellSentry x', '/root')]), conf(DISCONNECT='1'))
        self.assertNotIn('Disconnected', sent[0][1])          # the warning hook closes its own shell

    def test_backup_the_moment_it_is_reached(self):
        with tempfile.TemporaryDirectory() as temp:
            c = conf(BACKUP_COMMAND='echo dump-done', STATE_DIR=temp)
            sent = self.run_log(log(commands=[('ls', DIR)]), c)
            self.assertIn('Backup: started now.', sent[0][1])
            c.backup.running.join(10)
            report = [m for m in sent if m[0].startswith('Backup')]
            self.assertIn('Backup finished (exit 0)', report[0][0])
            self.assertIn('dump-done', report[0][1])
            again = self.run_log(log(ses='6', commands=[('ls', DIR)]), c)
            self.assertIn('less than 10 minutes', again[0][1])

    def test_split_for_telegram(self):
        with tempfile.TemporaryDirectory() as temp:
            f = Path(temp) / 'b.gpg'
            f.write_bytes(b'x' * 25)
            self.assertEqual(access.split_file(str(f), 100), [str(f)])
            parts = access.split_file(str(f), 10)
            self.assertEqual([Path(p).name for p in parts], ['b.gpg.001', 'b.gpg.002', 'b.gpg.003'])
            self.assertEqual(b''.join(Path(p).read_bytes() for p in parts), b'x' * 25)

    def test_warning_log_last_30_lines(self):
        with tempfile.TemporaryDirectory() as temp:
            trap = Path(temp) / 'access_audit.log'
            trap.write_text(''.join(f'line {i} password=abc{i}\n' for i in range(1, 41)))
            c = conf(WATCH_FILES=str(trap), HOOK_TAGS='ShellSentry ACCESS_TRAP')
            self.assertIn(f'-w {trap} -p wa -k shellsentry_trap', c.rules())
            sent = self.run_log(log(trap=str(trap)), c)
            self.assertIn('the warning fired', sent[0][1])
            self.assertIn('last 30 lines', sent[0][1])
            self.assertIn('line 40 ', sent[0][1])
            self.assertIn('line 11 ', sent[0][1])
            self.assertNotIn('line 10 ', sent[0][1])
            self.assertNotIn('abc40', sent[0][1])
            sent = self.run_log(log(commands=[('logger -t ACCESS_TRAP hi', '/root')]), c)
            self.assertIn('red warning fired', sent[0][1])

    def test_sudo_closing_does_not_lose_who_it_is(self):
        """sudo -i opens and closes its own PAM session inside the SSH login: the address must stay known."""
        lines = log(commands=[('uptime', '/root')], close=False)
        lines += [l.replace('USER_START', 'USER_END').replace('session_open', 'session_close')
                   .replace('/usr/sbin/sshd', '/usr/bin/sudo').replace(':101)', ':150)').replace(':101)', ':150)')
                  for l in log(close=False)[:2]]
        lines += log(commands=[('ls -la project', '/srv')], close=False)[2:]
        sent = self.run_log(lines)
        self.assertEqual(len(sent), 1, sent)
        self.assertIn('reached: root from 198.51.100.9', sent[0][0])
        self.assertNotIn('no SSH', sent[0][1])

    def test_origin_from_logind_when_the_processes_say_nothing(self):
        out = 'RemoteHost=198.51.100.9\nLeader=900\nTimestamp=Wed 2026-12-16 17:36:12 CET\nRemote=yes\n'
        with patch('access.lookup', return_value=out), patch('os.listdir', return_value=[]):
            self.assertEqual(access.session_origin('5'), ('198.51.100.9', '900', None, 'Wed 2026-12-16 17:36:12 CET'))
        with patch('access.lookup', return_value='Remote=no\nLeader=12\n'), patch('os.listdir', return_value=[]):
            self.assertEqual(access.session_origin('5')[0], None)

    def test_key_read_from_the_sign_in_line(self):
        line = 'Accepted publickey for root from 198.51.100.9 port 34408 ssh2: ED25519 SHA256:AbC/12+x'
        self.assertEqual(access.ACCEPTED.search(line).groups()[4:], ('ED25519', 'SHA256:AbC/12+x'))
        line = 'Accepted password for root from 198.51.100.9 port 55750 ssh2'
        self.assertEqual(access.ACCEPTED.search(line).groups(), ('password', 'root', '198.51.100.9', '55750', None, None))

    def test_session_not_watched_is_looked_up_once(self):
        """A local session (the server's own screen, a service with a login id) runs many commands: one lookup."""
        lines = log(ses='7', commands=[('uptime', '/root')] * 5, close=False)[2:]
        lines = [l.replace('tty=pts0', 'tty=(none)') for l in lines]
        w = access.Watcher(conf(), send=lambda s, t: None, live=True)
        with patch('access.session_origin', return_value=(None, None, None, None)) as found, \
                patch('access.parent_name', return_value='bash'):
            for line in lines:
                w.feed(line)
            w.finish()
        self.assertEqual(found.call_count, 1)

    def test_windows_name_from_netbios(self):
        nmb = ('Looking up status of 198.51.100.9\n\tWORKGROUP       <00> - <GROUP> B <ACTIVE>\n'
               '\tDESKTOP-OFFICE1  <00> -         B <ACTIVE>\n')
        with patch('access.lookup', side_effect=['', 'Failed to resolve address', nmb]):
            self.assertEqual(access.computer_name('198.51.100.9'), 'DESKTOP-OFFICE1 (Windows name)')

    def test_warning_says_what_was_typed_and_drops_screen_junk(self):
        with tempfile.TemporaryDirectory() as temp:
            trap = Path(temp) / 'access_audit.log'
            junk = '\x1b[31m呪呪呪 \x1b[0m\n\n】 [0m\n●呪呪 [0m\n' * 20
            trap.write_text('=== TRAP TRIGGERED: 2026-12-16 17:30:00 CET ===\n  ParentCmd: bash | AttemptedCmd: cd old\n'
                            + junk + '=== TRAP TRIGGERED: 2026-12-16 17:36:52 CET ===\n'
                            '  User: root (Real/Sudo: alice) | TTY: /dev/pts/7 | LoginAt: unknown\n'
                            '  Laptop: unknown | ClientIP: 198.51.100.9:55750 | Server: 192.0.2.1:22\n'
                            '  MAC: 90:e8:68:00:00:01 (REACHABLE) | PWD: /root\n'
                            '  ParentCmd: sudo -i  | AttemptedCmd: ls -la project\n')
            c = conf(WATCH_FILES=str(trap))
            text = self.run_log(log(trap=str(trap)), c)[0][1]
            self.assertIn('Typed: ls -la project   (in /root, from: sudo -i)', text)
            self.assertNotIn('呪', text)
            self.assertNotIn('[0m', text)
            self.assertIn('PWD: /root', text)                  # a folder, not a password
            self.assertIn('AttemptedCmd: cd old', text)
        self.assertNotIn('abc', access.mask('MYSQL_PWD=abc'))

    def test_newest_warning_entry_shown_whole(self):
        with tempfile.TemporaryDirectory() as temp:
            trap = Path(temp) / 'access_audit.log'
            report = ''.join(f'  Report line {i}: value\n' for i in range(1, 41))
            trap.write_text('old line one\nold line two\n=== TRAP TRIGGERED: 2026-12-16 18:50:00 CET ===\n'
                            '  ParentCmd: sudo -i  | AttemptedCmd: ls -la project\n' + report)
            text = self.run_log(log(trap=str(trap)), conf(WATCH_FILES=str(trap)))[0][1]
            self.assertIn('=== TRAP TRIGGERED: 2026-12-16 18:50:00', text)
            self.assertIn('Report line 40', text)
            self.assertIn('Typed: ls -la project', text)
            self.assertNotIn('old line one', text)


if __name__ == '__main__':
    unittest.main()
