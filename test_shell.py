"""Exercise interactive Bash with an isolated pseudo-terminal."""
import os
from pathlib import Path
import pty
import subprocess
import tempfile
import unittest


class ShellExit(unittest.TestCase):
    def run_shell(self, enabled='1', ssh=True, match=True, target='alias', extra=None, temp=None):
        if temp is None:
            with tempfile.TemporaryDirectory() as temp:
                return self.run_shell(enabled, ssh, match, target, extra, temp)
        root = Path(temp)
        (root / 'private/sub').mkdir(parents=True, exist_ok=True)
        (root / 'private-other').mkdir(exist_ok=True)
        if not (root / 'alias').is_symlink():
            (root / 'alias').symlink_to(root / 'private/sub')
        master, slave = pty.openpty()
        try:
            env = dict(PATH='/usr/bin:/bin', HOME=temp, PS1='test> ',
                       FOLDER_NOTICE_DIR=str(root / 'private'),
                       FOLDER_NOTICE_EXIT_SSH=enabled, FOLDER_NOTICE_LOG='0',
                       HOOK=str(Path('notice.bash').resolve()), **(extra or {}))
            if ssh:
                env.setdefault('SSH_CONNECTION', '192.0.2.1 1234 192.0.2.2 22')
                env['SSH_TTY'] = os.ttyname(slave) if match else '/dev/null'
            with subprocess.Popen(['bash','--norc','--noprofile','-i'], stdin=slave,
                                  cwd=temp, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child:
                os.write(master, f'source "$HOOK"\ncd {target}\necho survived\nexit 0\n'.encode())
                try:
                    out, err = child.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise
                return child.returncode, out, err
        finally:
            os.close(master)
            os.close(slave)

    def test_exit(self):
        for path in ('private', 'private/sub', 'alias'):
            with self.subTest(path=path):
                status, out, err = self.run_shell(target=path)
                self.assertEqual(status, 77, err)
                self.assertNotIn(b'survived', out)
                self.assertIn(b'\033[1;31m[PRIVATE DIRECTORY]', err)
                self.assertIn(b'closing this SSH shell', err)
                self.assertIn(b'SSH client: 192.0.2.1 1234 192.0.2.2 22 | TTY: /dev/pts/', err)
                self.assertIn(b"Don't turn around.", err)
                self.assertIn(b'ACCESS DENIED', err)
                self.assertIn(b'Activity may be recorded.', err)

    def test_stop_banner_can_be_turned_off(self):
        status, out, err = self.run_shell(extra=dict(FOLDER_NOTICE_STOP='0'))
        self.assertEqual(status, 77, err)
        self.assertNotIn(b'ACCESS DENIED', err)
        self.assertIn(b'[PRIVATE DIRECTORY]', err)       # the rest of the warning still shows

    def test_stay(self):
        for options in [dict(enabled='0'), dict(ssh=False), dict(match=False),
                        dict(target='private-other')]:
            with self.subTest(options=options):
                status, out, err = self.run_shell(**options)
                self.assertEqual(status, 0, err)
                self.assertIn(b'survived', out)
                self.assertNotIn(b'closing this SSH shell', err)

    def test_block(self):
        with tempfile.TemporaryDirectory() as temp:
            block = dict(FOLDER_NOTICE_BLOCK_MINUTES='30')
            self.assertEqual(self.run_shell(extra=block, temp=temp)[0], 77)
            # The next shell from that address is closed before it can do anything.
            status, out, err = self.run_shell(target='private-other', extra=block, temp=temp)
            self.assertEqual(status, 77, err)
            self.assertNotIn(b'survived', out)
            self.assertIn(b'blocked for 30 more minute', err)
            # Another address is not blocked.
            other = dict(block, SSH_CONNECTION='192.0.2.9 1234 192.0.2.2 22')
            self.assertEqual(self.run_shell(target='private-other', extra=other, temp=temp)[0], 0)
            # Without the option nothing is blocked.
            self.assertEqual(self.run_shell(target='private-other', temp=temp)[0], 0)

    def test_trusted_address(self):
        trust = dict(FOLDER_NOTICE_TRUST='192.0.2.5 192.0.2.1', FOLDER_NOTICE_BLOCK_MINUTES='30')
        status, out, err = self.run_shell(extra=trust)
        self.assertEqual(status, 0, err)
        self.assertIn(b'survived', out)
        self.assertIn(b'[PRIVATE DIRECTORY]', err)


class Ghost(unittest.TestCase):
    def test_ghost_on_wide_terminal(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / 'private').mkdir()
            for columns, shown in (('80', True), ('40', False)):
                env = dict(PATH='/usr/bin:/bin', HOME=temp, COLUMNS=columns, FOLDER_NOTICE_DIR='private',
                           FOLDER_NOTICE_LOG='0', HOOK=str(Path('notice.bash').resolve()))
                result = subprocess.run(['bash', '--norc', '--noprofile', '-i'], input='source "$HOOK"\ncd private\n',
                                        cwd=temp, env=env, capture_output=True, text=True)
                self.assertEqual('呪呪呪呪呪' in result.stderr, shown, result.stderr)
                self.assertIn('見ているぞ', result.stderr)


class Preview(unittest.TestCase):
    def test_preview_modes(self):
        import sys
        for args, bells, closed in [((), 1, True), (('--quiet', '--warning-only'), 0, False)]:
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, 'demo.py', *args],
                                        env=dict(PATH='/usr/bin:/bin', COLUMNS='80'),
                                        capture_output=True, check=True, timeout=15)
                self.assertEqual(result.stdout.count(b'\a'), bells)
                self.assertIn(b'ACCESS DENIED', result.stdout)
                self.assertIn('呪呪呪呪呪'.encode(), result.stdout)
                self.assertEqual(b'exit 77' in result.stdout, closed)
                self.assertNotIn(b'already been alerted', result.stdout)
                self.assertNotIn(b'exit 0', result.stdout)

    def test_missing_ghost(self):
        import shutil
        import sys
        with tempfile.TemporaryDirectory() as tmp:
            for file in ('notice.bash', 'demo.py'):
                shutil.copy(file, tmp)
            result = subprocess.run([sys.executable, 'demo.py', '--warning-only'],
                                    cwd=tmp, capture_output=True, check=True, timeout=15)
            self.assertIn(b'PRIVATE DIRECTORY', result.stdout)
            self.assertNotIn('呪呪呪呪呪'.encode(), result.stdout)
