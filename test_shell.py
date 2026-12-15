"""Exercise interactive Bash with an isolated pseudo-terminal."""
import os
from pathlib import Path
import pty
import subprocess
import tempfile
import unittest


class ShellExit(unittest.TestCase):
    def run_shell(self, enabled='1', ssh=True, match=True, target='alias'):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'private/sub').mkdir(parents=True)
            (root / 'private-other').mkdir()
            (root / 'alias').symlink_to(root / 'private/sub')
            master, slave = pty.openpty()
            try:
                env = dict(PATH='/usr/bin:/bin', HOME=temp, PS1='test> ',
                           FOLDER_NOTICE_DIR=str(root / 'private'),
                           FOLDER_NOTICE_EXIT_SSH=enabled,
                           HOOK=str(Path('notice.bash').resolve()))
                if ssh:
                    env.update(SSH_CONNECTION='192.0.2.1 1234 192.0.2.2 22',
                               SSH_TTY=os.ttyname(slave) if match else '/dev/null')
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

    def test_stay(self):
        for options in [dict(enabled='0'), dict(ssh=False), dict(match=False),
                        dict(target='private-other')]:
            with self.subTest(options=options):
                status, out, err = self.run_shell(**options)
                self.assertEqual(status, 0, err)
                self.assertIn(b'survived', out)
                self.assertNotIn(b'closing this SSH shell', err)
