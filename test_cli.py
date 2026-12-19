import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import access
from test_access import log, DIR
from shellsentry.scanner import snapshot


class TestCli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / 'root'
        self.root.mkdir()
        self.state = self.base / 'state'

    def invoke(self, command, *args, expected=0):
        result = subprocess.run([sys.executable, '-m', 'shellsentry', command, self.root,
                                 '--state', self.state, *args], capture_output=True, text=True,
                                env={'PATH': os.environ['PATH'], 'HOME': str(self.base)})
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stdout

    def test_candidate(self):
        (self.root / 'cache').mkdir()
        (self.root / 'cache' / 'skip').touch()
        (self.root / 'cache2').touch()
        self.invoke('baseline', '--exclude', 'cache')
        record = json.loads((self.state / 'baseline.json').read_bytes())
        self.assertEqual(list(record['files']), ['cache2'])
        self.invoke('baseline', expected=2)
        with self.assertRaises(ValueError):
            snapshot(self.root, ['../outside'])

    @unittest.skipUnless(all(shutil.which(c) for c in ('gpg', 'gpgv', 'gpgconf')), 'requires GnuPG')
    def test_offline_signature_and_tampering(self):
        home = self.base / 'offline'
        home.mkdir(mode=0o700)
        env = dict(PATH=os.environ['PATH'], GNUPGHOME=str(home), HOME=str(home))
        self.addCleanup(subprocess.run, ['gpgconf', '--kill', 'gpg-agent'], env=env)
        def gpg(*args):
            return subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '',
                                   *args], env=env, capture_output=True, check=True).stdout
        gpg('--quick-gen-key', 'Temporary Test <test@example.invalid>', 'ed25519', 'sign', '1d')
        fingerprint = next(line.split(':')[9] for line in gpg('--with-colons', '--list-keys')
                           .decode().splitlines() if line.startswith('fpr:'))
        gpg('--quick-add-key', fingerprint, 'cv25519', 'encr', '1d')
        keys = self.base / 'trusted.gpg'
        keys.write_bytes(gpg('--export'))
        self.invoke('baseline')
        path = self.state / 'baseline.json'
        gpg('--detach-sign', path)
        pin = self.base / 'baseline.sha256'
        pin.write_text('0' * 64)
        self.assertIn('approved release', subprocess.run(
            [sys.executable, '-m', 'shellsentry', 'status', self.root, '--state', self.state,
             '--keyring', keys], capture_output=True, text=True).stderr)
        pin.write_text(hashlib.sha256(path.read_bytes()).hexdigest())
        self.invoke('status', '--keyring', keys)
        (self.root / 'file').touch()
        before = set(self.state.iterdir())
        self.invoke('start', '--keyring', keys, '--once', '--dry-run', expected=1)
        self.assertEqual(before, set(self.state.iterdir()))
        public = self.base / 'public'
        public.mkdir(mode=0o700)
        public_env = dict(env, GNUPGHOME=str(public))
        self.addCleanup(subprocess.run, ['gpgconf', '--kill', 'gpg-agent'], env=public_env)
        subprocess.run(['gpg', '--batch', '--import', keys], env=public_env,
                       check=True, capture_output=True)
        from shellsentry.backup import backup, verify
        with patch.dict(os.environ, public_env, clear=True):
            backup(self.root, self.state, fingerprint)
        self.assertEqual(verify(self.state), 1)
        archive = next(self.state.glob('snapshot-*.gpg'))
        members = subprocess.run(['tar', '-tzf', '-'], input=gpg('--decrypt', archive),
                                 capture_output=True, check=True).stdout
        self.assertIn(b'root/file', members)
        from shellsentry.recovery import check
        real_run = subprocess.run
        def fake_remote(argv, **kwargs):
            if argv[0] == 'rclone':
                return shutil.copyfile(archive, argv[-1])
            return real_run(argv, **kwargs)
        with patch.dict(os.environ, env, clear=True), patch('subprocess.run', side_effect=fake_remote):
            check('vault:archive.gpg', hashlib.sha256(archive.read_bytes()).hexdigest())
            with self.assertRaises(ValueError):
                check('vault:archive.gpg', '0' * 64)
        path.write_bytes(path.read_bytes() + b' ')
        pin.write_text(hashlib.sha256(path.read_bytes()).hexdigest())
        self.invoke('start', '--keyring', keys, '--once', expected=2)

    def test_simulation(self):
        cfg = self.base / 'access.conf'
        cfg.write_text(f'WATCH_DIRS={DIR}\nDISCONNECT=1\nBACKUP_COMMAND=false\n')
        cfg.chmod(0o600)
        lines = log(commands=[('ls', DIR)])
        fixture = self.base / 'fixture'
        fixture.write_text(''.join(line.rstrip() + '\n' for line in lines))
        def replay(watcher, path, state):
            self.assertIsNone(state)
            for line in lines:
                watcher.feed(line)
            watcher.finish()
        for mode in (['--parse', str(fixture)], ['--dry-run']):
            with patch('sys.argv', ['access', '--config', str(cfg), *mode]), \
                 patch('access.audit.follow', side_effect=replay), patch('access.disconnect') as stop, \
                 patch('access.Backup.start') as start, patch('builtins.print') as output, \
                 patch('access.notify.Dispatcher') as dispatch:
                access.main()
                output.assert_called()
                stop.assert_not_called()
                start.assert_not_called()
                dispatch.assert_not_called()
