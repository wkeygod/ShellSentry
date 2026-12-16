"""ShellSentry access alerts: an e-mail / Telegram message when a session from another computer, under any account
(root too), reaches a protected folder; then that session's commands about once a minute, until it signs out.

A session "reaches" the folder when it opens a file inside it, runs a command inside it, names it in a command, or
when the red warning hook (notice.bash) fires. Sessions that never touch it send nothing. Trusted computers (address,
and SSH key when listed) send nothing. Passwords typed inside a command are masked before sending.

The first alert tells who it is: account, computer name, address and port, network card (MAC) and its maker, how they
signed in (password or which key), terminal. Optional, the same moment: a backup (your own command, or an encrypted
copy of the folders sent to Telegram in parts and to an rclone remote such as Google Drive), and DISCONNECT=1 ends
the session (not when the warning hook fired: the hook closes its own shell).

Reads the kernel audit log (auditd). Runs as root:
    python3 access.py --rules  > /etc/audit/rules.d/50-shellsentry.rules   (then: augenrules --load)
    python3 access.py --test-send       one test message
    python3 access.py                   watch (normally from shellsentry-access.service)
"""
import argparse
import os
from pathlib import Path
import pwd
import re
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import watch  # noqa: E402  (notify: e-mail and Telegram)

CONFIG = '/etc/shellsentry/access.conf'
AUDIT = '/var/log/audit/audit.log'
FLUSH_SECONDS = 60
BEFORE = 10                    # commands kept from before the session reached the folder
MAX_PER_FLUSH = 80
UNSET = '4294967295'
LOOK_AGAIN = 300              # seconds before the origin of a session not watched is looked up again
KEYS = ('shellsentry_cmd', 'shellsentry_read', 'shellsentry_trap')
STATE = '/var/lib/shellsentry'
TELEGRAM_PART = 45 * 1024 * 1024        # a Telegram bot cannot send a file over 50 MB
OUI_FILES = ('/usr/share/ieee-data/oui.txt', '/usr/share/misc/oui.txt')
SHELLS = {'bash', 'sh', 'dash', 'zsh', 'fish', 'ksh', 'sudo', 'su', 'sshd', 'sshd-session', 'screen', 'tmux',
          'login', 'script', 'doas', 'runuser'}
NOISE = re.compile(r'^(?:/usr/bin/lesspipe|lesspipe|dircolors|/usr/bin/dircolors|groups|locale-check|'
                   r'/usr/share/command-not-found)')
QUIET = re.compile(r'^(?:sleep [\d.]+|clear|tput\b.*|printf\b.*|stty\b.*)$')
PATH_HELPERS = {'realpath', 'basename', 'dirname', 'readlink'}      # the warning hook's own checks
HOST = socket.gethostname()

FIELD = re.compile(r'(\w+(?:\[\d+\])?)=("(?:[^"\\]|\\.)*"|\S+)')
EVENT = re.compile(r'msg=audit\((\d+)\.\d+:(\d+)\)')
ACCEPTED = re.compile(r'Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: [^\s:]+)?(?:: (\S+) (SHA256:\S+))?')
SECRETS = [
    (re.compile(r'(?i)((?:^|\s)-p)(?=\S)\S+'), r'\1***'),                                  # mysql -pSECRET
    (re.compile(r'(?i)(--?(?:password|passwd|pass|pwd|token|secret|api-?key|key)(?:=|\s+))\S+'), r'\1***'),
    (re.compile(r'(?i)(\b(\w*(?:password|passwd|pass|pwd|token|secret|apikey|api_key)\w*)\s*[=:]\s*)(\S+)'),
     lambda m: m.group(0) if m.group(2) in ('PWD', 'OLDPWD') and m.group(3).startswith('/') else m.group(1) + '***'),
    (re.compile(r'(?i)(sshpass\s+-p\s*)\S+'), r'\1***'),
    (re.compile(r'(?i)(identified\s+by\s+)(\'[^\']*\'|"[^"]*"|\S+)'), r'\1***'),
    (re.compile(r'(?i)(\s-u\s+[^:\s]+:)\S+'), r'\1***'),                                    # curl -u user:pass
    (re.compile(r'(://[^:/\s@]+:)[^@\s]+@'), r'\1***@'),                                    # scheme://user:pass@
    (re.compile(r'(?i)(bot)\d{6,}:[\w-]{20,}'), r'\1***'),                                  # Telegram bot tokens
]


def mask(text):
    for rx, rep in SECRETS:
        text = rx.sub(rep, text)
    return text


def read_config(path):
    """KEY=VALUE lines. The file holds secrets: it must belong to root and be readable by root only."""
    info = os.stat(path)
    if info.st_mode & 0o077 or (os.geteuid() == 0 and info.st_uid != 0):
        raise SystemExit(f'{path}: make it owned by root with mode 600')
    cfg = {}
    with open(path, encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


class Config:
    def __init__(self, cfg):
        self.name = cfg.get('NAME') or 'Protected folder'
        self.dirs = tuple(os.path.normpath(d) for d in cfg.get('WATCH_DIRS', '').split(':') if d.startswith('/'))
        if not self.dirs:
            raise SystemExit('WATCH_DIRS: give at least one absolute folder (several: separated by :)')
        words = [w.strip() for w in re.split(r'[,\s]+', cfg.get('WATCH_WORDS', '')) if w.strip()]
        words = words or [os.path.basename(d) for d in self.dirs]
        self.words = re.compile('|'.join(re.escape(w) for w in words), re.I)
        self.addrs = set(re.split(r'[,\s]+', cfg.get('TRUSTED_ADDRS', '').strip())) - {''}
        self.keys = set(re.split(r'[,\s]+', cfg.get('TRUSTED_KEYS', '').strip())) - {''}
        tags = [t for t in re.split(r'[,\s]+', cfg.get('HOOK_TAGS', 'ShellSentry')) if t]
        self.hook = re.compile(r'^logger (?:.* )?-t (?:' + '|'.join(re.escape(t) for t in tags) + r')\b')
        self.files = tuple(f for f in cfg.get('WATCH_FILES', '').split(':') if f.startswith('/'))
        self.disconnect = cfg.get('DISCONNECT', '0') == '1'
        self.trap_lines = int(cfg.get('TRAP_TAIL_LINES') or 30)
        self.backup = Backup(cfg)
        for k, v in cfg.items():                       # e-mail / Telegram settings for watch.notify
            if k.startswith('NOTICE_'):
                os.environ[k] = v

    def rules(self):
        out = ['## ShellSentry access alerts (generated by access.py --rules)',
               '-a always,exit -F arch=b64 -S execve -F auid!=unset -k shellsentry_cmd',
               '-a always,exit -F arch=b32 -S execve -F auid!=unset -k shellsentry_cmd']
        for d in self.dirs:
            out.append(f'-a always,exit -F arch=b64 -S open,openat,openat2 -F dir={d} -F auid!=unset -k shellsentry_read')
        for f in self.files:                           # a trap log written = the warning fired
            out.append(f'-w {f} -p wa -k shellsentry_trap')
        return '\n'.join(out) + '\n'


def signin(pid):
    """How the session's sshd process let them in (journal): {'method', 'port', 'key_type', 'key'}, or {}."""
    if not str(pid).isdigit():
        return {}
    for _ in range(4):
        try:
            out = subprocess.run(['journalctl', f'_PID={pid}', '--no-pager', '-o', 'cat', '--since', '-1d'],
                                 capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            out = ''
        m = ACCEPTED.search(out)
        if m:
            return {'method': m.group(1), 'port': m.group(4), 'key_type': m.group(5), 'key': m.group(6)}
        time.sleep(0.5)
    return {}


def key_of(pid):
    return signin(pid).get('key')


def lookup(command):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=3).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ''


def computer_name(addr):
    """Its name on the network: DNS first, then the local network (.local, avahi), then the Windows name (NetBIOS),
    else ''. An SSH client never sends its computer's name: only what the computer announces on the network is known."""
    for command in (['getent', 'hosts', addr], ['avahi-resolve', '-a', addr]):
        parts = lookup(command).split()
        if len(parts) >= 2 and parts[0] == addr and parts[1] != addr:
            return parts[1]
    for line in lookup(['nmblookup', '-A', addr]).splitlines():
        m = re.match(r'\s+(\S+)\s+<00>\s+-\s+(?!<GROUP>)', line)
        if m:
            return f'{m.group(1)} (Windows name)'
    return ''


def mac_of(addr):
    m = re.search(r'\blladdr (\S+)', lookup(['ip', 'neigh', 'show', 'to', addr]))
    return m.group(1).lower() if m else ''


def maker_of(mac):
    prefix = mac[:8].upper().replace(':', '-')
    for path in OUI_FILES:
        try:
            with open(path, encoding='utf-8', errors='replace') as fh:
                for line in fh:
                    if line.startswith(prefix) and '(hex)' in line:
                        return line.split('(hex)', 1)[1].strip()
        except OSError:
            continue
    return ''


def key_label(account, fingerprint):
    """The comment written next to that key in the account's authorized_keys (often the computer's name)."""
    try:
        home = pwd.getpwnam(account).pw_dir
    except KeyError:
        return ''
    for line in lookup(['ssh-keygen', '-lf', os.path.join(home, '.ssh', 'authorized_keys')]).splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == fingerprint:
            return ' '.join(parts[2:]).rsplit(' (', 1)[0]
    return ''


def details(s):
    """The lines that tell who it is."""
    addr = s['addr']
    remote = s.get('remote')
    login = signin(s.get('sshd')) if remote else {}
    port = login.get('port') or s.get('port') or '?'
    lines = [f"Account: {s['acct']}"]
    if remote:
        name = computer_name(addr)
        mac = mac_of(addr)
        lines.append(f"Computer: {name or 'name unknown'} | SSH client: {addr} port {port} | TTY: {s.get('tty') or '?'}")
        if mac:
            lines.append(f"Network card (MAC): {mac} ({maker_of(mac) or 'maker unknown'})")
        if login.get('key'):
            label = key_label(s['acct'], login['key'])
            lines.append(f"Signed in with: {login.get('key_type') or ''} key {login['key']}" + (f' ({label})' if label else ''))
        elif login.get('method'):
            lines.append(f"Signed in with: {login['method']}")
    else:
        lines.append(f"From: {addr} | TTY: {s.get('tty') or '?'}")
    lines.append(f"Signed in: {s['start']}")
    if remote:
        s['name'] = name
    return lines


def disconnect(ses):
    """End every process of this login session (audit session id). Returns how many were stopped."""
    if not ses.isdigit() or ses == UNSET:
        return 0
    stopped, me = 0, os.getpid()
    for pid in os.listdir('/proc'):
        if not pid.isdigit() or int(pid) in (1, me):
            continue
        try:
            with open(f'/proc/{pid}/sessionid', encoding='ascii') as fh:
                if fh.read().strip() != ses:
                    continue
            os.kill(int(pid), signal.SIGKILL)
            stopped += 1
        except OSError:
            continue
    return stopped


def tail(path, n):
    """The last n lines of a file (like tail -n), [] when it cannot be read."""
    try:
        with open(path, 'rb') as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - 256 * 1024))
            return fh.read().decode('utf-8', 'replace').splitlines()[-n:] if n > 0 else []
    except OSError:
        return []


ANSI = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]|\[[0-9;]*m')


def clean(lines):
    """Log lines without colour codes and without the warning's animation (lines with no letters or digits)."""
    out = []
    for ln in lines:
        ln = ANSI.sub('', ln).rstrip()
        if len(re.findall(r'[A-Za-z0-9]', ln)) >= 2:
            out.append(ln)
    return out


def split_file(path, size=TELEGRAM_PART):
    """The file itself when small enough, else parts name.001, name.002... (join: cat name.0* > name)."""
    if os.path.getsize(path) <= size:
        return [path]
    parts = []
    with open(path, 'rb') as src:
        while True:
            chunk = src.read(size)
            if not chunk:
                break
            part = f'{path}.{len(parts) + 1:03d}'
            with open(part, 'wb') as out:
                out.write(chunk)
            parts.append(part)
    return parts


def telegram_file(path, caption):
    token, chat = os.getenv('NOTICE_BOT_TOKEN', ''), os.getenv('NOTICE_CHAT_ID', '')
    if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', token) or not chat:
        return False
    try:                       # curl reads the address with the token from stdin: it never shows in the process list
        out = subprocess.run(['curl', '-sS', '-m', '1200', '-K', '-', '--form-string', f'chat_id={chat}',
                              '--form-string', f'caption={caption[:1000]}', '-F', f'document=@{path}'],
                             input=f'url = "https://api.telegram.org/bot{token}/sendDocument"\n',
                             capture_output=True, text=True, timeout=1300).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return '"ok":true' in out


class Backup:
    """A backup the moment a session reaches the folder, at most one every BACKUP_GAP_MINUTES (default 10).
    BACKUP_COMMAND = your own backup command (run as BACKUP_USER when set); otherwise, with SNAPSHOT_RECIPIENT (a GPG
    key fingerprint), an encrypted copy of WATCH_DIRS and SNAPSHOT_INCLUDE, after BACKUP_PRE_COMMAND (a database dump
    for example), sent to Telegram (in 45 MB parts) and to RCLONE_REMOTE, the last SNAPSHOT_KEEP kept here."""

    def __init__(self, cfg):
        self.command = cfg.get('BACKUP_COMMAND', '')
        self.user = cfg.get('BACKUP_USER', '')
        self.recipient = cfg.get('SNAPSHOT_RECIPIENT', '')
        if self.recipient and not re.fullmatch(r'[a-fA-F0-9]{40}|[a-fA-F0-9]{64}', self.recipient):
            raise SystemExit('SNAPSHOT_RECIPIENT: give the full fingerprint of a GPG public key')
        self.pre = cfg.get('BACKUP_PRE_COMMAND', '')
        self.paths = [d for d in cfg.get('WATCH_DIRS', '').split(':') + cfg.get('SNAPSHOT_INCLUDE', '').split(':')
                      if d.startswith('/')]
        self.remote = cfg.get('RCLONE_REMOTE', '')
        self.keep = int(cfg.get('SNAPSHOT_KEEP') or 10)
        self.gap = float(cfg.get('BACKUP_GAP_MINUTES') or 10) * 60
        self.state = Path(cfg.get('STATE_DIR') or STATE)
        self.last, self.running = 0.0, None

    @property
    def enabled(self):
        return bool(self.command or self.recipient)

    def start(self, report):
        """Starts it in the background; returns the sentence for the alert."""
        if not self.enabled:
            return ''
        if self.running and self.running.is_alive():
            return 'Backup: one is already running.'
        if time.time() - self.last < self.gap:
            return f'Backup: the last one started less than {int(self.gap // 60)} minutes ago.'
        self.last = time.time()
        self.running = threading.Thread(target=self.run, args=(report,), daemon=True)
        self.running.start()
        return 'Backup: started now.'

    def run(self, report):
        try:
            self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
            report(*(self.run_command() if self.command else self.snapshot()))
        except Exception as e:                          # a backup problem must never stop the watcher
            report('Backup FAILED', f'{type(e).__name__}: {str(e)[:300]}')

    def run_command(self):
        argv = shlex.split(self.command)
        cwd = None
        if self.user:
            home = pwd.getpwnam(self.user).pw_dir
            argv = ['runuser', '-u', self.user, '--', 'env', '-i', f'HOME={home}', f'USER={self.user}',
                    f'LOGNAME={self.user}', 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'] + argv
            cwd = home
        with open(self.state / 'backup.log', 'a', encoding='utf-8') as log:
            log.write(f'\n=== {time.strftime("%Y-%m-%d %H:%M:%S")} {self.command}\n')
            log.flush()
            code = subprocess.run(argv, stdout=log, stderr=log, stdin=subprocess.DEVNULL, cwd=cwd,
                                  timeout=3 * 3600).returncode
            tail = ''
        try:
            tail = '\n'.join((self.state / 'backup.log').read_text(errors='replace').splitlines()[-8:])
        except OSError:
            pass
        return (f"Backup {'finished' if code == 0 else 'FAILED'} (exit {code})", mask(tail))

    def snapshot(self):
        if self.pre:
            subprocess.run(self.pre, shell=True, check=True, timeout=1800, stdin=subprocess.DEVNULL)
        name = f'shellsentry-{HOST}-{time.strftime("%Y%m%d-%H%M%S")}.tar.gz.gpg'
        out = self.state / 'snapshots' / name
        out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        rel = [p.lstrip('/') for p in self.paths if os.path.exists(p)]
        with subprocess.Popen(['tar', '-C', '/', '-czf', '-', '--', *rel], stdout=subprocess.PIPE) as tar:
            try:
                subprocess.run(['gpg', '--batch', '--yes', '--trust-model', 'always', '--recipient', self.recipient,
                                '--output', str(out), '--encrypt'], stdin=tar.stdout, check=True, timeout=3 * 3600)
            finally:
                tar.stdout.close()
            if tar.wait() not in (0, 1):                # 1 = a file changed while it was read
                raise OSError('tar could not read the folders')
        size = out.stat().st_size
        lines = [f'{name} ({size / 1048576:.1f} MB, encrypted for {self.recipient[-16:]})']
        parts = split_file(str(out))
        if os.getenv('NOTICE_BOT_TOKEN'):
            ok = sum(telegram_file(p, f'{name} part {i}/{len(parts)}' if len(parts) > 1 else name)
                     for i, p in enumerate(parts, 1))
            lines.append(f'Telegram: {ok} of {len(parts)} file(s) sent' + (' (join: cat name.0* > name)' if len(parts) > 1 else ''))
        for p in parts:
            if p != str(out):
                os.remove(p)
        if self.remote:
            r = subprocess.run(['rclone', 'copy', str(out), self.remote], capture_output=True, text=True, timeout=3 * 3600)
            lines.append(f'{self.remote}: ' + ('copied' if r.returncode == 0 else f'FAILED (exit {r.returncode})'))
        old = sorted(out.parent.glob('shellsentry-*.gpg'))[:-self.keep]
        for f in old:
            f.unlink()
        return 'Backup made', '\n'.join(lines)


def fields(line):
    out = {}
    for k, v in FIELD.findall(line):
        out.setdefault(k, v)
    inner = re.search(r"msg='([^']*)'", line)           # USER_* records carry their details inside msg='...'
    if inner:
        for k, v in FIELD.findall(inner.group(1)):
            out[k] = v
    return out


def unq(v):
    if v is None or v == '(null)':
        return ''
    if v.startswith('"') and v.endswith('"'):
        return v[1:-1]
    if re.fullmatch(r'(?:[0-9A-F]{2})+', v):            # an argument with spaces or odd bytes comes in hex
        try:
            return bytes.fromhex(v).decode('utf-8', 'replace')
        except ValueError:
            return v
    return v


def argv(f):
    args = []
    for i in range(int(f.get('argc', '0') or 0)):
        if f'a{i}' in f:
            args.append(unq(f[f'a{i}']))
        else:                                            # a long argument comes in pieces a2[0], a2[1]...
            parts, j = [], 0
            while f'a{i}[{j}]' in f:
                parts.append(unq(f[f'a{i}[{j}]']))
                j += 1
            args.append(''.join(parts))
    return ' '.join(a if a and not re.search(r'\s', a) else repr(a) for a in args)


def parent_name(ppid):
    try:
        with open(f'/proc/{ppid}/comm', encoding='utf-8') as fh:
            return fh.read().strip()
    except OSError:
        return None


def logind(ses):
    """What systemd-logind knows of the login session (its number is the audit session number)."""
    if not str(ses).isdigit() or ses == UNSET:
        return {}
    out = lookup(['loginctl', 'show-session', ses, '-p', 'RemoteHost', '-p', 'Remote', '-p', 'Leader', '-p', 'Timestamp'])
    return dict(line.split('=', 1) for line in out.splitlines() if '=' in line)


def session_origin(ses):
    """For a session the watcher did not see open: (SSH client address, its sshd pid, client port, sign-in time)."""
    addr, sshd, port = None, None, None
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        try:
            with open(f'/proc/{pid}/sessionid', encoding='ascii') as fh:
                if fh.read().strip() != ses:
                    continue
            with open(f'/proc/{pid}/comm', encoding='utf-8') as fh:
                if fh.read().strip().startswith('sshd'):
                    sshd = sshd or pid
            if addr is None:
                with open(f'/proc/{pid}/environ', 'rb') as fh:
                    for item in fh.read().split(b'\0'):
                        if item.startswith((b'SSH_CONNECTION=', b'SSH_CLIENT=')):
                            value = item.split(b'=', 1)[1].split()
                            addr, port = value[0].decode(), value[1].decode()
        except (OSError, IndexError, UnicodeDecodeError):
            continue
    info = logind(ses)                  # sudo -i / su - start with a clean environment: logind still knows
    if addr is None and info.get('RemoteHost') and info.get('Remote', 'yes') == 'yes':
        addr = info['RemoteHost']
    if addr and not sshd and info.get('Leader', '0') != '0':
        sshd = info['Leader']
    return addr, sshd, port, info.get('Timestamp') or None


def user_name(uid):
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError):
        return str(uid)


class Watcher:
    def __init__(self, conf, send=None, include_trusted=False, live=True):
        self.conf, self.include_trusted, self.live = conf, include_trusted, live
        self.send = send or (lambda subject, text: watch.notify(text, subject))
        self.sessions = {}
        self.origins = {}                    # session -> (address, sshd pid, sign-in time) of every SSH login seen
        self.looked = {}                     # session -> (when, session_origin answer): /proc is not scanned each time
        self.event, self.parts = None, []

    def trusted(self, addr, pid):
        """Trusted = a listed address, AND a listed SSH key when keys are listed (a password sign-in is not)."""
        if self.include_trusted or addr not in self.conf.addrs:
            return False
        return not self.conf.keys or key_of(pid) in self.conf.keys

    def new(self, addr, acct, start, sshd=None, remote=True, port=None):
        return {'addr': addr, 'acct': acct, 'start': start, 'cmds': [], 'before': [], 'hit': False,
                'last': time.time(), 'skip': False, 'sshd': sshd, 'remote': remote, 'port': port, 'tty': ''}

    def handle(self, recs):
        if not recs:
            return
        kinds = {r['type']: r for r in recs}
        at = time.localtime(recs[0].get('ts') or time.time())
        clock = time.strftime('%H:%M:%S', at)
        start = kinds.get('USER_START')
        if start and start.get('op', '').strip('"') == 'PAM:session_open':
            ses, addr = start.get('ses', ''), unq(start.get('addr', '?'))
            if ses and ses != UNSET and 'sshd' in unq(start.get('exe', '')):
                self.origins[ses] = (addr, start.get('pid'), time.strftime('%Y-%m-%d %H:%M:%S', at))
            if ses and ses != UNSET and ses not in self.sessions and 'sshd' in unq(start.get('exe', '')):
                if addr in ('?', '', '::1', '127.0.0.1') or self.trusted(addr, start.get('pid')):
                    self.sessions[ses] = {'skip': True}
                else:
                    self.sessions[ses] = self.new(addr, unq(start.get('acct', '?')),
                                                  time.strftime('%Y-%m-%d %H:%M:%S', at), sshd=start.get('pid'))
            return
        end = kinds.get('USER_END')
        if end and end.get('op', '').strip('"') == 'PAM:session_close':
            if 'sshd' not in unq(end.get('exe', '')):
                return                       # sudo / su ending inside the login: the SSH session goes on
            self.origins.pop(end.get('ses', ''), None)
            s = self.sessions.pop(end.get('ses', ''), None)
            if s and not s['skip'] and s['hit']:
                self.flush(end.get('ses', ''), s, closing=True)
            return
        sc, ex = kinds.get('SYSCALL'), kinds.get('EXECVE')
        key = (sc or {}).get('key', '').strip('"')
        if not sc or key not in KEYS:
            return
        ses = sc.get('ses', '')
        s = self.sessions.get(ses)
        if s is None:
            tty = sc.get('tty', '(none)')
            if ses in self.origins:
                origin, sshd, began = self.origins[ses]
                port = None
            else:
                when, found = self.looked.get(ses, (0, None))
                if found is None or time.time() - when > LOOK_AGAIN:
                    found = session_origin(ses) if self.live else (None, None, None, None)
                    self.looked[ses] = (time.time(), found)
                origin, sshd, port, began = found
            if origin in ('?', '', '::1', '127.0.0.1'):
                origin = None
            if origin and self.trusted(origin, sshd):
                self.sessions[ses] = {'skip': True}
                return
            if not origin and not tty.startswith(('pts', 'tty')):
                return                       # never seen opening, no SSH, no terminal: a service or a timer
            s = self.sessions[ses] = self.new(origin or 'this server itself (no SSH)', user_name(sc.get('auid', '')),
                                              began or 'before the watcher started', sshd=sshd, remote=bool(origin),
                                              port=port)
        if s['skip']:
            return
        tty = sc.get('tty', '')
        if not s['tty'] and tty.startswith(('pts', 'tty')):
            s['tty'] = '/dev/' + tty.replace('pts', 'pts/', 1) if tty.startswith('pts') else '/dev/' + tty
        if key == 'shellsentry_trap':
            if not s['hit']:
                typed = self.trap_typed()
                self.reach(ses, s, f'{clock} the warning fired (someone entered the folder)'
                           + (f'\n{typed}' if typed else ''), hook=True)
            else:
                s['trap'] = True             # the warning wrote again: its log goes with the next message
            return
        if key == 'shellsentry_read':
            if not s['hit']:
                what = unq(next((r.get('name') for r in recs if r['type'] == 'PATH' and r.get('name')), None) or '')
                prog = unq(sc.get('exe', '')) or unq(sc.get('comm', ''))
                self.reach(ses, s, f'{clock} {prog} opened {what or "a file"}')
            return
        if sc.get('success') != 'yes' or not ex:
            return
        parent = parent_name(sc.get('ppid', '')) if self.live else None
        if parent is not None and parent not in SHELLS:
            return                           # started by another program, not typed
        cmd = argv(ex)
        if not cmd or NOISE.match(cmd) or QUIET.match(cmd):
            return
        who, login = user_name(sc.get('uid', '')), user_name(sc.get('auid', ''))
        cwd = unq(kinds.get('CWD', {}).get('cwd', ''))
        as_ = f'[{who}]' if who == login else f'[{login} as {who}]'
        line = f'{clock} {as_} {mask(cmd)[:400]}' + (f'   (in {cwd})' if cwd else '')
        prog = os.path.basename(cmd.split(' ', 1)[0].strip("'"))
        inside = any(cwd == d or cwd.startswith(d + '/') for d in self.conf.dirs)
        if s['hit']:
            s['cmds'].append(line)
        elif self.conf.hook.match(cmd):
            self.reach(ses, s, f'{clock} the red warning fired (someone entered the folder)', hook=True)
        elif inside or (self.conf.words.search(cmd) and prog not in PATH_HELPERS):
            self.reach(ses, s, line)
        else:
            s['before'] = (s['before'] + [line])[-BEFORE:]

    def reach(self, ses, s, line, hook=False):
        s['hit'], s['last'] = True, time.time()
        earlier, s['before'] = s['before'], []
        who = details(s) if self.live else [f"Account: {s['acct']}", f"From: {s['addr']}", f"Signed in: {s['start']}"]
        actions = []
        if self.conf.disconnect and s.get('remote') and not hook:
            n = disconnect(ses) if self.live else 0
            actions.append(f'Disconnected: {n} process(es) of this session stopped.' if self.live else 'Disconnected.')
        said = self.conf.backup.start(lambda title, text: self.send(
            f"{title}: {self.conf.name}", f"Server: {HOST}\nAfter: {s['acct']} from {s['addr']}\n\n{text}"))
        if said:
            actions.append(said)
        self.send(f"見ているぞ {self.conf.name} reached: {s['acct']} from {s['addr']}",
                  f"Server: {HOST}\n" + '\n'.join(who) + f"\nSession: {ses}\n\n"
                  + (('Just before:\n' + '\n'.join(earlier) + '\n\n') if earlier else '')
                  + 'Reached with:\n' + line + '\n\n'
                  + ('\n'.join(actions) + '\n\n' if actions else '')
                  + self.trap_log()
                  + 'The next commands of this session will follow.')

    def trap_typed(self):
        """From the newest warning entry ('=== TRAP ...' then '  Key: value | Key: value' lines): what they typed."""
        for _ in range(3 if self.live else 1):          # the warning may still be writing its entry
            for f in self.conf.files:
                lines = clean(tail(f, 400))
                heads = [i for i, ln in enumerate(lines) if ln.startswith('=== TRAP') or ln == '===']
                if not heads:
                    continue
                info = {}
                for ln in lines[heads[-1] + 1:]:
                    for part in ln.split(' | '):
                        k, sep, v = part.strip().partition(': ')
                        if sep:
                            info.setdefault(k, v.strip())
                if info.get('AttemptedCmd'):
                    where = [x for x in (f"in {info['PWD']}" if info.get('PWD', '').startswith('/') else '',
                                         f"from: {info['ParentCmd']}" if info.get('ParentCmd') not in (None, '', 'unknown')
                                         else '') if x]
                    return mask(f"Typed: {info['AttemptedCmd']}" + (f"   ({', '.join(where)})" if where else ''))[:400]
            if self.live:
                time.sleep(0.5)
        return ''

    def trap_log(self):
        """The last lines of each WATCH_FILES log (what the warning wrote), passwords masked, screen effects left out."""
        out = ''
        for f in self.conf.files:
            lines = clean(tail(f, 2000))
            heads = [i for i, ln in enumerate(lines) if ln.startswith('=== TRAP')]
            newest = len(lines) - heads[-1] if heads else 0      # the newest entry is always shown whole
            lines = lines[-min(max(self.conf.trap_lines, newest), 150):]
            if lines:
                out += f'Warning log {f} (last {len(lines)} lines):\n' + '\n'.join(mask(ln)[:300] for ln in lines) + '\n\n'
        return out

    def flush(self, ses, s, closing=False):
        lines, s['cmds'] = s['cmds'], []
        s['last'] = time.time()
        folded = []                          # the same command again and again: one line "×N"
        for ln in lines:
            if folded and folded[-1][0][9:] == ln[9:]:
                folded[-1][1] += 1
            else:
                folded.append([ln, 1])
        shown = [ln + (f'   ×{n}' if n > 1 else '') for ln, n in folded]
        more = len(shown) - MAX_PER_FLUSH
        shown = shown[:MAX_PER_FLUSH] + ([f'... and {more} more lines'] if more > 0 else [])
        log = self.trap_log() if s.pop('trap', False) else ''
        if not shown and not closing and not log:
            return
        where = s['addr'] + (f" ({s['name']})" if s.get('name') else '')
        self.send(f"{self.conf.name}, commands: {s['acct']} from {where}",
                  f"Server: {HOST}\nAccount: {s['acct']}  From: {where}  Session: {ses}\n\n"
                  + ('\n'.join(shown) if shown else '(no other command)') + ('\nSigned out.' if closing else '')
                  + ('\n\n' + log.rstrip() if log else ''))

    def tick(self):
        now = time.time()
        for ses in [k for k, (when, _) in self.looked.items() if now - when > LOOK_AGAIN]:
            del self.looked[ses]
        for ses, s in list(self.sessions.items()):
            if (not s.get('skip') and s.get('hit') and (s['cmds'] or s.get('trap'))
                    and time.time() - s['last'] >= FLUSH_SECONDS):
                self.flush(ses, s)

    def feed(self, line):
        m = EVENT.search(line)
        if not m:
            return
        t = re.match(r'type=(\w+)', line)
        rec = fields(line)
        rec['type'], rec['ts'] = (t.group(1) if t else ''), int(m.group(1))
        if self.event is not None and m.group(2) != self.event:
            self.handle(self.parts)
            self.parts = []
        self.event = m.group(2)
        if rec['type'] == 'EOE':
            self.handle(self.parts)
            self.parts, self.event = [], None
        else:
            self.parts.append(rec)

    def finish(self):
        if self.parts:
            self.handle(self.parts)
            self.parts, self.event = [], None

    def follow(self, path=AUDIT):
        fh, ino, from_start = None, None, False
        while True:
            try:
                st = os.stat(path)
                if fh is None or st.st_ino != ino or st.st_size < fh.tell():
                    if fh:
                        fh.close()
                    fh, ino = open(path, encoding='utf-8', errors='replace'), st.st_ino
                    if not from_start:
                        fh.seek(0, os.SEEK_END)
                    from_start = True        # after a log rotation the new file is read from its start
                line = fh.readline()
                if line:
                    self.feed(line)
                    continue
                self.finish()
            except OSError:
                fh = None
            self.tick()
            time.sleep(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=CONFIG)
    parser.add_argument('--rules', action='store_true', help='print the auditd rules for the folders')
    parser.add_argument('--test-send', action='store_true', help='send one test message')
    parser.add_argument('--parse', metavar='FILE', help='show what a saved audit log would send (sends nothing)')
    parser.add_argument('--dry-run', action='store_true', help='watch, but print messages instead of sending')
    parser.add_argument('--include-trusted', action='store_true', help='treat trusted computers like any other')
    args = parser.parse_args()
    conf = Config(read_config(args.config))
    if args.rules:
        print(conf.rules(), end='')
        return 0
    if args.test_send:
        ok = watch.notify(f'Server: {HOST}\nYou will be told when someone reaches {conf.name}.',
                          f'ShellSentry test: {conf.name}')
        return 0 if ok else 1
    show = lambda subject, text: print(f'--- {subject}\n{text}\n', flush=True)  # noqa: E731
    if args.parse:
        w = Watcher(conf, send=show, include_trusted=args.include_trusted, live=False)
        with open(args.parse, encoding='utf-8', errors='replace') as fh:
            for line in fh:
                w.feed(line)
        w.finish()
        for ses, s in list(w.sessions.items()):
            if not s.get('skip') and s.get('hit'):
                w.flush(ses, s, closing=True)
        return 0
    Watcher(conf, send=show if args.dry_run else None, include_trusted=args.include_trusted).follow()


if __name__ == '__main__':
    sys.exit(main())
