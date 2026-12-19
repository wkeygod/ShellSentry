<p align="center"><img src="logo.png" alt="ShellSentry: a ghost made of the kanji 呪, with the words 見ているぞ (I am watching you)" width="520"></p>

# ShellSentry

**By wkeygod** · 見ているぞ (*"I am watching you"*)

ShellSentry displays a red warning when you enter a protected folder in Bash. You can also enable SSH shell exit
with a temporary block, monitor file changes, save encrypted snapshots, and get an e-mail or Telegram alert with
the commands of any session, root included, that reaches the folder.
Run each component independently, on a system you administer.

| Feature | How it works |
| --- | --- |
| Red terminal warning | Bash checks the current folder at each prompt and shows the ghost |
| Optional SSH shell exit | Ends the current participating shell with status 77 |
| Optional block | Closes new shells from that SSH address for a number of minutes |
| Access alerts | auditd tells who reached the folder (computer name, address and port, MAC and maker, key or password, terminal) and the commands that follow |
| Disconnect | Optional: the session that reached the folder is ended at once, root included |
| Instant backup | Optional: the same moment, your backup command or an encrypted copy sent to Telegram (in parts) and Google Drive (rclone) |
| File monitoring | Compares SHA-256 hashes and file metadata against a baseline |
| Email and Telegram | Sends change counts without filenames |
| Encrypted snapshots | Encrypts a folder archive with a GPG public key |

## Preview the warning and SSH shell exit

Run `python3 demo.py` in the checkout. The preview uses a temporary directory
and a disposable Bash terminal with simulated SSH metadata. Only the child
shell closes. The preview disables logging, network lookups and blocking.
Use `--quiet` to suppress the terminal bell or `--warning-only` to keep the
child alive through the warning. Audible sound depends on terminal settings.
The ghost appears at widths of 60 columns or more when its file is available.

## Try it with dummy files

From this repository, using Python 3.11 or later and Bash 5.1 or later, run

```bash
demo=$(mktemp -d)
mkdir "$demo/project"
echo original > "$demo/project/example.txt"
python3 watch.py "$demo/project" --state "$demo/state" --once
echo changed > "$demo/project/example.txt"
python3 watch.py "$demo/project" --state "$demo/state" --once
```

The second check prints `{"example.txt": "modified"}` and exits with status 1.
An unchanged check exits with status 0. Check stderr for runtime errors, which
can also produce a nonzero exit status.

## Red warning in your own interactive Bash shell

```bash
FOLDER_NOTICE_DIR="$demo/project"
source ./notice.bash
cd "$demo/project"
```

The next prompt displays a bold red message. When the terminal is at least 60 columns wide, the ghost of
`ghost.txt` comes first. Set `FOLDER_NOTICE_GHOST=0` to show the text only.

> **[PRIVATE DIRECTORY] Authorized access only. 見ているぞ**
> Leave this folder if you do not have permission.
> \> Computer: laptop.local | SSH client: 192.0.2.7 47800 192.0.2.2 22 | TTY: /dev/pts/7
>
> ...I found you.
> Don't turn around.

The computer name comes from DNS or the local network (avahi). Set `FOLDER_NOTICE_DETAILS=0` to leave the
details out.

The warning repeats after you leave and reenter. Only shells that source the
hook participate. For persistent use, set the directory and source the hook
by absolute path in your own Bash configuration. Start a fresh shell to
remove the temporary hook. This does not display a popup in SFTP clients.

## Optional SSH shell exit

Warning only is the default. To test the exit option, start a disposable
interactive SSH login running Bash, outside the monitored directory. Save
any work first. Replace the example paths with your own.

```bash
FOLDER_NOTICE_DIR="$HOME/private-project"
FOLDER_NOTICE_EXIT_SSH=1
source "$HOME/ShellSentry/notice.bash"
cd "$FOLDER_NOTICE_DIR"
```

At the next prompt in that directory or a descendant, the hook prints
the red warning and exits the current Bash shell with status 77. When
this is the main SSH shell, its interactive session ends. A nested shell
can return to its parent. Other sessions and forwarded connections can
remain open. Set `FOLDER_NOTICE_EXIT_SSH=0` before entering to disable exit.

Only enable this in your own shell. It applies to every login that loads
it with the option set, including your own. It does not authenticate a
device or exempt trusted keys. It checks SSH environment variables and
terminal identity, which are not security boundaries. It does not send
a separate logout alert or trigger a backup.

### Block for a while, trust your own computer

```bash
FOLDER_NOTICE_BLOCK_MINUTES=30
FOLDER_NOTICE_TRUST="192.0.2.10"
```

With `FOLDER_NOTICE_BLOCK_MINUTES`, once the hook has closed a shell, every new SSH shell from that client
address that loads the hook is closed at once, with the minutes left, until the time is up. The mark is kept
per account in `~/.local/state/ShellSentry/blocked` (or `FOLDER_NOTICE_STATE`); delete it to lift a block.
Addresses in `FOLDER_NOTICE_TRUST` (separated by spaces) still see the warning but are never closed or blocked.
An address is easy to share or fake, so this only keeps you from locking yourself out: it proves nothing.
Keep a console or another administrator account that does not load the hook.

When `logger` is available, each warning also writes a `ShellSentry` line to the system log, which the access
alerts below use. Set `FOLDER_NOTICE_LOG=0` to turn it off.

## Monitor a real project

Use Python 3.11+ on Linux. The source checkout supports `python3 -m shellsentry`.
Installing the Python package also provides the `shellsentry` command. Keep
`watch.py` for unsigned demonstrations only. Use a fresh, private state directory
outside the monitored tree for each release.

```bash
root=/srv/project
state=/var/lib/shellsentry-monitor
keys=/etc/shellsentry/trusted.gpg
python3 -m shellsentry baseline "$root" --state "$state" --exclude cache
```

The candidate records exact root-relative exclusions, modes, owners, links and
SHA-256 digests. Exclusions prune subtrees from scans only. Independently
compare the candidate with a known-good release on an offline signing machine.
There, sign the reviewed bytes and export only the designated verification key.

```bash
gpg --local-user "$SIGNER" --detach-sign baseline.json
gpg --export "$SIGNER" > trusted.gpg
sha256sum baseline.json | cut -d " " -f 1 > baseline.sha256
```

Return `baseline.json.sig` beside the candidate. Provision the independently
authenticated public keyring outside writable state and the project, owned by
root. Put the approved lowercase digest in `baseline.sha256` beside the
keyring through the same trusted release channel. Existing installations
must supply this file before upgrading. Replace the digest only when approving
a release. Even an older valid signature fails if its bytes differ from the pin.
Anyone able to replace the pin can authorize a rollback. The monitor authenticates
the baseline at startup and retains it in memory. Restart after a release.

```bash
python3 -m shellsentry status "$root" --state "$state" --keyring "$keys"
python3 -m shellsentry start "$root" --state "$state" --keyring "$keys" --dry-run --once
python3 -m shellsentry start "$root" --state "$state" --keyring "$keys"
```

Status checks current integrity. Status and one-shot scans exit 0 for clean,
1 for differences and 2 for configuration or verification errors. Inotify
coalesces bursts before a full scan. The interval also triggers reconciliation
(default 60 seconds). Large trees cost more to rehash and transient changes
can disappear between scans. JSON logs go to stderr and rotating private files.

## Service templates and health checks

Review the units before use. The file service reads a root-owned mode 0600
`/etc/shellsentry/monitor.conf` based on `monitor.conf.example`. Both services
use the source layout shown in the access installation section. Give each
service a different HTTPS heartbeat URL with an independent missed-ping alert.
Allow for scan duration and jitter beyond NOTICE_HEARTBEAT_SECONDS (10800).
Pending alerts persist in private SQLite state. Each channel retries until
acknowledged. A crash between delivery and acknowledgement may repeat an
alert. At 256 distinct pending messages, duplicates still coalesce and new
messages are dropped with a local error. Protect the database like the audit
log. Pending alerts follow the current channel credentials on restart.
Retain the state directory across restarts and drain the queue before replacing
release state. Audit recovery requires retained, uncompressed numeric rotations.
First launch tails new events. Session memory does not survive restarts.

Provision the unprivileged `shellsentry-monitor` user and group with read and
traverse access to monitored files and ownership of the private monitor state.
Keep the keyring and digest readable but outside its write permissions.
Use the supplied verification instance drop-in for that account. The separate
access service still requires root for audit log and session operations.

The service sandbox limits writes to private temporary storage and the service
state directory. Use public-only GPG homes there for encryption and provision
rclone configuration separately. Test custom backup commands under these
restrictions. PrivateTmp hides host temporary paths. Review the optional
`audit/99-shellsentry-finalize.rules` separately, after testing all host rules.
Loading its final rule locks audit configuration until reboot.

## Optional notifications

Set environment variables privately before starting the monitor.

| Setting | Purpose |
| --- | --- |
| NOTICE_EMAIL | Recipient address |
| NOTICE_SMTP_HOST | Mail server to send through; without it, a configured local /usr/sbin/sendmail is used |
| NOTICE_SMTP_PORT | 465 (SSL, default) or 587 (STARTTLS) |
| NOTICE_SMTP_USER, NOTICE_SMTP_PASSWORD, NOTICE_FROM | Account of the mail server (for Gmail, an app password) |
| NOTICE_BOT_TOKEN | Telegram bot token |
| NOTICE_CHAT_ID | Destination Telegram chat ID |

Set both Telegram values together. Only counts of added, modified and deleted
entries go to the configured destinations. Delivery failures are reported on
stderr. Keep credentials out of Git, screenshots and shell history. Avoid
using secrets under a shared operating system account.

## Optional encrypted snapshots

Install GNU tar and GnuPG. Import the recipient's public key. Verify its full
fingerprint independently before using it. The program uses that exact
fingerprint as the trusted recipient. Keep the secret key on a separate
recovery machine.

```bash
python3 -m shellsentry start "$root" --state "$state" --keyring "$keys" \
  --recipient "$VERIFIED_FINGERPRINT"
```

While a difference persists, a successful snapshot limits subsequent snapshots
to one every three hours in that state directory. Each contains the **current**
folder, including hidden files, possibly already modified. Keep independent
known-good backups. No live database dump is taken. Monitor free space and
manage retention separately. To list an archive on the recovery machine, run

```bash
gpg --decrypt "$ARCHIVE" | tar -tzf -
```

Set RCLONE_REMOTE to a configured remote destination for encrypted copies.
Use a remote with independent retention controls. The daily template
`shellsentry-verify@.timer` takes instance `shellsentry-monitor` or `shellsentry`
for file or access snapshots respectively. Use it only where snapshots exist.
`python3 -m shellsentry verify --state "$state"` checks ciphertext sizes
and SHA-256 sidecars. Check timer failures and regularly test actual decryption
and restoration on an isolated recovery machine. Local sidecars cannot
authenticate an archive against a writer who can replace both files.

## Recovery machine only

The optional weekly `shellsentry-recovery.timer` checks a selected remote
archive on a separate machine. Keep decryption keys off monitored hosts.
The dedicated `shellsentry-recovery` account uses `/var/lib/shellsentry-recovery`
as HOME and needs noninteractive GPG decryption and read-only rclone access.
Provide `REMOTE_ARCHIVE` (a named rclone path ending in .gpg) and
`EXPECTED_SHA256` (the independently approved ciphertext digest) in root-only
`/etc/shellsentry/recovery.conf`. Update both to select the next archive.
Budget temporary space for the ciphertext. The check downloads the archive,
compares the digest and streams decryption into a tar listing. No archive
members are extracted. Monitor timer failures independently. This checks the
selected object only. Application-level restore drills remain necessary.

## Access alerts (root, auditd)

`access.py` reads the kernel audit log. It stays silent until a session from another computer, under any
account including root, **reaches** a protected folder: opens a file in it, runs a command in it, names it in a
command, or makes the red warning fire. Then it sends one alert (account, address, sign-in time and the ten
commands just before), then that session's commands about once a minute, then "Signed out.". Passwords written
inside a command (`-p…`, `--password=…`, `user:pass@`, `TOKEN=…`, Telegram tokens) are masked first.
Sessions that never touch the folder send nothing, and trusted computers send nothing at all: a listed address
**and**, when you list keys, the SSH key it signed in with. A password sign-in from a trusted address is reported.

The first alert says who it is:

```text
見ているぞ My project reached: root from 192.0.2.7
Account: root
Computer: laptop.local | SSH client: 192.0.2.7 port 47800 | TTY: /dev/pts/7
Network card (MAC): 90:e8:68:00:00:01 (maker from the IEEE list)
Signed in with: ED25519 key SHA256:... (the comment of that key in authorized_keys)
Signed in: 2026-12-16 17:00:00
Reached with: 17:00:05 [root] cat /srv/my-project/settings.py
Disconnected: 4 process(es) of this session stopped.
Backup: started now.
```

The MAC address and its maker are only known for a computer on the same local network.

| Setting | What it does |
| --- | --- |
| DISCONNECT=1 | Ends the session (every process of that login) the moment it reaches the folder. Not when the warning hook fired: the hook closes its own shell. Sessions without an SSH address (the server's own screen) are never ended. |
| BACKUP_COMMAND | Your own backup command, started the moment the folder is reached; `BACKUP_USER` runs it as that account |
| SNAPSHOT_RECIPIENT | Instead: ShellSentry makes an encrypted copy (GPG public key fingerprint) of `WATCH_DIRS` and `SNAPSHOT_INCLUDE` |
| BACKUP_PRE_COMMAND | Runs first, for example a database dump into a folder listed in `SNAPSHOT_INCLUDE` |
| RCLONE_REMOTE | Where the copy also goes, for example `gdrive:Backups` (configure rclone for root first) |
| BACKUP_GAP_MINUTES | At most one backup in this many minutes (default 10) |
| WATCH_FILES, HOOK_TAGS | Logs written by another warning script, and `logger -t` tags that mean a warning fired |
| TRAP_TAIL_LINES | How many last lines of each `WATCH_FILES` log go in the alerts (default 30) |

The encrypted copy goes to Telegram as one file, or in 45 MB parts `.001`, `.002`... when it is bigger
(a bot cannot send more than 50 MB). Join them with `cat name.0* > name`, then
`gpg --decrypt name | tar -tzf -` on the computer that holds the secret key.

Install as root (Debian / Ubuntu shown):

```bash
apt install auditd
install -d -m 755 /usr/local/lib/shellsentry/shellsentry
install -m 644 access.py watch.py /usr/local/lib/shellsentry/
install -m 644 shellsentry/*.py /usr/local/lib/shellsentry/shellsentry/
install -d -m 700 /etc/shellsentry && install -m 600 access.conf.example /etc/shellsentry/access.conf
nano /etc/shellsentry/access.conf          # folders, your address and key, Telegram / e-mail
python3 /usr/local/lib/shellsentry/access.py --rules > /etc/audit/rules.d/50-shellsentry.rules
augenrules --load
python3 /usr/local/lib/shellsentry/access.py --test-send
install -m 644 shellsentry-access.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now shellsentry-access
```

`--dry-run` prints the messages instead of sending them, `--parse FILE` shows what a saved audit log would
have sent. Both suppress disconnections, backup commands, uploads and notifications. The flag `--include-trusted` treats your own computer like any other, for testing.

Ending sessions is strong: list your own computer correctly and keep another way in (the server's screen or a
console), or you can disconnect yourself. The rules record every command typed in a login session, on the server's own disk, in `/var/log/audit`.
Tell the people who use the server. Command lines can hold secrets that the masking does not recognise, so
keep the audit log and the alert destinations private. The configuration file holds your bot token and mail
password: the program refuses to start unless it belongs to root with mode 600.

## Limitations

This is a warning and change detector. The prompt hook cannot stop file access before the next prompt,
noninteractive commands, SFTP, or access from shells that have not loaded it, and its block only applies to
shells that load it. The access alerts report, they do not stop anything; a command launched by a program
rather than typed is left out, and a session can stay quiet by not touching the folder. Root can modify or
disable every part of it, the audit rules included, so an alert that stops arriving is a reason to look.

## Recent improvements (December 2026)

- The first alert now carries the visitor's whole identity in one place: the computer name (including a
  Windows/NetBIOS name when the computer is on the same local network), the SSH client address and port, the
  network card (MAC) and its maker, whether a key or a password was used, and the command that reached the
  folder.
- A session opened with `sudo -i` or `su -` is now traced back to the real SSH login, instead of being reported
  as coming from the server itself.
- `access.py` remembers where each session came from for a few minutes, so a busy server no longer spends a large
  part of a processor core re-reading every process on every command.
- The lines quoted from a warning log (`WATCH_FILES` / `TRAP_TAIL_LINES`) are cleaned of colour and animation
  codes, and the most recent entry is always shown in full, so the alert stays readable.

## Tests

Run `python3 -m unittest -v` from the repository. Notification tests use mocks; the access tests use a made-up
audit log. `tools/make_logo.py` redraws `logo.png` from `ghost.txt` (needs Pillow and Noto Sans CJK).
