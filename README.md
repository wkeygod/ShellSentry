# ShellSentry

**By wkeygod**

ShellSentry displays a red warning when you enter a protected folder in Bash. You can also enable SSH shell exit, monitor file changes, and save encrypted snapshots.
Run either component independently, as a regular user on a system you administer.

| Feature | How it works |
| --- | --- |
| Red terminal warning | Bash checks the current folder at each prompt |
| Optional SSH shell exit | Ends the current participating shell with status 77 |
| File monitoring | Compares SHA-256 hashes and file metadata against a baseline |
| Email and Telegram | Sends change counts without filenames |
| Encrypted snapshots | Encrypts a folder archive with a GPG public key |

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

The next prompt displays a bold red message.

> **[PRIVATE DIRECTORY] Authorized access only.**
> Leave this folder if you do not have permission.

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

## Monitor a real project

Start from files you have independently verified. Use a private state directory
outside the project, with a different directory for each baseline.

```bash
python3 watch.py "$HOME/project" --state "$HOME/.local/state/ShellSentry/project" --interval 60
```

The first scan saves a baseline. Later scans compare file hashes, owners,
groups, modes, symlink targets and directory entries. The monitor prints
changed paths locally. Stop it with Ctrl+C. After reviewing an intentional
release, start with a new state directory to establish a new baseline.

Scanning reads every regular file each time. Use a larger interval on large
trees. Brief changes between scans can be missed. A scan error can stop the
monitor. Check its output and supervise it if you need continuous operation.

## Optional notifications

Set environment variables privately before starting the monitor.

| Setting | Purpose |
| --- | --- |
| NOTICE_EMAIL | Recipient address for a configured local /usr/sbin/sendmail |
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
python3 watch.py "$HOME/project" --state "$HOME/.local/state/ShellSentry/project" \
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

## Limitations

This is a warning and change detector. It cannot identify who read a file,
detect plain copies, block administrators or terminate other sessions. It
does not record commands or collect device identifiers. The prompt hook
cannot stop file access before the next prompt, noninteractive commands,
SFTP, or access from shells that have not loaded it.
An administrator can modify or disable a local monitor.

## Tests

Run `python3 -m unittest -v` from the repository. Notification tests use mocks.
