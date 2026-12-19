# Source this file from an interactive Bash shell after setting FOLDER_NOTICE_DIR.
[[ $- == *i* && -n ${FOLDER_NOTICE_DIR:-} ]] || return 0
_folder_notice_root=$(realpath -e -- "$FOLDER_NOTICE_DIR") || return 1
[[ -d $_folder_notice_root && $_folder_notice_root != / ]] || return 1
_folder_notice_home=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
_folder_notice_state=${FOLDER_NOTICE_STATE:-${XDG_STATE_HOME:-$HOME/.local/state}/ShellSentry}
_folder_notice_inside=0

# True only in a shell typing on the terminal that SSH assigned to it.
_folder_notice_ssh() {
    [[ -n ${SSH_CONNECTION:-} && -n ${SSH_TTY:-} && -t 0 && /dev/stdin -ef $SSH_TTY ]]
}

# The SSH client address, made safe for a file name.
_folder_notice_from() {
    local from=${SSH_CONNECTION%% *}
    printf '%s' "${from//[^0-9A-Fa-f.:]/_}"
}

# Addresses listed in FOLDER_NOTICE_TRUST see the warning but are never closed or blocked.
_folder_notice_trusted() {
    local from=${SSH_CONNECTION%% *} one
    for one in ${FOLDER_NOTICE_TRUST:-}; do
        [[ $one == "$from" ]] && return 0
    done
    return 1
}

_folder_notice_ghost() {
    [[ ${FOLDER_NOTICE_GHOST:-1} == 1 && ${COLUMNS:-0} -ge 60 && -r $_folder_notice_home/ghost.txt ]] || return 0
    printf '\n\033[1;31m%s\033[0m\n' "$(<"$_folder_notice_home/ghost.txt")" >&2
}

# A big white-on-red STOP box, shown once. One terminal bell (FOLDER_NOTICE_BELL=0 silences it);
# FOLDER_NOTICE_STOP=0 hides the box. It prints a fixed number of lines once, never in a loop.
_folder_notice_stop() {
    [[ ${FOLDER_NOTICE_STOP:-1} == 1 ]] || return 0
    [[ ${FOLDER_NOTICE_BELL:-1} == 1 ]] && printf '\a' >&2
    printf '\033[1;37;41m' >&2
    printf '%s\n' \
        '  ==============================================  ' \
        '  ||                                          ||  ' \
        '  ||        S T O P  -  ACCESS DENIED         ||  ' \
        '  ||                                          ||  ' \
        '  ||   Restricted directory.                  ||  ' \
        '  ||   Authorized personnel only.             ||  ' \
        '  ||   Activity may be recorded.              ||  ' \
        '  ||   Disconnect now.                        ||  ' \
        '  ||                                          ||  ' \
        '  ==============================================  ' >&2
    printf '\033[0m\n' >&2
}

# Who is here: computer name, SSH client, terminal (FOLDER_NOTICE_DETAILS=0 hides it).
_folder_notice_details() {
    [[ ${FOLDER_NOTICE_DETAILS:-1} == 1 ]] || return 0
    local from=${SSH_CONNECTION%% *} name='' term
    term=$(tty 2>/dev/null) || term='?'
    if [[ ${FOLDER_NOTICE_DEMO:-0} == 1 ]]; then
        printf '\033[1;31m> Simulation | SSH client: 192.0.2.1 | TTY: %s\033[0m\n' "$term" >&2
    elif [[ -n $from ]]; then
        name=$(timeout 2 getent hosts "$from" 2>/dev/null | awk '{print $2; exit}')
        [[ -n $name ]] || name=$(timeout 2 avahi-resolve -a "$from" 2>/dev/null | awk '{print $2; exit}')
        printf '\033[1;31m> Computer: %s | SSH client: %s | TTY: %s\033[0m\n' "${name:-unknown}" "$SSH_CONNECTION" "$term" >&2
    else
        printf '\033[1;31m> Local terminal: %s\033[0m\n' "$term" >&2
    fi
    printf '\n\033[1;31m...I found you.\nDon'"'"'t turn around.\033[0m\n' >&2
}

# FOLDER_NOTICE_BLOCK_MINUTES: once this hook has closed a shell, new shells from that address close for N minutes.
_folder_notice_minutes() {
    local m=${FOLDER_NOTICE_BLOCK_MINUTES:-0}
    [[ $m =~ ^[0-9]+$ ]] || m=0
    printf '%s' "$m"
}

_folder_notice_block() {
    local now
    (( $(_folder_notice_minutes) > 0 )) || return 0
    printf -v now '%(%s)T' -1
    mkdir -p -m 700 -- "$_folder_notice_state/blocked" 2>/dev/null &&
        printf '%s\n' "$now" > "$_folder_notice_state/blocked/$(_folder_notice_from)" 2>/dev/null
    return 0
}

# Prints the minutes left and succeeds while this address is blocked.
_folder_notice_still_blocked() {
    local m now since mark
    m=$(_folder_notice_minutes)
    (( m > 0 )) || return 1
    mark="$_folder_notice_state/blocked/$(_folder_notice_from)"
    [[ -r $mark ]] && read -r since < "$mark" && [[ $since =~ ^[0-9]+$ ]] || return 1
    printf -v now '%(%s)T' -1
    (( now - since < m * 60 )) || return 1
    printf '%s' $(( (m * 60 - (now - since) + 59) / 60 ))
}

# A line in the system log, so the access alert service (access.py) hears about it.
_folder_notice_log() {
    [[ ${FOLDER_NOTICE_LOG:-1} == 1 ]] && command -v logger >/dev/null &&
        logger -t ShellSentry "folder warning shown" 2>/dev/null
    return 0
}

_folder_notice_prompt() {
    local here
    here=$(pwd -P) || return 0
    if [[ $here == "$_folder_notice_root" || $here == "$_folder_notice_root/"* ]]; then
        if [[ $_folder_notice_inside == 0 ]]; then
            _folder_notice_stop
            _folder_notice_ghost
            printf '\n\033[1;31m[PRIVATE DIRECTORY] Authorized access only. 見ているぞ\nLeave this folder if you do not have permission.\033[0m\n' >&2
            _folder_notice_details
            _folder_notice_log
        fi
        _folder_notice_inside=1
        # Only exit this shell, on the terminal assigned by SSH.
        if [[ ${FOLDER_NOTICE_EXIT_SSH:-0} == 1 ]] && _folder_notice_ssh && ! _folder_notice_trusted; then
            _folder_notice_block
            printf '\033[1;31mShellSentry: closing this SSH shell.\033[0m\n' >&2
            exit 77
        fi
    else
        _folder_notice_inside=0
    fi
    return 0
}

# A new shell from a blocked address is closed straight away.
if [[ ${FOLDER_NOTICE_EXIT_SSH:-0} == 1 ]] && _folder_notice_ssh && ! _folder_notice_trusted; then
    if _folder_notice_left=$(_folder_notice_still_blocked); then
        _folder_notice_stop
        _folder_notice_ghost
        printf '\n\033[1;31m見ているぞ  ShellSentry: this address is blocked for %s more minute(s).\033[0m\n' "$_folder_notice_left" >&2
        _folder_notice_log
        exit 77
    fi
fi

if [[ " ${PROMPT_COMMAND[*]-} " != *" _folder_notice_prompt "* ]]; then
    PROMPT_COMMAND+=(_folder_notice_prompt)
fi
