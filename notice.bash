# Source this file from an interactive Bash shell after setting FOLDER_NOTICE_DIR.
[[ $- == *i* && -n ${FOLDER_NOTICE_DIR:-} ]] || return 0
_folder_notice_root=$(realpath -e -- "$FOLDER_NOTICE_DIR") || return 1
[[ -d $_folder_notice_root && $_folder_notice_root != / ]] || return 1
_folder_notice_inside=0
_folder_notice_prompt() {
    local here
    here=$(pwd -P) || return 0
    if [[ $here == "$_folder_notice_root" || $here == "$_folder_notice_root/"* ]]; then
        if [[ $_folder_notice_inside == 0 ]]; then
            printf '\n\033[1;31m[PRIVATE DIRECTORY] Authorized access only.\nLeave this folder if you do not have permission.\033[0m\n' >&2
        fi
        _folder_notice_inside=1
        # Only exit this shell, on the terminal assigned by SSH.
        if [[ ${FOLDER_NOTICE_EXIT_SSH:-0} == 1 && -n ${SSH_CONNECTION:-} &&
              -n ${SSH_TTY:-} && -t 0 && /dev/stdin -ef $SSH_TTY ]]; then
            printf '\033[1;31mShellSentry: closing this SSH shell.\033[0m\n' >&2
            exit 77
        fi
    else
        _folder_notice_inside=0
    fi
    return 0
}
if [[ " ${PROMPT_COMMAND[*]-} " != *" _folder_notice_prompt "* ]]; then
    PROMPT_COMMAND+=(_folder_notice_prompt)
fi
