# bash completion for password-cracker
_password_cracker() {
    local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]}
    case $prev in
        -w|-f) compopt -o default; COMPREPLY=(); return ;;
        -t) COMPREPLY=($(compgen -W "md5 ntlm sha1 sha256" -- "$cur")); return ;;
        -workers) COMPREPLY=(); return ;;
    esac
    if [[ $cur == -* ]]; then
        COMPREPLY=($(compgen -W "-w -f -t -workers --no-rules --json --no-color --version --help" -- "$cur"))
    else
        compopt -o default
        COMPREPLY=()
    fi
}
complete -F _password_cracker password-cracker
