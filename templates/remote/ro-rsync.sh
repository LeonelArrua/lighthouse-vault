#!/bin/sh
set -eu
set -f

POLICY_FILE="/etc/backup-svc/policy.conf"
RSYNC_BIN="/usr/bin/rsync"

deny() {
    msg="$1"
    if command -v logger >/dev/null 2>&1; then
        logger -t backup-svc-ro-rsync "DENIED: $msg" 2>/dev/null || true
    fi
    printf 'DENIED: %s\n' "$msg" >&2
    exit 1
}

[ -r "$POLICY_FILE" ] || deny "missing policy file"
# shellcheck disable=SC1090
. "$POLICY_FILE"

[ -n "${ALLOWED_ROOTS:-}" ] || deny "empty ALLOWED_ROOTS"

cmd="${SSH_ORIGINAL_COMMAND:-}"
[ -n "$cmd" ] || deny "empty SSH_ORIGINAL_COMMAND"

# Reject shell metacharacters, newlines, or quotes
case "$cmd" in
    *[!A-Za-z0-9_./:=,\ -]*)
        deny "disallowed characters in command"
        ;;
esac

# Split without globbing (set -f is active)
# shellcheck disable=SC2086
set -- $cmd

[ "$#" -ge 5 ] || deny "insufficient rsync arguments"
[ "$1" = "rsync" ] || deny "not rsync"
[ "$2" = "--server" ] || deny "missing --server"
[ "$3" = "--sender" ] || deny "missing --sender"

validate_short_bundle() {
    bundle="$1"
    # Strip leading '-'
    rest="${bundle#-}"
    [ -n "$rest" ] || deny "empty short option"

    # Separate optional -e.<caps> protocol suffix
    case "$rest" in
        *e.*)
            prefix="${rest%%e.*}"
            proto="${rest#*e.}"
            [ -n "$proto" ] || deny "empty protocol flags after -e."
            case "$proto" in
                *[!A-Za-z0-9]*) deny "invalid protocol chars in -e." ;;
            esac
            ;;
        *e*)
            deny "disallowed -e option without protocol dot"
            ;;
        *)
            prefix="$rest"
            ;;
    esac

    case "$prefix" in
        *[!A-Za-z0-9]*)
            deny "invalid short option characters: $bundle"
            ;;
        *f*|*F*)
            deny "disallowed filter flag in bundle: $bundle"
            ;;
        *L*|*k*|*K*)
            deny "disallowed symlink-dereference flag in bundle: $bundle"
            ;;
    esac
}

validate_long_opt() {
    opt="$1"
    case "$opt" in
        --server|--sender|--numeric-ids|--inplace|--no-whole-file|--relative|--ignore-times|--checksum|--compress|--archive|--recursive|--links|--perms|--times|--group|--owner|--devices|--specials|--one-file-system)
            return 0
            ;;
        --timeout=*|--bwlimit=*)
            val="${opt#*=}"
            case "$val" in
                ""|*[!0-9]*) deny "invalid numeric option: $opt" ;;
            esac
            return 0
            ;;
        --exclude=*)
            val="${opt#*=}"
            [ -n "$val" ] || deny "empty --exclude"
            return 0
            ;;
        *)
            deny "disallowed long option: $opt"
            ;;
    esac
}

is_hard_denied() {
    target="$1"
    case "$target" in
        /etc/shadow|/etc/shadow-*|/etc/gshadow|/etc/gshadow-*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|*/.ssh|*/.ssh/*)
            return 0
            ;;
    esac
    for denied in ${HARD_DENY:-}; do
        case "$target" in
            "$denied"|"$denied"/*)
                return 0
                ;;
        esac
    done
    return 1
}

is_in_allowed_roots() {
    target="$1"
    old_ifs="$IFS"
    IFS=","
    for root in $ALLOWED_ROOTS; do
        [ -n "$root" ] || continue
        canon_root=$(readlink -f "$root" 2>/dev/null || printf '%s' "$root")
        case "$canon_root" in
            /)
                IFS="$old_ifs"
                return 0
                ;;
        esac
        if [ "$target" = "$canon_root" ]; then
            IFS="$old_ifs"
            return 0
        fi
        case "$target" in
            "$canon_root"/*)
                IFS="$old_ifs"
                return 0
                ;;
        esac
    done
    IFS="$old_ifs"
    return 1
}

# Parse options after "rsync --server --sender" until "."
shift 3
saw_dot=0
while [ "$#" -gt 0 ]; do
    arg="$1"
    shift
    if [ "$arg" = "." ]; then
        saw_dot=1
        break
    fi
    case "$arg" in
        --*)
            validate_long_opt "$arg"
            ;;
        -*)
            validate_short_bundle "$arg"
            ;;
        *)
            deny "unexpected positional arg before '.': $arg"
            ;;
    esac
done

[ "$saw_dot" -eq 1 ] || deny "missing '.' separator"
[ "$#" -ge 1 ] || deny "missing target path after '.'"

for raw_path in "$@"; do
    case "$raw_path" in
        /*) ;;
        *) deny "target path must be absolute: $raw_path" ;;
    esac
    case "$raw_path" in
        ..|../*|*/..|*/../*)
            deny "parent traversal not allowed: $raw_path"
            ;;
    esac
    canon_path=$(readlink -f "$raw_path" 2>/dev/null) || deny "unresolvable path: $raw_path"
    is_hard_denied "$canon_path" && deny "path in hard_deny: $canon_path"
    is_in_allowed_roots "$canon_path" || deny "path outside allowed_roots: $canon_path"
done

# Reconstruct exact argument vector without eval, enforcing sensitive subpath excludes
# shellcheck disable=SC2086
set -- $cmd
shift 3
exec "$RSYNC_BIN" --server --sender \
    --exclude=.ssh/ \
    --exclude=shadow \
    --exclude=shadow-* \
    --exclude=gshadow \
    --exclude=gshadow-* \
    "$@"
