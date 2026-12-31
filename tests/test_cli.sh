#!/bin/sh
# test_cli.sh - exit codes, options and file safety of the command line.
# Usage: sh tests/test_cli.sh path/to/albularyo
#
# POSIX sh. Nothing here relies on permission bits: root ignores them, and CI
# containers run as root.

if [ $# -ne 1 ]; then
    echo "usage: sh tests/test_cli.sh path/to/albularyo" >&2
    exit 2
fi
case $1 in
    /*) bin=$1 ;;
    *) bin=$(pwd)/$1 ;;
esac
[ -x "$bin" ] || { echo "test_cli: cannot run $bin" >&2; exit 2; }

TZ=UTC0
export TZ
unset NO_COLOR
dir=$(mktemp -d "${TMPDIR:-/tmp}/albularyo-cli.XXXXXX") || exit 2
trap 'rm -rf "$dir"' EXIT
trap 'exit 2' HUP INT TERM
cd "$dir" || exit 2

checks=0
failed=0

bad() {
    failed=$((failed + 1))
    echo "    FAIL $*"
    sed 's/^/      stderr: /' err | head -n 5
}

# want CODE [args...]: run with stdin from ./in, keep the output in out and err.
want() {
    code=$1
    shift
    checks=$((checks + 1))
    "$bin" "$@" < in > out 2> err
    got=$?
    [ "$got" -eq "$code" ] || bad "albularyo $*: exit $got, expected $code"
    # Failures explain themselves on stderr and never on stdout.
    if [ "$code" -ge 2 ]; then
        checks=$((checks + 1))
        [ -s err ] || bad "albularyo $*: no error message"
        [ ! -s out ] || bad "albularyo $*: wrote to stdout"
    fi
}

# has FILE TEXT / lacks FILE TEXT: a fixed string, about the last run.
has() {
    checks=$((checks + 1))
    grep -F -e "$2" "$1" > /dev/null 2>&1 || bad "\"$2\" is not in $1"
}
lacks() {
    checks=$((checks + 1))
    if grep -F -e "$2" "$1" > /dev/null 2>&1; then bad "\"$2\" is in $1"; fi
}
same() {
    checks=$((checks + 1))
    cmp -s "$1" "$2" || bad "$1 was changed"
}

# fails IP FIRST LAST: one failure a second in 03:14:FIRST..LAST.
fails() {
    i=$2
    while [ "$i" -le "$3" ]; do
        printf 'Mar  2 03:14:%02d web1 sshd[9]: Failed password for root from %s port 1 ssh2\n' \
            "$i" "$1"
        i=$((i + 1))
    done
}

: > in
fails 203.0.113.9 10 15 > attack.log
fails 203.0.113.9 10 12 > half1.log
fails 203.0.113.9 13 15 > half2.log
fails 10.0.0.7 10 11 > calm.log
: > empty.log

echo "cli: help and version"
want 0 --help
for option in --threshold --window --slow-threshold --slow-window --slow-users \
    --spray-sources --spray-window --typo-limit --ignore-cidr --allowlist --year \
    --json --fail-on-findings --quiet --no-color --version --help; do
    has out "$option"
done
want 0 --version
has out "albularyo 2."

echo "cli: exit codes"
want 0 --year 2026 attack.log
has out 203.0.113.9
want 0 --year 2026 calm.log
want 0 empty.log
want 1 --year 2026 --fail-on-findings attack.log
has out 203.0.113.9
want 0 --year 2026 --fail-on-findings calm.log
want 0 --fail-on-findings empty.log
want 1 --fail-on-findings --quiet attack.log
checks=$((checks + 1))
[ ! -s out ] || bad "--quiet wrote to stdout"

echo "cli: usage errors"
want 2
want 2 --bogus attack.log
want 2 --threshold
want 2 --quiet
for option in --threshold --window --slow-window --slow-users --spray-window; do
    want 2 "$option" 0 attack.log
done
for option in --threshold --window --slow-threshold --slow-window --slow-users \
    --spray-sources --spray-window --typo-limit --year; do
    for value in -1 +5 ' 5' 5x x '' 1e3 99999999999999999999; do
        want 2 "$option" "$value" attack.log
    done
done
want 2 --spray-sources 1 attack.log
want 2 --json '' attack.log
for option in --slow-threshold --spray-sources --typo-limit; do
    want 0 "$option" 0 attack.log
done
want 0 --threshold=7 --fail-on-findings attack.log
want 1 --threshold=6 --fail-on-findings attack.log

echo "cli: several logs"
want 0 --fail-on-findings half1.log
want 0 --fail-on-findings half2.log
want 1 --year 2026 --json r1.json --fail-on-findings half1.log half2.log
want 1 --year 2026 --json r2.json --fail-on-findings half2.log half1.log
for report in r1.json r2.json; do
    has $report '"half1.log"'
    has $report '"2026-03-02T03:14:10"'
    has $report '"2026-03-02T03:14:15"'
done
want 3 missing.log
has err missing.log
want 3 attack.log missing.log calm.log
has err missing.log
lacks err calm.log
want 3 --fail-on-findings attack.log missing.log
want 3 . # a directory opens but cannot be read
mkdir sub
cp attack.log sub/attack.log
want 0 attack.log sub/attack.log # equal contents, but not the same file

echo "cli: the same log twice"
ln -s attack.log symlink.log
ln attack.log hardlink.log
want 2 attack.log attack.log
want 2 attack.log calm.log ./attack.log
want 2 attack.log sub/../attack.log
want 2 attack.log symlink.log
want 2 attack.log hardlink.log
want 2 - -
want 2 empty.log ./empty.log

echo "cli: standard input"
cp attack.log in
want 1 --year 2026 --fail-on-findings -
cp half2.log in
want 1 --year 2026 --fail-on-findings half1.log -
want 1 --year 2026 --fail-on-findings - half1.log
: > in
want 0 --fail-on-findings -
fails 203.0.113.9 10 15 > -dash.log
cp attack.log in
want 2 - in # the same file by another door
want 2 --json in -
same in attack.log
: > in
want 1 --fail-on-findings -- -dash.log

echo "cli: JSON"
want 1 --year 2026 --json report.json --fail-on-findings --quiet attack.log
has report.json '"schema_version": 2' # written although the exit is 1
want 0 --year 2026 --json - attack.log
checks=$((checks + 1))
[ "$(head -n 1 out | cut -c 1)" = "{" ] || bad "--json - did not print JSON alone"
want 3 --json no/such/dir/report.json attack.log
want 3 --fail-on-findings --quiet --json no/such/dir/report.json attack.log
want 3 --fail-on-findings --quiet --json sub attack.log # a directory
if [ -c /dev/full ]; then
    checks=$((checks + 1))
    "$bin" --fail-on-findings attack.log > /dev/full 2> err
    [ $? -eq 3 ] || bad "a full disk is not an I/O error"
fi

echo "cli: evidence is never overwritten"
printf '10.0.0.0/8\n' > allow
cp attack.log attack.orig
cp calm.log calm.orig
cp allow allow.orig
want 2 --json attack.log attack.log
want 2 --json calm.log attack.log calm.log
want 2 --json ./attack.log attack.log calm.log
want 2 --json symlink.log attack.log
want 2 --json attack.log calm.log hardlink.log
want 2 --json allow --allowlist allow attack.log
want 2 --json ./allow --allowlist empty.log --allowlist allow attack.log
same attack.log attack.orig
same calm.log calm.orig
same allow allow.orig

echo "cli: allowlists"
printf '# office\r\n\r\n203.0.113.0/24\r\n' > trusted
want 1 --fail-on-findings --allowlist allow attack.log
want 0 --fail-on-findings --allowlist trusted attack.log
want 0 --fail-on-findings --allowlist allow --allowlist trusted attack.log
want 0 --fail-on-findings --ignore-cidr 203.0.113.9 attack.log
want 0 --fail-on-findings --ignore-cidr 10.0.0.0/8 --ignore-cidr 203.0.113.77/24 attack.log
want 1 --fail-on-findings --ignore-cidr ::/0 attack.log
want 0 --json r3.json --ignore-cidr 0.0.0.0/0 attack.log
has r3.json '"ignored_logins": 6'
has r3.json '"failed_logins": 0'
for net in '' / /8 10.0.0.0/ 10.0.0.0/33 10.0.0.0/8x ::/129 example.com; do
    want 2 --ignore-cidr "$net" attack.log
done
want 2 --ignore-cidr
want 2 --allowlist
printf '10.0.0.0/8\n# fine\n10.0.0.0/99\n' > broken
want 2 --allowlist broken attack.log
has err broken:3
want 2 --allowlist allow --allowlist broken attack.log
has err broken:3
want 3 --allowlist no-such-list attack.log
has err no-such-list
want 3 --allowlist sub attack.log

echo "cli: the year comes from the file"
{
    fails 203.0.113.9 57 59 | sed 's/^Mar  2 03:14/Dec 31 23:59/'
    fails 203.0.113.9 0 2 | sed 's/^Mar  2 03:14/Jan  1 00:00/'
} > newyear.log
touch -t 202401010300 newyear.log
want 1 --json r4.json --fail-on-findings newyear.log
has r4.json '"2023-12-31T23:59:57"'
has r4.json '"2024-01-01T00:00:02"'
want 0 --year 2024 --fail-on-findings newyear.log # one year for every line

echo
echo "cli: $checks checks, $failed failed"
[ "$failed" -eq 0 ]
