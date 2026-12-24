#!/usr/bin/env bash
# Move transfer file @ID@, created @CREATED@, @SOURCE@
#
# On the new machine, after logging in to Omarchy once and running `omarchy update`:
#   bash THIS-FILE --list       show what the file contains
#   bash THIS-FILE --dry-run    show what would change, change nothing
#   bash THIS-FILE              move everything over (asks before each sudo step)
#   bash THIS-FILE --rollback   put your home folder back as it was before
# Other options: --yes, --only STEPS, --skip STEPS, --restart. The report at the
# end says what is left to do; run the file again to continue after a stop.
set -euo pipefail

expected="@SHA256@"
encrypted="@ENCRYPTED@"
self="$(/usr/bin/readlink -f -- "${BASH_SOURCE[0]}")"
password=""

die() { printf 'omarchy-move: %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
  --help | -h)
    /usr/bin/sed -n '2,10p' "$self" | /usr/bin/sed 's/^# \{0,1\}//'
    exit 0
    ;;
esac

(( EUID != 0 )) || die "run this as your normal user, without sudo: it asks for sudo when it needs it"
needed=(python3 tar zstd sha256sum awk tail mktemp flock)
[[ $encrypted == 0 ]] || needed+=(gpg)
for cmd in "${needed[@]}"; do
  [[ -x /usr/bin/$cmd ]] || die "needs $cmd, which is missing"
done

offset=$(/usr/bin/awk '/^__OMARCHY_MOVE_PAYLOAD__$/ { print NR + 1; exit }' "$self")
[[ -n $offset ]] || die "this file is damaged (no content found)"

payload() { /usr/bin/tail -n +"$offset" -- "$self"; }

printf 'Checking the file… '
actual=$(payload | /usr/bin/sha256sum)
[[ ${actual%% *} == "$expected" ]] || { echo; die "the file is damaged or incomplete (checksum mismatch): copy it again"; }
echo ok

# A folder only you can open. It is gone when this script ends, and the next run
# of Move clears what a crash left behind: it is still there, but not locked.
mask=$(umask)
umask 077
base="$HOME/.cache/omarchy-move"
/usr/bin/mkdir -p "$base"
[[ -O $base && ! -L $base ]] || die "$base is not a folder of yours: move it out of the way first"
/usr/bin/chmod 700 "$base"
exec 8>>"$base/lock"
/usr/bin/flock 8
dir=$(/usr/bin/mktemp -d "$base/work-XXXXXXXX")
# shellcheck disable=SC2329  # the trap below calls it
cleanup() {
  /usr/bin/chmod -R u+rwX "$dir" 2>/dev/null || true
  /usr/bin/rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
exec 9>"$dir/busy"
/usr/bin/flock 9
exec 8>&-

open_payload() {
  if [[ $encrypted == 1 ]]; then
    # the password goes through a pipe: arguments are visible to every program
    payload | /usr/bin/gpg --homedir "$dir/gpg" --no-options --batch --quiet --no-symkey-cache \
      --pinentry-mode loopback --passphrase-fd 3 --decrypt 3< <(printf '%s\n' "$password") 2>"$dir/gpg-says"
  else
    payload
  fi
}

# unpack [member...]: all of the file, or only the named members, which come first in it
unpack() {
  local only=() status
  (( $# == 0 )) || only=(--occurrence=1)
  set +e +o pipefail
  open_payload | /usr/bin/tar --zstd -x -p --no-same-owner "${only[@]}" -C "$dir" "$@" 2>"$dir/tar-says"
  status=("${PIPESTATUS[@]}")
  set -e -o pipefail
  # stopping after the last member closes the pipe early, which is no error then
  (( $# > 0 )) && [[ ${status[1]} == 0 ]] && return 0
  [[ ${status[0]} == 0 && ${status[1]} == 0 ]]
}

unpack_or_ask() {
  if [[ $encrypted == 0 ]]; then
    unpack "$@" || die "unpacking failed: $(/usr/bin/head -c 300 "$dir/tar-says")"
    return
  fi
  { : </dev/tty; } 2>/dev/null || die "this file has a password: run it in a terminal"
  /usr/bin/mkdir -m 700 "$dir/gpg"
  local try
  for try in 1 2 3; do
    IFS= read -rs -p 'Password: ' password </dev/tty || die "no password"
    echo
    unpack "$@" && { password=""; return; }
    /usr/bin/grep -qi -e 'bad session key' -e 'bad passphrase' "$dir/gpg-says" || die "decrypting failed: $(/usr/bin/tail -c 300 "$dir/gpg-says")"
    (( try == 3 )) || echo "That is not the password."
  done
  die "that is not the password"
}

engine() {
  umask "$mask"
  /usr/bin/python3 -I -B "$dir/engine/move.py" run --bundle "$dir" "$@"
}

for arg in "$@"; do
  case $arg in
    --list)
      unpack_or_ask ./report.txt
      /usr/bin/cat "$dir/report.txt"
      exit 0
      ;;
    --rollback)
      unpack_or_ask ./engine/move.py ./manifest.json
      engine "$@"
      exit
      ;;
  esac
done

printf 'Unpacking… '
[[ $encrypted == 0 ]] || echo
unpack_or_ask
[[ $encrypted == 1 ]] || echo ok
# bash reads on where a script goes on: without this exit, it would run the packed data
engine "$@"
exit
