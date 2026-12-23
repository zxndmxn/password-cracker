#!/usr/bin/env bash
# Cross-check on testdata/samples.tsv: password-cracker recovers each password
# from the base words plus rules, then hashcat is given the
# same hashes and the exact passwords and must agree.
# Nothing is read from or written to your own hashcat pot file.
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d ~/.cache/pc-verify.XXXXXX); trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=0 go build -o "$tmp/pc" . || exit 2
awk -F'\t' '!/^#/{print $2}' testdata/samples.tsv | sort -u > "$tmp/exact"
fail=0
check() { # tool algorithm output
  local tool=$1 alg=$2 out=$3 pass hash
  while IFS=$'\t' read -r a pass _ hash; do
    [[ "$a" == "$alg" ]] || continue
    if grep -qF -- "$hash $pass" <<<"$out"; then printf 'OK   %-16s %-8s %s\n' "$tool" "$alg" "$pass"
    else printf 'MISS %-16s %-8s %s\n' "$tool" "$alg" "$pass"; fail=1; fi
  done < testdata/samples.tsv
}
command -v hashcat >/dev/null || echo 'hashcat not installed: checking password-cracker only'
while read -r alg type mode; do
  awk -F'\t' -v a="$alg" '$1==a{print $4}' testdata/samples.tsv > "$tmp/h"

  out=$("$tmp/pc" -t "$type" -w testdata/words.txt -f "$tmp/h" --json)
  out=$(grep -E '"(hash|password)":' <<<"$out" | sed -E 's/.*: "(.*)",?$/\1/' | paste -d' ' - -)
  check password-cracker "$alg" "$out"

  if command -v hashcat >/dev/null; then
    out=$(HOME="$tmp" XDG_DATA_HOME="$tmp" XDG_CACHE_HOME="$tmp" hashcat -m "$mode" -a 0 "$tmp/h" "$tmp/exact" \
      --potfile-disable --restore-disable --logfile-disable --force --quiet --outfile-format=1,2 </dev/null 2>/dev/null)
    check hashcat "$alg" "$(sed 's/:/ /' <<<"$out")"
  fi
done <<'L'
MD5     md5    0   
NTLM    ntlm   1000
SHA-1   sha1   100 
SHA-256 sha256 1400
L
exit $fail
