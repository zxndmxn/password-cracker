# password-cracker

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev)

A command-line tool that recovers weak passwords from unsalted hashes with a
wordlist and a few mangling rules, and shows which rule did it. It is the
companion to [hash-identifier](https://github.com/zxndmxn/hash-identifier): one
names the hash, this one shows why a weak password falls.

```
$ password-cracker -w testdata/words.txt -f testdata/demo.txt
32 hex fits MD5 and NTLM: assuming MD5 (-t ntlm to change)
▶ d0763eda…d885  MD5      monkey       as is
▶ f2f7d2a4…8b5b  SHA-1    p@$$w0rd     all swaps
▶ 56b46c24…ff5e  SHA-256  dragon07     digits 07
▶ 6ea16475…c37b  SHA-1    Summer2024   capitalize + year 2024
  7a83965f…8658  SHA-256  not found
4 of 5 found · 5 words · 3,916 candidates · 0.0s
```

For learning and authorized audits only. Use it on hashes you made or are
authorized to test. It works offline on hashes you give it: it makes no network
calls, does no login guessing, does not dump hashes from any system and sends
no telemetry.

## Install

From the releases page, download the Linux amd64 binary, `password-cracker.bash`
and `SHA256SUMS`, then:

```
sha256sum -c SHA256SUMS
install -Dm755 password-cracker-v0.1.1-linux-amd64 ~/.local/bin/password-cracker
install -Dm644 password-cracker.bash ~/.local/share/bash-completion/completions/password-cracker
```

Or build it with Go (Go 1.21 and later download the needed version on demand):

```
go install github.com/zxndmxn/password-cracker@v0.1.1
```

To rebuild the release binary and compare it byte for byte, build the tag from
a clean clone:

```
git clone --branch v0.1.1 https://github.com/zxndmxn/password-cracker
cd password-cracker
GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -X main.version=v0.1.1" -o password-cracker-v0.1.1-linux-amd64 .
sha256sum password-cracker-v0.1.1-linux-amd64
```

## Usage

```
password-cracker [flags] -w words.txt hash [hash ...]
password-cracker [flags] -w words.txt -f hashes.txt
cat words.txt | password-cracker [flags] -w - -f hashes.txt
```

| Flag | Meaning |
|------|---------|
| `-w file` | Wordlist, one word per line. `-w -` reads stdin. |
| `-f file` | Hashes, one hex hash per line. `-f -` reads stdin. |
| `-t type` | `md5`, `ntlm`, `sha1` or `sha256`. Every hash must have that length. |
| `-workers n` | Worker count. Default: one per CPU. |
| `--no-rules` | Try the words as they are. |
| `--json` | Print one JSON object instead of text. |
| `--no-color` | Never colour the output. |
| `--version` | Print the version. |

Flags go before the hashes.

Exit codes: `0` every hash found, `1` at least one not found (also after
Ctrl+C), `2` usage error, I/O error or a broken hash line.

While it runs, a progress line is drawn on stderr, only when stderr is a
terminal. Ctrl+C stops the run and prints what was found so far; a second
Ctrl+C quits at once. Colour is used only on a terminal; `NO_COLOR` or
`--no-color` turns it off.

## Which algorithm

The type comes from the length of the hex string.

| Length | Tried as | Also fits |
|-------:|----------|-----------|
| 32 | **MD5** (assumed) | NTLM: use `-t ntlm` |
| 40 | SHA-1 | none of the supported ones |
| 64 | SHA-256 | none of the supported ones |

A 32-hex hash is **not** tried as both. An NTLM hash run without `-t ntlm`
comes back "not found":

```
$ password-cracker -w testdata/words.txt 70b82aa7d1208abbda1f08db8b5fe5b1
32 hex fits MD5 and NTLM: assuming MD5 (-t ntlm to change)
  70b82aa7…e5b1  MD5      not found
0 of 1 found · 5 words · 3,916 candidates · 0.0s
$ password-cracker -t ntlm -w testdata/words.txt 70b82aa7d1208abbda1f08db8b5fe5b1
▶ 70b82aa7…e5b1  NTLM     Dragon      capitalize
1 of 1 found · 3 words · 2,350 candidates · 0.0s
```

Other algorithms share these lengths (MD4 and LM with 32, RIPEMD-160 with 40,
SHA3-256 with 64) and are not supported.

## Rules

Each word is tried as it is, then changed. Rule names appear in the output.

| Rule | Example from `password` |
|------|-------------------------|
| as is | `password` |
| capitalize (first letter, a-z) | `Password` |
| one swap: `a→@` `a→4` `e→3` `i→1` `o→0` `s→$` `s→5` (every occurrence) | `pa$$word` |
| all swaps: `a→@` `e→3` `i→1` `o→0` `s→$` | `p@$$w0rd` |
| capitalize + all swaps | `P@$$w0rd` |
| digits: `0`-`9`, `00`-`99`, `123`, `1234`, `12345` | `password07` |
| year: 1950-2030 | `password2024` |

Digits and years are appended to the word, the capitalized word, the all-swaps
word and both together. That is at most 787 candidates a word.

When several words or rules give the same hash match, the first in wordlist
order is reported, whatever the worker count.

## Input

- Both inputs are read one line at a time. The wordlist is never held in
  memory: a 5,000,000-word, 61 MB list peaked at 14 MB of memory.
- Words are used byte for byte. Spaces are kept; only the line ending and a
  UTF-8 byte order mark at the start are removed. An empty line is the empty
  password.
- Words over 256 bytes are skipped and counted on stderr. This does not change
  the exit status.
- A broken hash line is reported by number, never echoed, and the rest still
  run; the exit status is `2`. Hash lines are limited to 1024 bytes and a run
  to 100,000 hashes.
- For NTLM a word is read as UTF-8. A word that is not valid UTF-8 is read as
  one character per byte (Latin-1).

A password that is empty, has leading or trailing spaces, or has unprintable or
blank-looking characters (such as the empty braille cell, U+2800, or a variation
selector) is shown as `$HEX[...]`. JSON output keeps the characters themselves.

## JSON

```
$ password-cracker --json -w testdata/words.txt d0763edaa9d9bd2a9516280e9044d885
{
  "results": [
    {
      "hash": "d0763edaa9d9bd2a9516280e9044d885",
      "n": 1,
      "algorithm": "MD5",
      "assumed": true,
      "also_fits": [
        "NTLM"
      ],
      "found": true,
      "password": "monkey",
      "rule": "as is"
    }
  ],
  "found": 1,
  "total": 1,
  "words": 1,
  "candidates": 782,
  "skipped_words": 0,
  "seconds": 0.000358469,
  "interrupted": false
}
```

`complete` is `false` when the search stopped early, after Ctrl+C or when
reading the wordlist failed partway. In the second case `error` says why and the
exit status is `2`; results found before that are still listed. A broken hash
line does not change `complete`: it is reported on stderr with exit status `2`.

`n` is the line number with `-f`, else the argument number. `password` and
`rule` are left out when nothing matched. A password that is not valid UTF-8
comes as `password_hex`.

## Why slow hashes matter

MD5, SHA-1, SHA-256 and NTLM were built to be fast, and fast is what an attacker
wants. None of the hashes here is salted, so one guess is checked against every
hash in the file at once.

bcrypt, scrypt and Argon2 are built to be slow and use a salt. On the same
8-core desktop CPU, `hashcat -b` 6.2.6 measured:

| Hash | hashcat mode | Guesses per second |
|------|-------------:|-------------------:|
| MD5 | 0 | 1,206,700,000 |
| bcrypt, cost 5 | 3200 | 1,405 |

That is about 860,000 times slower, at a cost setting far below what a real
application should use. Each step of bcrypt cost doubles the work, so cost 12 is
128 times slower again: about 11 guesses per second, per salt. A wordlist that
takes one second against MD5 would take about three and a half years. A graphics card widens both
numbers, not the point.

Store passwords with Argon2id, scrypt or bcrypt. A slow hash does not rescue
`password123`, which is near the top of any list; it protects the passwords that
are merely decent.

## Limits

- This is a teaching tool, not a hashcat replacement. CPU only, about 27
  million MD5 candidates per second with rules on the CPU above, against
  hashcat's 1.2 billion.
- Unsalted MD5, SHA-1, SHA-256 and NTLM only. No salts, no bcrypt, no
  `user:hash` lines.
- A small fixed rule set. No masks, no brute force, no rule files.
- No saved sessions: an interrupted run starts again from the top.
- A password not found only means this wordlist and these rules did not reach
  it. It does not mean the password is strong.

## Checked against

`scripts/verify.sh` takes the made-up passwords in `testdata/samples.tsv`
(hashed with OpenSSL), checks that this tool recovers each from
`testdata/words.txt`, then has hashcat crack the same hashes. All 24 (six
passwords, four algorithms) agree with hashcat 6.2.6. john was not compared:
the installed core build has no raw MD5, SHA or NT formats.

## Development

```
go test ./...
CGO_ENABLED=1 go test -race ./...
go vet ./...
scripts/verify.sh   # hashcat is used if installed
```

## License

MIT
