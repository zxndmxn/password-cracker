# password-cracker

Dictionary + rules hash cracker for learning and lab audits.

**Language:** Go · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- MD5/SHA-1/SHA-256/NTLM, bcrypt later
- Wordlist + simple mangling rules, worker pool, progress
- Pairs with hash-identifier; authorized hashes only

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
