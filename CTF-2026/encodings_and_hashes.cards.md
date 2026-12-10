---
deck: Tech::CA-CTF::Encodings-Hashes
tags: [ctf, encodings, hashes, triage]
status: approved
---

<!-- anki-mod: 1796871495 -->
<!-- anki-hash: 68124b48d0 -->
<!-- anki-id: 1796871495567 -->
Q: [T1 Fingerprint] Identify the encoding: `ZmxhZ3t0ZXN0fQ==` (mixed case `A-Za-z0-9+/`, length multiple of 4, ends in `=` or `==`).
A: Standard Base64 (RFC 4648).
Extra: Alphabet is 64 chars (`A-Z`, `a-z`, `0-9`, `+`, `/`) plus `=` padding. Expands binary data by 33% (3 bytes -> 4 chars). CTF trap: `ZmxhZ3` is the Base64 prefix for `flag{`—spot it immediately in PCAPs or logs.
---
<!-- anki-mod: 1796871495 -->
<!-- anki-hash: e055071c89 -->
<!-- anki-id: 1796871495699 -->
Q: [T1 Fingerprint] Identify the encoding: `eyJhbGciOiJIUzI1NiJ9-abc_123` (mixed case `A-Za-z0-9-_`, contains `-` and `_`, typically unpadded).
A: Base64URL (RFC 4648 §5).
Extra: Replaces `+` with `-` and `/` with `_` so encoded strings survive URLs and filenames without percent-encoding. Padding `=` is usually stripped. CTF trap: standard `base64 -d` fails on `-`, `_`, or missing padding—use CyberChef's "From Base64" with URL-safe alphabet or pad to a multiple of 4.
---
<!-- anki-mod: 1796871495 -->
<!-- anki-hash: 322825dc44 -->
<!-- anki-id: 1796871495817 -->
Q: [T1 Fingerprint] Identify the encoding: `MZWGCZY=` (uppercase `A-Z` and digits `2-7` only, length multiple of 8, ends with `=`).
A: Base32 (RFC 4648).
Extra: Uses 32 case-insensitive chars (`A-Z`, `2-7`), omitting `0`, `1`, `8`, `9` to avoid confusion with `O`, `I`, `B`. Valid padding counts are 0, 1, 3, 4, or 6 `=` signs (never 2 or 5). Common in TOTP/2FA secrets and DNS exfiltration challenges.
---
<!-- anki-mod: 1796871495 -->
<!-- anki-hash: 25890a65e4 -->
<!-- anki-id: 1796871495939 -->
Q: [T1 Fingerprint] Identify the encoding: `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` (mixed-case alphanumeric with no `0`, `O`, `I`, `l`, and no symbols or padding).
A: Base58 (commonly Base58Check in Bitcoin/crypto).
Extra: Designed by Satoshi Nakamoto for Bitcoin addresses to prevent visual transcription errors and allow double-click selection (no `+` or `/`). CTF trap: short Base58 strings can look like unpadded Base64—check for absence of `0`, `O`, `I`, `l`, `+`, `/` and test both.
---
<!-- anki-mod: 1796871496 -->
<!-- anki-hash: 37a81c503c -->
<!-- anki-id: 1796871496069 -->
Q: [T1 Fingerprint] Identify the encoding: `<~87cURD]j7BEbo80~>` (dense printable ASCII symbols like `!`, `]`, `~`, often wrapped in `<~` and `~>`).
A: ASCII85 / Base85.
Extra: Encodes 4 bytes into 5 printable ASCII characters (25% overhead vs Base64's 33%). Adobe ASCII85 uses `!` (33) to `u` (117) plus `z` for four zero bytes and `<~...~>` delimiters; RFC 1924 / Z85 variants omit `<~...~>`. Used in PostScript, PDF streams, and Git binary diffs.
---
<!-- anki-mod: 1796871496 -->
<!-- anki-hash: 95b55b681f -->
<!-- anki-id: 1796871496186 -->
Q: [T1 Fingerprint] Identify the encoding: `666c61677b3132337d` (only `0-9` and `a-f`/`A-F`, even length, optional `0x` or `\x` prefix).
A: Hexadecimal (Base16).
Extra: Every 2 hex chars represent 1 byte (8 bits), doubling data size. Quick ASCII tell: printable English text in hex consists of byte pairs from `20` to `7e`, so the first digit of every pair is mostly `2`–`7` (especially `6` and `7` for lowercase letters).
---
<!-- anki-mod: 1796871496 -->
<!-- anki-hash: 11b009bf49 -->
<!-- anki-id: 1796871496308 -->
Q: [T1 Fingerprint] Identify the encoding: `flag%7Bwh3r3%20is%20it%3F%7D` (ASCII text interspersed with `%` followed by two hex digits).
A: URL Encoding (Percent-Encoding, RFC 3986).
Extra: Encodes reserved or non-ASCII bytes as `%XX` (`%20` = space, `%2F` = `/`, `%7B` = `{`, `%7D` = `}`). CTF trap: watch for double URL encoding like `%2520` (`%25` decodes to `%`, leaving `%20`), frequently used in WAF bypass and LFI challenges.
---
<!-- anki-mod: 1796871496 -->
<!-- anki-hash: c8d5cd57cf -->
<!-- anki-id: 1796871496443 -->
Q: [T1 Fingerprint] Identify the encoding: `&#x66;&#x6c;&#x61;&#x67;` or `&#102;&#108;&#97;&#103;` or `&lt;script&gt;`.
A: HTML Entities (hex numeric, decimal numeric, and named entities).
Extra: Starts with `&` and ends with `;`. `&#x...;` is hexadecimal Unicode code point, `&#...;` is decimal, and `&name;` is a named entity. Common in XSS payloads and hidden web-CTF source comments.
---
<!-- anki-mod: 1796871496 -->
<!-- anki-hash: 12f3b14698 -->
<!-- anki-id: 1796871496585 -->
Q: [T1 Fingerprint] Identify the format: `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`.
A: JSON Web Token (JWT).
Extra: Three Base64URL segments separated by `.`: `header.payload.signature`. Both header and payload start with `eyJ` (Base64 for `{"`). CTF reflex: decode the first two parts immediately (no secret needed) and check for `"alg":"none"`, weak HMAC secrets, or RS256-to-HS256 confusion.
---
<!-- anki-mod: 1796871496 -->
<!-- anki-hash: e61ca2710d -->
<!-- anki-id: 1796871496712 -->
Q: [T1 Fingerprint] Identify the encoding: `..-. .-.. .- --. / .---- ..--- ...--` (dots `.` and dashes `-` separated by spaces and `/`).
A: Morse Code.
Extra: Spaces separate letters; `/` (or multiple spaces) separates words. Frequently hidden in CTF audio spectrograms, blinking GIFs, or substituted with two arbitrary symbols (e.g., `0`/`1`, `A`/`B`, or zero-width characters).
---
<!-- anki-mod: 1796871496 -->
<!-- anki-hash: fefdca9843 -->
<!-- anki-id: 1796871496832 -->
Q: [T1 Fingerprint] Identify the encodings: `01100110 01101100` (only `0`/`1` in 7- or 8-bit chunks) vs `146 154 141 147` (digits `0-7` in 3-digit chunks).
A: Binary (Base2) and Octal (Base8).
Extra: Printable ASCII in 8-bit binary always starts with `0` (`00100000`–`01111110`); in octal it ranges from `040` to `176` (never contains `8` or `9`). CTF trap: octal often appears inside C/Python escape strings like `\146\154\141\147`.
---
<!-- anki-mod: 1796871496 -->
<!-- anki-hash: fcc1be452c -->
<!-- anki-id: 1796871496960 -->
Q: [T1 Fingerprint] Identify the encoding: text block starting with `begin 644 file.txt`, lines of ~61 chars starting with `M`, ending with `` ` `` and `end`.
A: UUencode (Unix-to-Unix encoding).
Extra: Legacy binary-to-text encoding using ASCII chars 32–95 (space to `_`). Each full line encodes 45 raw bytes into 60 chars, prefixed by length char `M` (ASCII 77 = 45 + 32). CTF trap: easy to confuse with Base85 if the `begin`/`end` header is stripped—check if lines start with `M` and use only uppercase/punctuation (no lowercase `a-z`).
---
<!-- anki-mod: 1796871497 -->
<!-- anki-hash: b8e5618535 -->
<!-- anki-id: 1796871497093 -->
Q: [T1 Fingerprint] Identify the checksum/hash: `a1b2c3d4` (8 hex characters).
A: CRC32 (32-bit Cyclic Redundancy Check).
Extra: 8 hex chars = 32 bits. Not cryptographically secure—easily brute-forced or forged (e.g., ZIP/PNG chunk CRCs). CTF trap: 8 hex chars can also be a 32-bit memory address, Unix timestamp in hex, or Adler-32; check context (ZIP/PNG headers point straight to CRC32).
---
<!-- anki-mod: 1796871497 -->
<!-- anki-hash: 6c6a573b7d -->
<!-- anki-id: 1796871497212 -->
Q: [T1 Fingerprint] Identify the hash: `5d41402abc4b2a76b9719d911017c592` (32 hex characters, uniform `0-f` distribution).
A: MD5 (128-bit digest; or NTLM if Windows context).
Extra: 32 hex chars = 128 bits. Broken for collisions and trivially cracked via rainbow tables / CrackStation for unsalted passwords. Mnemonic: "MD5 -> 32" (Hashcat mode `-m 0`). Always check if it could be NTLM or MD4 in Windows CTFs.
---
<!-- anki-mod: 1796871497 -->
<!-- anki-hash: 88fd8322b6 -->
<!-- anki-id: 1796871497336 -->
Q: [T1 Fingerprint] Identify the hash: `aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d` (40 hex characters).
A: SHA-1 (160-bit digest).
Extra: 40 hex chars = 160 bits. Famous for Git commit hashes and the SHAttered PDF collision attack. Hashcat mode `-m 100`. Also matches RIPEMD-160 and MySQL5 (`*` prefix + 40 hex), so check for a leading `*`.
---
<!-- anki-mod: 1796871497 -->
<!-- anki-hash: 72f2b61b7d -->
<!-- anki-id: 1796871497460 -->
Q: [T1 Fingerprint] Identify the hash: `2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824` (64 hex characters).
A: SHA-256 (256-bit digest).
Extra: 64 hex chars = 256 bits (256 / 4 = 64). Standard in Bitcoin, TLS certificates, and modern file integrity checks. Hashcat mode `-m 1400`. Could also be SHA3-256 or BLAKE2s-256 in niche crypto challenges.
---
<!-- anki-mod: 1796871497 -->
<!-- anki-hash: a283e69405 -->
<!-- anki-id: 1796871497585 -->
Q: [T1 Fingerprint] Identify the hash: a 128-character hexadecimal string with uniform `0-f` distribution.
A: SHA-512 (512-bit digest).
Extra: 128 hex chars = 512 bits (512 / 4 = 128). Twice the length of SHA-256. Hashcat mode `-m 1700`. Also matches Whirlpool and SHA3-512, though SHA-512 is by far the default in CTFs.
---
<!-- anki-mod: 1796871497 -->
<!-- anki-hash: ac1e3393a6 -->
<!-- anki-id: 1796871497706 -->
Q: [T1 Fingerprint] Identify the hash format: `$1$...`, `$5$...`, `$6$...`, or `$y$...` in `/etc/shadow`.
A: Modular Crypt Format (Linux shadow password hashes): MD5-crypt (`$1$`), SHA-256-crypt (`$5$`), SHA-512-crypt (`$6$`), yescrypt (`$y$`).
Extra: Structured as `$id$[params$]salt$hash` using a custom Base64 alphabet (`./0-9A-Za-z`). `$6$` is classic Linux default (Hashcat `-m 1800`); `$y$` (yescrypt) is default on modern Debian/Ubuntu/Kali.
---
<!-- anki-mod: 1796871497 -->
<!-- anki-hash: 550d8340a3 -->
<!-- anki-id: 1796871497831 -->
Q: [T1 Fingerprint] Identify the hash format: `$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW` (`$2a$`/`$2b$`/`$2y$`, 60 chars total).
A: bcrypt.
Extra: Format is `$2x$cost$22-char-salt31-char-hash` (total 60 chars). Cost `12` means $2^{12}$ Blowfish key-setup iterations. Intentionally slow on GPUs (Hashcat `-m 3200`). `$2y$` is PHP's fixed variant of `$2a$`; `$2b$` is OpenBSD's standard.
---
<!-- anki-mod: 1796871497 -->
<!-- anki-hash: c20f9ef3c3 -->
<!-- anki-id: 1796871497961 -->
Q: [T1 Fingerprint] Identify the hash format: `$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG`.
A: Argon2 (`argon2id`, winner of the 2015 Password Hashing Competition).
Extra: Encodes explicit parameters: `v=19` (version 1.3), `m=` memory in KiB, `t=` time/iterations, `p=` parallelism, followed by Base64 salt and hash. `argon2id` combines `argon2i` (side-channel resistant) and `argon2d` (GPU-cracking resistant).
---
<!-- anki-mod: 1796871498 -->
<!-- anki-hash: 5df354ab6f -->
<!-- anki-id: 1796871498086 -->
Q: [T1 Fingerprint] Identify the hash format: `Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::`.
A: Windows NTLM hash dump (`LM:NT` pair from SAM/NTDS.dit).
Extra: `aad3b435b51404eeaad3b435b51404ee` is the empty LM hash placeholder; `31d6cfe0d16ae931b73c59d7e0c089c0` is the NT hash of an empty password. NTLM is `MD4(UTF-16LE(password))`—usable directly in Pass-the-Hash attacks without cracking (Hashcat `-m 1000`).
---
<!-- anki-mod: 1796871498 -->
<!-- anki-hash: b1cce7bc2b -->
<!-- anki-id: 1796871498206 -->
Q: [T2 Trap] Both MD5 and NTLM are 32 hex characters. How do you distinguish them in a CTF, and why won't an MD5 lookup crack an NTLM hash?
A: Context separates them (Linux/web -> MD5; Windows SAM/Active Directory/`LM:NT` -> NTLM). MD5 hashes UTF-8 with MD5, whereas NTLM hashes UTF-16LE with MD4.
Extra: Because NTLM uses MD4 over UTF-16LE bytes, the same password produces completely different 32-hex digests (`MD5("password") != NTLM("password")`). CTF reflex: if `-m 0` (MD5) fails on a 32-hex hash from a Windows box, immediately switch to `-m 1000` (NTLM).
---
<!-- anki-mod: 1796871498 -->
<!-- anki-hash: d26a6cb641 -->
<!-- anki-id: 1796871498332 -->
Q: [T2 Trap] How do you distinguish standard Base64 from Base64URL, and what breaks if you mix them up?
A: Standard Base64 uses `+` and `/` (with `=` padding); Base64URL replaces them with `-` and `_` (and usually omits `=` padding).
Extra: Mnemonic: "URL hates plus and slash" (`+` becomes space in query strings; `/` splits paths). CTF trap: copying a Base64URL string into standard `base64 -d` throws "invalid input" on `-`/`_` or truncates trailing bytes if unpadded.
---
<!-- anki-mod: 1796871498 -->
<!-- anki-hash: bf487fca20 -->
<!-- anki-id: 1796871498459 -->
Q: [T2 Trap] How do you quickly distinguish Base64 from Base32 when both end in `=` padding?
A: Base64 has mixed case (`A-Za-z`), digits `0-9`, `+`/`/`, and at most two `=` signs; Base32 is all uppercase (`A-Z`), digits `2-7` only, and can have 1, 3, 4, or 6 `=` signs.
Extra: Instant elimination test: any lowercase letter, `0`, `1`, `8`, `9`, `+`, or `/` rules out RFC 4648 Base32 immediately. More than two trailing `=` signs (e.g., `===`, `====`, `======`) guarantees Base32, never Base64.
---
<!-- anki-mod: 1796871498 -->
<!-- anki-hash: 1fd89509e4 -->
<!-- anki-id: 1796871498593 -->
Q: [T2 Trap] Which 4 characters are omitted from Base58, and why?
A: `0` (zero), `O` (capital o), `I` (capital i), and `l` (lowercase L) — to prevent human visual confusion in fonts.
Extra: Mnemonic: "Zero-Oh, Eye-Ell" (`0OIl`). Base58 also drops `+` and `/` (64 - 2 symbols - 4 lookalikes = 58) so addresses can be selected with a single double-click without breaking at punctuation.
---
<!-- anki-mod: 1796871498 -->
<!-- anki-hash: 1c281cfab3 -->
<!-- anki-id: 1796871498720 -->
Q: [T2 Trap] Compare the required string-length multiples for Hex, Base64 (padded), and Base32 (padded).
A: Hex = multiple of 2; Base64 = multiple of 4; Base32 = multiple of 8.
Extra: Why: Hex encodes 1 byte into 2 chars; Base64 encodes 3 bytes (24 bits) into 4 chars (4×6); Base32 encodes 5 bytes (40 bits) into 8 chars (8×5). CTF trap: an unpadded Base64 string can have length `4n+2` or `4n+3`, NEVER `4n+1`.
---
<!-- anki-mod: 1796871498 -->
<!-- anki-hash: 11183e2cd4 -->
<!-- anki-id: 1796871498836 -->
Q: [T2 Trap] How do ROT13, general Caesar, and Atbash ciphers differ?
A: ROT13 shifts letters by a fixed 13 (self-inverse); Caesar shifts by any key 1–25; Atbash mirrors the alphabet (`A<->Z`, `B<->Y`, self-inverse).
Extra: All three preserve word lengths, spaces, and punctuation (unlike Base64/Hex). CTF cue: `synt{...}` is `flag{...}` in ROT13 (`f`+13=`s`, `l`+13=`y`, `a`+13=`n`, `g`+13=`t`), whereas `uozt{...}` is `flag{...}` in Atbash (`f`<->`u`, `l`<->`o`, `a`<->`z`, `g`<->`t`).
---
<!-- anki-mod: 1796871498 -->
<!-- anki-hash: 1f582ec4d4 -->
<!-- anki-id: 1796871498960 -->
Q: [T2 Trap] Why do JWT headers and payloads almost always begin with `eyJ`?
A: `eyJ` is the Base64 encoding of `{"` followed by a letter (the start of a JSON object key like `{"alg"` or `{"sub"`).
Extra: Bit math: `{` (`0x7B`) + `"` (`0x22`) + first 2 bits of an ASCII letter (`01`) = `011110` (30=`e`), `110010` (50=`y`), `001001` (9=`J`). CTF bonus: spotting `eyJ` anywhere outside a JWT (cookies, URL params, localStorage) means Base64-encoded JSON!
---
<!-- anki-mod: 1796871499 -->
<!-- anki-hash: da33b7027e -->
<!-- anki-id: 1796871499114 -->
Q: [T2 Trap] What do `=`, `==`, and no padding at the end of a Base64 string tell you about the original plaintext length?
A: No `=` means length $\equiv 0 \pmod 3$; one `=` means length $\equiv 2 \pmod 3$ (2 bytes in final block); `==` means length $\equiv 1 \pmod 3$ (1 byte in final block).
Extra: Mnemonic: count the `=` signs as the number of *missing* bytes needed to reach a multiple of 3. CTF trap: steganography challenges hide secret bits inside the unused zero-padding bits right before `=` or `==` (Base64 stego).
---
<!-- anki-mod: 1796871499 -->
<!-- anki-hash: 4efee8a605 -->
<!-- anki-id: 1796871499236 -->
Q: [T2 Trap] How can you tell a 32- or 64-character cryptographic hash apart from hex-encoded ASCII text of the same length?
A: Hex-encoded ASCII text has byte pairs almost exclusively in `20`–`7e` (first nibble mostly `2`–`7`, especially `6`/`7`), while cryptographic hashes have uniform `0`–`f` byte distribution.
Extra: Example: `666c6167` has every pair starting with `6`, whereas an MD5 hash has pairs like `f4`, `0a`, `c9`, `e8` scattered evenly. Always test "From Hex" first if you see low nibble diversity (`3x`, `4x`, `5x`, `6x`, `7x`).
---
<!-- anki-mod: 1796871499 -->
<!-- anki-hash: 08222ce6f3 -->
<!-- anki-id: 1796871499386 -->
Q: [T2 Trap] How do you distinguish Base85 / ASCII85 from ROT47 when both look like dense printable ASCII punctuation and letters?
A: Base85 has no spaces, often uses `<~...~>` wrappers, and expands 4 bytes to 5 chars; ROT47 preserves spaces/word boundaries and keeps exact original length.
Extra: ROT47 shifts ASCII `!` (33) through `~` (126) by 47 positions (self-inverse), leaving spaces (32) untouched—so English sentences still have natural word spacing. Base85 outputs one continuous unbroken blob.
---
<!-- anki-mod: 1796871499 -->
<!-- anki-hash: cecea009eb -->
<!-- anki-id: 1796871499508 -->
Q: [T2 Trap] A string from `/etc/shadow` starts with `$5$` (SHA-256-crypt). Why is its hash segment 43 characters instead of 64 hex characters?
A: Linux crypt formats encode the 256-bit digest in custom Base64 (`./0-9A-Za-z`, 6 bits/char -> 43 chars), NOT hexadecimal (4 bits/char -> 64 chars).
Extra: Same applies to `$1$` (MD5-crypt: 22 chars vs 32 hex) and `$6$` (SHA-512-crypt: 86 chars vs 128 hex). CTF trap: never feed a `$6$` hash into raw SHA-512 (`-m 1700`)—use sha512crypt (`-m 1800`).
---
<!-- anki-mod: 1796871499 -->
<!-- anki-hash: 914f6087e4 -->
<!-- anki-id: 1796871499638 -->
Q: [T2 Trap] You see a Base64 string ending in `PT0=` or `PQ==`. What CTF trap is happening?
A: Double (or nested) Base64 encoding — `PT0=` decodes to `==` and `PQ==` decodes to `=`.
Extra: Multi-layer encoding is a staple CTF warmup. Other telltale suffixes: `Cg==` decodes to a trailing newline `\n`, and `5a4746` / `5a6d78` in hex decodes to ASCII Base64 (`ZGF...` / `Zmx...`).
---
<!-- anki-mod: 1796871499 -->
<!-- anki-hash: a7845b8889 -->
<!-- anki-id: 1796871499773 -->
Q: [T3 Production] State the exact bit length and hex character length of MD5.
A: 128 bits / 32 hex characters.
Extra: Formula: $\text{hex chars} = \text{bits} / 4 = 128 / 4 = 32$. Hashcat mode: `-m 0`.
---
<!-- anki-mod: 1796871499 -->
<!-- anki-hash: 7f80e9dbc6 -->
<!-- anki-id: 1796871499929 -->
Q: [T3 Production] State the exact bit length and hex character length of SHA-1.
A: 160 bits / 40 hex characters.
Extra: Formula: $160 / 4 = 40$. Mnemonic: "SHA-1 has a 1-6-0 -> 40" (one step above MD5's 32). Hashcat mode: `-m 100`.
---
<!-- anki-mod: 1796871500 -->
<!-- anki-hash: 67b0bcea8e -->
<!-- anki-id: 1796871500076 -->
Q: [T3 Production] State the exact bit length and hex character length of SHA-256.
A: 256 bits / 64 hex characters.
Extra: Formula: $256 / 4 = 64$. Exactly double MD5's length (32 -> 64). Hashcat mode: `-m 1400`.
---
<!-- anki-mod: 1796871500 -->
<!-- anki-hash: 7e12201275 -->
<!-- anki-id: 1796871500222 -->
Q: [T3 Production] State the exact bit length and hex character length of SHA-512.
A: 512 bits / 128 hex characters.
Extra: Formula: $512 / 4 = 128$. Exactly double SHA-256's length (64 -> 128). Hashcat mode: `-m 1700`.
---
<!-- anki-mod: 1796871500 -->
<!-- anki-hash: 375dfa402c -->
<!-- anki-id: 1796871500339 -->
Q: [T3 Production] State the exact bit length and hex character length of CRC32.
A: 32 bits / 8 hex characters.
Extra: Formula: $32 / 4 = 8$. Used for error detection in ZIP, PNG, Ethernet, and GZIP—not a cryptographic hash.
---
<!-- anki-mod: 1796871500 -->
<!-- anki-hash: 8937a8b060 -->
<!-- anki-id: 1796871500467 -->
Q: [T3 Production] List the Linux `/etc/shadow` Modular Crypt Format prefix markers for MD5, bcrypt, SHA-256, SHA-512, and yescrypt.
A: `$1$` = MD5-crypt, `$2a$`/`$2b$`/`$2y$` = bcrypt, `$5$` = SHA-256-crypt, `$6$` = SHA-512-crypt, `$y$` = yescrypt.
Extra: Mnemonic: "1-MD5, 2-Blowfish(bcrypt), 5-SHA256, 6-SHA512, y-yescrypt." Note: `$5$` and `$6$` both belong to the SHA-2 family (256 vs 512).
---
<!-- anki-mod: 1796871500 -->
<!-- anki-hash: 8133365c14 -->
<!-- anki-id: 1796871500602 -->
Q: [T3 Production] Produce the exact character set and padding symbol for standard Base64 (RFC 4648).
A: `A-Z` (26), `a-z` (26), `0-9` (10), `+`, `/` (total 64 chars); padding `=`.
Extra: Index order matters for manual decoding: `A`=0..`Z`=25, `a`=26..`z`=51, `0`=52..`9`=61, `+`=62, `/`=63. Base64URL swaps 62 & 63 to `-` and `_`.
---
<!-- anki-mod: 1796871500 -->
<!-- anki-hash: b96427bfcc -->
<!-- anki-id: 1796871500747 -->
Q: [T3 Production] Produce the exact character set and padding symbol for standard Base32 (RFC 4648).
A: `A-Z` (26) and `2-7` (6) (total 32 chars); padding `=`.
Extra: Index order: `A`=0..`Z`=25, `2`=26..`7`=31. Digits `0`, `1`, `8`, `9` are excluded. Crockford's Base32 is a rare alternative using `0-9` and `A-Z` minus `I, L, O, U`.
---
<!-- anki-mod: 1796871501 -->
<!-- anki-hash: 0f27f764db -->
<!-- anki-id: 1796871501268 -->
Q: [T3 Production] Produce the exact character set for Base58 (Bitcoin alphabet).
A: `1-9`, `A-H`, `J-N`, `P-Z`, `a-k`, `m-z` (alphanumeric minus `0`, `O`, `I`, `l`; no padding).
Extra: Count check: 9 digits + 24 uppercase (no `I`, `O`) + 25 lowercase (no `l`) = 58 chars. Starts with `1` (index 0), which is why leading zero bytes in Bitcoin addresses appear as leading `1`s.
---
<!-- anki-mod: 1796871501 -->
<!-- anki-hash: 064128edb1 -->
<!-- anki-id: 1796871501390 -->
Q: [T3 Production] Given any hash's bit length $N$, how do you calculate its exact hexadecimal character length and Base64 character length?
A: Hex length = $N / 4$; Base64 length = $4 \times \lceil N / 24 \rceil$ (or $\lceil N / 6 \rceil$ unpadded).
Extra: Quick mental triage: 1 hex char = 4 bits; 1 Base64 char = 6 bits; 1 Base32 char = 5 bits. Example for SHA-256 ($N=256$): 64 hex chars, 44 padded Base64 chars (43 unpadded + `=`).
