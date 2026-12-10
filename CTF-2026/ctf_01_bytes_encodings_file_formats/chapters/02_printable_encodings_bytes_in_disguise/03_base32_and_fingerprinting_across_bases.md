Choosing where to add a prediction prompt

## Base32 and Fingerprinting Across Bases

Checked the RFC 4648 vectors and the classifier script in a sandbox; writing the unit now.

### Advance Organizer

**Where you are:** ch02 (Printable Encodings: Bytes in Disguise), unit 11/29. **Refresher:** in ch02.it02, Base64 regrouped every 3 bytes (24 bits) into 4 six-bit indices, used `=` to record the leftover, and came in standard (`+ /`) and URL-safe (`- _`) alphabets.

**Problem solved:** you are handed a text blob and must name its encoding in under 30 seconds. You do this by alphabet and length, not by feel.

**New in this unit (3 concepts):**

1. Group width as a variable: each character carries $k$ bits, and base32 uses $k=5$.
2. The base32 alphabet (`A–Z`, `2–7`) and its padding to a multiple of 8.
3. A fingerprint table covering hex, base32 and base64.

**Timebox:** 30 minutes. **Stop and re-triage if** two fingerprints both fit. Do not guess; go to ch06.it02 (ambiguity rules).

**Environment label:** outputs below were observed in an Ubuntu 24.04.5 LTS sandbox with coreutils `9.4-3ubuntu6.3` and Python `3.12.3`. Your lab is pinned Debian stable or Kali-rolling. These commands are deterministic, so re-run them and record `dpkg -s coreutils python3`. Any difference in output is a finding to log.

**Artifact source:** the RFC 4648 §10 test vectors (`foobar` and its prefixes). They are a public standard sample. [Unverified] No retired-CTF base32 string was confirmed while authoring this unit, so none is quoted. In the lab you add one you can verify yourself.

> [!question] Entry Prediction  
> Base64 maps 3 bytes to 4 characters. Suppose an encoding has only 32 symbols. (a) How many bits does each character carry? (b) How many input bytes make one complete block with no leftover bits? Commit to both numbers first.
>
> > [!check]- Answer & Why  
> > (a) 5 bits, because $\log_2 32 = 5$. (b) 5 bytes. A block must be a bit count that both 8 (bits per byte) and 5 (bits per character) divide evenly, and the smallest such count is $\mathrm{lcm}(8,5)=40$ bits. That is 5 bytes in and 40/5 = 8 characters out.

### Concrete-to-Abstract Model

**Concrete.** Take the six ASCII bytes of `foobar`: `66 6f 6f 62 61 72`. Look at the first five bytes (40 bits) and cut them into eight 5-bit slices instead of base64's 6-bit slices:

```
01100110 01101111 01101111 01100010 01100001      (f o o b a)
01100 11001 10111 10110 11110 11000 10011 00001   (regrouped, 5 bits each)
  12    25    23    22    30    24    19     1    (index values)
   M     Z     X     W     6     Y     T     B
```

Index 30 is shown as `6` because indices 26–31 are written as the digits `2`–`7`, so a digit's index is the digit plus 24.

**Representational.** The base32 alphabet is `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`. Because 5 bytes make 8 characters, the output length is always padded up to a multiple of 8 with `=`.

**Abstract invariant:** for $k$ bits per character, one block is $\mathrm{lcm}(8,k)$ bits.

| Encoding | bits per char $k$ | block (bits) | bytes in | chars out | `=` possible? |
| --- | --- | --- | --- | --- | --- |
| hex | 4 | 8 | 1 | 2 | never |
| base64 | 6 | 24 | 3 | 4 | 0, 1 or 2 |
| base32 | 5 | 40 | 5 | 8 | 0, 1, 3, 4 or 6 |

[Inference] The digits `0`, `1`, `8`, `9` are probably left out to avoid look-alikes of `O`, `I`, `B`, `g`. What you can rely on is the alphabet itself, not the reason for it.

**Padding rule.** Input length mod 5 decides the padding:

| input bytes mod 5 | data bits | chars needed | `=` added | RFC 4648 §10 vector |
| --- | --- | --- | --- | --- |
| 1 | 8 | 2 | 6 | `f` → `MY======` |
| 2 | 16 | 4 | 4 | `fo` → `MZXQ====` |
| 3 | 24 | 5 | 3 | `foo` → `MZXW6===` |
| 4 | 32 | 7 | 1 | `foob` → `MZXW6YQ=` |
| 0 | 40 | 8 | 0 | `fooba` → `MZXW6YTB` |

Run this and compare with the table:

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: coreutils 9.4-3ubuntu6.3 (provides base32)
for s in f fo foo foob fooba foobar; do printf '%s' "$s" | base32; done
```

```text
# observed
MY======
MZXQ====
MZXW6===
MZXW6YQ=
MZXW6YTB
MZXW6YTBOI======
```

The pad counts 0, 1, 3, 4 and 6 are the only ones base32 can produce. A trailing run of exactly 2 or 5 `=` is therefore not base32, and a run of 3 or more is not base64.

### Worked -> Faded Practice + Misconception Repair

**Worked example: decode `MZXW6YTBOI======` by hand** (the RFC 4648 §10 `foobar` vector).

1. **Fingerprint (target: 20 s).** Length 16, and 16 mod 8 = 0. Strip the six `=`, leaving 10 characters, all inside `A–Z2–7`. Six `=` is a legal base32 pad count, and base64 allows at most 2, so base64 is rejected.
2. **Look up each character's 5-bit value.** Use the alphabet index, then write it in binary.

| char | M | Z | X | W | 6 | Y | T | B | O | I |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| index | 12 | 25 | 23 | 22 | 30 | 24 | 19 | 1 | 14 | 8 |
| 5 bits | 01100 | 11001 | 10111 | 10110 | 11110 | 11000 | 10011 | 00001 | 01110 | 01000 |

3. **First 8 characters give 40 bits.** Cut into bytes: `01100110 01101111 01101111 01100010 01100001` = `66 6f 6f 62 61` = `fooba`.
4. **Last 2 characters give 10 bits.** `01110 01000` is `0111001000`. Take the first 8 bits, `01110010` = `0x72` = `r`. The final 2 bits (`00`) are filler and are discarded. The six `=` mean the input was 5k + 1 bytes, which matches 6 bytes.
5. **Tool check:**

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: coreutils 9.4-3ubuntu6.3 (base32); python3 3.12.3 (stdlib base64)
printf 'MZXW6YTBOI======' | base32 -d; echo
python3 -c "import base64; print(base64.b32decode('MZXW6YTBOI======'))"
```

```text
# observed
foobar
b'foobar'
```

> [!question] Speed Audit (required for every encoding)  
> Write down your hand time and your tool time for this blob. State which was faster and why. Then give one situation where the slower method still wins.
>
> > [!check]- Answer & Why  
> > The tool wins on speed. [Inference] A novice's hand decode of 16 characters takes minutes, while the tool takes as long as typing the command. The lookup and regrouping are mechanical, and a machine does them instantly. The hand method wins when the tool's answer cannot be trusted. Below, `base64 -d` gives wrong bytes on a base32 string, with no warning in one case. Only the fingerprint knowledge tells you the output is wrong.

> [!warning] Magic mode is not understanding  
> CyberChef's Magic operation picks a decode chain for you. You get bytes without knowing which fingerprint fired or which alternatives were rejected. That is the fluency illusion in tool form. In this course, decode once by hand and once with a named tool before you use Magic as a cross-check.

**Failed path (wrong hypothesis):** "`MZXW6YTBOI======` is all letters and 16 is divisible by 4, so it's base64." Decode it as base64 and look at the evidence:

> [!question] Prediction  
> Before you look at the observed output below, predict whether `base64 -d` will succeed on `MZXW6YTBOI======`. If it fails, will it have written any output bytes first?
>
> > [!check]- Answer & Why  
> > It fails. The string ends in six `=`, and base64 permits at most two, so the padding is invalid for base64. The GNU decoder still emits the bytes it decoded before it reached the bad input (observed: 7 bytes), so a non-empty output file does not mean the decode succeeded. Check the exit code and the pad count, not just whether bytes came out.

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: coreutils 9.4-3ubuntu6.3; python3 3.12.3
printf 'MZXW6YTBOI======' | base64 -d > /tmp/o.bin; echo "rc=$?"; xxd /tmp/o.bin
python3 -c "import base64; base64.b64decode('MZXW6YTBOI======', validate=True)"
```

```text
# observed
base64: invalid input
rc=1
00000000: 3195 d6e9 84c1 38                        1.....8
```

Python's strict decode raised `binascii.Error: Excess data after padding`. Two lessons follow. The pad count of 6 kills base64. And the CLI still wrote 7 bytes before failing, so partial output is not a decode.

**A second, quieter failure.** `MZXW6YTB` (the `fooba` vector) fits both fingerprints:

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: coreutils 9.4-3ubuntu6.3
printf 'MZXW6YTB' | base64 -d | xxd
printf 'MZXW6YTB' | base32 -d | xxd
```

```text
# observed
00000000: 3195 d6e9 84c1                           1.....
00000000: 666f 6f62 61                             fooba
```

Python's strict base64 decode also raised no error here. Success without an error does not confirm the decode. This is exactly the "two fingerprints fit" stop condition.

**Misconception repair**

- **"All base-N encodings pack 6 bits per character."** Refuted by the table: hex packs 4, base64 packs 6, base32 packs 5. Block size is $\mathrm{lcm}(8,k)$ bits, so only $k=6$ gives 3 bytes → 4 characters.
- **"Upper-case-only means rot13 or a cipher."** Upper-case is a property of the alphabet, not evidence of a scrambling cipher. `MZXW6YTBOI======` decodes with no key to `foobar`. (rot13 arrives in ch02.it04 and is not needed here.)

> [!question] Faded Step  
> Hand-decode `MZXW6YQ=` (`Q` has index 16). How many data characters are there? How many bits are leftover, and what text do you get? Then check with a tool.
>
> > [!check]- Answer & Why  
> > There are 7 data characters (one `=` stripped), so 35 bits. Cut into 8-bit bytes: `01100110 01101111 01101111 01100010` plus 3 leftover bits `000`. That is `66 6f 6f 62` = `foob`. Python's `base64.b32decode('MZXW6YQ=')` returned `b'foob'`. The `=` count of 1 matches input length 4 (mod 5), as in the padding table.

### The Fingerprint Table and Decision

| Test | hex | base32 | base64 (standard) |
| --- | --- | --- | --- |
| Allowed characters | `0-9a-fA-F` | `A-Z2-7` then `=` | `A-Za-z0-9+/` then `=` |
| Length rule | even | multiple of 8 when padded | multiple of 4 when padded |
| `=` count | none | 0, 1, 3, 4 or 6 | 0, 1 or 2 |
| Quick kill | any `g–z`, any `=` | lowercase, or any of `0 1 8 9` | any `-`, `_` (that's URL-safe) |

Here is the script behind the table. Read it before running it:

```python
import re, sys

def fits(s):
    s = "".join(s.split())            # 1. strip all whitespace
    n = len(s)
    body = s.rstrip("=")
    pad = n - len(body)
    out = []
    if re.fullmatch(r"[0-9a-fA-F]*", s) and n % 2 == 0:
        out.append("hex")
    if re.fullmatch(r"[A-Z2-7]+", body) and n % 8 == 0 and pad <= 6:
        out.append("base32")
    if re.fullmatch(r"[A-Za-z0-9+/]+", body) and n % 4 == 0 and pad <= 2:
        out.append("base64")
    return n, out or ["none of the above -> escalate"]

for line in sys.stdin:
    line = line.rstrip("\n")
    print(f"{line!r:22} len={fits(line)[0]:<3} fits={fits(line)[1]}")
```

**Audit notes (by reading the code, not by running it):**

- Lowercase base32 fails the `[A-Z2-7]` regex.
- The script does not accept URL-safe base64, and it does not accept unpadded input.
- The base32 test allows any pad up to 6, so the non-allowed counts 2 and 5 pass through. You must check those by hand.

> [!question] Prediction  
> Before running the script, predict which fingerprints fit each of these blobs: `MZXW6YTB`, `666F6F626172` and `W^Zp|VR8`. Commit to a list for each one.
>
> > [!check]- Answer & Why  
> > `MZXW6YTB` fits base32 and base64: it is 8 characters, all upper-case letters plus `6`, and every one of those characters is legal in both alphabets. `666F6F626172` fits hex and base64: it has only hex digits and even length, and since 12 is divisible by 4 and digits and upper-case letters are all in the base64 alphabet, base64 also fits. `W^Zp|VR8` fits nothing: `^` and `|` are outside the hex, base32 and base64 alphabets. Overlapping alphabets are the reason a single test is never enough, and any blob with two matches triggers the stop condition.

```bash
# image: Ubuntu 24.04.5 LTS (authoring sandbox); your lab: Debian stable / Kali-rolling
# package: python3 3.12.3 (stdlib re, sys, base64); save the script above as fp.py
printf '%s\n' 'MZXW6YTBOI======' 'MZXW6YTB' 'Zm9vYmFy' '666F6F626172' \
  "$(python3 -c 'import base64;print(base64.b85encode(b"foobar").decode())')" | python3 fp.py
```

```text
# observed
'MZXW6YTBOI======'     len=16  fits=['base32']
'MZXW6YTB'             len=8   fits=['base32', 'base64']
'Zm9vYmFy'             len=8   fits=['base64']
'666F6F626172'         len=12  fits=['hex', 'base64']
'W^Zp|VR8'             len=8   fits=['none of the above -> escalate']
```

`Zm9vYmFy` and `666F6F626172` are the RFC 4648 §10 base64 and base16 vectors for `foobar`. `W^Zp|VR8` is Python's `b85encode(b"foobar")` output. It contains `^`, `|` and punctuation outside every alphabet above, so it is "none of the above".

```mermaid
flowchart TD
  A["Strip whitespace, count n, count trailing equals"] --> B["Test hex, base32 and base64 fingerprints in parallel"]
  B --> C{"How many fingerprints fit?"}
  C -- "0" --> D["None of the above: log it, escalate to a labelled free tool"]
  C -- "1" --> E["Decode by hand rule, confirm with tool, apply flag regex"]
  C -- "2 or more" --> F["STOP: log each candidate decode, go to ch06.it02"]
```

**Alternatives rejected (and why):**

- **Run `base64 -d` and see if it errors.** Rejected: it succeeds silently on `MZXW6YTB` (observed).
- **Run `file(1)` on the blob.** Rejected: it guesses from a signature database and a base32 string has no magic number, so you learn "text" and nothing about the encoding.
- **Open CyberChef Magic first.** Rejected: see the warning above.

**Boundaries and escalation:**

- **Base85** is not hand-decoded. Escalate to a free tool and label it in your solve log: Python's stdlib `base64.b85decode` or CyberChef's explicit From Base85 operation run from a local copy. [Unverified] Which base85 variant a blob uses is not knowable from the string alone, so expect to try more than one.
- **Percent-encoding:** a `%` in the blob means ch02.it01's `%XX` escapes, not these three encodings.
- **Base32hex** (RFC 4648 §7) uses `0-9A-V`. If you see `0 1 8 9` next to upper-case letters, log it and escalate.

**Solve-log line (copy per blob):** `time | blob (first 16 chars) | n | fingerprints fit | decode method (hand/tool) | flag regex hit?`

**Lab step (20 min, within the 30-minute unit timebox).** Find one base32 blob in a retired, publicly archived challenge. Record its URL and your fingerprint, decode it by hand and by tool, and log the times. Do not quote a string from memory.

### Exit Check (Production & Transfer)

> [!question] Causal  
> In two or three sentences, explain why a 3-byte input produces exactly 5 base32 characters followed by 3 `=`. Predict the padding for a 3-byte input before you look at the earlier table.
>
> > [!check]- Answer & Why  
> > 3 bytes are 24 bits. Five characters carry 25 bits, so 5 characters are the minimum and 1 bit is filler. The output must reach a multiple of 8 characters, so 8 − 5 = 3 `=` are added. This matches `foo` → `MZXW6===` (observed).

> [!question] Transfer  
> Classify `MZXQ====`, `Zm9vYg==` and `666F6F` using the fingerprint table, then name the decoded text. Finally, `MZXW6YQ=` fits two fingerprints. What do you do, and what is your stop condition?
>
> > [!check]- Answer & Why  
> > `MZXQ====` is base32: 8 characters, 4 `=` (legal), alphabet match. It decodes to `fo`. `Zm9vYg==` is base64: it contains lowercase and digits `9`, and has 2 `=`. It decodes to `foob`. `666F6F` is hex: even length, only hex digits. It decodes to `foo`. All three classifications and decodes were observed with the classifier and Python's `b32decode`, `b64decode` and `b16decode`. `MZXW6YQ=` fits both base32 and base64 (observed). Do not pick one. The stop condition fires: log both candidate decodes, then follow ch06.it02. In this unit, base32 gives `foob` (observed), which you can confirm in the xxd ASCII gutter.

### Retention Anchors

- **Core primitives:** bits per character $k$; block size $\mathrm{lcm}(8,k)$ bits; base32 uses $k=5$ (5 bytes → 8 characters), alphabet `A–Z2–7`, padded to a multiple of 8 with 0, 1, 3, 4 or 6 `=`.
- **Causal edges:** input length mod 5 determines the pad count. Pad count alone can rule out base64 (more than 2) and base32 (2 or 5). A silent tool success proves nothing, because a base32 string like `MZXW6YTB` also parses as base64.
- **Boundary conditions:** two fingerprints fit means stop and log. Zero fit (for example `W^Zp|VR8`) means escalate to a labelled free tool. Hex-only strings of length divisible by 4 also fit base64. Lowercase, unpadded and URL-safe forms need a separate check by hand.
- **Spiral links:** ch02.it01 supplies hex and percent-encoding as transport. ch02.it02 supplies the 6-bit regrouping this unit generalises.
- **Next:** ch02.it04, Keyless vs Keyed: ROT13 and Single-Byte XOR in Printable Encodings: Bytes in Disguise.
