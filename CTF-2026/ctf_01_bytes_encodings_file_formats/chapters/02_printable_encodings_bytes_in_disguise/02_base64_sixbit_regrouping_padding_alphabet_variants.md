## Base64: Six-Bit Regrouping, Padding, Alphabet Variants

### Advance Organizer

**Where you are.** Chapter 2/7 (Printable Encodings: Bytes in Disguise), unit 10/29. Two refreshers:

- **Hex (ch02.it01):** it writes every byte as two characters from `[0-9a-fA-F]`, so the text is exactly twice as long as the bytes.
- **xxd (ch00.it02):** it shows bytes as offset, hex columns and an ASCII gutter.

**Problem this unit solves.** Text-only channels such as HTTP headers, URLs, JSON strings and email bodies cannot carry raw bytes. Hex works but doubles the size. Base64 carries the same bytes in 4/3 of the size, and you have already met it inside `Authorization: Basic`. Three new ideas:

- **regrouping:** re-cutting the same bits into different-sized pieces
- **padding:** filler `=` characters added at the end
- **alphabet variant:** a different list of allowed symbols

Two terms first: an *alphabet* is the fixed list of symbols an encoding may use, and an *index* is a number 0–63 that picks one symbol from that list.

**Lab record.** Every output below was captured in one environment.

| Item | Value |
| --- | --- |
| Image the outputs came from | Ubuntu 24.04.5 LTS sandbox, **not** your pinned Debian/Kali image |
| Packages | `coreutils 9.4-3ubuntu6.3` (`base64 (GNU coreutils) 9.4`), `xxd` (version not recorded), Python 3.12.3 |
| Your action | Re-run in your pinned container and record `dpkg -s coreutils | grep Version`. [Unverified] whether error wording and partial-output behaviour are identical on Debian stable or Kali; compare. |
| Licensed tools | None needed. CyberChef is deliberately not used (rule below). |
| Artifacts | RFC 4648 §9–§10 samples, the RFC 7617 Basic-auth example and the RFC 7515 App. A.1 JWS sample. These are public standards samples. No CTF challenge is cited because I did not verify a specific retired one. |

**Timebox (novice): 35 min.** Spend about 10 on the prediction and model, 15 on the hand work, and 10 on the tool run and exit check.

**Stop and re-triage if** any of these happen:

- `-` or `_` appears.
- Length mod 4 is not 0.
- A character falls outside the alphabet.
- The decoder errors.

> [!question] Entry Prediction  
> `foobar` is 6 bytes, which is 12 hex characters. Before reading on, predict:  
> (a) How many base64 characters will `foobar` become?  
> (b) For the 4-byte string `foob`, will the output length be a multiple of 4? Explain using bit counts.

> [!check]- Answer & Why  
> (a) 8 characters, versus 12 for hex. (b) Yes, 8 characters, ending in `==`.  
> 6 bytes is 48 bits, which is exactly 8 groups of 6 bits. 4 bytes is 32 bits, which is 5 full 6-bit groups plus 2 leftover bits. Those 2 bits become a 6th symbol, filled out with zeros. `==` then pads the output to a multiple of 4.  
> The observed outputs are `Zm9vYmFy` and `Zm9vYg==` (Block 1 below).

### Concrete-to-Abstract Model

**Concrete.** Here are the real bytes of `foobar`:

```bash
# env: Ubuntu 24.04.5 | xxd (version not recorded)
printf 'foobar' | xxd
```

```text
00000000: 666f 6f62 6172                           foobar
```

Take the first three bytes, `66 6f 6f`, which is 24 bits. Read them as three 8-bit groups, or as four 6-bit groups. It is the same bits cut differently:

`01100110 01101111 01101111` is `011001 100110 111101 101111`

| 6-bit group | 011001 | 100110 | 111101 | 101111 |
| --- | --- | --- | --- | --- |
| index | 25 | 38 | 61 | 47 |
| symbol | Z | m | 9 | v |

**Representational: the table.** Standard base64 maps indices 0–25 to A–Z, 26–51 to a–z, 52–61 to 0–9, 62 to `+` and 63 to `/`. `=` is a 65th symbol reserved for padding. So `Z` is 25, `m` is 26+12 = 38, and `9` is 61. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

**Abstract: why 3 becomes 4.** One symbol carries 6 bits because $2^6 = 64$. One byte carries 8. 24 is the smallest bit count that both 6 and 8 divide evenly, so 3 bytes map to 4 symbols. The RFC describes exactly this: 24-bit input groups become 4 characters. The output length is $4\lceil n/3\rceil$ for $n$ input bytes. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

> [!note] Why the output looks scrambled  
> A symbol's six bits straddle byte boundaries. For example, `m` (100110) is the last 2 bits of `f` plus the first 4 bits of `o`. Each symbol therefore depends on two neighbouring bytes, and nothing in the text resembles the input. That is why `foo` comes out as `Zm9v`.

**Padding is the leftover.** When the final group has only 8 or 16 bits, zero bits are added on the right to complete 6-bit groups, then `=` fills the output to a multiple of 4. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

| $n \bmod 3$ | leftover bits | symbols from last group | `=` | RFC 4648 §10 example |
| --- | --- | --- | --- | --- |
| 0 | 0 | 4 | 0 | `foo` → `Zm9v` |
| 1 | 8 | 2 | 2 | `foob` → `Zm9vYg==` |
| 2 | 16 | 3 | 1 | `fooba` → `Zm9vYmE=` |

The number of `=` is $(3 - n \bmod 3) \bmod 3$. So `=` records $n \bmod 3$.

```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3 (base64)
for s in f fo foo foob fooba foobar; do printf '%-7s -> ' "$s"; printf '%s' "$s" | base64; done
```

```text
f       -> Zg==
fo      -> Zm8=
foo     -> Zm9v
foob    -> Zm9vYg==
fooba   -> Zm9vYmE=
foobar  -> Zm9vYmFy
```

These match the RFC 4648 §10 test vectors (Block 1). [ietf](https://www.ietf.org/rfc/rfc4648.txt)

**Alphabet variants.** The URL-and-filename-safe alphabet is identical except for the last two symbols: index 62 is `-` instead of `+`, and index 63 is `_` instead of `/`. The RFC names it base64url and says it should not be called plain "base64". The reason connects to ch02.it01: `+` (0x2B), `/` (0x2F) and `=` (0x3D) are awkward inside URLs and file names. The RFC notes that `=` is usually percent-encoded in a URI, or skipped when the data length is known. [www.ietf.org +2](https://www.ietf.org/rfc/rfc4648.txt)

**Spiral link: bytes in Python (ch00.it03).** Read and audit this excerpt. Indexing `bytes` gives ints, `<<` places each byte, and `& 63` is a mask keeping 6 bits.

```python
# env: Ubuntu 24.04.5 | Python 3.12.3 (excerpt of the script I ran)
T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
b = b"foo"
n = (b[0] << 16) | (b[1] << 8) | b[2]
idx = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63]
print(hex(n), idx, "".join(T[i] for i in idx))
```

```text
0x666f6f [25, 38, 61, 47] Zm9v
```

### Worked -> Faded Practice + Misconception Repair

#### Worked Example 1: decode `Zm9vYmFy` by hand, then by tool

The blob is the RFC 4648 §10 vector for `foobar`.

**Step 1: decide before decoding.**

- *Trigger:* 8 printable characters.
- *Length check:* 8 mod 4 = 0.
- *Alphabet check:* all characters are in `[A-Za-z0-9+/=]`.
- *Padding check:* there is no `=`, so $n \bmod 3 = 0$ and $n = 8/4 \times 3 = 6$ bytes.
- *Rejected: hex.* `Z`, `m`, `v` and `y` are not hex digits.
- *Rejected: percent-encoding.* There is no `%`.
- *Rejected: base32.* It is a sibling encoding from the next unit, built from upper-case letters only, so the lower-case letters rule it out.

**Step 2: look up each symbol.** `Z`=25, `m`=38, `9`=61, `v`=47, then `Y`=24, `m`=38, `F`=5, `y`=50.

**Step 3: write each index as 6 bits.**

- `011001 100110 111101 101111`
- `011000 100110 000101 110010`

**Step 4: join and re-cut at 8.**

- `01100110 01101111 01101111`
- `01100010 01100001 01110010`

**Step 5: read bytes.** `66 6f 6f 62 61 72` is `foobar`.

- *Why this works:* step 3 undoes the table, and step 4 undoes the 3-to-4 regrouping. The cut points differ because the unit is 6 bits wide, not 8.
- *Stop condition:* the output is printable ASCII. If you had a flag-format regex, you would test it here.

**Tool pass:**

```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3
echo 'Zm9vYmFy' | base64 -d
```

```text
foobar
```

> [!question] Hand vs tool  
> Record your own two times, then state which was faster and why. Also state when the slower method is still worth doing.

> [!check]- Answer & Why  
> The tool is faster for any realistic length. It does the table lookups and regrouping mechanically, while by hand each group of 4 characters needs four lookups and a careful 24-bit re-cut. [Inference] I did not time either; expect minutes by hand versus seconds to type the command.  
> The hand pass pays off when the tool fails or misleads. The failed path below shows `base64` erroring on stripped padding and on `-`. Only someone who knows the regrouping can see what is wrong and repair it.  
> **Course rule:** CyberChef's "Magic" mode is not allowed as the identification step. It names a result without teaching you the fingerprint, which gives you fluency without understanding.

#### Worked Example 2: recognition in the wild (HTTP Basic)

RFC 7617 defines Basic authentication as sending user-id and password pairs encoded in Base64. Its example sends user `Aladdin` and password `open sesame` as `Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==`. The RFC 7617 page itself returned only fragments in my search, so I cross-checked the example against a second quoting source. [rfc-editor](https://rfc-editor.org/rfc/rfc7617.html)[ietf](https://www.ietf.org/archive/id/draft-ietf-httpauth-basicauth-update-07.xml)

```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3
echo 'QWxhZGRpbjpvcGVuIHNlc2FtZQ==' | base64 -d; echo
printf 'Aladdin:open sesame' | wc -c
printf 'QWxhZGRpbjpvcGVuIHNlc2FtZQ==' | wc -c
```

```text
Aladdin:open sesame
19
28
```

| Decision step | Reasoning |
| --- | --- |
| Trigger artifact | The value follows `Authorization: Basic`. |
| Length | 28 is divisible by 4, so $\lceil n/3\rceil = 7$ and $19 \le n \le 21$. |
| Padding | `==` means $n \bmod 3 = 1$, so $n = 19$. Observed: 19. |
| Rejected: hex | `Q`, `W` and `G` are not hex digits. |
| Rejected: base32 | Lower-case letters are present. |

Run hex first, because every hex string also passes the base64 alphabet test. A hex string whose length is divisible by 4 would otherwise "decode" into garbage.

#### Decision flow

```mermaid
flowchart TD
  A["Unknown printable blob"] --> B{"Only 0-9 a-f A-F and even length?"}
  B -- yes --> H["Hex: decode as ch02.it01"]
  B -- no --> C{"Contains - or _ ?"}
  C -- yes --> U["STOP, re-triage: URL-safe alphabet. Translate - to + and _ to / before decoding"]
  U --> D
  C -- no --> D{"All chars in A-Z a-z 0-9 + / = ?"}
  D -- no --> X["Not base64. Re-triage: head xxd, strings, entropy, tail"]
  D -- yes --> E{"Length mod 4 equals 0?"}
  E -- yes --> F["Decode by hand once, then base64 -d"]
  E -- "mod 4 is 2 or 3" --> P["Padding stripped: restore = up to a multiple of 4, then decode"]
  E -- "mod 4 is 1" --> T["Impossible for valid base64: truncated or not base64. Re-triage"]
  P --> F
  F --> G{"Output printable, matches flag regex, or has a known magic?"}
  G -- yes --> OK["Done"]
  G -- no --> N["Output is another layer: re-triage it from the top"]
```

#### Failed path: strip the `=` and decode anyway

**Wrong hypothesis:** "The `=` is decoration, so `Zm9vYg` is just as good as `Zm9vYg==`."

```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3 | Python 3.12.3
printf 'Zm9vYg' | base64 -d; echo " [exit=$?]"
printf 'Zm9vYg==' | base64 -d; echo " [exit=$?]"
python3 -c "import base64; base64.b64decode('Zm9vYg')"   # Python excerpt
```

```text
foobbase64: invalid input
 [exit=1]
foob [exit=0]
```

For the Python call, my run printed `Error - Incorrect padding` for `Zm9vYg` and for `Zm9vYmE`. The type name shown was `Error`, which is Python's `binascii.Error`, and I printed it through a try/except wrapper. The exact wording came from that wrapped run, not from the one-liner above.

**Evidence that kills it:** two different decoders rejected the stripped string. GNU `base64` also emitted `foob` before failing, so a pipeline that ignores the exit status would keep truncated output. After the `==` was restored, the exit status was 0.

#### Faded step 1: finish `YmE=`

> [!question] Faded step 1  
> The RFC vector `Zm9vYmE=` splits as `Zm9v` (which is `foo`) plus `YmE=`. Given Y=24, m=38, E=4:  
> (1) Write each as 6 bits.  
> (2) Join them and cut into 8-bit bytes. How many full bytes are there, and how many bits are left over?  
> (3) What must the leftover bits be, and what is $n \bmod 3$?  
> (4) What is the full decoded text?

> [!check]- Answer & Why  
> (1) 011000, 100110, 000100.  
> (2) 18 bits make `01100010 01100001` plus 2 leftover bits `00`, which is 2 full bytes: 0x62 `b` and 0x61 `a`.  
> (3) The leftover bits must be zero. The RFC requires encoders to zero the unused bits and allows decoders to reject data where they are not zero. Since 2 bytes were left over, $n \bmod 3 = 2$, which matches the single `=`.  
> (4) `fooba`.  
> My run's bit string ended `...011000100110000100`, which agrees. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

#### Faded step 2: a URL-safe sample with less support

The JWS example in RFC 7515 gives a signature value of `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`. JWS uses base64url encoding for its parts. I verified this sample through secondary sources quoting RFC 7515 App. A.1 and the JOSE/JWT drafts. I did not open the final RFC text. [academia](https://www.academia.edu/123919178/JSON_Web_Signature_JWS_)[ietf](https://www.ietf.org/archive/id/draft-jones-json-web-signature-03.html)

> [!question] Faded step 2  
> No index values are given; compute them from the alphabet table.  
> (1) Which alphabet is it, and which characters prove it?  
> (2) The string is 43 characters long. What is missing, and how many bytes does it decode to?  
> (3) Hand-decode only `dBjf`.  
> (4) Write the shell steps to decode it with `base64 -d`.

> [!check]- Answer & Why  
> (1) URL-safe, because of `-` and `_`.  
> (2) 43 mod 4 = 3, so one `=` was stripped. Restoring it gives 44 characters, which is 11 groups. The last group has 3 symbols, so $10 \times 3 + 2 = 32$ bytes. That is also the size of a SHA-256 output, a sanity check rather than something this unit teaches.  
> (3) d=29, B=1, j=35, f=31 gives `011101 000001 100011 011111`, then `01110100 00011000 11011111`, which is `74 18 df`.  
> (4) Translate the two symbols and restore the padding:
>
> 
>
```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3 | xxd
SIG='dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
printf '%s' "$SIG" | wc -c
printf '%s' "$SIG" | base64 -d | xxd
S2=$(printf '%s' "$SIG" | tr '_-' '/+')=
printf '%s' "$S2" | base64 -d | xxd
printf '%s' "$S2" | base64 -d | wc -c
```
>
> 
>
```text
43
base64: invalid input
00000000: 7418 dfb4 9799 e025 4f                   t......%O
00000000: 7418 dfb4 9799 e025 4ffa 607d d8ad bbba  t......%O.`}....
00000010: 16d4 254d 69d6 bff0 5b58 0558 5384 8d79  ..%Mi...[X.XS..y
32
```
>
> The raw attempt stops at `-` after 9 bytes. The translated, re-padded string gives all 32.  
> For contrast, the header `eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9` is 40 characters with no `-` or `_`. It decodes directly to 30 bytes, namely `{"typ":"JWT",` then `0d 0a`, a space and `"alg":"HS256"}`. That header is also from the same source.

#### Misconception repair

**Claim 1: "Padding is optional decoration with no information."**

> [!question] Predict  
> You delete the `==` from `Zm9vYg==`. What happens in a strict decoder, and is any information actually lost?

> [!check]- Answer & Why  
> It is rejected, as observed above in the failed-path block. `==` records that the last group held 1 byte ($n \bmod 3 = 1$).  
> The RFC says padding is needed when the data size cannot be assumed, and implementations must include it unless the referring specification says otherwise.  
> The nuance is that the information moves into the string length. With the complete string in hand, length mod 4 tells you how many `=` are missing. That is why the 43-character JWS signature is still decodable once you restore its `=`. Padding is redundant only when you know exactly where the string ends. Strict decoders do not assume that. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

**Claim 2: "It looks scrambled, so base64 is encryption."**

> [!question] Predict  
> Can you recover the password in `QWxhZGRpbjpvcGVuIHNlc2FtZQ==` without any secret, and does the output get bigger or smaller than the input?

> [!check]- Answer & Why  
> Yes, and it gets bigger. The decode in Worked Example 2 needed only the public table and one command. It produced `Aladdin:open sesame`, going from 19 bytes to 28 characters.  
> The RFC's security section says base encoding hides data from casual reading but gives no confidentiality, and that this has caused incidents where passwords were leaked.  
> The scrambled look comes only from the 6-bit regrouping shown earlier. [ietf](https://www.ietf.org/rfc/rfc4648.txt)

### Exit Check (Production & Transfer)

> [!question] Production  
> A constructed exercise (not a published sample): a 36-character string uses only `[A-Za-z0-9+/=]` and ends with exactly one `=`. Without running anything, state how many bytes it decodes to and explain why from bit counts. Then say what `=` count you would expect if the string had been exactly 36 characters long from 27 bytes of input.

> [!check]- Answer & Why  
> 36 characters is 9 groups of 4. Eight full groups give 24 bytes. The last group has 3 symbols (18 bits, of which 16 are data and 2 are zero fill), giving 2 bytes. The total is 26 bytes.  
> Check: $26 \bmod 3 = 2$, which implies one `=`, and $4\lceil 26/3\rceil = 36$.  
> For 27 bytes, $27 \bmod 3 = 0$ and $4\lceil 27/3\rceil = 36$, so the length is the same but there is no `=`. The same length can therefore come from different $n$, and the `=` count is what separates them.

> [!question] Transfer  
> RFC 4648 §9 shows input `0x14fb9c03d97e` encoding to `FPucA9l+`. Suppose the same bytes arrive in a URL query as `FPucA9l-`, with `+` swapped for `-` per the URL-safe table. That spelling is derived by swapping one symbol, not a published sample.  
> (a) Which alphabet is it?  
> (b) What does a bare `base64 -d` do: how many bytes come out, and what is the exit status?  
> (c) What is the fix, and what are the correct bytes? [ietf](https://www.ietf.org/rfc/rfc4648.txt)

> [!check]- Answer & Why  
> (a) URL-safe, because `-` is index 62 in that alphabet.  
> (b) The decoder emits the 5 bytes it could decode before the bad character, then errors with exit status 1. It loses the last byte.  
> (c) Translate `-` to `+` and `_` to `/`, then decode, which gives all 6 bytes.
>
> 
>
```bash
# env: Ubuntu 24.04.5 | coreutils 9.4-3ubuntu6.3 | Python 3.12.3
printf 'FPucA9l+' | base64 -d | xxd -p
printf 'FPucA9l-' | base64 -d | xxd -p
printf 'FPucA9l-' | tr '_-' '/+' | base64 -d | xxd -p
python3 -c "import base64;print(base64.urlsafe_b64decode('FPucA9l-').hex())"
```
>
> 
>
```text
14fb9c03d97e
base64: invalid input
14fb9c03d9
14fb9c03d97e
14fb9c03d97e
```
>
> **Why truncation:** `FPuc` gives 3 bytes. `A9l` is 18 bits, which gives 2 bytes. Then `-` is not in the standard alphabet and decoding stops.  
> **Why the exit status is easy to miss:** in a pipe, the status you see is `xxd`'s unless you use `set -o pipefail` or check `PIPESTATUS`. My run printed `exit=1` using `PIPESTATUS`.  
> **Why re-triage first:** at the first `-` or `_`, switch alphabets before blaming the data.

### Retention Anchors

**Core primitives**

- Base64 regroups 3 bytes (24 bits) into 4 six-bit indices that pick symbols from a 64-character table.
- Output length is $4\lceil n/3\rceil$.
- `=` count is $(3 - n \bmod 3) \bmod 3$, so it encodes $n \bmod 3$.
- Standard and URL-safe alphabets differ only at indices 62 and 63 (`+ /` versus `- _`).

**Causal edges**

- 6 and 8 share a common multiple of 24, so 3 bytes map to 4 symbols.
- A symbol straddles byte boundaries, so the text looks scrambled. That is not encryption, and the table is public.
- Stripping `=` removes the explicit $n \bmod 3$. Strict decoders reject it; you can restore it from the length only if the string is complete.
- A `-` or `_` means the URL-safe alphabet, and a bare `base64 -d` will truncate silently if you ignore the exit status.
- Decode once by hand and once by tool. The hand pass is what lets you repair a failure the tool cannot explain.

**Boundary conditions and stop rules**

- Hex is checked before base64 because hex digits are a subset of the base64 alphabet.
- Length mod 4 = 1 cannot occur in valid base64, because 1 symbol holds only 6 bits. That points to truncation or a different encoding.
- `base64` rejecting padding stripped by a spec such as JWS is expected. Restore the `=` and re-translate the alphabet before concluding the data is corrupt.
- A printable blob whose symbols are base64 text has at most $\log_2 64 = 6$ bits of entropy per byte. [Inference] Random-looking input will sit near 6 rather than the ~8 of raw compressed or encrypted bytes. I did not measure this here.
- Timebox 35 minutes. Re-triage at `-`/`_`, a length mod 4 other than 0, a character outside the alphabet, or a decoder error.

**Next:** ch02.it03 (Base32 and Fingerprinting Across Bases).
