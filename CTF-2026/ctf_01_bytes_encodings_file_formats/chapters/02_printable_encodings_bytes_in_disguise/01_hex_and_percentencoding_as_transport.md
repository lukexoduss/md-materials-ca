## Hex and Percent-Encoding as Transport

### Advance Organizer

**Where you are:** Chapter 2, Unit 9. Chapter 1 taught you to read raw bytes. Chapter 2 covers *printable encodings*: ways to write arbitrary bytes using only characters that survive an email, a URL, or a chat window.

**Prerequisites, one line each:**

- *Hex, binary, ASCII, xxd (ch00.it02):* one byte is two hex digits (two 4-bit nibbles), and ASCII maps byte values `0x20`–`0x7e` to printable characters.
- *Bytes in Python (ch00.it03):* `bytes.fromhex()` and `.hex()` convert between hex text and bytes, and indexing a `bytes` object gives an `int`.

**Problem this unit solves:** you are handed a blob of text that looks like noise. You must decide in seconds whether it is hex, then decode it, and know when your decoder is lying to you.

**New terms:**

- **Transport encoding:** a way of writing bytes as safe printable characters so they can travel through text-only channels. Nothing is hidden or secured; the bytes are just dressed up.
- **Alphabet:** the set of characters an encoding is allowed to use. Hex uses 16 of them: `0-9`, `a-f`, `A-F` (decoders ignore case).
- **Percent-encoding:** a way to write only some bytes as `%` plus two hex digits.

**Timebox:** 20 minutes for a novice. **Stop and re-triage if** the string has an odd length. It is then not clean hex, so check for truncation or a prefix.

> [!question] Entry Prediction  
> The string `666f6f626172` is 12 characters long. (1) How many bytes do you expect it to decode to, and why? (2) If you feed it to a *base64* decoder instead, do you expect an error?

> [!check]- Answer & Why  
> (1) **6 bytes.** Each byte is two nibbles, and each nibble is one hex character, so bytes = characters ÷ 2.  
> (2) **No error.** Every hex character is also a legal base64 character, so a base64 decoder accepts the string and returns different bytes. "The decoder ran" says nothing about what the input really was. You will see this below.

### Concrete-to-Abstract Model

**Concrete case:** the test vector in RFC 4648 §10 (the public standard that defines these encodings). The ASCII text `foobar` is written in hex as `666F6F626172`. The RFC prints uppercase, and lowercase decodes identically. [Verified: recalled RFC test vector; the decode is confirmed by the tool run below.]

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 270" role="img" aria-label="(svg_diagram) Each byte splits into two nibbles; each nibble becomes one hex character; percent-encoding adds a % marker before the same two characters">  
<title>(svg_diagram) Byte → two nibbles → two hex characters, and the %XX variant</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5" font-family="monospace" font-size="15">  
<text x="140" y="30" text-anchor="middle" fill="currentColor" stroke="none">'f' = byte 0x66</text>  
<rect x="20" y="45" width="120" height="36" /><rect x="140" y="45" width="120" height="36" />  
<text x="80" y="68" text-anchor="middle" fill="currentColor" stroke="none">0110</text>  
<text x="200" y="68" text-anchor="middle" fill="currentColor" stroke="none">0110</text>  
<line x1="80" y1="81" x2="80" y2="119" marker-end="url(#ah)" /><line x1="200" y1="81" x2="200" y2="119" marker-end="url(#ah)" />  
<rect x="55" y="121" width="50" height="36" /><rect x="175" y="121" width="50" height="36" />  
<text x="80" y="145" text-anchor="middle" fill="currentColor" stroke="none">6</text>  
<text x="200" y="145" text-anchor="middle" fill="currentColor" stroke="none">6</text>

```
<text x="480" y="30" text-anchor="middle" fill="currentColor" stroke="none">'o' = byte 0x6f</text>
<rect x="360" y="45" width="120" height="36" /><rect x="480" y="45" width="120" height="36" />
<text x="420" y="68" text-anchor="middle" fill="currentColor" stroke="none">0110</text>
<text x="540" y="68" text-anchor="middle" fill="currentColor" stroke="none">1111</text>
<line x1="420" y1="81" x2="420" y2="119" marker-end="url(#ah)" /><line x1="540" y1="81" x2="540" y2="119" marker-end="url(#ah)" />
<rect x="395" y="121" width="50" height="36" /><rect x="515" y="121" width="50" height="36" />
<text x="420" y="145" text-anchor="middle" fill="currentColor" stroke="none">6</text>
<text x="540" y="145" text-anchor="middle" fill="currentColor" stroke="none">f</text>

<text x="320" y="182" text-anchor="middle" fill="currentColor" stroke="none">1 byte → 2 characters, so hex text is always 2× the byte count (even length)</text>
<line x1="20" y1="195" x2="620" y2="195" stroke-dasharray="4 4" />

<text x="20" y="232" fill="currentColor" stroke="none">space = byte 0x20</text>
<line x1="170" y1="228" x2="235" y2="228" marker-end="url(#ah)" />
<rect x="245" y="210" width="40" height="36" /><rect x="285" y="210" width="40" height="36" /><rect x="325" y="210" width="40" height="36" />
<text x="265" y="233" text-anchor="middle" fill="currentColor" stroke="none">%</text>
<text x="305" y="233" text-anchor="middle" fill="currentColor" stroke="none">2</text>
<text x="345" y="233" text-anchor="middle" fill="currentColor" stroke="none">0</text>
<text x="385" y="226" fill="currentColor" stroke="none">% = escape marker;</text>
<text x="385" y="244" fill="currentColor" stroke="none">"2 0" = the same hex pair</text>
```

</g>  
</svg>

**The invariant:** a byte is a number from 0 to 255, and two hex characters can name exactly that range ($16 \times 16 = 256$ values). Hex does not change the bytes. It spells them out. Percent-encoding uses the same spelling but applies it *selectively*: bytes that are safe stay as they are, and bytes that are not get a `%` in front of their two hex digits.

### Worked → Faded Practice + Misconception Repair

#### Worked example: RFC 4648 `foobar`

**Artifact in hand:** `666f6f626172`.

**Step 1: Fingerprint it.**

- Every character is in `[0-9a-fA-F]`.
- The length is 12, which is even.
- Both conditions hold, so the string is a candidate for hex.

**Step 2: Decide.**

| Candidate | Verdict | Why |
| --- | --- | --- |
| Hex | **Try first** | The alphabet and even length fit, and a hex decode is cheap to check. |
| Base64 | Rejected as first guess | Hex digits are a subset of its alphabet, so it would "succeed" on this string even if it were wrong. |
| Plain text | Rejected | The string is printable, but a decode that yields readable text is the test of the hex hypothesis. |

**Step 3: Decode by hand.** Split into pairs: `66 6f 6f 62 61 72`. Use the ASCII anchor that `0x61` is `a`, so `0x6N` is the N-th letter.

- `66` is the 6th letter, `f`.
- `6f` is the 15th letter, `o`.
- `62` is `b`.
- `61` is `a`.
- `72`: `0x70` is `p`, so `0x72` is `r`.

Result: `foobar`.

**Step 4: Decode by tool.**

```bash
# Base image: Debian stable (pinned lab image). Package: xxd (record version: dpkg -s xxd)
echo -n 666f6f626172 | xxd -r -p | xxd
```

```text
00000000: 666f 6f62 6172                           foobar
```

```python
# Base image: Debian stable. Package: python3 (record version: dpkg -s python3)
print(bytes.fromhex('666f6f626172'))
```

```text
b'foobar'
```

[Verified: observed on Ubuntu 24.04.5, Python 3.12.3, xxd 2:9.1.0016-1ubuntu7.20. I did not run these on a Debian stable image; the output is byte-deterministic, so I expect it to match. [Inference]] Record your own `dpkg -s` versions in your solve log.

**Step 5: Which was faster, and why?**

- By hand, cost scales with length: each byte needs one lookup and one composition.
- By tool, there is a fixed cost to type the command, then near-zero per byte.
- So **hand wins below about 8 bytes and the tool wins beyond that.** [Inference: heuristic crossover; time yourself and log your own number.]
- Do not hand the decode to CyberChef's "Magic" operation. It would return an answer without teaching you why it is hex.

#### The failed path

```python
# Base image: Debian stable. Package: python3 (stdlib base64)
import base64
print(base64.b64decode('666f6f626172'))
```

```text
b'\xeb\xae\x9f\xe9\xfe\xb6\xeb^\xf6'
```

[Verified: observed, same environment as above.]

- The decoder returned 9 bytes with no error. Why it takes 9 instead of 6 is the subject of the next unit.
- Eight of the nine bytes fall outside the printable range `0x20`–`0x7e`.
- **Evidence that kills the base64 hypothesis:** the hex decode gives clean printable text and the base64 decode gives binary garbage. Choose by whether the *output* is meaningful, not by whether the decoder complained.

> [!question] Faded Step: Percent-encoding, by hand then by tool  
> This path comes from CVE-2021-41773, an Apache HTTP Server 2.4.49 path-traversal bug where `.%2e` slipped past a filter looking for `..`. [Unverified: recalled from memory, not re-fetched; confirm on NVD.] You are only *decoding* the string:
>
> `/cgi-bin/.%2e/.%2e/etc/passwd`
>
> (a) Decode it by hand. `0x2e` is the ASCII character just before `/` (`0x2f`). (b) Then decode `%2e%2E%252e` by hand, **one pass only**. (c) Log which was faster, hand or tool, and why.

> [!check]- Answer & Why  
> (a) `/cgi-bin/../../etc/passwd`. `%2e` is byte `0x2e`, which is `.`, so `.%2e` becomes `..`. I ran the four-segment form of this path through Python's `urllib.parse.unquote` and it gave `/cgi-bin/../../../../etc/passwd`. [Verified: observed.]  
> (b) `..%2e`. Hex case does not matter, so `%2e` and `%2E` both give `.`. But `%25` decodes to a literal `%`, and the `2e` after it stays as plain text. [Verified: observed in the same Python run.] A second pass would turn that into `.`. Decode once, then re-check the result for more `%XX`.  
> (c) For a handful of triplets, hand wins because there is no setup cost. For a long encoded URL, the tool wins for the same fixed-versus-per-byte reason as in Step 5.

#### Misconception repair

**"If a decoder runs without error, the input was that encoding."** The base64 run above is the counterexample. The tool also fails *quietly* in the other direction:

```bash
# Base image: Debian stable. Package: xxd
echo -n 666f6f62617 | xxd -r -p | xxd
```

```text
00000000: 666f 6f62 61                             fooba
```

[Verified: observed, same environment.] This string is 11 characters long, and `xxd -r -p` returned `fooba` with no error, silently dropping the trailing `7`. Python's `bytes.fromhex` refuses the same input with `ValueError: non-hexadecimal number found in fromhex() arg at position 11`. [Verified: observed.] Treat an odd length as your stop-and-re-triage trigger, because some tools will not warn you.

**"Percent-encoding is a separate scheme unrelated to hex."** It is the same two-hex-digits-per-byte spelling, with `%` as an escape marker so a decoder can tell encoded bytes from literal characters. Because `%` is itself the marker, a literal percent sign must be written `%25`, which is why `%252e` decodes to `%2e` in one pass.

Encoding shows the "selective" part:

```python
# Base image: Debian stable. Package: python3 (stdlib urllib.parse)
from urllib.parse import quote
print(quote('100% a/b?c=d e'))
```

```text
100%25%20a/b%3Fc%3Dd%20e
```

[Verified: observed.] The `%`, space, `?` and `=` bytes (`0x25`, `0x20`, `0x3f`, `0x3d`) got escaped, while letters, digits and `/` stayed as they were. Which bytes get escaped depends on the encoder; this function keeps `/` by default. [Verified: observed.]

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **Causal explanation.** A teammate says: "`xxd -r -p` didn't error, so the blob must be valid hex." Using the alphabet and length fingerprint, explain in two sentences what is wrong with that reasoning and what they should have checked first.
>
> **Novel application.** (A) Decode `%48%65%6c%6c%6f%2520W` by hand, one pass only. Anchors: `0x41` is `A` and `0x61` is `a`. (B) You receive `48656c6c6f2`. Decode what you can by hand, say what the leftover character tells you, and name your next action.

> [!check]- Answer & Why  
> **Causal.** Tool success only means the input was accepted, and a decoder can accept input that is not what it claims to be, or silently drop a dangling nibble. The check that matters comes *before* decoding: is every character in `[0-9a-fA-F]` and is the length even? Afterwards, check that the output is meaningful.
>
> **(A)** `0x48` is `H` (`A`=`0x41`, so `0x48` is 7 letters on). Then `65`=`e`, `6c`=`l`, `6c`=`l`, `6f`=`o`. `%25` is `%`, and `20W` stays literal. One pass gives `Hello%20W`. A second pass would give `Hello W`, but you decode only as many times as the evidence supports. [Verified by hand against the ASCII table; I did not run this specific string.]
>
> **(B)** The 11-character length is odd, so this is not clean hex. The first 10 characters are `48 65 6c 6c 6f`, which is `Hello`. The leftover `2` is half a byte: it could be the start of any `0x2_` byte (space, punctuation) and cannot be recovered. [Inference: truncation is the likeliest cause, but a stray prefix or suffix is also possible.] Next action: do not trust the tool's output as the whole message. Look at the source for a truncated copy, and keep the clean `Hello` as a partial result in your solve log.

### Retention Anchors

**Core primitives**

- Hex: one byte is two hex characters, so n bytes become 2n characters.
- Hex fingerprint: only `[0-9a-fA-F]`, and the length is even.
- Percent-encoding: `%` plus two hex digits, applied only to the bytes that need escaping.
- Decision rule: an even-length, hex-only string gets a hex decode first, and base64 is not the first guess.

**Causal edges**

- Two characters name 256 values, so a hex pair can spell any byte.
- Hex digits are a subset of the base64 alphabet, so a base64 decoder accepts hex text and returns garbage.
- `%` is the escape marker, so a literal `%` must itself be written `%25`.
- Hand cost scales per byte while tool cost is mostly fixed, so hand decoding wins on short strings.

**Boundary conditions**

- Odd length means stop and re-triage, because the string is truncated or carries a prefix.
- Decode once, then re-inspect. Do not loop the decoder until it stops complaining.
- Verify with output meaning (printable text or a known header), never with "no error".
