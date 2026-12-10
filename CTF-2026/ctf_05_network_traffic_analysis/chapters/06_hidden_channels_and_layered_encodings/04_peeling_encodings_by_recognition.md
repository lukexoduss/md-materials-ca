## Peeling encodings by recognition

### Advance Organizer

**Where you are.** Chapter 6 of 9 (Hidden Channels and Layered Encodings), unit 28 of 38. Earlier units in this chapter showed that data can hide in protocol headers, ping payloads, and DNS names. This unit covers the next step: you have found the stream, and its payload does not read as text yet.

**Two refreshers.**

- *ch00.it02:* a byte is shown as two hex digits, printable ASCII is bytes `0x20`–`0x7e`, and base64 and hex are transport encodings that carry bytes as typeable characters.
- *ch03.it02:* `tshark -z follow,tcp,ascii,N` reassembles the segments of TCP stream `N` into one readable conversation.

**The problem this unit solves.** A followed stream shows a blob of characters. The usual mistake is to try decoders until something changes. This unit replaces that guessing with a loop: **classify the blob by what it looks like, apply one decoder, check the result, then stop or repeat.**

**Introduced here (three concepts):**

1. Alphabet and length fingerprints for hex, base32, and base64. The *alphabet* is the set of characters that encoding is allowed to use.
2. ROT13 and single-byte XOR as lightweight obfuscation, meaning a scramble with no secret that anyone can undo.
3. Layer-by-layer decoding with a stop condition.

**Artifact.** The retired picoCTF 2021 Forensics challenge "Wireshark doo dooo do doo...". Retired challenges only; no active competition material.

**Timebox: 15 minutes for a novice.** Spend about 5 on finding the stream and 10 on decoding. **Stop and re-triage if** you are 3 layers deep with no printable output. At that point, reconsider whether the blob is encrypted rather than encoded.

**Honesty note about the commands.**

- The decode commands below were run by the author in an **Ubuntu 24.04.5 container with GNU coreutils 9.4, Python 3.12.3, and xxd 2023-10-25**. That is not your pinned Debian/Kali lab. `tr` and `base64` should behave the same in the lab `[Inference]`, so re-run every block there and trust your terminal over this page.
- The author could not open the picoCTF capture here. Anything the capture itself would print is marked `[Unverified]`.
- The blob text comes from public writeups of the challenge.

> [!question] Entry Prediction  
> Here is the payload of the followed stream. Do not decode it yet:
>
> `Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}`
>
> Commit to two answers. (1) Is this base64, hex, or neither? Name one thing about its *shape* that tells you, without running any tool. (2) What do you predict happens if you force a base64 decode on it anyway?
>
> > [!check]- Answer & Why  
> > **(1) Neither.** Base64 uses only letters, digits, `+`, `/` and trailing `=`. This blob contains spaces, `{`, `}` and `_`, so it cannot be base64. It has far too many non-hex characters to be hex. It also has word-sized chunks (3, 4, 2 letters) and braces in the position a flag's braces would occupy. That shape suggests *letters were changed and punctuation was left alone*.
> >
> > **(2)** The decode either errors out or produces mostly unreadable bytes. A decoder will accept almost any run of letters, so a successful decode proves nothing. Only the readability of the output does. The sections below show this with real output.

### Concrete-to-Abstract Model

**Concrete: fingerprint the real blob with `tr`.**

`tr -d` deletes every character in the given set. Deleting the whole base64 alphabet leaves only the characters that *break* the hypothesis.

```bash
# Image: Ubuntu 24.04.5 container (not the pinned lab; re-run there)
# Package: coreutils 9.4 (tr, wc), Python 3.12.3
B='Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}'
printf '%s' "$B" | wc -c
printf '%s' "$B" | tr -d 'A-Za-z0-9+/='
```

Observed output:

```
46
   {____}
```

That is three spaces, `{`, four underscores, and `}`: nine characters that base64 does not allow. One violation is enough to reject the hypothesis.

**Representational: the fingerprint table.** Use it before you run any decoder.

| Encoding | Allowed characters | Length rule | Size change | Tell |
| --- | --- | --- | --- | --- |
| Hex | `0-9`, `a-f` (either case) | even | 2 characters per byte, output is half the length | Only hex digits, no spaces |
| Base32 | `A-Z`, `2-7`, `=` padding | multiple of 8 when padded | 8 characters per 5 bytes, output about 62% of the length | All capitals, digits limited to 2–7 |
| Base64 | `A-Z`, `a-z`, `0-9`, `+`, `/`, `=` padding | multiple of 4 when padded | 4 characters per 3 bytes, output about 75% of the length | Mixed case, often ends in `=` or `==` |

*Padding* is the trailing `=` signs that fill the last group to full size.

Applying the other two rows to the real blob:

```bash
printf '%s' "$B" | tr -d '0-9a-fA-F' | wc -c      # characters that are not hex
printf '%s' "$B" | tr -d 'A-Z2-7=' | wc -c        # characters that are not base32
```

Observed output:

```
34
38
```

Of 46 characters, 34 break the hex hypothesis and 38 break base32. All three rows are rejected.

**Introducing ROT13 and single-byte XOR (lightweight obfuscation).**

- **ROT13** replaces each letter with the letter 13 places later in the 26-letter alphabet. Digits and punctuation do not change. Applying it twice returns the original, because 13 + 13 = 26. The tell is that letters change, punctuation stays put, and word lengths survive. The most famous tell is that `Gur` is `The`.
- **Single-byte XOR** combines every byte with the same one-byte key (a value from 0 to 255). XOR is a bit-level operation that flips the bits where the key has a 1. Applying the same key again undoes it. The tell is that the length is unchanged and the output bytes are not confined to any text alphabet, so they often include unprintable values.

**Abstract: the loop and its invariant.**

```mermaid
flowchart TD
  A["Blob from followed stream"] --> B["Classify: alphabet and length fingerprint"]
  B --> C["Pick ONE decoder"]
  C --> D["Check the output"]
  D -->|"Readable and matches goal"| E["STOP: extract and verify"]
  D -->|"Looks like another encoding"| B
  D -->|"Non-printable, no magic bytes"| F["Undo: wrong hypothesis"]
  F --> B
  D -->|"3 layers deep, no printable output"| G["Re-triage: probably encrypted"]
```

**Invariant:** a decoder is judged by its *output*, never by whether the input could be decoded. The check step is what makes the loop safe, and it is also why running every decoder in a loop was rejected as an approach. A decoder that accepts your input but returns noise looks like success unless you check.

### Worked -> Faded Practice + Misconception Repair

**Worked example: find the stream and decode it.**

*Step 1: find the stream.* You do not need to read the whole capture. Search every packet for the fingerprint. `Gur`  is the ROT13 form of `The` , and `cvpbPGS` is the ROT13 form of `picoCTF`.

```bash
# Image: pinned Debian/Kali lab; package: tshark (record: tshark --version | head -1)
# File name as recalled from public writeups: shark1.pcapng [Unverified]
tshark -r shark1.pcapng -Y 'frame contains "cvpbPGS"'
```

Expected: at least one packet line. `[Unverified]`: the author did not run this against the capture. Writeups I recall put the text in TCP stream 5, but find the stream number yourself from this hit, because the number is not guaranteed.

*Step 2: follow that stream.* Substitute the stream number you found for `5`.

```bash
tshark -r shark1.pcapng -q -z follow,tcp,ascii,5
```

Expected: a readable conversation that contains `Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}`. `[Unverified]`: the author recalled this from public writeups and did not re-observe it. Reproduce it in your lab first. If your output differs, your terminal wins and this unit should be corrected.

*Step 3: classify, then decode once.* The blob has spaces and braces, so it is not base64, hex, or base32 (shown above). Letters have changed while punctuation and digits survived, and `Gur` appears at the start. Hypothesis: ROT13.

```bash
# Image: Ubuntu 24.04.5 container, coreutils 9.4
echo "$B" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
```

Observed output:

```
The flag is picoCTF{p33kab00_1_s33_u_deadbeef}
```

`tr 'A-Za-z' 'N-ZA-Mn-za-m'` maps each letter to the letter 13 places on, in both cases.

*Step 4: check, then stop.* The output is readable English, and it contains the flag format `picoCTF{...}` that the challenge uses. That meets the stop condition for this artifact. One layer was enough here.

*Step 5: make it repeatable.* The whole path is a pipeline, so re-running it needs no reading:

```bash
tshark -r shark1.pcapng -q -z follow,tcp,ascii,5 \
| tr 'A-Za-z' 'N-ZA-Mn-za-m' | grep -o 'picoCTF{[^}]*}'
```

`grep -o` prints only the part that matches the flag pattern. The author ran the `tr | grep -o` half on the blob text and observed:

```
picoCTF{p33kab00_1_s33_u_deadbeef}
```

The `tshark` half is `[Unverified]` for the same reason as Step 2.

**Failed path: "it is base64."** This is the wrong hypothesis for this unit. A learner sees a blob of letters and reaches for `base64 -d`. Here is what the evidence looks like:

```bash
printf '%s' "$B" | base64 -d | xxd
```

Observed output (stderr and stdout interleaved):

```
base64: invalid input
00000000: 1aea                                     ..
```

GNU `base64` printed two bytes (`1a ea`) *before* reporting an error. Those bytes come from the first three letters, `Gur`, and they mean nothing. Never read partial output as a result.

A lenient decoder that throws away the illegal characters first gets further, and it is still wrong:

```python
# Python 3.12.3
import base64, re
B = b'Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}'
s = re.sub(rb'[^A-Za-z0-9+/]', b'', B)
s = s[:len(s)//4*4]
d = base64.b64decode(s)
print(d)
print('printable fraction: %.2f' % (sum(32 <= c < 127 for c in d) / len(d)))
```

Observed output:

```
b'\x1a\xea\xec\xca{o}\xcb\xe9l\xf1\x92s}\xf1\x9e\x8d4\xd5\xfd\xf7\x86\xaa\xe7\xaa\x8a\xeb'
printable fraction: 0.26
```

The decode succeeded and the output is noise. Only 26% of the bytes are printable, so by the output check it fails. A ROT13 shift of the same input produced readable text. This corrects the misconception: **a blob of letters is not automatically base64.**

**Failed path 2: single-byte XOR on a blob that is not XOR'd.** XOR was not applied to this artifact. I run the 256-key test only to show why the check step must be strong.

```python
hits = [k for k in range(256)
        if all(32 <= c < 127 for c in bytes(x ^ k for x in B))]
print(len(hits))
```

Observed output: `15`. Fifteen of the 256 keys give all-printable output, but only key `0x00` gives readable text, and key `0x00` means "no XOR at all". For example, key `0x01` produces `Fts!rxou!wg!bwqcQFRzb22yon11^0^g22^i^psopnssr|`. **"Printable" is a weak check.** Use the check that matches your goal: the expected flag prefix `picoCTF{`, or real words. A positive single-byte XOR example needs its own real retired artifact. I did not source one, so this unit teaches the *recognition* and the scoring lesson for XOR only `[Unverified]` as to a real-capture case.

**Misconception 2: "decoding once finishes the job; nested layers are rare."** The real artifact has one layer, so I built a nested drill from it. **This is constructed locally from the real artifact's plaintext. It is not from any challenge.** I base64-encoded the plaintext twice:

```bash
INNER=$(printf '\%s' ''$B" | tr 'A-Za-z' 'N-ZA-Mn-za-m')
printf '%s' "$INNER" | base64 -w0 > l1.txt
base64 -w0 < l1.txt > l2.txt
cat l2.txt; echo; wc -c < l2.txt
```

Observed output:

```
VkdobElHWnNZV2NnYVhNZ2NHbGpiME5VUm50d016TnJZV0l3TUY4eFgzTXpNMTkxWDJSbFlXUmlaV1ZtZlE9PQ==
88
```

> [!question] Faded step  
> The blob above is `l2.txt`. Classify it from the table (alphabet and length only), decode it **one layer at a time**, and write the check you apply after each layer. Then answer: what does a third `base64 -d` do, and why does that tell you to stop?
>
> > [!check]- Answer & Why  
> > **Classify:** the characters are all within the base64 alphabet (`tr -d 'A-Za-z0-9+/='` leaves 0 characters, observed), the length is 88 (a multiple of 4), and it ends in `==`. That is base64.
> >
> > **Layer 1:** `base64 -d < l2.txt` gives `VGhlIGZsYWcgaXMgcGljb0NURntwMzNrYWIwMF8xX3MzM191X2RlYWRiZWVmfQ==`. The check shows it is *still* in the base64 alphabet, 64 characters long, ending in `==`, and it is not readable. So it is another layer, and you classify again.
> >
> > **Layer 2:** `base64 -d | base64 -d` gives `The flag is picoCTF{p33kab00_1_s33_u_deadbeef}`. The check shows readable English and the flag format, so you stop.
> >
> > **A third decode** is the failure signal. Observed output was `base64: invalid input` and two bytes, `4e 17`. The input to that decode was readable text with spaces and braces, so it could not be base64, and the output is not printable. The rule is that you stop when the output meets your goal, not when a decoder stops complaining.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Why does the loop check the *output* of each decoder instead of picking the decoder from a list and trusting it? Use the base64 and XOR results from this unit as evidence.
>
> > [!check]- Answer & Why  
> > Because many decoders accept almost any input. In the base64 test, a lenient decoder happily returned 26 bytes of noise with a printable fraction of 0.26. In the XOR test, 15 of 256 keys gave all-printable output, and 14 of them were gibberish. Success of the decoder says nothing about correctness. A check that reflects your goal (the readable sentence, the `picoCTF{` prefix) is what separates a real decode from a coincidence. The loop also needs a stop condition so you do not decode readable text into noise, as the third `base64 -d` did.

> [!question] Transfer  
> You follow a stream and see this payload: `4f6e6520736d616c6c20737465702e` (30 characters). It contains only hex digits.
>
> 1. Which row of the fingerprint table fits, and what output length do you predict?
> 2. What do you check after decoding, and what would make you decode again?
> 3. Suppose that after your third decode you still have unreadable bytes with no known magic number. What do you do, and what is your timebox?
>
> > [!check]- Answer & Why  
> > **1.** Hex: only `0-9a-f`, and the length is even (30). Output is half the length, so 15 bytes. In the lab, `echo '4f6e65...' | xxd -r -p` converts hex text to bytes.
> >
> > **2.** After decoding, check printable fraction, magic bytes (for a file format), or the expected flag format. If the output is again made only of one encoding's alphabet, classify and decode again. If it is readable and matches the goal, stop.
> >
> > **3.** Stop decoding and re-triage. Three layers with no printable output is this unit's trigger to suspect *encryption* rather than encoding, because encoding is reversible by anyone and encryption is not. The unit's total timebox is 15 minutes for a novice, so go back to the stream list and check whether a different stream is the interesting one.
> >
> > *Check on the example:* I composed this blob by hand as a practice string. It is not from any challenge, and I did not run it, so verify it yourself in the lab.

### Retention Anchors

**Core primitives**

- Classify by alphabet and length *before* decoding. Hex: even length, hex digits only. Base32: capitals and `2-7`, multiple of 8. Base64: mixed case, `+`, `/`, `=` padding, multiple of 4.
- ROT13: letters shift by 13, punctuation and digits stay, applying it twice returns the original. `Gur` is `The`. In the lab: `tr 'A-Za-z' 'N-ZA-Mn-za-m'`.
- Single-byte XOR: one key on every byte, length unchanged, output not confined to a text alphabet. Scoring "all printable" is weak (15 of 256 keys passed on a blob that was not XOR'd), so score for your goal instead.

**Causal edges**

- A decoder accepting input does not mean the input was that encoding, so the output check is what makes the loop safe.
- Illegal characters in the blob (spaces, braces) rule out base64 on sight, which is why the alphabet test comes first and costs one `tr`.
- Layers stack, so after each decode you classify again, until the output matches your goal.

**Boundary conditions**

- Re-triage at 3 layers with no printable output: the blob may be encrypted, not encoded.
- Timebox 15 minutes: about 5 to find the stream, about 10 to decode.
- The real artifact here has one ROT13 layer. The nested base64 example is a constructed drill, and a positive single-byte XOR example from a real retired capture was not sourced for this unit. The pcap-side `tshark` outputs are `[Unverified]` until you reproduce them in your lab.
