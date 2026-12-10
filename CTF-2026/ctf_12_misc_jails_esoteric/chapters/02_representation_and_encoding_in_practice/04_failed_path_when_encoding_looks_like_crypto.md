## Failed Path: When Encoding Looks Like Crypto

**Wrong hypothesis:** "This blob is ciphertext. I need the key."

**Artifact:** picoCTF 2021 *Transformation*, a retired Reverse Engineering challenge worth 20 points. The player gets a file `enc` that looks like a short run of unrelated CJK (Chinese/Japanese/Korean) characters, plus a one-line snippet that packs every two characters of the flag into one Unicode character. A player who files this under "crypto" starts hunting for a key, running frequency counts on it, or looking for a cipher name. Dead end 1 of your budget of two. [github](https://p4wnda.github.io/picoCTF-transformation)

**Evidence that kills it:** the first character is code point 28777, which is hex `0x7069`, which is the two bytes `0x70 0x69` and spells `pi` in ASCII (the writeups work out 28777 as the packed form of "p" and "i"). A cipher with a secret key does not give back readable text from two arithmetic operations. The blob had a built-in way back to plain text the whole time. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Reverse%20Engineering/Transformation)[qiita](https://qiita.com/housu_jp/items/e391e125bf10f66e474b)

**Misconception it corrects:** "Unreadable and dense-looking means encrypted."

**Time lost if you miss it:** unbounded, because you are searching for a key that does not exist. **Time to catch it:** about 5 minutes, using the test below.

---

### Advance Organizer

Chapter 2 is about the *representation layer* (how data is physically laid out) and the *encoding layer* (a reversible wrapper). Unit ch02.it01 taught you to read charset, structure and magic bytes as evidence. Unit ch02.it02 taught you to recognise esoteric-language syntax as a fingerprint. This unit adds one decision that sits between "I see a blob" and "I need a cryptographic attack": is a secret missing, or not?

Refreshers (one line each):

- **ch02.it01:** the characters used, the shape of the data, and its first bytes narrow down the encoding.
- **ch02.it02:** a restricted or odd symbol set is a fingerprint of the language or scheme.
- **CTF01:** crypto means some secret value (key, nonce, private exponent) stands between you and the plaintext.

Terms you need, pre-trained:

- **Code point:** the number Unicode assigns to a character. `A` is 65; `灩` is 28777.
- **UTF-8:** the usual way to store code points as bytes. Small numbers take 1 byte, larger ones take 2 to 4.
- **Bit shift `<< 8`:** multiply by 256, i.e. slide a number up one byte.
- **Entropy (informal):** bits of unpredictability per byte, from 0 to 8. Short samples can never score high, because the score is capped near $\log_2(n)$ for $n$ bytes.

You introduce two concepts here: the **encoding/crypto confusion signature** (what makes a keyless blob look keyed) and the **reversibility-without-key test** (the experiment that separates them).

> [!question] Entry Prediction  
> You receive `enc`, 22 CJK characters, plus a note saying "I wonder what this really is." No other files. Before reading further, commit to one first move: (a) run frequency analysis, (b) try common keys, (c) check whether the characters sit in a narrow range and whether a keyless inverse gives readable text, (d) run `binwalk`.
>
> > [!check]- Answer & Why  
> > (c). Moves (a) and (b) assume a hidden secret exists, and that assumption is exactly what is unproven. Move (c) is the cheapest experiment that can kill the crypto hypothesis outright, because it needs no secret to run. Move (d) looks for embedded files, but an artifact that `file` already calls plain UTF-8 text has nothing to carve.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Two coworkers hand you the same unreadable page. One typed it through a table of substitutions anyone can look up. The other locked it with a password they will not give you. The pages look equally unreadable. What differs is whether the information needed to undo them is in the room.

**Representational.** What you observe, and what falsely resembles ciphertext:

| Feature you see | Why it looks like ciphertext | What it actually shows |
| --- | --- | --- |
| Unreadable, non-linguistic text | Ciphertext is unreadable | Any wrapper is unreadable until unwrapped |
| Dense, no repeated words | Good ciphers hide structure | A packing scheme hides it too |
| High *apparent* randomness | Ciphertext fills the byte range | A **fixed alphabet** (bounded code point band) is a constraint real ciphertext lacks |
| No familiar header | No magic bytes | Raw packings have none either |

**Abstract invariant.** Name the transform's parameters. If every parameter is visible in the artifact or handed to you in the task text, the transform is an *encoding*, and you can invert it now. If some parameter must come from somewhere you cannot see, it is *crypto*.

> [!NOTE]  
> This is the **reversibility-without-key test**. It is a test of what you hold, not of how strong the scheme is. A one-byte XOR key is weak crypto but still crypto: the inverse needs a number you do not have.

---

### First-Principles Mechanism & Misconceptions

**Why the packed blob has a bounded alphabet.** The transform builds each character as `first_byte × 256 + second_byte`. ASCII bytes are below 128, so the result stays below $128 \times 256 = 32768 = $ `0x8000`. Printable ASCII flags land mostly in a band of CJK-range code points. The scheme was a lossless packing all along. It resembled ciphertext because the CJK glyphs are unfamiliar, not because anything was hidden.

**Build a known-good baseline** before touching the real artifact (established skill from this chapter). Never use a flag; use neutral text and the transform the challenge gave you.

Environment for every block below (observed): Ubuntu 24.04.5 LTS; Python 3.12.3 stdlib only; `file-5.45`; `xxd` 2023-10-25 (Debian/Ubuntu package `xxd` 2:9.1.0016-1ubuntu7.20). On Debian or Kali the commands are the same. Package versions differ, so treat byte-for-byte output as what *I* observed.

```bash
python3 - <<'EOF'
pt='hello_world_demo_text_'   # neutral stand-in, even length
a=''.join(chr(ord(pt[i])*256+ord(pt[i+1])) for i in range(0,len(pt),2))
print('blob:',a)
print('code point range: %s..%s'%(hex(min(map(ord,a))),hex(max(map(ord,a)))))
print('inverse:',''.join(chr(ord(c)//256)+chr(ord(c)%256) for c in a))
EOF
```

Observed output:

```
blob: 桥汬潟睯牬摟摥浯彴數瑟
code point range: 0x5f74..0x776f
inverse: hello_world_demo_text_
```

The inverse used only the number 256, which is visible in the transform. No key appears anywhere.

**Entropy does not rescue you.** I measured the UTF-8 bytes of an equivalent 33-byte baseline at 3.77 bits per byte (the cap for 33 bytes is about 5.04). The 34-byte Cryptopals ciphertext used below measured 3.91 (cap about 5.09). Encoded and encrypted samples score alike at this size, so entropy cannot discriminate here. A keyless-inverse test can.

```mermaid
flowchart TD
  A[Unreadable blob] --> B{Valid text in a standard encoding?<br/>file, xxd}
  B -->|yes| C{Bounded alphabet or code point band?}
  B -->|no: raw bytes| F[Keep both hypotheses; go to parameter check]
  C -->|yes| D{Can I write an inverse from what the task gave me?}
  C -->|no| F
  D -->|yes| E[Run inverse on baseline, then real blob]
  D -->|no: a value is missing| G[Keyed hypothesis: name the missing parameter]
  E --> H{Output readable?}
  H -->|yes| I[Re-triage the output as a new artifact]
  H -->|no| F
```

**Misconception 1 (Predict, Refute, Repair).**

> [!question] Predict  
> A teammate says: "`enc` has no header, no repeated structure and looks random, so it must be encrypted." Name the flaw.
>
> > [!check]- Answer & Why  
> > **Refute:** none of those three features separates encoding from crypto. A packing scheme also has no header, no visible repetition, and looks random to a reader who cannot read CJK. **Repair:** replace "looks random" with a yes/no question, "does a keyless inverse exist from what I hold?", and name the feature that fooled you (fixed alphabet plus an invertible transform).

**Misconception 2.**

> [!question] Predict  
> You tried base64, hex and base32 on a blob and all failed. A teammate concludes "encoding is ruled out, stop looking." Is that safe?
>
> > [!check]- Answer & Why  
> > **Refute:** you ruled out *named schemes*, not the *class* of keyless invertible transforms. *Transformation* is a custom packing that none of those decoders would touch. The check also never expires on outputs: every result of a decoding step is a new artifact that gets its own triage. **Repair:** keep a standing rule, "re-run artifact triage on every output," and stop only when the output is readable text or matches the flag format.

---

### Contrasting Cases

|  | Artifact | Fixed alphabet? | Missing parameter? | Keyless inverse readable? | Verdict |
| --- | --- | --- | --- | --- | --- |
| **Example A** | picoCTF 2021 *Transformation* (retired, public) | Yes, bounded code point band | None | Yes | Encoding that looked like crypto |
| **Example B** | Cryptopals Set 1 Challenge 3 (public archive) | Yes, hex characters | One key byte | No | Crypto that looked like encoding |
| **Non-example C** | Cryptopals Set 1 Challenge 6 file | Yes, base64 outer layer | Repeating key inside | Outer layer yes, inner no | Both true at once; a single verdict is the error |

Source note on C: the challenge statement describes the file as base64-wrapped ciphertext. I did not fetch it here (the sandbox network allowlist does not include cryptopals.com), so no output is shown. Verify against the archive.

Also note what the Example A copies share: independent writeups quote copies of `enc` with identical openings and different tails, which fits a fixed opening plaintext (`picoCTF{`) mapped deterministically. That fits a keyless packing, but it equally fits a fixed-key cipher. It eliminates only schemes that randomise per copy, so it supports the hypothesis without proving it. [transformation reverse engineering picoctf +2](https://logismo.github.io/posts/transformation-reverse-engineering-picoctf)

---

### Worked Example: *Transformation*

**Timebox (novice): 15 minutes. Stop and re-triage if:** 10 minutes pass with no readable output, or your inverse needs a number you cannot name.

1. **Artifact triage (3 min).** Run on a single character from your `enc` (here the first block, `灩`, since each player's full `enc` differs):

   

   ```bash
   printf '%s' '灩' | file -
   printf '%s' '灩' | xxd | head -2
   ```

   Observed:

   

   ```
   /dev/stdin: Unicode text, UTF-8 text, with no line terminators
   00000000: e781 a9                                  ...
   ```

   *Decision:* valid UTF-8 text, so this is text in a standard encoding, not raw bytes. *Rejected:* "raw ciphertext file" (random bytes would almost never form valid UTF-8 over a whole file).
2. **Charset check (2 min).** Base64, hex and base32 use only ASCII characters; CJK matches none. *Rejected:* all three named schemes.
3. **Name the transform's parameters (3 min).** The challenge text supplies the code, which takes characters in pairs. The only constants are 8 (shift) and 2 (pair size), both visible. *Accepted:* keyless hypothesis.
4. **Baseline, then inverse (5 min).** The baseline block above reproduced the transform and its inverse with no key.
5. **Check the first block against what you can predict.**

   

   ```bash
   python3 -c "c='灩'; print(ord(c), hex(ord(c)), chr(ord(c)>>8)+chr(ord(c)&0xFF))"
   ```

   Observed `28777 0x7069 pi`, matching the first two flag characters.
6. **Re-triage the output (2 min).** If the full inverse yields text that starts with the flag prefix, stop. If not, treat it as a new artifact and return to step 1.

---

### Faded Example: Cryptopals Set 1 Challenge 3

Hex string (34 bytes decoded): `1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736`

Steps 1 and 2 are done for you. **Step 1:** the characters are all in `0-9a-f`, so hex; it decodes to 34 bytes with entropy 3.91, uninformative. **Step 2:** the keyless inverse. The raw bytes are not printable. Base64's decoder also accepts the hex *text* without error (hex is a subset of the base64 alphabet), but returns bytes starting `d5 bd fb df`, which are garbage. A decoder that does not raise an error has not succeeded; only readable output counts.

> [!question] Step 3 (you do it)  
> Name the missing parameter and the cheapest experiment to test it.
>
> > [!check]- Answer & Why  
> > The missing parameter is a key; this is XOR, the CTF01 signature of a secret needed. A single-byte key has only 256 values, so test all 256 and score the outputs. The score cannot be "is it printable": I observed **17** keys giving all-printable output. A crude English-letter-frequency score ranked key `0x58` first (0.68 vs 0.59 for the next), producing `Cooking MC's like a pound of bacon`. The experiment eliminates 255 keys at once because it is scored by language, not by printability.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> State the reversibility-without-key test in one sentence, and name the two features that made *Transformation* resemble ciphertext.
>
> > [!check]- Answer & Why  
> > Test: list the transform's parameters; if all are visible in the artifact or task text, it is an encoding, and if one is missing it is crypto. Features: a fixed alphabet (code points bounded below `0x8000`) and an invertible transform (shift by 8 bits, pair characters). Both look random to a reader but need no secret to undo.

> [!question] 2. Discrimination  
> Artifact P: 30 characters, all in the range `a`-`p`, no key mentioned. Artifact Q: a blob where every code point is below `0x8000` and the challenge gives the packing code. Which is more likely keyless, and what single fact decides?
>
> > [!check]- Answer & Why  
> > Q is keyless: its parameters are visible. P is undecidable from these facts alone; the deciding fact is whether the task text or code supplies every parameter (a restricted alphabet does not prove it is keyless).

> [!question] 3. Novel transfer  
> picoCTF 2021 *New Caesar*, as I recall the statement (verify against the archive; not fetched here): ciphertext written in a 16-letter alphabet `a`-`p`, with a note hinting there is no key. A writeup in the search results shows a single-letter key. What are the two layers, and what limits your search?  
> [ctftime](https://ctftime.org/writeup/26979)
>
> > [!check]- Answer & Why  
> > [Unverified details.] Outer layer: a keyless 16-symbol encoding (4 bits per letter, so two letters per byte). Inner layer: a shift cipher with a hidden key. The key is a single letter from the same 16-letter alphabet, so the key space is 16, small enough to try all values and score each by readability, exactly as in the faded example. It is a layered case like Non-example C.

> [!question] 4. Spiral link  
> (ch02.it01 / ch01.it02) Why could charset alone not separate hex text from base64 text in the faded example, and what does that say about representation versus encoding?
>
> > [!check]- Answer & Why  
> > Hex's alphabet is a subset of base64's, so a base64 decoder accepts hex text and returns different bytes. Alphabet size narrows candidates but only the decoded output's readability confirms one. This is the representation-versus-encoding point: the string's *surface* (what characters it uses) is separate from the *content* it wraps, so you check the content.

---

### Retention Anchors

- **Primitives:** fixed alphabet, invertible transform, missing parameter, keyless inverse.
- **Causal edges:** all parameters visible, so encoding; one parameter missing, so crypto; decoder raising no error does not mean success; every output is a new artifact.
- **Refuted:** "unreadable means encrypted"; "encoding ruled out means stop checking"; "printable output means the right key".
- **Procedure card:** 15 minute timebox. Stop and re-triage if 10 minutes pass with no readable output or your inverse needs an unnamed number. Dead-end budget: two.
- **Next:** ch03.it01 treats state as a hypothesis class.
