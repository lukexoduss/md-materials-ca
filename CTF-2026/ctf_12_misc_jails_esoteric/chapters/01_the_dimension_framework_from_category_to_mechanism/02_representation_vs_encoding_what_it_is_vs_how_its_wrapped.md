## Representation vs Encoding: What It Is vs How It's Wrapped

> [!warning] Verification status  
> [Unverified] (whole-unit label, per your standing rule, because some parts rest on public writeups I cannot check against the original files.)
>
> - **Observed by me:** every command output below was produced in this lab sandbox, which is Ubuntu 24.04.5 LTS, **not** Debian or Kali.
> - **From public writeups:** which challenge is which, its category tag, and what the full files contain. I cannot verify the original challenge files or that they are still hosted. I only use fragments the writeups print.
> - [Unverified] The same commands should run on Kali or Debian (GNU coreutils, `xxd`, `python3`), but I did not run them there.

### Advance Organizer

**Where this fits.** ch01.it01 showed that Misc is not a substrate. It is a bin for challenges whose mechanism you have not named yet. This unit gives you the first two mechanism dimensions to ask about: **what the data is** and **how it is written down**. Unit 3 adds the behavioral dimensions.

**Problem it solves.** A category-less challenge often hands you a string that looks like noise. "What is this?" hides two separate questions. If you merge them, you will stop peeling too early or chase the wrong tool.

**Prerequisites first.** Everything below compares *how data is written* with *what the data is*, so these four ideas come first.

| Idea | Plain meaning | Tiny example |
| --- | --- | --- |
| Byte | A number from 0 to 255, the unit a computer stores | 108 |
| ASCII text | An agreed table from numbers to characters | 108 is `l` |
| Hex | Write each byte as 2 symbols from `0-9a-f` | 108 is `6c` |
| Base64 | Write each group of 3 bytes as 4 symbols from `A-Za-z0-9+/`; `=` pads the end | 3 bytes become 4 symbols |

> [!question] Checkpoint  
> How many characters does hex need for 10 bytes? How many does base64 need for 9 bytes?
>
> > [!check]- Answer & Why  
> > 20 and 12. Hex spends 2 symbols per byte, and base64 spends 4 symbols per 3 bytes. A script I ran confirmed 10 bytes gives 20 hex chars and 9 bytes gives 12 base64 chars. You will need this grouping rule in Worked Example 2.

**Three new terms:**

- **Representation layer:** what the underlying data actually is (text, image, program source). It answers "what is it?"
- **Encoding layer:** a reversible wrapper that rewrites the same bytes in another notation. Anyone who knows the public rules can undo it. It answers "how is it written down?"
- **Nested-encoding chain:** several encoding layers applied one after another. You undo them in reverse order.

### Entry Prediction

> [!question] Commit before reading on  
> InnoCTF 2019's "Hex64" gives a huge file that looks like base64. The writeup's author base64-decodes it and prints the last 300 bytes. Which do you predict?  
> (a) the readable flag, (b) unreadable noise, (c) plain text that is itself another wrapper.
>
> > [!check]- Answer & Why  
> > (c). The writeup shows the decoded output was hex values in the printable range, and decoding those hex values gave more base64. An encoder's output is just text, so another encoder can wrap it again. Nothing in the output marks a layer as the last one. [ctftime](https://ctftime.org/writeup/15986)

### Intuition to Formalism (Concreteness Fading)

**Concrete.** You ship a painting. The painting is the **representation**. Each crate around it is an **encoding**. The outer crate tells you nothing about how many crates there are or what is inside.

**Representational.** This is what the observed fragments look like (Worked Example 2 reproduces them):

```mermaid
flowchart LR
  A["As received: base64-looking text"] -->|"peel 1: base64 decode"| B["Hex-digit text"]
  B -->|"peel 2: hex decode"| C["Base64-looking text"]
  C -->|"peel 3: base64 decode"| D["Hex-digit text"]
  D -->|"repeat until the stop rule fires"| E["Representation R: what it actually is"]
```

**Abstract invariant.** The artifact is $A = E_k(\cdots E_2(E_1(R))\cdots)$. To recover $R$ you undo $E_k$ first, because it was applied last. Each undo returns *either* $R$ *or* another wrapped artifact.

### Worked Example 1: one layer ("Bases", picoCTF 2019)

**Artifact.** The public General Skills writeup for "Bases" says the challenge supplies one short string and hints that it involves number bases. The string is `bDNhcm5fdGgzX3IwcDM1`. [github](https://tcode2k16.github.io/blog/posts/picoctf-2019-writeup/general-skills)

**Hypothesis set**

- H1: base64 wrapper
- H2: hex wrapper
- H3: something else

**Cheapest discriminating experiment.** Run both decoders and see which one accepts the string. That takes seconds and needs no judgment. The hint "bases" fits both H1 and H2, so reading the statement alone cannot separate them.

**Alternatives rejected**

- Eyeballing the symbols: slow and error-prone for a novice.
- CyberChef's Magic operation: a free web tool, fine later, but heavier than a 20-line script. [Unverified] I did not run it here.

```bash
# Base image: Ubuntu 24.04.5 LTS (observed here; Debian/Kali [Unverified])
# Packages: python3 3.12.3. No licensed tool or hardware needed. Novice timebox: 5 min.
cat > peel.py <<'EOF'
import base64, binascii, string, sys
PRINT = set(string.printable.encode())
def try_b64(s):
    try: return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError): return None
def try_hex(s):
    try: return bytes.fromhex(s.decode())
    except (ValueError, UnicodeDecodeError): return None
for line in sys.stdin.read().split():
    s = line.encode()
    print(f"input ({len(s)} chars): {line[:40]}{'...' if len(line)>40 else ''}")
    for name, fn in (("base64", try_b64), ("hex", try_hex)):
        out = fn(s)
        if out is None:
            print(f"  {name:6} -> rejected")
        else:
            ok = all(c in PRINT for c in out)
            print(f"  {name:6} -> accepted, {len(out)} bytes, all printable={ok}: {out[:40]!r}")
EOF
printf '%s\n' 'bDNhcm5fdGgzX3IwcDM1' | python3 peel.py
```

Observed output (trimmed from one five-input run):

```text
input (20 chars): bDNhcm5fdGgzX3IwcDM1
  base64 -> accepted, 15 bytes, all printable=True: b'l3arn_th3_r0p35'
  hex    -> rejected
```

**Decision.** One run eliminated H2, and the clean printable result left H3 with no support, so two of three hypotheses are gone. R is text and E is a single base64 layer.

**Stop and re-triage if:** both decoders reject the string, or you pass 5 minutes. Both failing means your hypothesis set is missing a wrapper, or the string was clipped (see Example 2).

### Worked Example 2: a chain, with two dead ends ("Hex64", InnoCTF 2019)

**Artifact.** CTFtime lists this as a PPC challenge, rated Easy, with a huge file that looks like base64. The category tag says nothing about the mechanism, which is the ch01.it01 point. The writeup's solution is a loop that alternates base64 and hex decoding until the text contains "InnoCTF". I cannot verify the full file, so I use only the two fragments the writeup prints. [ctftime](https://ctftime.org/writeup/15986)[ctftime](https://ctftime.org/writeup/15986)

**Hypothesis set**

- H1: one base64 layer, and the output is the message
- H2: a chain of alternating wrappers
- H3: not a wrapper at all

```bash
# Same sandbox and packages as Example 1. Novice timebox: 15 min.
printf '%s\n' \
 '3YTQ5MzE0ZDU0NjQ2ODRlNTc0NTMwNGQ1NDRlNmI0ZDMyNTEzZA==' \
 'YTQ5MzE0ZDU0NjQ2ODRlNTc0NTMwNGQ1NDRlNmI0ZDMyNTEzZA==' \
 '334f44526b4d7a49314d5464684e5745304d544e6b4d32513d' \
 'ODRkMzI1MTdhNWE0MTNkM2Q=' | python3 peel.py
```

Observed output (trimmed):

```text
input (53 chars): 3YTQ5MzE0ZDU0NjQ2ODRlNTc0NTMwNGQ1NDRlNmI...
  base64 -> rejected
  hex    -> rejected
input (52 chars): YTQ5MzE0ZDU0NjQ2ODRlNTc0NTMwNGQ1NDRlNmI0...
  base64 -> accepted, 37 bytes, all printable=True: b'a49314d5464684e5745304d544e6b4d32513d'
  hex    -> rejected
input (50 chars): 334f44526b4d7a49314d5464684e5745304d544e...
  base64 -> rejected
  hex    -> accepted, 25 bytes, all printable=True: b'3ODRkMzI1MTdhNWE0MTNkM2Q='
input (24 chars): ODRkMzI1MTdhNWE0MTNkM2Q=
  base64 -> accepted, 17 bytes, all printable=True: b'84d32517a5a413d3d'
  hex    -> rejected
```

**Walk-through**

| Step | Experiment | Observed | Verdict |
| --- | --- | --- | --- |
| 1 | Peel the 53-char raw tail as printed | Both decoders reject | **Dead end 1.** This kills "my slice starts on a 4-symbol boundary". It does **not** kill H1 or H2. |
| 2 | Drop 1 leading char (53 → 52, a multiple of 4) | Base64 accepts, giving printable text | Boundary repaired. The decoder's grouping rule explains the failure. |
| 3 | Compare with the writeup's own hex line | A script confirmed that line *ends with* my decoded text | My layer 1 matches the writeup's layer 1. |
| 4 | Peel that hex line | Hex accepts, base64 rejects, output is base64-looking text | The alternation continues. |
| 5 | Drop its first char, peel again | Base64 accepts, output is hex-looking text again | Three layers deep and still wrapped. |

**Dead end 2** is the belief "one peel is final", which is H1. It dies at step 2, because the output is printable text but not a flag. At step 5 the 17-char output is odd-length. [Inference] That means the excerpt is clipped, so I stop here and do not claim to finish the chain.

**Stop and re-triage if:** neither decoder accepts a *correctly aligned* string, or 15 minutes pass with no new layer type. The writeup's stop marker came from the known flag prefix, not from anything in the artifact.

### First-Principles Mechanism & Misconceptions

**Why layers chain.** An encoder accepts *any* bytes and emits bytes. Base64 emits printable text, so its output qualifies as input for hex, base64, or anything else. Nothing marks "last". [Inference] Since a hex layer doubles size and a base64 layer multiplies it by 4/3, a very large file is consistent with many layers.

**Why fragments fail.** Base64 length is $4\lceil n/3\rceil$ and hex length is $2n$. A string whose length is not a multiple of 4 cannot be strict base64. That is exactly what step 1 hit.

**Boundary.** A short string made only of `0-9` and `a-f` whose length is a multiple of 4 is accepted by *both* decoders. When that happens, read the two outputs and keep the one that makes sense.

> [!question] Misconception 1: "Representation and encoding are the same question."  
> **Predict:** The public TAMUctf "Russian Nesting Dolls" writeup converts a base64 blob into a JPEG image. After peeling base64, is the result text?  
> [ctftime](https://ctftime.org/writeup/19192)
>
> > [!check]- Answer & Why (Refute → Repair)  
> > **Refute:** No. The result is an image, so R is "image" even though E was base64. The same wrapper can enclose text, images, or anything else, so the wrapper tells you nothing about R.  
> > **Repair:** Ask two questions in order. First, "how is it wrapped?" and peel. Second, "what is underneath?" and open it with the right viewer.

> [!question] Misconception 2: "Once I peel a layer, I have the final form."  
> **Predict:** In Example 2, step 2 produced clean printable text. Is that the answer?
>
> > [!check]- Answer & Why (Refute → Repair)  
> > **Refute:** The text was hex digits, which is another wrapper. A successful decode only proves *that layer* was a wrapper.  
> > **Repair:** After every peel, ask whether the output is R. Check it against the challenge's expected shape, or peel again.

### Faded Example 3: a wrapper-looking residue (interencdec, picoCTF 2023)

The public writeup says the file's base64 decodes to a Python bytes-literal string `b'…'`, which is base64 again, and the result then needs a letter shift of 7. [pens](https://tsaqiffawwaz.it.student.pens.ac.id/writeups/cylab-picoctf-cryptography-interencdec.html)

```bash
# Same sandbox. Packages: coreutils 9.4-3ubuntu6.3. Novice timebox: 10 min.
printf "b'd3BqdkpBTXtqaGx6aHlfazNqeTl3YTNrX2kyMDRoa2o2fQ=='" | base64 -d 2>&1 | head -c 60; echo
printf "b'd3BqdkpBTXtqaGx6aHlfazNqeTl3YTNrX2kyMDRoa2o2fQ=='" | tail -c +3 | head -c -1 | base64 -d; echo
```

Observed output:

```text
base64: invalid input

wpjvJAM{jhlzhy_k3jy9wa3k_i204hkj6}
```

**Given step 1.** The literal `b'` and `'` are residue from how Python *prints* a bytes value. I classify this as [Inference] residue of display, not a deliberate wrapper. Strip it, then decode. I used `head -c -1` because my string has no trailing newline. The writeup's `head -c -2` presumably accounts for the newline in the real file.

> [!question] Your step 2  
> The output is `wpjvJAM{jhlzhy_k3jy9wa3k_i204hkj6}`. The expected flag prefix is `picoCTF`. Is this R? What does the first seven letters tell you?
>
> > [!check]- Answer & Why  
> > It is not R. The braces fit the flag shape, but the letters do not spell the prefix. I ran `printf 'wpjvJAM' | tr 'A-Za-z' 'T-ZA-St-za-s'` and observed `picoCTF`. That is a 7-step letter shift, which has a key (7). It belongs to CTF01's family of classical ciphers, not to this unit's wrappers.

### Contrasting Cases

| Case | Representation R | Wrapper(s) | Lesson |
| --- | --- | --- | --- |
| Bases (picoCTF 2019) | Text | Base64, once | One peel finishes it |
| Hex64 (InnoCTF 2019) | Text, per writeup | Alternating base64 and hex, many | A peel can expose another wrapper |
| Russian Nesting Dolls (TAMUctf 2020) | Image (JPEG) in one branch | Base64, then more | R need not be text |
| **Non-example:** interencdec layer 3 | Text | Letter shift with key 7 | Needs a key; not an encoding layer here |

The same Russian Nesting Dolls writeup also uses a password to decrypt a message. That password step is the CTF01 kind of wrapper and is outside this unit. [ctftime](https://ctftime.org/writeup/19192)

### Field Card: the peel loop

1. Run both decoders on the current string (about 1 minute per layer).
2. If one accepts and the output is plain text, ask whether it is R. If not, peel again.
3. If both reject, check alignment first (length a multiple of 4 for base64), then re-triage.

**Timebox for a novice:** 15 minutes total. **Stop and re-triage if:** both decoders reject an aligned string, the stop marker never appears, or the time is up.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Define representation and encoding in one sentence each. Then explain why peeling one layer can expose another.
>
> > [!check]- Answer & Why  
> > Representation is what the data is (text, image, ...). Encoding is a reversible wrapper that rewrites the same bytes in another notation. Encoders accept any bytes and emit bytes, so their output is eligible for another wrapper and carries no "last layer" marker.

> [!question] 2. Discrimination  
> Classify each as representation, encoding, or neither: (a) after base64 decoding, the bytes open as a JPEG; (b) after decoding, a password prompt appears; (c) the string starts with `b'` and ends with `'`.
>
> > [!check]- Answer & Why  
> > (a) R is image, E is base64. (b) Neither. A password-gated step is the CTF01 kind of wrapper. (c) Neither. It is display residue from printing a Python bytes value, so strip it and decode.

> [!question] 3. Novel transfer  
> A file is 800 characters of base64 text. The author applied hex to R, then base64. How many bytes is R? Which layer do you peel first?
>
> > [!check]- Answer & Why  
> > Peel base64 first, because it was applied last. 800 chars is 600 bytes. Those 600 bytes are hex text, so R is 300 bytes. This matches my computed check: 300 bytes becomes 600 hex chars, which becomes 800 base64 chars.

> [!question] 4. Spiral link (ch00.it01)  
> A file's text uses only the symbols `+ - < > [ ] . ,`. Is this a wrapper to peel? Where would a base64 layer fit?
>
> > [!check]- Answer & Why  
> > It is a representation, a program in an esoteric language, so recognizing the alien syntax comes from the ch00.it01 primer. No decoder applies. If those symbols had arrived *inside* base64 text, you would peel base64 first and only then recognize the language. Peeling wrappers and running a program are separate steps.

### Retention Anchors

- **Primitives:** representation (what it is), encoding (how it's wrapped), chain (layers undone in reverse order).
- **Causal edges:** encoders accept any bytes and emit bytes, so output can be wrapped again. Base64 groups of 4 explain why a clipped slice rejects. A decoder accepting a string proves that layer exists, not that you are done.
- **Refuted misconceptions:** (1) "representation and encoding are one question", refuted by the base64 → JPEG case. (2) "one peel is final", refuted by Hex64's alternating hex and base64 layers.
- **Failed path to remember:** a rejected decode of an unaligned slice kills the *slice*, not the hypothesis.
