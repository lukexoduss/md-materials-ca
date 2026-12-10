## Encoding, Encryption, Hash, Signature

### Advance Organizer

**Where this fits.** This is the first unit of Chapter 1, "Triage: From Artifact to Hypothesis." Every crypto challenge hands you a blob of text or bytes. Before any attack, you have to say what kind of thing the blob is. Skip that and you waste an hour "cracking" something that is only formatted.

**The problem it solves.** The four words in the title are often used loosely, and they describe different things. You can tell them apart by asking what you need in order to get back to readable data, or to check it.

| Word | What it does | What you need to reverse or verify it |
| --- | --- | --- |
| Encoding | Rewrites bytes in another alphabet | Nothing secret: only the public recipe |
| Encryption | Hides bytes from anyone without a secret | The key |
| Hash | Squeezes any input into a short fixed-size fingerprint | Nothing can reverse it; you can only re-hash a guess and compare |
| Signature / authenticity tag | Proves the data came from a key holder and was not altered | The key (symmetric tag) or a check value anyone can hold (signature) |

**Concepts introduced here (three):** *reversibility without a key*, *keyed confidentiality*, and *digest and authenticity tag*.

**Prerequisites in one line each.**

- *Bytes as one large number (ch00.it06):* a byte string can be read as one big integer, so its bit length depends on the first byte.
- *Hex and base64 chains (CTF01):* both are ways to write raw bytes with printable characters, and you can stack them.
- *TLS as identity + confidentiality:* TLS both hides traffic and proves who you are talking to. Those are two separate jobs.

**Time budget.** A novice should spend about 10 minutes per unknown artifact on this triage. If you are still stuck after 10 minutes, or after 3 decoding layers with nothing readable, stop and re-triage (see the stop rule below).

---

> [!question] Entry Prediction  
> This string is the first input of Cryptopals Set 1, Challenge 1, a retired, publicly archived exercise set. It uses only letters and digits and looks like gibberish:  
> `SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t`  
> **Commit to a guess before reading on:** is it encrypted, hashed, or something else? What single action would settle it fastest?
>
> > [!check]- Answer & Why  
> > It is almost certainly **encoded**, and the fastest test is to decode it. Base64 has a recognizable look: only `A–Z a–z 0–9 + /`, with `=` padding at the end when needed. Decoding takes one command and needs no secret. If the decoded bytes read as text, no key was involved. Trying the cheapest test first is the whole point of triage.

---

### Intuition to Formalism (Concreteness Fading)

#### Step 1: Concrete scenario (four objects on a desk)

- **A translated note.** You hold a note written in another script. A reader who knows the script (public knowledge) reads it. No secret is involved.
- **A locked box.** The note is in a box. Knowing the box's design does not help; you need the key.
- **A wax stamp (fingerprint).** The note is gone. All that is left is a one-line summary of it. You cannot rebuild the note from the summary, but if someone shows you a note you can check whether it matches.
- **A stamped seal.** The summary is made with a secret stamp. Only the stamp's owner can produce a valid one, so a matching seal says the note is genuine and unaltered.

#### Step 2: Representational table (the same bytes, four treatments)

All values below are real. Run them yourself in the next step.

| Artifact (real source) | What it looks like | Test that decides | Class |
| --- | --- | --- | --- |
| `4927 6d20 …` hex, Cryptopals S1C1 | Hex digits only | Hex-decode → `I'm killing your brain like a poisonous mushroom` | Encoding |
| `SSdtIGti…` base64, same challenge | Letters/digits, no spaces | Base64-decode → the same sentence | Encoding |
| `1b37 3733 …` hex, Cryptopals S1C3 | Hex digits only | Hex-decode → 34 bytes with control characters, not text | Keyed (hypothesis) |
| `e3b0c442 …` 64 hex characters | Hex digits only | Decodes to 32 bytes, none readable; no key mentioned | Digest (hypothesis) |
| `5bdcc146 …` 64 hex characters, RFC 4231 test case 2 | Identical shape to the row above | Only the challenge context says a key was used | Authenticity tag |

The last two rows look the same. **The artifact alone cannot always tell a digest from a keyed tag.** The text around it, such as a protocol description or a "secret" mentioned in the source, decides.

#### Step 3: Abstract invariant rule

> **Triage rule.** Ask of any artifact: *what do I need to get from this back to readable data, or to check it?*
>
> - Only a public recipe → **encoding** (reversibility without a key).
> - A secret key → **encryption** (keyed confidentiality).
> - Nothing can reverse it, and the output is a fixed size → **hash** (digest).
> - A key is required to produce a valid value, and the purpose is "is this genuine?" → **authenticity tag** (symmetric) or **signature** (checkable with a public value).

---

### First-Principles Mechanism & Misconceptions

#### Worked Example 1: Encoding is reversible without a key

**Environment:** Ubuntu 24.04.5 LTS container with Python 3.12.3 (standard library only). This is what I ran, not the pinned Debian lab image. [Inference] The standard-library calls behave the same on your Debian image, but record your own `python3 --version` and `/etc/os-release` in your transcript.

**Predict first:** how many bytes does the hex string decode to, and will the decoded text include a space?

```python
import base64, binascii
h1 = "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d"
b = binascii.unhexlify(h1)
print(b)
print(base64.b64encode(b).decode())
print(base64.b64decode(base64.b64encode(b)))
print(int.from_bytes(b, 'big').bit_length(), len(b)*8)
```

**Observed output:**

```
b"I'm killing your brain like a poisonous mushroom"
SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t
b"I'm killing your brain like a poisonous mushroom"
383 384
```

**Causal reasoning:**

1. Hex and base64 are alphabets for the same underlying bytes. Neither takes a key, so anyone who knows the recipe reverses it.
2. The base64 string in the entry prediction is the same bytes as the hex one, printed in a different alphabet.
3. **Spiral link (bytes as one large number):** the sentence has 48 bytes = 384 bits, but the integer's bit length is 383. The first byte `I` is `0x49 = 01001001`, which starts with a zero bit, so that bit does not count toward the length. The bytes did not change; only the number view dropped a leading zero.

**Decision shown.**

- *Trigger:* a restricted alphabet and the standard padding behavior.
- *Alternative rejected:* "run a cipher search first." That costs far more than one decode, and a decode that works ends the question.
- *Stop and re-triage if:* three decode layers in a row produce no readable structure. The artifact is probably not an encoding chain.

#### Misconception refutation: Predict → Refute → Repair

**Predict (the wrong hypothesis):** "This string looks scrambled, so it must be encrypted."

**Refute:** the observed output above. One decode turned the "scrambled" text into an English sentence with no key anywhere. Evidence that kills the hypothesis: **readable structure after a public-recipe transformation**.

**Repair:** unreadable to the eye does not mean secret. Look scrambled to *you* is a statement about your eyes; *needs a key* is a statement about the transformation. Test the transformation, not the look.

---

#### Worked Example 2: Keyed confidentiality needs the key

Cryptopals S1C2 gives two equal-length buffers. Treat the first as ciphertext and the second as a key of the same length. XOR is the operation you already know (self-inverse, order-independent).

**Predict:** with only the first buffer, can you read the message? With both, what do you get? Does XORing again with the key restore the first buffer?

```python
import binascii
x = binascii.unhexlify("1c0111001f010100061a024b53535009181c")   # ciphertext
y = binascii.unhexlify("686974207468652062756c6c277320657965")   # key
p = bytes(a ^ b for a, b in zip(x, y))
print(p)
print(bytes(a ^ b for a, b in zip(p, y)) == x)
```

**Observed output:**

```
b"the kid don't play"
True
```

**Causal reasoning:**

1. Without `y`, the bytes of `x` are not text. With `y`, XOR turns them into a sentence.
2. XOR is self-inverse, so applying the same key again returns the original, which is the `True` line.
3. The sentence appears **only because we held the key.** That separates encryption from encoding: the secret is the missing ingredient.

**Boundary condition.** A key as long as the message and used once is the textbook strong case. The key-reuse and short-key variants are what later units attack. Do not assume this shape holds when you meet a short key.

#### Worked Example 3: Digest and authenticity tag

Two real test vectors: SHA-256 of `abc` (NIST FIPS 180 example) and HMAC-SHA256 from RFC 4231 test case 2 (key `Jefe`, message `what do ya want for nothing?`). HMAC is a keyed hash and is a symmetric authenticity tag. A signature plays the same role with a public check value instead of a shared key.

**Predict:** change one character of the input. How much of the output changes?

```python
import hashlib, hmac
print(hashlib.sha256(b"abc").hexdigest())
print(hashlib.sha256(b"abd").hexdigest())
print(hashlib.sha256(b"").hexdigest())
print(hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest())
print(hmac.new(b"Jefe", b"what do ya want for nothing!", hashlib.sha256).hexdigest())
```

**Observed output:**

```
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
a52d159f262b2c6ddb724a61840befc36eb30c88877a4030b65cbe86298449c9
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
b3e375524094b7a3fd1c0bacdd4c1f327843ee972e67164831d35b68718cd2b2
```

**Causal reasoning:**

1. Every output is exactly 64 hex characters (32 bytes) whatever the input length, even empty. A fixed-size output means information was thrown away, so **there is nothing to decode back**.
2. One character changed (`c`→`d`, `?`→`!`) and the output looks entirely different. You cannot nudge a digest toward a target.
3. To check a claimed input you re-hash it and compare. You cannot run the process backwards.
4. The HMAC line needs `Jefe`. Without it, you cannot produce the tag for a modified message. That is "authentic": **only a key holder can make a matching value**.

**Decision shown.**

- *Trigger:* a fixed-size, unreadable value with no way to decode it.
- *Alternative rejected:* "decrypt it." Nothing was encrypted, so this fails every time.
- *Stop and re-triage if:* you have spent 10 minutes trying to "reverse" a fixed-size value. Switch to asking what the challenge wants you to *forge, collide, or match*.

---

### Triage Diagram

```mermaid
flowchart TD
    A[Unlabelled artifact] --> B{Does a public decode recipe give readable text?}
    B -- Yes --> C[Encoding: reversible without a key]
    B -- No --> D{Output a fixed size regardless of input?}
    D -- Yes --> E{Does the challenge mention a secret key?}
    E -- No --> F[Digest: nothing to reverse, only compare]
    E -- Yes --> G[Authenticity tag or signature: needs key to forge]
    D -- No --> H[Keyed confidentiality hypothesis: needs the key]
```

---

### Contrasting Cases

| Case | Real artifact | Key needed to read? | Reversible? | Verdict |
| --- | --- | --- | --- | --- |
| 1 | Base64 `SSdtIGti…` (S1C1) | No | Yes, public recipe | Encoding |
| 2 | Hex `1c0111…` XORed with `6869…` (S1C2) | Yes, the second buffer | Yes, with key | Keyed confidentiality |
| 3 | SHA-256 of `abc` (FIPS 180 example) | No key; no way back either | No | Digest |
| 4 | HMAC-SHA256, RFC 4231 test case 2 | Key to *produce*, not to read | No | Authenticity tag |
| **Non-example** | Hex `1b3737…` (S1C3) | Unclear: unreadable but decodes to 34 bytes, varying length | Not yet known | **Hypothesis only: keyed, but you have not shown it** |

Cases 3 and 4 produce 32-byte outputs of the same shape. Only the key distinguishes them.

**The non-example matters.** The S1C3 hex decodes to 34 bytes, of which 30 are printable and 4 are control bytes. That is evidence it is not a plain sentence, but it does not name the primitive. Triage says *"keyed, hypothesis not yet tested."* Later units measure ciphertext to turn that hypothesis into a test.

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In your own words: why can someone with no secret reverse a base64 string but not a SHA-256 digest, even though both look like gibberish?
>
> > [!check]- Answer & Why  
> > Base64 is a bijective rewrite: every input maps to exactly one output and back, so the recipe alone reverses it. SHA-256 maps any-length input to 32 bytes, so many inputs share the space of outputs and information is lost. There is no inverse to apply. You can only try inputs and compare.

> [!question] Discrimination  
> A challenge file contains `d41d8cd98f00b204e9800998ecf8427e` (32 hex characters). The task text says "the server stores only this." Name the likely class and the first test you run, with a stop condition.
>
> > [!check]- Answer & Why  
> > Likely a **digest** (here the well-known MD5 of the empty string): it is fixed-size, there is no key mentioned, and "stores only this" suggests a stored fingerprint. First test: hex-decode and check for readable text (expect none), then ask what the challenge wants you to match. Stop and re-triage after 10 minutes of trying to "decrypt" it. Note that the artifact alone does not separate a digest from a keyed tag; the missing key in the task text is what points to a digest.

> [!question] Novel transfer  
> You see `Zm9vYmFy`. Predict the result of one decode. Then say what you would conclude if the result were 6 bytes of non-text.
>
> > [!check]- Answer & Why  
> > It decodes to `foobar` (6 bytes), so it is an encoding. If the result were 6 bytes of non-text, base64 would still have been the right first decode, but the *inner* content would be something else, such as a keyed ciphertext or a digest fragment. That suggests a second layer and you re-run the triage on the new bytes. Total decode layers without readable structure should stop at three.

> [!question] Spiral link (bytes as one large number)  
> The 48-byte sentence in Worked Example 1 has bit length 383, not 384. Which byte causes that, and would a different first byte change the length?
>
> > [!check]- Answer & Why  
> > The first byte `I` = `0x49` = `01001001`, whose top bit is 0, so the integer is one bit shorter than 8 × 48. A first byte with its top bit set (`0x80` or higher) would give the full 384 bits. This is the same view you used in ch00.it06: the number is determined by the bytes, and leading zeros do not count.

---

### Retention Anchors

**Lean primitives**

- Encoding: public recipe reverses it; no secret.
- Encryption: a key is required to reach readable data.
- Hash/digest: fixed-size output, no inverse, compare by re-hashing.
- Authenticity tag / signature: only a key holder can produce a valid value.

**Causal edges**

- Public alphabet → no secret → reversible by anyone.
- Missing key → the bytes stay unreadable, and applying the same XOR key again restores the original.
- Fixed-size output → information discarded → nothing to reverse.
- Key required to produce → forgery blocked → authenticity.

**Refuted misconception**

- *"It looks like gibberish, so it is encrypted."* Killed by decoding Cryptopals S1C1's base64 to an English sentence with no key.

**Procedure card**

- Decode first (cheap) → classify by what is needed to reverse or verify → label as *hypothesis* until a test confirms it.
- Timebox 10 minutes per artifact. Stop and re-triage after 3 decode layers with nothing readable, or when you are trying to "reverse" a fixed-size value.
