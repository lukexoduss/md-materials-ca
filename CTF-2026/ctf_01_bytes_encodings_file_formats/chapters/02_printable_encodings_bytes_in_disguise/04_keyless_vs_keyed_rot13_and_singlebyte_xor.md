## Keyless vs Keyed: ROT13 and Single-Byte XOR

### Advance Organizer

**Position:** Chapter 2/7 (Printable Encodings), unit 12/29. You have peeled hex, Base64 and Base32 layers. This unit covers what is left when a layer decodes cleanly but the result still looks like noise.

**Refreshers (one line each):**

- *Base64 (ch02.it02):* it regroups 3 bytes into four 6-bit characters, pads with `=`, and has a recognisable alphabet and length rule.
- *Byte histograms and entropy (ch01.it02):* entropy measures how evenly the 256 byte values are used. English text sits around 4–5 bits per byte and compressed or encrypted data sits near 8.

**Problem solved:** some transforms are not encodings in the Base64 sense. Two families matter here:

- **Keyless reversible transform (ROT13):** the algorithm is the whole secret, so anyone who recognises it can undo it.
- **Keyed transform (XOR with one byte):** you need the key. A one-byte key has only 256 possible values, so you can search for it instead of guessing.

**Environment for every block below.**

- Lab target: pinned Debian stable or Kali-rolling. Record your versions with `dpkg -s coreutils python3 xxd`.
- Author's observed output came from Ubuntu 24.04.5 (`coreutils 9.4-3ubuntu6.3`, `python3 3.12.3-0ubuntu2.1`, `xxd 2:9.1.0016-1ubuntu7.20`).
- `tr`, `base64` and Python `bytes` behave the same on both [Inference]. If your Debian output differs, log the difference as a finding.
- No licensed tools are used. CyberChef (free, open source, from GCHQ) is mentioned once, as a comparison.

**Timebox (novice):** 40 min total: 10 min ROT13, 20 min the XOR worked example, 10 min the faded drill.

**Stop and re-triage if:** no key gives readable output or a matching crib. The key is then probably longer than one byte, which is deferred to a later arc. Stop immediately if the transform changes non-letter bytes and you were assuming ROT13.

> [!question] Entry Prediction  
> Take a 34-byte English sentence and XOR every byte with the same one-byte key. Will the entropy go up toward 8, go down, or stay exactly the same? Commit to an answer and a reason before opening the check.

> [!check]- Answer & Why  
> It stays exactly the same. XOR with a fixed key sends each byte value to a different value, one-to-one. The 256 histogram counts are relabelled, not changed, so the entropy formula gives the same number. Observed: `3.9147` before and after the key `0x58`.
>
> This has a consequence: entropy cannot tell you the key. It can only tell you the blob is *not* strongly compressed or encrypted. Low entropy plus unreadable bytes points to a simple transform.

### Concrete-to-Abstract Model

**Concrete: a keyless case.** This is the retired picoGym practice challenge `13` (Cryptography). Its prompt gives the string below. Some writeups attribute different years to it, so I make no claim about the year [Unverified].

```
cvpbPGS{abg_gbb_onq_bs_n_ceboyrz}
```

**Trigger:**

- The punctuation `{ } _` is intact, and the shape is 4 lowercase + 3 uppercase + braces. That matches the flag-format regex `picoCTF{...}` from your triage routine.
- The letters are wrong but the *positions* are right.

**Rejected alternatives:**

- *Base64:* its alphabet has no `{`, `}` or `_`, and the length does not fit.
- *XOR:* it would also change `{`, `}` and `_`, and they are untouched here.

**By hand.** Write the alphabet as two rows and swap rows. ROT13 means rotate each letter 13 places. The alphabet has 26 letters, so 13 is exactly half.

```
A B C D E F G H I J K L M
N O P Q R S T U V W X Y Z
```

- `c` is in the top row, so it becomes `p`.
- `v` is the 9th letter of the bottom row, so it becomes the 9th of the top row, `i`.
- Continuing gives `cvpbPGS` → `picoCTF`.
- Because the swap is symmetric, applying ROT13 twice returns the original. This is why no key is needed.

**By tool:**

```bash
# image: Debian stable/Kali (pinned) | pkg: coreutils | observed on Ubuntu 24.04.5, coreutils 9.4-3ubuntu6.3
echo 'cvpbPGS{abg_gbb_onq_bs_n_ceboyrz}' | tr 'A-Za-z' 'N-ZA-Mn-za-m'
echo 'Hello' | tr 'A-Za-z' 'N-ZA-Mn-za-m' | tr 'A-Za-z' 'N-ZA-Mn-za-m'
# observed:
# picoCTF{not_too_bad_of_a_problem}
# Hello
```

> [!question] Hand vs Tool Log (ROT13)  
> Time yourself decoding only the first 7 characters by hand, then the full string with `tr`. Write down which was faster and why.

> [!check]- Answer & Why  
> Record your own times. The expected pattern is that `tr` wins on the full string, and the 7-character hand decode wins as a *test* of the hypothesis. Seven characters against the known `picoCTF` prefix confirm ROT13 in seconds, before you type a command [Inference]. The hand pass is what builds recognition. A tool that only prints an answer does not.

**Representational: a keyed case.** XOR compares two bits and outputs 1 when they differ.

| a | b | a XOR b |
| --- | --- | --- |
| 0 | 0 | 0 |
| 0 | 1 | 1 |
| 1 | 0 | 1 |
| 1 | 1 | 0 |

A byte is 8 bits, so XOR works bit by bit:

```
0x1b  = 0001 1011   (cipher byte)
0x58  = 0101 1000   (key)
XOR   = 0100 0011 = 0x43 = 'C'
```

Applying the same key twice cancels out: $(c \oplus k) \oplus k = c$.

```mermaid
flowchart TD
  A["Blob decodes cleanly but is unreadable; entropy not near 8"] --> B{"Crib available? flag format or file magic at offset 0"}
  B -- yes --> C["key = cipher byte XOR crib byte; test all crib bytes"]
  B -- no --> D["Try all 256 keys; rank by letters+space ratio"]
  C --> E{"Every crib byte matches?"}
  D --> F{"One key clearly beats the rest?"}
  E -- yes --> G["Apply key to whole blob; re-identify result"]
  F -- yes --> G
  E -- no --> H["Re-triage: key longer than 1 byte, or wrong format guess"]
  F -- no --> H
```

**Invariant:**

|  | ROT13 | Single-byte XOR |
| --- | --- | --- |
| Secret | none, the algorithm itself | one byte, 256 possibilities |
| Touches | letters only | every byte |
| Histogram | letters rotated within A–Z | all 256 values relabelled (not a shift) |
| Recovery | recognise it | search or crib |

### Worked → Faded Practice + Misconception Repair

**Worked example: Cryptopals Set 1, Challenge 3 ("Single-byte XOR cipher").** This is a public, archived exercise set. The ciphertext is:

```
1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736
```

**Step 1: fingerprint.** It is 68 characters, all `[0-9a-f]`, and the length is even. That is hex, so 34 bytes.

**Step 2: failed path.** The hypothesis is: "the hex decode produced unreadable bytes, so it was the wrong decoding."

The evidence against it is that the fingerprint fits perfectly. The bytes also include `0x1b`, a control byte. ROT13 only touches A–Z and a–z, so it cannot turn that byte into text. That points to a transform that changes every byte.

A caution about entropy on short blobs: with 34 bytes the maximum possible entropy is $\log_2 34 = 5.087$. A low entropy number therefore carries less information here than on a long file.

**Step 3: by hand, using frequency.** Under a fixed key the most common byte is the relabelled most common plaintext byte. Counting gives `0x78` six times, then `0x37` five times. In English the most common byte is usually space, `0x20`. So the guess is $k = 0x78 \oplus 0x20 = 0x58$.

Check with the bit arithmetic above: `0x1b ^ 0x58 = 0x43 = 'C'` and `0x37 ^ 0x58 = 0x6f = 'o'`. The text starts with "Co".

**Step 4: by tool.** Decision first. A crib was not available because the plaintext is unknown. So score all 256 keys. Two scorers were tried:

- *Rejected:* printable ratio (fraction of bytes in `0x20–0x7e`). It cannot separate the candidates.
- *Chosen:* letters-plus-space ratio.

```python
# image: Debian stable/Kali (pinned) | pkg: python3 | observed on Ubuntu 24.04.5, Python 3.12.3
ct = bytes.fromhex("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736")

def printable_ratio(b):
    return sum(0x20 <= x <= 0x7e for x in b) / len(b)

def texty_ratio(b):
    return sum((0x41 <= x <= 0x5a) or (0x61 <= x <= 0x7a) or x == 0x20 for x in b) / len(b)

ties = [k for k in range(256) if printable_ratio(bytes(c ^ k for c in ct)) == 1.0]
print("keys tied at printable==1.0:", [hex(k) for k in ties])
rows = sorted(((texty_ratio(bytes(c ^ k for c in ct)), k) for k in range(256)), reverse=True)
for s, k in rows[:4]:
    print(f"texty={s:.3f} key=0x{k:02x} ({k}) {bytes(c ^ k for c in ct)!r}")
```

```
# observed:
keys tied at printable==1.0: ['0x47', '0x4a', '0x4d', '0x4f', '0x50', '0x51', '0x53', '0x55', '0x56', '0x58', '0x59', '0x5a', '0x5b', '0x5c', '0x5d', '0x5e', '0x5f']
texty=0.971 key=0x58 (88) b"Cooking MC's like a pound of bacon"
texty=0.794 key=0x78 (120) b'cOOKING\x00mc\x07S\x00LIKE\x00A\x00POUND\x00OF\x00BACON'
texty=0.794 key=0x5f (95) b"Dhhlni`'JD t'knlb'f'whric'ha'efdhi"
texty=0.765 key=0x7f (127) b'dHHLNI@\x07jd\x00T\x07KNLB\x07F\x07WHRIC\x07HA\x07EFDHI'
```

**What the output teaches:**

- Printable ratio alone leaves 17 keys tied, so it cannot find the key.
- Key `0x58` wins clearly on the letters-plus-space score.
- Key `0x78` differs from `0x58` by one bit (`0x20`). It flips letter case but turns spaces into `0x00`, so it scores lower. Always look at the top few rows, not only the first.
- The hand method and the tool agree on `0x58`.

**Timebox and stop condition for this procedure.** Give this search 20 minutes. If no key scores far above the rest, stop and re-triage. The key is probably longer than one byte, which is deferred.

> [!question] Hand vs Tool Log (XOR)  
> Which was faster here, the hand frequency guess or the 256-key script? State why.

> [!check]- Answer & Why  
> Record your own times. The expected pattern is that the hand guess is fastest *when you already know a byte is probably a space*, since it takes one subtraction and two checks. The script is faster when you have no guess, and it is the safer check because it tests all 256 keys instead of trusting one hunch [Inference].
>
> The CyberChef "Magic" mode can name a likely decode in one click. It does not show which artifact triggered the choice or which alternatives it rejected. Use it only after you can do the same job by hand, otherwise you are practising the tool and not the skill.

**Faded step: a crib instead of a score.**

This is a **synthetic drill**. I built it from the public PNG signature (`89 50 4e 47 0d 0a 1a 0a`) and XOR'd it with `0x5a`. It is *not* a retired challenge and is not presented as one. Here is the blob, in Base64:

```
0woUHVdQQFA=
```

The first two steps are done for you:

1. Fingerprint. It has 12 characters, ends in one `=`, and has no `-` or `_`. That is standard Base64 for 8 bytes.
2. Decode. Observed on `coreutils 9.4`: `xxd` shows `d30a 141d 5750 4050`.

> [!question] Faded Step  
> Failed-path check first: "the Base64 decode looks like garbage, so the alphabet must be wrong." What evidence kills that hypothesis? Then write a loop that finds which single-byte key turns the first four decoded bytes into the PNG signature's first four bytes.

> [!check]- Answer & Why  
> **Why the hypothesis fails.** The length and padding match (8 bytes ≡ 2 mod 3, so one `=`). The URL-safe decode gives identical bytes (observed `True`), because no `-` or `_` occurs. The Base64 layer is right. The garbage is the *next* layer's output.
>
> **The loop:**
>
> 
>
```python
# image: Debian stable/Kali (pinned) | pkg: python3 | observed on Ubuntu 24.04.5, Python 3.12.3
ct = bytes.fromhex("d30a141d57504050")
sig = bytes.fromhex("89504e47")
print([hex(k) for k in range(256) if bytes(c ^ k for c in ct[:4]) == sig])
# observed: ['0x5a']
```
>
> A crib is faster than scoring here because four bytes give a unique answer.

**Misconception repair.**

- **"Anything that decodes to garbage has the wrong decoding."** Wrong. A correct Base64 or hex decode can produce garbage if the decoded bytes are themselves transformed. Judge the decode by the alphabet-and-length fingerprint, not by whether the result is readable.
- **"XOR obfuscation needs the key guessed."** Wrong. A one-byte key has 256 candidates, which is trivial to search. If you know the file type, one crib byte gives the key directly: $k = c \oplus p$.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (Causal)  
> Why does XOR with a fixed one-byte key leave the entropy unchanged yet change the printable ratio? And why did 17 keys tie in the worked example?

> [!check]- Answer & Why  
> The key relabels byte values one-to-one, so the *counts* are unchanged and the entropy is too (observed `3.9147` before and after). The *values* move, so which bytes fall in `0x20–0x7e` changes. For this ciphertext, 17 keys happen to map every byte into that range, so printable ratio cannot separate them. Letters and spaces are a much narrower target, which is why `0x58` stands out.

> [!question] Exit Check 2 (Transfer)  
> **Synthetic drill (built from the public ZIP magic `50 4B 03 04`, not a challenge):** a blob decodes to bytes starting `43 58 10 17`, and `file` says `data`. Give the key, the evidence, and your stop condition.

> [!check]- Answer & Why  
> Take the first byte: $0x43 \oplus 0x50 = 0x13$. Check the other three: `58^4b = 13`, `10^03 = 13`, `17^04 = 13`. All four give `0x13`, so the key is `0x13` (the search confirmed it is the only key matching the 4-byte crib). Apply it to the whole blob and re-identify the result.
>
> The crib beats scoring because four bytes at a known offset give a unique match. **Stop condition:** if the first byte fits but the second does not, stop. The key is longer than one byte or the format guess is wrong, and you should re-triage.

### Retention Anchors

**Core primitives:**

- ROT13 rotates letters by 13 and leaves everything else alone. It is its own inverse.
- XOR with key $k$ is its own inverse, and a one-byte key has 256 possibilities.
- Plaintext scoring: letters-plus-space ratio. Known-header crib: $k = c \oplus p$ at offset 0.

**Causal edges:**

- Fixed-key XOR relabels byte values, so entropy stays put and key recovery needs a crib or a score.
- Printable ratio is too weak (17 ties), and letters-plus-space separates the candidates.
- A crib, when you can guess the type, is faster than scoring.

**Boundary conditions:**

- Entropy on very short blobs is capped at $\log_2 n$.
- Keys differing by one bit give near-miss outputs, so check the top few rows.
- No readable result and no crib means re-triage. A key longer than one byte is deferred.

**Next:** ch03.it01, Compression as Redundancy Removal: RLE and LZ77 by Hand.
