## Crib Dragging

### Advance Organizer

**Goal.** Extend a partly decoded set of messages by guessing a word, working out the key bytes that guess implies, and accepting the guess only if every other message stays sensible at those same positions.

**Prerequisites (one-line refreshers).**

- *ch03.it02, Fixed Nonce: Statistical Column Attack.* When every message is encrypted with the same keystream, you can treat each column (byte position) as a single-byte XOR problem and pick the key byte by letter-frequency score.
- *ch02.it05, Known Plaintext and the XOR Detection Signature.* If you know a plaintext byte and its ciphertext byte, XOR them to get the key byte.

**Real artifact.** Cryptopals Set 3, Challenge 19, a retired, publicly archived exercise. It encrypts 40 lines under the same nonce, restarting the counter for each line, so every line is XORed with an identical keystream. The 40 plaintext lines are verse, and I am not reproducing them here. The lab below uses 11 stand-in English lines I wrote, built the same way (AES-128, nonce 0, counter restarting at 0). The scripts take any list of hex ciphertexts, so you can point them at your own Challenge 19 data. [gitbooks](https://shainer.gitbooks.io/matasano-crypto-challenges-walkthrough/content/set-3.html)

**When this procedure applies (the triggering artifact).** All three must hold:

1. You hold several ciphertexts produced under one keystream, with no way to request more.
2. The column attack has finished, and the tail of the key is still `None` or unreliable because too few messages reach those columns.
3. The decoded text around the gap suggests a likely next word.

**Timebox (novice, [Inference]).** About 40 minutes to write `place` and `cross_check` yourself, then about 10 minutes per tail. **Stop and re-triage if:** three different guesses at one tail give no offset that passes with at least 3 checked cells and sensible context; or a guess you are certain of keeps producing garbage (suspect the baseline key, or that this is not keystream reuse at all); or 90 minutes pass.

**Environment (observed).** Ubuntu 24.04.5 LTS container, Python 3.12.3, `cryptography` 50.0.2 from pip. This is a Debian-family image but not the pinned Debian lab image. [Unverified] that the output is byte-identical there. The scripts use nothing distro-specific. No hardware or licensed tools are needed.

```bash
pip install cryptography --break-system-packages   # already satisfied in this image
python3 -c "import cryptography; print(cryptography.__version__)"
# observed: 50.0.2
```

> [!question] Entry Prediction  
> After the column attack, message 10 reads `and the longest line keeps a taip that`  and then unknown bytes from column 39. You guess the next word is `everyone` and place it at column 39. Message 10 now reads `...that everyone`, which sounds natural.
>
> 1. Does that tell you the guess is right?
> 2. Messages 7, 8 and 9 also reach column 39. What do you expect them to show there?

> [!check]- Answer & Why
>
> 1. **No.** It reads well because you typed it. Message 10 can never object to your own guess.
> 2. The observed output (run later in this unit) is `'\x7fmbon'` in message 7, `'\x7f'` in message 8 and `'e'` in message 9. Two of the three show byte `0x7f`, a non-printing control byte, so the guess is dead.
>
> **Why:** every message shares one keystream, so a wrong guess puts the same error into every other message at that column. The other messages are the only independent witnesses. Message 9 shows a plausible `e` only because of a coincidence, which the Boundary section explains.

### Conceptual Why + Worked Example

#### Why it works: one equation, solved for the key

Pre-training the terms:

- **Column** $c$: byte position $c$, the same index in every message.
- **Crib**: a chunk of plaintext you guess.
- **Guessed-word placement** *(new)*: choose a host message $i$ and a start column, write the guessed bytes $G$ there, and compute the key bytes that guess implies.
- **Cross-message consistency check** *(new)*: apply those implied key bytes to the same columns of every other message and judge whether the results are sensible.

Placement is the equation from ch00.it05 solved for the key, as in ch02.it05:

$$
K[c] = C_i[c] \oplus G
$$

Every other message $j$ that reaches column $c$ is then decrypted with that key byte. The keystream cancels in $C_j \oplus C_i = P_j \oplus P_i$, so

$$
\hat P_j[c] = C_j[c] \oplus K[c] = P_j[c] \oplus E, \qquad E = P_i[c] \oplus G
$$

If the guess is right, $E = 0$ and every other message decrypts correctly. If it is wrong, the same nonzero error $E$ is XORed into every other message at that column. So a wrong guess shows up as damage in other rows, and that damage is what the check looks for.

#### The procedure as a loop

```mermaid
flowchart TD
  A["Partial key: columns 0..k known, tail unknown"] --> B["Pick host message i: longest line, readable left context"]
  B --> C["Placement: K[c] = C_i[c] XOR guess, for each guessed byte"]
  C --> D["Decrypt column c in every other message j: C_j[c] XOR K[c]"]
  D --> E{"Cells checked, and are they sensible in context?"}
  E -- "garbage anywhere" --> F["Reject: error E leaks into all rows. Drag to next offset or word"]
  F --> C
  E -- "all sensible, 3 or more cells" --> G["Accept: splice K into key, re-read every message"]
  E -- "0 cells: no other message reaches" --> H["Vacuous: unconfirmed. Label Inference and stop"]
  G --> A
```

#### Alternatives rejected

| Alternative | Why rejected here |
| --- | --- |
| Run the column attack harder on tail columns | A column with 1–2 messages has no statistical power. Every one of 256 key bytes yields *some* byte, so scoring cannot separate them. |
| Brute-force 256 keys per tail column | Same problem. It produces 256 candidate texts and needs a language judgment to pick one. A crib supplies that judgment. |
| Request more ciphertexts | The challenge setup gives no way to ask for more. |
| Accept the first natural-sounding word | This is the failed hypothesis (see Boundary Conditions). |

#### Worked example, step by step

**Step 0. Build the lab (observed).** `ct.hex` holds one ciphertext per line.

```python
# make_ct.py
import struct, hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = hashlib.sha256(b"ctf02-ch03-it03-lab").digest()[:16]   # lab key, never shown to the attack

def keystream(n):
    # Raw AES on one 16-byte counter block at a time; the mode object is only
    # the library's handle for single-block AES. Nothing mode-specific is used.
    enc = Cipher(algorithms.AES(KEY), modes.ECB()).encryptor()
    out = b""
    for ctr in range((n + 15)//16):
        out += enc.update(struct.pack("<QQ", 0, ctr))        # nonce=0 every time, counter restarts at 0
    return out[:n]

MSGS = [
 b"we met at the end of a long day",
 b"coming in from the cold and the rain",
 b"the keystream was used twice by mistake",
 b"nobody noticed the nonce never changed",
 b"each line was encrypted on its own",
 b"under the same key and the same nonce",
 b"so every column shares one key byte",
 b"and the key byte can be guessed from letters",
 b"then the guessed letters unlock the rest",
 b"until the tails of the long lines remain",
 b"and the longest line keeps a tail that nobody else covers",
]
if __name__ == "__main__":
    for m in MSGS:
        ct = bytes(a ^ b for a, b in zip(m, keystream(len(m))))
        print(ct.hex())
```

```bash
python3 make_ct.py > ct.hex
awk '{printf "%d ", length($0)/2}' ct.hex; echo
# observed: 31 36 39 38 34 37 35 44 40 40 57
```

**Step 1. Recover the baseline key with the column attack (condensed from it02).** The scoring gives capitals only weak credit. Without that, `k` and `k^0x20` tie and the case comes out wrong.

```python
# stat_attack.py
CTS = [bytes.fromhex(l) for l in open("ct.hex").read().split()]
FREQ = {c: 1 for c in b"abcdefghijklmnopqrstuvwxyz"}
for c, w in zip(b"etaoinshr", (13,9,8,8,7,7,6,6,6)): FREQ[c] = w
FREQ[ord(" ")] = 18
def score(bs):
    return sum(FREQ.get(b, 2 if 65 <= b <= 90 else -6) for b in bs)   # capitals: weak credit; anything else: -6

def solve_column(col, min_msgs):
    col_bytes = [ct[col] for ct in CTS if len(ct) > col]
    if len(col_bytes) < min_msgs: return None
    return max(range(256), key=lambda k: score(bytes(b ^ k for b in col_bytes)))

def partial_keystream(min_msgs):
    L = max(map(len, CTS))
    return [solve_column(c, min_msgs) for c in range(L)]

def show(ks):
    for i, ct in enumerate(CTS):
        print(f"{i:2d} " + "".join(chr(b ^ ks[j]) if ks[j] is not None and 32 <= (b ^ ks[j]) < 127 else "?" for j, b in enumerate(ct)))

if __name__ == "__main__":
    ks = partial_keystream(min_msgs=5)
    print("solved columns:", sum(k is not None for k in ks), "of", len(ks))
    show(ks)
```

```text
$ python3 stat_attack.py        # observed
solved columns: 39 of 57
 0 we met at the end of a long day
 1 coming in from the cold and the nain
 2 the keystream was used twice by qistake
 3 nobody noticed the nonce never ctanged
 4 each line was encrypted on its okn
 5 under the same key and the same ronce
 6 so every column shares one key bete
 7 and the key byte can be guessed zrom le?????
 8 then the guessed letters unlock hhe res?
 9 until the tails of the long lineo remai?
10 and the longest line keeps a taip that ??????????????????
```

Two things to notice. Columns 0–38 had at least 5 messages and were solved, and column 39 onward is `?`. The other thing is that column 32 is wrong in every row (`nain`, `qistake`, `okn`). The statistical method made one mistake, and the faded example repairs it.

**Step 2. Choose the host message, and why.** Column 39 is the first unsolved column. Messages 7, 8, 9 and 10 reach it. Message 10 is the best host because it has the most unsolved columns and readable left context (`...tail that` ), which suggests candidate next words. Hosting in message 8 would constrain only 1 column. Message 7 would constrain 5.

**Step 3. Place two guesses and cross-check (observed).**

```python
# crib.py
from stat_attack import CTS, partial_keystream

def place(i, off, guess):
    """Guessed-word placement: implied keystream for columns off..off+len(guess)-1."""
    return [CTS[i][off + k] ^ g for k, g in enumerate(guess)]

def cross_check(i, off, implied):
    """Decrypt the same columns in every OTHER message that reaches them ('_' = no byte there)."""
    rows = {}
    for j, ct in enumerate(CTS):
        if j == i: continue
        text = "".join(chr(ct[off + k] ^ ks) if off + k < len(ct) else "_" for k, ks in enumerate(implied))
        if text != "_" * len(implied): rows[j] = text
    return rows

def show(i, off, guess):
    guess = guess.encode()
    implied = place(i, off, guess)
    print(f"guess {guess!r} in msg {i} at offset {off}; implied keystream bytes: {bytes(implied).hex()}")
    for j, t in cross_check(i, off, implied).items():
        print(f"   msg {j:2d} cols {off}..{off+len(t)-1}: {t!r}")

if __name__ == "__main__":
    ks = partial_keystream(5)
    print("first unsolved column:", ks.index(None))
    print("msg 10 decoded so far:", "".join(chr(b ^ ks[j]) if ks[j] is not None else "?" for j, b in enumerate(CTS[10])))
    show(10, 39, "everyone")
    show(10, 39, "nobody")
```

```text
$ python3 crib.py               # observed
first unsolved column: 39
msg 10 decoded so far: and the longest line keeps a taip that ??????????????????
guess b'everyone' in msg 10 at offset 39; implied keystream bytes: f45cf909da99555a
   msg  7 cols 39..46: '\x7fmbon___'
   msg  8 cols 39..46: '\x7f_______'
   msg  9 cols 39..46: 'e_______'
guess b'nobody' in msg 10 at offset 39; implied keystream bytes: ff45fe14c78f
   msg  7 cols 39..44: 'tters_'
   msg  8 cols 39..44: 't_____'
   msg  9 cols 39..44: 'n_____'
```

**Step 4. The numbers at column 39, by hand.** Ciphertext bytes at column 39 are `0x8b, 0x8b, 0x91, 0x91` for messages 7, 8, 9, 10.

| Guess $G$ for msg 10 | $K[39]=0x91\oplus G$ | msg 7: `0x8b`⊕K | msg 8: `0x8b`⊕K | msg 9: `0x91`⊕K |
| --- | --- | --- | --- | --- |
| `e` (0x65) | `0xf4` | `0x7f` (control byte) | `0x7f` (control byte) | `0x65` = `e` |
| `n` (0x6e) | `0xff` | `0x74` = `t` | `0x74` = `t` | `0x6e` = `n` |

With the wrong guess, $E = \texttt{n}\oplus\texttt{e} = 0\text{x}0b$. Message 7's true `t` (0x74) becomes $0x74\oplus0x0b = 0x7f$. The correct guess gives `t`, `t`, `n`, which are the last letters of `letters`, `rest` and `remain`.

**Step 5. Drag the crib across offsets and grade each one.** You do not know where the word sits, so slide it and count how many cells each offset tested.

```python
# drag.py
from stat_attack import CTS, partial_keystream
from crib import place, cross_check
OK = set(b"abcdefghijklmnopqrstuvwxyz ")        # stand-in corpus is lowercase + space only
def drag(i, crib, start, stop):
    for off in range(start, stop):
        implied = place(i, off, crib)
        rows = cross_check(i, off, implied)
        cells = sum(1 for t in rows.values() for c in t if c != "_")
        bad = sum(1 for t in rows.values() for c in t if c != "_" and ord(c) not in OK)
        verdict = "VACUOUS (no other message reaches)" if cells == 0 else ("PASS" if bad == 0 else "FAIL")
        print(f"offset {off:2d}: cells checked {cells:2d}, nonsense {bad:2d} -> {verdict}")
if __name__ == "__main__":
    drag(10, b"nobody", 39, 52)
```

```text
$ python3 drag.py               # observed
offset 39: cells checked  7, nonsense  0 -> PASS
offset 40: cells checked  4, nonsense  1 -> FAIL
offset 41: cells checked  3, nonsense  0 -> PASS
offset 42: cells checked  2, nonsense  0 -> PASS
offset 43: cells checked  1, nonsense  0 -> PASS
offset 44: cells checked  0, nonsense  0 -> VACUOUS (no other message reaches)
offset 45: cells checked  0, nonsense  0 -> VACUOUS (no other message reaches)
... (offsets 46-51 identical: VACUOUS)
```

An automatic filter is not enough. Offsets 41–43 also "PASS", so the verdict needs a second step: read every row in full context.

```python
# spliced.py
from stat_attack import CTS, partial_keystream
from crib import place
def spliced(i, off, crib):
    ks = partial_keystream(5)[:]
    for k, v in enumerate(place(i, off, crib)):
        ks[off + k] = v
    for j, ct in enumerate(CTS):
        print(f"{j:2d} " + "".join(chr(b ^ ks[c]) if ks[c] is not None and 32 <= (b ^ ks[c]) < 127 else "?" for c, b in enumerate(ct)))
if __name__ == "__main__":
    for off in (39, 41):
        print(f"=== 'nobody' at offset {off}"); spliced(10, off, b"nobody")
```

```text
$ python3 spliced.py            # observed, rows 7-10 shown
=== 'nobody' at offset 39
 7 and the key byte can be guessed zrom letters
 8 then the guessed letters unlock hhe rest
 9 until the tails of the long lineo remain
10 and the longest line keeps a taip that nobody????????????
=== 'nobody' at offset 41
 7 and the key byte can be guessed zrom le??iru
 8 then the guessed letters unlock hhe res?
 9 until the tails of the long lineo remai?
10 and the longest line keeps a taip that ??nobody??????????
```

**Verdict.** Offset 39 completes three other messages into real words (`letters`, `rest`, `remain`) at once. That is the acceptance signal: independent messages all becoming sensible. Offset 41 turns message 7 into `le??iru`, which is not English, even though the lowercase filter let it through.

### Faded Example

**Task: repair the one wrong baseline column (column 32) using only the transcript above.** In Step 1 every row was garbled at column 32 (`nain`, `qistake`, `ctanged`, `okn`, `ronce`, `bete`). Message 10 decodes columns 29–32 as `tai?p`-like text, and the word `tail` is a natural fit.

Given:

- Step 1 (done). The same column index is garbled in every message, which points at the key and not at one plaintext.
- Step 2 (done). Host message 10, guess `tail` at offset 29.
- The baseline key byte at column 32 is `0x59`, and the baseline decodes message 10 there as `p` (`0x70`).

Fill in:

- Step 3. What is $C_{10}[32]$? *(Hint: undo the baseline decryption.)*
- Step 4. What key byte does the guess `l` (0x6c) at column 32 imply?
- Step 5. By what value does the key byte change, and so what does message 1's wrong `n` (0x6e) at column 32 become?

> [!question] Fill the three steps, then check  
> Work Steps 3–5 on paper before opening the answer. If you run code, use your own implementation of `place`.

> [!check]- Answer & Why
>
> - **Step 3.** $C_{10}[32] = \texttt{0x59} \oplus \texttt{0x70} = \texttt{0x29}$.
> - **Step 4.** $K[32] = \texttt{0x29} \oplus \texttt{0x6c} = \texttt{0x45}$. This matches the observed implied key bytes `5ccec845` for `tail` at offset 29, whose last byte is `0x45`.
> - **Step 5.** The key changed by $\texttt{0x59}\oplus\texttt{0x45} = \texttt{0x1c}$. Every row at column 32 changes by that same XOR. Message 1's `n` (0x6e) becomes $\texttt{0x6e}\oplus\texttt{0x1c} = \texttt{0x72} = \texttt{r}$, giving `the rain`. Message 2's `q` becomes `m`, giving `mistake`.
>
> **Observed cross-check of `tail` at offset 29** (rows 1, 2, 7, 8 shown): message 1 `'he r'`, message 2 `'by m'`, message 7 `'ed f'`, message 8 `'ck t'`. All of these are real text fragments.
>
> **Contrast, a wrong guess `tapl`** (observed): message 1 `'he9r'`, message 2 `'by9m'`, message 4 `'s vw'`. The wrong letter at column 31 puts a `9` or a stray letter in every row. Ten rows damaged in the same column means the guess is wrong.
>
> **Why:** this is the same check as the main procedure, applied to a baseline key byte. Repairing a column and extending a tail are the same operation.

After both accepts (`tail` at 29, `nobody` at 39), this is the consolidated state (observed, 12 columns still unknown, 45–56):

```text
 0 we met at the end of a long day
 1 coming in from the cold and the rain
 2 the keystream was used twice by mistake
 3 nobody noticed the nonce never changed
 4 each line was encrypted on its own
 5 under the same key and the same nonce
 6 so every column shares one key byte
 7 and the key byte can be guessed from letters
 8 then the guessed letters unlock the rest
 9 until the tails of the long lines remain
10 and the longest line keeps a tail that nobody????????????
```

### Boundary Conditions & Failure Modes

**The failed path (the misconception this unit corrects).**

- *Wrong hypothesis:* "`everyone` reads well in message 10, so it is confirmed."
- *Evidence that kills it:* the observed `'\x7fmbon'` in message 7 and `'\x7f'` in message 8 at the same column.
- *Why the hypothesis was tempting:* you typed the guess into message 10, so that message can never contradict it. Only other messages can.

| Failure mode | Observed or derived | What to do |
| --- | --- | --- |
| **Vacuous check.** No other message reaches the guessed columns. | Offsets 44–51 gave "cells checked 0". Guessing  `else covers` at offset 45 printed an implied key and no cross-check rows. | Treat as unconfirmed. Label it `[Inference]` in your notes. Do not splice it into the key as fact. |
| **Weak pass.** Few cells checked. | Offsets 41, 42, 43 passed with 3, 2, 1 cells. | Require at least 3 cells and a read of the full-line context. Offset 41 failed on reading (`le??iru`). |
| **Filter too lenient for lowercase text.** | Derived: if the true and guessed bytes are both lowercase letters, $E$ has top bits `000`. A lowercase letter XOR $E$ stays in `0x60–0x7f`, so about 26 of 32 wrong cells still look like letters. | Judge by reading words in context, not by a printable-character filter. |
| **Mirror effect.** Two messages share the true byte at that column. | Messages 9 and 10 both have `n` at column 39 (same ciphertext byte `0x91`). The wrong guess `e` made message 9 print `e`. | Do not count a cell that mirrors the guess. Look at messages whose true byte differs. |
| **Wrong baseline key.** | Column 32 was wrong in all rows. | If a confident guess spanning an old column conflicts with the baseline, see which side the other rows vote for, as in the faded example. |

**Scope limit.** I ran this only on the 11-line stand-in corpus. On the real Challenge 19 lines (capitals, punctuation) the filter should reject more wrong placements. [Inference] I did not run that here.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (about 10 minutes)  
> Using your own `place` and `cross_check` (do not copy ours), go in the *opposite direction* from the worked example. Message 7 reads `...guessed zrom le?????`, so columns 37–38 are already `le`. Place the word `letters` in message 7 at offset 37.
>
> 1. What does message 10 show at columns 37–43?
> 2. Do you accept the guess? What is your evidence?

> [!check]- Answer & Why  
> Observed output:
>
> 
>
```text
guess b'letters' in msg 7 at offset 37; implied keystream bytes: ad4eff45fe14c7
   msg  2 cols 37..43: 'ke_____'
   msg  3 cols 37..43: 'd______'
   msg  8 cols 37..43: 'est____'
   msg  9 cols 37..43: 'ain____'
   msg 10 cols 37..43: 't nobod'
```
>
> 1. Message 10 shows `t nobod`, which continues `tail that nobod...`.
> 2. **Accept.** Five other messages read as continuations of words they were already inside (`mistake`, `changed`, `rest`, `remain`, `nobod`), and 16 cells were checked. The check ran columns 37–38 too, where the key was already known, so it was partly a self-test.
>
> **Why:** this reaches the same key bytes `ff45fe14c7` for columns 39–43 as the earlier `nobody` placement, from a different host. Two independent guesses producing the same key bytes is stronger evidence than either alone.

> [!question] Transfer (novel case)  
> Same ciphertexts, new target: columns 45–56 of message 10. A teammate guesses  `else covers` at offset 45 and reports "no garbage in any other message." Do you accept it? What would you need to change your answer?

> [!check]- Answer & Why  
> **Do not accept it as confirmed.** In the observed run, `show(10, 45, " else covers")` printed the implied key bytes (`1b5a556440ffd4c0f50ba083`) and **no** cross-check rows, because no other message is longer than 44 bytes. "No garbage" means nothing was tested.
>
> To confirm those columns you would need another message under the same keystream that reaches column 45 or beyond, and this setup offers none. Without one, the guess rests on language plausibility alone, which is the failed hypothesis again. Record it as `[Inference]`.
>
> On the real Challenge 19 data, count how many of the 40 lines reach each tail column before trusting any guess there.

### Retention Anchors

**Decision triggers**

- Column attack finished with a `None` or doubtful tail, no way to get more ciphertexts, readable left context: **crib dragging**.
- Cells checked is 0: **unconfirmed**. Cells checked is below 3: **weak**.
- Same column garbled in every row: **suspect the key byte**, not the plaintexts.

**Invariants**

- $K[c] = C_i[c] \oplus G$, and every other message's decryption is off by $E = P_i[c] \oplus G$.
- A guess's host message always reads well. Only other messages can falsify it.
- Accept only when the other messages complete real words in context.

**Error traps**

- Counting the host message as evidence.
- Counting a message that shares the true byte (it mirrors your guess).
- Trusting a printable-character filter on lowercase-heavy text.
- Splicing a guess into the key from a vacuous check.

**Next unit.** ch03.it04, *Editing Ciphertext: Bit Flips and Re-encryption Oracles in Stream Modes*.
