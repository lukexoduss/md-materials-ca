## Byte-at-a-Time Suffix Recovery

### Advance Organizer

**Goal:** Given an oracle — a function you can call with attacker-chosen bytes but cannot inspect internally — that always computes `AES-128-ECB(your_bytes || secret_suffix, fixed_key)`, recover `secret_suffix` byte-by-byte without ever learning `fixed_key`.

**Prerequisites (refresher only):**

- *ch04.it02 — Detecting ECB:* feed an oracle 32+ identical bytes; if two 16-byte ciphertext blocks come out identical, the cipher is operating in ECB mode (same plaintext block → same ciphertext block, always).
- *ch00.07 — Counting Before Computing:* before writing an attack loop, compute how many oracle calls it will take — if the number is astronomical, the plan is wrong before you type it.

**When this applies:** You've already run the repeated-block test and confirmed ECB. The oracle takes attacker-controlled input and *appends* a fixed, unknown suffix before encrypting. You don't control where the suffix starts or its length — only that it comes after your bytes, every single call, under the same key.

> [!question] Entry Prediction  
> You can call `oracle(data)` → ciphertext. Internally it always computes `AES-ECB(data || secret, key)`. ECB is already confirmed. Two questions: (1) If you call `oracle(b"A"*1)`, `oracle(b"A"*2)`, ... and record ciphertext length each time, what pattern do you expect to see, and why? (2) Why is guessing the entire 16-byte secret block in one shot (all $256^{16}$ combinations) a worse plan than guessing one byte at a time?
>
> > [!check]- Answer & Why  
> > (1) Ciphertext length stays flat, then jumps by a fixed amount, then stays flat again, repeating. The jump size *is* the block size. This happens because of PKCS#7 padding (already established): the cipher always emits a whole number of blocks, so length only changes when your input pushes the total past a block boundary.  
> > (2) $256^{16} \approx 3.4 \times 10^{38}$ oracle calls — computationally identical to brute-forcing the key itself. Guessing one byte at a time costs at most 256 calls per byte. For a 16-byte block that's $256 \times 16 = 4096$ calls — a difference of roughly 35 orders of magnitude for the same information.

### Conceptual Why + Worked Example

Three new tools, introduced against one real artifact: **Cryptopals Set 2, Challenge 12** ("Byte-at-a-time ECB decryption, Simple") — a retired, permanently archived, non-scored practice problem (no live scoreboard, no time pressure, safe to study in full).

**Artifact setup** (you write this oracle yourself locally to practice against — this mirrors the challenge's published spec, it is not a leak of a live target):

```
# Base image: debian:12 (bookworm)
# apt install python3 python3-pip
# pip install pycryptodome==3.19.0
```

```python
import base64, os
from Crypto.Cipher import AES

UNKNOWN_KEY = os.urandom(16)  # attacker never sees this
TARGET_B64 = (
    "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
    "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
    "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
    "YnkK"
)
TARGET = base64.b64decode(TARGET_B64)  # 138 bytes, unknown to the attacker

def pkcs7(data, block=16):
    pad = block - (len(data) % block)
    return data + bytes([pad]) * pad

def oracle(attacker_bytes: bytes) -> bytes:
    plaintext = pkcs7(attacker_bytes + TARGET)
    return AES.new(UNKNOWN_KEY, AES.MODE_ECB).encrypt(plaintext)
```

The attacker's program only ever calls `oracle(...)`. `TARGET` and `UNKNOWN_KEY` are never read by the attack code — that's the whole point.

#### New concept 1 — Block-size discovery

Grow the input one byte at a time and watch total ciphertext length. The first length jump tells you the block size, and the length *before* any attacker bytes are added tells you the padded total.

```python
base_len = len(oracle(b""))
block_size = None
for i in range(1, 64):
    new_len = len(oracle(b"A" * i))
    if new_len != base_len:
        block_size = new_len - base_len
        break
# observed: base_len = 144, block_size = 16  (confirms AES-128/192/256 all use 16-byte blocks)
```

Run the repeated-block test from ch04.it02 now (`oracle(b"A"*48)`, check block 0 == block 1) — ECB is confirmed, not re-derived.

#### New concept 2 — Controlled alignment

You don't know the secret, but you *do* know that if you send exactly `block_size - 1 - i` filler bytes, then the byte of `TARGET` at offset `i` becomes the *last* byte of some block, with every other byte in that block known (all filler, or filler + already-recovered secret bytes). That lets you treat one unknown byte at a time as a standalone 256-way guessing problem.

```mermaid
graph TD
  subgraph "Recovering byte 0 (15 filler bytes)"
    A1["A A A A A A A A A A A A A A A | ?"]
  end
  subgraph "Recovering byte 1 (14 filler bytes, 1 known secret byte)"
    A2["A A A A A A A A A A A A A A | s0 | ?"]
  end
  A1 -->|"shift alignment left by 1"| A2
```

#### New concept 3 — One-unknown-byte dictionary

For the aligned block above, build all 256 possible ciphertexts for that block by trying every guess byte in the known position, then compare against the real oracle output for the same alignment.

```python
def recover_byte(known: bytes) -> int | None:
    pad_len = block_size - 1 - (len(known) % block_size)
    block_index = len(known) // block_size
    target_block = oracle(b"A" * pad_len)[block_index*block_size:(block_index+1)*block_size]

    for guess in range(256):
        trial = oracle(b"A" * pad_len + known + bytes([guess]))
        trial_block = trial[block_index*block_size:(block_index+1)*block_size]
        if trial_block == target_block:
            return guess
    return None  # all 256 missed — see Boundary Conditions

known = b""
for _ in range(base_len):          # base_len upper-bounds the secret length
    b = recover_byte(known)
    if b is None:
        break
    known += bytes([b])

print(known)
# observed: b"Rollin' in my 5.0\nWith my rag-top down so my hair can blow\n..."
```

**Query accounting:** 144 bytes recovered × ≤256 comparisons + ~64 calls for block-size discovery ≈ **36,928 oracle calls** — seconds on a laptop, versus $2^{128}$ for a key search. This is the number ch00.07 should have made you check before trusting the plan.

### Faded Example

Same oracle, same challenge, but now the secret is a *different*, shorter two-line string you don't have in advance. You're given `block_size = 16` and `base_len = 48` (3 blocks). Fill in the missing piece.

```python
known = b""
for position in range(base_len):
    pad_len = block_size - 1 - (len(known) % block_size)
    block_index = len(known) // block_size
    target_block = oracle(b"A" * pad_len)[block_index*16:(block_index+1)*16]

    found = None
    for guess in range(256):
        # --- FILL IN: construct the trial call and compare blocks ---
        pass

    if found is None:
        break
    known += bytes([found])
```

> [!question] What goes in the `# --- FILL IN ---` section, and why must `pad_len` be recomputed every iteration rather than fixed once at the start?
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```python
> >     trial = oracle(b"A" * pad_len + known + bytes([guess]))
> >     trial_block = trial[block_index*16:(block_index+1)*16]
> >     if trial_block == target_block:
> >         found = guess
> >         break
> > ```
> >
> > `pad_len` depends on `len(known) % block_size`, which changes every time you recover a byte — the alignment that put byte 0 at the end of a block does not put byte 1 there too; you need one fewer filler byte each time to slide the next unknown byte into the last position. Fixing `pad_len` once would only ever recover the first byte correctly.

### Boundary Conditions & Failure Modes

| Condition | Effect on this procedure |
| --- | --- |
| Oracle is **not** ECB | Repeated plaintext blocks no longer produce repeated ciphertext blocks, so `target_block` has no stable meaning across calls — the dictionary never matches reliably. Re-run the repeated-block test before trusting this attack at all. |
| Oracle prepends something unknown *before* your input | Your computed `pad_len` and `block_index` assumed your bytes start at offset 0. If anything attacker-invisible comes first, every block boundary you calculated is wrong, and `recover_byte` will return `None` for all 256 guesses. |
| Secret is shorter than one block and sits alone | Padding behavior changes near the final block — watch for `recover_byte` consistently returning the PKCS#7 pad value instead of a printable character; that is the end-of-secret signal, not a bug. |
| `recover_byte` returns `None` (0-of-256 matches) | **Stop and re-triage.** Re-check `block_size` and `base_len` — timebox this to 10 minutes. This almost always means an off-by-one in `pad_len`, not a broken attack. |

**Timebox for a novice:** block-size discovery + first byte recovered: 20 minutes. Full 138-byte recovery once the loop is correct: under 2 minutes of runtime, but budget 45 minutes total for debugging alignment arithmetic the first time through.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted: Using only the oracle defined above (you do not get `TARGET` or `UNKNOWN_KEY`), write the full loop from scratch — block-size discovery through full recovery — and state how you will know you've reached the end of the secret rather than reading garbage padding bytes.
>
> > [!check]- Answer & Why  
> > The loop is the one built across this unit: discover `block_size` by length-jump, confirm ECB by the repeated-block test, then run `recover_byte` in a loop up to `base_len` iterations, feeding each recovered byte into `known` for the next alignment. You know you've hit the end when `recover_byte` starts returning the same small integer $N$ repeatedly (a PKCS#7 pad value, already an established concept) instead of a printable byte — that's the padding on the final block, not secret content, so you truncate `known` at the point padding begins.

> [!question] Novel transfer: Suppose the oracle instead computed `AES-ECB(secret_suffix || your_bytes, key)` — your input comes *after* the secret, not before. Does the one-unknown-byte dictionary from this unit still work? Why or why not?
>
> > [!check]- Answer & Why  
> > No. The dictionary technique depends on being able to hold every byte in the target block *constant except the one you're guessing*, by controlling filler length before the unknown byte. If the unknown bytes come first and your controlled bytes come after, you have no way to hold the unknown block's other 15 bytes fixed across your 256 trials — each trial's filler shifts the secret's position relative to block boundaries instead of isolating a single byte. This is a genuinely different attack surface, not a variant of this one.

### Retention Anchors

**Decision trigger:** ECB already confirmed + oracle appends a fixed unknown value after attacker-controlled input → byte-at-a-time suffix recovery applies. If the secret comes *before* your input, this exact procedure does not transfer.

**Invariant to hold onto:** at every step, exactly one byte in the target block is unknown; everything else in that block is either your filler or a byte you already recovered. Break this invariant and the dictionary comparison is meaningless.

**Common error traps:**

- Forgetting to recompute `pad_len` each iteration (breaks alignment silently — produces garbage, not a crash).
- Mistaking the final PKCS#7 pad bytes for recovered secret content.
- Treating a `None` return as "attack failed" rather than "alignment assumption is wrong, re-check `block_size`/`base_len`."

**Cost to remember:** $\le 256$ oracle calls per byte, not $256^{16}$ per block and not $2^{\text{keylength}}$ for the key. The misconception that this attack needs the key dies here: the key is never referenced anywhere in `recover_byte`.

**Next unit:** ch04.it04 — Cut-and-Paste Block Forgery in AES-ECB, which reuses the same repeated-block test and block-layout thinking but for *constructing* a chosen ciphertext rather than *reading* a hidden plaintext.
