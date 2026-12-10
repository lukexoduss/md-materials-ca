## Stream-Mode Detection Signature

### Advance Organizer

ch03.it03 handed you crib dragging: given several messages encrypted under the same reused keystream, you peel them apart with a known-prefix guess. ch03.it04 handed you a second exploit: given one ciphertext and an edit/decrypt oracle, you flip bits or splice bytes to forge a new plaintext of your choosing. Both are real, already in your hands.

What neither of those units taught you is how to *recognize*, from raw artifacts alone, which one applies. In a live round you are not handed a label that says "this is CTR nonce reuse." You are handed a `nc` transcript or a `server.py` and a clock. Guess wrong and you spend twenty minutes writing a crib-drag loop against a target that actually wants a forged edit — or vice versa — and the timebox eats you.

This unit adds no new attack. It adds the **triage step that sits in front of both attacks**: three concrete tells you read off ciphertext bytes and source code before you write any exploit code, and a decision rule for routing between "I have many messages, no oracle" (reuse) and "I have one message plus an oracle" (forgery).

Refresher, one sentence each, since you already have these: Crib dragging (ch03.it03) recovers plaintext by XORing a guessed-prefix ciphertext against others and reading the residue. Bit-flipping/re-encryption oracles (ch03.it04) use a chosen-difference edit against a single ciphertext when you control what gets encrypted or can trigger a re-encrypt. The Triage Card (ch01.it04) is the habit of writing down primitive, misuse class, kill test, and timebox before touching an attack — this unit is that card's crypto-specific detection logic for stream modes.

> [!question] Entry Prediction  
> You connect to a challenge and capture three hex-encoded lines, apparently from the same session: lengths 14, 15, and 16 bytes. None is a multiple of 16. Before opening any crypto library: (a) does the non-multiple-of-16 length tell you anything about whether this could be AES? (b) what is the single cheapest test you would run on these three lines to decide whether a reuse-style attack is even worth attempting?
>
> [!check]- Answer & Why  
> (a) It rules out a *padded block mode* reading of the ciphertext, nothing more — AES itself is still on the table, because AES has modes (CTR, OFB, CFB) that produce output exactly as long as the input, with no padding at all. "Not a multiple of 16" is evidence about the *mode*, not about the *cipher*. (b) XOR the lines against each other and look at the result: if it's structured (low entropy, mostly ASCII-range bytes) rather than looking like noise, you have evidence of a shared keystream and a reuse attack is worth the timebox. That test costs one line of code and tells you whether to proceed at all.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** This is the retired HTB Cyber Apocalypse 2025 challenge **Traces** (crypto, Very Easy, author `rasti`; commit `843bdcc5` of `hackthebox/cyber-apocalypse-2025`). Its `server.py` runs a toy IRC server. Joining the `#general` channel replays this exact transcript:

```
[23:30] <Doomfang>   : 7781fc1822a4a912b960049d00aa
[23:32] <Stormbane>  : 7781fc1822a4be09b97f0f9e0fa310
[23:34] <Runeblight> : 7781fc1822a4bf08b868009007aa1d35
[00:00] <Stormbane>  : 018ab20d2ca48a12a22d03dc00a802612e33f...  (132 hex chars)
[00:01] <Doomfang>   : 0381f11e3bf79912b9694cdc26ac06612e32e...  (150 hex chars)
[00:12] <Stormbane>  : 018ab51828eaca09f67903970bed142f237af...  (142 hex chars)
[00:13] <Doomfang>   : 1788e71e2ce0c35d9b6214994eac192d7a2ee...  (166 hex chars)
[00:14] <Runeblight> : 0381f11e3bf79912b9694cdc27ea18613e33f...  (174 hex chars)
[00:53] <Doomfang>   : 7783f01a3fe1
[00:53] <Stormbane>  : 7783f01a3fe1
[00:53] <Runeblight> : 7783f01a3fe1
```

The relevant source, quoted verbatim from the challenge's `server.py`:

```python
def encrypt(self, msg):
    return AES.new(self.key, AES.MODE_CTR, counter=Counter.new(128)).encrypt(msg)
```

`Counter.new(128)` is called fresh *inside* `encrypt`, but with no seed argument it always starts the counter block at the same value — every call to `encrypt` on this object produces the same keystream prefix.

**Representational.** Decode the hex to bytes and tabulate:

| # | sender | plaintext len = ciphertext len (bytes) | first bytes (hex) |
| --- | --- | --- | --- |
| 0 | Doomfang | 14 | `7781fc1822a4` |
| 1 | Stormbane | 15 | `7781fc1822a4` |
| 2 | Runeblight | 16 | `7781fc1822a4` |
| 8–10 | all three | 6 | `7783f01a3fe1` (all three identical) |

Lab image: Ubuntu 24.04.5 LTS container, Python 3.11.18 (venv), pure stdlib — no package needed for this step.

```python
from math import gcd
lens = [14, 15, 16, 66, 75, 71, 83, 87, 6, 6, 6]
print(gcd(*lens))                 # -> 1  (rules out "padded to a block size" reading)
```

Observed output: `1`.

**Abstract invariant.** Two tells, stated as rules you can check mechanically on any artifact:

- **Length-preserving ciphertext tell:** for a source emitting ciphertext under one scheme, if $\text{len}(C_i) = \text{len}(P_i)$ holds exactly for messages of varied, non-16-aligned lengths, the construction has no padding step — it is a keystream-XOR mode (CTR/OFB/CFB), whatever block cipher sits underneath.
- **Static nonce tell:** if two or more ciphertexts from the same key share a non-trivial byte prefix (here, 6 bytes = 48 bits), or if $C_i \oplus C_j$ shows low-entropy structure rather than noise, the keystream — not just the key — is being reused across messages.

### First-Principles Mechanism & Misconceptions

**Why length-preservation happens, mechanically.** In CTR mode, $C_i = P_i \oplus E_K(\text{Nonce}\Vert\text{CTR}_i)$ (established). The keystream is generated one block at a time and then XORed byte-for-byte against the plaintext; nothing is ever added to round the message up to a fixed size. Whatever the plaintext's length, the ciphertext matches it exactly. That is a property of the *mode*, not of AES specifically — AES is still "a keyed 16-byte permutation" (established) underneath, just invoked once per counter block to make keystream, never applied directly to the message.

**Misconception — Predict → Refute → Repair.**

- *Predict:* "The ciphertext lengths (14, 66, 87, ...) aren't multiples of 16, so this can't be AES."
- *Refute, with output:*

```python
from Crypto.Cipher import AES
from Crypto.Util import Counter
# lab: Ubuntu 24.04.5, Python 3.11.18, pycryptodome 3.11.0 (pip) —
# same upstream version Debian bookworm ships as python3-pycryptodome 3.11.0+dfsg1-4
KEY = bytes(range(32))

def static(msg):
    return AES.new(KEY, AES.MODE_CTR, counter=Counter.new(128)).encrypt(msg)

for n in (6, 14, 87):
    print(f"plain {n:2} -> ciphertext {len(static(bytes(n))):2}")
```

Observed output:

```
plain  6 -> ciphertext  6
plain 14 -> ciphertext 14
plain 87 -> ciphertext 87
```

This *is* AES — the same AES block permutation as always — run in CTR mode, which is exactly why every output length equals its input length.

- *Repair:* "multiple of 16" is a padded-block-mode expectation. That topic (block boundaries, padding) is ch04 material you have not met yet. Until then, route on the two tells above, not on length mod 16.

**Boundary condition.** If lengths *do* happen to be multiples of 16, the length test alone is inconclusive — a short padded message can coincidentally land on a multiple of 16. In that case lean entirely on the static-nonce/structure test; don't let a clean length table alone talk you into a stream-mode diagnosis.

**Alternative hypothesis, rejected.** Could the three 6-byte-prefix messages above just coincidentally start the same way? A 6-byte (48-bit) prefix match has a chance coincidence rate of $2^{-48}$ — astronomically below "two independent AES keys happened to encrypt different data to the same first 48 bits." The far more plausible read is a shared, static keystream, confirmed next by direct computation.

### Contrasting Cases

Both cases below pass the *same* detection signature (length-preserving, static-nonce tell present) — the signature tells you the primitive and misuse class, not which attack. The deciding factor is what artifacts you actually hold.

```mermaid
flowchart TD
    A["Source + ciphertexts"] --> B{"len(cipher) = len(plain),<br/>not block-aligned?"}
    B -- no --> R["Re-triage: not this unit"]
    B -- yes --> C{"XOR of two same-source<br/>ciphertexts shows structure?<br/>(low high-bit rate)"}
    C -- no --> R
    C -- yes --> D{"What do you hold?"}
    D -- "many intercepted<br/>messages, no oracle" --> E["REUSE: crib-drag<br/>(ch03.it03) — Case A"]
    D -- "one message + an<br/>encrypt/decrypt oracle" --> F["FORGERY: recover keystream<br/>from your own input, then edit<br/>(ch03.it04) — Case B"]
```

**Case A — reuse (Traces, worked in full above).** You hold many independent messages, no oracle to query. Crib: the join protocol forces every user's first line to be `!nick <name>`, and the channel's `NAMES` command (established: delimiter-based stream reading of the protocol) hands you the names for free: `Doomfang`, `Stormbane`, `Runeblight`.

```python
def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))        # stops at shorter input

cts = [...]   # the 11 decoded lines above, in order
CRIBS = [
    (2, b"!nick Runeblight"),
    (5, b"We can't take any risks. "),
    (6, b"Agreed. Move all talks to the private "),
    (3, b"We've got a new tip about the rebels. Let's "),
    (4, b"Understood. Has there been any sign of them regrouping"),
    (5, b"We can't take any risks. Let's leave this channel before they "),
    (7, b"Understood. I'm disconnecting now. If they have seen us, "
        b"we must disappear immediately."),
]
ks = b""
for i, crib in CRIBS:
    new = xor(cts[i], crib)
    assert new[:len(ks)] == ks, f"crib for msg {i} contradicts earlier bytes"  # kill test
    ks = new
for j, c in enumerate(cts):
    print(j, len(c), xor(c, ks).decode())
```

Observed output (full recovery, all 11 lines):

```
0 14 !nick Doomfang
1 15 !nick Stormbane
2 16 !nick Runeblight
3 66 We've got a new tip about the rebels. Let's keep our chat private.
4 75 Understood. Has there been any sign of them regrouping since our last move?
5 71 We can't take any risks. Let's leave this channel before they track us.
6 83 Agreed. Move all talks to the private room. Runeblight, please clear the logs here.
7 87 Understood. I'm disconnecting now. If they have seen us, we must disappear immediately.
8 6 !leave
9 6 !leave
10 6 !leave
```

Message 7 in the full (non-redacted) transcript carries a passphrase that unlocks a second channel, where the identical technique recovers the flag `HTB{Crib_Dragging_...}` — omitted here since it is behind the challenge's own redaction, not something this unit invents.

**Kill test you should actually run before trusting a guessed crib:** the `assert` above. A wrong guess corrupts every message from that point on with no clean failure — this is where you lose the most time if you skip it.

```python
# wrong guess: differs from the true plaintext starting at byte 22
wrong = xor(cts[5], b"We can't take another ")
print(xor(cts[3], wrong))
# -> b"We've got a new b=j,`)"     <- garbage after byte ~16: re-triage this guess
```

**Case B — forgery, faded example (picoCTF 2018, "eleCTRic", 400 pts).** Historical source (Python 2, as published):

```python
class AESCipher(object):
    def __init__(self):
        self.key = Random.new().read(AES.block_size)
        self.ctr = Random.new().read(AES.block_size)        # fixed once, reused forever
    def encrypt(self, raw):
        cipher = AES.new(self.key, AES.MODE_CTR, counter=lambda: self.ctr)
        return cipher.encrypt(raw).encode('base64').replace('\n', '')
```

`do_encrypt` lets you name a file; the server returns `encrypt(filename + ".txt")` as a "share code" (established: oracle as a queryable function, observable leak). `do_decrypt` takes a share code, decrypts it to a filename, and — if that filename exists — prints the decrypted *data* for it. The flag lives at a filename you can't guess: `flag_<10 random hex bytes>.txt`, but its share code is never handed to you.

Here you do **not** have multiple intercepted messages — you have exactly one chosen-plaintext encryption plus an oracle. That is the artifact shape that routes to forgery, not crib dragging:

```python
from base64 import b64decode, b64encode

name_a  = b"A" * 25 + b".txt"                                    # attacker-controlled input
share_a = b64decode("aDRAiN4cUN+kAiCJOlEo+mg0QIjeHFDfpG0VsA8=")   # observed in the real session
target  = b"flag_e734862f2a5dffdcd8c8.txt"                       # filename seen via "List files"

print(len(name_a), len(share_a), len(target))   # -> 29 29 29, lengths line up
```

> [!question] Faded step — complete the forge  
> You know `name_a`, `share_a = Enc(keystream, name_a)`, and `target`. CTR XORs plaintext with keystream; keystream never changes between calls (the detection signature you just confirmed). Write one line that produces a share code which will decrypt to `target`, without ever learning `key` or `keystream` directly.
>
> [!check]- Answer & Why
>
> 
>
```python
forged = b64encode(xor(share_a, xor(name_a, target))).decode()
print(forged)
print(forged == "TxlgrsA4Jq3Re1f6HSIIjk0TZ638OSn93W0VsA8=")   # the actual submitted code
```
>
> Observed output: `TxlgrsA4Jq3Re1f6HSIIjk0TZ638OSn93W0VsA8=`, and the equality check is `True`. Why it works: $share_a = name_a \oplus KS$. $forged = share_a \oplus (name_a \oplus target) = (name_a \oplus KS) \oplus name_a \oplus target = target \oplus KS = Enc(target)$. This is the chosen-difference edit (established, ch03.it04) applied without ever isolating $KS$ as a standalone byte string — you never need the keystream alone, only its cancellation.

**Non-example — the tell correctly absent.** Same primitive, nonce resampled per call:

```python
from Crypto.Util import Counter
from Crypto.Random import get_random_bytes
from itertools import combinations

def fresh(msg):
    n = get_random_bytes(8)
    return n + AES.new(KEY, AES.MODE_CTR, nonce=n).encrypt(msg)

a, b = fresh(b"A"*87), fresh(b"B"*87)
d = xor(a[8:], b[8:])
print("high-bit-set rate:", sum(x >= 128 for x in d), "/", len(d))
```

Observed output: `high-bit-set rate: 48 / 87` (≈55%, consistent with no shared keystream), against `0 / 1140` summed pairwise across all 11 Traces messages when the static-nonce tell *is* present. Same construction, same length-preserving behavior — but the static-nonce tell fails, so neither attack applies. **Re-triage within the first ~10 minutes**, and look for a different misuse class entirely.

| signal | Case A: Traces | Case B: eleCTRic | non-example |
| --- | --- | --- | --- |
| len(C) = len(P), non-16-aligned | yes | yes (29=29) | yes |
| shared prefix / XOR structure across samples | yes (48-bit prefix) | n/a (one sample) | no (≈50% high-bit) |
| what you hold | many messages, no oracle | one sample + encrypt oracle | — |
| route | crib-drag (ch03.it03) | chosen-diff forge (ch03.it04) | stop, re-triage |

Timebox: **60 minutes total**, of which the triage above should cost under 10. If the structure test comes back flat, don't spend the other 50 trying harder at the same hypothesis.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Why does a correctly implemented AES-CTR stream always produce ciphertext exactly as long as its plaintext, never longer?
>
> [!check]- Answer & Why  
> CTR mode XORs plaintext against a generated keystream byte-for-byte; the construction has no step that adds bytes to reach a fixed size. Length in equals length out, by the mechanism itself, regardless of what the plaintext's length happens to be.

> [!question] Discrimination  
> A pcap shows three ciphertexts, 20 bytes each, from three different TCP streams (different ports, different times). Pairwise XOR gives a high-bit-set rate near 50% on every pair. Reuse, forgery, or neither — and why?
>
> [!check]- Answer & Why  
> Neither, for now. The length-preserving tell is plausible (20 bytes could be a stream-mode output) but the static-nonce tell fails outright — ~50% high-bit rate is exactly what unrelated keystreams look like. Re-triage: this is not evidence of key/nonce reuse, so don't spend the timebox on crib-dragging or forging against it. Look for a different misuse class.

> [!question] Novel transfer  
> You have exactly one ciphertext and a `/decrypt` endpoint that returns plaintext only when an internal check passes — there is no `/encrypt` endpoint you can call with chosen input. Does this fit Case A, Case B, or neither?
>
> [!check]- Answer & Why  
> Case B's *shape*, not its literal surface. You don't have a chosen-plaintext encrypt oracle, but you do have one ciphertext plus a decrypt oracle you can feed edited ciphertext into and observe a result from (established: edit oracle leaking keystream). The discriminator was never "is there literally an encrypt button" — it's "one sample + some oracle" versus "many intercepted samples, no oracle." That still routes to the chosen-difference/malleability family, not to crib dragging, which needs multiple victim-generated messages you don't have here.

> [!question] Spiral link  
> ch01.it02 taught "measuring ciphertext" as a first move on a single sample. How does that same instinct show up differently in this unit?
>
> [!check]- Answer & Why  
> Same first move — look at length before anything else — but now applied *across* multiple messages from one source, and compared against each other (gcd of lengths, shared prefixes) rather than read in isolation. "Measure the ciphertext" became "measure and cross-compare the ciphertexts," which is exactly the static-nonce tell.

### Retention Anchors

- **Length-preserving tell:** $\text{len}(C)=\text{len}(P)$, not block-aligned → stream-mode keystream-XOR, padding is structurally absent. Rules out padded-block reading; does not by itself name the cipher.
- **Static-nonce tell:** shared prefix across samples, or low high-bit-set rate on pairwise XOR → same keystream reused. Chance-coincidence rate kills the "just a coincidence" alternative for any prefix beyond a few bytes.
- **Routing rule:** many messages + no oracle → reuse/crib-drag (ch03.it03). One message + an oracle → forgery/chosen-difference edit (ch03.it04). Flat XOR structure → neither; re-triage.
- **Refuted:** "ciphertext length not a multiple of 16 rules out AES" — false; it rules out padded block modes only. AES-CTR output measured at 6, 14, and 87 bytes for inputs of those same lengths.
- **Timebox:** 60 minutes; structure test inside the first 10; flat result stops this path immediately.

Next: ch04.it01 moves to AES-ECB, where the leak is no longer in length or a reused keystream but in determinism itself — the same 16-byte block of plaintext always producing the same 16-byte block of ciphertext.
