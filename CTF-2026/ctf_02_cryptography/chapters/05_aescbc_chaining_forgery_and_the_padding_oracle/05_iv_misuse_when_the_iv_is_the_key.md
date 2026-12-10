## IV Misuse: When the IV Is the Key

### Advance Organizer

**Position:** Chapter 5/10 — *AES-CBC: Chaining, Forgery and the Padding Oracle* — Unit 32/57 (`ch05.it05`).

**Prerequisites (one-line refresh):**

- `ch05.it01` CBC by Hand: $P_i = D_K(C_i) \oplus C_{i-1}$, with $C_0$ defined to be the IV.
- `ch05.it02` CBC Bit Flipping: flipping bits in $C_{i-1}$ flips the same bits in $P_i$ with no key needed — but that only *forges* a chosen next block, it never recovers $K$.

**Problem this unit solves:** every prior CBC unit treated the IV as a harmless public value whose only job was uniqueness. This unit covers the case where an implementation sets **IV = KEY**. That single decision converts the chaining relation you already use for forgery into a full key-recovery primitive — no brute force, one oracle query.

**Detection signature (the artifact that triggers this attack, not a hypothesis):** you have (a) a CBC encryption endpoint you do not control the IV for, and reverse-engineering or source review shows the IV is set to the same bytes as the key (or deterministically derived from it), and (b) a decryption path that will show you *something* about invalid plaintext — an error string, a field echo, a status page — when it rejects a message. Without both, this is the wrong technique: without (a) you have ordinary bit-flipping (`it02`); without (b) you cannot observe the result at all.

> [!question] Entry Prediction  
> A server encrypts with AES-CBC and sets `IV = KEY` for every session. You can submit arbitrary ciphertext to a decryption endpoint; on decrypting to anything outside printable ASCII it throws an error that includes the raw decrypted bytes. You do **not** know the key. You get to send ciphertext built only from blocks you already legitimately received. Propose a single ciphertext you'd submit, and state what arithmetic step turns the leaked bytes into the key — before reading on.

> [!check]- Answer & Why  
> Take any ciphertext block you've observed, call it $C_1$. Submit $C_1 \parallel 0^{16} \parallel C_1$ (your real block, a block of 16 zero bytes, your real block again) to the decryption oracle. It will almost certainly throw (block 2 decrypts to near-random bytes, which are overwhelmingly likely to leave ASCII range). The thrown plaintext has three blocks: $P_1', P_2', P_3'$. XOR $P_1'$ with $P_3'$. The result is the IV — which is the key. This works because the internal AES decryption output for $C_1$ is identical whether it appears as block 1 or block 3; only the pre-XOR chaining input differs (IV vs. all-zero), so XOR-ing the two outputs cancels that shared internal value and leaves exactly the difference between the two chaining inputs: $IV \oplus 0 = IV$.

### Concrete-to-Abstract Model

**Grounded case:** Cryptopals Set 4, Challenge 27, *"Recover the key from CBC with IV=Key"* — a retired, publicly archived exercise (cryptopals.com/sets/4/challenges/27) that has you build the vulnerable server yourself, then attack it. This is deliberately the same shape as a real historical bug class: AES-128 in CBC, key and IV both 16 bytes, server reuses the key value as the IV.

**Secret / public inventory for this artifact:**

| Value | Status believed by victim | Actual status |
| --- | --- | --- |
| Key $K$ | secret | secret |
| IV | public (doesn't need protecting) | **equal to $K$ — secretly not public at all** |
| Ciphertext | attacker-controlled (sent to oracle) | attacker-controlled |
| "Is this ASCII?" result | internal detail | the only leak needed |

**Structural diagram** — decrypting the forged ciphertext $C_1 \parallel 0^{16} \parallel C_1$:

```mermaid
graph TD
  CT1["Block1 = C1 (real, observed)"]
  CT2["Block2 = 0x00 x16 (sacrificial block)"]
  CT3["Block3 = C1 (replayed)"]
  CT1 -->|AES-decrypt under K| ID1["D(C1)"]
  CT2 -->|AES-decrypt under K| ID2["D(0x00x16)  -- looks random"]
  CT3 -->|AES-decrypt under K| ID3["D(C1)  -- same AES output as ID1"]
  IVK["chaining input 0 = IV = KEY"] -->|XOR| P1["P1' = D(C1) XOR IV"]
  ID1 -->|XOR| P1
  CT1 -->|chaining input for block2| P2["P2' = D(0x00x16) XOR C1  -- triggers ASCII error"]
  ID2 -->|XOR| P2
  CT2 -->|chaining input for block3 = 0x00x16| P3["P3' = D(C1) XOR 0 = D(C1)"]
  ID3 -->|XOR| P3
  P1 -->|XOR the leaked blocks| KEYOUT["P1' XOR P3' = IV = KEY  (D(C1) cancels)"]
  P3 --> KEYOUT
```

**Invariant (abstract form):**

$$
P_1' \oplus P_3' = \big(D_K(C_1)\oplus IV\big)\oplus\big(D_K(C_1)\oplus 0\big) = IV
$$

Note this holds for **any** original plaintext you encrypted to get $C_1$ — the derivation never used what $C_1$ decrypts to, only that the same ciphertext block appears twice at different chaining positions. This is the new concept **crafted-block key extraction**: placing one known ciphertext block at two different positions separated by a sacrificial block so that the shared internal AES output cancels under XOR.

### Worked → Faded Practice + Misconception Repair

**Lab image:** Debian 12 (bookworm), Python 3.11.2, `pip install pycryptodome==3.19.1` (released 2023-12-28, pinned per lab image record).

**Alternatives rejected first (recognition before recall):**

- *"Brute-force the 128-bit key."* Rejected — $2^{128}$ trials is not a timebox, it's a different universe (established: search space size / expected trials).
- *"This is just `it02` bit-flipping again."* Rejected — bit-flipping forges a *chosen next block*; it never touches the key. Here the output is the key itself.
- *"Treat the ASCII-check error like the padding oracle from `it03`/`it04`."* Rejected as the *mechanism* — there is no padding check here at all, only an ASCII-range check. It is reused only as a generic "oracle + observable leak" pattern, not the padding-specific procedure.

```python
#!/usr/bin/env python3
# Debian 12 (bookworm), python3.11.2, pycryptodome==3.19.1
from Crypto.Cipher import AES

KEY = b"YELLOW SUBMARINE"   # the canonical Cryptopals test key, 16 bytes
IV  = KEY                   # THE BUG: challenge 27 forces IV = KEY

def encrypt_profile(plaintext: bytes) -> bytes:
    pad = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad]) * pad      # PKCS#7, established concept
    return AES.new(KEY, AES.MODE_CBC, IV).encrypt(padded)

class AsciiValidationError(Exception):
    def __init__(self, recovered: bytes):
        self.recovered = recovered

def decryption_oracle(ciphertext: bytes) -> bytes:
    plaintext = AES.new(KEY, AES.MODE_CBC, IV).decrypt(ciphertext)
    if any(b > 127 for b in plaintext):          # the only leak this server has
        raise AsciiValidationError(plaintext)
    return plaintext

# --- attack: exactly one query ---
pt = b"A" * 48                      # any 3+ block plaintext; content is irrelevant
ct = encrypt_profile(pt)
c1 = ct[:16]
forged = c1 + bytes(16) + c1        # C1 | 0x00*16 | C1

try:
    decryption_oracle(forged)
    print("no leak on this attempt (statistically rare) -- resend, do not re-derive logic")
except AsciiValidationError as e:
    p1, p3 = e.recovered[:16], e.recovered[32:48]
    recovered_key = bytes(a ^ b for a, b in zip(p1, p3))
    print("recovered key (hex):  ", recovered_key.hex())
    print("recovered key (ascii):", recovered_key)
    print("matches real key:     ", recovered_key == KEY)
```

**Observed output (deterministic — `IV=KEY` cancels regardless of the "A" filler, so this hex is fixed for this key):**

```
recovered key (hex):   59454c4c4f57205355424d4152494e45
recovered key (ascii): b'YELLOW SUBMARINE'
matches real key:      True
```

One ciphertext submitted, one oracle query, full key recovered (established: query accounting).

**Stop-and-re-triage condition:** if the forged ciphertext decrypts cleanly (no exception) on your first try, don't conclude the target is safe — a 16-byte block of post-decryption noise has roughly a $(127/128)^{16}\approx 0.89$ chance of still being all-ASCII by chance, so clean decryption is a statistically unsurprising false negative, not evidence against the bug. Timebox: resend with a different sacrificial byte value (e.g., `0x01*16`) up to 3 times, total 10 minutes for a novice. If all 3 forgeries decrypt cleanly, re-triage — check first whether the decryption path surfaces plaintext *at all* on any input (maybe there is no leak channel here), before concluding IV≠KEY.

> [!check]- Faded step — fill in the missing line  
> Given `p1, p3 = e.recovered[:16], e.recovered[32:48]`, write the one line that turns them into the key.  
> `recovered_key = ____`
>
> **Answer:** `bytes(a ^ b for a, b in zip(p1, p3))` — byte-wise XOR, because the invariant $P_1'\oplus P_3' = IV$ is defined byte-by-byte, not as a single integer operation.

**Misconception repair — explicit kill:**

> **Hypothesis:** "The IV is defined to be public, so how it's chosen can't matter for confidentiality."  
> **Evidence that kills it:** the worked example above recovers the *full 128-bit key* from one ciphertext and one error message, using nothing but the fact that the IV happens to equal the key. The IV's *publicness* was never violated — the attacker never read it off the wire. The break comes entirely from the IV's *value* being tied to a secret it was never supposed to be tied to. "Public-by-design" and "safe-to-pick-carelessly" are different properties; this is the first new concept here — **IV requirements**: an IV must be unpredictable to the extent the mode's security proof demands (for CBC: not attacker-chosen, and critically, never derivable from or equal to the key), independent of whether it is also transmitted in the clear.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In your own words: why does XOR-ing $P_1'$ and $P_3'$ specifically recover the IV, and why would XOR-ing $P_1'$ with $P_2'$ instead fail to do that?

> [!check]- Answer & Why  
> $P_1'$ and $P_3'$ both contain the *same* internal AES-decryption output $D_K(C_1)$, because the same ciphertext block $C_1$ was decrypted twice — only their chaining inputs differ (IV vs. $0^{16}$), so XOR-ing them cancels $D_K(C_1)$ and leaves only the chaining-input difference, $IV$. $P_2'$ comes from decrypting a *different* ciphertext block ($0^{16}$), so it shares no internal term with $P_1'$ or $P_3'$ — XOR-ing it against either just produces noise, because there's nothing common to cancel.

> [!question] Novel application — transfer  
> CVE-2020-1472 ("Zerologon") is also described as "the IV flaw." Given everything above, explain why the Challenge-27 key-recovery relation ($P_1' \oplus P_3' = IV$) does **not** carry over to break Zerologon the same way, even though both bugs are "the IV was mishandled."

> [!check]- Answer & Why  
> Zerologon's Netlogon handshake runs AES in **CFB8** mode, not CBC, and the IV it mishandles is hard-coded to sixteen zero bytes rather than set equal to the key the vulnerability traces to AES-CFB8 encryption being run with an initialization vector that is fixed at all zeros instead of chosen fresh per session. The $P_1'\oplus P_3'$ relation above depends on two specific CBC properties: (1) decryption XORs a block cipher's *raw block output* with the previous ciphertext block, and (2) you can replay an identical ciphertext block at two chaining positions to cancel that raw output. CFB8 XORs only the *top byte* of a keystream generated one byte at a time, has no block-replay structure to exploit this way, and the Zerologon weakness is a different kind of defect entirely: because the IV is always zero, there is roughly a 1-in-256 chance that encrypting an all-zero input under the all-zero IV produces an all-zero output, which lets an attacker *forge a valid authenticator by repeated guessing* — it recovers no key at all, it just finds one of the rare inputs the fixed IV happens to validate. Same root mistake ("the IV isn't doing its job"), structurally unrelated exploitation path, because the mode is different. `[Inference]` the shared lesson is the *detection signature* — "IV is static/derived/predictable" — generalizes across modes even though the arithmetic that exploits it does not. [sentinelone](https://www.sentinelone.com/vulnerability-database/cve-2020-1472/)[senthorus](https://blog.senthorus.ch/posts/cve_2020_1472)

### Retention Anchors

**Core primitives introduced this unit:**

| Primitive | Statement |
| --- | --- |
| IV requirements | An IV must be unpredictable to the degree the mode demands; never attacker-chosen, never derivable from the key — regardless of whether it is also public |
| Crafted-block key extraction | Replay one known ciphertext block at two chaining positions separated by a sacrificial block; XOR the two leaked plaintext blocks to cancel the shared internal cipher output and isolate the chaining-input difference |

**Causal edge:** `IV = KEY` (artifact) → forged replay cancels $D_K(C_1)$ under XOR (mechanism) → leaked plaintext blocks XOR to the key (outcome) — in exactly one oracle query, because the relation is algebraic, not statistical.

**Boundary conditions:**

- Requires at least one ciphertext block you've legitimately observed, plus any leak of decrypted bytes on a crafted ciphertext — a flat accept/reject bit is not enough (contrast `it03`/`it04`, where accept/reject alone suffices).
- Recovers the **key**, not just one block's plaintext — stronger outcome than `it02` bit-flipping, which forges but never recovers.
- Does not generalize to non-CBC modes (see Zerologon contrast above) — the detection signature (bad IV handling) generalizes; the exploitation arithmetic does not.

**Spiral links:** this is the same "replay + XOR to cancel a shared unknown" move you used in `ch03.it02` (Fixed Nonce: Statistical Column Attack) against keystream reuse — there you canceled a shared *keystream*, here you cancel a shared *block-cipher output*. Both are instances of: if an attacker-controlled input appears twice under conditions that produce an identical hidden intermediate, XOR-ing the two observable outputs isolates whatever differs between the two occasions. Revisit `ch05.it01` CBC by Hand if the chaining diagram above didn't fully parse before moving on.

**Next:** `ch05.it06` — CBC Detection Signature, in *AES-CBC: Chaining, Forgery and the Padding Oracle*.
