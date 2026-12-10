## One Byte From a Validity Bit

### Advance Organizer

**Where you are:** Chapter 5 of 10 — *AES-CBC: Chaining, Forgery and the Padding Oracle* — Unit 30 of 57 (`ch05.it03`).

**What you already have, in one sentence each:**

- `ch05.it02` (CBC Bit Flipping) showed you that XORing a known delta into ciphertext block $C_{i-1}$ produces a *chosen, predictable* delta in the decrypted plaintext of block $C_i$ — you were pushing information *in*.
- `ch04.it01` (Block Boundaries and PKCS#7 Padding) established that every CBC plaintext ends in a byte whose value states how many trailing bytes are padding, and that a decryptor must verify this before trusting the buffer.
- `ch00.it08` (Driving an Oracle) taught you to treat a remote service as a pure function: query in, boolean out, and to count every query you spend.

**The problem this unit solves:** this time you have no known plaintext and no chosen-delta goal — you want to *read* a byte you don't have, using nothing but a service that will only ever answer "padding valid" or "padding invalid," and the two raw ciphertext blocks already in front of you. No key. No error message content. One bit per query.

**Detection — when this technique applies:** (1) the target is block-cipher CBC mode — visible from ch04.it01 as ciphertext whose length is always a multiple of the block size; (2) the service exposes *any* observable difference tied solely to padding validity, with no further detail leaked. If both hold, you never need the key — only queries.

**Rejected alternative:** guessing the whole 16-byte block directly is a $2^{128}$ search. The oracle lets you collapse that into sixteen independent 256-way searches — this unit builds the first one.

> [!question] Entry Prediction  
> A service decrypts an AES-CBC ciphertext and returns only one of two outcomes depending on whether PKCS#7 padding was valid — nothing else. You forge the *last byte* of the block immediately before your target block and try all 256 possible values, sending one query per value. For a block whose real content is ordinary data (not already padding), how many of those 256 forged values do you expect to get a "valid" response, and how many queries, worst case, pins down the one real plaintext byte at that position?
>
> [!check]- Answer & Why  
> Exactly **one** forged value is expected to validate, because the check for a 1-byte pad only constrains a single byte to equal `0x01` — and exactly one of the 256 possible XOR outcomes at that position hits `0x01`. Occasionally (roughly 1 time in 256) a *second* value will also validate by accident, because it happens to satisfy the 2-byte-pad pattern `02 02` instead. Worst case: 256 queries to find every validating value, plus 1 more query to tell a true hit from an accidental one — 257 total, to recover one byte out of 256 possibilities exactly, not probabilistically.

### Concrete-to-Abstract Model

**Grounded case.** Lab image: Ubuntu 24.04.5 LTS, Python 3.12.3, `pycryptodome==4.7.0` (`pip install pycryptodome --break-system-packages`). Fixed, non-secret lab key and IV (fixed only so *you* can check our arithmetic — a real target would never expose this, which is exactly why the oracle is your only window into it):

```
KEY = 000102030405060708090a0b0c0d0e0f
IV  = 101112131415161718191a1b1c1d1e1f
```

A 31-byte plaintext (two cipher blocks after PKCS#7 adds one `0x01` byte) encrypts to:

```
C1 = 0932901c733cfb27012ce644c279b3fa
C2 = d56f0506f0a70a3e5fb76723fda085ff
```

You hold `C1`, `C2`, and oracle access only. You do not hold the key, and you do not need it.

**Structural diagram — the invariant that makes this work.** $D_k(C_2)$ is the *raw block-cipher decryption output* of $C_2$ — a fixed 16-byte value that exists independent of whatever block you chain it with. CBC only ever does one thing to it: XOR it with whatever 16 bytes immediately precede $C_2$.

```mermaid
flowchart LR
    subgraph atk["attacker fully controls"]
        FC["forged_C1
only byte[15] = g varies, 0..255"]
    end
    subgraph fixed["fixed, unknown to attacker"]
        DK["Dk(C2)[15]
raw block-cipher output
constant, never changes"]
    end
    FC -- XOR --> P["P2'[15] = Dk(C2)[15] XOR g"]
    DK -- XOR --> P
    P --> OR{"oracle:
valid PKCS#7 padding?"}
    OR -- "yes (usually once)" --> PIN["Dk(C2)[15] is now PINNED
= 0x01 XOR g"]
    PIN --> TRUE["true P2[15] = Dk(C2)[15] XOR C1[15]_real
(the byte you actually wanted)"]
```

**Invariant, stated plainly:** a "valid" response at guess $g$ doesn't just *suggest* a byte — it fixes $D_k(C_2)[15]$ to one exact value, $0x01 \oplus g$, with certainty (modulo the rare collision handled below). Everything downstream — including the real plaintext byte, via the *true* `C1[15]` you already had — follows by plain XOR arithmetic. This is the same "controlled edit through the previous block" primitive from `ch05.it02` (CBC Bit Flipping) and the same padding check from `ch04.it01` — run in reverse, as a measurement instead of an injection.

### Worked → Faded Practice + Misconception Repair

**Worked example.** Oracle, as a pure function (per `ch00.it08`):

```python
# pycryptodome==4.7.0, Python 3.12.3, Ubuntu 24.04.5
def oracle(ciphertext):           # ciphertext = forged_block + C2, 32 bytes
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    plaintext = cipher.decrypt(ciphertext)
    return pkcs7_valid(plaintext[16:])   # only the target block's padding is checked
```

Scanning all 256 forged values of `C1[15]` against the real `C1`, `C2` above — observed output, not invented:

```
raw hits (hex): ['0xf9', '0xfa']
```

Two hits — this plaintext was deliberately built so the real byte just before the pad (`P2[14]`) equals `0x02`, so the scan can accidentally satisfy the 2-byte-pad pattern too. Both candidates, computed as `g ^ 0x01 ^ C1[15]` (true `C1[15] = 0xfa`):

```
g=0xf9 -> candidate 0x02   (the accidental "02 02" reading)
g=0xfa -> candidate 0x01   (the real byte)
```

**Disambiguation — one extra query per hit, not 256 more:** flip byte 14 of the forged block and resend. A real 1-byte pad never looks at byte 14, so a true hit survives; a `02 02` hit needed byte 14 to still read `0x02`, so it breaks.

```
g=0xf9: still valid after corrupting byte14? False   <- was the false positive
g=0xfa: still valid after corrupting byte14? True    <- the real byte
```

Recovered: `0x01` — confirmed against the known plaintext as the correct PKCS#7 pad byte at that position.

> [!question] Faded Step  
> You run the same scan against a *different* `C1`/`C2` pair and get exactly one hit: `g = 0xfa`, with the real (unforged) `C1[15] = 0xfa` also. Do you need to run the byte-14 disambiguation query here before trusting the result? Why or why not?
>
> [!check]- Answer & Why  
> Strictly, no — a lone hit with no second candidate cannot be the `02 02` collision, since that collision only produces a *second* value alongside the real one; one hit is already unambiguous. Running the check anyway costs exactly one extra query and is the cheaper default (it matches "cheapest falsifying test" from the prior chapter): skipping it saves nothing when it passes, and catches a wiring bug in your own scan loop when it doesn't.

> [!check]- Misconception Repair  
> **Hypothesis under test:** "a yes-or-no error reveals almost nothing." **Killed by:** the worked example above recovers one exact byte — 1 of 256 possible values, not a probability — using at most 257 oracle queries total (256 to scan, 1 to disambiguate). A boolean channel, queried byte-by-byte, is not low-information; it is a full 8 bits per ~256 queries, deterministically, with a built-in self-check.

**Novice timebox:** budget 20–30 minutes to write the scan-plus-disambiguate loop and get it passing against your own oracle function. **Stop and re-triage if:** more than two guesses validate (your oracle almost certainly isn't checking only the target block's padding — re-check the slice in `pkcs7_valid`), or if literally all 256 guesses validate (you're probably not decrypting with the forged block in the chaining position at all).

### Exit Check (Production & Transfer)

> [!question] Causal Explanation  
> Explain, without naming the key, *why* this attack never has to touch it at any point — not "it's hard to guess," but what property of CBC decryption makes the key unnecessary here.
>
> [!check]- Answer & Why  
> $D_k(C_2)$ is computed once by the block cipher and is identical no matter which 16 bytes precede it in the chain. The attacker never inverts the cipher — they only ever change the *known* operand (the forged previous block) in a fixed XOR, and read off a single bit of information (padding valid/invalid) about the result. The key would only be needed to compute $D_k(C_2)$ directly; here it's *inferred* from the oracle's reaction, one byte at a time.

> [!question] Novel Application  
> A second ciphertext pair gives hits `['0xfa']` only (single hit), with real `C1[15] = 0xfa`. A colleague says "only one hit means the byte must be a coincidence — throw it out and re-run the whole scan." Is that the right call?
>
> [!check]- Answer & Why  
> No — a single hit is the *expected*, unambiguous case (see Faded Step above); throwing it out wastes queries for no gain. Recover it the same way: `recovered = g ^ 0x01 ^ C1[15] = 0xfa ^ 0x01 ^ 0xfa = 0x01`. The re-triage trigger is *more than one* hit (ambiguous) or *zero* hits (something upstream is broken), not exactly one.

### Retention Anchors

**Core primitives:** $D_k(C_2)[i]$ is a fixed, unknown value; a forged byte at position $i$ in the preceding block is a free variable you control completely; the oracle is a boolean verifier over the XOR of the two.

**Causal edges:** forge byte → sets $P_2'[i]$ → oracle reports valid/invalid → a "valid" pins $D_k(C_2)[i]$ exactly → combine with the *true* (unforged) preceding byte → recovers the true plaintext byte, with zero key knowledge at any step.

**Boundary conditions:** holds only while the oracle leaks *solely* padding validity (per `ch00.it08`); a lone hit is self-certifying, but any run yielding two or more hits requires the one-query disambiguation before trusting either candidate; this unit recovers exactly one byte — extending the same mechanic across the rest of the block is `ch05.it04`, next.
