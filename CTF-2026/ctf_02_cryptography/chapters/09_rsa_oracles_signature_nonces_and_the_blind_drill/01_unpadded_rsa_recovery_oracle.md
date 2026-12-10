## Unpadded RSA Recovery Oracle

### Advance Organizer

**Where you are:** Chapter 9/10 — RSA Oracles, Signature Nonces and the Blind Drill — Unit 52/57 (`ch09.it01`). This is the first unit in the chapter: everything after it (parity oracles, signature-nonce recovery) assumes you can already blind and unblind an RSA value.

**One-line refreshers on what you're standing on:**

- `ch08.it02` (A Toy RSA Instance End to End): you already built a complete toy keypair ($p=61$, $q=53$, $n=3233$, $e=17$, $d=2753$) and ran encrypt/decrypt by hand.
- `ch08.it01` (gcd and Modular Inverse by Table): you already computed modular inverses with the extended Euclidean algorithm, by table.
- `ch00.it08` (Driving an Oracle): you already treated a black-box service as a function you query and read structure out of the answers.

**Problem this unit solves:** a service will RSA-decrypt *anything you send it* and hand back the plaintext — except it refuses to decrypt a ciphertext it has already decrypted before, by checking the ciphertext's hash against a seen-list. You have one captured ciphertext for a message you want back. No padding scheme stands in your way — the plaintext is encrypted as a raw integer. How do you get the plaintext without ever resubmitting that exact ciphertext?

> [!question] Entry Prediction  
> RSA encryption is deterministic: $c \equiv m^e \pmod n$ for a fixed key. The oracle blocks you by comparing `hash(ciphertext)` against a seen-set — it never looks at the plaintext at all. Before reading on: can you construct a *second*, *different* ciphertext, submit it, and still turn the oracle's answer into the original $m$? What property of modular exponentiation would have to hold for that to work?
>
> > [!check]- Answer & Why  
> > Yes — because RSA's encryption function is **multiplicative**: encrypting two numbers and multiplying the results mod $n$ gives the same thing as multiplying the numbers first and then encrypting. Formally, $m_1^e \cdot m_2^e \equiv (m_1 m_2)^e \pmod n$. So if $c = m^e \bmod n$ and you pick any $s$, then $c \cdot s^e \bmod n$ is the encryption of $m \cdot s \bmod n$ — a *different* ciphertext (different hash, so it passes the seen-check) that decrypts to something you can turn back into $m$ by removing the $s$ factor. The rest of this unit is just making that removal step precise.

### Detection Step — the artifact that tells you this attack applies

Before touching code, check the inventory (established: *Secret and public value inventory*, *Primitive versus misuse class*):

| Artifact observed | What it tells you |
| --- | --- |
| Server returns raw plaintext bytes on decrypt, no padding structure visible (no leading `0x00 0x02` block, no ASN.1) | Textbook / unpadded RSA, not OAEP or PKCS#1 — the multiplicative structure survives all the way to the output |
| Rejection is keyed on `hash(ciphertext)`, not on plaintext content | The filter is purely syntactic — it has no way to recognize a *mathematically related* ciphertext |
| You already hold one valid ciphertext $c$ for the target message, and you know the public $(n, e)$ | You have everything the attack needs; no need to intercept more traffic |
| Modulus is full-size (here, 512 bits) with nothing marking it weak | Factoring (`Modulus bit-length triage`, `Factor lookup or factoring tool`) is not the cheaper path — rule it out and move to the oracle-misuse angle |

**Decision, not just the action:** the CBC playbook from `ch03.it04` (flip a byte, resubmit, read the damage) is tempting because it's the same *shape* — edit the ciphertext, resubmit, exploit the response. It is the wrong tool here: XOR-based bit-flipping relies on a keystream being applied byte-by-byte; RSA has no byte-wise structure, so flipping a bit of $c$ does not flip a predictable bit of $m$ — it produces an unrelated integer under modular exponentiation. The edit has to be **multiplicative**, in the group the ciphertext actually lives in.

**Timebox:** recognizing the misuse class from the artifacts above — 3–5 minutes. Implementing and running the blinding attack once you have `modinv` on hand — 10–15 minutes. **Stop and re-triage if** you've tried two different random blinding factors $s$ and the unblinded result still isn't printable text: re-check (a) that $\gcd(s, n) = 1$, (b) that you raised $s$ to the *same* $e$ the victim's ciphertext used, and (c) that you multiplied by $c$ before sending, not after decrypting.

### Concrete-to-Abstract Model

**Grounded case**, reusing the toy keys from `ch08.it02` ($n=3233$, $e=17$, $d=2753$). Let $m = 72$ (the byte `'H'`), and pick a blinding factor $s=100$.

```plaintext
Predict-then-run — predict each line before you see the printed value.
n, e, d = 3233, 17, 2753
m, s = 72, 100
c  = pow(m, e, n)        # encrypt the real message
cs = pow(s, e, n)        # encrypt the blind, under the SAME key
c_blinded = (c * cs) % n # multiply the two ciphertexts
```

Observed run (Python 3.13.18, stdlib only — no `pycryptodome` installed in this image, so every operation below is plain `pow()` and integer arithmetic):

```
c      = 3000
cs     = 1773
c*cs mod n = 715
encrypt(m*s mod n) = 715        <- same value: the multiplicative property, confirmed
```

**Structural diagram** — the data flow from captured ciphertext to recovered plaintext:

```mermaid
flowchart LR
    m["m (plaintext int)"] -->|"pow(_, e, n)"| c["c = E(m)"]
    s["s (blind, gcd(s,n)=1)"] -->|"pow(_, e, n)"| cs["E(s)"]
    c -->|"multiply mod n"| cprime["c' = c * E(s) mod n"]
    cs -->|"multiply mod n"| cprime
    cprime -->|"oracle: pow(_, d, n)"| pprime["p' = m*s mod n"]
    pprime -->|"multiply by modinv(s,n)"| mrec["m recovered"]
```

**Invariant** (the thing that is true at every step and is *why* the attack works):

$$
E(m) \cdot E(s) \equiv E(m \cdot s) \pmod n \quad\Longrightarrow\quad D\big(E(m)\cdot E(s)\big) \equiv m \cdot s \pmod n
$$

Two new names worth pinning down, since the rest of the unit leans on them:

- **Blinding the ciphertext** — multiplying $c$ by $E(s)$ for a random $s$, so the submitted value is cryptographically unrelated-looking (different hash) but mathematically tied to $c$ by a factor you chose and therefore know.
- **Unblinding with an inverse** — once the oracle hands back $m \cdot s \bmod n$, you remove the known factor $s$ the only way multiplication mod $n$ allows: by multiplying by $s^{-1} \bmod n$ (`modinv`, from `ch08.it01`), never by `//`.

> [!question] Entry Prediction (checkpoint)  
> Given $p' = 734$ (the oracle's answer to the blinded query above) and $s = 100$, what wrong number does naive integer division $p' \mathbin{//} s$ produce, and why is it wrong even though it "looks like division"?
>
> > [!check]- Answer & Why  
> > $734 \mathbin{//} 100 = 7$. It's wrong because $p' = m \cdot s \bmod n$ — the mod has already wrapped the product around the ring at least once, so $p'$ is *not* $m \cdot s$ as plain integers; it's a residue. Floor division undoes ordinary multiplication, not modular multiplication. The only operation that undoes "multiply by $s$ mod $n$" is "multiply by $s$'s modular inverse mod $n$": $734 \cdot \text{modinv}(100, 3233) \bmod 3233 = 734 \cdot 97 \bmod 3233 = 72 = m$. ✓.

### Worked → Faded Practice + Misconception Repair

**Worked example**, run against the actual retired challenge: [Cryptopals Set 6 / Challenge 41, "Implement unpadded message recovery oracle"](https://cryptopals.com/sets/6/challenges/41). Base image: Ubuntu 24.04.5 LTS, Python 3.13.18, standard library only (`secrets`, `hashlib`) — no third-party crypto package is installed, so `modinv` is hand-rolled extended Euclid, same algorithm as `ch08.it01`, just typed instead of tabulated.

```python
# Sample blob is the one printed on the challenge page itself:
secret_msg = b"{\n  time: 1356304276,\n  social: '555-55-5555',\n}"

srv = RSAServer(bits=512)          # e=3, 512-bit n, decrypts once per unique c
c = srv.encrypt_for_test(secret_msg)
srv.decrypt(c)                     # simulate: the server already answered this once
```

**Misconception repair — failed path first.** Hypothesis under test: *"refusing to re-decrypt a previously seen ciphertext protects the message."*

```
>>> srv.decrypt(c)                  # exact replay
None                                 # hash matches -> refused, hypothesis looks OK so far...
>>> srv.decrypt(c ^ 1)               # one bit flipped
b'\xaa...\x7f...'                    # accepted (different hash) but it's garbage, not the secret
```

That alone doesn't kill the hypothesis — a random bit flip producing garbage is consistent with "the server is still protected." The kill comes from the *blinded* ciphertext, which is also hash-different, but is not garbage:

```
>>> s = <random, gcd(s, n) == 1>
>>> c_blinded = (c * pow(s, 3, n)) % n     # e = 3
>>> p_blinded = srv.decrypt(c_blinded)      # accepted: new hash
>>> m = (int.from_bytes(p_blinded, "big") * modinv(s, n)) % n
>>> i2b(m).decode()
{
  time: 1356304276,
  social: '555-55-5555',
}
```

**Hypothesis killed:** the hash-of-ciphertext check blocks the literal bytes you sent before, nothing more. It has no notion of "this is semantically the same secret under a different mask." Any ciphertext that is a *known* transform of $c$ — not just a damaging random edit — sails through and hands you back a transform of $m$ you can invert, because the transform (multiplication mod $n$) is exactly the operation RSA's own math is built from.

> [!check]- Faded step — fill in the blank  
> You're given: `n` (512-bit), `e = 3`, a fresh captured ciphertext `c2`, and the oracle object `srv`. Write the two missing lines.
>
> 
>
```python
s = secrets.randbelow(n - 2) + 2
assert egcd(s, n)[0] == 1
c2_blinded = ____________________________        # line 1
p2 = int.from_bytes(srv.decrypt(c2_blinded), "big")
m2 = ____________________________                # line 2
```
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```python
> > c2_blinded = (c2 * pow(s, e, n)) % n
> > m2 = (p2 * modinv(s, n)) % n
> > ```
> >
> > Line 1 blinds by multiplying the *captured* ciphertext by $E(s)$ under the same public key — this is the only new ciphertext you ever construct. Line 2 is the inverse of multiplying by $s$: multiply by $s^{-1} \bmod n$, not divide, because every value here is a residue mod $n$, not a plain integer.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In your own words: why does the oracle's hash-of-ciphertext check let the blinded query through, and why does that same check *not* let you simply resend the original ciphertext a second time?
>
> > [!check]- Answer & Why  
> > The check computes `hash(ciphertext_bytes)` and compares against a seen-set — it is purely syntactic, over the bytes of what you submit, with zero awareness of the modular-arithmetic relationship between values. The original ciphertext $c$ produces a hash already in the set, so it's refused outright. The blinded ciphertext $c' = c \cdot s^e \bmod n$ is a *different* integer with a different byte representation and therefore a different, never-seen hash — so it's accepted, even though $c'$ is mathematically derived from $c$ in a way that lets you recover $m$ from the answer.

> [!question] Novel application  
> A different (also retired) service encrypts each request with the same unpadded RSA public key and refuses a request only if the submitted ciphertext integer is *numerically equal* to one already answered this hour (no hashing at all — direct integer comparison, same effect). You have a captured ciphertext $c$ for a value you want, and you can query twice before the hour rotates. Walk through what you'd submit on each query and what you'd compute at the end — and say whether using the *same* blinding factor $s$ on both queries would be a problem.
>
> > [!check]- Answer & Why  
> > Direct integer comparison versus hash comparison makes no difference to the attack — the filter is still purely syntactic over the submitted ciphertext value, with no insight into its relationship to $c$. Query 1: pick $s_1$, submit $c \cdot s_1^e \bmod n$, get back $m \cdot s_1 \bmod n$, recover $m$ by multiplying by $\text{modinv}(s_1, n)$ — you never need a second query at all, since one blinded submission already recovers $m$ fully. If you *did* reuse $s_1$ for a second, unrelated ciphertext, that's fine too — $s$ only needs to be coprime to $n$; it carries no state tying it to a particular $c$, so reusing it introduces no problem and buys you nothing either. The two-query allowance in this scenario is a red herring: the attack is complete after one.

### Retention Anchors

**Core primitives**

- Multiplicative property: $E(m) \cdot E(s) \equiv E(m \cdot s) \pmod n$ — the single fact the entire attack rests on.
- Blinding: $c' = c \cdot s^e \bmod n$, for any $s$ with $\gcd(s, n) = 1$.
- Unblinding: $m = p' \cdot s^{-1} \bmod n$, computed with the same extended-Euclid `modinv` from `ch08.it01` — never `//`.

**Causal edges**

- Hash-of-ciphertext (or plain integer-equality) replay filters block *syntactic* repetition only $\rightarrow$ they cannot block a *mathematically derived* resubmission, because they never evaluate the modular relationship.
- Unpadded/textbook RSA preserves this multiplicative structure end-to-end $\rightarrow$ a padding scheme (OAEP, PKCS#1) that randomizes or structures the plaintext before encryption would break the clean $m \cdot s \bmod n$ readout (why is out of scope here — a later unit covers padding-aware oracles).

**Boundary conditions**

- Needs $\gcd(s, n) = 1$, or `modinv` doesn't exist — pick a fresh $s$ and retry if it fails (cheap, established as *Cheapest falsifying test*).
- Needs the *same* public key $(n, e)$ the captured ciphertext was produced under — blinding with the wrong key's exponent produces an unrelated garbage decrypt, not a near-miss.
- Does not need the modulus to be weak or factorable — this attack works against a fully strong RSA key; it's an oracle-misuse bug, not a key-generation bug.

**Up next:** `ch09.it02` turns a *single leaked bit* per query into a plaintext recovery, by squeezing where the message could be, query by query.
