## Repeated Nonce

### Advance Organizer

**Goal.** Given a pile of DSA signatures, find the two that were made with the same secret nonce. Recover that nonce, then recover the signer's private key, using only integer arithmetic.

**Prerequisite refresher (ch09.it03).** A DSA signature is a pair $(r, s)$. The signer picks a fresh secret number $k$ (the *nonce*) for every signature and computes

$$
s \equiv k^{-1}\,(H + x\,r) \pmod q
$$

Here $H$ is the SHA-1 digest of the message read as a big integer, $x$ is the private key, and $q$ is a public prime. Last unit, you knew $k$ and rearranged this to get $x = (s\,k - H)\,r^{-1} \bmod q$.

**Two new ideas this unit.**

1. **Matching $r$ detection.** $r$ is computed from $k$ alone, so a repeated $k$ shows up as a repeated $r$ in public data.
2. **Eliminating the unknown across two signatures.** Two equations share the unknowns $k$ and $x$. Subtracting them removes $x$, so $k$ can be solved first.

**When it applies.** The artifact is a list of signatures under one public key, and some $r$ value appears twice. If no $r$ repeats, this procedure does not apply.

**Timebox for a novice.** Allow 45 to 60 minutes. **Stop and re-triage if** you have grouped by $r$ and nothing repeats after 15 minutes, or if the repeated-$r$ pair gives a $k$ that fails the checks in Step 3. Re-check how you parsed the file before blaming the math.

**Environment.**

- The commands below ran on Ubuntu 24.04.5 LTS (a Debian-family image) with Python 3.12.3. The scripts use only the standard library (`hashlib`, `collections`), so no packages were installed.
- `pow(a, -1, q)` (modular inverse) needs Python 3.8 or newer.
- [Inference] It should run unchanged on Debian 12's `python3` (3.11), but I did not run it there.
- No hardware or licensed tools are needed.

**Real artifact.** The worked example uses Cryptopals Set 6, Challenge 44 (a retired public challenge). I did not invent any value. The domain parameters $p, q, g$ come from the Challenge 43 page. The public key $y$ and the target fingerprint come from the Challenge 44 material. The three signature records are copied from published copies of `44.txt`.

---

> [!question] Entry Prediction  
> You hold two signatures, made under the same private key, over two **different** messages. A friend says: "Different messages means different hashes, so the signatures are unrelated. There's nothing to attack." What public value in the two signatures would prove your friend wrong, and what would you do with it?

> [!check]- Answer & Why  
> The value is $r$. It is computed as $r = (g^k \bmod p) \bmod q$, so it depends on $k$ and on nothing else. The message and the private key do not enter. If two signatures have the same $r$, they used the same $k$, however different the messages are.
>
> That is the wrong hypothesis for this unit: *"different messages give unrelated signatures even with one nonce."* The evidence that kills it is below, where two different messages yield **identical $r$** values (`...474875` in both). Once $k$ is shared, the two signature equations are linked, and the link is what you exploit.
>
> The step after spotting the match is to subtract the two equations so that $x$ cancels.

---

### Conceptual Why + Worked Example

#### Why the steps work

Start from the signing equation, with both sides multiplied by $k$:

$$
s\,k \equiv H + x\,r \pmod q
$$

This is a single equation with two unknowns, $k$ and $x$, so it is stuck on its own. Now suppose two signatures share $k$. Then they also share $r$, and you have two equations:

$$
s_1\,k \equiv H_1 + x\,r \qquad\qquad s_2\,k \equiv H_2 + x\,r \pmod q
$$

The term $x\,r$ is **identical** in both, because $x$ and $r$ are the same. Subtract the second from the first (additive inverse as undo, from earlier units):

$$
(s_1 - s_2)\,k \equiv H_1 - H_2 \pmod q
$$

The private key is gone, and only $k$ remains. Divide by $(s_1 - s_2)$, which means multiplying by its modular inverse:

$$
k \equiv (H_1 - H_2)\,(s_1 - s_2)^{-1} \pmod q
$$

The inverse exists because $q$ is prime and $s_1 \ne s_2 \pmod q$. With $k$ known, you are back in last unit's situation: $x \equiv (s_1\,k - H_1)\,r^{-1} \pmod q$.

```mermaid
flowchart TD
  A["Signature list: (msg, s, r, m)"] --> B["Group records by r"]
  B -->|"r appears once"| C["No attack from this record"]
  B -->|"r appears twice, m differs"| D["Subtract equations: x cancels"]
  D --> E["k = (m1 - m2) / (s1 - s2) mod q"]
  E --> F["x = (s1*k - m1) / r mod q"]
  F --> G["Check: g^k mod p mod q = r"]
  F --> H["Check: g^x mod p = y"]
  F --> I["Check: sha1(hex(x)) = published fingerprint"]
```

#### The decision, not just the action

| Artifact you see | Conclusion | Alternative rejected | Why rejected |
| --- | --- | --- | --- |
| Two records share an identical $r$, with different $m$ | Same $k$ was used | "Coincidence" | $r$ is about 160 bits, so a chance match is about $2^{-160}$ per pair. That is not a coincidence. |
| Two records share the same *message* but have different $r$ | Different $k$ values | "Repeated message means repeated nonce" | $r$ differs, so $k$ differs. The message text is not the test. |
| Same $r$ **and** same $m$ | Nothing new to learn | Run the formula anyway | $m_1 - m_2 = 0$ and $s_1 - s_2 = 0$, so you would divide zero by zero. |

#### Worked example: Cryptopals 44

The script below does every step. I ran it and pasted the output unedited.

```python
# nonce_pair.py - DSA repeated-nonce recovery, stdlib only (Python >= 3.8)
import hashlib
from collections import defaultdict

q = 0xf4f47f05794b256174bba6e9b396a7707e563c5b
p = int("800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1", 16)
g = int("5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c887892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291", 16)
y = 0x2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821

# (msg, s, r, m) copied from cryptopals 44.txt (trailing space is part of msg)
records = [
  ("Listen for me, you better listen for me now. ",
   1267396447369736888040262262183731677867615804316,
   1105520928110492191417703162650245113664610474875,
   0xa4db3de27e2db3e5ef085ced2bced91b82e0df19),
  ("Listen for me, you better listen for me now. ",
   29097472083055673620219739525237952924429516683,
   51241962016175933742870323080382366896234169532,
   0xa4db3de27e2db3e5ef085ced2bced91b82e0df19),
  ("Pure black people mon is all I mon know. ",
   1021643638653719618255840562522049391608552714967,
   1105520928110492191417703162650245113664610474875,
   0xd22804c4899b522b23eda34d2137cd8cc22b9ce8),
]

# Step 0: m must really be SHA-1(msg)
for msg, s, r, m in records:
    assert hashlib.sha1(msg.encode()).hexdigest() == format(m, "040x")

# Step 1: group signatures by r
by_r = defaultdict(list)
for i, (msg, s, r, m) in enumerate(records):
    by_r[r].append(i)
for r, idxs in by_r.items():
    print("r ends ...%s  appears in records %s" % (str(r)[-6:], idxs))

# Step 2: for each r seen twice, eliminate k and then x
for r, idxs in by_r.items():
    if len(idxs) < 2:
        continue
    a, b = idxs[0], idxs[1]
    _, s1, _, m1 = records[a]
    _, s2, _, m2 = records[b]
    k = (m1 - m2) * pow(s1 - s2, -1, q) % q      # pow(.., -1, q) = modular inverse
    x = (s1 * k - m1) * pow(r, -1, q) % q
    print("k =", k)
    print("x =", format(x, "x"))
    # Step 3: three independent checks
    print("g^k mod p mod q == r :", pow(g, k, p) % q == r)
    print("g^x mod p == y       :", pow(g, x, p) == y)
    print("sha1(hex(x))         :", hashlib.sha1(format(x, "x").encode()).hexdigest())
```

**Observed output** (Ubuntu 24.04.5, Python 3.12.3, about 0.016 s real time):

```plaintext
r ends ...474875  appears in records [0, 2]
r ends ...169532  appears in records [1]
k = 108994997653034620063305500641348549625
x = f1b733db159c66bce071d21e044a48b0e4c1665a
g^k mod p mod q == r : True
g^x mod p == y       : True
sha1(hex(x))         : ca8f6f7c66fa362d40760d135b763eb8527d3d52
```

**Why each step is there.**

- **Step 0** confirms the file's `m` really is SHA-1 of the message *including its trailing space*. A parsing slip here would silently corrupt $H$ and poison every later number.
- **Step 1** is the detection. Records 0 and 2 share an $r$ but have different messages and different $m$. This is the artifact that proves the nonce was reused.
- **The pair's subtraction** gives $k$, and then $x$ follows.
- **Step 3** is the cheapest falsifying test. The first check shows the recovered $k$ really reproduces $r$. The second shows the recovered $x$ really matches the public key $y$. The third matches the fingerprint printed on the Cryptopals 44 page, `ca8f6f7c66fa362d40760d135b763eb8527d3d52`. All three pass, so the answer is confirmed, not just plausible.

**The failed path, shown on real data.** Records 0 and 1 carry the *same message* and the *same $m$*, yet their $r$ values differ. Grouping by message would pair them. That would be wrong, because $m_1 - m_2 = 0$ and the formula has no usable pair. Pairing by $r$ picks records 0 and 2 instead, and those are the ones that work.

---

### Faded Example

You already hold $k = 108994997653034620063305500641348549625$ and the verified key. Use the **third** record (the "Pure black people mon…" message) to recover $x$ a second time, without using the first record.

**Given for record 2:** $s_2 = 1021643638653719618255840562522049391608552714967$, $r_2 = 1105520928110492191417703162650245113664610474875$, $m_2 = \texttt{0xd22804c4899b522b23eda34d2137cd8cc22b9ce8}$.

1. Write the equation that gives $x$ from $s_2$, $k$, $m_2$, $r_2$. *(You fill this in.)*
2. Say which operation inverts $r_2$ and why it exists. *(You fill this in.)*
3. Predict whether the result will equal the key from the worked example, and state why.

> [!question] Fill in the three steps, then open the key.

> [!check]- Answer & Why
>
> 1. $x \equiv (s_2\,k - m_2)\,r_2^{-1} \pmod q$. This is the known-nonce formula from last unit, applied to a different signature.
> 2. The modular inverse, `pow(r2, -1, q)`. It exists because $q$ is prime and $r_2$ is not a multiple of $q$.
> 3. It should equal the first result, because both signatures were made with the same $k$ **and** the same $x$. I ran it:
>
> 
>
```plaintext
f1b733db159c66bce071d21e044a48b0e4c1665a
```
>
> That is the same key as before. This agreement is a second, independent confirmation that $k$ was correct.
>
> **Extension that corrects a tempting mistake.** I also pushed this $k$ through record 1 (same message as record 0, but $r$ ending `...169532`). The check $g^k \bmod p \bmod q = r$ returned **False**, and the "key" it produced was `af1fb976d257c71825c90dba0a4249b7418522e5`, which is wrong. So reusing a $k$ on a record whose $r$ differs does not work: that record used a different nonce.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| No $r$ appears twice | There is nothing to subtract | Stop. Re-triage as a different class of problem. |
| Same $r$, same $m$ (an exact duplicate record) | $0/0$ in the formula | Skip this pair and look for another $r$ group. |
| Hash read wrongly (for example, trailing space dropped) | $H$ is wrong, so $k$ and $x$ are garbage | Run Step 0 first. It asserts `sha1(msg) == m`. |
| $H$ larger than $q$ | Rare mismatch if you forget to reduce | Do all arithmetic mod $q$. Python's `%` handles negatives correctly. |
| Three or more records share one $r$ | Any pair works | Use two, then confirm with the third as an extra check. |

**Timebox reminder.** If the recovered $x$ fails the $g^x \bmod p = y$ check, stop and re-check parsing and which records you paired. Do not keep tweaking the formula.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You receive a file of DSA signatures `(msg, s, r, m)` under one public key. Describe, in order, the exact steps you take to either recover the private key or conclude this attack does not apply. Name the one check that proves your recovered $x$ is correct without needing the answer key.

> [!check]- Answer & Why
>
> 1. Verify that each `m` equals SHA-1 of the message as stored, including whitespace.
> 2. Group records by $r$. If no $r$ repeats, stop and re-triage.
> 3. For a repeated $r$ with different $m$, compute $k \equiv (m_1 - m_2)(s_1 - s_2)^{-1} \bmod q$.
> 4. Compute $x \equiv (s_1 k - m_1)\,r^{-1} \bmod q$.
> 5. Check $g^x \bmod p = y$. This needs only public values, so it works without any answer key.
>
> Step 5 is decisive because the public key is the one fact you can always test against.

> [!question] Transfer: the Sony PS3  
> Sony's signing used ECDSA, the elliptic-curve version of DSA. The signing equation has the same shape: $s \equiv k^{-1}(H + x\,r) \pmod n$. The public sources I found report that Sony used the same $k$ for every signature. What do you expect to see in the signatures, and does the same algebra apply?

> [!check]- Answer & Why  
> You would see the **same $r$ in every signature**. In ECDSA, $r$ is derived from $k$ alone (it comes from the curve point $kG$), so a fixed $k$ means a fixed $r$, exactly as in DSA. The algebra carries over unchanged: subtract two equations, solve for $k$, then for $x$, with arithmetic mod the curve's group order $n$ instead of $q$.
>
> **What sources support.**
>
> - fail0verflow presented this at the 27th Chaos Communication Congress in late December 2010 ("Console Hacking 2010: PS3 Epic Fail"). The archived slides are the primary source.
> - Reporting from the time, and Wikipedia's ECDSA article, describe the cause as Sony using a static $k$ instead of a random one per signature.
> - The Cryptopals 44 page itself says this attack, in an elliptic-curve group, broke the PS3.
>
> **What I cannot verify.** [Unverified] I did not run the elliptic-curve arithmetic here or check the PS3 numbers. The mapping above rests on the shared algebra and on those sources, not on a computation I performed.

---

### Retention Anchors

**Decision triggers**

- A pile of signatures under one key: **group by $r$ first**.
- A repeated $r$ across different messages means a repeated nonce, and this attack applies.
- A repeated *message* with different $r$ is **not** a trigger.

**Invariants**

- $r$ depends on $k$ alone, so same $k$ gives same $r$.
- Subtracting the two equations removes $x$, because $x\,r$ appears identically in both.
- Always confirm with $g^x \bmod p = y$ before you trust the key.

**Common error traps**

- Dropping the trailing space in the message, which corrupts $H$.
- Pairing records by message text instead of by $r$.
- Forgetting that all arithmetic is mod $q$, especially when $s_1 - s_2$ is negative.
- Applying the formula to an exact duplicate (zero over zero).

**Spiral links.** This is the DSA counterpart of the fixed-nonce statistical column attack from ch03.it02: both exploit one secret value being reused across messages. Here the reuse reveals a private key through two equations, with no statistics needed. It also builds directly on ch09.it03: once $k$ is known, last unit's formula finishes the job.
