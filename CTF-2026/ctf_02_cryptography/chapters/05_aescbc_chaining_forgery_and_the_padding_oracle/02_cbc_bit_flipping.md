## CBC Bit Flipping

**Position:** Chapter 5/10 — AES-CBC: Chaining, Forgery and the Padding Oracle · Unit 29/57 (ch05.it02)

### Advance Organizer

**Goal:** given an AES-CBC endpoint that encrypts attacker-controlled input embedded inside a fixed template, and a decrypt side that checks the result for some marker (here: does the plaintext contain `;admin=true;`) but never checks ciphertext integrity — force that marker into existence by editing ciphertext alone. No key. No plaintext recovery of a secret. You *choose* the output; this is a **forgery**, not a recovery attack (established: *Recovery versus forgery selection*).

**Prerequisite refresher (1 line each):**

- ch05.it01 *CBC by Hand*: decryption is $P_i = D_K(C_i) \oplus C_{i-1}$, with $C_{-1} = IV$ for block 0 — every block's output is the keyed-permutation result XORed against the *previous* ciphertext block.
- ch03.it04 *Editing Ciphertext: Bit Flips and Re-encryption Oracles*: for a stream cipher, $C = P \oplus K_s$ is pure XOR, so editing $C$ edits $P$ in the same byte position, one-for-one, with zero scrambling.

**Applies when:** you have (a) a CBC endpoint that embeds attacker input at a known or discoverable block offset inside a larger templated plaintext, (b) a block of plaintext whose current content you already know exactly, (c) a decrypt/verify oracle with no MAC check (established: *Digest and authenticity tag* — its *absence* is the tell), and (d) at least one block positioned before your target that you are willing to destroy.

> [!question] Entry Prediction  
> You control the ciphertext block that decrypts to the exact block you want to change. You flip one bit in *that* block and resubmit. Before reading on — what happens to its decrypted plaintext: a one-bit change, or something else?
>
> > [!check]- Answer & Why  
> > Something else — the whole 16 bytes turn into unrelated-looking noise. That ciphertext block is the *input* to $D_K$, a keyed 16-byte permutation (established: *Block cipher as keyed 16-byte permutation*). Permutations like AES are built for avalanche: one input bit flipped changes roughly half the output bits, unpredictably, without the key. You never reach a controlled single-byte edit this way. Hold this prediction — the worked example below measures it for real.

### Conceptual Why + Worked Example

**Where the crack is.** AES-CBC decryption is almost entirely nonlinear — except for one spot. Look again at $P_i = D_K(C_i) \oplus C_{i-1}$. The $D_K(C_i)$ term is locked behind the permutation. But $C_{i-1}$ is just XORed in afterward (established: *Pre-XOR intermediate state*). That XOR is exactly the same kind of edit you already used on stream ciphers in ch03.it04 — except here it only touches the *next* block's plaintext, not the one its own index would suggest.

```mermaid
graph LR
  IV(("IV")) --> X0{"XOR"}
  C0["C0"] -->|"D (keyed, nonlinear)"| D0["D output"] --> X0 --> P0["P0"]
  C0 --> X1{"XOR"}
  C1["C1 — SACRIFICIAL: edit lands here"] -->|"D (keyed, nonlinear)"| D1["D output"] --> X1 --> P1["P1 — becomes noise"]
  C1 --> X2{"XOR"}
  C2["C2 — left untouched"] -->|"D (keyed, nonlinear)"| D2["D output"] --> X2 --> P2["P2 — your chosen plaintext"]
```

`C1` does two jobs: it is the ciphertext *for* block 1, and it is the XOR mask *feeding into* block 2. Editing it corrupts the first job and precisely steers the second. That's the whole attack.

**Detection — the artifact that says "try this":** block-aligned ciphertext (established: *Block partitioning*), an encryption endpoint that will embed arbitrary attacker input (*Attacker-controlled input*) at a block offset you can pin down, and a decrypt oracle that returns a result with **no MAC check anywhere in the pipeline**. Primitive: AES, CBC mode. Misuse class: unauthenticated, malleable ciphertext (established: *Primitive versus misuse class*). No per-block validity leak is needed for this one — that's next unit's story, not this one.

**The retired artifact.** Cryptopals Set 2, Challenge 16, "CBC bitflipping attacks." The server prepends `comment1=cooking%20MCs;userdata=` to your input, appends `;comment2=%20like%20a%20pound%20of%20bacon`, quotes out your `;` and `=` characters so you can't inject the marker directly, PKCS#7-pads, and encrypts under a key you never see. A second function decrypts and reports whether `;admin=true;` is present.

Environment for every number below: Ubuntu 24.04.5 LTS container (equally reproducible on Debian/Kali), Python 3.12.3, `pip install cryptography==50.0.2`, fully offline — AES runs locally, no network needed. Fixed demo key/IV so the trace is reproducible:

```
KEY = 00112233445566778899aabbccddeeff
IV  = 000102030405060708090a0b0c0d0e0f
```

**Step 1 — find the offset.** The prefix `comment1=cooking%20MCs;userdata=` is exactly 32 bytes — confirmed by measuring ciphertext growth as you vary input length (established: *Block-size discovery*, *Controlled alignment*), the same probing you already own. So your input starts clean on block index 2.

**Step 2 — submit known filler.** Send `"A"*16` as userdata. Observed ciphertext (6 blocks):

| Block | hex |
| --- | --- |
| C0 | `bd1ee12dfc439c04f3214d34527f14c3` |
| C1 | `ae9097c756617906785e8894a6709141` |
| C2 | `233e76c5d6ef8f55e7cfbb1b2764bb26` |
| C3 | `6d8c1d3ff2ad8ca996cd8bc266d354a6` |
| C4 | `8be272989821789c0f0d7dd923e8528c` |
| C5 | `4fd58845551cd8c001938887fdaca6cb` |

Block 2's plaintext is known exactly — it's your own filler, `"AAAAAAAAAAAAAAAA"`.

**Step 3 — pick a desired block and derive the mask.** Desired block 2 content: `;admin=true;AAAA` (16 bytes, marker plus filler to the block boundary).

$$
\Delta = P_2^{known} \oplus P_2^{desired} = \texttt{7a20252c282f7c353334247a00000000}
$$

**Step 4 — apply the *next-block targeted change*:** edit the block *before* the target, never the target itself.

$$
C_1' = C_1 \oplus \Delta = \texttt{d4b0b2eb7e4e05334b6aaceea6709141}
$$

Resubmit `C0, C1', C2, C3, C4, C5` with the original IV. Observed decrypted plaintext:

```
comment1=cooking | 3c7a8e07ebed9f98a5383b8993f847e0 (hex, garbage) | ;admin=true;AAAA | ;comment2=%20like%20a%20pound%20of%20bacon + padding
admin check: True
```

Block 1 — the **sacrificial block** — decrypted to noise, because $D_K(C_1')$ is an unrelated 16 bytes once $C_1$ changes. Block 2 decrypted to exactly the chosen string, because $C_2$ itself was never touched: $D_K(C_2)$ is unchanged, and $C_1'$ only shifted the XOR operand by $\Delta$.

**Killing the entry-prediction hypothesis, with numbers.** Same key, same $\Delta$, but edit $C_2$ directly instead of $C_1$:

$$
C_2' = C_2 \oplus \Delta \Rightarrow \text{decrypted block 2} = \texttt{f924a29aaa8bb1eff4ed18fe916c7eec (hex garbage)}, \quad \texttt{admin check: False}
$$

Confirmed: editing the target's own ciphertext scrambles it instead of steering it, exactly as predicted. The fix is always "one block earlier," never "the block itself."

### Faded Example

Same server, same key/IV. This time you send `"A"*32` as userdata — it now fills blocks 2 *and* 3. You want block 3 to read `;admin=true;BBBB`.

Observed ciphertext (7 blocks):

| Block | hex |
| --- | --- |
| C0 | `bd1ee12dfc439c04f3214d34527f14c3` |
| C1 | `ae9097c756617906785e8894a6709141` |
| C2 | `233e76c5d6ef8f55e7cfbb1b2764bb26` |
| C3 | `08c5c971a5e84cde153daead4f75058f` |
| C4 | `e0e03b1aeed76b0f2d8f4dacea52b239` |
| C5 | `400571934d05acbdeeb5586f48eba493` |
| C6 | `8773a6cd0bc12d96bf2e1d775777e199` |

Known plaintext at block 3: `AAAAAAAAAAAAAAAA`. Desired: `;admin=true;BBBB`.

> [!question] Fill in Step A — the mask  
> Compute $\Delta$ for this block.
>
> > [!check]- Answer & Why  
> > $\Delta = \texttt{AAAAAAAAAAAAAAAA} \oplus \texttt{;admin=true;BBBB} = \texttt{7a20252c282f7c353334247a03030303}$. Same XOR-of-knowns-and-wanted rule as before — only the plaintext changed, not the method.

> [!question] Fill in Step B — which block do you edit, and what happens to it?  
> Target is block index 3. Which ciphertext block do you XOR $\Delta$ into, and what will *that* block's own plaintext look like afterward?
>
> > [!check]- Answer & Why  
> > Edit **C2** (index 3 − 1 = 2), producing $C_2' = \texttt{591e53e9fec0f360d4fb9f612467b825}$. Block 2's own decrypted plaintext becomes garbage — observed: `2bfc6401347d933fd42d1d378967f2ef` (hex) — even though block 2 held your *own* filler. The sacrificial block doesn't need to hold anything precious to you; it just can't be something you also need intact. Resubmitting gives block 3 = `;admin=true;BBBB` exactly, admin check: True. Notice C0 and C1 are byte-for-byte identical to the first run — CBC is deterministic given the same key, IV and leading plaintext, so nothing upstream of your edit ever changes.

### Boundary Conditions & Failure Modes

| Condition | What breaks | What to do |
| --- | --- | --- |
| A MAC covers the ciphertext (*Digest and authenticity tag* present) | Forged ciphertext is rejected before decryption runs at all | Re-triage: this misuse class doesn't apply here; check for Encrypt-then-MAC before investing more time |
| Target is block 0 | There is no "previous ciphertext block" — $P_0 = D_K(C_0) \oplus IV$ | You'd have to edit the IV itself instead; whether that's exposed/editable is a separate question, out of scope for this unit |
| You don't actually know the current plaintext of your anchor block | $\Delta$ can't be computed — you need both the known and desired value to XOR | This exact technique stalls here; recovering an *unknown* block's plaintext is a different, later technique |
| Input isn't block-aligned | Your "known" filler is smeared across a partial block mixed with fixed template bytes, and $\Delta$ targets the wrong bytes | Re-pad your input length until the target content starts and ends on a clean 16-byte boundary first |
| Multi-block desired content | One edit only steers one block | Repeat the same move once per target block, each sacrificing the block directly before it |

**Timebox / re-triage trigger:** novice budget ~20 minutes to locate the offset and compute $\Delta$. If every block downstream of your edit turns to noise (not just the one immediately before target), stop — you've mis-identified the mode or the offset; re-run the block-boundary probe before touching XOR math again.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> Same server, same key/IV, `"Z"*16` submitted as userdata (still landing in block index 2). Observed ciphertext:
>
> 
>
```
C0 = bd1ee12dfc439c04f3214d34527f14c3
C1 = ae9097c756617906785e8894a6709141
C2 = e8de61d3248475585fac779815afe596
C3 = 8938abfa44400fc78f424071235ffa6f
C4 = e96610916af8798060c03a9d3b3233c2
C5 = 55a5f8de60f719b7a1d651dc429ee2d1
```
>
> You want block 2 to decrypt to `;admin=true;WORK`. Compute $\Delta$, state exactly which block you edit and what you submit, and predict the admin check result.
>
> > [!check]- Answer & Why  
> > Known block 2 = `ZZZZZZZZZZZZZZZZ`. $\Delta = \texttt{ZZZZZZZZZZZZZZZZ} \oplus \texttt{;admin=true;WORK} = \texttt{613b3e373334672e282f3f610d150811}$. Edit $C_1$ (never $C_2$): $C_1' = C_1 \oplus \Delta = \texttt{cfaba9f065551e285071b7f5ab659950}$. Submit $C_0, C_1', C_2, C_3, C_4, C_5$ with the same IV. Observed result: block 1 decrypts to noise, block 2 decrypts to exactly `;admin=true;WORK`, admin check: **True**. Mechanically identical to the worked example — only the filler and desired text changed.

> [!question] Novel Transfer Case  
> Suppose the same endpoint instead used CTR mode: $P_i = C_i \oplus \text{keystream}_i$, where each block's keystream comes independently from a nonce-and-counter generator (established: *Nonce and counter block*, *Generated keystream*) — no chaining between blocks at all. To flip bits in block $i$'s plaintext under CTR, would you edit ciphertext block $i$ itself, or the block before it? Why does the answer differ from CBC?
>
> > [!check]- Answer & Why  
> > Edit block $i$ **itself**. In CTR, $C_i$ is XORed directly against a keystream byte — there is no $D_K(C_i)$ permutation standing between your edit and the plaintext. It's the pure linear case from ch03.it04 all over again: flip a ciphertext bit, get the same bit flipped in plaintext, same position, same block, no scrambling and no sacrificial block needed. CBC only forced you to attack *the previous* block because of the one nonlinear step, $D_K(C_i)$, sitting in the direct path for its own index. Remove that step (CTR has none) and the "next-block" workaround isn't needed — or possible, since there's no chained XOR to borrow in the first place.

### Retention Anchors

- **Invariant:** $P_i = D_K(C_i) \oplus C_{i-1}$ — your edit must land in the XOR operand ($C_{i-1}$), never inside $D_K$'s input domain for the index you're trying to control.
- **Decision trigger:** want one block's plaintext changed, ciphertext-only, no key, under CBC, no MAC → edit the ciphertext block **immediately before** the target. Never the target's own block.
- **Formula:** $\Delta = P^{known} \oplus P^{desired}$; apply as $C_{prev}' = C_{prev} \oplus \Delta$.
- **Error trap #1:** editing the target's own ciphertext block — kills it instead of steering it (avalanche, not a controlled edit).
- **Error trap #2:** forgetting the sacrificial block is destroyed — if it held content you still needed, this attack just broke that too.
- **Category tag:** this is a **forgery** (you choose the output) — don't confuse it later with a *recovery* attack against an unknown secret.
- **Detection tag:** CBC + attacker-positioned input + no MAC = bit-flipping candidate. A per-block validity leak is a *different* detection signature — that's next.
