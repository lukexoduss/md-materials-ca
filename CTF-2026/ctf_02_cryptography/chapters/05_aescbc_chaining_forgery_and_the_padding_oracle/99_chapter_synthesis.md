## Chapter 5 Synthesis: AES-CBC: Chaining, Forgery and the Padding Oracle

This chapter is built on one equation, $P_i = D_k(C_i) \oplus C_{i-1}$. Every attack in it comes from asking which operand of that XOR you control and what the system tells you about the result.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["CBC decryption<br/>P_i = D_k(C_i) XOR C_(i-1)<br/>(CBC by Hand)"]
    B["Chaining on previous ciphertext<br/>repeated plaintext blocks no longer<br/>give repeated ciphertext blocks"]
    C["Each block reads exactly two<br/>ciphertext blocks, so a one-bit change<br/>hits exactly two plaintext blocks"]
    D["Attacker controls the XOR operand C_(i-1)<br/>but not D_k(C_i)"]
    E["FORGERY: CBC Bit Flipping<br/>C_prev' = C_prev XOR (P_known XOR P_desired)<br/>previous block is destroyed"]
    F["Oracle leaks one bit per query<br/>(padding valid / invalid)"]
    G["Single byte recovery<br/>a valid response pins D_k(C_2)[i]"]
    H["RECOVERY: Full Padding Oracle<br/>re-target the solved suffix,<br/>then work backward byte by byte"]
    I["Intermediate state D_k(C_i) known<br/>true plaintext = state XOR real C_(i-1)<br/>(same state also enables forgery)"]
    J["IV = KEY misuse<br/>replay a block across a sacrificial block;<br/>XOR the two leaked plaintexts to get the key"]
    K["Detection Signature<br/>oracle present? bytes checked?<br/>writable? or out of scope"]
    L["No MAC: confidentiality<br/>does not imply integrity"]

    A --> B
    A --> C
    A --> D
    C --> D
    D --> E
    D --> F
    F --> G
    G --> H
    H --> I
    I -.-> E
    A --> J
    J -->|"needs a decrypted-bytes leak,<br/>not just accept/reject"| K
    L --> E
    L --> F
    L --> J
    E --> K
    H --> K
```

Read the map from the top. Chaining (B) and the two-block dependency (C) give you the single point of leverage (D). What you do with that lever depends on what the system gives back:

| What you have | What you can do |
| --- | --- |
| Nothing but write access | Forge (E) |
| A boolean oracle | Recover (G, H) |
| A leak of decrypted bytes plus a bad IV | Extract the key (J) |

The missing MAC (L) is the root cause under all three.

### Side-by-Side Discrimination Table

| Dimension | Bit Flipping (forgery) | Single-byte oracle | Full padding oracle | IV = KEY extraction |
| --- | --- | --- | --- | --- |
| **Goal** | Choose what a block decrypts to | Recover one plaintext byte | Recover the whole plaintext | Recover the key |
| **Category** | Forgery (you pick the output) | Recovery (unknown secret) | Recovery, with forgery as a by-product | Key recovery |
| **What you need** | Known plaintext at the target and write access to the ciphertext | A padding-validity oracle and a block you can forge | The same oracle, plus many queries | A leak of decrypted bytes on crafted ciphertext, and one observed block |
| **Feedback signal** | None (you check the result yourself) | Boolean valid/invalid | Boolean valid/invalid | Plaintext bytes (accept/reject is not enough) |
| **What you edit** | The block immediately before the target | A forged preceding block, one byte | A disposable crafted block, re-targeted each step | A replayed ciphertext block at two positions |
| **Cost** | One edit | At most 256 queries per byte, plus a disambiguation query if there are 2+ hits | Roughly 256 queries per byte, per block | One oracle query |
| **Side effect** | The previous block becomes garbage | None | None | None |
| **Typical failure mode** | Editing the target's own block (avalanche); losing needed content in the sacrificed block | Trusting one of several hits without disambiguating | Skipping re-targeting, so every guess looks "valid" | Using an oracle that only returns a flat accept/reject bit |
| **Detection signature** | CBC, attacker-positioned input, no MAC | Distinguishable error or timing from a PKCS#7 check | Same | `IV = KEY`, or an IV that is attacker-chosen or derivable |

**Quick discriminators:**

- **Forgery vs recovery:** do you want to decide an output (forge) or learn an unknown (recover)?
- **Which block you edit:** forgery edits the block before the target, and the oracle attack edits a disposable crafted block. Neither ever edits the target's own block.
- **Accept/reject vs plaintext leak:** a flat bit is enough for the padding oracle but not for the IV = KEY attack.
- **ECB vs CBC:** a repeated-block count of 0 rejects ECB only if the plaintext itself repeats.

### Interleaved Practice Set

> [!question] Problem 1: Which attack fits?  
> A service hands out an encrypted session token (AES-CBC, no MAC). The cookie decodes to `role=guest;uid=0042` split across blocks. You can set the cookie, and the server decrypts it and silently returns "ok" or "bad session" with nothing else distinguishable. You want to become `role=admin`. Which technique do you use, which block do you edit, and what happens to the rest of the token?
>
> > [!check]- Answer & Why  
> > Use **bit flipping (forgery)**. You know the plaintext at the target position and want a chosen output, so compute $\Delta = P^{known} \oplus P^{desired}$ and apply $C_{prev}' = C_{prev} \oplus \Delta$ to the block **immediately before** the block holding `guest`. Editing the target's own block would trigger avalanche, because it passes through $D_k$, and would destroy the bytes instead of steering them.
> >
> > The sacrificial block becomes garbage plaintext. If it held content the server still needs (a parsed field, say), the forgery breaks that too. A good attack positions the `role=` field so that the sacrificed block is harmless or absent.
> >
> > A padding oracle isn't the right tool here. You aren't recovering an unknown secret, and "ok/bad session" is a validity signal about the whole token, not per-block padding.

> [!question] Problem 2: Why does everything look valid?  
> You are running a padding-oracle attack on the last byte of block 2. After solving byte 16, you move to byte 15 and brute-force all 256 guesses. **Every** guess returns "valid". You've been using the crafted block exactly as you left it after byte 16. What went wrong, and what do you do before byte 15's search?
>
> > [!check]- Answer & Why  
> > You forgot **re-targeting**. For byte 15 the target pad value is `0x02 0x02`. The already-solved byte 16 in your crafted block was set for pad value `0x01`. Re-target every solved suffix byte to the new pad value first, using the known intermediate state: $C'_{16} = X_{16} \oplus \texttt{0x02}$. Until you do, byte 16 of the forged plaintext is not `0x02`, so the padding is invalid regardless of byte 15, or valid for a reason unrelated to your guess.
> >
> > "Everything valid" and "nothing valid" are both zero-information results. This is the stop condition in the trigger table: don't keep guessing, fix the suffix or check the block wiring.
> >
> > The false-positive check (testing a neighbor byte once) is only for pad value 1. At higher pad values the suffix constraint already rules out the accidental `0x02 0x02` style hit.

> [!question] Problem 3: Final byte arithmetic  
> You've recovered the intermediate state $X_2[i] = \texttt{0x7E}$ for position $i$ of block 2 using a disposable crafted block. The real preceding ciphertext block $C_1$ has $C_1[i] = \texttt{0x3B}$, and your crafted block had $\texttt{0x55}$ at that position. What is the true plaintext byte $P_2[i]$, and why is the other value wrong?
>
> > [!check]- Answer & Why  
> > $P_2[i] = X_2[i] \oplus C_1[i] = \texttt{0x7E} \oplus \texttt{0x3B} = \texttt{0x45}$ (ASCII `E`).
> >
> > Using the crafted byte gives $\texttt{0x7E} \oplus \texttt{0x55} = \texttt{0x2B}$, which is not the real plaintext at all. The crafted block is a disposable probe that you chose, and it was never part of the real message. The intermediate state $X = D_k(C_2)[i]$ belongs to the real $C_2$ and is independent of what you XOR it with. Only XORing with the genuine $C_1$ (or the IV, for block 1) gives the true plaintext.
> >
> > This is also the "zero key knowledge" point: nothing here required $k$.

> [!question] Problem 4: Spot the false confidence  
> Two team members each make a claim. (a) "We tested decrypt-then-encrypt on our CBC code: output equals input, so our implementation is correct." (b) "Our CBC test shows 0 repeated ciphertext blocks, so the mode is definitely not ECB." Evaluate each. Then say which detection-signature question from the decision procedure applies if the service also returns different errors for bad padding and bad format.
>
> > [!check]- Answer & Why  
> > **(a)** A self round trip proves **consistency, not correctness**. A wrong-but-symmetric implementation also round-trips. Cross-check against an independent known answer (a test vector or another library).
> >
> > **(b)** Zero repeated blocks rejects ECB **only when the plaintext actually repeats**. With all-distinct plaintext blocks, ECB also yields count 0. The test is informative only on input that contains repeated blocks (where ECB gives count ≥ 1 and CBC gives 0).
> >
> > **Signature question:** "Oracle present?" comes first. Two distinguishable errors are an oracle, since *any* distinguishable response counts, including timing. Then ask how many bytes the check examines. A check that looks at fewer bytes has fewer ways to false-positive, which lowers the oracle's hit rate rather than raising it. The service is a padding-oracle candidate, and not merely a forgery candidate, because the error channel leaks per-block validity.

### Novel Transfer Challenge

> [!question] The Firmware Update Channel  
> A device receives encrypted configuration updates over a local network. The scheme: AES-CBC, **no MAC**, and the device uses **its secret key as the IV** (`IV = KEY`) to save on provisioning. When decryption produces invalid UTF-8 text, the device replies with an error message that **echoes the decrypted bytes** to help field technicians debug. You can capture one legitimate update $C_1 \| C_2 \| C_3$ and send arbitrary ciphertexts to the device.
>
> 1. Which flaw in this design makes the strongest attack possible, and which unit's rule does it break?
> 2. Describe a concrete attack that recovers the key using only ciphertexts you craft and the device's error replies. How many queries does it need?
> 3. Once you hold the key, the designers say "at least integrity is still intact, since only the device can decrypt." Refute this and say what you can now do that you couldn't before.
> 4. A colleague proposes "fix": switch to a **random but public** IV sent with each message, keep everything else. Does this stop (a) the key extraction, (b) bit flipping, and (c) a padding oracle if the error messages remain? Explain briefly.
>
> > [!check]- Answer & Why  
> > **1. The flaw.** `IV = KEY`. This breaks the IV rule from *IV Misuse*: an IV must never be derivable from the key (or attacker-chosen), whether or not it's public. It is made fatal by the second flaw, the error reply that **leaks decrypted bytes**, which gives you a plaintext oracle and not just a boolean.
> >
> > **2. The attack.** Send the crafted ciphertext $C_1 \| 0 \| C_1$ (the sacrificial middle block of zeros). Decryption gives:
> >
> > - $P_1' = D_k(C_1) \oplus \text{IV} = D_k(C_1) \oplus K$
> > - $P_3' = D_k(C_1) \oplus 0 = D_k(C_1)$
> >
> > The error reply echoes the decrypted bytes, so you read $P_1'$ and $P_3'$. Then $P_1' \oplus P_3' = K$, because the shared $D_k(C_1)$ cancels under XOR. This takes **one query**, since the relation is algebraic and not statistical. It requires a decrypted-bytes leak, so a flat accept/reject bit would not be enough (that's the contrast with the padding-oracle units).
> >
> > **3. The refutation.** Confidentiality was never integrity, and this scheme has no MAC. Even before the key leaked, **bit flipping** let you forge chosen plaintext into any block by editing the preceding ciphertext block (at the cost of one sacrificed block). With the key in hand you can encrypt arbitrary updates from scratch, so the device accepts *any* configuration you write, not just edits of captured ones. Likewise, "only the device can decrypt" is no longer true, since anyone with the key can decrypt every past and future update too.
> >
> > **4. Evaluating the colleague's fix.**
> >
> > - **(a) Key extraction: stopped** in this form. The `IV = KEY` cancellation relied on the IV being the key. A random IV is independent of the key, so block 1 no longer exposes it. (The device must still never echo decrypted bytes, since that leak remains dangerous in other ways.)
> > - **(b) Bit flipping: not stopped.** The invariant $P_i = D_K(C_i) \oplus C_{i-1}$ is unchanged, and a public IV is just $C_0$, which you can also edit to forge block 1. There's still no MAC.
> > - **(c) Padding oracle: not stopped.** The oracle needs only distinguishable responses from a PKCS#7 check on attacker-supplied ciphertext, and a random public IV changes none of that. Full plaintext recovery remains possible.
> >
> > The real fix is authenticated encryption (a MAC over IV and ciphertext, or AES-GCM), checked **before** any decryption or padding check, plus uniform error responses.
> >
> > **Synthesis:** one root cause (unauthenticated CBC with a controllable XOR operand) produces three different attacks (forgery, recovery, key extraction), selected by what the system leaks back to you.
