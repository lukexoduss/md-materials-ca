## Small Exponent, No Wraparound

### Advance Organizer

**Goal of this procedure:** given a public modulus $N$, a small public exponent $e$ (here $e=3$), and a ciphertext $c$, decide — from sizes alone, before running any attack script — whether $c$ is simply $m^e$ with no modular reduction at all, and if so, recover $m$ exactly with integer-only arithmetic.

**Why this is worth a dedicated procedure:** in `ch08.it02` you built a toy RSA instance end to end and watched $c \equiv m^e \pmod N$ compute an encryption by hand on small numbers. That refresher matters here because the entire attack in this unit is the observation that "mod $N$" sometimes does *nothing at all* — and you can tell in advance whether it did.

**When this procedure applies:** a challenge hands you $N$, a small $e$ (3, sometimes 5 or 7), and $c$, with no mention of OAEP or PKCS#1 padding, and the plaintext is described or implied to be short (a flag string, a short message). That combination — small $e$, no stated padding, short plaintext — is the artifact that triggers this whole unit. It does **not** apply when the challenge gives you multiple ciphertexts under different moduli for the same message (that's a different misuse class, coming in `ch08.it06`) or when $e$ is large (65537) — for any non-trivial plaintext ($m \ge 2$), $m^{65537}$ far exceeds $N$ and wraps many times (only trivial $m \in \{0, 1\}$ avoid wraparound, making the attack irrelevant for realistic messages).

**Prerequisite recall:** you already know how to halve a search space instead of scanning it (divide-and-conquer, established in CTF01). That exact idea — not a new one — is what lets us find an integer root without guessing digit by digit.

---

> [!question] Entry Prediction  
> You are handed a real, retired challenge (Aarhus CTF 2019, "Arguably RSA") with $e = 3$, a 2048-bit $N$, and a $c$. You write the laziest possible line of Python: `m = round(c ** (1/3))`, then convert `m` to bytes. Before you run it: will this recover the flag exactly, recover it with a few garbled trailing bytes, or recover complete garbage?
>
> > [!check]- Answer & Why  
> > It will almost always produce **garbled trailing bytes, not a clean flag and not pure garbage.** Python's `**` on a float only carries about 15–17 significant decimal digits (IEEE‑754 double precision). A 207-bit message cubed is a ~70-digit number — ten times more precision than a double can hold. The *leading* digits of the root come out right (the magnitude is correct), but the low-order digits — which map to the trailing bytes of your message — are essentially random noise. You'll often see a recognizable prefix like `CTF{...` followed by null bytes or junk. That half-right, half-wrong output is more dangerous than total garbage: it's convincing enough to make you think you're one tweak away, which is exactly the trap the next section walks into on a real example.

---

### Conceptual Why + Worked Example

**The one-sentence mechanism:** modular reduction mod $N$ means "keep subtracting $N$ until the result is between $0$ and $N-1$." If $m^e$ is already smaller than $N$, **zero subtractions happen**. So $c = m^e \bmod N$ collapses to $c = m^e$, exactly, with nothing lost. $N$, $e$, and the private key never entered the computation. If you can invert $m^e = c$ for $m$ using pure integer arithmetic, you have the plaintext — no factoring, no key.

**The predictive test, before touching a script:** you don't need to run anything to guess whether this held. You just need bit lengths (established concept — the number of bits in a number's binary representation, i.e., $\lfloor \log_2 x \rfloor + 1$):

$$
\text{bitlen}(m^e) \approx e \times \text{bitlen}(m)
$$

Multiplying two numbers roughly adds their bit lengths (give or take one bit of rounding per multiplication — established from "Order and grouping independence" and plain binary arithmetic). So if a flag is "short" — say 20–40 bytes, call it 160–320 bits — then for $e=3$:

$$
e \times \text{bitlen}(m) \approx 3 \times (160 \text{ to } 320) = 480 \text{ to } 960 \text{ bits}
$$

Compare that to $N$, which in a real RSA key is 1024–2048+ bits. **480–960 is comfortably smaller than 2048.** That size gap — not a hunch — is the signal that $m^e$ never reached $N$, so no reduction fired.

#### Real artifact: Aarhus CTF 2019, "Arguably RSA"

The challenge file (retired, publicly archived writeup by Adam B. Hansen, team Sweaty Blanket Monsters) gives exactly these three values:

```
e: 3
n: 23230858688205611538251663108799097010232382220939344003599883464604060850825151701191125199993097076202170151361378290217507520524506951256606221926980158517787731507525671682338559299965980393273669977958243970432399650860275539477180932772453595960567140053422393238809398884649967773986568728537946775189048321075385387420540714641419957820239640132101781787852773978258282487622673443406499519892489638354702060728607658364754933153392402807723692077172518894619306603835166359649935139690470606041364577365410420797510402488483107631745868004839425659892920566524018370947739585226818351021068954174186671493219
c: 1266507512685188734024296480701217581859146439942347294025678664710736028242110814178564722387216936848563225483182112016293134304921336892062989162597050141119966157468365997335060553829
```

**Step 1 — measure before computing anything.** `n.bit_length()` is 2048 (a standard key size). `c.bit_length()` is 619. That's already encouraging: $c$ is nowhere near $N$'s size, which is consistent with (though not proof of) $c = m^3$ exactly rather than a reduced remainder.

**Step 2 — compute the exact integer cube root, not a float one.** This is the new technique this unit introduces: binary search for the integer root (same halving idea as prerequisite divide-and-conquer). Since $x^3$ is strictly increasing for $x \ge 0$, we can binary-search the smallest window containing the true root in $O(\log c)$ steps — no float ever touches the computation:

```bash
# Debian 12 (bookworm), python3 3.11 — stdlib only, no packages required
python3 - <<'PY'
n = 23230858688205611538251663108799097010232382220939344003599883464604060850825151701191125199993097076202170151361378290217507520524506951256606221926980158517787731507525671682338559299965980393273669977958243970432399650860275539477180932772453595960567140053422393238809398884649967773986568728537946775189048321075385387420540714641419957820239640132101781787852773978258282487622673443406499519892489638354702060728607658364754933153392402807723692077172518894619306603835166359649935139690470606041364577365410420797510402488483107631745868004839425659892920566524018370947739585226818351021068954174186671493219
c = 1266507512685188734024296480701217581859146439942347294025678664710736028242110814178564722387216936848563225483182112016293134304921336892062989162597050141119966157468365997335060553829
e = 3

lo, hi = 0, 1
while hi**e <= c:        # cheap doubling to find an upper bound
    hi *= 2
while lo < hi:            # binary search the exact floor root
    mid = (lo + hi + 1) // 2
    if mid**e <= c:
        lo = mid
    else:
        hi = mid - 1
m = lo
print("m**3 == c:", m**e == c)                      # verification, never skip
print(m.to_bytes((m.bit_length()+7)//8, 'big'))
PY
```

**Observed output:**

```
m**3 == c: True
b'CTF{r3memb3r_2_p4d_RSA_:)}'
```

**Why the verification line matters as much as the answer:** `m**e == c` is the **cheapest falsifying test** you have. Binary search always returns *a* floor value even when no exact root exists — the loop doesn't know or care whether the true root is an integer. If this check had printed `False`, the bytes you print next would be meaningless, however plausible they looked. You run this check before you look at the decoded text, not after.

```mermaid
flowchart TD
    A[Have N, e, c from challenge] --> B[Estimate plaintext length in bits from format/context]
    B --> C["Predict: e times bitlen(m) vs bitlen(N)"]
    C --> D{predicted bits clearly < bitlen N ?}
    D -- yes --> E[Hypothesis: c = m^e exactly, no reduction fired]
    E --> F[Binary-search exact integer e-th root of c]
    F --> G{m^e == c exactly?}
    G -- yes --> H[Convert m to bytes, read plaintext]
    G -- no --> I[Hypothesis falsified: STOP]
    D -- no / unsure --> I
    I --> J[Different misuse class - out of scope for this procedure]
```

---

### Faded Example

Second real, independently retired artifact — a "safe RSA"-style picoCTF 2018 challenge (writeup archived on ctftime, writeup #23975). The same three values, given here in full:

```
e: 3
n: 102346477809188164149666237875831487276093753138581452189150581288274762371458335130208782251999067431416740623801548745068435494069196452555130488551392351521104832433338347876647247145940791496418976816678614449219476252610877509106424219285651
c: 4458558515804625757984145622008292910146092770232527464448604606202639682157127059968851563875246010604577447368616002300477986613082254856311395681221546841526780960776842385163089662821
```

> [!question] Fill the gaps — Step A (given)  
> `n.bit_length()` = 814. `c.bit_length()` = 621. 614 bits is well short of 814 bits, so the size gap supports "no wraparound." *(Given — no action needed.)*

> [!question] Fill the gaps — Step B (your turn)  
> The original public writeup solved this with:
>
> 
>
```python
cube_root = gmpy2.cbrt(ct)   # a *floating-point* cube root, high-precision gmpy2 float
```
>
> Using the Entry Prediction you made earlier, and the exact-root script pattern from the Worked Example above, (1) predict in one sentence what's wrong with trusting `gmpy2.cbrt` for the final answer even at high precision, and (2) write the exact-integer version of the script against this $n$, $c$, $e$, including the verification line.
>
> > [!check]- Answer & Why  
> > **(1)** `gmpy2.cbrt` is still a floating-point function under the hood — "high precision" shrinks the error, it doesn't eliminate it. A direct test on this exact artifact, using a plain IEEE‑754 double (`c ** (1/3)`), produces:
> >
> > 
> >
> > ```
> > float approx cube root: 1.6458799584655092e+62
> > int(float approx): 164587995846550915280184280052857739464513170540286759367868416
> > as bytes (wrong): b'flag{vP\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
> > ```
> >
> > Six correct characters, then the exact misconception named at the top of this unit: trailing-byte corruption from insufficient precision. This is the predicted failure, confirmed on a second, independent artifact — it's not a fluke of the first challenge.
> >
> > **(2)** The exact script, same pattern as the Worked Example:
> >
> > 
> >
> > ```bash
> > # Debian 12 (bookworm), python3 3.11 — stdlib only
> > python3 - <<'PY'
> > n = 102346477809188164149666237875831487276093753138581452189150581288274762371458335130208782251999067431416740623801548745068435494069196452555130488551392351521104832433338347876647247145940791496418976816678614449219476252610877509106424219285651
> > c = 4458558515804625757984145622008292910146092770232527464448604606202639682157127059968851563875246010604577447368616002300477986613082254856311395681221546841526780960776842385163089662821
> > e = 3
> > lo, hi = 0, 1
> > while hi**e <= c: hi *= 2
> > while lo < hi:
> >     mid = (lo + hi + 1) // 2
> >     lo, hi = (mid, hi) if mid**e <= c else (lo, mid - 1)
> > m = lo
> > print("m**3 == c:", m**e == c)
> > print(m.to_bytes((m.bit_length()+7)//8, 'big'))
> > PY
> > ```
> >
> > **Observed output:**
> >
> > 
> >
> > ```
> > m**3 == c: True
> > b'flag{w3_need_7o_g0_d3ep3r}'
> > ```
> >
> > The verification passes, and unlike the float version, every byte — not just the first six characters — is correct.

| Step | Approach | Result | Why |
| --- | --- | --- | --- |
| 1 | `c ** (1/3)` double float | `flag{vP` + nulls | ~16 significant digits vs. a ~62-digit number |
| 2 | Binary-search exact integer root | `flag{w3_need_7o_g0_d3ep3r}`, `m**3==c: True` | No float ever entered the computation |

---

### Boundary Conditions & Failure Modes

- **Near-boundary bit lengths.** The $e \times \text{bitlen}(m) \approx \text{bitlen}(N)$ comparison has ±1–2 bits of slop per multiplication. Treat it as a **triage shortcut to decide what to try first**, not as proof. Always run the exact binary search and check the verification line regardless of how confident the size-based prediction felt.
- **The procedure's hard boundary: wraparound.** If $m^e \ge N$, modular reduction *did* fire at least once, and $c \ne m^e$. The binary-search root you compute from $c$ alone will satisfy $\lfloor \sqrt[e]{c} \rfloor^e \ne c$ — the verification step fails. **This is not a bug to debug.** It is this procedure's boundary, and it means you have mis-triaged the challenge.
- **Stop-and-re-triage trigger:** the instant `m**e == c` is `False`, stop. Do not reach for more float precision (you already saw that fail twice on real artifacts). Do not start guessing at fixes mid-procedure — recovering a wrapped message needs a different, not-yet-covered procedure, and "small, unknown number of wraps" is a distinct misuse scenario from the one this unit teaches.
- **Realistic timebox for a novice:** measuring bit lengths and running the exact-root-plus-verify script should take under 3 minutes once the environment is set up. If verification fails, spend no more than that 3 minutes confirming it's really a dead end before flagging the challenge for re-triage and moving to the next one — sunk time chasing a wrong hypothesis is the single biggest clock-killer in timed competition.
- **Why padding kills this entirely:** standards like PKCS#1 v1.5/OAEP deliberately pad $m$ to fill the full width of $N$, which guarantees $m^e \ge N$ every time, regardless of message length. A challenge that mentions OAEP or PKCS#1 padding is telling you this whole unit doesn't apply — don't even run the bit-length check.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> Real, retired artifact — BlueHens CTF 2023, "RSA School 5th Grade" (writeup by Nightxade, ctftime #38100):
>
> 
>
```
e: 3
n: 19071553514906413228005623880868413172589438760530345745552708038769515697875361787053550188848159274987925247955174211167277615747329764460652862539122337714189780686582390326881171096308885109154336023212767779863472386169665627283720649094479648444588259600544834704143105214853522264311830387911281263299214052701109619722665736303738110883886917231219876629681611411323913511707032906816948757362133848480976586951323342448069343747851239877539085111823678094070778241732994351072251605007909682674187665596109353312252881532685577047967768366217935948525094732268620589271065304471832191222326947334404799847563
c: 270903177796878498388304376598565799121492331770875203351555502784804760985678087802688162298096409297508110557051747972509915173895153270896299567072600809265143377905255294763705268648639628042173298874918538565864469546919085252896111245679898930789
```
>
> Predict from bit lengths whether this is a no-wraparound case, then compute the plaintext with an exact integer root and verify it.
>
> > [!check]- Answer & Why  
> > `n.bit_length()` = 2048, `c.bit_length()` = 836 — well under $N$'s size, consistent with no wraparound. Binary-searching the exact cube root gives $m$ with `m.bit_length()` = 279 and **`m**3 == c: True`**, decoding to:
> >
> > 
> >
> > ```
> > b'UDCTF{0k_m4yb3_d0nt_u5e_e_3qu4l5_3}'
> > ```
> >
> > Note the message is 35 bytes here, longer than the two earlier artifacts — the procedure doesn't care about the exact length, only that $e \times \text{bitlen}(m)$ stayed under $\text{bitlen}(N)$, which it comfortably did ($836 < 2048$).

> [!question] Novel Transfer Case  
> Real, retired artifact — picoCTF, "Mini RSA" (independently documented across multiple public writeups). The challenge gives $e=3$, a ~1800-bit $N$, and a $c$. The source writeup reports that a direct `gmpy2.iroot(c, 3)` call returned `exact: False`, and that the actual solution was only found after testing `c + k*N` for small $k$, landing on **$k=1$** — i.e., $m^3 = c + N$. Without re-deriving that search yourself: (1) what single measurement, made *before* running anything, would have predicted that a direct exact-root attempt on $c$ alone was doomed? (2) given this unit's scope, what is the correct next action the moment the direct verification fails — and what's the wrong one?
>
> > [!check]- Answer & Why  
> > **(1)** Compare $e \times \text{bitlen}(m)$ (estimated from the expected flag length) against $\text{bitlen}(N)$. Since $m^3$ ended up only one $N$ above $c$ (i.e. $N \le m^3 < 2N$), $m^3$'s bit length is essentially *tied with* $N$'s bit length — not the comfortable gap you saw in the three worked artifacts above (where $e\times\text{bitlen}(m)$ sat clearly below $\text{bitlen}(N)$). A near-tied or exceeded comparison is exactly the signal this unit's Boundary Conditions section names: predict wraparound, don't expect a direct root on $c$ to verify.  
> > **(2) Correct action:** the moment `m**3 == c` comes back `False`, stop and mark this as a wraparound case — a different misuse scenario than the one this unit teaches — and re-triage (move to the next challenge, or flag it for a later technique) rather than spending more time here. **Wrong action:** reaching for more floating-point precision, or starting to hand-roll a "try adding N a few times" search mid-challenge without having practiced that procedure — that's improvising a new, unverified technique under time pressure instead of recognizing a clean boundary and triaging accordingly. The point of this unit is the prediction and the stop, not inventing the fix on the spot.

---

### Retention Anchors

- **Decision trigger to run this procedure at all:** small $e$ (3, 5, 7) + no stated padding + short plaintext. Large $e$ (65537) or any mention of OAEP/PKCS#1 ⇒ don't bother.
- **The one invariant that makes the whole attack legal:** $c = m^e \bmod N$ equals $m^e$ *exactly* if and only if $m^e < N$. Nothing else about $N$ or the private key matters when this holds.
- **Prediction heuristic:** $e \times \text{bitlen}(m) \lessgtr \text{bitlen}(N)$ — comfortably under predicts success; at or over predicts wraparound. It's a triage shortcut, never a proof.
- **Non-negotiable verification:** always check `m**e == c` before trusting decoded bytes. A binary-search root always returns *some* value whether or not an exact root exists.
- **Common error trap #1:** trusting any floating-point cube/e-th root, at any precision — confirmed to fail on two independent real artifacts with trailing-byte corruption.
- **Common error trap #2:** when verification fails, trying to "fix" the float precision instead of recognizing this is a different misuse scenario (wraparound) outside this procedure's scope.
- **Timebox:** bit-length check + exact root + verify ≈ under 3 minutes. If verification fails, confirm it within that window, then re-triage — don't improvise a new attack mid-challenge.
