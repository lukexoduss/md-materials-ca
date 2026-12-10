## Shared Primes Across Keys

*Chapter 8/10 — RSA Parameter Misuse · Unit 48/57 (ch08.it04)*

### Advance Organizer

**Goal:** given two or more RSA public keys captured from the same artifact bundle (a pcap, a cert dump, a set of challenge files, a device fleet), decide whether they fall into the *shared-prime* misuse class, and if so, recover the private key and plaintext using nothing but `gcd` and the key-reconstruction procedure you already built — no wrapper script, no factoring tool.

**Prerequisites, one line each:**

- ch08.it01 (gcd and Modular Inverse by Table) — you already hand-ran the Euclidean algorithm and extended Euclid to get a modular inverse on small numbers.
- ch08.it02 (A Toy RSA Instance End to End) — you already took one `(p, q, e, c)` and produced `d`, then `m`, for a single key.
- ch06.it05 (Weak Randomness Detection Signature) — you already learned to read a PRNG's output for the fingerprint of insufficient entropy.

**When this applies:** the moment a challenge hands you *more than one* public RSA modulus — two keys in one challenge, a batch of device certificates, two ciphertexts under "different" keys from the same vendor. One modulus alone never triggers this unit; two or more is the trigger.

### Detection Signature

| Artifact you can see | Primitive | Misuse class |
| --- | --- | --- |
| ≥2 independently-labelled RSA public moduli $N_1, N_2, \dots$ in one bundle, same `e` or not | RSA (established) | Parameter reuse — a prime factor is shared across keys that were supposed to be generated independently |

This is a *new* misuse class today. It sits next to, but is distinct from, the single-modulus "Factor lookup or factoring tool" move you already have: that one asks "has someone already factored this exact $N$?" This one asks "do these two $N$'s secretly agree on half their construction?"

> [!question] Entry Prediction  
> You are handed two certificates, $N_1$ (511 bits) and $N_2$ (512 bits), from what looks like two different embedded devices. Your first instinct is to throw `N1` at a factoring tool and start a 30-minute timebox. Predict: does the bit length of a single modulus tell you anything about whether *this specific pair* is breakable? What would you need to check *before* spending any factoring budget at all?
>
> > [!check]- Answer & Why  
> > No — bit length alone tells you nothing about this pair. A 512-bit modulus is exactly as individually hard to factor whether or not it shares a prime with its neighbor. The bit length is a property of one key; shared-prime vulnerability is a property of a *pair*. The cheap, order-independent check that costs microseconds and requires zero assumptions is `gcd(N1, N2)`. This is the move you make *before* touching any single-key factoring tool, because it's strictly cheaper and it's the one thing a single modulus can never tell you about itself.
> >
> > **Misconception killed:** "two large moduli are safe because each one is individually hard to factor." Factoring difficulty is about one number's internal structure. Shared-prime vulnerability is about a *relationship between two numbers*, and that relationship is invisible to anything that looks at only one modulus at a time — including a factoring tool, a bit-length check, or a human staring at the hex.

### Conceptual Why + Worked Example

**Why the trick works.** If a key-generation process independently draws $N_1 = p \cdot q_1$ and $N_2 = p \cdot q_2$ — same $p$, different $q$'s — then $p$ is a common divisor of both. For randomly chosen large primes, the odds that $q_1$ and $q_2$ also happen to share any factor with the *other* modulus are astronomically small, so the Euclidean algorithm — the same one you hand-ran in ch08.it01 on four-digit numbers — returns exactly $p$ and nothing bigger. It doesn't care that the inputs are now 512-bit instead of 4-digit: Euclid's algorithm is $O(\log N)$ regardless of how many digits $N$ has.

**Alternatives considered, and why they lose:**

| Option | Cost | Why rejected here |
| --- | --- | --- |
| Factor $N_1$ alone (Pollard's rho / ECM) | Infeasible at this bit length within a CTF timebox | Treats the artifact as a single-key problem when the bundle handed you a second key for free |
| Factor-database lookup (established technique) | Fast *if* it hits | Only helps if someone already factored this exact $N$ before; a freshly generated challenge modulus won't be in any database |
| **`gcd(N1, N2)`** | Microseconds | Needs no luck, no assumptions about either modulus alone — just the second key you already have |

**Transparency on the numbers below:** the artifact bundle in this worked example is a self-generated instructional instance — I built it by running real code, not by inventing numbers in prose. The historical justification for *why this misuse class matters in the wild* is the real, published academic study cited in the next section. These are two different things and I'm keeping them labeled as such.

**Environment.** Pure Python 3 standard library, no third-party package — it will run identically on the course's pinned Debian lab image with any Python ≥3.8. I generated this specific transcript on Ubuntu 24.04.5 LTS, Python 3.12.3, so the exact bytes below are what that interpreter actually produced, not a guess.

Step 1 — the attacker's view: two public moduli, one exponent, one ciphertext.

```text
N1 = 4271253803022814464791840297721214734712320438790254874346884497728236819959504756704122382808296844603645371713253865183439377546196734764789664029638721
N2 = 7564787802521901619551624736463206506164628173386607307736593219825675018309717944807364676847936404481578141807355625205378776364262119945329877414853557
e  = 65537
c1 = 2934658151238632671654707116685875481299749613484211929851414985521275428561089365291735115193979905650586828128189109349268199029289443096851314361090068
```

Step 2 — run the detection step, not a factoring tool:

```text
>>> import math
>>> math.gcd(N1, N2)
66472481077408753938800667045499675798318772300877338484644638253263959012421
```

The result is neither `1` (no shared factor) nor equal to `N1`/`N2` (full duplicate key) — it's a genuine proper divisor. Call it $p$.

Step 3 — reconstruct, using the procedure already established in ch08.it02: $q_1 = N_1 / p$, $\varphi(N_1) = (p-1)(q_1-1)$, $d = e^{-1} \bmod \varphi(N_1)$, $m = c_1^{\,d} \bmod N_1$.

```text
q1   = N1 // p
phi1 = (p - 1) * (q1 - 1)
d1   = modinv(e, phi1)          # extended Euclid, ch08.it01
m    = pow(c1, d1, N1)
m.to_bytes(len(b"net device boot key"), "big")
→ b'net device boot key'
```

Nothing above used a fact about $N_2$'s owner, $N_1$'s "difficulty," or any tool more sophisticated than `gcd` and the extended Euclidean algorithm you already have.

### Real-World Anchor — this is not a textbook toy problem

The reason this unit exists in a CTF crypto chapter at all is that this exact mistake happened at internet scale. In 2012, Heninger, Durumeric, Wustrow, and Halderman published a paper that won the Best Paper award at the 21st USENIX Security Symposium, built around scanning the public TLS and SSH keys of the entire internet. [phys](https://phys.org/news/2012-08-minding-ps-qs.html)

Their combined TLS, SSH, and EFF SSL Observatory dataset held 11,170,883 distinct RSA moduli. Checking every pair of those moduli individually — roughly $6\times10^{13}$ pairs at about 15 microseconds each — would have taken about 30 years. [Unverified by me beyond the sources below — figure as reported, not independently re-derived] Instead, they used a quasilinear product-tree/remainder-tree algorithm (due to D.J. Bernstein) that finished the entire all-pairs GCD computation in 5.5 hours on a single core, or 1.3 hours for about $5 parallelized across a 16-core EC2 instance. That's the "pairwise gcd sweep" concept you're learning today, scaled from "check 2 keys by hand" to "check 11 million keys for $5" — the mechanism is identical, only the implementation changes. [Mining Your Ps and Qs: Detection of Widespread Weak Keys in Network Devices +2](https://people.cs.georgetown.edu/~clay/classes/spring2013/papers/Mining_Your_Ps_and_Qs.pdf)

What they found: RSA private keys for about 0.50% of the TLS hosts and 0.03% of the SSH hosts they scanned were exposed because the moduli shared a nontrivial common factor — Heninger herself described the TLS figure to the press in rounder terms, as "about 0.4 percent of all the public keys used for SSL Web site security". The root cause traced back to specific device manufacturers whose products generated predictable primes, including a case where private keys were recovered for 62,807 of 86,301 (73%) scanned hosts from one business-router product line. The shared root cause, confirmed across the literature, is the **new concept for today**: entropy failure in key generation — embedded devices drawing their first random bytes from `/dev/urandom` immediately at first boot, before the system has collected enough entropy, so two unrelated devices draw the same "random" prime. This is exactly the signature you already learned to look for in ch06.it05. [A Survey on Security Metrics +4](https://arxiv.org/pdf/1601.05792)

This was not an isolated finding: Lenstra et al. independently discovered the same shared-factor problem in 2012, a 2013 follow-up by Bernstein et al. found shared-prime keys in Taiwan's national Citizen Digital Certificate database, and Valenta et al. later showed 512-bit RSA keys could be factored outright on EC2 for about $75. [arxiv](https://arxiv.org/pdf/1704.00792)

### Faded Example

You are given a second bundle. Fill in the missing steps.

```text
N1 = 4876546688712454318332951128729384430837155290698258405826978404807387266213209136303747786384326159239482930510316171035842870174852613810232712002490621
N2 = 7879817126223971462748252353853702080713467196575971358797344022289000275265836748936648560471526368276673199601270018168839580277990590668441588560176251
e  = 65537
c1 = 786533174924338661686037580727719762266264095222317742894379243229142775785092533788877235290847571694058688734494059730236751033027991665677339571445066

Step 1 (given): gcd(N1, N2) = 74248238611291214768463262583581251872492976443798046994703077167411704987053
```

Fill in: (a) is this gcd a valid nontrivial shared prime — what's the check? (b) $q_1$, (c) $\varphi(N_1)$, (d) $d_1$, (e) the recovered message.

> [!check]- Answer & Why  
> (a) Yes — $1 < g < \min(N_1,N_2)$, so it's neither "no common factor" nor "full key duplicate." Call it $p = 74248238611291214768463262583581251872492976443798046994703077167411704987053$.
>
> (b) $q_1 = N_1 / p = 65678954543857140562660082785548022599054933690458849542536581949218724506257$ — this division must come out exact (zero remainder); if it doesn't, you mis-copied a digit or `g` isn't actually a factor of `N1`.
>
> (c) $\varphi(N_1) = (p-1)(q_1-1) = 4876546688712454318332951128729384430837155290698258405826978404807387266213069209110592638028995035894113801235844623125708613278315374151116081572997312$
>
> (d) $d_1 = e^{-1} \bmod \varphi(N_1) = 2522318379754562712404449049569993643842682607444490340429420235380942270016793872933318114102062555910991800575135588060412752687921854112555242582990721$ — computed with the same extended-Euclid routine from ch08.it01, just with bigger numbers.
>
> (e) $m = c_1^{\,d_1} \bmod N_1 \rightarrow$ `b'ctf_recoverable'`. **Why this order of operations and not another:** you never needed $q_2$, $N_2$'s exponent, or anything about device 2 beyond the one gcd call — the second key's *only* job was to donate a common factor.

### Boundary Conditions & Failure Modes

| Condition | What it means | What to do |
| --- | --- | --- |
| $\gcd(N_1,N_2) = 1$ | No shared factor — the overwhelmingly common case for correctly generated keys | Re-triage: this bundle is not in the shared-prime misuse class. Check the primitive/misuse table for other candidates (timebox, don't linger) |
| $\gcd(N_1,N_2) = N_1$ (or $N_2$) | The smaller modulus divides the larger — in practice this almost always means $N_1 = N_2$: a *fully* duplicated modulus, not a single shared prime | Different bug, same family: either key's known $d$ (if any) decrypts traffic under the other; you don't even need to factor |
| You have $n > 2$ keys | A single gcd call only tells you about one pair | You must sweep **every** pair — $\binom{n}{2}$ of them. Stopping after the first non-matching pair is the single most common novice error in this unit |
| $e$ differs between the two keys | Doesn't matter | $\gcd(N_1,N_2)$ depends only on the moduli, never on either key's exponent — don't let mismatched `e` talk you out of checking |
| $n$ is in the hundreds or more | Pairwise sweep is $O(n^2)$ and stops being a 2-minute job | Beyond this chapter's scope — this is exactly where the industrial batch-GCD approach cited above takes over; for a CTF-sized bundle (single digits to low tens of keys) pairwise is still the right, cheap tool |

**Stop-and-re-triage rule:** for a bundle of $\le 10$ keys, the full pairwise sweep should take well under 2 minutes of compute and under 10 minutes of analyst time including setup. If every pair returns `gcd == 1`, stop — don't keep re-running it hoping for a different answer. Re-triage against the other RSA misuse classes this course covers (established: "Re-triage trigger and timebox").

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem
>
> 
>
```text
N_A = 9980136059892026621889912932098365334484996845584018855510328267350615428001321715112316661169665132937598964689541139330224534677740200028096402265597011
N_B = 7051909027192065227757580282509908676073157998597914888080051297225148861306527882178655926574342633668759659966260320841495380683445519870855797013681593
e   = 65537
c_A = 7416558657786666595947666165464686885259695105154163250524381854249275518233237390401126618123993564923124228014291870668893033460785209639585233269764213
```
>
> Recover the plaintext from `c_A`.
>
> > [!check]- Answer & Why  
> > $\gcd(N_A, N_B) = 92861948735010287900904917958383291555865423681537938504795312684880482249593$, a valid nontrivial factor. Carrying it through the ch08.it02 procedure (derive $q_A$, $\varphi$, $d_A$) recovers `b'gcd_is_the_tell'`. The entire exercise is the same five lines as the worked example — the only thing that changes between problems in this unit is the numbers.

> [!question] Novel transfer case  
> You're handed **three** public moduli from a device fleet, plus one ciphertext under the third key:
>
> 
>
```text
N1 = 7419049622580108877190493472659676538437877585856830933413347150182484377853543102852042272498448147371367997161985796669740403842140172005265504763707757
N2 = 5971130639490193526183899908935115439302933927108012618787033474616465522802062636899386339745406869833571808932857142746782058660848987927352511525967867
N3 = 6482112309557972211682927255969620132360480178950253168529740982411577676772842449736324558973560719971000909767785004634353608843271785261070043034005311
e  = 65537
c3 = 3726431200656857418127749962866188011780580175173725574606127090829232910506781727018638516088939367832725068434209789818230431191789434635682646262019312
```
>
> You check $\gcd(N_1,N_2)$ first, since those are the two files listed together in the bundle, and get `1`. Do you conclude this fleet is clean? What's the full procedure?
>
> > [!check]- Answer & Why  
> > No. One clean pair proves nothing about the other two pairs. The full "pairwise gcd sweep" (today's new concept, and the reason it's named *sweep* and not *check*) means all $\binom{3}{2}=3$ comparisons: $\gcd(N_1,N_2)=1$, $\gcd(N_2,N_3)=1$, and $\gcd(N_1,N_3) = 64319082908756222212423826219043134789139223446538173833988230690889275902301 \ne 1$. $N_1$ and $N_3$ share a prime — $N_2$ was a decoy that happened to sit between them in the file listing. Reconstructing from $N_3$'s factor and decrypting `c3` recovers `b'check_every_pair'`. **Transfer lesson:** the trigger artifact is "≥2 keys in the bundle," but the procedure is "check *every* pair," not "check the first pair and stop" — adjacency in a file listing carries zero cryptographic meaning.

### Retention Anchors

- **Decision trigger:** the moment a bundle contains two or more RSA public moduli — regardless of matching `e`, matching bit length, or apparent unrelatedness — run the pairwise gcd sweep *before* any single-key factoring attempt. It's strictly cheaper and answers a question factoring a single key can never answer.
- **Invariant:** $\gcd(N_i, N_j)$ depends only on the two moduli, never on either exponent. A result of `1` means no shared factor; a result equal to the smaller modulus means full key duplication, a different bug in the same family.
- **Spiral connection #1 (ch08.it01):** the Euclidean algorithm you hand-cranked on 4-digit numbers is the *exact same algorithm*, unmodified, that finds a shared prime in a 512-bit modulus in microseconds — this is the payoff of learning it as an operation first, a named theorem second.
- **Spiral connection #2 (ch06.it05):** the root cause behind *why* two independently generated moduli would ever share a prime is the weak-randomness signature you already learned to recognize — predictable PRNG state at device first-boot. Shared-prime RSA keys are what that signature looks like once it reaches a cryptographic primitive.
- **Common error trap:** checking only one pair when handed $n>2$ keys. The sweep is $\binom{n}{2}$ comparisons, not $n-1$.
- **Common error trap:** forgetting the false-positive check — confirm $1 < g < \min(N_i,N_j)$ before declaring the misuse class confirmed, the same discipline you already use elsewhere in this course.
- **Next unit (ch08.it05):** Small Exponent, No Wraparound in RSA Parameter Misuse — a different detection artifact (small `e`, a message short relative to the modulus) and a different recovery path. Don't reach for today's gcd sweep there; the trigger artifact is different and today's procedure won't fire on it.
