## Weak Randomness Detection Signature

### Advance Organizer

**Where this fits.** Chapter 6 so far taught you to *break* a weak generator: brute-force a time seed (ch06.it01), clone a Mersenne Twister from its outputs (ch06.it03), and use one as a stream cipher (ch06.it04). This unit teaches the step before those attacks: **recognising from the artifacts that a generator is the weak point**.

**Refresher on the prerequisites.**

- *Untempering and cloning:* if you see 624 consecutive 32-bit outputs of a Mersenne Twister, you can invert the output scrambling and rebuild its whole internal state.
- *Weak generator as stream cipher:* a deterministic generator used as a keystream is only as secret as its seed.
- *Triage card (ch01.it04):* name the primitive, name the misuse, run the cheapest test that could prove you wrong, and set a timebox.

**Two new ideas, budget of two:**

1. **Non-cryptographic generator tell.** Some functions exist to give *statistically scattered* numbers, not *unguessable* ones. Their names and designs give them away.
2. **Seed entropy audit.** Before attacking, ask three questions about any generator: where does the seed come from, how many values could it take, and what output does the attacker get to see?

**Field case:** CVE-2008-0166, the Debian OpenSSL key-generation bug.

---

> [!question] Entry Prediction  
> A program generates a 256-bit key with a deterministic generator. The only thing mixed into the seed is a process ID, and Linux's default maximum process ID is 32,768. Roughly how many *different* keys can this program ever produce: about $2^{256}$, about $2^{128}$, or something much smaller? Commit to an answer.
>
> > [!check]- Answer & Why  
> > Much smaller: at most 32,768 different keys, about $2^{15}$. The generator is deterministic, so the same seed always gives the same key. The number of possible keys can never exceed the number of possible seeds, however long each key is.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete: the field case.** Luciano Bello found that the random number generator in Debian's openssl package was predictable, caused by an incorrect Debian-specific change to the package. The affected range was OpenSSL 0.9.8c-1 up to versions before 0.9.8g-9 on Debian-based operating systems. The broken version was seeded only by process ID. On Linux the default maximum process ID is 32,768, so very few seed values were ever used. Upstream-style packages such as CentOS's did not contain the bug. So the fault was in *how the seed was fed*, not in OpenSSL's design. The advisory was DSA-1571-1, dated May 13, 2008. [[CVE-2008-0166] Predictable random number generator in openssl +5](https://bugs.launchpad.net/ubuntu/+source/openssl/+bug/229964)

**Representational: the three-question audit.**

| Question | What you look for in the artifacts | Debian OpenSSL answer |
| --- | --- | --- |
| **Seed origin:** where does the seed come from? | Source code, library version, build notes | Process ID only |
| **Seed window:** how many values can it take? (Spiral: *Counting Before Computing*, ch00.it07.) | Range of the input; bits = $\log_2$(count) | 32,768 values, so 15 bits |
| **Output exposure:** what does the attacker see that lets them test a guess? | Public keys, fingerprints, nonces, tokens, known plaintext | The public key |

**Abstract invariant.**

$$
\text{guessing cost} \;\approx\; 2^{\min(\text{key bits},\ \text{seed bits})}
$$

You pay the *smaller* of the two. A 256-bit key from a 15-bit seed costs $2^{15}$ guesses. This only helps you if the output is exposed so that you can check each guess.

**Non-cryptographic generator tell (source level).** Grep for these:

| Tells you the generator is *not* built for secrecy | Built for secrecy (re-triage if this is what you find) |
| --- | --- |
| Python `random` module, C `rand()`/`srand()`, `java.util.Random`, PHP `mt_rand`, JavaScript `Math.random` | Python `os.urandom` and `secrets`, `/dev/urandom`, the `getrandom` system call, Node `crypto.randomBytes` |

Any of these is only a *suspect* until the seed audit finishes. A suspect with a wide random seed is attacked by state cloning (ch06.it03). A suspect with a narrow seed is attacked by enumeration, which is what we do next.

---

### First-Principles Mechanism & Misconceptions

**Why determinism caps the key space.** A generator is a function: seed in, bytes out. Same seed, same bytes, every time. A function cannot output more distinct results than it has distinct inputs. The key's length describes how *wide* the output is, not how many outputs the generator can ever give.

**Worked example (complete).** This is a *model* of the CVE's arithmetic. It is not the real OpenSSL key generator, and I did not run that.

*Environment:* Ubuntu 24.04.5 LTS (Debian-derived), Python 3.12.3, standard library only. The code uses no extra packages, so it should reproduce on your pinned Debian lab image. I did not run it there, so treat that as [Unverified]. No licensed tools are needed.

```python
# audit.py — model of a PID-seeded key generator; stdlib only
import random, hashlib, time

def keygen_pid_seeded(pid):
    r = random.Random(pid)                       # seed = pid only
    return r.getrandbits(256).to_bytes(32, "big")

def fp(key):                                     # the "public value" we can observe
    return hashlib.sha256(key).hexdigest()[:16]

victim_pid = 21317                               # pretend we do not know this
victim_fp = fp(keygen_pid_seeded(victim_pid))
print("victim fingerprint:", victim_fp)

t = time.time()
table = {}
for pid in range(1, 32769):                      # the entire seed window
    table.setdefault(fp(keygen_pid_seeded(pid)), pid)
print("seeds tried:", 32768, "distinct keys:", len(table))
print("key length in bits:", 256, "-> bits of entropy at most:", 15)
print("recovered pid:", table[victim_fp])
print("elapsed s: %.2f" % (time.time() - t))
```

Observed output:

```
victim fingerprint: c341476c1f5fb681
seeds tried: 32768 distinct keys: 32768
key length in bits: 256 -> bits of entropy at most: 15
recovered pid: 21317
elapsed s: 0.26
```

**Step-by-step causal rationale.**

1. We walked the *entire* seed window, so no search was needed, only enumeration.
2. Every one of 32,768 seeds gave a different 256-bit key. This confirms the key space equals the seed space.
3. Matching the observable fingerprint recovered the seed, and therefore the key, in 0.26 seconds.

The same fingerprint comparison, run over a precomputed list, is how the weak-key checking tools for this CVE worked. Pregenerated key sets for 1024-bit DSA and 2048-bit RSA (x86) were published. I did not run those tools here. [github](https://github.com/shn3rd/debian-openssl)

**Source-level tell, observed on the same file:**

```
$ grep -nE 'random\.(Random|seed|getrandbits|randint)|os\.urandom|secrets\.' audit.py
5:    r = random.Random(pid)
```

This is the non-cryptographic tell: a `random` module generator, seeded on line 5 by a small number.

> [!question] Misconception: Predict → Refute → Repair  
> **Predict.** "A 256-bit key is stronger than a 128-bit key, so this key is safe." Do you agree?
>
> > [!check]- Answer & Why  
> > **Refute.** The observed run printed 256 bits of key length next to at most 15 bits of entropy, and found 32,768 distinct keys out of $2^{256}$ possible values. **Repair.** Replace "long key means strong key" with "strength is limited by the number of seeds that could have produced the key." Key length only matters if every bit was chosen unpredictably.

**Faded example (you finish it).** A program seeds with the PID *and* the minute it started, within a known one-day window (1,440 minutes).

> [!question] Step 1 of 2  
> How many seeds are there, and about how many bits is that?
>
> > [!check]- Answer & Why  
> > Independent choices multiply: $32768 \times 1440 = 47{,}185{,}920$ seeds. Since $\log_2(47{,}185{,}920) \approx 25.5$, that is about 25.5 bits. A 15-bit seed was joined by a roughly 10.5-bit one, and the bits add because the counts multiply.

> [!question] Step 2 of 2  
> Using the observed rate above (32,768 seeds in 0.26 s, about 126,000 per second), estimate the time to enumerate all of them in Python on one core.
>
> > [!check]- Answer & Why  
> > $47{,}185{,}920 / 126{,}000 \approx 374$ s, about 6 minutes. This is an extrapolation from one run, so treat it as a rough figure. It shows that even 25 bits fits comfortably inside a timebox.

---

### Contrasting Cases

```mermaid
flowchart TD
    A[Artifact: crypto challenge with generated secret] --> B{Generator named in source or docs?}
    B -- "OS secure source: os.urandom, /dev/urandom, getrandom" --> X[Re-triage: not this attack class]
    B -- "rand, random, Random, mt_rand, Math.random" --> C{Seed origin?}
    B -- "Unknown" --> D[Cheapest test: look for duplicate outputs or repeated keys]
    C -- "Small or guessable: pid, time, counter" --> E[Seed window size, then enumerate against a public value]
    C -- "Wide and unknown seed" --> F{Outputs exposed?}
    F -- "624 consecutive 32-bit outputs" --> G[State cloning, ch06.it03]
    F -- "No" --> X
```

| Case | Primitive / misuse | Seed audit | Generator tell | Winning move |
| --- | --- | --- | --- | --- |
| **A. Debian OpenSSL (CVE-2008-0166)** | Key generation / starved seed | Seed is a PID, 15 bits | Debian-patched seeding | Enumerate the window, match the public key |
| **B. Time-seeded generator (ch06.it01)** | Generator / bounded time window | Seed is a timestamp inside a known range | `random`-family seeded from clock | Enumerate the time window |
| **C. Wide-seeded Mersenne Twister, outputs exposed** | Generator / exposed outputs | **Passes**: seed is not guessable | **Fails**: still non-cryptographic | Clone state from outputs |
| **Non-example: `os.urandom` keystream** | Keyed stream / sound source | No seed to guess | Secure source | None. Re-triage |

**Key lesson from the table:** the two new tells are independent. Case C passes the seed audit and still falls to cloning, because the generator's *design* leaks its state. The non-example passes both and gets no attack.

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> State the three questions of a seed entropy audit and the formula for guessing cost.
>
> > [!check]- Answer & Why  
> > Seed origin, seed window size, output exposure. Guessing cost is about $2^{\min(\text{key bits},\ \text{seed bits})}$. A deterministic generator cannot produce more distinct outputs than it has seeds, and exposure is what lets you test guesses.

> [!question] Discrimination  
> You find `key = secrets.token_bytes(32)` in a challenge's source. Do you start enumerating seeds?
>
> > [!check]- Answer & Why  
> > No. `secrets` draws from the operating system's secure source, so there is no small seed to enumerate. This is the re-triage trigger: go back to the triage card and look at another primitive or misuse class.

> [!question] Novel transfer  
> A challenge's server seeds `random.Random` with `int(time.time()) % 100000` and prints a token. Which case is it, and how many guesses at most?
>
> > [!check]- Answer & Why  
> > It is a bounded seed window, like case B. The seed takes at most 100,000 values, so the cost is at most 100,000 guesses, about 17 bits ($\log_2 100000 \approx 16.6$). Match each candidate seed's output to the printed token.

> [!question] Spiral link (ch06.it01)  
> How is the Debian case the same shape as brute-forcing a time seed, and what is the one difference?
>
> > [!check]- Answer & Why  
> > Both are a bounded seed window plus an exposed output you can compare against. The difference is only what bounds the window: a timestamp range for ch06.it01, a process-ID range here.

---

### Retention Anchors

- **Primitive:** deterministic generator, seed in and bytes out.
- **Causal edge:** key space ≤ seed space, so strength is $\min(\text{key bits},\ \text{seed bits})$.
- **Two independent tells:** non-cryptographic generator (design leaks) and narrow seed (window is small).
- **Field case:** CVE-2008-0166, a seed reduced to a process ID, 15 bits behind long keys.
- **Refuted misconception:** "a long key is a strong key." Killed by 32,768 distinct keys from a 256-bit generator.
- **Timebox (novice):** 60 minutes total, about 10 reading the source and grepping, 20 sizing the seed window, 20 enumerating and matching, 10 slack.
- **Stop and re-triage if:** the generator is the operating system's secure source (`os.urandom`, `/dev/urandom`, `getrandom`, `secrets`), the seed window is beyond what your machine can enumerate inside the timebox, or 60 minutes have passed.
