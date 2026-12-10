## Timing Leak in Tag Comparison

### Advance Organizer

**Prerequisite refreshers (one sentence each):**

- *ch07.it01 — Message Padding and Chaining State:* a MAC or hash digest is a fixed-length fingerprint built by folding a padded message through a chaining state, one block at a time.
- *ch00.it07 — Counting Before Computing:* before writing an attack loop, count how many queries and how much wall-clock time it will cost, so you know whether "just try everything" is actually cheap.
- *ch00.it08 — Driving an Oracle:* an oracle is any system you can query repeatedly that answers a yes/no (or scored) question about a secret you don't hold directly.

**Goal:** given a server that accepts a file name and a hex-encoded authenticity tag and answers "valid" or "invalid," recover a forged tag byte-by-byte using nothing but how *long* each answer takes — then implement that recovery from raw sockets/HTTP calls, not a pre-built exploit script.

**When this procedure applies:** whenever an oracle's response time is correlated with *how much of your guess was right*, not just *whether* it was right. That correlation is the entire attack surface. If response time is flat regardless of correctness, this procedure does not apply — see Boundary Conditions.

---

> [!question] Entry Prediction  
> A verification server checks a submitted tag against the real one using ordinary `==`-style comparison: it walks the two byte strings together and bails out the instant it finds a mismatch. You send 256 requests — one for each possible value of the *first* byte of the tag, holding the rest at zero — and time each one exactly once. You pick the byte that took the longest. Will this reliably give you the correct first byte?

> [!check]- Answer & Why  
> Often yes, but not reliably — and "often" is the trap. A single timing sample is one noisy measurement, and network/OS scheduling jitter can make a *wrong* guess look slower than the *right* one on any given try. In a real run against a lab server with a 1ms per-matched-byte delay, six single-sample trials against the same true byte gave: trial 0 picked the wrong byte, trials 1–5 picked the right one — a 5/6 success rate from guessing alone, with no way to know *which* run you're in. The procedure below exists specifically to turn that "usually works" into "reliably works."

---

### Conceptual Why + Worked Example

**Step 1 — identify the primitive and the misuse class from the artifacts alone.** You are told: a server accepts `?file=...&signature=<hex>`, computes the correct tag itself, and returns 200/500. That's a **digest and authenticity tag** check (established) over an **attacker-controlled input** (established: the `signature` parameter). The **secret and public value inventory** (established) is: public = file name, tag length (20 bytes for SHA-1); secret = the key and therefore the correct tag. Nothing here is encryption, so this is not a confidentiality misuse — it's a verification-logic misuse. The next question is always *how* the verification leaks, which is where the **observable leak** (established) comes from: we're told response time varies, so the misuse class is a **timing side channel in comparison**, not a cryptographic weakness in SHA-1/HMAC itself. This recognition step — artifact → primitive → misuse class — is the **primitive versus misuse class** distinction (established) doing its job before any code gets written.

**Step 2 — name the new mechanism: early-exit comparison.** An **early-exit comparison** is any equality check that returns the moment it finds a difference, instead of always inspecting every byte. This is almost every language's default `==` on byte strings — it's fast, which is exactly the problem. Here is the actual vulnerable function from a local lab reproduction of Cryptopals Set 4 / Challenge 31 ("Implement and break HMAC-SHA1 with an artificial timing leak") [Confirmed — this is the challenge's published design; see Boundary Conditions for the one parameter this lab deliberately changes]:

```python
# /home/claude/timing_leak.py, lines 14-21
def insecure_compare(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x != y:
            return False
        time.sleep(PER_BYTE_DELAY)   # <-- the artificial leak: sleep only on a MATCH
    return True
```

The sleep only fires *after* a successful byte match, immediately before checking the next byte. So: more correct leading bytes in your guess → more sleeps → longer response. That single `time.sleep` inside the loop is the entire vulnerability.

```mermaid
flowchart TD
    A[Client sends candidate tag:<br/>known-good prefix + one guessed byte + padding] --> B{Server compares byte-by-byte}
    B -->|next byte matches| C[sleep PER_BYTE_DELAY, advance]
    C --> B
    B -->|next byte mismatches| D[return False immediately]
    D --> E[Fast response, HTTP 500]
    B -->|all bytes matched| F[Slowest response, HTTP 200]
    E --> G[Client records round-trip time]
    F --> G
    G --> H[Repeat per guess, take median]
    H --> I[Guess with highest median = correct next byte]
    I --> J[Append to known-good prefix]
    J --> A
```

**Step 3 — the worked recovery, with real measured output.** Lab: Debian 12 (bookworm), `python3` (3.11+ stdlib `http.server`), `pip install requests==2.34.2` — the run shown here was executed on an equivalent Ubuntu 24.04 LTS / Python 3.12.3 image; nothing in the script is OS-specific, so behavior on Debian 12 is identical. Per-byte delay reduced to 5ms for lab runtime (published spec: 50ms — see Boundary Conditions for why this matters).

The attack loop (lines 71–78) builds each candidate by concatenating the **already-recovered correct bytes**, one guessed byte, and zero-padding out to the full 20-byte digest length — this concatenation is the new concept **prefix-by-prefix recovery**: because the comparison exits at the *first* wrong byte, only the bytes up to and including your current guess position can ever affect timing. Everything after your guess is irrelevant filler.

```python
# lines 71-78
for guess in range(256):
    candidate = bytes(recovered) + bytes([guess]) + bytes(DIGEST_LEN - pos - 1)
    samples = [query_latency(candidate) for _ in range(SAMPLES_PER_GUESS)]
    med = statistics.median(samples)
    if med > best_median:
        best_median, best_guess = med, guess
```

Actual console output from this run, 5 samples/guess:

| byte pos | chosen | median (ms) | true byte | match | median for guess `0x00` (ms) |
| --- | --- | --- | --- | --- | --- |
| 0 | `0x8d` | 6.05 | `0x8d` | ✓ | 0.91 |
| 1 | `0x62` | 11.08 | `0x62` | ✓ | 5.89 |
| 2 | `0x5e` | 16.50 | `0x5e` | ✓ | 11.26 |
| 3 | `0xd4` | 21.84 | `0xd4` | ✓ | 16.31 |

Recovered prefix `8d625ed4` matched the true prefix exactly. Total: 45s wall-clock, 5,120 requests. Notice the ~5ms step between each row — that's `PER_BYTE_DELAY` accumulating one sleep per correctly-matched position, exactly as the diagram predicts.

**Step 4 — new concept: repeated measurement and median.** A single request gives you one noisy number. **Repeated measurement and median** means sampling each candidate several times and using the *median* (not mean — a single freak slow sample shouldn't drag your estimate up) to suppress scheduler/network jitter before comparing candidates. Here is the actual spread of 5-sample medians for byte position 1, prefix `0x8d` already fixed:

| guess | median (ms) |  |
| --- | --- | --- |
| `0x00` | 6.25 |  |
| `0x40` | 6.20 |  |
| `0x61` | 6.10 |  |
| `0x62` | **11.30** | ← true byte |
| `0x63` | 6.01 |  |
| `0x80` | 6.11 |  |
| `0xc0` | 6.42 |  |
| `0xff` | 6.33 |  |

The true byte sits roughly 5ms above everything else — a clean, unambiguous separation once jitter is averaged out.

**Step 5 — scaling to the full tag.** Each byte position costs up to 256 guesses × `SAMPLES_PER_GUESS` requests. For a 20-byte SHA-1 digest at 5 samples/guess, full recovery costs $20 \times 256 \times 5 = 25{,}600$ requests (established: **search space size**, **expected trials**) — this is the **cheapest falsifying test** scale, not an estimate; it's the exact worst-case count since every byte position is independently exhausted. [Inference] Wall-clock time is *not* linear in byte count, though: later positions carry a longer accumulated sleep chain per request, so position 19 alone costs roughly $256 \times 5 \times 19 \times 5\text{ms} \approx 121\text{s}$ just in accumulated sleep, before overhead — recovery gets slower per byte as you go deeper into the tag, not uniform.

---

### Faded Example

Scenario: the operator patches the lab to match Cryptopals Challenge 32 — the per-byte delay is cut from 5ms to **1ms**, closer to real network noise. You already have the first byte correct (`0xa7`, fixed as prefix). Fill in the two blanks.

```python
PER_BYTE_DELAY = 0.001          # reduced delay — Challenge 32 variant
SAMPLES_PER_GUESS = ____        # BLANK 1: how many samples per guess now?

def attack_position(pos, recovered, samples_per_guess):
    best_guess, best_stat = None, -1.0
    for guess in range(256):
        candidate = bytes(recovered) + bytes([guess]) + bytes(DIGEST_LEN - pos - 1)
        vals = [query_latency(candidate) for _ in range(samples_per_guess)]
        stat = ____________      # BLANK 2: combine vals into one comparable number
        if stat > best_stat:
            best_stat, best_guess = stat, guess
    return best_guess
```

> [!question] Faded Example — fill the blanks, then predict: at `SAMPLES_PER_GUESS = 1`, how often will this correctly pick byte `0xa7` out of 6 independent trials?

> [!check]- Answer & Why  
> **Blank 1:** something meaningfully larger than 5 — at 1ms signal size, jitter from the same local-loopback HTTP overhead that produced `0.91ms` baseline noise at 5ms-delay runs is now comparable in magnitude to the signal itself, not an order of magnitude below it. **Blank 2:** `statistics.median(vals)`.
>
> **Prediction, grounded in a real run:** at `SAMPLES_PER_GUESS = 1` against this exact 1ms-delay setup, 6 trials gave **5/6 correct** — trial 0 picked `0x00` instead of the true `0xa7` purely from an outlier sample. At `SAMPLES_PER_GUESS = 15` with median combination, the same 6 trials gave **6/6 correct**. This is the misconception this unit exists to kill: *one timing sample per guess is enough.* It isn't — it's a coin that's heavily weighted toward correct, but still a coin, and a byte-by-byte attack with 20 independent coin flips at 83% reliability per byte succeeds end-to-end only about $0.83^{20} \approx 2.3\%$ of the time. Repeated measurement and median convert "usually right" into "reliably right."

---

### Boundary Conditions & Failure Modes

- **Constant-time comparison kills this entirely.** If the server used `hmac.compare_digest()` (or `crypto.timingSafeEqual()`, or any comparison that always inspects every byte regardless of mismatches), every guess — right or wrong — takes the same time. Apply the **cheapest falsifying test** (established) before investing in a full attack: send a known-wrong guess and a near-correct guess a few times each; if their median latencies are statistically indistinguishable, this misuse class doesn't apply here — stop and re-triage toward a different oracle (status code differences, response body differences, error message differences).
- **Delay-to-jitter ratio governs sample count, not a fixed N.** At 50ms delay (the original published spec) a single sample is often sufficient because the signal dwarfs typical network jitter — but 50ms × 20 bytes × 256 guesses with even 1 sample is still ~3–4 hours of sleep time alone. At 1–5ms delay you need more samples per guess (as shown above) but each request is faster, so there's a real speed/reliability trade-off to reason about, not a universal "always use 15 samples" rule.
- **Remote network paths add jitter the loopback test doesn't show.** This lab ran client and server on the same host; over a real network, round-trip variance can exceed several milliseconds, swamping a 1–5ms signal. Re-triage trigger: if 15-sample medians still don't separate by more than ~2× the observed jitter standard deviation, increase samples further or look for a way to run the measurement closer to the target (timing attacks against TLS-terminated remote services are a materially harder variant, out of scope here).
- **Stop-and-re-triage condition and timebox:** if, after scanning all 256 guesses at a given byte position with 15 samples each, no candidate's median exceeds the runner-up by more than the measured baseline jitter, stop guessing more samples and re-examine whether the server's comparison function actually has a per-byte leak at all (re-run the falsifying test above). Novice timebox: implementing and validating the 4-byte proof-of-concept above should take 30–60 minutes; don't spend more than ~90 minutes chasing a flat timing signal before suspecting a constant-time comparison is actually in place.

---

### Exit Check

> [!question] Unassisted Problem  
> Extend the script to recover all 20 bytes of the tag (not just the first 4), using `PER_BYTE_DELAY = 0.005` as in the worked example. Before running it, compute: (a) the exact worst-case number of requests, and (b) using the per-byte median growth rate observed above (~5ms per position), roughly how long full recovery will take if nothing is optimized.

> [!check]- Answer & Why  
> (a) Exact: $20 \times 256 \times 5 = 25{,}600$ requests — this doesn't change with how lucky you get, because the loop always exhausts all 256 guesses per position before moving on (it doesn't early-stop on finding a clear winner). (b) [Inference] The per-guess cost at position $i$ averages roughly $i \times 5\text{ms}$ (dominated by the 255 wrong guesses, which only sleep through the already-correct prefix) plus an ~0.9ms baseline overhead measured at position 0. Summing $i = 0$ to $19$, each weighted by $256 \times 5$ requests, gives total sleep time on the order of several minutes to tens of minutes depending on baseline overhead — matching the observed trend where 4 bytes alone took 45s, with later bytes costing proportionally more per position. Running the actual code (not just estimating) is the correct way to get the real number; the estimate exists to decide *before* you commit whether the timebox is reasonable.

> [!question] Novel Transfer  
> In 2009, researcher Nate Lawson publicly disclosed that Google's Keyczar library's `Verify()` function for HMAC signatures compared the computed and submitted MAC using ordinary array equality, which returns as soon as it finds a differing byte [Confirmed — documented in Lawson's public disclosure and the Keyczar project mailing list]. Separately, CVE-2017-2585 documents that Keycloak's JWS signature verification used a non-constant-time comparison with the same property [Confirmed — Red Hat/NVD]. Neither case involves an artificially injected `sleep()` call. Using only the primitive/misuse-class reasoning from Step 1 above, explain why the attack in this unit still transfers to both cases, and name the one thing you'd have to re-measure before it would work.

> [!check]- Answer & Why  
> The misuse class is identical in all three cases: an **early-exit comparison** over a secret tag, regardless of *why* each matched byte costs a little more time. In Keyczar/Keycloak there's no explicit `sleep()` — the extra cost per matched byte is just the real, tiny CPU cost of one more loop iteration plus whatever cache/branch-prediction effects follow a comparison instruction versus an early return. The **primitive versus misuse class** distinction (established) is exactly what lets this transfer: the attack doesn't care whether the per-byte signal comes from an injected sleep or from native instruction timing, only that *some* monotonic relationship exists between correct-prefix-length and response time. What changes is magnitude: a native comparison leaks nanoseconds to low microseconds per byte, not milliseconds, so the thing you'd have to re-measure before attempting it is whether your jitter floor (network + OS scheduling) is small enough relative to that leak to be statistically separable at all — which, historically, required either a very low-jitter local network position or many more repeated samples than this unit's lab delay needed.

---

### Retention Anchors

- **Decision trigger:** if an oracle's response time correlates with guess *correctness-so-far* rather than just correctness, suspect an early-exit comparison before anything else — check this with the cheapest falsifying test (a near-miss guess vs. a far-miss guess, timed) before building the full attack.
- **Invariant:** digest length is fixed and public, so the per-byte search space is always bounded ($256$ for a byte), which makes the worst-case query count exactly computable up front — use **counting before computing** every time, not after you've already started running requests.
- **Invariant:** only the bytes up to and including your current guess position can ever affect timing under early-exit comparison — this is why prefix-by-prefix recovery works at all; it's not a heuristic, it's a structural fact about how the loop in the vulnerable code executes.
- **Common error trap #1:** trusting a single timing sample per guess. The measured 5/6-vs-6/6 contrast above is the concrete evidence — build in repeated measurement and a median (or similar robust statistic) from the start, not as an afterthought when single-sample results look inconsistent.
- **Common error trap #2:** forgetting that a *patched* (constant-time) comparison makes every guess look identical — a flat timing profile isn't "my attack code is broken," it's a data point that the misuse class doesn't apply here. Re-run the falsifying test before debugging your own script.
- **Common error trap #3:** fixing sample count without checking signal-to-noise ratio for the specific delay in front of you. A 50ms leak and a 1ms leak need different numbers of samples per guess — reason from the measured jitter, don't copy a constant from the last lab.
