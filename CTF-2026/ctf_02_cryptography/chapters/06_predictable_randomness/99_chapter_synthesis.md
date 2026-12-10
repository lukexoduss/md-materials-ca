## Chapter 6 Synthesis: Predictable Randomness

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    SIG["Weak Randomness Signature<br/>deterministic: seed in, bytes out<br/>strength = min(key bits, seed bits)"]

    SIG --> TELL1["Tell #1: narrow/clock seed"]
    SIG --> TELL2["Tell #2: recognizable non-crypto generator<br/>(constants 624, 397, 0x9908b0df...)"]

    TELL1 --> IT01["it01 Brute Forcing a Time Seed<br/>bound window = max-min+1<br/>output match test"]
    TELL2 --> IT02["it02 Writing MT19937<br/>seed -> state[624] -> twist -> temper"]

    IT02 --> IT03["it03 Untempering and Cloning<br/>needs >=624 RAW outputs<br/>invert temper, rebuild state, re-twist"]
    IT03 -->|"state fully recovered"| PREDICT["Predict all future outputs"]
    IT01 -->|"seed recovered"| PREDICT

    PREDICT --> IT04["it04 Weak Generator as Stream Cipher<br/>keystream = generator bytes<br/>XOR with known plaintext to confirm"]

    IT01 -. "fewer than 624 outputs,<br/>or outputs truncated/reduced" .-> REFALL["Re-triage:<br/>fall back to it01 seed search"]
    IT03 -. "triggers fallback" .-> REFALL

    SIG --> CVE["Field case: CVE-2008-0166<br/>seed reduced to PID, 15 bits"]
    CVE -.->|"illustrates"| IT01

    IT04 --> STOP["Stop/re-triage condition:<br/>generator is os.urandom/getrandom/secrets<br/>-> not this chapter"]
```

---

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if swapped |
| --- | --- | --- | --- |
| **A: Seed brute force (it01)** vs **B: Untempering/cloning (it03)** | Seed space is small/bounded (clock seed, PID, etc.) regardless of how many outputs you have — even one. | You have ≥624 **consecutive raw 32-bit** outputs; seed space is irrelevant because you skip the seed entirely. | Trying to untemper when you only have a handful of outputs wastes the whole timebox; trying to brute-force a seed when the seed space is `2^32` (unbounded) burns ~8 hours for nothing — that's exactly the re-triage signal. |
| **A: Twist (it02)** vs **B: Temper (it02)** | Updating the internal **state array** (all 624 words) — happens once per 624 outputs, uses feedback/recurrence with `0x9908b0df`. | Transforming one **state word into an output** — happens every call, uses shift/mask/XOR with `0x9d2c5680`/`0xefc60000`. | Confusing which step to invert in it03: cloning requires untempering (undo B) per output, then re-running the twist (A) forward from index 624 — not the reverse. |
| **A: Temper (forward, it02)** vs **B: Untemper (inverse, it03)** | Generating output from known state. | Recovering state from known output. | Applying the forward tempering transform twice and calling it "inversion" — it is not self-inverse; it succeeds on ~0.1% of inputs by chance, which looks like progress but isn't. |
| **A: Output match test (it01)** vs **B: Known-plaintext XOR (it04)** | You know the *generator call* the victim used (e.g., `rand() % 100`) and can reproduce it per candidate seed. | You know some *plaintext bytes* and the ciphertext is generator-XOR-plaintext; you recover keystream directly without re-deriving the call. | Using A's reproduction method when the oracle's actual byte-extraction order/offset differs from your guess (it04's "wrong offset at the tail" trap) — silent wrong answer, not a crash. |
| **A: Seed space (it01/it04)** vs **B: Full state space (it03)** | The attack surface is "how many seeds could there be" — always ≤ `2^32`, often far smaller (hours, PIDs). | The attack surface is "how many raw outputs do I need to pin down all 624 words" — a data-sufficiency question, not a search-space question. | Treating 624 outputs as something you still need to "search" — it03 isn't brute force at all, it's direct algebraic recovery; conflating the two makes you think it's exponentially harder than it is. |

---

### Interleaved Practice Set

> [!question] **Q1.** A login-attempt token generator calls `srand(time(NULL))` once at process start, then issues `rand() % 1000` per request. You captured one token 45 seconds after the server's process-start log line, with a further wait of up to 90 seconds of your own latency to account for. How many candidate seeds do you test, and what's the rough false-match risk per hit?  
> [!check]- Answer & Why  
> Window = `max_wait - min_wait + 1`. Here the delay between process start and your observed token ranges roughly 45–135 seconds (45 s elapsed before your request, plus up to 90 s of latency stacking on top), so candidates ≈ `135 - 45 + 1 = 91`. For each candidate seed, reproduce `srand(seed); rand() % 1000` and compare to the captured token (output match test, it01). False-match risk per hit ≈ `candidates / output_range = 91/1000 ≈ 9%` — too high to trust a single hit; you need a second captured token (ideally from a different request) to confirm the same seed reproduces both, per it01's "don't trust a single hit when the range is small" trap. This is pure it01 — no MT19937 constants are visible, so it02/it03 don't apply here at all.

> [!question] **Q2.** You dump 700 consecutive raw 32-bit integers from a service and recognize the constants `397` and `0x9908b0df` in its open-source code. What's your attack, and why would brute-forcing the seed be the wrong move even if the seed were only, say, 24 bits?  
> [!check]- Answer & Why  
> This is MT19937 (it02's signature constants), and you have well over 624 **consecutive raw** outputs, so it03 applies directly: untemper each of the first 624 outputs (invert `>>18`, `<<15`, `<<7`, `<<11` in reverse order), load the recovered words into state, set index to 624, run the twist once, and you can now predict output #701 onward exactly — this is a direct reconstruction, not a search. Brute-forcing a 24-bit seed (~16.7M candidates) would still work in principle, but it's strictly worse: it needs you to also know *how* the generator was seeded (which seeding function, any masking), it costs far more compute than untempering (which is one pass per output, not per candidate), and it gives you nothing extra — state recovery via it03 is the information-maximal move whenever ≥624 raw outputs are available, regardless of seed space size.

> [!question] **Q3.** A file is encrypted by XOR-ing it with bytes from `random.Random(seed).getrandbits(8)` repeatedly, where `seed` is a 16-bit integer (0–65535). You know the file starts with a 20-byte known header. Walk the attack and state your stopping/confidence checkpoints.  
> [!check]- Answer & Why  
> This is it04: the generator's effective key is the seed, so key space = 2^16 = 65,536, small enough to enumerate in the novice timebox. XOR the ciphertext's first 20 bytes with the known header to recover 20 keystream bytes (it04's "known plaintext available → XOR it away" trigger) — this also sidesteps any ambiguity about the generator's *call pattern*, since you're matching raw keystream bytes rather than guessing the oracle's extraction method. Then enumerate all 65,536 seeds, regenerate keystream from each, and match: per it04's built-in correctness check, roughly 256 seeds will survive matching just the first byte, and only ~1 should survive all 20 bytes — if more than one seed survives at 20 bytes, that's a flag to pull in more known plaintext rather than trusting it (echoes it01's "don't trust a single hit" caution, generalized to it04).

> [!question] **Q4.** You've captured only 50 raw 32-bit outputs from a generator you've confirmed is MT19937 via its constants, and you don't know anything about how or when it was seeded. What do you do, and what does this tell you about the relationship between it02/it03 and it01?  
> [!check]- Answer & Why  
> 50 < 624, so untempering/cloning (it03) is explicitly out of reach — its own decision trigger requires "at least 624 consecutive" raw outputs. Per it03's stated fallback, re-triage to the bounded seed-window search of it01: but that search is only viable if you can *also* establish a bounded seed space (a clock, a PID, a small counter) — if the seed source is truly unconstrained (full 2^32), the signature's own stop condition fires ("seed window beyond what your machine can enumerate") and the honest answer is that this isn't solvable within the timebox with the data you have. This illustrates that it02/it03 (algorithm-structure attacks) and it01 (seed-search attacks) are not substitutes for each other — they trade off on *how much data you have* versus *how much you know about the seed*, and a shortfall in one only sometimes gets rescued by the other.

---

### Novel Transfer Challenge

> [!question] A ticket-queue website issues a 10-character alphanumeric "queue token" per visitor session. Looking at the page source and a status endpoint, you determine: the server seeds Python's `random` module once, at process boot, with `int(time.time())`; the boot-time status endpoint says the process has been "up for approximately 2 hours" (rounded, so the true boot time could be anywhere in a ~2-hour window); each token is produced by `base36(random.getrandbits(32))[:10]` — i.e., the raw 32-bit output is base36-encoded and then **truncated** to 10 characters. You've captured 5 tokens from 5 different visitor sessions. Do you reach for untempering, seed brute-forcing, both, or neither — and how do you size whatever search you run within a 60-minute timebox?  
> [!check]- Answer & Why  
> **Untempering is ruled out first, cleanly:** it03's own invariant is that it requires raw, untruncated 32-bit outputs, and here each output is base36-encoded *and* truncated to 10 characters before you see it — that's exactly the "truncated, reduced ... outputs → re-triage" trigger from it03. No amount of cleverness recovers full state from a lossy, non-linear encoding of under 624 samples; this is a hard stop on that path, not a "try harder" situation.
>
> **The seed, however, is bounded**, which is it01's trigger: `int(time.time())` is a clock seed, and "approximately 2 hours, rounded" bounds the window to roughly 7,200 seconds (plausibly a bit more to cover rounding slop — say 7,200–9,000 candidates to be safe, following it01's invariant of putting slack at the *low* end of elapsed time rather than the high end). That's small enough to brute-force well within the signature's novice timebox: for each candidate boot-time seed, seed a Python `random.Random`, regenerate the *same* sequence of `getrandbits(32)` → base36 → truncate-to-10 operations used by the server, and check it against your 5 captured tokens using the **output match test** (it01) — matching the exact same encoding pipeline the oracle used, not just the raw integer, per it04's "extracting keystream/output differently from the oracle" trap generalized to output formatting. Five independent token matches against one candidate seed drives the false-match risk from it01's formula down to essentially zero, satisfying the "don't trust a single hit" guardrail. If the candidate search *had* turned out to require enumerating a true 32-bit space (e.g., if the status endpoint gave no usable bound), the correct move would be to stop and re-triage per the chapter signature's explicit timebox rule — but here the bounded window is exactly what makes it01 viable where it03 is not.
