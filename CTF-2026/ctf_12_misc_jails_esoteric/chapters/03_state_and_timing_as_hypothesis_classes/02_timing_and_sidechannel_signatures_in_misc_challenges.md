## Timing and Side-Channel Signatures in Misc Challenges

### Advance Organizer

**Goal:** when a misc challenge gives you a prompt that isn't obviously crypto, obviously a jail, or obviously an encoding puzzle, you need a way to generate a short list of candidate mechanisms and pick the cheapest test that tells them apart — landing on *this is a timing side-channel* in no more than two wrong guesses.

**One-sentence prerequisite refresher:** in ch03.01 you learned that some category-less challenges hide their real mechanism in *state* — a save file, a session, a counter that survives reconnects — and that you find this by replaying the same input twice and watching for a different answer the second time.

**When this unit's procedure applies:** the challenge is interactive (you send input, it sends a reply), replaying the same input gives the *same* answer (so it isn't state-dependent, ruling out ch03.01's mechanism), and nothing about the output content changes based on your guess — except, maybe, *how long it took to arrive*. That last clause is the whole unit.

> [!question] Entry Prediction  
> You connect to a misc service that asks for a password, one character at a time. Every wrong guess returns the identical string `Incorrect.` You send guess `a`, time it, get 0.81s. You send guess `b`, time it, get 0.92s. Naive plan: whichever guess is slower is correct, so pick `b` and move on character by character. Where does this plan fail first, and why?
>
> > [!check]- Answer & Why  
> > It fails because one measurement per candidate cannot distinguish a *real* 0.11s signal from ordinary network jitter — queueing delay, a slow DNS lookup, a garbage-collection pause on the server. A single pair of timings is a coin flip dressed up as data. The plan needs **repeated trials per candidate**, not a single shot, before you trust which one "won." You'll also need a **baseline** — a guess you already know is wrong, timed the same way — so you know what "no signal" looks like before you go hunting for "signal."

---

### Conceptual Why + Worked Example

**Why timing works at all:** most code takes a different *amount of work* depending on its input, even when it reports the same *result*. A loop that exits early on a mismatch does less work than one that runs to completion. A `sleep()` call keyed to a secret value burns wall-clock time proportional to that value. Either way, the program leaks information through a channel nobody asked it to expose: **response latency as evidence**. The skill isn't spotting that timing *can* vary — it's recognizing the recognizable shape of that variation in a live misc challenge, which is what "timing side-channel signature" means here: an interactive prompt, identical surface-level responses, and latency that moves in step with how close your guess is.

**Worked example — DamCTF 2020, `misc/side-channel`.** The challenge ships its own source, so the correct first move is **artifact-first triage**: read the code before guessing blind, the same discipline CTF08 teaches for a stripped binary (`strings`/`objdump` before you touch a debugger). The official description promises the flag is reachable without exhausting the keyspace and explicitly tells solvers the task does not require brute forcing and can be solved with a single connection — a strong hint that the *obvious* hypothesis (just brute-force the password) is a planted dead end. [ctftime](https://ctftime.org/writeup/24133)

**Dead end named:** your first instinct on seeing "password checker" might be *this is CTF01's territory — brute-force an 8-hex-digit key, ~4.3 billion combinations*. The source code kills that hypothesis directly: the password is generated from 32 random bits formatted as an eight-digit hexadecimal string, which really is too large to brute-force character-blind in a CTF timebox — but the *checking* function does something revealing. When a guessed character doesn't match, the server sleeps for a duration controlled by that character's position in the hex alphabet (0 through 15), before responding. That one line converts an intractable brute force into a 16-way timing lookup per character — 8 characters × 16 buckets, not 16⁸ combinations. The misconception corrected: *brute-force cost* and *information-per-query* are different axes; a huge keyspace with a rich side channel can be cheaper than a tiny keyspace with none. [ctftime](https://ctftime.org/writeup/24133)[ctftime](https://ctftime.org/writeup/24133)

**Baseline, then signal.** The mapping is linear and known from the source: a reply that arrives after roughly 0.3 seconds times the hex digit's position in "0123456789abcdef" identifies that digit — wrong guesses for `'0'` cost nothing, wrong guesses for `'f'` cost ~4.5s. A real solve script sends one guess per request, times the reply with a wall-clock timer around the send/receive pair, and converts elapsed time back into a digit with that same linear formula (dividing the measured time by 0.3 and indexing into the hex alphabet), repeating until the whole password is reconstructed, then submitting it on a second pass to collect the flag. [ctftime](https://ctftime.org/writeup/24133)[ctftime](https://ctftime.org/writeup/24133)

```mermaid
flowchart TD
    A[Category-less challenge: identical replies, interactive] --> B{Source available?}
    B -->|Yes| C[Artifact-first triage: read the compare/guess function]
    B -->|No| D[Blind probe: fix all but one input, vary it]
    C --> E[Hypothesis: timing side-channel signature]
    D --> E
    E --> F[Baseline trial: guess known to be maximally wrong]
    F --> G[Candidate trial, repeated N times]
    G --> H[Take median/typical latency per candidate]
    H --> I{Separation clears jitter floor?}
    I -->|No| J[Raise trial count N, or re-triage hypothesis]
    I -->|Yes| K[Accept character/bucket, extend known prefix]
    K --> G
    J --> G
```

Why this worked cheaply: the signal-to-noise ratio was enormous (0.3s steps against a local-network RTT of a few milliseconds), so even a single trial per character was decisive — that's *why* the official description could promise a one-connection solve. That generosity is the exception, not the rule, which is exactly what the faded example below corrects.

---

### Faded Example

**Scenario:** Google CTF 2020 Quals, `avr` — a login prompt on an embedded (AVR microcontroller) target reachable over the network, unrelated to any cryptographic primitive. No source is handed to you this time, only a banner and an `agent` login prompt. The service prints an `Uptime: <N>us` line before and after each login attempt. Fill in the missing steps.

**Step 1 (given):** Recognize the mechanism dimension. The responses for right/wrong password characters are visually identical (`Wrong user/password` either way), there's no save-state behavior on replay, so state dependence is ruled out — this is a **timing channel** hypothesis, same signature family as the DamCTF case, in a completely non-cryptographic, embedded-firmware context.

**Step 2 (given):** Use the `Uptime` lines themselves as the clock — subtracting the uptime reported before the attempt from the uptime reported after gives elapsed server-side microseconds, which is more precise than timing the TCP round-trip from your own machine. This is **response-latency as evidence** in its purest form: the service hands you the stopwatch.

> [!question] Step 3 — your turn: a solver measured the next-character candidate `'x'` five separate times over five fresh connections and got elapsed times of [412, 1890, 430, 445, 460] microseconds, while the median across *all* 70-ish printable-character candidates that round was 440. Is `'x'` the correct next character? What do you do with the 1890 outlier, and why repeat the trial five times at all instead of once?
>
> > [!check]- Answer & Why  
> > Take the **maximum** of the five trials for `'x'` (1890), not the mean and not the first sample — real solves of this exact challenge did precisely that, taking the maximum observed timing across five repeated trials per candidate character, then comparing each candidate's maximum against the median of all candidates to pick whichever one stood out above the pack. The outlier *is* the signal, not noise to be averaged away — a correct character triggers an extra branch of work on the server, and that extra cost shows up as a spike that jitter alone rarely produces five-for-five misses on. This is **repeated-trial averaging (informal)**: you're not computing a mean to smooth things out, you're taking enough samples that the *largest* one is very unlikely to be jitter alone, then checking whether that peak clears the rest of the field. One trial could have been the unlucky 412 or the lucky 1890 — you'd have no way to tell which.
> >
> > The practical reason for exactly five (not fifty): the real solve script ran the five trials per candidate in parallel across twenty worker processes against the full letter/digit/punctuation character set to keep wall-clock cost down — five was enough separation above the median to be reliable, and going higher would have cost solve-time for no real gain in confidence. Matching trial count to the actual noise floor you observe, rather than guessing a round number, is the judgment call. [ctftime](https://ctftime.org/writeup/23116)[ctftime](https://ctftime.org/writeup/23116)

---

### Boundary Conditions & Failure Modes

**When the signal is too small to trust at all:** an older misc writeup on a different timing-password challenge (`GoodTime`, misc 150) describes needing the response to be roughly 0.2 seconds slower than the previous best before treating it as a real hit, and still falling back to manual guessing once the string got long and queries slowed to ten seconds each. That's the honest failure mode: **as your known prefix grows, round-trip cost grows too, and the per-character signal doesn't automatically stay distinguishable from accumulated jitter.** Stop-and-re-triage condition: if three consecutive candidates all land within your established jitter floor of each other (no clear maximum), don't keep sampling the same way — widen the baseline measurement, increase trials per candidate, or reconsider whether timing is really the active dimension at all. [ctftime](https://ctftime.org/writeup/4921)

**When timing isn't the mechanism:** if a *known-good baseline* guess (one you're certain is wrong) comes back with wildly inconsistent latency run to run — swinging by hundreds of milliseconds with no structure — you're likely looking at ordinary jitter with no underlying signal, and the real mechanism is something else entirely (an encoding layer, a semantic transform) that you haven't found yet. Don't force a timing story onto noisy data; that's a second dead end you want to recognize fast, not grind through.

**Realistic timebox for a novice:** budget about 10–15 minutes to collect a handful of single-shot baseline-vs-candidate timings by hand. If a difference bigger than roughly 3–5× your observed baseline jitter doesn't show up in that window, switch immediately to a small repeated-trial script (5–10 trials per candidate) rather than continuing to eyeball raw numbers — manual timing comparison does not scale past a couple of characters.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> A misc service (no source given) asks for a 6-digit numeric PIN, one digit at a time, and always replies `Access denied.` on a wrong digit. Replaying the exact same PIN attempt twice gives the same `Access denied.` both times (not a state puzzle). You time ten attempts with digit `3` in position one and get elapsed times clustered tightly around 50ms, then ten attempts with digit `7` in position one clustered tightly around 310ms, with no overlap between the two clusters. What do you conclude, and what's the very next experiment you'd run?
>
> > [!check]- Answer & Why  
> > Conclude `7` is very likely the correct first digit — a 260ms gap with zero overlap across ten trials each is far beyond ordinary jitter, the same clean-separation pattern as the DamCTF hex example. The next experiment: lock in `7` as the known prefix, then repeat the exact same ten-trials-per-candidate sweep over digits 0–9 for position two, watching for a new cluster to separate from the rest the same way. Keep re-measuring your baseline (a digit you know is wrong) at each position, since absolute latency may drift as the prefix lengthens — don't assume position one's 50ms floor still holds at position four.

> [!question] Transfer Case  
> A different retired service, Hack.lu CTF 2013's "Pay TV," doesn't make you measure wall-clock RTT at all: the server's JSON response includes two floating-point fields reporting how long the password check itself took to compute, alongside the success boolean. Does the procedure in this unit still apply, and what changes?  
> [thehackerblog](https://thehackerblog.com/pay-tv-writeup-hack-lu-ctf-2013)
>
> > [!check]- Answer & Why  
> > It still applies — **response-latency as evidence** doesn't require *you* to be the one holding the stopwatch. Here the service hands you the measurement directly as data, which actually removes your biggest noise source (network jitter) entirely, since you're reading server-reported compute time rather than inferring it from round-trip time. The hypothesis generation and repeated-trial discipline are identical; what changes is that your "trial" becomes trivially cheap and clean, so the winning character for each position is simply whichever candidate produced the largest reported compute-time value with far less need for repetition than the AVR case. The lesson: the *channel* (timing) is the hypothesis class; *how* the timing reaches you (RTT you measure vs. a field the server prints) is an implementation detail you check for before designing your experiment. [thehackerblog](https://thehackerblog.com/pay-tv-writeup-hack-lu-ctf-2013)

---

### Retention Anchors

- **Trigger:** interactive prompt, byte-identical replies across different wrong guesses, replay gives the same answer both times (rules out state) → add "timing side-channel" to your hypothesis set before anything else.
- **Invariant:** one measurement is an anecdote; a cluster of repeated trials compared against a known-wrong baseline is evidence. Never accept a single slow response as confirmation.
- **Invariant:** timing channels are not crypto-exclusive — DamCTF's was a plain misc password prompt, Google CTF's `avr` was embedded-firmware login code, neither touched a cipher.
- **Error trap:** treating keyspace size as the only cost metric. A channel that tells you one character at a time turns an intractable brute force into a cheap linear sweep — check for a side channel before you estimate brute-force time.
- **Error trap:** forgetting to re-baseline as your known prefix grows; absolute latency can drift even when the per-character signal stays real.
- **Stop-and-re-triage signal:** candidates cluster within your jitter floor with no clear outlier after a reasonable trial count — that's your cue to widen the experiment or abandon the timing hypothesis, not to keep squinting at the same numbers.
