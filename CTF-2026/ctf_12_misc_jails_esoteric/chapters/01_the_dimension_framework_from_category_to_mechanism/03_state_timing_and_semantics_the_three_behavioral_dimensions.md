## State, Timing, and Semantics: The Three Behavioral Dimensions

### Advance Organizer

ch01.it02 gave you two questions for a *static* artifact someone hands you once: what shape is this data (**representation**), and what wrapper is sitting on top of it (**encoding**)? Those questions assume the artifact sits still while you study it.

A lot of misc challenges don't sit still. They're a `nc host port` prompt that talks back. For those, decoding the bytes correctly buys you nothing if you're asking a static-artifact question of a moving target. This unit gives you three more questions — one per behavioral dimension — so that when you connect to an unfamiliar service, you can tell within a few exchanges which kind of moving target it is: one whose answers depend on what you already did (**state dependence**), one whose answers depend on how long something took rather than what it said (**timing channel**), or one that's a fixed black-box rule you have to learn from input/output pairs (**semantic transform**).

Next unit (ch01.it04) teaches you to turn a cold, unlabeled artifact into a ranked list of hypotheses across *all five* dimensions (the two static ones plus these three) and pick the cheapest experiment to kill the wrong ones. This unit only has to get you reliably naming which of these three you're looking at, once you're already live against a service.

> [!question] Entry Prediction  
> You connect to a `nc` service. It instantly prints a short puzzle, you reply, and it either says "correct" and disconnects, or says "wrong" and disconnects — every single time, no matter how many times you reconnect with the exact same bytes. Before reading further: does this description rule out any of the three dimensions above? Which one(s), and why?
>
> [!check]- Answer & Why  
> It rules out **state dependence**. State dependence requires that the *same input produce a different output* depending on what happened earlier in the session or across sessions. Here, identical input always produces identical output regardless of reconnects — nothing is accumulating. It does **not** rule out timing (you weren't told whether "correct"/"wrong" arrive at different delays) or semantic transform (you weren't told whether the rule mapping input to "correct"/"wrong" is visible or has to be learned). The description is actually compatible with either of those two, or with neither — you'd need to look at a stopwatch and at a few input/output pairs to know more.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Here are three real, retired CTF services, each probed the same simple way — connect, send something, watch what comes back. All three were pulled directly from their teams' public post-CTF archives and run unmodified.

*redpwnCTF 2021, "the-substitution-game"* (`chall.py`, repo `redpwn/redpwnctf-2021-challenges` @ `63a4b42`) — sending a **wrong** rule at level 1:

```
$ python3 chall.py
See next level? (y/n) y
--------------------------------------------------------------------------------
Here is this level's intended behavior:
Initial string: 0000000000initial00000000000
Target string: 0000000000target00000000000
[... 9 more example pairs ...]
--------------------------------------------------------------------------------
Enter substitution of form "find => replace", 5 max: zzzz => yyyy
Add another? (y/n) n
--------------------------------------------------------------------------------
Testing substitutions...
Failed on string: 00initial0000000000000000000.
Expected: 00target0000000000000000000.
Computed: 00initial0000000000000000000.
```

The process exits. Now the **correct** rule for that same level (`initial => target`):

```
Enter substitution of form "find => replace", 5 max: initial => target
Add another? (y/n) n
--------------------------------------------------------------------------------
Testing substitutions...
Level passed!
See next level? (y/n)
```

Identical connection logic, identical server code, one byte of input different — and the second time, a prompt appears (`See next level?`) that the first run never reached at all. That prompt's existence is conditioned on history.

*DownUnderCTF 2021, "GammaSafe"* (`server.py`, repo `DownUnderCTF/Challenges_2021_Public` @ `e29fbc5`, run with CPython 3.13.18, `pexpect` 4.9.0 — the original ships in an nsjail container we didn't rebuild here; the server logic itself is plain Python and behaves identically outside it) — four guesses, same shape, only the leading bytes vary:

```
guess[0..]=0000000000  elapsed=0.051s
guess[0..]=2600000000  elapsed=1.251s   (0x26 = SECRET[0])
guess[0..]=26c6000000  elapsed=2.451s   (0x26,0xc6 = SECRET[0:2])
guess[0..]=26c6020000  elapsed=3.652s   (0x26,0xc6,0x02 = SECRET[0:3])
```

Every reply is the literal string `Incorrect handshake. This attempt has been logged.` — content never changes. What changes is the clock: roughly +1.2 s per correct leading byte. Sending the whole secret (`26c602f2`) instead gets:

```
Authenticated. Recorded satelite data decodes to the following:
DUCTF{>[current year]\n>t1m1ng 4774ck5}
```

*UIUCTF 2021, "Industrial Pwnvolution"* (`server.py`, repo `sigpwny/UIUCTF-2021-public` @ `e792cf4`) — three **independent** rounds, fresh random buffer each time:

```
CHALLENGE LINE: "{,1}<Yx]s>(pN\98.){C#K}(~Xq$3:)|f4Yw2`cfh-iXwYisH'(bDXCho)(R#,#Or){hm[1}{cAUiwG^}"
OUR REPLY:      "{AA}<Yx]s>(~Xq$3:){AAA}(~Xq$3:)|f4Yw2`cfh-iXwYisH'(R#,#Or)(R#,#Or){AAAA}{AAAAAAA}"
SERVER SAID: Good Job keep going
```

```
CHALLENGE LINE: 'Nrp;"QNpKD#L+a(p9Q.)J$71x~]"!!R...{fpUq}(jm*9).!/rT/...(jm*9).../'
OUR REPLY:      'Nrp;"QNpKD#L+a(jm*9)J$71x~]"!!R...{AAAA}(jm*9).../'
SERVER SAID: Good Job keep going
```

```
CHALLENGE LINE: "{X%`rW,|}{sex\ES}(KI[Ga)?p6L6Qmp:x&TvX;IZHTu1<4mv:m/D><0pk>rgUeyY'3mTmL4JT3IK5:u(ox59g)(MCQ)($av)"
OUR REPLY:      "{AAAAAAA}{AAAAAA}(ox59g)?p6L6Qmp:x&TvX;IZHTu1<4mv:m/D><0pk>rgUeyY'3mTmL4JT3IK5:u(ox59g)($av)($av)"
SERVER SAID: Good Job keep going
```

Same rule applied to three completely unrelated buffers, zero shared history, zero timing dependence, always "Good Job." The rule itself is fixed — it was never going to change round to round — and it's exactly the one spelled out in the server's own opening banner (shown below).

**Representational.**

| Dimension | Does same input → same output hold across turns? | Does elapsed time carry information? | Is there a fixed input→output rule to learn? |
| --- | --- | --- | --- |
| State dependence (the-substitution-game) | **No** — depends on prior level passes | No (delay is incidental) | No single rule — behavior literally branches |
| Timing channel (GammaSafe) | **Yes** (content is always the same rejection string) | **Yes** — ~1.2 s × matched-prefix-length | No — nothing to learn from content |
| Semantic transform (Pwnvolution) | **Yes** (rule never changes) | No | **Yes** — canary unchanged / change differs / set copies src→dest |

**Abstract invariant.** For a live service, ask, in this order:

1. Does identical input ever produce a different *observable outcome* (not just different random content, but different success/failure or different stage reached) depending on what happened earlier in this session or a prior one? → **state dependence**.
2. If no: does the *information you need* arrive encoded in delay rather than in bytes — i.e., would a byte-for-byte-identical transcript with the clock stripped out tell you nothing? → **timing channel**.
3. If no to both: is the output a deterministic function of this input alone, and is the only way to learn that function to collect input/output pairs and generalize? → **semantic transform**.

$$
\text{elapsed}(\text{guess}) \approx c \cdot \text{matchlen}(\text{guess}, \text{secret})
$$

is the GammaSafe instance of question 2's test: $c \approx 1.2\text{s}$, and matchlen is exactly the thing the content of the reply never reveals.

### First-Principles Mechanism & Misconceptions

**Why these exist.** A challenge author who wants you to practice *scripting a stateful client* (handling multi-step protocols, maintaining a session) builds something like the-substitution-game: the payoff for a correct answer isn't the flag, it's *access to the next question*. A challenge author who wants you to practice *out-of-band side-channel thinking* builds something like GammaSafe: the content channel is deliberately useless (`Incorrect handshake` every time) so you're forced to notice the only channel that isn't. A challenge author who wants you to practice *black-box reverse engineering by example* builds something like Pwnvolution: the rule is simple once seen, but it's stated once, in-band, in a banner you have to actually read rather than skim past.

```mermaid
flowchart TD
    A["Unknown live misc service"] --> B{"Same input, later turn
or later connection:
different outcome?"}
    B -- yes --> ST["State dependence
(e.g. the-substitution-game:
level 2 only appears
after level 1 passes)"]
    B -- no --> C{"Content is fixed,
but delay before reply
tracks a secret?"}
    C -- yes --> TC["Timing channel
(e.g. GammaSafe:
+1.2s per matched
prefix byte)"]
    C -- no --> D{"Output is a fixed
function of this input,
rule only visible
from examples?"}
    D -- yes --> SX["Semantic transform
(e.g. Pwnvolution:
canary/change/set
rule from the banner)"]
```

**Boundary condition: generative vs. incidental.** Challenges aren't always pure. GammaSafe *does* have a trivial piece of state — `attempts < 3`, and it resets if you reconnect. The-substitution-game *does* have timing (the server takes nonzero time per test), but that timing never correlates with anything secret. The test isn't "does any state or timing exist at all" — almost every TCP service has some of both incidentally — the test is **which dimension is the one actually gating your progress toward the flag.** In GammaSafe, re-sending after a reset doesn't move you forward; only reading the clock does. In the-substitution-game, the clock tells you nothing; only passing is state and moves you forward.

> [!question] Misconception 1 — Predict  
> "Misc without a Dockerfile exposing a port is still misc — but misc with a port is basically the same thing, just decode what comes back." A novice who has only ever seen challenges like `in-a-pickle` (DownUnderCTF 2020: a single intercepted, obfuscated data blob handed to you once, decoded offline, no server at all) predicts that connecting to the-substitution-game and GammaSafe is the same kind of task: capture the bytes, decode them, done.
>
> [!check]- Refute & Repair  
> **Refute:** running the-substitution-game twice with different first inputs produced *qualitatively different available information* — one run never shows you levels 2 through 6 at all. No amount of staring at the bytes of the first transcript alone would have told you level 2 exists; you had to act and re-observe. GammaSafe is worse for this misconception: the bytes of every rejection are byte-identical, so "decode what comes back" literally returns nothing — the signal isn't in the content being decoded, it's in when it arrived.  
> **Repair:** a static artifact (in-a-pickle) is something you study. A live service is something you *interrogate* — you send candidate inputs specifically chosen to reveal which of the three behavioral dimensions is active, and your next action depends on what you observed, not just on what you've decoded so far.

> [!question] Misconception 2 — Predict  
> "State dependence and timing channel are really the same idea — both are about something changing between observations." A novice reasons that since the-substitution-game's behavior changes over the session and GammaSafe's delay changes per guess, they're the same phenomenon at different scales.
>
> [!check]- Refute & Repair  
> **Refute:** in GammaSafe, reconnecting with the exact same guess, from a clean process, reproduces the exact same delay every time — nothing persists between independent connections, and even within one connection the "thing that changes" is a clock reading, not a stored fact. In the-substitution-game, there is no clock dependence at all — correct and incorrect rules take essentially the same wall-time to test; what changes is which *prompt text exists to be read next*, and that persists only because the server is still holding your earlier "levels passed" count in memory for this connection.  
> **Repair:** "something changes" is too coarse. State dependence means *the server remembers a fact about this interaction and conditions future behavior on it*. Timing channel means *a secret is encoded in elapsed wall-clock time rather than in response content, with no memory required at all* — a stateless pure function could produce a timing channel. They answer different diagnostic questions (question 1 vs. question 2 above) and a service can have one, the other, both, or neither.

### Contrasting Cases

**Case A — State dependence, the-substitution-game (redpwnCTF 2021).** Signal: a prompt or stage only becomes reachable after a prior exchange succeeds (`See next level?` appearing a second time). *Stop-and-retriage if:* after ~10 minutes you can't get past stage 1 and have tried more than two plausible rules — re-read the in-band example pairs again rather than guessing further; the rule is always demonstrated before you're asked to supply it. *Timebox for a novice:* 10–15 minutes just to confirm the state-gated structure (you don't need to solve all six levels to recognize the dimension).

**Case B — Timing channel, GammaSafe (DownUnderCTF 2021).** Signal: response *content* is invariant but you notice yourself waiting different amounts of time for a reply that says the same thing. *Wrong hypothesis to kill:* "the delay is just jitter from the grading infra." Evidence that kills it: the delay is monotonic and quantized — four guesses sharing a correct 1, 2, or 3-byte prefix produced 1.251 s, 2.451 s, 3.652 s (each exactly ~1.2 s apart), not noisy scatter. *Stop-and-retriage if:* your timings don't separate into clean, repeatable buckets after 3–4 tries — you may be timing the wrong event (e.g. including connection setup) rather than the server's actual processing delay. *Timebox:* 10 minutes to get one clean signal/no-signal timing contrast.

**Case C — Semantic transform, Industrial Pwnvolution (UIUCTF 2021).** Signal: a fixed, nameable rule, demonstrated in-band, applied to fresh random data every round with no memory and no clock dependence. *Wrong hypothesis to kill:* "just echo the buffer back unchanged." The challenge's own banner kills this before you waste a round on it — it ships worked GOOD and BAD examples: `GOOD - "{Cheeseburger}<Pizza>(Fries)(Sodas)" -> "{Cheeeeboogor}<Pizza>(Sodas)(Stuff)"` shows the `{...}` region must change in content, so an unchanged echo fails every `chg` check on arrival. *Stop-and-retriage if:* you're inferring the rule from the random buffers themselves without having first read the banner text in full — the rule is handed to you, not something you need to reverse-engineer from scratch. *Timebox:* 5 minutes to read and transcribe the rule, 10–15 to implement and verify it survives a few independent rounds.

**A harder real instance of state dependence, by name only.** diceCTF 2021's `TI-1337 Plus CE` (repo `dicegang/dicectf-2021-challenges` @ `3a7879c`) gives you a menu — `1. Start new session` / `2. Restore session` — and saves whatever you type to a named file on disk, re-loading it next time you connect. The structural tell is identical to Case A (a later connection's available behavior depends on an earlier one), just dressed up: a 1-second-per-connection execution limit forces you to accumulate work across many short connections instead of one long one. The actual exploit chain there involves patched-interpreter internals that are out of this unit's scope — the only thing to take from it here is the recognition signal: *"start new / restore" plus a per-connection resource limit* is a strong, reusable tell for state dependence, independent of how hard the eventual exploit turns out to be.

> [!question] Non-example check  
> Why doesn't `in-a-pickle` (the single intercepted, obfuscated data blob from DUCTF 2020) belong anywhere in this unit's three-question flowchart?
>
> [!check]- Answer & Why  
> Because it never leaves the static-artifact world from ch01.it02. There's no connection to reconnect to, so question 1 (does behavior change across turns) doesn't apply — there's only one turn. There's no clock to read, so question 2 doesn't apply. And it's not a black box you query with chosen inputs to learn a rule — it's a fixed blob you're handed once and decode offline — so question 3 doesn't apply either. It's a pure representation/encoding problem, which is exactly why it's a clean contrast: all three new questions legitimately return "not applicable."

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In GammaSafe's loop (`for a, b in zip(SECRET, guess): if a != b: break; time.sleep(1.2)`), explain precisely why a guess matching 3 of 4 secret bytes takes about 3.6 s and not 4.8 s or 0 s.
>
> [!check]- Answer & Why  
> The loop sleeps 1.2 s *after* each position where the guessed byte matches the secret byte, then moves to the next position; it `break`s out *before* sleeping on the first mismatching position. A 3-byte-matching guess executes three matches (three sleeps, ≈3.6 s) and then breaks on position 4 without a fourth sleep — so elapsed time is `1.2 × matched_prefix_length`, never `1.2 × 4` unless the whole secret matches, and never 0 unless even the first byte is wrong.

> [!question] Discrimination  
> A novice reports: "I connected to a service, sent a guess, and it echoed my guess back immediately, every time, byte for byte, with no delay difference I could find. But when I reconnect a second time and send the *same* guess I sent last time, I now get a 'nice try, already used' message instead of an echo." Which dimension is this, and what in the description rules out the other two?
>
> [!check]- Answer & Why  
> **State dependence.** It isn't timing: the delay is explicitly reported as constant/undetectable, so question 2 fails. It isn't (purely) semantic transform: the output for the *identical* input changed between the first and second connection, which is precisely the test for question 1 — a pure fixed function of the input alone would have echoed the same guess back the second time too. The "already used" response means the service is remembering something across connections (e.g., a set of previously-seen guesses) and conditioning its reply on that memory.

> [!question] Novel transfer  
> You're handed a service that, on every connection, prints a short riddle built from a fresh random word, and immediately asks for an answer; replies are always instant and the riddle text is always visible and never a repeat of the exact rule in a help banner — you have to infer the mapping from several riddle/expected-answer pairs you can see across many connections. Which dimension, and why isn't it state dependence even though you need *multiple connections' worth of examples* to solve it?
>
> [!check]- Answer & Why  
> **Semantic transform.** It's tempting to call "needs multiple connections to solve" a sign of state dependence, but state dependence specifically means *the server's behavior toward you depends on your own prior actions in this interaction* — later outputs are conditioned on earlier ones in a feedback loop. Here, each connection is independent and memoryless: the server doesn't care whether you've connected before, and your input on connection 5 doesn't depend on what you sent on connection 3. What's actually happening is that *you*, the solver, are accumulating observations across independent trials to infer a fixed rule — that's exactly the semantic-transform workflow (learn the function from examples), just without a banner spelling the rule out for you.

> [!question] Spiral link to ch01.it02  
> Pwnvolution's challenge banner shows you the rule in plain, un-encoded English text (`GOOD - "..." -> "..."`). Once you've read and understood that rule, is there still a representation/encoding question left to answer about the `{...}`, `<...>`, `(...)` buffers themselves?
>
> [!check]- Answer & Why  
> Yes, and it's a smaller, separate question from the semantic-transform one. The *representation* is "a flat byte string with three kinds of bracket-delimited fields at arbitrary offsets" and the *encoding* is "none — the delimiter characters themselves (`{`,`}`,`<`,`>`,`(`,`)`) are excluded from the random filler bytes (`ignore_list`), so the field boundaries are unambiguous without any further decoding step." Recognizing that the fields need no decoding at all — just offset-finding — is still a representation/encoding-layer judgment from ch01.it02; it sits underneath the semantic-transform question (what rule applies to those fields) rather than replacing it. The two dimensions stack: you often answer a static question first, then a live one.

### Retention Anchors

- **Three questions, in order, for any live service:** (1) does identical input ever produce a different *outcome* across turns/connections → state dependence; (2) if not, does elapsed time (not content) carry the secret → timing channel; (3) if not, is it a fixed function you must learn from input/output pairs → semantic transform.
- **Causal edge — state dependence:** author wants multi-step protocol/session handling practice → later stage's content is withheld until an earlier stage's check passes (the-substitution-game: `See next level?` gated on `Level passed!`; TI-1337 Plus CE: restored session file gates what you can build next).
- **Causal edge — timing channel:** author wants you to stop trusting content alone → content is made deliberately uninformative (constant rejection string) while a loop's early-exit-on-mismatch makes elapsed time linear in matched-prefix length ($\Delta t \approx 1.2n$ in GammaSafe).
- **Causal edge — semantic transform:** author wants black-box rule inference practice → a fixed, often in-band-demonstrated rule is applied fresh each round with no memory and no clock dependence (Pwnvolution's canary-unchanged / change-differs / set-copies-src-to-dest rule, printed in the banner before you ever see a real buffer).
- **Refuted — "misc with a port is just decode-what-comes-back":** a live service must be interrogated by acting and re-observing; a static blob (in-a-pickle) is the only case where pure decoding suffices.
- **Refuted — "state and timing are the same because both involve change":** state dependence = server remembers a fact and conditions future behavior on it; timing channel = a secret rides the clock and needs no memory at all. A service can show either, both, or neither, independent of the other.
- **Generative vs. incidental:** nearly every service has *some* trivial state (attempt counters) and *some* nonzero timing — the diagnostic question is which dimension actually gates progress toward the flag, not whether state or timing exist at all.
