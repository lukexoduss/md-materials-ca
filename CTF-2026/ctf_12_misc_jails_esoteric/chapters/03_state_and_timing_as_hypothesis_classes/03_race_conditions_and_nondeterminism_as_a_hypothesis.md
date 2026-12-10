## Race Conditions and Non-Determinism as a Hypothesis

> **Provenance note (read first).** The two real artifacts in this unit are public CVEs: **CVE-2016-5195 ("Dirty COW")** and **CVE-2018-15664 (`docker cp` symlink race)**. I could not download their proofs-of-concept in this session, so I do not reproduce them. The commands and outputs below come from a tiny **original** lab server I wrote and ran for this unit. It is teaching code, not a competition artifact. Every output block is copied from what the sandbox printed. Where details of the CVEs are not asserted, I say so.

### Advance Organizer

You already own a map of dimensions for category-less challenges: representation, encoding, state, timing, semantics. This unit sits on the **state** and **timing** dimensions, where two of your earlier signatures look alike from outside:

- **Hidden state** (ch03.it01): the service remembers something between requests.
- **Timing signature** (ch03.it02): the *duration* of a response leaks information.

Now a third look-alike: the **same request gives different answers**. That can mean hidden state, true randomness, or a **race condition**. If you guess wrong, you spend the competition hammering a service with the wrong experiment.

Refresher (one sentence): in ch03.it02 you learned that response latency, averaged over repeated trials, can be evidence about what the server does internally.

**New terms, defined where they first appear:**

| Term | Plain meaning |
| --- | --- |
| **Concurrency** | Two or more requests being handled *at overlapping times*, not one after another. |
| **Thread** | One of several lines of work a program runs at the same moment. A web server usually gives each request its own thread. |
| **Race condition** | A bug where the result depends on *which thread's steps happen first* when requests overlap. |
| **Check-then-act gap** | The code first *checks* a fact ("is the coupon unused?") and later *acts* on it ("mark used"). If the world can change in between, the check is stale. The standard name is TOCTOU (time-of-check to time-of-use). |

**Timebox for a novice:** about 20 minutes for the whole discrimination below, which is three short runs. **Stop and re-triage if** sequential runs from a fresh start already differ from each other (that is neither race nor hidden state, see the table below), or if 20 minutes pass without a clean sequential transcript.

> [!question] Entry Prediction  
> A coupon page says "one use per account". You press *Redeem* once and get **OK**. A friend scripts 6 simultaneous requests on a fresh account and sometimes gets **OK three times, sometimes six, sometimes once**. Before reading on: what single extra experiment would tell you whether the server is *remembering* something or *racing*?
>
> > [!check]- Answer & Why  
> > Send the same 6 requests **one at a time** on a fresh account, twice. If the one-at-a-time transcript is identical each time and shows no anomaly (exactly one OK), the odd behavior only appears when requests *overlap*. That points to a race. If the one-at-a-time transcript itself shows the oddity, reproducibly, the server is remembering history instead. The experiment works because it removes concurrency and keeps everything else the same, so any variation that disappears was caused by concurrency.

### Intuition to Formalism (Concreteness Fading)

**Concrete: the shared whiteboard.** A shop has one whiteboard reading "Coupon: unused". Two clerks each walk up, read it, see "unused", and each hands over a discount. Only afterwards does either walk back and write "used". Neither did anything wrong *alone*. The bug is the gap between reading and writing.

**Representational: the lab server.** My lab has a `/redeem` endpoint. In `race` mode its core is:

```
if not used:        # CHECK
    sleep(GAP)      # the gap (stands in for a database round-trip)
    used = True     # ACT
    reply "OK"
else: reply "USED"
```

Timeline for two overlapping requests A and B:

| Time | Request A | Request B | `used` |
| --- | --- | --- | --- |
| t1 | checks: unused |  | False |
| t2 | (in gap) | checks: **still unused** | False |
| t3 | sets used, replies OK | (in gap) | True |
| t4 |  | sets used, replies **OK** | True |

Both got OK. Sequentially, B would start after A finished and see `used == True`.

**Abstract invariant:**

> **A race condition is present when the outcome is a function of the *interleaving* of overlapping operations, not just of the *history* of operations.** Hidden state depends on order and content of requests; a race depends additionally on *timing between them*.

```mermaid
flowchart TD
  A["Same request, different answers"] --> B["Reset to fresh start.<br/>Send N requests ONE AT A TIME.<br/>Repeat the whole run 2-3 times."]
  B --> C{"Do the runs differ<br/>from each other?"}
  C -->|"Yes"| D["Non-determinism (e.g. randomness).<br/>Not state, not race."]
  C -->|"No: identical every run"| E{"Does the transcript itself<br/>contain the oddity?"}
  E -->|"Yes, reproducibly"| F["Hidden state:<br/>output depends on history"]
  E -->|"No, looks normal"| G["Fresh start, send N requests<br/>AT THE SAME INSTANT.<br/>Repeat several trials."]
  G --> H{"Outcome differs from sequential<br/>AND varies between trials?"}
  H -->|"Yes"| I["Race condition"]
  H -->|"No"| J["Look at another dimension<br/>(encoding, semantics...)"]
```

### First-Principles Mechanism & Misconceptions

**Why the discrimination works.** Three kinds of server can all print "different answers":

1. **Hidden state:** answer = f(history). Rerun the same history from a fresh start and you get the *same* answer every time. Overlap does not matter if the server is careful.
2. **True randomness:** answer = f(history, a coin flip). Even identical fresh-start runs differ.
3. **Race:** answer = f(history, **interleaving**). One-at-a-time runs are boring and repeatable. Only overlap exposes it, and *how much* it shows changes from trial to trial because the interleaving is decided by thread scheduling, which you do not control.

**Observed evidence.** Environment: Ubuntu 24.04.5 LTS (not Debian or Kali; Kali would be equivalent here), Python 3.12.3, standard library only (`python3 lab.py <mode> <port>`; `probe.py` prints the transcripts). No package install needed. `GAP=0.0005` seconds for race mode. "Fresh instance" is my `/reset` endpoint. In a real challenge, substitute a new session, a new account, or a reconnect. If you cannot reset at all, the experiment is weaker and you should note that.

Hidden-state server (every 3rd request returns OK):

```
SEQUENTIAL, fresh instance each time:
  run1: ['USED', 'USED', 'OK', 'USED', 'USED', 'OK']
  run2: ['USED', 'USED', 'OK', 'USED', 'USED', 'OK']
  run3: ['USED', 'USED', 'OK', 'USED', 'USED', 'OK']
CONCURRENT (6 at once), fresh instance each time; count of OK per trial:
  trial1: OK x2
  trial2: OK x2
  trial3: OK x2
  trial4: OK x2
  trial5: OK x2
```

Race server (narrow 0.5 ms gap):

```
SEQUENTIAL, fresh instance each time:
  run1: ['OK', 'USED', 'USED', 'USED', 'USED', 'USED']
  run2: ['OK', 'USED', 'USED', 'USED', 'USED', 'USED']
  run3: ['OK', 'USED', 'USED', 'USED', 'USED', 'USED']
CONCURRENT (6 at once), fresh instance each time; count of OK per trial:
  trial1: OK x6
  trial2: OK x6
  trial3: OK x5
  trial4: OK x6
  trial5: OK x6
  trial6: OK x6
  trial7: OK x6
  trial8: OK x3
```

Random server (OK with probability 0.3):

```
SEQUENTIAL, fresh instance each time:
  run1: ['OK', 'USED', 'USED', 'OK', 'USED', 'USED']
  run2: ['OK', 'OK', 'USED', 'OK', 'USED', 'USED']
  run3: ['USED', 'OK', 'OK', 'OK', 'USED', 'USED']
CONCURRENT (6 at once), fresh instance each time; count of OK per trial:
  trial1: OK x1
  trial2: OK x0
  trial3: OK x0
  trial4: OK x3
  trial5: OK x0
  trial6: OK x0
  trial7: OK x3
  trial8: OK x2
```

**Reading the evidence (the decision):**

- **State server:** sequential runs identical, and the oddity (OK on every 3rd) is *in* the transcript. The concurrent count is a steady "2 of 6", the same as the sequential transcript. Overlap added nothing. Verdict: hidden state.
- **Race server:** sequential runs identical *and unremarkable* (exactly one OK, as designed). Concurrent trials give 6, 6, 5, 6, 6, 6, 6, 3. Many OKs where the rule allows one, and the number changes between trials. Verdict: race.
- **Random server:** the sequential runs already differ from each other. No need for concurrency. Verdict: non-determinism that is not state and not race.

**Alternatives rejected, and why:**

- *"Just fire 100 parallel requests and see."* On the state server this yields "2 per 6", which looks like noise and tells you nothing about *why*. You need the sequential baseline first. (This is a known-good baseline from your earlier toolkit, applied to timing.)
- *"Time each response (ch03.it02)."* My race window is 0.5 ms, below the jitter you would measure over a network. Latency would not discriminate here.

#### Misconception Refutation (Predict → Refute → Repair)

**Misconception 1: "Any inconsistent result between repeated runs is a race condition."**

> [!question] Predict  
> The *random* server gave three different sequential transcripts. Is it a race?
>
> > [!check]- Answer & Why  
> > No. Nothing overlapped. Each of those runs sent requests one at a time, so there was no interleaving to disagree about. The variation came from a coin flip. A race needs overlap as a necessary ingredient. **Repair:** before saying "race", ask whether you can make the variation vanish by removing overlap. If it persists, it is not a race.

**Misconception 2: "Race conditions only appear in binary exploitation, not misc."**

The refutation is in the real artifacts. **CVE-2016-5195 (Dirty COW)** was a race inside the Linux kernel's copy-on-write handling: one thread repeatedly tells the kernel to discard a memory page while another writes through a special file, and eventually the timing lines up. Publicly documented exploit write-ups describe the program as looping until the timing hits, which is itself the signature: *probabilistic success that improves with more attempts*. **CVE-2018-15664** (`docker cp`) is a symlink race: a path is checked, then used, and a second actor swaps the path in between. That is the same check-then-act shape as the coupon, and it is a container-escape-class bug, so it ties back to your CH06 jail work. [Unverified: the exact fixed versions of both; check the vendor advisories before citing them.]

The shape also appears in plain web services (coupons, balances, one-time tokens), which is why it shows up in misc and web challenges: *any* service that checks and then acts is a candidate.

**Wrong hypothesis to hold on the way (the failed path).** Faced with the coupon story, a tempting first hypothesis is *"hidden state: the server counts redeems per account."* Evidence that kills it: the fresh-start sequential transcript shows exactly one OK, repeatably, so history alone does not produce multiple OKs. Only overlap does. It corrects Misconception 1 in reverse: not all "weird server behavior" is state either.

**Boundary conditions.**

- A server that guards the check-and-act with a lock (my state server does) is not racy, even under concurrent load. Concurrency is necessary, not sufficient.
- If your client cannot truly overlap requests (slow loop, one connection), you will see *no* race even where one exists. A clean concurrent run is weak evidence of absence. This is why the race server above printed OK x6 almost every time: the window was wide relative to the launch spread. With a 20 ms window it printed OK x6 in all five trials, which looks deterministic but is still a race (it just stopped varying).
- Real windows are narrow. Expect many trials, and treat the *count distribution* as the data, as in repeated-trial averaging from ch03.it02.

**Detection signature (defender's view).** Duplicate "single-use" events in logs from the same account within milliseconds; a balance or counter that ends up inconsistent with the sum of its logged operations; success counts that exceed what sequential logic allows. The fix is to make check-and-act one atomic step (a lock, a database transaction with a uniqueness constraint, or a single conditional update).

### Contrasting Cases

| Case | Fresh-start sequential runs | Oddity visible sequentially? | Concurrent trials | Verdict |
| --- | --- | --- | --- | --- |
| Lab `state` server | Identical every run | **Yes** (OK on every 3rd) | Steady, 2 of 6 | Hidden state |
| Lab `race` server | Identical every run | **No** (one OK) | Varies: 6, 6, 5, 6 ... 3 | Race condition |
| Lab `random` server | **Differ** between runs | Yes, but not repeatable | Varies, but so does sequential | Non-determinism (not state, not race) |
| **Non-example:** a login that fails with "wrong password" the first time and succeeds the second, because a cookie is set | Identical every run | Yes | Same | Plain state (a session), nothing hidden by timing |
| Real: Dirty COW (CVE-2016-5195) | n/a (kernel) | n/a | Success is probabilistic, improves with repeated attempts | Race (public advisory) |

What varies across the cases is *how the variation responds to overlap*. What stays constant is the procedure: reset, sequential, compare, then overlap.

### Worked Example, then Faded Steps

**Worked (full).** Observation: "6 requests, sometimes 5 OKs, sometimes 3."

1. *Why first:* collect a baseline. Reset, send 6 one at a time, repeat 3 times. Observed: three identical transcripts, one OK each. Rationale: this rules out randomness (they match) and rules out state producing multiple OKs (history yields only one).
2. *Why second:* overlap. Reset, release 6 threads from a barrier at once, record the OK count, repeat 8 times. Observed: 6, 6, 5, 6, 6, 6, 6, 3.
3. *Decision:* the outcome differs from the baseline *and* varies between trials, so the interleaving is a cause. Race. Rejected: state (baseline contradicts), randomness (baseline matches itself).
4. *Time check:* that took three short runs. **Stop and re-triage if** your overlapped trials all equal the sequential result after 20-30 trials: your client may not be overlapping, or there is no race, and you should move to another dimension.

**Faded 1 (you do the last step).** Same baseline as above, but the *concurrent* trials print `OK x2` five times in a row, matching the sequential transcript's two OKs.

> [!question] What is the verdict, and which line of evidence rules out the race?
>
> > [!check]- Answer & Why  
> > Hidden state, which is what the lab `state` server printed. The sequential transcript already contains the oddity, repeatably, and overlap added nothing. A steady, history-predicted count under concurrency means the operations are effectively atomic, so no interleaving effect shows up.

**Faded 2 (you do the baseline too).** A service replies "token valid" or "token expired" to the same token. Describe the first experiment and the result that sends you to the concurrent step.

> [!question] What do you run first, and what must it show before you try concurrency?
>
> > [!check]- Answer & Why  
> > Run the identical request one at a time from a fresh start, at least twice, and compare transcripts. You only move to concurrency if those transcripts match each other *and* look unremarkable. If they differ, it is non-determinism (a clock, a coin flip) and concurrency is a waste of time. If they match and the oddity is already visible, it is state.

### Exit Check (Unassisted Production)

> [!question] **Mechanism recall.** In your own words, why can the same set of requests give different results only when they overlap? Name the gap that makes it possible.
>
> > [!check]- Answer & Why  
> > The server checks a fact, then later acts on it, and the fact can change in between. When two requests are both inside that gap, each sees the old value. The outcome therefore depends on scheduling order, which varies between trials. One-at-a-time requests never occupy the gap together, so they are repeatable.

> [!question] **Discrimination.** Fresh-start sequential runs: run1 `['OK','USED','OK']`, run2 `['USED','USED','OK']`. Race, state, or neither?
>
> > [!check]- Answer & Why  
> > Neither as a first conclusion: the runs differ from each other with no overlap, so it is non-determinism (like the lab `random` server). Race and state both predict *repeatable* sequential transcripts. Do not move to concurrency until this is explained.

> [!question] **Novel transfer.** A "daily spin" page lets each account spin once per day, and you suspect you can win twice. Write the three-part experiment you would run and one result that would make you drop the hypothesis.
>
> > [!check]- Answer & Why  
> > (1) Fresh account, spin once, then again sequentially; confirm the second is refused and that two fresh accounts give the same transcript. (2) Fresh account, release several spins at the same instant; repeat many trials. (3) Compare: more than one win under overlap that never happens sequentially is a race. Drop the hypothesis if, across a few dozen trials, the overlapped result always equals the sequential one, or if the sequential runs disagree with each other, since then the cause is not interleaving. Time check: about 20 minutes for a novice.

> [!question] **Spiral link.** In ch03.it01 you used a *state-reset test*. What role does it play here, and how does the ch03.it02 idea of repeated-trial averaging change when you hunt a race?
>
> > [!check]- Answer & Why  
> > The reset gives every run the same starting point, so differences are attributable to timing and not to leftover history. Repeated trials stop being about averaging noise out of a latency number; here the *distribution of outcomes* (6, 6, 5, 6, 3) is itself the signal, because the spread is the evidence of interleaving.

### Retention Anchors

- **Primitive:** race condition = outcome depends on *interleaving* of overlapping operations; it lives in a check-then-act gap.
- **Causal edge:** reset + sequential first → identical and unremarkable → overlap → outcome differs from sequential and varies between trials → race.
- **Causal edge:** sequential transcript reproduces the oddity itself, identically each time → hidden state; overlap adds nothing if operations are atomic.
- **Causal edge:** sequential runs already differ from each other → not a race and not state; it is non-determinism.
- **Refuted:** "any inconsistency is a race" (random server varied with no overlap). "Races only in binary exploitation" (CVE-2016-5195 is kernel level, CVE-2018-15664 is a path check-then-use in a container tool, and the same shape fits plain web coupons).
- **Time rule:** about 20 minutes; stop and re-triage if sequential runs disagree, or if dozens of overlapped trials never differ from sequential.
