## Why Roulette Fails: Cost/Yield Ordering

### Advance Organizer

**Where this fits.** Chapter 0 gave you three habits: hash the evidence before and after, keep a command-and-output transcript, and keep a hypothesis ledger with a timebox. Chapter 1 builds the *fixed sweep*, a set order of first-pass probes you run on any media file. This unit answers one question: in what order, and why?

**The problem it solves.** Faced with an unknown image, a novice runs whatever tool they have heard of. That is *roulette*: spin, hope, repeat. This unit replaces it with a rule you can check in a transcript.

**Refresher (ch00.it06).** A ledger row is a claim plus the artifact that would support it and the artifact that would falsify it. The timebox is the budget, and the stop-and-re-triage trigger is the line that says "stop and re-plan".

**Timebox for a novice: 25 minutes.** **Stop and re-triage if:** any probe in your ordering has no written reason, or one probe's projected cost is larger than the time you have left.

**The artifact.** picoCTF 2019, *Glory of the Garden* (Forensics, 50 points), attachment `garden.jpg`. The contest is retired and the file is publicly archived. I used two public copies, listed below.

| Copy | Public source | Commit |
| --- | --- | --- |
| A | `s4lm0n-m4k1/picoCTF2019_writeup`, `Forensics/Glory of the Garden/garden.jpg` | `f4456cee…` |
| B | `jon-brandy/CTF-WRITE-UP`, `Asset/Glory of the Garden/garden.jpg` | `a47012fb…` |

**The eight probes, in plain words.** A *probe* is one command that asks the file one question. *Wall-clock cost* is the seconds between pressing Enter and getting your prompt back.

| Probe | What it does |
| --- | --- |
| `sha256sum` | Computes the file's fingerprint (identity). |
| `file` | Reads the file's signature bytes and names the real format. |
| `wc -c` | Counts the bytes (size). |
| `strings` | Prints every stretch of readable text found anywhere in the bytes. |
| `xxd -l 64` | Shows the first 64 bytes as a hexdump. |
| entropy script | Computes bits per byte for the whole file. |
| LSB script | Reads bit 0 of each decoded pixel value, packs the bits MSB-first into bytes, and reports the printable ratio. |
| `steghide` + wordlist | `steghide` extracts data hidden in JPEG, BMP, WAV or AU files behind a passphrase. A *wordlist attack* tries one candidate passphrase after another from a list. |

> [!question] Entry Prediction  
> You hold a 2.3 MB image and a 25-minute box. Without looking at any numbers, which of the eight probes would you run first, which would you run last, and what is your one-line reason for the last one?
>
> > [!check]- Answer & Why  
> > A good prediction puts the identity, format and size probes plus `strings` first, and the `steghide` wordlist last. The reason for last is that it is the slowest and has no evidence pointing at it yet. If you picked the "most powerful" tool first, hold that thought: the next sections measure what it costs.

### Intuition to Formalism (Concreteness Fading)

**Concrete: two operators, one file.** Both operators get `garden.jpg` (copy A, 2,295,192 bytes). Operator R opens with the tool that sounds strongest. Operator S runs cheap probes first. I measured each probe once, so the times below are real. The roulette ordering is a re-arrangement of those measurements, which is valid because the probes only read the file.

| Operator R (roulette) | Seconds | Operator S (sweep) | Seconds |
| --- | --- | --- | --- |
| `steghide` over 1,000 words | 88.26 | `sha256sum` | 0.005 |
| LSB script | 0.326 | `file` | 0.004 |
| entropy script | 0.092 | `wc -c` | 0.004 |
| `strings` (flag-shaped line) | 0.037 | `strings` (flag-shaped line) | 0.037 |
| **Total** | **88.7** | **Total** | **0.050** |

S reaches the same line about 1,800 times sooner. Both orders run `strings`, so the order alone made the difference.

**Representational: the cost/yield table.** "Can rule out" is what a result lets you cross off your ledger. Costs are copy A, one run each.

| Probe | Cost (s) | Can rule in or out | Yield on `garden.jpg` |
| --- | --- | --- | --- |
| `sha256sum` | 0.005 | "this is the copy I was handed" | pinned `f562d5fb…eb1f` |
| `file` | 0.004 | the real format, which gates every format-specific tool | JPEG, 2999×2249 |
| `wc -c` | 0.004 | the size, and so the cost of every scan | 2,295,192 bytes |
| `strings` | 0.037 | "readable payload is in the file" | **flag-shaped line** |
| `xxd -l 64` | 0.005 | header detail beyond `file` | repeats `file` |
| entropy script | 0.092 | "looks compressed or random" | 7.9686, uninformative |
| LSB script | 0.326 | "readable bits in the pixel LSBs" | printable ratio 0.38 |
| `steghide` wordlist | 88.26 per 1,000 words | "payload under a listed passphrase" | no hit |

**Abstract: the invariant.**

$$
\text{gain per second} = \frac{\text{ledger rows the result can close}}{\text{seconds of wall-clock cost}}
$$

Sort probes by this ratio, highest first. A *stated reason* must cite a cost fact from the table or an artifact already in your transcript. A tool run with no such reason is the **roulette signature**.

```mermaid
flowchart TD
    A["Pick next probe from the cost/yield table"] --> B{"Can I write a reason that cites a cost fact or an artifact already in the transcript?"}
    B -- "no" --> S["STOP and re-triage: roulette signature"]
    B -- "yes" --> C["Write the reason in the ledger BEFORE running"]
    C --> D["Run probe, paste command and output"]
    D --> E{"Payload plausibility check passes, or 25 min spent?"}
    E -- "no" --> A
    E -- "yes" --> F["Re-hash evidence and stop"]
```

### Worked Example: the sweep on `garden.jpg`, with decisions

**Setup.** All tools are free, with no licensed software or hardware. Observed in an **Ubuntu 24.04.5 LTS container**, which is Debian-family. That is not the pinned Debian/Kali image your course uses. Package names are identical there, but your versions may differ, so trust your own transcript.

Packages used:

- `file 1:5.45-3build1`
- `binutils 2.42-4ubuntu2.10` (for `strings`)
- `xxd 2:9.1.0016-1ubuntu7.20`
- `coreutils 9.4-3ubuntu6.3` (for `sha256sum` and `wc`)
- `bc 1.07.1-3ubuntu4`
- `steghide 0.5.1-15`
- `python3 3.12.3` with `python3-pil 10.2.0-1ubuntu1.5` and `python3-numpy 1:1.26.4+ds-6ubuntu1`
- `wamerican 2020.12.07-2` (104,334 words)

```bash
git clone --depth 1 https://github.com/s4lm0n-m4k1/picoCTF2019_writeup.git
mkdir evidence
cp "picoCTF2019_writeup/Forensics/Glory of the Garden/garden.jpg" evidence/garden_a.jpg
cd evidence

# timing helper: runs a command, prints its wall-clock seconds, shows the first lines of output
t() { local s=$(date +\%s.\%N); ''$@" > /tmp/out.txt 2>&1; local e=$(date +\%s.\%N); printf '\%-28s \%.3f s\n' ''$*" "$(echo ''$e - $s" | bc)"; head -c 300 /tmp/out.txt | head -4; }

t sha256sum garden_a.jpg
t file garden_a.jpg
t wc -c garden_a.jpg
t strings garden_a.jpg ; wc -l < /tmp/out.txt ; tail -n 1 /tmp/out.txt
sha256sum garden_a.jpg
```

Observed (trimmed):

```text
sha256sum garden_a.jpg       0.005 s
f562d5fb39e62ffc7fc574ea3832b906cb85ddbdb9c3ff2e6c1fc5c73d39eb1f  garden_a.jpg
file garden_a.jpg            0.004 s
garden_a.jpg: JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, baseline, precision 8, 2999x2249, components 3
wc -c garden_a.jpg           0.004 s
2295192 garden_a.jpg
strings garden_a.jpg         0.037 s
28584
Here is a flag "picoCTF{more_than_m33ts_the_3y3b7FBD20b}"
f562d5fb39e62ffc7fc574ea3832b906cb85ddbdb9c3ff2e6c1fc5c73d39eb1f  garden_a.jpg
```

**The decision table.** Each reason was written *before* the command ran.

| Step | Reason (cites cost or artifact) | Alternative rejected, and why |
| --- | --- | --- |
| 1 `sha256sum` | Costs 0.005 s. Evidence rule: pin identity before touching anything. | Starting with `file`: same cost, but then nothing records which copy I held. |
| 2 `file` | Costs 0.004 s and gates every format-specific tool. The name `.jpg` is only a claim. | Trusting the name: if `file` had said otherwise, the format-specific tools were wasted. |
| 3 `wc -c` | Costs 0.004 s and sets the cost of every scanning probe. | `ls -l`: same answer, no advantage. |
| 4 `strings` | Costs 0.037 s and covers every byte. It can close the ledger row "payload is readable text". | `steghide`: no artifact points at a passphrase, and it costs 88.26 s per 1,000 words. Entropy and LSB: cheaper, but neither can point at a message. |

**Plausibility check on the result.**

- The line is printable.
- It has the contest's flag shape `picoCTF{…}`.
- It sits in a file whose hash did not change.

That is enough to stop. Probes 5 to 8 in the table were run only to measure their cost. A real sweep ends after step 4.

**Why `strings` found it, and where the line sits inside the file, is the next unit's job.** Here you only need the effect: the line was readable text, and `strings` costs 0.037 s.

### Faded Example: the same sweep on copy B

Copy B comes from a second public repository, `jon-brandy/CTF-WRITE-UP` at commit `a47012fb…`. I ran the same four probes. It has the same size, 2,295,192 bytes, and `file` gave the same description.

> [!question] Faded step 1  
> Copy A and copy B are the same size and have the same `file` output. Which probe tells you whether they are the same bytes, and what do you write in the ledger before running it?
>
> > [!check]- Answer & Why  
> > `sha256sum`, at about 0.006 s. Matching size and format cannot show identical content. Observed: B is `27dbaa7c73c9bacbe55cfdcd1ad207027acbd5d0a94f5ff55bdd9575fed5fa1f`, which differs from A's `f562d5fb…eb1f`. Record which copy you hold, because the next result differs between them.

> [!question] Faded step 2  
> Predict the last line of `strings garden_b.jpg`. What should be the same as copy A, and what should differ?
>
> > [!check]- Answer & Why  
> > The sentence frame and the `picoCTF{` shape are the same. The suffix differs because the bytes differ. Observed (0.025 s): `Here is a flag "picoCTF{more_than_m33ts_the_3y3eBdBd2cc}"`. Public write-ups quote other suffixes too, which suggests per-instance flags [Inference]. This is why the hash comes first.

> [!question] Faded step 3  
> Write the reason for running `xxd -l 64` after `strings` rather than before it.
>
> > [!check]- Answer & Why  
> > After `file` has named the format, `xxd -l 64` mostly repeats it (the first bytes `ff d8 ff` are the JPEG signature from CTF 01). Its yield is low, so it drops below `strings`. It would move up only if `file` gave a surprising answer. Cost alone does not set the order. Cost per useful result does.

### First-Principles Mechanism & Misconceptions

**Why cheap-and-broad wins.** Costs here span a factor of over 20,000: 0.004 s for `file` against 88.26 s for 1,000 `steghide` guesses. Broad probes can each close several ledger rows. A narrow probe can close its row only if its precondition holds. For `steghide` that means a JPEG, BMP, WAV or AU file protected by a passphrase on your list. Nothing in the transcript said so. `file` is the cheap probe that tells you whether `steghide` can even open the file.

**Boundary conditions.** The order is not "cheapest first, always".

- A cheap probe with nothing new to say, like `xxd` after `file`, drops down.
- A costly probe moves up only when an artifact in your transcript triggers it.
- Size changes cost. `strings` took 0.037 s on 2.3 MB, about 0.016 s per MB. On a 4 GB file that would be roughly a minute, assuming it scales linearly [Inference].

**Misconception 1: "Run the most powerful tool first."**

- *Predict:* `steghide` with a wordlist is the strongest, so it should find the most.
- *Refute:* I ran it on copy A for 1,000 words. It took **88.26 s** and ended with `steghide: could not extract any data with that passphrase!`. An empty passphrase failed the same way. Meanwhile `strings` showed the flag in **0.037 s**. Power is not yield per second.
- *Repair:* Before any tool, ask "what artifact says this tool applies?" A `file` call that took 0.004 s also tells you whether `steghide` has a way in at all. A wrong format means every guess is spent on a lock with no door.

**Misconception 2: "Order doesn't matter if every tool is eventually run."**

- *Predict:* The total is the same, so any order is fine.
- *Refute:* Running all eight is not possible in your box. At the measured 11.3 passphrases per second, the full 104,334-word list needs about 9,200 s, which is about 153 minutes [Inference, extrapolated from 1,000 words]. Your 25-minute box fits about 17,000 attempts, roughly 16% of the list.
- *Repair:* Order decides what finishes inside the box. Cheap probes first means you always finish them.

### Contrasting Cases

|  | Case 1: sweep on copy A | Case 2: sweep on copy B | Non-example: roulette on copy A |
| --- | --- | --- | --- |
| First probe | `sha256sum` | `sha256sum` | `steghide` wordlist |
| Reason written first? | Yes (identity) | Yes (identity) | No |
| Time to flag-shaped line | 0.050 s | 0.040 s | 88.7 s |
| What it showed | one copy pinned | a different copy, a different flag suffix | no hit, plus the roulette signature |

What matters is that the first two cases differ in the *data* (different hashes, different suffixes) but share the *procedure*. The non-example shares neither: it has no stated reason, and the procedure it follows is whatever tool came to mind.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> State the ordering criterion in one sentence. Then say what a stated reason must cite.
>
> > [!check]- Answer & Why  
> > Order probes by ledger rows closed per second of wall-clock cost. A reason must cite a cost fact from the table or an artifact already in the transcript. Without that rule, "I felt like trying it" counts as a reason and the roulette signature goes unnoticed.

> [!question] Discrimination  
> Three lines appear in a teammate's transcript (commands only, no outputs):  
> (a) `sha256sum sample.bin # pin the copy before anything else`  
> (b) `for w in $(cat words.txt); do steghide extract -sf sample.bin -p ''$w"; done`  
> (c) `file sample.bin # gates every format-specific tool`  
> Which line carries the roulette signature, and what do you do?
>
> > [!check]- Answer & Why  
> > Line (b). Nothing before it cites an artifact pointing at a passphrase, and the loop's cost is not in the table. Stop and re-triage. Ask for the reason, and go back to the cheap probes until an artifact supports (b). Lines (a) and (c) each carry a stated reason.

> [!question] Novel transfer (thought experiment, no real file)  
> `wc -c` reports a 4,000 MB file. Using 0.016 s per MB for `strings`, estimate its cost. Does `strings` still come before the `steghide` wordlist?
>
> > [!check]- Answer & Why  
> > About $4000 \times 0.016 \approx 64$ s, or roughly a minute [Inference, assumes linear scaling]. That is far inside the 25-minute box, and a broad probe like `strings` still closes more rows per second than a narrow wordlist run. The ordering holds, but size now matters for any cost estimate, which is why `wc -c` runs before the scans.

> [!question] Spiral link (ch00.it06)  
> Write the ledger row for the `steghide` probe on `garden.jpg`: claim, what would support it, and what the timebox says about running it.
>
> > [!check]- Answer & Why  
> > Claim: "the payload is a steghide embed under a passphrase from the wordlist." Support: `steghide` writes an extracted file. Timebox: 1,500 s allows about 17,000 attempts, 16% of the list, so the stop-and-re-triage trigger fires well before the list ends. The only artifact that could falsify the narrow claim "the passphrase is in this list" is finishing the list, which is outside the box.

### Retention Anchors

- **Primitives:** gain per second = ledger rows closed ÷ wall-clock seconds. Cost/yield table = measured cost beside what each probe can rule out. Roulette signature = a tool run with no stated reason.
- **Causal edges:** cheap, broad probes close many rows for little time. They come first, and they also tell you whether a narrow probe applies at all. Narrow probes run only once an artifact triggers them. Size sets scan cost. The hash comes first because it names the copy you hold.
- **Refuted misconceptions:** "most powerful first" (88.26 s and no hit, against 0.037 s and the flag). "Order doesn't matter" (the full list needs about 153 minutes against a 25-minute box).
- **Next:** ch01.it02 opens the Tier 0 probes: identity, metadata and strings.
