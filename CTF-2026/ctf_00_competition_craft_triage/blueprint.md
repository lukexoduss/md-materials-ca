# Course Blueprint: CTF 00 — Competition Craft & Triage

- **Expertise Level:** `novice`
- **Learning Goal:** Given an unseen jeopardy scoreboard and 25 fresh challenge statements at mixed difficulty, classify each into a category and an expected-value bucket, pick a starting order for a four-person all-rounder team, and state a kill criterion — in under 20 minutes, unaided.
- **Assumed Prerequisites:** Read a terminal and edit a file, Arithmetic: multiplication, division, percentages, rearranging a single equation, Basic Python reading ability (can follow, not yet write), HTTP request/response, cookies, headers, status codes, Algorithmic complexity intuition; recognising greedy vs dynamic-programming structure
- **Detected Pre-Training Gaps:** Expected value and rate (points per minute) produced by hand, not just recognised, Turning a gut feeling into a coarse numeric probability using base rates, with no statistical formalism, Writing a short (about 10 lines) Python scoring and sorting function from a blank file, First-90-seconds artifact fingerprinting from the shell (file, strings, xxd, archive listing) on Debian/Kali

## Learner Baseline

Target Expertise Level: novice
General Background: Computer Science student and software engineer (2-5 years hands-on: async HTTP services, relational schema design and SQL, containerisation/deployment). Broad conceptual map — distributed systems, storage-engine internals, network layering — plus reading-level literacy in economics, accounting, political science, and history. Procedural layer is thin: I can follow and audit expert reasoning, but I cannot write code, derive formulas, or carry a formal proof unaided, because school mathematics and science were studied passively rather than from my own initiative. Treat me as a well-read novice rebuilding production ability from worked examples; do not mistake fluency for mastery. For adversarial security specifically: I have no competitive-CTF history, no debugger or disassembler fluency, and no operated memory model — I can name paging and stack frames but have never traced a return address, found an offset, or written shellcode.
Topic-Specific Background: No prior CTF exposure. Assume only that the learner can read a terminal and edit a file. This topic owns the scoring model and the triage loop; no later topic may re-teach them.
Preferred Notation: No single preference — choose what the content demands: Python for runnable systems examples, shell transcripts for tooling, pseudocode for algorithms, LaTeX ($...$ / $$...$$) for derivations, SQL for data models. For security units prefer exact commands with observed output over prose.
Known Foundations: Systems vocabulary: CAP, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, HTTP request/response, cookies, headers, status codes; CRUD app authoring, Reading-level literacy in economics, accounting, political science, and history
Do NOT Assume (teach from scratch if needed): Syntax-level code recall — I audit code but cannot write it unaided; make me produce it, never assume it, Manual derivation of formulas, Algebraic manipulation beyond rearranging a single equation, Calculus as an active tool (limits, derivatives, integrals), Probability and statistics formalism (distributions, estimators, hypothesis tests), Formal proof technique and abstraction hierarchies, Tutorial-style step-following that never requires unaided production, The OS process and memory model as an OPERATED model: stack frames, return addresses, calling conventions, syscalls as executable objects. I can name them; I have never traced or manipulated them. Re-derive from a concrete binary trace before relying on any of it., Assembly or instruction-set fluency of any kind, C-level pointer debugging (gdb, core dumps, `valgrind`), Filesystem, disk-image, or memory-image internals, Command-line forensics/RE tool fluency (Volatility, tshark, Ghidra, pwndbg), Offensive-web methodology (I have built apps, never exploited them), Firmware, MCU, UART/JTAG, or ARM/MIPS exposure, Any competitive-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Review by re-reading. A prerequisite is 'refreshed' only when I have re-derived it from a concrete artifact and passed an unassisted production check. Passive re-reading of something I can already follow produces recall fluency, not storage strength.
Domain [Competition Craft | novice]: known=none specified (No competitive-CTF history. Triage, scoring economics, and abandon discipline are the whole content of this topic, not background to it.)

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: Expected Value and Points per Hour"]
    ch00_it02["ch00.it02: Estimating p from Base Rates"]
    ch00_it01 --> ch00_it02
    ch00_it03["ch00.it03: Producing a Triage Calculator in Python"]
    ch00_it01 --> ch00_it03
    ch00_it02 --> ch00_it03
    ch00_it04["ch00.it04: First-90-Seconds Artifact Fingerprinting"]
    ch01_it01["ch01.it01: Anatomy of a Jeopardy Scoreboard"]
    ch00_it04 --> ch01_it01
    ch01_it02["ch01.it02: Static vs Dynamic Scoring and Tie-Breaks"]
    ch00_it01 --> ch01_it02
    ch00_it03 --> ch01_it02
    ch01_it01 --> ch01_it02
    ch01_it03["ch01.it03: The Team-Hour Budget and the Objective"]
    ch00_it01 --> ch01_it03
    ch01_it02 --> ch01_it03
    ch02_it01["ch02.it01: Remote-Service Family: Web and Pwn Cues"]
    ch00_it04 --> ch02_it01
    ch01_it01 --> ch02_it01
    ch02_it02["ch02.it02: Offline-Artifact Family: Reversing, Forensics, and Stego Cues"]
    ch00_it04 --> ch02_it02
    ch02_it01 --> ch02_it02
    ch02_it03["ch02.it03: Crypto and Catch-All Cues: Crypto, Misc, OSINT, Hardware"]
    ch02_it01 --> ch02_it03
    ch02_it02 --> ch02_it03
    ch02_it04["ch02.it04: Classifying Under Ambiguity"]
    ch02_it01 --> ch02_it04
    ch02_it02 --> ch02_it04
    ch02_it03 --> ch02_it04
    ch03_it01["ch03.it01: Difficulty Signals from the Scoreboard"]
    ch00_it02 --> ch03_it01
    ch01_it02 --> ch03_it01
    ch03_it02["ch03.it02: Difficulty Signals from the Statement and Artifact"]
    ch02_it04 --> ch03_it02
    ch03_it01 --> ch03_it02
    ch03_it03["ch03.it03: Team-Fit Multiplier and the Four Buckets"]
    ch00_it01 --> ch03_it03
    ch00_it02 --> ch03_it03
    ch03_it01 --> ch03_it03
    ch03_it02 --> ch03_it03
    ch03_it04["ch03.it04: Bucketing 25 Statements in Ten Minutes"]
    ch00_it03 --> ch03_it04
    ch02_it04 --> ch03_it04
    ch03_it03 --> ch03_it04
    ch04_it01["ch04.it01: Ratio Ordering as Fractional Knapsack"]
    ch00_it03 --> ch04_it01
    ch03_it03 --> ch04_it01
    ch04_it02["ch04.it02: Four-Person Allocation and Claim Protocol"]
    ch01_it03 --> ch04_it02
    ch04_it01 --> ch04_it02
    ch04_it03["ch04.it03: Writing the Starting Order"]
    ch03_it04 --> ch04_it03
    ch04_it01 --> ch04_it03
    ch04_it02 --> ch04_it03
    ch05_it01["ch05.it01: Sunk Cost and the Timebox Rule"]
    ch00_it01 --> ch05_it01
    ch04_it03 --> ch05_it01
    ch05_it02["ch05.it02: Progress versus Activity"]
    ch02_it04 --> ch05_it02
    ch05_it01 --> ch05_it02
    ch05_it03["ch05.it03: Kill, Park, or Hand Off"]
    ch05_it01 --> ch05_it03
    ch05_it02 --> ch05_it03
    ch06_it01["ch06.it01: The Loop and Its Triggers"]
    ch04_it03 --> ch06_it01
    ch05_it03 --> ch06_it01
    ch06_it02["ch06.it02: Rivals' Solves as Evidence"]
    ch01_it02 --> ch06_it02
    ch03_it01 --> ch06_it02
    ch06_it01 --> ch06_it02
    ch06_it03["ch06.it03: Endurance and Endgame"]
    ch01_it03 --> ch06_it03
    ch06_it01 --> ch06_it03
    ch06_it04["ch06.it04: Capstone: 20-Minute Unaided Triage"]
    ch03_it04 --> ch06_it04
    ch04_it03 --> ch06_it04
    ch05_it01 --> ch06_it04
    ch06_it01 --> ch06_it04
    ch07_it01["ch07.it01: Autopsy of a Solve or an Abandon"]
    ch05_it03 --> ch07_it01
    ch06_it04 --> ch07_it01
    ch07_it02["ch07.it02: Calibration Table"]
    ch00_it02 --> ch07_it02
    ch07_it01 --> ch07_it02
    ch07_it03["ch07.it03: Emit the Reusable Solve-Log Template"]
    ch00_it03 --> ch07_it03
    ch07_it01 --> ch07_it03
    ch07_it02 --> ch07_it03
```

## Chapter 0: Pretraining: Numbers and Commands You Must Produce Unaided *(Pre-Training)*

Build the arithmetic, estimation, scripting and shell reflexes that every later triage decision silently depends on.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | Expected Value and Points per Hour | `procedural` | Expected value as p × points, Rate as EV ÷ minutes, Opportunity cost of a team-hour | Arithmetic: multiplication, division, percentages, rearranging a single equation | The highest-point challenge is the best use of time; Two challenges with equal p × points are equally good choices, ignoring their time cost |
| `ch00.it02` | Estimating p from Base Rates | `procedural` | Solve fraction as base rate (solves ÷ teams), Cue-based adjustment in coarse steps, Coarse probability grid (0.05, 0.1, 0.25, 0.5, 0.75) | ch00.it01 | A probability needs a distribution or a statistical test before it is usable; A challenge with zero solves has p = 0 for my team, or the field's solve fraction is my team's p |
| `ch00.it03` | Producing a Triage Calculator in Python | `procedural` | Function with arguments and a return value, List of dicts as a scoreboard, sorted() with a key function | ch00.it01, ch00.it02, Basic Python reading ability (can follow, not yet write) | If I can follow this code, I can write it; sorted() sorts in place, and sorts descending by default |
| `ch00.it04` | First-90-Seconds Artifact Fingerprinting | `procedural` | Magic bytes and reading `file` output, `strings` and `xxd | head` as cheap probes, Listing archives (`unzip -l`, `tar -tf`) before extracting | Read a terminal and edit a file | The file extension tells me the real type; A readable string in the strings output is the solution rather than a lead |

## Chapter 1: The Jeopardy Game: Scoreboard, Flags, and Points

Learn the rules of the game being optimised: what a scoreboard shows, how points move, and what the team's scarce resource is.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | Anatomy of a Jeopardy Scoreboard | `factual` | Scoreboard fields: category, points, solve count, first-solve time, Delivery modes: attachment, remote service, or both, Flag format and submission mechanics: format check, rate limit, wrong-attempt policy | ch00.it04 | A flag is any string printed at the end of a program; Submissions are unlimited, so guessing flag variants is a legitimate strategy |
| `ch01.it02` | Static vs Dynamic Scoring and Tie-Breaks | `procedural` | Static point value, Dynamic decay: value falls as solve count rises (linear and logarithmic variants in the CTFd documentation), Tie-break by time of last scoring solve | ch00.it01, ch00.it03, ch01.it01 | Points are fixed once the board is shown, so a 500 stays a 500; Solving a challenge later costs only time, not points |
| `ch01.it03` | The Team-Hour Budget and the Objective | `conceptual` | Team-hours as the scarce resource (4 people × event length − sleep), Objective: score, rank, or rating, depending on the event, Marginal value of the next hour | ch00.it01, ch01.it02 | The goal is to solve as many challenges as possible; All event hours are equally valuable |

## Chapter 2: Category Recognition from Surface Cues

Classify a challenge by what its artifacts and statement look like, before any technique is attempted.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | Remote-Service Family: Web and Pwn Cues | `conceptual` | Web cue: URL plus HTTP-visible state such as cookies, headers and page source, Pwn cue: remote host and port plus an ELF binary, Source-given versus black-box signal | ch00.it04, ch01.it01, HTTP request/response, cookies, headers, status codes | Anything with a URL is a web challenge; Anything with an nc host and port is a binary-exploitation challenge |
| `ch02.it02` | Offline-Artifact Family: Reversing, Forensics, and Stego Cues | `conceptual` | Reversing cue: a binary or script with no remote service, asking what input it accepts, Forensics cue: pcap, disk, memory or image with find or recover verbs, Container/stego cue: a file hidden inside another file | ch00.it04, ch02.it01 | Any binary is a pwn challenge; Any image hides a steganographic payload |
| `ch02.it03` | Crypto and Catch-All Cues: Crypto, Misc, OSINT, Hardware | `conceptual` | Crypto cue: ciphertext, numbers or scheme source with recover-plaintext wording, Misc/OSINT cue: no artifact or a public-information question, with unbounded search risk, Hardware/firmware cue: dumps or schematics that may need a device (flag the free equivalent) | ch02.it01, ch02.it02 | Crypto challenges always require heavy mathematics; OSINT is easy because it is just searching the web |
| `ch02.it04` | Classifying Under Ambiguity | `procedural` | Primary versus secondary category (two-label classification), Chain challenges and how they inflate cost, Confidence tag: sure, likely, guess | ch02.it01, ch02.it02, ch02.it03 | Every challenge belongs to exactly one category; A low-confidence classification means the challenge should be skipped |

## Chapter 3: Expected-Value Bucketing

Turn labelled challenges into p, T_est and an A/B/C/D bucket using scoreboard evidence, statement evidence and team fit.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | Difficulty Signals from the Scoreboard | `mixed` | Solve count and solve fraction, Points as the author's unreliable difficulty estimate, Solve velocity: time since first solve | ch00.it02, ch01.it02 | Points directly equal difficulty; Few solves always means the challenge is hard, rather than unpopular or new |
| `ch03.it02` | Difficulty Signals from the Statement and Artifact | `mixed` | Artifact size and complexity proxies, such as source given versus stripped binary, Step-count wording: chain, multi-stage, two-part, Free-information signals: hints and provided source | ch02.it04, ch03.it01 | A longer statement means a harder challenge; Provided source code always makes a challenge easy |
| `ch03.it03` | Team-Fit Multiplier and the Four Buckets | `procedural` | Fit multiplier per category from a four-person skill matrix, Bucket definitions: A quick win, B core, C long shot, D skip, with rate thresholds, Coarse T_est steps | ch00.it01, ch00.it02, ch03.it01, ch03.it02 | An all-rounder team has uniform fit across all categories; Bucket D means the challenge cannot be solved |
| `ch03.it04` | Bucketing 25 Statements in Ten Minutes | `procedural` | Two-pass bucketing: fast pass, then adjust outliers, First-impression anchoring bias, Checking buckets against a retired event's published solve counts | ch00.it03, ch02.it04, ch03.it03 | My first impression of a challenge is a reliable estimate; If my buckets differ from the actual solve counts, the buckets were useless |

## Chapter 4: Starting Order and Team Allocation

Convert a bucketed table into an ordered, assigned, time-boxed plan for four people.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | Ratio Ordering as Fractional Knapsack | `mixed` | Sort by EV per minute (greedy by ratio), Knapsack analogy and why indivisible tasks break pure greedy, Unlock and dependency constraints such as staged challenges and shared artifacts | ch00.it03, ch03.it03, Algorithmic complexity intuition; recognising greedy vs dynamic-programming structure | Always start with the hardest or highest-point challenge; Greedy ordering by ratio is optimal when tasks cannot be split |
| `ch04.it02` | Four-Person Allocation and Claim Protocol | `procedural` | One person per category cluster at start, Pair-versus-solo threshold, Claim protocol: one visible claim per challenge, with duplication cost | ch01.it03, ch04.it01 | Everyone should attack the highest-value challenge together; A specialist should only touch their own category |
| `ch04.it03` | Writing the Starting Order | `procedural` | Order line format: person, challenge, bucket, timebox, The order as a hypothesis revisited at checkpoints, Every order line ends in a decision with a time estimate | ch03.it04, ch04.it01, ch04.it02 | A starting order is a commitment that should not change; The plan is for the team's comfort rather than a testable estimate |

## Chapter 5: Kill Criteria and Abandon Discipline

Write the stop condition before starting, tell progress from activity, and choose between kill, park and handoff.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | Sunk Cost and the Timebox Rule | `procedural` | Sunk-cost fallacy applied to time already spent, Timebox = k × T_est, with k about 1.5 to 2 chosen by bucket, A stop condition pre-committed in writing before starting | ch00.it01, ch04.it03 | I have spent 90 minutes already, so I must be close; The timebox is a target to use up |
| `ch05.it02` | Progress versus Activity | `mixed` | Progress as a new fact that narrows hypotheses, Killing a hypothesis with one discriminating observation, Rabbit-hole signatures: tool-hopping, re-running the same step, widening scope | ch02.it04, ch05.it01 | Trying many tools in a row is progress; A negative result is wasted time |
| `ch05.it03` | Kill, Park, or Hand Off | `procedural` | Three exits: kill, park with a trigger, hand off to fresh eyes, Handoff note: killed hypotheses, artifacts, next probe, Re-queue trigger: hint released, solve-count jump, related challenge appears | ch05.it01, ch05.it02 | Abandoning a challenge means throwing away the notes; A handoff means explaining everything verbally |

## Chapter 6: The Live Re-Triage Loop

Keep the plan correct as the scoreboard, the clock and the team change, and prove the whole skill in a 20-minute unaided drill.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | The Loop and Its Triggers | `conceptual` | Loop stages: observe, classify, bucket, order, act, Time-based versus event-based re-triage triggers, Scoreboard deltas as loop inputs: new challenge, solve jump, hint | ch04.it03, ch05.it03 | Triage is a one-time opening move; Re-triage means redoing the whole board |
| `ch06.it02` | Rivals' Solves as Evidence | `procedural` | Solve-count jumps as an update to p, Dynamic decay drifting the value of parked challenges, Information cost: how often to check the board | ch01.it02, ch03.it01, ch06.it01 | If other teams solved it, it must be easy for us; Following the crowd is always optimal |
| `ch06.it03` | Endurance and Endgame | `conceptual` | Sleep rotation across 24- and 48-hour events, Error rate rising with hours awake, treated qualitatively, Endgame rule: no new starts in the last window unless bucket A | ch01.it03, ch06.it01 | All-nighters maximise points; The endgame is the time to try long shots |
| `ch06.it04` | Capstone: 20-Minute Unaided Triage | `procedural` | 20-minute budget split: read, classify, bucket and order, kill criteria, One written kill criterion per top-ranked challenge, Self-check against the retired event's actual solve data | ch03.it04, ch04.it03, ch05.it01, ch06.it01 | A longer triage gives a better plan; Passing the drill once means the skill is stored |

## Chapter 7: Autopsy and the Reusable Solve-Log

Turn every attempt into a structured record, calibrate estimates from it, and emit the template reused for the rest of the arc.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch07.it01` | Autopsy of a Solve or an Abandon | `procedural` | Estimate-versus-actual deltas for time, p and bucket, Error classification: category miss, difficulty miss, fit miss, discipline miss, Failed-path record: the wrong hypothesis and its killing evidence | ch05.it03, ch06.it04 | Autopsies are only for failures; A miss means I did not try hard enough |
| `ch07.it02` | Calibration Table | `procedural` | Bucket hit-rate table: attempts, solves, median time, Detecting systematic over- or under-optimism, Update rule for fit multiplier and T_est in coarse steps | ch00.it02, ch07.it01 | One missed estimate means the whole estimate method is wrong; Calibration is meaningless without hundreds of samples |
| `ch07.it03` | Emit the Reusable Solve-Log Template | `mixed` | Solve-log schema: one row per attempt, Mandatory fields: category, confidence, bucket, p, T_est, timebox, kill criterion, outcome, actual time, wrong hypothesis, killing evidence, Review cadence: after each event and before the next | ch00.it03, ch07.it01, ch07.it02 | More fields make a better log; The log can be filled in from memory after the event |
