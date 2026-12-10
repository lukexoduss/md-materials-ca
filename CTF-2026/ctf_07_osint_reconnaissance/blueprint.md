# Course Blueprint: CTF 07 — OSINT & Reconnaissance

- **Expertise Level:** `novice`
- **Learning Goal:** Given a target persona or artifact and a question, produce a corroborated answer with two independent sources, state confidence, and name what would overturn it — within a stated timebox.
- **Assumed Prerequisites:** CTF 00 triage discipline: timeboxing, stop-and-re-triage, and reading a challenge prompt for the answer it wants, DNS resolution (records, resolvers, authoritative servers), TLS as identity plus confidentiality (certificates as identity claims), HTTP request/response, headers, status codes, Running commands in a disposable Debian/Kali container and reading stdout/stderr and logs, Reading-level literacy in political science, history, and accounting (to read registry and procurement records)
- **Detected Pre-Training Gaps:** Legal and ethical boundary of collection: Philippine Data Privacy Act (RA 10173) concepts, passive vs active collection, and CTF scope (retired challenges and fictional or consenting personas only), Structured investigation record: a claim/source/retrieval-time ledger with explicit claim-status labels, Collection hygiene: an isolated, reproducible environment that never contacts or alerts the target

## Learner Baseline

Target Expertise Level: novice
General Background: Computer Science student and software engineer (2-5 years hands-on: async HTTP services, relational schema design and SQL, containerisation/deployment). Broad conceptual map — distributed systems, storage-engine internals, network layering — plus reading-level literacy in economics, accounting, political science, and history. Procedural layer is thin: I can follow and audit expert reasoning, but I cannot write code, derive formulas, or carry a formal proof unaided, because school mathematics and science were studied passively rather than from my own initiative. Treat me as a well-read novice rebuilding production ability from worked examples; do not mistake fluency for mastery. For adversarial security specifically: I have no competitive-CTF history, no debugger or disassembler fluency, and no operated memory model — I can name paging and stack frames but have never traced a return address, found an offset, or written shellcode.
Topic-Specific Background: Assumes nothing technical beyond CTF 00's triage discipline. Deliberately low element-interactivity: this is the consolidation topic between heavy technical blocks.
Preferred Notation: No single preference — choose what the content demands: Python for runnable systems examples, shell transcripts for tooling, pseudocode for algorithms, LaTeX ($...$ / $$...$$) for derivations, SQL for data models. For security units prefer exact commands with observed output over prose.
Known Foundations: Systems vocabulary: CAP, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, HTTP request/response, cookies, headers, status codes; CRUD app authoring, Reading-level literacy in economics, accounting, political science, and history
Do NOT Assume (teach from scratch if needed): Syntax-level code recall — I audit code but cannot write it unaided; make me produce it, never assume it, Manual derivation of formulas, Algebraic manipulation beyond rearranging a single equation, Calculus as an active tool (limits, derivatives, integrals), Probability and statistics formalism (distributions, estimators, hypothesis tests), Formal proof technique and abstraction hierarchies, Tutorial-style step-following that never requires unaided production, The OS process and memory model as an OPERATED model: stack frames, return addresses, calling conventions, syscalls as executable objects. I can name them; I have never traced or manipulated them. Re-derive from a concrete binary trace before relying on any of it., Assembly or instruction-set fluency of any kind, C-level pointer debugging (gdb, core dumps, `valgrind`), Filesystem, disk-image, or memory-image internals, Command-line forensics/RE tool fluency (Volatility, tshark, Ghidra, pwndbg), Offensive-web methodology (I have built apps, never exploited them), Firmware, MCU, UART/JTAG, or ARM/MIPS exposure, Any competitive-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Review by re-reading. A prerequisite is 'refreshed' only when I have re-derived it from a concrete artifact and passed an unassisted production check. Passive re-reading of something I can already follow produces recall fluency, not storage strength.
Domain [OSINT | novice]: known=none specified (No structured investigation method. Verification discipline is the core skill, not source lists.)

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: The Data Privacy Act boundary and passive collection"]
    ch00_it02["ch00.it02: The evidence ledger and claim-status labels"]
    ch00_it01 --> ch00_it02
    ch00_it03["ch00.it03: A reproducible, non-contacting collection environment"]
    ch00_it01 --> ch00_it03
    ch00_it02 --> ch00_it03
    ch01_it01["ch01.it01: Decomposing a question into answerable sub-questions"]
    ch00_it02 --> ch01_it01
    ch01_it02["ch01.it02: Competing hypotheses and overturn conditions"]
    ch01_it01 --> ch01_it02
    ch01_it03["ch01.it03: Timeboxes, re-triage triggers, and answer formats"]
    ch01_it01 --> ch01_it03
    ch01_it02 --> ch01_it03
    ch02_it01["ch02.it01: Search operators written from the artifact"]
    ch01_it02 --> ch02_it01
    ch02_it02["ch02.it02: Web archives and what a capture can and cannot show"]
    ch02_it01 --> ch02_it02
    ch00_it02 --> ch02_it02
    ch03_it01["ch03.it01: File metadata with exiftool, and when it lies"]
    ch00_it03 --> ch03_it01
    ch01_it02 --> ch03_it01
    ch03_it02["ch03.it02: Reverse image search and provenance"]
    ch03_it01 --> ch03_it02
    ch00_it01 --> ch03_it02
    ch03_it03["ch03.it03: Geolocation by feature extraction and elimination"]
    ch03_it02 --> ch03_it03
    ch01_it02 --> ch03_it03
    ch04_it01["ch04.it01: Registration records: WHOIS, RDAP, and redaction"]
    ch00_it03 --> ch04_it01
    ch00_it01 --> ch04_it01
    ch04_it02["ch04.it02: Certificate transparency and passive DNS"]
    ch04_it01 --> ch04_it02
    ch04_it03["ch04.it03: Attribution from shared infrastructure, and the co-tenancy trap"]
    ch04_it02 --> ch04_it03
    ch05_it01["ch05.it01: Handle pivoting and identity collision"]
    ch01_it02 --> ch05_it01
    ch00_it01 --> ch05_it01
    ch00_it02 --> ch05_it01
    ch05_it02["ch05.it02: A public profile as evidence: self-asserted claims and time zones"]
    ch05_it01 --> ch05_it02
    ch02_it02 --> ch05_it02
    ch05_it03["ch05.it03: Philippine public registries mapped to the questions they answer"]
    ch05_it01 --> ch05_it03
    ch00_it01 --> ch05_it03
    ch01_it01 --> ch05_it03
    ch06_it01["ch06.it01: Source independence and circular reporting"]
    ch05_it03 --> ch06_it01
    ch03_it02 --> ch06_it01
    ch02_it02 --> ch06_it01
    ch06_it02["ch06.it02: Stating confidence and the overturn condition"]
    ch06_it01 --> ch06_it02
    ch01_it02 --> ch06_it02
    ch06_it03["ch06.it03: Failure-mode matrix: where each method is wrong and what catches it"]
    ch06_it02 --> ch06_it03
    ch03_it01 --> ch06_it03
    ch04_it03 --> ch06_it03
    ch05_it01 --> ch06_it03
    ch07_it01["ch07.it01: Writing the finding: answer, two sources, confidence, overturn"]
    ch06_it02 --> ch07_it01
    ch01_it03 --> ch07_it01
    ch07_it02["ch07.it02: Guided timed run on a retired challenge"]
    ch07_it01 --> ch07_it02
    ch01_it03 --> ch07_it02
    ch02_it01 --> ch07_it02
    ch03_it03 --> ch07_it02
    ch04_it03 --> ch07_it02
    ch07_it03["ch07.it03: Unaided timed run and wrong-answer audit"]
    ch07_it02 --> ch07_it03
    ch06_it03 --> ch07_it03
```

## Chapter 0: Rules, Ledger, Lab *(Pre-Training)*

Before collecting anything, the learner knows what is permitted to touch, how every claim is recorded, and where collection runs.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | The Data Privacy Act boundary and passive collection | `mixed` | Personal vs sensitive personal information (RA 10173), Lawful, proportionate, purpose-bound processing, Passive vs active collection, CTF scope: retired challenges and fictional or consenting personas only | - | Anything publicly visible is free to collect and use for any purpose; A CTF framing makes any real private person a fair target |
| `ch00.it02` | The evidence ledger and claim-status labels | `procedural` | Ledger row: claim, source URL, retrieval time, capture artifact, Status labels: Confirmed / Inference / Speculation / Unverified, Capture at collection time (screenshot, saved copy, hash) | ch00.it01 | Bookmarking a URL counts as recording evidence; An Inference that feels strong has become Confirmed |
| `ch00.it03` | A reproducible, non-contacting collection environment | `procedural` | Disposable Debian/Kali container with pinned tool versions, Clean browser profile with no logged-in accounts, Command transcript capture as evidence | ch00.it01, ch00.it02 | Private/incognito mode makes browsing anonymous; Viewing a profile from a logged-in personal account is harmless to the target |

## Chapter 1: From Question to Plan

An OSINT task starts as a question with a stop condition, competing hypotheses, and a time budget, never as a list of sites.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | Decomposing a question into answerable sub-questions | `procedural` | Answerable question (observable answer form), Sub-question tree, Stop condition | ch00.it02 | Begin by choosing tools or sites, then see what turns up; A broader question yields a better investigation |
| `ch01.it02` | Competing hypotheses and overturn conditions | `conceptual` | Competing hypotheses, Diagnostic evidence (distinguishes hypotheses, not merely consistent with one), Overturn condition | ch01.it01 | Collect support for the first plausible guess; More consistent evidence adds up to proof |
| `ch01.it03` | Timeboxes, re-triage triggers, and answer formats | `procedural` | Per-sub-question time budget, Stop-and-re-triage trigger, Mapping a finding to the requested answer or flag format | ch01.it01, ch01.it02 | A rabbit hole is worth continuing when I feel close; Once I have a flag-shaped string, the task is done |

## Chapter 2: Search Craft and Archives

Search queries are tests of a hypothesis, and archived pages are dated captures, not proof of authorship.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | Search operators written from the artifact | `procedural` | Quoted-phrase, site:, filetype:, intitle: operators, Query as a hypothesis test, Engine disagreement on the same query | ch01.it02 | No results means the thing does not exist; Page-one rank signals reliability |
| `ch02.it02` | Web archives and what a capture can and cannot show | `mixed` | Capture timestamp vs publication date, Snapshot gaps and exclusions, An archived page shows existence at a time, not authorship | ch02.it01, ch00.it02 | An archived page proves the subject authored the content; The Wayback Machine contains everything that was ever online |

## Chapter 3: Images, Metadata, and Geolocation

Image evidence is a set of claims (embedded, matched, visible) that each need a second path before they count.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | File metadata with exiftool, and when it lies | `procedural` | EXIF fields: capture time, device, GPS, Platform metadata stripping, Metadata is self-asserted and editable | ch00.it03, ch01.it02 | EXIF timestamps and coordinates are ground truth; No metadata means the image was edited or hidden |
| `ch03.it02` | Reverse image search and provenance | `procedural` | Reverse image search engines and coverage differences, Earliest appearance vs most popular appearance, Visual look-alike false match | ch03.it01, ch00.it01 | The top match is the origin of the image; No match means the image is original |
| `ch03.it03` | Geolocation by feature extraction and elimination | `procedural` | Feature extraction (signage language, plates, road markings, vegetation), Narrowing a candidate region by elimination, Cross-layer verification (satellite vs street-level imagery) | ch03.it02, ch01.it02 | One distinctive landmark is enough to fix a location; Street-level imagery shows the place as it is now |

## Chapter 4: Infrastructure Reconnaissance

Domain and network records yield leads about infrastructure, and attribution to a person or organisation needs a separate, independent step.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | Registration records: WHOIS, RDAP, and redaction | `procedural` | WHOIS/RDAP record fields, Privacy redaction and proxy registrants, Registry vs registrar data (.ph and other TLDs) | ch00.it03, ch00.it01 | The registrant is the person running the site; A redacted record contains nothing worth reading |
| `ch04.it02` | Certificate transparency and passive DNS | `procedural` | Certificate transparency logs (crt.sh), Passive DNS history, Subdomain discovery without touching the target | ch04.it01 | A certificate for a name means a service is running there now; Any DNS query to the target's name servers is passive |
| `ch04.it03` | Attribution from shared infrastructure, and the co-tenancy trap | `conceptual` | IP to ASN and hosting provider, Shared hosting and CDN co-tenancy, Infrastructure pivot vs attribution | ch04.it02 | The same IP address means the same owner; A CDN address reveals where the origin server is |

## Chapter 5: Personas and Philippine Public Records

Identity claims about a persona come from selectors and registries, and each claim stays a lead until an independent source confirms it.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | Handle pivoting and identity collision | `procedural` | Selector (handle, email pattern, phone number), Pivot from one selector to new queries, Identity collision (common names and handles) | ch01.it02, ch00.it01, ch00.it02 | The same username on two platforms means the same person; A unique-looking handle cannot collide |
| `ch05.it02` | A public profile as evidence: self-asserted claims and time zones | `mixed` | Self-asserted vs third-party attributes, Timestamp normalisation (displayed local time vs UTC vs PHT, UTC+8), Edited or deleted content and its archive trail | ch05.it01, ch02.it02 | A profile's bio or location is a fact about the person; The time shown on a post is UTC |
| `ch05.it03` | Philippine public registries mapped to the questions they answer | `factual` | Question-to-registry map (SEC corporate records, DTI business names, PhilGEPS procurement, Supreme Court decisions, Official Gazette), What each registry cannot prove (same name is not same entity; update lag), Access conditions and the Data Privacy Act limit for records about individuals | ch05.it01, ch00.it01, ch01.it01 | No registry hit means the entity does not exist; An officer's name matching the persona's name means it is the same person |

## Chapter 6: Corroboration, Confidence, and Failure Modes

A finding counts only when two independent paths agree, the confidence is stated in ordinal terms, and the overturn condition is written down.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | Source independence and circular reporting | `conceptual` | Independent source (distinct collection path to the fact), Circular reporting and citation chains, Independence test: trace each source to its origin | ch05.it03, ch03.it02, ch02.it02 | Two websites saying the same thing are two sources; A reputable outlet needs no corroboration |
| `ch06.it02` | Stating confidence and the overturn condition | `procedural` | Ordinal confidence (low / moderate / high) with written criteria, Source reliability and information credibility rated separately, Overturn condition written as a testable observation | ch06.it01, ch01.it02 | Confidence is how sure I feel about the answer; High confidence means the answer is certain |
| `ch06.it03` | Failure-mode matrix: where each method is wrong and what catches it | `mixed` | Planted or staged artifacts (decoys), Stale-data failure, Per-method failure case paired with the corroborating check that catches it | ch06.it02, ch03.it01, ch04.it03, ch05.it01 | Targets never plant or leave misleading information; Only tool bugs cause wrong answers; sound method means a correct answer |

## Chapter 7: Timed Integration

The full loop of plan, collect, corroborate, and report is practised under a timebox, ending with an unassisted production check.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch07.it01` | Writing the finding: answer, two sources, confidence, overturn | `procedural` | Finding report skeleton (answer, two independent sources, confidence, overturn condition), Portable Markdown ledger export, Mapping the report to the requested flag or answer format | ch06.it02, ch01.it03 | A report is a narrative of what I did, in order; The answer string alone is enough without the sources |
| `ch07.it02` | Guided timed run on a retired challenge | `procedural` | Full loop under a stated timebox (plan, collect, corroborate, report), Mid-run re-triage decision, Logging the wrong hypothesis and the evidence that killed it | ch07.it01, ch01.it03, ch02.it01, ch03.it03, ch04.it03 | The tool order is fixed regardless of the question; Finishing on time justifies skipping the second source |
| `ch07.it03` | Unaided timed run and wrong-answer audit | `mixed` | Unassisted production check on a different retired challenge, Post-run audit against the failure-mode matrix, Re-deriving a method from an artifact instead of re-reading notes | ch07.it02, ch06.it03 | Re-reading my notes counts as review; A correct answer means the process was sound |
