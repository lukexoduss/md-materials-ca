# Course Blueprint: CTF 02 — Cryptography

- **Expertise Level:** `novice`
- **Learning Goal:** Given a crypto challenge, identify the primitive and the misuse class from the artifacts alone, then implement the attack from primitives (not a wrapper script) and recover the plaintext — unaided.
- **Assumed Prerequisites:** CTF01: byte-level manipulation, CTF01: hex and base64 encoding chains, CTF01: struct packing and endianness, XOR as an operation, Modular remainder as an operation, Rearranging a single equation, Containerisation: images, logs, stack-trace triage, Network layering: packets vs streams, TLS as identity + confidentiality, HTTP requests, cookies, headers, status codes, Algorithmic complexity intuition and divide-and-conquer
- **Detected Pre-Training Gaps:** Writing Python loops, functions and data structures from a blank file without a template, Treating modular arithmetic as reversible operations on bytes, Rearranging XOR relations to solve for any unknown operand, Converting between byte strings and large integers, Estimating search space, expected trials and chance coincidences by counting, Driving a local or remote challenge oracle programmatically, Competitive-CTF mechanics: triage, timeboxing, hypothesis logging, flag recognition, Number theory used by RSA and DSA: gcd, modular inverse, modular exponentiation, Chinese Remainder Theorem

## Learner Baseline

Target Expertise Level: novice
General Background: Computer Science student and software engineer (2-5 years hands-on: async HTTP services, relational schema design and SQL, containerisation/deployment). Broad conceptual map — distributed systems, storage-engine internals, network layering — plus reading-level literacy in economics, accounting, political science, and history. Procedural layer is thin: I can follow and audit expert reasoning, but I cannot write code, derive formulas, or carry a formal proof unaided, because school mathematics and science were studied passively rather than from my own initiative. Treat me as a well-read novice rebuilding production ability from worked examples; do not mistake fluency for mastery. For adversarial security specifically: I have no competitive-CTF history, no debugger or disassembler fluency, and no operated memory model — I can name paging and stack frames but have never traced a return address, found an offset, or written shellcode.
Topic-Specific Background: Assumes CTF 01 (byte manipulation, encoding chains, struct). Assumes no formal mathematics beyond rearranging a single equation. No derivation history.
Preferred Notation: No single preference — choose what the content demands: Python for runnable systems examples, shell transcripts for tooling, pseudocode for algorithms, LaTeX ($...$ / $$...$$) for derivations, SQL for data models. For security units prefer exact commands with observed output over prose.
Known Foundations: Systems vocabulary: CAP, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, HTTP request/response, cookies, headers, status codes; CRUD app authoring, Reading-level literacy in economics, accounting, political science, and history
Do NOT Assume (teach from scratch if needed): Syntax-level code recall — I audit code but cannot write it unaided; make me produce it, never assume it, Manual derivation of formulas, Algebraic manipulation beyond rearranging a single equation, Calculus as an active tool (limits, derivatives, integrals), Probability and statistics formalism (distributions, estimators, hypothesis tests), Formal proof technique and abstraction hierarchies, Tutorial-style step-following that never requires unaided production, The OS process and memory model as an OPERATED model: stack frames, return addresses, calling conventions, syscalls as executable objects. I can name them; I have never traced or manipulated them. Re-derive from a concrete binary trace before relying on any of it., Assembly or instruction-set fluency of any kind, C-level pointer debugging (gdb, core dumps, `valgrind`), Filesystem, disk-image, or memory-image internals, Command-line forensics/RE tool fluency (Volatility, tshark, Ghidra, pwndbg), Offensive-web methodology (I have built apps, never exploited them), Firmware, MCU, UART/JTAG, or ARM/MIPS exposure, Any competitive-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Review by re-reading. A prerequisite is 'refreshed' only when I have re-derived it from a concrete artifact and passed an unassisted production check. Passive re-reading of something I can already follow produces recall fluency, not storage strength.
Domain [Cryptography | novice]: known=XOR and modular arithmetic as operations — not as attack surfaces (Vocabulary only: has heard of RSA/AES/hashing. No derivation history. Build every attack on a toy instance first; the attack is only real once executed.)

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: A Pinned Lab and the Predict-Then-Run Rule"]
    ch00_it02["ch00.it02: Byte Loops From a Blank File"]
    ch00_it01 --> ch00_it02
    ch00_it03["ch00.it03: Count, Score, Rank"]
    ch00_it02 --> ch00_it03
    ch00_it04["ch00.it04: Wraparound Arithmetic on Bytes"]
    ch00_it02 --> ch00_it04
    ch00_it05["ch00.it05: XOR as a Solvable Equation"]
    ch00_it02 --> ch00_it05
    ch00_it06["ch00.it06: Bytes as One Large Number"]
    ch00_it04 --> ch00_it06
    ch00_it07["ch00.it07: Counting Before Computing"]
    ch00_it03 --> ch00_it07
    ch00_it08["ch00.it08: Driving an Oracle"]
    ch00_it02 --> ch00_it08
    ch01_it01["ch01.it01: Encoding, Encryption, Hash, Signature"]
    ch00_it06 --> ch01_it01
    ch01_it02["ch01.it02: Measuring Ciphertext"]
    ch01_it01 --> ch01_it02
    ch00_it03 --> ch01_it02
    ch00_it07 --> ch01_it02
    ch01_it03["ch01.it03: Reading Challenge Source as an Attacker"]
    ch01_it01 --> ch01_it03
    ch00_it08 --> ch01_it03
    ch01_it04["ch01.it04: The Triage Card: Primitive, Misuse, Kill Test, Timebox"]
    ch01_it02 --> ch01_it04
    ch01_it03 --> ch01_it04
    ch02_it01["ch02.it01: Single-Byte XOR by Exhaustion"]
    ch00_it03 --> ch02_it01
    ch00_it05 --> ch02_it01
    ch01_it04 --> ch02_it01
    ch02_it02["ch02.it02: Repeating-Key XOR and Column Splitting"]
    ch02_it01 --> ch02_it02
    ch00_it04 --> ch02_it02
    ch02_it03["ch02.it03: Finding the Key Length"]
    ch02_it02 --> ch02_it03
    ch00_it07 --> ch02_it03
    ch02_it04["ch02.it04: Assembling the Full Break"]
    ch02_it01 --> ch02_it04
    ch02_it03 --> ch02_it04
    ch02_it05["ch02.it05: Known Plaintext and the XOR Detection Signature"]
    ch02_it04 --> ch02_it05
    ch01_it04 --> ch02_it05
    ch03_it01["ch03.it01: Building CTR From One Block Call"]
    ch00_it05 --> ch03_it01
    ch00_it06 --> ch03_it01
    ch02_it02 --> ch03_it01
    ch03_it02["ch03.it02: Fixed Nonce: Statistical Column Attack"]
    ch03_it01 --> ch03_it02
    ch02_it04 --> ch03_it02
    ch03_it03["ch03.it03: Crib Dragging"]
    ch03_it02 --> ch03_it03
    ch02_it05 --> ch03_it03
    ch03_it04["ch03.it04: Editing Ciphertext: Bit Flips and Re-encryption Oracles"]
    ch03_it01 --> ch03_it04
    ch00_it08 --> ch03_it04
    ch03_it05["ch03.it05: Stream-Mode Detection Signature"]
    ch03_it03 --> ch03_it05
    ch03_it04 --> ch03_it05
    ch01_it04 --> ch03_it05
    ch04_it01["ch04.it01: Block Boundaries and PKCS#7 Padding"]
    ch03_it01 --> ch04_it01
    ch00_it04 --> ch04_it01
    ch04_it02["ch04.it02: Detecting ECB"]
    ch04_it01 --> ch04_it02
    ch01_it02 --> ch04_it02
    ch00_it08 --> ch04_it02
    ch04_it03["ch04.it03: Byte-at-a-Time Suffix Recovery"]
    ch04_it02 --> ch04_it03
    ch00_it07 --> ch04_it03
    ch04_it04["ch04.it04: Cut-and-Paste Block Forgery"]
    ch04_it01 --> ch04_it04
    ch04_it02 --> ch04_it04
    ch04_it05["ch04.it05: ECB Detection Signature"]
    ch04_it03 --> ch04_it05
    ch04_it04 --> ch04_it05
    ch01_it04 --> ch04_it05
    ch05_it01["ch05.it01: CBC by Hand"]
    ch04_it01 --> ch05_it01
    ch04_it02 --> ch05_it01
    ch00_it05 --> ch05_it01
    ch05_it02["ch05.it02: CBC Bit Flipping"]
    ch05_it01 --> ch05_it02
    ch03_it04 --> ch05_it02
    ch05_it03["ch05.it03: One Byte From a Validity Bit"]
    ch05_it02 --> ch05_it03
    ch04_it01 --> ch05_it03
    ch00_it08 --> ch05_it03
    ch05_it04["ch05.it04: Full Padding Oracle Decryption"]
    ch05_it03 --> ch05_it04
    ch05_it05["ch05.it05: IV Misuse: When the IV Is the Key"]
    ch05_it01 --> ch05_it05
    ch05_it02 --> ch05_it05
    ch05_it06["ch05.it06: CBC Detection Signature"]
    ch05_it04 --> ch05_it06
    ch05_it05 --> ch05_it06
    ch04_it05 --> ch05_it06
    ch06_it01["ch06.it01: Brute Forcing a Time Seed"]
    ch00_it07 --> ch06_it01
    ch01_it03 --> ch06_it01
    ch06_it02["ch06.it02: Writing MT19937"]
    ch06_it01 --> ch06_it02
    ch00_it04 --> ch06_it02
    ch00_it05 --> ch06_it02
    ch06_it03["ch06.it03: Untempering and Cloning"]
    ch06_it02 --> ch06_it03
    ch06_it04["ch06.it04: A Weak Generator as a Stream Cipher"]
    ch06_it02 --> ch06_it04
    ch03_it01 --> ch06_it04
    ch02_it05 --> ch06_it04
    ch06_it05["ch06.it05: Weak Randomness Detection Signature"]
    ch06_it03 --> ch06_it05
    ch06_it04 --> ch06_it05
    ch01_it04 --> ch06_it05
    ch07_it01["ch07.it01: Message Padding and Chaining State"]
    ch00_it06 --> ch07_it01
    ch04_it01 --> ch07_it01
    ch01_it01 --> ch07_it01
    ch07_it02["ch07.it02: Writing the SHA-1 Compression Loop"]
    ch07_it01 --> ch07_it02
    ch06_it02 --> ch07_it02
    ch07_it03["ch07.it03: Length Extension With Known Secret Length"]
    ch07_it02 --> ch07_it03
    ch07_it04["ch07.it04: Unknown Secret Length"]
    ch07_it03 --> ch07_it04
    ch00_it08 --> ch07_it04
    ch07_it05["ch07.it05: Timing Leak in Tag Comparison"]
    ch07_it01 --> ch07_it05
    ch00_it07 --> ch07_it05
    ch00_it08 --> ch07_it05
    ch07_it06["ch07.it06: Hash and MAC Detection Signature"]
    ch07_it04 --> ch07_it06
    ch07_it05 --> ch07_it06
    ch01_it04 --> ch07_it06
    ch08_it01["ch08.it01: gcd and Modular Inverse by Table"]
    ch00_it04 --> ch08_it01
    ch08_it02["ch08.it02: A Toy RSA Instance End to End"]
    ch08_it01 --> ch08_it02
    ch00_it06 --> ch08_it02
    ch08_it03["ch08.it03: Factorable Modulus"]
    ch08_it02 --> ch08_it03
    ch00_it07 --> ch08_it03
    ch08_it04["ch08.it04: Shared Primes Across Keys"]
    ch08_it01 --> ch08_it04
    ch08_it02 --> ch08_it04
    ch06_it05 --> ch08_it04
    ch08_it05["ch08.it05: Small Exponent, No Wraparound"]
    ch08_it02 --> ch08_it05
    ch08_it06["ch08.it06: Broadcast Attack With Three Moduli"]
    ch08_it05 --> ch08_it06
    ch08_it01 --> ch08_it06
    ch08_it07["ch08.it07: RSA Parameter Detection Signature"]
    ch08_it03 --> ch08_it07
    ch08_it04 --> ch08_it07
    ch08_it06 --> ch08_it07
    ch01_it04 --> ch08_it07
    ch09_it01["ch09.it01: Unpadded RSA Recovery Oracle"]
    ch08_it02 --> ch09_it01
    ch08_it01 --> ch09_it01
    ch00_it08 --> ch09_it01
    ch09_it02["ch09.it02: Parity Oracle by Interval Halving"]
    ch09_it01 --> ch09_it02
    ch09_it03["ch09.it03: DSA Signing and a Known Nonce"]
    ch08_it01 --> ch09_it03
    ch08_it02 --> ch09_it03
    ch07_it01 --> ch09_it03
    ch09_it04["ch09.it04: Repeated Nonce"]
    ch09_it03 --> ch09_it04
    ch09_it05["ch09.it05: Oracle and Nonce Detection Signature"]
    ch09_it02 --> ch09_it05
    ch09_it04 --> ch09_it05
    ch08_it07 --> ch09_it05
    ch09_it06["ch09.it06: Blind Drill: Unlabelled Retired Challenges"]
    ch02_it05 --> ch09_it06
    ch03_it05 --> ch09_it06
    ch04_it05 --> ch09_it06
    ch05_it06 --> ch09_it06
    ch06_it05 --> ch09_it06
    ch07_it06 --> ch09_it06
    ch09_it05 --> ch09_it06
```

## Chapter 0: Production Floor: Code, Bytes and Arithmetic You Can Write Cold *(Pre-Training)*

Convert audit-level reading into unaided production of the small set of operations every later attack is assembled from.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | A Pinned Lab and the Predict-Then-Run Rule | `procedural` | Pinned Debian lab image with recorded package versions, Predict-then-run transcript | Containerisation: images, logs, stack-trace triage | Hypothesis: a script that ran once will run on any image. Killed by an import failure on a clean container; the environment is part of the solution. |
| `ch00.it02` | Byte Loops From a Blank File | `procedural` | Indexed and paired iteration over bytes, Accumulator loop, Function with explicit return and assertion test | ch00.it01, CTF01: byte-level manipulation | Hypothesis: indexing a bytes object yields a one-byte string. Killed by the observed integer type. |
| `ch00.it03` | Count, Score, Rank | `procedural` | Frequency table with a dictionary, Scoring function over candidate plaintexts, Ranked candidate search | ch00.it02 | Hypothesis: all-printable output means correct plaintext. Killed by several printable but meaningless candidates. |
| `ch00.it04` | Wraparound Arithmetic on Bytes | `mixed` | Wraparound as remainder, Additive inverse as undo, Congruence naming | ch00.it02, Modular remainder as an operation | Hypothesis: every modular operation can be undone. Killed by multiplying by 2 mod 256, where two inputs collide. |
| `ch00.it05` | XOR as a Solvable Equation | `mixed` | Self-inverse property, Order and grouping independence, Solving for any operand | ch00.it02, XOR as an operation, Rearranging a single equation | Hypothesis: XOR output is always unreadable and therefore secure. Killed by recovering the key from one known plaintext byte. |
| `ch00.it06` | Bytes as One Large Number | `mixed` | Byte string to big integer conversion, Bit length, Modular exponentiation notation | ch00.it04, CTF01: struct packing and endianness | Hypothesis: converting back to bytes preserves leading zeros automatically. Killed by a length mismatch on a zero-prefixed input. |
| `ch00.it07` | Counting Before Computing | `conceptual` | Search space size, Expected trials, Chance coincidence rate | ch00.it03, Algorithmic complexity intuition and divide-and-conquer | Hypothesis: a 128-bit key can be brute forced if the loop is optimised. Killed by computing the runtime from a measured trial rate. |
| `ch00.it08` | Driving an Oracle | `procedural` | Oracle as a queryable function, Delimiter-based stream reading, Query accounting | ch00.it02, Network layering: packets vs streams | Hypothesis: one receive call returns one full response. Killed by a truncated reply split across reads. |

## Chapter 1: Triage: From Artifact to Hypothesis

Name the primitive and the suspected misuse from measurable evidence before writing any attack code.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | Encoding, Encryption, Hash, Signature | `conceptual` | Reversibility without a key, Keyed confidentiality, Digest and authenticity tag | ch00.it06, CTF01: hex and base64 encoding chains, TLS as identity + confidentiality | Hypothesis: base64-looking text is encrypted. Killed by direct decoding to readable structure. |
| `ch01.it02` | Measuring Ciphertext | `procedural` | Length and common-divisor test, Byte distribution profile, Repeated-chunk count | ch01.it01, ch00.it03, ch00.it07 | Hypothesis: a length divisible by 16 proves AES. Killed by a short sample from another source with the same property. |
| `ch01.it03` | Reading Challenge Source as an Attacker | `procedural` | Secret and public value inventory, Attacker-controlled input, Observable leak | ch01.it01, ch00.it08 | Hypothesis: the vulnerability is inside the AES or SHA library call. Killed by locating the flaw in the surrounding usage. |
| `ch01.it04` | The Triage Card: Primitive, Misuse, Kill Test, Timebox | `mixed` | Primitive versus misuse class, Cheapest falsifying test, Re-triage trigger and timebox, Flag-format check | ch01.it02, ch01.it03 | Hypothesis: identifying the primitive identifies the attack. Killed by two AES challenges that need unrelated attacks. |

## Chapter 2: XOR With Short or Predictable Keys

When a key is shorter than the message, language statistics and known bytes give it back.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | Single-Byte XOR by Exhaustion | `procedural` | 256-key exhaustive search, Score-based key selection, Detecting the encrypted line among decoys | ch00.it03, ch00.it05, ch01.it04 | Hypothesis: the line with the most unusual bytes is the target. Killed by scoring every line under every key. |
| `ch02.it02` | Repeating-Key XOR and Column Splitting | `mixed` | Key position as index remainder, Column transposition, Reduction to single-byte problems | ch02.it01, ch00.it04 | Hypothesis: a longer key forces exhaustive search over the whole key. Killed by solving each column independently. |
| `ch02.it03` | Finding the Key Length | `procedural` | Hamming distance, Length-normalised comparison, Candidate key sizes | ch02.it02, ch00.it07 | Hypothesis: the single lowest score is always the key size. Killed by a multiple or noisy candidate; test several. |
| `ch02.it04` | Assembling the Full Break | `procedural` | Attack pipeline with intermediate checks, Partial-key repair | ch02.it01, ch02.it03 | Hypothesis: any garbled output means the whole method is wrong. Killed by periodic errors that point to one bad key byte. |
| `ch02.it05` | Known Plaintext and the XOR Detection Signature | `mixed` | Crib-based key recovery, XOR detection signature | ch02.it04, ch01.it04 | Hypothesis: without the key, a known header is useless. Killed by deriving the key bytes directly from it. |

## Chapter 3: Stream Modes: Keystream Reuse and Malleability

A stream mode is XOR with a generated key, so repeating the generator inputs or trusting unauthenticated output breaks it.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | Building CTR From One Block Call | `mixed` | Block cipher as keyed 16-byte permutation, Nonce and counter block, Generated keystream | ch00.it05, ch00.it06, ch02.it02, CTF01: struct packing and endianness | Hypothesis: CTR needs the AES decrypt function to decrypt. Killed by decrypting with the same keystream generation. |
| `ch03.it02` | Fixed Nonce: Statistical Column Attack | `procedural` | Keystream reuse across messages, Cross-message columns, Common-length truncation | ch03.it01, ch02.it04 | Hypothesis: AES strength protects reused keystream. Killed by recovering plaintext without ever learning the AES key. |
| `ch03.it03` | Crib Dragging | `procedural` | Guessed-word placement, Cross-message consistency check | ch03.it02, ch02.it05 | Hypothesis: a guess that reads well in one message is confirmed. Killed by nonsense appearing in another at the same offset. |
| `ch03.it04` | Editing Ciphertext: Bit Flips and Re-encryption Oracles | `procedural` | Ciphertext malleability, Chosen-difference edit, Edit oracle leaking keystream | ch03.it01, ch00.it08 | Hypothesis: ciphertext that cannot be read cannot be meaningfully changed. Killed by a targeted plaintext change at a chosen offset. |
| `ch03.it05` | Stream-Mode Detection Signature | `conceptual` | Length-preserving ciphertext tell, Static nonce tell, Keystream-reuse versus malleability decision | ch03.it03, ch03.it04, ch01.it04 | Hypothesis: variable ciphertext length rules out AES. Killed by AES-CTR output matching plaintext length. |

## Chapter 4: AES-ECB: Determinism as a Leak

Equal input blocks give equal output blocks, which permits detection, byte recovery and block splicing.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | Block Boundaries and PKCS#7 Padding | `procedural` | Block partitioning, PKCS#7 pad value, Strict padding validation | ch03.it01, ch00.it04 | Hypothesis: aligned plaintext needs no padding. Killed by the unpad ambiguity this creates. |
| `ch04.it02` | Detecting ECB | `mixed` | Block-wise determinism, Repeated-block test, Chosen-input mode probe | ch04.it01, ch01.it02, ch00.it08 | Hypothesis: no repeated blocks means not ECB. Killed by an ECB sample whose plaintext never repeats on a boundary. |
| `ch04.it03` | Byte-at-a-Time Suffix Recovery | `procedural` | Block-size discovery, Controlled alignment, One-unknown-byte dictionary | ch04.it02, ch00.it07 | Hypothesis: recovering a suffix requires the key. Killed by recovering it with at most 256 comparisons per byte. |
| `ch04.it04` | Cut-and-Paste Block Forgery | `procedural` | Block independence, Alignment engineering, Ciphertext block splicing | ch04.it01, ch04.it02, HTTP requests, cookies, headers, status codes | Hypothesis: input sanitising of delimiters stops forgery. Killed by splicing whole valid ciphertext blocks. |
| `ch04.it05` | ECB Detection Signature | `conceptual` | ECB artifact tells, Recovery versus forgery selection | ch04.it03, ch04.it04, ch01.it04 | Hypothesis: every block-aligned ciphertext is ECB. Killed by the chosen-input probe. |

## Chapter 5: AES-CBC: Chaining, Forgery and the Padding Oracle

The XOR step in CBC hands the attacker control of decrypted bytes and turns a validity error into plaintext.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | CBC by Hand | `mixed` | Previous-block chaining, Initialisation vector, Pre-XOR intermediate state | ch04.it01, ch04.it02, ch00.it05 | Hypothesis: one flipped ciphertext bit corrupts the entire message. Killed by tracing exactly two affected blocks. |
| `ch05.it02` | CBC Bit Flipping | `procedural` | Next-block targeted change, Sacrificial block | ch05.it01, ch03.it04 | Hypothesis: flip the byte in the block you want to change. Killed by that block turning to noise. |
| `ch05.it03` | One Byte From a Validity Bit | `mixed` | Padding validity leak, Intermediate byte derivation, False-positive check | ch05.it02, ch04.it01, ch00.it08 | Hypothesis: a yes-or-no error reveals almost nothing. Killed by recovering an exact byte within 256 queries plus a check. |
| `ch05.it04` | Full Padding Oracle Decryption | `procedural` | Suffix re-targeting to the next pad value, Block-by-block recovery | ch05.it03 | Hypothesis: the oracle must return plaintext or detailed errors. Killed by any two distinguishable responses being enough. |
| `ch05.it05` | IV Misuse: When the IV Is the Key | `mixed` | IV requirements, Crafted-block key extraction | ch05.it01, ch05.it02 | Hypothesis: the IV is public so its choice does not matter. Killed by full key recovery. |
| `ch05.it06` | CBC Detection Signature | `conceptual` | Distinct error or timing response, Unauthenticated IV and ciphertext tell, CBC attack selection | ch05.it04, ch05.it05, ch04.it05 | Hypothesis: TLS-style encryption implies integrity by itself. Killed by accepted tampered ciphertext in the unauthenticated target. |

## Chapter 6: Predictable Randomness

A generator with a guessable seed or exposed state makes every derived secret reproducible.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | Brute Forcing a Time Seed | `procedural` | Deterministic seeded output, Bounded seed window, Output match test | ch00.it07, ch01.it03 | Hypothesis: random-looking output is unpredictable. Killed by reproducing it exactly from a timestamp. |
| `ch06.it02` | Writing MT19937 | `procedural` | 624-word internal state, State twist, Output tempering, 32-bit masking | ch06.it01, ch00.it04, ch00.it05 | Hypothesis: Python integers wrap at 32 bits like the reference. Killed by divergence until masks are applied. |
| `ch06.it03` | Untempering and Cloning | `procedural` | Inverting shift-and-XOR bit by bit, State reconstruction from outputs | ch06.it02 | Hypothesis: tempering is one-way like a hash. Killed by exact round-trip inversion. |
| `ch06.it04` | A Weak Generator as a Stream Cipher | `procedural` | Generator-derived keystream, Small seed space search with known plaintext | ch06.it02, ch03.it01, ch02.it05 | Hypothesis: custom construction means no known attack applies. Killed by reduction to a seed search. |
| `ch06.it05` | Weak Randomness Detection Signature | `conceptual` | Non-cryptographic generator tell, Seed entropy audit | ch06.it03, ch06.it04, ch01.it04 | Hypothesis: a long key is a strong key. Killed by a key space limited by the seeds that could produce it. |

## Chapter 7: Hashes and MACs: Extension and Leakage

A digest that exposes internal state or a comparison that exposes progress lets an attacker authenticate without the secret.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch07.it01` | Message Padding and Chaining State | `mixed` | Secret-prefix MAC, Length-encoded padding, Chaining state as digest | ch00.it06, ch04.it01, ch01.it01 | Hypothesis: hash padding is the same as PKCS#7. Killed by a digest mismatch and the encoded bit length. |
| `ch07.it02` | Writing the SHA-1 Compression Loop | `procedural` | Message schedule, Round state update, Test-vector verification | ch07.it01, ch06.it02 | Hypothesis: a nearly correct hash gives a nearly correct digest. Killed by one-bit errors changing the whole output. |
| `ch07.it03` | Length Extension With Known Secret Length | `procedural` | Digest-to-state reload, Glue padding, Adjusted total length | ch07.it02 | Hypothesis: appending data requires knowing the secret. Killed by an accepted forged tag. |
| `ch07.it04` | Unknown Secret Length | `procedural` | Length guessing loop, Binary-safe request encoding | ch07.it03, ch00.it08, HTTP requests, cookies, headers, status codes | Hypothesis: rejection proves length extension does not apply. Killed by acceptance at another length or after fixing encoding. |
| `ch07.it05` | Timing Leak in Tag Comparison | `procedural` | Early-exit comparison, Repeated measurement and median, Prefix-by-prefix recovery | ch07.it01, ch00.it07, ch00.it08 | Hypothesis: one timing sample per guess is enough. Killed by outliers selecting a wrong byte. |
| `ch07.it06` | Hash and MAC Detection Signature | `conceptual` | Secret-prefix construction tell, HMAC distinction, Comparison-leak tell | ch07.it04, ch07.it05, ch01.it04 | Hypothesis: every use of SHA-1 or SHA-256 permits length extension. Killed by HMAC rejecting the forgery. |

## Chapter 8: RSA Parameter Misuse

RSA falls when its numbers are too small, shared or reused in ways visible from the public values.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch08.it01` | gcd and Modular Inverse by Table | `mixed` | Euclidean algorithm, Back-substitution, Modular inverse existence | ch00.it04, Rearranging a single equation | Hypothesis: modular inverse is ordinary division then remainder. Killed by a non-integer result and a failed check. |
| `ch08.it02` | A Toy RSA Instance End to End | `mixed` | Square-and-multiply, Public modulus and exponent, Private exponent from the prime factors | ch08.it01, ch00.it06 | Hypothesis: the private exponent can be computed from the modulus alone. Killed by needing the factors to form the totient. |
| `ch08.it03` | Factorable Modulus | `procedural` | Modulus bit-length triage, Factor lookup or factoring tool, Key reconstruction from factors | ch08.it02, ch00.it07 | Hypothesis: RSA is secure regardless of modulus size. Killed by factoring the small public modulus. |
| `ch08.it04` | Shared Primes Across Keys | `procedural` | Pairwise gcd sweep, Entropy failure in key generation | ch08.it01, ch08.it02, ch06.it05 | Hypothesis: two large moduli are safe because each is hard to factor. Killed by an instant gcd. |
| `ch08.it05` | Small Exponent, No Wraparound | `procedural` | Message power smaller than modulus, Integer root by binary search | ch08.it02, Algorithmic complexity intuition and divide-and-conquer | Hypothesis: a floating-point cube root suffices. Killed by wrong low bytes on a large integer. |
| `ch08.it06` | Broadcast Attack With Three Moduli | `mixed` | Simultaneous remainder system, Chinese Remainder Theorem combination, Pairwise coprime requirement | ch08.it05, ch08.it01 | Hypothesis: any three ciphertexts with exponent 3 work. Killed when the underlying messages differ. |
| `ch08.it07` | RSA Parameter Detection Signature | `conceptual` | Public-value audit order, Attack selection from n, e and ciphertext count | ch08.it03, ch08.it04, ch08.it06, ch01.it04 | Hypothesis: factoring is the only way to break RSA. Killed by recovery through roots without any factor. |

## Chapter 9: RSA Oracles, Signature Nonces and the Blind Drill

Algebraic structure plus one leaked relation recovers messages or private keys, after which the whole manual is tested without labels.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch09.it01` | Unpadded RSA Recovery Oracle | `mixed` | Multiplicative property, Blinding the ciphertext, Unblinding with an inverse | ch08.it02, ch08.it01, ch00.it08 | Hypothesis: refusing to decrypt a previously seen ciphertext protects it. Killed by decrypting a related one. |
| `ch09.it02` | Parity Oracle by Interval Halving | `procedural` | One-bit parity leak, Doubling the hidden message, Exact interval bounds | ch09.it01 | Hypothesis: floating-point or truncated bounds are close enough. Killed by corrupted final bytes. |
| `ch09.it03` | DSA Signing and a Known Nonce | `mixed` | Signature pair r and s, Per-signature nonce, Solving for the private key | ch08.it01, ch08.it02, ch07.it01 | Hypothesis: the nonce is harmless if the private key is large. Killed by key recovery from a small nonce search. |
| `ch09.it04` | Repeated Nonce | `procedural` | Matching r detection, Eliminating the unknown across two signatures | ch09.it03 | Hypothesis: different messages give unrelated signatures even with one nonce. Killed by identical r values. |
| `ch09.it05` | Oracle and Nonce Detection Signature | `conceptual` | Decryption-side leak tell, Signature collision and weak-nonce tell | ch09.it02, ch09.it04, ch08.it07 | Hypothesis: an RSA challenge with normal-looking public values is unbreakable. Killed by an oracle in the service behaviour. |
| `ch09.it06` | Blind Drill: Unlabelled Retired Challenges | `mixed` | Mixed-class triage under time limit, From-blank-file reimplementation, Post-solve error log | ch02.it05, ch03.it05, ch04.it05, ch05.it06, ch06.it05, ch07.it06, ch09.it05 | Hypothesis: being able to follow an earlier solution means it can be reproduced. Killed by the cold reimplementation attempt. |
