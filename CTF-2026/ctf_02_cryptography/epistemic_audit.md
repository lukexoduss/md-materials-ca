# Epistemic Curriculum Audit: CTF 02 — Cryptography

> [!danger] Verdict: `FAIL` (confidence: 0.96)
> Author: `claude` | Critic: `chatgpt` | Checked: `2026-12-04T18:24:35.667968+00:00`

## Executive Summary

The curriculum has a strong novice-oriented structure and several technically correct Python/Docker explanations, but it contains at least one concrete technical error in the worked XOR bit trace and several calibration/boundary issues. Because the syllabus targets novice expertise, relying on an unstated CTF01 prerequisite and presenting environment/version claims as observed without a reproducible verification path are significant enough to require revision.

## Findings

### 1. [HIGH] `technical_error` @ Byte Loops From a Blank File — Worked Example: Cryptopals 1.2
- **Claim / Passage:** Position 0 is `0x1c ^ 0x68`. In binary, `00011100` and `01101000` differ in the first, second, fourth and fifth bit positions that are set in one but not both, giving `01110100`.
- **Critique:** The XOR result `01110100` is correct, but the stated differing bit positions are incorrect/ambiguous. Comparing the two 8-bit strings from left to right, they differ at positions 2, 3, 5, and 6, not first, second, fourth, and fifth. This is particularly problematic in a novice curriculum because the exercise is explicitly teaching bit-level reasoning.
- **Suggested Fix:** Replace the prose with an unambiguous statement such as: `00011100 XOR 01101000 = 01110100`. If explaining positions, say `the bits differ at positions 2, 3, 5, and 6 when counted from the left` or preferably avoid positional prose and show the XOR table.

### 2. [HIGH] `prerequisite_leap` @ Byte Loops From a Blank File — Advance Organizer
- **Claim / Passage:** `CTF01 byte-level manipulation: a byte is a whole number from 0 to 255, and hex shows it as two characters.`
- **Critique:** The target expertise is novice, but the unit assumes completion and retention of a prior course/unit (`CTF01`) without defining the prerequisite in the curriculum itself. The statement that hex 'shows it as two characters' is also only true under the stated byte-oriented representation: a hexadecimal integer is not inherently two characters; values may have fewer digits unless zero-padded to a byte representation.
- **Suggested Fix:** Either explicitly list CTF01 byte-level manipulation as a prerequisite or provide a two- to three-sentence refresher. State precisely: `When representing one byte in hexadecimal, we normally use exactly two hex digits, from 00 through ff.`

### 3. [MEDIUM] `boundary_gap` @ Byte Loops From a Blank File — `hex_decode`
- **Claim / Passage:** `hi = DIGITS.index(h[i])` and `lo = DIGITS.index(h[i + 1])`
- **Critique:** The implementation accepts lowercase hexadecimal because `DIGITS` contains only lowercase characters, but it does not accept valid uppercase hexadecimal such as `FF` or `7A`. The surrounding explanation calls the function `hex_decode` generically, which may lead a novice to believe it handles all conventional hexadecimal text.
- **Suggested Fix:** Either explicitly define the function as lowercase-only and add a boundary test, or normalize input with `h = h.lower()` before parsing. Also add tests for uppercase input, odd length, and non-hex characters.

### 4. [MEDIUM] `boundary_gap` @ Byte Loops From a Blank File — Fixed XOR
- **Claim / Passage:** `def xor_fixed(p, q): assert len(p) == len(q)`
- **Critique:** The function's correctness depends on both inputs being byte-like sequences whose elements are integers in the range 0–255. The length assertion catches unequal lengths but does not establish the type or semantics of the inputs. A novice could pass strings or arbitrary sequences and receive a confusing error.
- **Suggested Fix:** Explain the function contract explicitly: `p` and `q` must be bytes-like sequences of equal length. Add a small type/contract example and distinguish this educational implementation from production-grade input validation.

### 5. [MEDIUM] `misconception` @ A Pinned Lab and the Predict-Then-Run Rule — Reproducibility
- **Claim / Passage:** `FROM debian@sha256:<digest>` ... `FROM` fixes the OS.
- **Critique:** A container image digest fixes the referenced image manifest/content, but it does not make the entire execution environment universally identical. Host architecture, kernel behavior, Docker/container runtime, network availability, package mirrors used during the build, and other environmental factors can still affect behavior. For a novice, saying that `FROM` simply 'fixes the OS' can overstate reproducibility.
- **Suggested Fix:** Say that the digest pins the base image content, while full reproducibility also requires controlling build inputs and relevant host/runtime assumptions. For this lab, distinguish `reproducible enough for the challenge` from bit-for-bit environmental identity.

### 6. [MEDIUM] `boundary_gap` @ A Pinned Lab and the Predict-Then-Run Rule — Debian package installation
- **Claim / Passage:** `The package name is the one that provides Crypto.`
- **Critique:** The curriculum treats the Debian package `python3-pycryptodome` as a stable solution without demonstrating package availability for the chosen Debian release or architecture. Package names and availability are distribution/release-specific. A novice following the Dockerfile can therefore encounter a failure that the lesson implicitly presents as impossible.
- **Suggested Fix:** Add a verification step such as checking the package with `apt-cache policy python3-pycryptodome` before relying on it, and explain that the exact package name is distribution-specific. The reproducibility record should include the Debian release and architecture.

### 7. [MEDIUM] `boundary_gap` @ A Pinned Lab and the Predict-Then-Run Rule — PEP 668
- **Claim / Passage:** `recent Debian releases (bookworm onward) refuse it with an 'externally managed' error`
- **Critique:** The curriculum correctly identifies the externally-managed Python environment issue as relevant, but the wording makes the behavior sound universal and unconditional. The exact behavior depends on the Python installation and packaging configuration. The text itself labels this as an inference but then uses it as a decision rule.
- **Suggested Fix:** Teach it as a conditional diagnostic: `On Debian/Python installations implementing PEP 668, system-wide pip installation may be blocked with an externally-managed-environment error.` Then instruct the learner to verify the actual error before selecting a venv.

### 8. [MEDIUM] `prerequisite_leap` @ A Pinned Lab and the Predict-Then-Run Rule — Docker lab
- **Claim / Passage:** `A digest (sha256:...) is a fingerprint of one specific build and never moves.`
- **Critique:** The concept is broadly correct, but the lesson introduces image manifests, digests, tags, Dockerfiles, apt repositories, package indexes, virtual environments, PEP 668, and package provenance in the very first unit. For a novice whose actual learning goal is cryptography, this creates a substantial infrastructure prerequisite before any cryptographic concept appears.
- **Suggested Fix:** Keep the reproducibility workflow, but reduce Docker internals to the minimum needed for the cryptography labs. Move deeper package-management details to a short optional appendix or troubleshooting section.

### 9. [LOW] `misconception` @ Byte Loops From a Blank File — Bytes and text
- **Claim / Passage:** `hex text is read two characters at a time, and each pair is one byte`
- **Critique:** This is correct for conventional hexadecimal encoding of bytes, but a novice could generalize it into the incorrect idea that two arbitrary characters always represent a byte. The distinction between an encoding format and the underlying data is not made explicit.
- **Suggested Fix:** Add one sentence: `Two hex digits represent one byte only because hexadecimal is being used as a textual representation of byte values; the characters themselves are not the byte.`

### 10. [LOW] `boundary_gap` @ Byte Loops From a Blank File — `bytes` and `str`
- **Claim / Passage:** `The string guess fails because a string cannot be combined with ^`
- **Critique:** The explanation is useful but narrowly framed around Python. A novice may leave with the misconception that bytes and strings are intrinsically incompatible rather than understanding that Python defines `^` for integers, while `bytes` is a sequence of integers and `str` is a sequence of text characters.
- **Suggested Fix:** State the Python type rule explicitly: `^` is an integer bitwise XOR operator; indexing a `bytes` object gives an integer, while indexing a `str` gives a string of length one.

### 11. [LOW] `technical_error` @ A Pinned Lab and the Predict-Then-Run Rule — Faded Example
- **Claim / Passage:** `FROM debian@sha256:<DIGEST-YOU-RECORDED>`
- **Critique:** As presented, this is intentionally a placeholder rather than a runnable Dockerfile. However, the lesson repeatedly calls it a Dockerfile and asks novices to fill it in without explicitly warning that `<DIGEST-YOU-RECORDED>` must be replaced with the complete digest in the actual file. A novice copying it literally will receive an invalid reference.
- **Suggested Fix:** Label the snippet explicitly as a template and show a clearly marked example of the replacement operation, while keeping the actual digest environment-specific.
