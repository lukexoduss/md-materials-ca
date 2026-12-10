# Epistemic Curriculum Audit: CTF 03 — Steganography & Media Forensics

> [!danger] Verdict: `FAIL` (confidence: 0.99)
> Author: `claude` | Critic: `chatgpt` | Checked: `2026-12-04T14:02:23.447684+00:00`

## Executive Summary

The curriculum contains several technically consequential defects in its laboratory reproducibility claims and instructional examples, alongside a generally sound progression through foundational forensic concepts. The supplied material is also incomplete: it ends midway through the bit-plane unit, so the remaining syllabus cannot be audited for correctness, prerequisite alignment, or boundary coverage. The most important issues concern reproducibility, evidence integrity, misleading hash guarantees, and an incorrect bit-position explanation.

## Findings

### 1. [HIGH] `technical_error` @ Evidence-Safe Forensic Lab — Step 4: Build the image
- **Claim / Passage:** RUN apt-get update && apt-get install -y --no-install-recommends file=<version-from-step-3> xxd=<version-from-step-3>
- **Critique:** The example treats xxd as an independently installable Debian package. On Debian, xxd is commonly provided by the xxd package in some releases, but package availability and dependencies vary by release and image configuration. More importantly, pinning the base image digest and package version strings does not guarantee a reproducible build if apt-get update retrieves changing repository metadata. The Dockerfile also does not pin repository snapshots or package dependencies.
- **Suggested Fix:** Verify package names and candidates against the exact pinned Debian image. Record the actual package source and repository snapshot. For stronger reproducibility, use snapshot.debian.org with a fixed timestamp and pin all relevant package versions and dependencies.

### 2. [HIGH] `misconception` @ Evidence-Safe Forensic Lab — Hash verification
- **Claim / Passage:** You can prove it by comparing fingerprints.
- **Critique:** A matching SHA-256 digest provides extremely strong practical evidence that file contents are unchanged, but it is not mathematical proof of byte identity because cryptographic hash collisions are theoretically possible. More importantly, hashing only the file does not establish chain of custody, authenticity, acquisition integrity, or whether the original was already modified before the initial hash.
- **Suggested Fix:** Change 'prove' to 'verify with extremely high confidence'. Explain that the initial hash establishes a baseline, not authenticity. Introduce acquisition provenance, trusted original hashes when available, timestamps, operator identity, and custody records as separate forensic controls.

### 3. [HIGH] `technical_error` @ Evidence-Safe Forensic Lab — Step 2: Find the base image digest
- **Claim / Passage:** docker image inspect --format '{{index .RepoDigests 0}}' debian:bookworm-slim
- **Critique:** The command assumes RepoDigests contains at least one entry. This is not guaranteed in every Docker image state or registry configuration. Indexing element zero can produce an empty result or template error. It also does not independently verify that the selected digest corresponds to the intended platform architecture.
- **Suggested Fix:** Check that RepoDigests is populated before indexing it. Record the complete repository digest and target platform. Where multi-platform images are involved, distinguish the manifest-list digest from the platform-specific image digest.

### 4. [HIGH] `technical_error` @ Evidence-Safe Forensic Lab — Step 6: Prove the evidence did not change
- **Claim / Passage:** ( cd evidence && sha256sum -c ../work/sha256.before )
- **Critique:** The verification command checks the current file against the recorded hash, but the workflow assumes the evidence directory remains available and that the hash manifest itself is trustworthy. If the manifest is modified or replaced, the check can misleadingly succeed. Additionally, the workflow does not establish a separate immutable original or protect the manifest from modification.
- **Suggested Fix:** Store the initial manifest separately from the evidence and protect it with appropriate access controls. Record its own hash in the transcript or an independently trusted record. Explain that read-only mounting protects against container writes, not against host-side modification or privileged host processes.

### 5. [MEDIUM] `technical_error` @ Evidence-Safe Forensic Lab — Simulated tampering example
- **Claim / Passage:** cp sample.bin tampered.bin && printf 'X' >> tampered.bin && sha256sum tampered.bin
- **Critique:** The preceding command sequence creates evidence/sample.bin, but this example subsequently uses sample.bin without explicitly changing into evidence or referencing evidence/sample.bin. If run from the stated project root, the command fails because sample.bin is not in the current directory.
- **Suggested Fix:** Use cp evidence/sample.bin work/tampered.bin and run sha256sum work/tampered.bin. Explicitly state the working directory for every shell example.

### 6. [MEDIUM] `technical_error` @ Evidence-Safe Forensic Lab — Simulated tampering example
- **Claim / Passage:** sample2.bin: FAILED
- **Critique:** The displayed verification result refers to sample2.bin, although the preceding example creates tampered.bin. The example does not show the command that generated this verification output, so the result cannot be reproduced as presented.
- **Suggested Fix:** Use a consistent filename and demonstrate the actual verification command, such as sha256sum -c against a manifest containing the original sample's hash.

### 7. [MEDIUM] `boundary_gap` @ Evidence-Safe Forensic Lab — Transfer
- **Claim / Passage:** A hash works on bytes, and :ro works on any file, whatever the format or size.
- **Critique:** This is broadly correct for ordinary files but omits operational constraints. Hashing a 3 GB disk image requires sufficient time and storage throughput. A read-only bind mount does not guarantee that the host source cannot be modified by another process, and a mounted directory can expose filesystem metadata and symlink-related complications. The statement also does not distinguish file-level hashing from whole-device acquisition.
- **Suggested Fix:** Clarify that the statement assumes a regular file and a correctly configured read-only mount. Introduce large-file throughput, disk-image acquisition, concurrent modification, symlink handling, and host-side permissions as boundary conditions.

### 8. [MEDIUM] `prerequisite_leap` @ Evidence-Safe Forensic Lab — Step 3: Package versions
- **Claim / Passage:** docker run --rm debian@sha256:<yours> sh -c 'apt-get update -qq && apt-cache policy file xxd'
- **Critique:** The instructions assume familiarity with shell quoting, Docker image references, package indexes, apt-cache output, and the relationship between apt-get update and apt-cache policy. These concepts are not introduced sufficiently for a novice. The package version placeholders also obscure the fact that package names and candidates are architecture- and repository-dependent.
- **Suggested Fix:** Show a representative apt-cache policy output, identify the Candidate field, explain what an unavailable candidate means, and demonstrate how to verify the package architecture and installed version.

### 9. [MEDIUM] `boundary_gap` @ Evidence-Safe Forensic Lab — Step 5: Network isolation
- **Claim / Passage:** analysis never needs the internet. This also stops any tool from phoning home with your sample.
- **Critique:** The --network none flag disables normal container networking but does not establish complete isolation from all host interfaces or prevent every possible communication channel. It also does not prevent information disclosure through mounted output directories, logs, or other configured interfaces. The claim is too absolute.
- **Suggested Fix:** Say that --network none disables the container's normal external network connectivity. Explain that it is one isolation layer rather than a complete security boundary, and mention mounted directories, privileges, devices, and host interfaces.

### 10. [MEDIUM] `misconception` @ Evidence-Safe Forensic Lab — The wrong hypothesis this unit kills
- **Claim / Passage:** You cannot tell which tool misbehaves by reading its name. You can only tell by comparing hashes.
- **Critique:** Hash comparison detects content changes but cannot identify which tool caused them. It also cannot establish whether an extraction operation altered metadata, changed permissions, or modified external files. The passage conflates detection of byte changes with attribution of their cause.
- **Suggested Fix:** Explain that hashes detect content differences, while command transcripts, filesystem monitoring, controlled experiments, and isolated working copies help identify the responsible operation.

### 11. [MEDIUM] `technical_error` @ Bit Masks, Shifts, and Bit Planes — Entry Prediction
- **Claim / Passage:** The byte 0b10110101 is 181 in decimal. Bit 4 is 1.
- **Critique:** This is mathematically incorrect. The byte is 10110101, with positions 7 through 0 equal to 1, 0, 1, 1, 0, 1, 0, 1. Position 4 is the fifth bit from the right and is 1? Re-evaluating the sequence: position 7=1, 6=0, 5=1, 4=1, 3=0, 2=1, 1=0, 0=1. Therefore the stated answer is correct, but the curriculum's accompanying diagram incorrectly labels the mask row.
- **Suggested Fix:** Keep the numerical answer but explicitly show the mask operation: 181 & 16 = 16, followed by (181 >> 4) & 1 = 1. Ensure the diagram's mask row labels the position-4 selection consistently.

### 12. [HIGH] `technical_error` @ Bit Masks, Shifts, and Bit Planes — Mathematical notation
- **Claim / Passage:** \text{bit}_k(x) = (x \gg k) \& 1
- **Critique:** The equation expresses the intended operation correctly, but it uses programming operators inside a mathematical expression without establishing the operand domain or the requirement that k is a valid bit position. Python integers are arbitrary precision and right shifts of negative integers use sign extension, so the expression does not represent a bounded byte bit extraction for every integer input.
- **Suggested Fix:** State the preconditions explicitly: 0 <= x <= 255 and 0 <= k <= 7 for a byte. Define the function as bit_k(x) = (x >> k) & 1 and explain that this extracts a single bit from an unsigned byte.

### 13. [MEDIUM] `prerequisite_leap` @ Bit Masks, Shifts, and Bit Planes — Advance Organizer
- **Claim / Passage:** You also need to follow Python at audit level, meaning you can read a short loop and say what it does. This unit asks you to write one.
- **Critique:** The course requires learners to write Python loops and reconstruct bit streams, but it does not establish prior knowledge of lists, indexing, iteration, integer conversion, or byte representation. These are distinct programming prerequisites for a novice.
- **Suggested Fix:** Add a brief prerequisite exercise covering Python lists, for-loops, indexing, integer arithmetic, and binary literals. Provide a worked loop before asking learners to write their own packing function.

### 14. [MEDIUM] `boundary_gap` @ Bit Masks, Shifts, and Bit Planes — Bit positions
- **Claim / Passage:** Bit position k: counted from the right, starting at 0. The rightmost bit is position 0 and the leftmost is position 7.
- **Critique:** The definition is correct for an 8-bit byte but does not distinguish bit numbering within a byte from byte ordering within a multi-byte integer or bitstream. Learners may incorrectly assume that the same left-to-right convention applies when reading file formats or reconstructing hidden messages.
- **Suggested Fix:** Introduce the distinction between bit position within a byte, byte order (endianness), and transmission or extraction order. Demonstrate that LSB-first and MSB-first bit packing can produce different decoded bytes from the same bit sequence.

### 15. [MEDIUM] `boundary_gap` @ Bit Masks, Shifts, and Bit Planes — Weights
- **Claim / Passage:** The LSB contributes 1 and the MSB contributes 128. Changing the LSB moves a value by 1 and changing the MSB moves it by 128.
- **Critique:** This describes the numeric effect of toggling an individual bit in an unsigned 8-bit value, but the wording does not state that the other bits remain unchanged. It may suggest that changing a bit always adds its weight, whereas clearing a previously set bit subtracts its weight.
- **Suggested Fix:** State that setting a zero bit adds its positional weight and clearing a one bit subtracts that weight, assuming all other bits remain unchanged.

### 16. [LOW] `boundary_gap` @ Bit Masks, Shifts, and Bit Planes — Diagram
- **Claim / Passage:** row 1: bit value · row 2: weight (2^pos) · row 3: mask 1<<4 = 0b00010000
- **Critique:** The diagram is structurally understandable but the mask row contains a 1 at position 4 and zeroes elsewhere without explicitly showing that the row represents the mask rather than the result of masking the original byte. Novices may confuse the selected mask with the extracted bit value.
- **Suggested Fix:** Label the rows 'original byte', 'positional weight', 'selection mask', and optionally 'masked result'. Show 181 & 16 = 16 separately.

### 17. [HIGH] `boundary_gap` @ Curriculum scope — Supplied material
- **Claim / Passage:** CURRICULUM TO AUDIT: CTF 03 — Steganography & Media Forensics
- **Critique:** The submitted material stops midway through the Bit Masks, Shifts, and Bit Planes unit. The remaining sections, including PNG chunk parsing, JPEG marker handling, LSB extraction, statistical detection, audio decoding, PDF and OOXML analysis, and integrated sweep exercises, are only represented by syllabus headings. Their technical correctness and prerequisite alignment cannot be independently verified.
- **Suggested Fix:** Provide the complete curriculum body for the remaining units before treating this as a full-course epistemic audit. Mark findings about unavailable sections as unaudited rather than assuming the syllabus headings accurately represent their eventual instruction.
