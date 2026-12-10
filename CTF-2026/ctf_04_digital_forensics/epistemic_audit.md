# Epistemic Curriculum Audit: CTF 04 — Digital Forensics

> [!warning] Verdict: `WARN` (confidence: 0.96)
> Author: `claude` | Critic: `chatgpt` | Checked: `2026-12-04T16:43:50.787099+00:00`

## Executive Summary

The visible curriculum demonstrates strong forensic reasoning, practical evidence-integrity exercises, and generally sound technical explanations. However, it contains important boundary-condition omissions concerning ext4 journal suppression, hash guarantees, FAT timestamp interpretation, and read-only protection. The novice calibration is also insufficient: the stated prerequisite is substantially narrower than the shell, Linux administration, filesystem, and command-line knowledge required by the exercises. The submitted curriculum ends partway through the Time as Data unit, so this verdict covers only the supplied material.

## Findings

### 1. [HIGH] `boundary_gap` @ Evidence Integrity and Read-Only Handling — mount -o ro,noload
- **Claim / Passage:** noload means "do not process the journal." It lets the mount succeed on a dirty ext4 filesystem instead of failing.
- **Critique:** The explanation omits a critical consequence: suppressing journal replay can expose an inconsistent filesystem view. Metadata updates that would normally be recovered from the journal may not be visible, and directory or file metadata may be stale. A successful mount does not establish that the filesystem contents are logically consistent or complete.
- **Suggested Fix:** Explicitly explain that ro,noload prevents journal recovery but does not repair the filesystem. Warn that the resulting mounted view may be inconsistent or incomplete. Distinguish browsing a recovered filesystem from examining unreplayed filesystem structures, and recommend a separate working copy for any recovery experiments.

### 2. [HIGH] `prerequisite_leap` @ Evidence Integrity and Read-Only Handling — Advance Organizer
- **Claim / Passage:** You need: one Linux shell skill. A pipe (|) feeds one command's output into the next, and grep filters lines. Nothing else from the shell is new here.
- **Critique:** The exercises require substantially more than pipes and grep. Learners must understand shell variables, command substitution, redirection, quoting, file copying, command chaining, mount points, device paths, permissions, and command exit statuses. They also encounter filesystem creation, loop-device management, journal inspection, and E01 acquisition without introductory explanations. This is a significant prerequisite leap for novices.
- **Suggested Fix:** Add a short prerequisite laboratory covering basic shell commands, variables, command substitution, exit codes, sudo permissions, mount points, and loop devices. Annotate complex commands line by line and provide expected outputs and recovery instructions.

### 3. [HIGH] `technical_error` @ Evidence Integrity and Read-Only Handling — Protection Stack
- **Claim / Passage:** losetup -r sets the attach read-only. Even if a later step tries to write, the kernel refuses. This is your guarantee.
- **Critique:** The wording overstates the scope of the guarantee. A read-only loop device prevents writes through that particular block-device interface; it does not make the underlying image file globally immutable. Another process with write access to the image file could still modify it directly. The protection is also dependent on correctly attaching and mounting the intended image.
- **Suggested Fix:** Replace the unconditional guarantee with: "losetup -r blocks writes through this loop device." Explain that other access paths can still modify the backing image. Retain the independent baseline hash, access controls, and before/after verification.

### 4. [MEDIUM] `misconception` @ Evidence Integrity and Read-Only Handling — Why a Hash Can Serve as the Proof
- **Claim / Passage:** Equal hashes mean the bytes are, for practical purposes, identical. Different hashes mean at least one byte differs.
- **Critique:** The first statement is appropriately qualified, but the second is mathematically too absolute. Different hash outputs establish that the inputs differ, assuming deterministic hashing; equal SHA-256 outputs provide extremely strong practical evidence of equality, not a mathematical proof of byte-for-byte identity. This distinction matters in a curriculum emphasizing defensible claims.
- **Suggested Fix:** State that different SHA-256 outputs establish different inputs, while matching outputs provide overwhelming practical confidence that the inputs are identical, subject to the collision limitations of the algorithm.

### 5. [MEDIUM] `boundary_gap` @ Evidence Integrity and Read-Only Handling — E01
- **Claim / Passage:** It stores the data (optionally compressed) plus the case metadata and a hash of the contents.
- **Critique:** This description risks teaching that every E01 image necessarily contains a single complete, independently verifiable content hash. EWF supports different metadata and integrity mechanisms, and the presence and type of stored checksums depend on acquisition settings and implementation. Container integrity and acquired-data integrity are distinct claims.
- **Suggested Fix:** Explain the distinction between EWF chunk checksums, stored acquisition hashes, and the SHA-256 hash of the complete logical image contents. State which mechanisms the demonstrated ewfacquire and ewfverify commands actually use.

### 6. [MEDIUM] `boundary_gap` @ Evidence Integrity and Read-Only Handling — Worked Example, Step 1
- **Claim / Passage:** needs_recovery plus a non-zero journal start means unapplied journal content exists. That is the trigger condition for a write-on-mount.
- **Critique:** The explanation presents journal state as a simple deterministic indication of what will happen during mounting. Filesystem recovery behavior depends on the filesystem state, journal contents, mount options, and kernel implementation. The presence of recovery indicators does not establish that every attempted read-only mount will successfully replay or that every dirty filesystem behaves identically.
- **Suggested Fix:** Describe these values as indicators that journal recovery may be required. Explain that actual behavior must be established from filesystem metadata, kernel messages, mount results, and independent hash verification.

### 7. [MEDIUM] `prerequisite_leap` @ Evidence Integrity and Read-Only Handling — Worked Example
- **Claim / Passage:** printf 'jo\njw -b 300 /dev/zero\njc\n' > cmds.txt; debugfs -w -f cmds.txt dirty.img
- **Critique:** The learner is expected to construct a dirty ext4 journal using specialized debugfs commands without explaining their purpose, syntax, or prerequisites. This is particularly difficult because the command sequence is not ordinary filesystem administration and depends on the exact debugfs command implementation and journal behavior.
- **Suggested Fix:** Document the meanings and syntax of jo, jw, and jc, verify that the commands are supported by the stated e2fsprogs version, and provide a validation procedure demonstrating the intended journal state. Include an alternative prebuilt dirty image if the construction fails.

### 8. [MEDIUM] `boundary_gap` @ Evidence Integrity and Read-Only Handling — Image vs File Copy
- **Claim / Passage:** An image is a bit-for-bit copy of the whole disk (raw dd format, or the E01 container used by forensic tools).
- **Critique:** The explanation conflates a physical disk image, a logical volume image, a partition image, and a filesystem-level acquisition. These can cover different byte ranges and different amounts of source information. E01 is also a container format rather than necessarily a raw bit-for-bit file representation.
- **Suggested Fix:** Distinguish physical disk images, partition images, logical acquisitions, and filesystem-level copies. Explain that the acquisition scope determines which unallocated sectors, partition tables, hidden areas, and other structures are preserved.

### 9. [MEDIUM] `boundary_gap` @ Evidence Integrity and Read-Only Handling — The Real Artifact: NIST CFReDS Hacking Case
- **Claim / Passage:** md5sum SCHARDT.00*; sha256sum SCHARDT.00* | tee schardt.sha256
- **Critique:** The wildcard approach hashes individual matching segments, not necessarily the complete logical evidence image as reconstructed by the E01 acquisition software. It also assumes the segment naming pattern and current working directory are correct. Comparing individual segment hashes against published whole-image hashes would produce misleading results.
- **Suggested Fix:** Explain the difference between segment-level and logical-image hashes. Show how to identify all evidence segments and use the appropriate EWF tooling to verify the complete acquired image against the publisher's documented checksum. Clearly label locally calculated segment hashes.

### 10. [MEDIUM] `prerequisite_leap` @ Evidence Integrity and Read-Only Handling — E01 Acquisition
- **Claim / Passage:** ewfacquire -u -t lab -c none -C case1 -D "lab img" -e shide -E ev1 -N notes -m fixed -M logical -f encase6 -S 1.5GiB -d sha256 -b 64 dirty.img
- **Critique:** The command introduces numerous specialized EWF options without explaining their meanings. A novice cannot independently determine whether the output is a valid acquisition, whether the intended hash algorithm is supported, or whether the selected acquisition parameters are appropriate.
- **Suggested Fix:** Add an option-by-option explanation, clarify the distinction between acquisition metadata and acquisition behavior, and show the output-file naming and verification process. Include a version-specific command reference and a check that the selected hashing algorithm is supported.

### 11. [MEDIUM] `boundary_gap` @ Time as Data: Epochs, Zones, and Skew — Concrete-to-Abstract Model
- **Claim / Passage:** FAT stores the machine's local clock reading with no zone information.
- **Critique:** The simplification is directionally correct but insufficient for defensible timestamp interpretation. FAT timestamps have multiple fields with different precision and semantics. Last-write time has two-second resolution, creation time has additional subsecond information, and access time is generally represented as a date rather than a complete time. FAT does not record the timezone offset needed to independently convert its local timestamp into UTC.
- **Suggested Fix:** Introduce FAT creation, modification, and access timestamp fields separately. Explain their precision and the missing timezone metadata. Warn that interpreting historical FAT timestamps may require reconstructing the system's timezone and daylight-saving configuration at the time of the event.

### 12. [MEDIUM] `misconception` @ Time as Data: Epochs, Zones, and Skew — Entry Prediction
- **Claim / Passage:** NTFS stores its timestamp as UTC, so file A decodes to about 22:48. FAT stores the machine's local clock reading with no zone information, so file B decodes to about 17:48.
- **Critique:** The example is useful, but it risks implying that every timestamp field on both filesystems has identical semantics. NTFS has multiple timestamp fields, and FAT fields have different precision and meanings. Furthermore, a FAT timestamp cannot independently establish that the machine was actually configured for CDT when the file was written.
- **Suggested Fix:** Specify the exact timestamp fields being compared, such as NTFS Last Modification Time and FAT Last Modification Time. Label the CDT configuration as an externally established assumption rather than information recovered from the FAT timestamp itself.

### 13. [MEDIUM] `boundary_gap` @ Time as Data: Epochs, Zones, and Skew — Clock Skew
- **Claim / Passage:** Clock skew as a bounded, measurable error.
- **Critique:** The advance organizer introduces bounded clock skew but does not yet establish the conditions needed to justify a bound. A clock offset measured from one synchronization event does not automatically establish the offset at an earlier forensic event. Drift, timezone changes, daylight-saving transitions, virtualization, and manual clock adjustments can invalidate a constant-offset assumption.
- **Suggested Fix:** Introduce clock offset and clock drift as separate concepts. Explain how multiple synchronization observations establish a defensible uncertainty interval and why a single observation cannot necessarily be extrapolated backward.

### 14. [LOW] `prerequisite_leap` @ Time as Data: Epochs, Zones, and Skew — Advance Organizer
- **Claim / Passage:** Hexdump and struct layout (CTF 01): a field is a run of bytes at a known offset, and struct.unpack turns it into a number.
- **Critique:** This assumes the learner remembers the earlier CTF 01 material and can recognize byte order, integer signedness, and field width. These are essential to correctly decoding FILETIME and Unix timestamps.
- **Suggested Fix:** Add a compact refresher showing little-endian and big-endian interpretation, unsigned 64-bit integers, and an actual FILETIME byte-decoding example. Explicitly identify the required struct format characters.

### 15. [LOW] `boundary_gap` @ Time as Data: Epochs, Zones, and Skew — Epoch Conversion
- **Claim / Passage:** The gap between the two epochs is a fixed 11,644,473,600 seconds.
- **Critique:** The numerical difference is correct, but the curriculum should clarify that this is the difference between the Unix and Windows FILETIME epoch origins, not a universal conversion formula for arbitrary timestamp representations. FILETIME uses 100-nanosecond intervals, so unit conversion must also be applied.
- **Suggested Fix:** Include the explicit conversion formula: Unix seconds = FILETIME ticks / 10,000,000 - 11,644,473,600. State that this assumes a valid FILETIME value and does not itself perform timezone conversion.

### 16. [LOW] `boundary_gap` @ Evidence Integrity and Read-Only Handling — Faded Example
- **Claim / Passage:** sha256sum case2.img work.img: both hashes should equal case2.before.
- **Critique:** The exercise asks learners to compare multiple hashes but does not demonstrate how to interpret the two output lines or distinguish a successful comparison from a merely successful command execution. The expected result also depends on the assumption that the original was not modified independently.
- **Suggested Fix:** Show a sample baseline and final output, explain the meaning of each filename and digest, and include an explicit comparison using cmp or a scripted checksum comparison. State the assumption that the original remains protected throughout the exercise.

### 17. [LOW] `prerequisite_leap` @ Evidence Integrity and Read-Only Handling — Environment and Versions
- **Claim / Passage:** The commands below were run for this unit in an Ubuntu 24.04.5 LTS container. Ubuntu is Debian-family, and these tools have the same names in Kali.
- **Critique:** Matching command names does not guarantee matching behavior. Package versions, kernel configuration, default mount behavior, filesystem driver behavior, and EWF implementations can differ. The stated environment also does not explain the privileges and capabilities required to execute the exercises.
- **Suggested Fix:** Identify the required privileges, kernel capabilities, and expected environment configuration. Distinguish commands that are portable from behavior that is version-dependent, and provide verification steps for Kali rolling.
