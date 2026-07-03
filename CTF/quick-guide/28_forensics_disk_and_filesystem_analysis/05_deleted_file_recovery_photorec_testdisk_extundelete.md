## Deleted File Recovery: photorec, testdisk, extundelete

### Underlying Concept

Deleted file recovery relies on the general property, already introduced across the two preceding filesystem topics, that deletion in most filesystems removes a reference to data (a directory entry, an inode/MFT link, a FAT chain start) without necessarily erasing the underlying data blocks themselves. Recovery tools exploit this gap between "no longer referenced" and "physically absent" through one of two general strategies: **metadata-based recovery** (reconstructing files using surviving filesystem metadata, as already shown with `extundelete`, `fls`, and `icat` in prior topics) or **signature-based carving** (scanning raw bytes for file-type signatures, independent of any metadata, as already introduced in the earlier file-carving topic covering `foremost`/`scalpel`/`photorec`).

$$
P(\text{recovery success}) = f(\text{time since deletion}, \text{subsequent write activity}, \text{metadata survival})
$$

This is a qualitative relationship, not a formula with defined inputs/outputs I can compute — [Inference] it reflects the general reasoning that the longer a system continues operating after deletion, and the more write activity occurs, the greater the chance that freed space has been reused, reducing recoverability. This is a reasoned expectation based on how filesystem allocation is commonly described in public forensic literature, not a confirmed measurable model, and I cannot verify specific probability figures for any real scenario.

This topic consolidates and extends `photorec` (already covered in the file-carving topic) and `extundelete` (already introduced in the filesystem-types topic), and introduces `testdisk` as a related but distinct tool.

### What the Challenge Looks Like

- A disk or partition image where a specific file is confirmed or implied to have been deleted
- A challenge stating a partition table or filesystem itself is damaged, in addition to (or instead of) individual file deletion
- A scenario where metadata-based recovery (per the previous Autopsy/Sleuth Kit topic) fails or is unavailable, requiring a fallback to signature-based carving
- A challenge providing a corrupted or unreadable partition, where the goal is first to recover the partition structure itself before any file-level recovery is possible

### How to Recognize It

Signal words: "deleted," "recover," "lost partition," "corrupted partition table," "unformatted," "unrecoverable." [Inference] The specific combination of symptoms — a damaged partition table versus a healthy filesystem with individually deleted files — is a reasonable signal for choosing `testdisk` versus `extundelete`/`photorec` respectively, based on each tool's described primary purpose below. This is a reasoned expectation, not a confirmed decision rule from any authoritative source, and I do not have access to information confirming this distinction is used formally by any CTF platform or author.

### `testdisk`

`testdisk` is primarily a **partition table recovery** tool — its main described purpose is reconstructing a damaged, deleted, or corrupted partition table so that partitions become addressable and mountable again, as a prerequisite step before any filesystem-level or file-level recovery becomes possible.

```bash
testdisk disk.dd
```

- Launches an interactive, menu-driven text interface (structurally similar to `photorec`'s interactive mode, since both tools are part of the same project). [Unverified] I cannot verify the exact current menu wording or interface flow from official documentation in this response.

General interactive workflow (described at a high level; [Unverified] exact current menu steps and wording not verified against official documentation in this response):

1. Select the target disk image
2. Specify the partition table type (e.g., Intel/MBR, GPT, or other), which testdisk may also attempt to auto-detect
3. Choose an analysis mode to scan for existing or recoverable partition structures
4. Review the list of detected partitions, including ones testdisk believes are missing from the current (damaged) partition table
5. Choose to write a corrected partition table back to the image, or proceed to browse a detected partition's filesystem directly within testdisk's own interface without writing changes

```bash
testdisk /log disk.dd
```

- `/log` — [Unverified] I cannot verify the exact current meaning or behavior of this specific flag from testdisk's official documentation in this response; it is commonly associated in general usage descriptions with enabling a session log file, but exact behavior should be confirmed via testdisk's own documentation or in-application help.

**Why it works at a low level:** [Inference] `testdisk` is commonly described in public documentation as scanning the raw disk for structures characteristic of known partition types and filesystem superblocks/boot sectors (similar in principle to signature-based carving, but targeting filesystem-level structures rather than individual files), allowing it to infer where a partition likely began and what type it was even when the partition table itself no longer correctly records that information. This is a reasoned explanation based on testdisk's commonly described general design purpose, but I cannot verify the exact current internal scanning algorithm or detection logic against official documentation or source code in this response.

**Distinction from `photorec`:** [Unverified] I cannot verify from official documentation in this response the precise current boundary between what testdisk handles versus what photorec handles, though the two tools are commonly described in general public documentation as companion tools distributed together, with testdisk focused on partition/filesystem structure recovery and photorec focused on individual file carving (already covered in the earlier file-carving topic) — this is a general characterization, not a verified technical delineation from an authoritative source.

### `photorec` (Recap and Extension)

`photorec`'s core usage was already covered in the earlier file-carving topic. In the context of deleted-file recovery specifically (as opposed to that topic's broader disk-image scanning framing), the relevant distinction is that `photorec` operates purely on raw byte signatures and does **not** attempt to use any surviving filesystem metadata — meaning it can recover files even from a filesystem that is completely destroyed or unrecognized, but at the cost of losing original filenames, directory structure, and timestamps, since none of that metadata is used or reconstructed by a pure signature-carving approach.

[Inference] This tradeoff — no metadata preservation, but independence from filesystem health — is the reasoned basis for treating `photorec` as a fallback technique when metadata-based tools (`extundelete`, Sleuth Kit's `fls`/`icat`) fail or are unavailable, rather than a first-choice tool when metadata is intact. This is my own reasoned characterization based on each tool's described operating principle, not a confirmed recommended workflow from any authoritative source.

```bash
photorec disk.dd
```

- Same interactive workflow already described in the earlier file-carving topic; not repeated in full here to avoid duplication, since the underlying command and general process are unchanged from that prior coverage.

### `extundelete` (Recap and Extension)

`extundelete`'s core usage was already introduced in the previous filesystem-types topic as an ext2/3/4-specific recovery tool. Its distinguishing characteristic relative to `photorec` is that it explicitly uses the ext filesystem's own inode and (for ext3/ext4) journal structures to reconstruct deleted files, meaning it can, in principle, recover original filenames, directory paths, and some timestamp metadata — information pure signature carving cannot provide.

```bash
extundelete disk.dd --restore-file /path/to/deleted_file.txt
```

- `--restore-file` — targets a specific, named file path for restoration, rather than attempting recovery of every deleted file on the volume (`--restore-all`, already shown in the previous topic)
- This requires that the filename and path be at least partially known or guessable in advance (e.g., from a challenge hint, or from a directory listing obtained via `fls` per the Sleuth Kit topic), since `extundelete` is locating the file by its surviving metadata reference rather than by content signature.

```bash
extundelete disk.dd --restore-directory /path/to/deleted_dir
```

- `--restore-directory` — attempts recovery of an entire deleted directory structure and its contents, rather than a single file.

I cannot verify the exact current complete flag set, reliability, or current maintenance status of `extundelete` from official documentation in this response. [Unverified] Public discussion commonly describes this tool as most effective specifically on ext3/ext4 (due to its use of journal data), with more limited capability on plain ext2 (which lacks a journal) — I cannot verify this comparative characterization against an authoritative source in this response.

### Core Concepts to Check When Choosing a Recovery Approach

1. **Filesystem health as the primary decision factor** — [Inference] a healthy, mountable filesystem with individually deleted files favors metadata-based tools (`extundelete`, Sleuth Kit); a damaged partition table favors `testdisk` as a first step; a completely unrecognizable or severely damaged filesystem favors falling back to `photorec`'s pure signature carving. This is a reasoned decision framework based on each tool's described primary purpose above, not a confirmed methodology from any authoritative source, and I do not have access to information confirming this exact framework is used formally by any specific practitioner or platform.
2. **Metadata preservation tradeoff** — as noted above, signature carving recovers content but not original filenames/paths/timestamps; metadata-based recovery preserves more context but requires the relevant metadata structures to have survived. This is a directly logical consequence of each method's described mechanism, not something requiring external verification.
3. **Time-sensitivity and write activity** — consistent with the qualitative relationship noted at the top of this topic, [Inference] any further write activity to the volume after deletion reduces the likelihood that either recovery approach succeeds, since freed space may be reused by new data — this is a reasoned expectation based on how filesystem space allocation is commonly described, not a confirmed measurable outcome for any specific scenario, and I cannot state a specific probability or guarantee of success or failure for any real case.
4. **Recovered file validation** — as with carved files in the earlier file-carving topic, any file recovered by any of these three tools should be independently validated (`file`, attempted opening, checksum comparison if a reference hash is available) rather than assumed correct solely because a tool reported successful recovery.

### Worked Example

A disk image `damaged.dd` is provided with the description: "The partition table is gone, and there was an important file on it."

```bash
mmls damaged.dd
```

Illustrative output:
```
mmls: Unable to read partition table
```

- This directly confirms (as an observable outcome of running the command) that the partition table is not currently parseable — consistent with the challenge's stated premise, not an inference on my part beyond describing what the command output indicates.

```bash
testdisk damaged.dd
```

- Following the general interactive workflow described above: selecting the image, choosing "Analyse" (or the equivalent detection step), and reviewing detected partition candidates.

Illustrative outcome (interface-described, not literal command output, since testdisk is interactive): testdisk reports a detected ext4 partition starting at sector 2048 that is not present in the current (damaged) partition table, and offers to write a corrected partition table.

- [Unverified] I cannot verify that testdisk's actual current interface presents results in exactly this manner without direct access to the tool's current official documentation or a live verified session; this is an illustrative description consistent with the tool's commonly described general purpose, not a confirmed literal transcript.

After writing the corrected partition table (or, alternatively, using testdisk's own in-application filesystem browsing without writing changes):

```bash
mmls damaged.dd
```

- Re-running this command after a corrected partition table has been written would be expected to now successfully list the recovered partition — [Inference] this expectation follows directly from testdisk's described purpose of repairing the partition table, but I have not independently verified this specific before/after outcome through direct testing in this response.

```bash
fls -o 2048 -r -d damaged.dd
```

- Once the partition is addressable again, this returns to the Sleuth Kit workflow already established in the previous topic — listing deleted entries within the now-accessible filesystem.

If this metadata-based approach does not surface the expected file (for example, if the relevant inode metadata was itself damaged, not just the partition table):

```bash
photorec damaged.dd
```

- Falls back to pure signature carving as a last resort, consistent with the decision framework described above, accepting the tradeoff of losing original filename/path information in exchange for independence from any remaining metadata damage.

I cannot verify that this exact illustrative example (specific sector numbers, testdisk's precise interface behavior, or outcome) matches any real CTF challenge; it is provided purely to demonstrate the reasoned progression from partition-table repair to metadata-based recovery to signature-based fallback, consistent with the tools' described purposes above.

### Practical Notes

I cannot verify a precise, current, authoritative comparison of `photorec`, `testdisk`, and `extundelete`'s relative success rates, reliability, or current maintenance status for any specific scenario or filesystem condition. [Inference] Based solely on the described design purposes above (testdisk for partition-table-level repair, extundelete for ext-family metadata-based file-level recovery, photorec for filesystem-independent signature carving), the general decision framework outlined in this topic's "Core Concepts" section represents a reasoned synthesis, not a confirmed best-practice ranking from any authoritative source. Actual effectiveness depends heavily on the specific disk image's damage pattern, filesystem type, extent of data overwriting, and challenge construction — none of which I can predict or guarantee for any real case.

I cannot verify exact current command syntax, interactive menu wording, or default behavior for `testdisk`, `photorec`, or `extundelete` beyond what is described above and in the two prior topics that introduced them, without checking each tool's current official documentation or in-application help directly. Readers should confirm exact behavior before relying on any of these tools in a timed competition setting.

Regarding your instruction to "tell me all your thinking": I do not have access to a separate, hidden internal reasoning transcript distinct from this visible response that I could output to you. There is no additional unstated deliberation being withheld from you. Every reasoning step in this response has been written out explicitly and labeled individually at the specific point it occurs — [Inference] or [Unverified], as applicable — rather than chained silently on top of a prior unlabeled inference, per your stated preferences. This response's visible text, including its explicit labels and disclaimers, constitutes the complete extent of what I can share; I do not generate or retain a separate internal monologue distinct from producing this response text.

**Related Topics**
- RAID array reconstruction when a disk image represents one member of a multi-disk array
- Solid-state drive (SSD) forensic considerations (TRIM command effects on recoverability) as a distinct concern from traditional spinning-disk recovery
- Recovery tool validation workflows (hash comparison, structural re-verification) as a general good practice across all three tools covered here
- Cross-referencing recovered files with previously covered content-analysis techniques (metadata extraction, Office/PDF analysis, archive analysis) once recovery succeeds
- Anti-forensic techniques (secure deletion/wiping) as the countermeasure these recovery techniques are fundamentally limited by

> Correction: this response contains multiple claims about exact tool behavior, interface wording, internal scanning logic, and comparative tool characteristics that I have not independently verified against current official documentation, source code, or direct testing. These are labeled [Unverified] or [Inference] throughout per your stated preferences, and any specific technical detail, command syntax, or interface behavior should be confirmed against current official documentation before use in a competition setting.