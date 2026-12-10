## Deletion, Recovery, Carving, and Slack

### Advance Organizer

**Where you are:** Chapter 2 (Filesystem Internals), unit 10. You can already follow a name to its metadata record to its data (ch02.it01). You know the NTFS MFT record (ch02.it02) and the ext4 inode, extents, and journal (ch02.it03). In both, deletion flips an "allocated" flag and releases space, but does not erase it.

**Problem this unit solves:** The question is "what did the user exfiltrate, and when?", and the files you need are gone. You have two recovery routes, and they leave you with different evidence:

| Route | Starts from | You keep | You lose |
| --- | --- | --- | --- |
| **Metadata-based recovery** | A surviving metadata record (an MFT record or inode) marked unallocated | Name, parent directory, recorded timestamps, size, cluster list | Nothing, unless the clusters were reused |
| **Signature carving** | Raw bytes, using known file-start patterns (magic numbers) | Content only | Name, path, timestamps, and often the exact end of the file |

**Three new ideas (budget of 4, using 3):**

1. **Metadata recovery vs signature carving** and when to choose each.
2. **Slack and overwritten clusters**, meaning why recovered bytes can be wrong or partly someone else's.
3. **Scoped absence entry**, a written "not found" that states exactly where you looked.

**Environment (free, no hardware):** Kali rolling. `sleuthkit`, `foremost`, and `testdisk` (which provides `photorec`) install with `apt`. Record versions with `dpkg -l sleuthkit foremost testdisk`. **Artifact:** deleted files in the NIST CFReDS *Data Leakage Case* PC image (public, archived at cfreds.nist.gov).

> [!question] Entry Prediction  
> A Windows user deletes a 5,000-byte report. The disk uses 4,096-byte clusters, and nothing else has been written since. Which of these should still exist on disk: (a) the file name and parent folder, (b) the recorded timestamps, (c) the list of clusters holding the content, (d) the content bytes? Then: if you ignore the filesystem and scan raw bytes for a document signature, which of (a) to (d) can you get back?
>
> > [!check]- Answer & Why  
> > All four survive in the metadata route, because deletion only clears the allocated flag on the MFT record and releases the clusters. The record still holds the name, timestamps, and cluster list, and the clusters still hold the bytes until something reuses them. A raw scan gets only (d), and only part of it: the signature tells you where a file starts. It tells you nothing about what the file was called or when it was touched, because those live in the record, which carving never reads.

### Concrete-to-Abstract Model

**Concrete case.** One 5,000-byte file at 4,096 bytes per cluster occupies two clusters, 8,192 bytes. The bytes between the logical end of the file and the end of its last cluster are **slack**: space the file owns but does not use.

$$
\text{slack} = \left\lceil \tfrac{s}{c} \right\rceil \cdot c - s = 2 \cdot 4096 - 5000 = 3192 \text{ bytes}
$$

Here $s$ is the file size and $c$ the cluster size. Slack can hold leftovers from whatever occupied those clusters before. Whether it actually does depends on how the OS wrote the file, so test on your image rather than assume. [Inference]

**Structural diagram.**

```mermaid
flowchart TD
  A["Deleted file: what survives?"] --> B{"Is the metadata record still present and unallocated?"}
  B -->|"Yes"| C["fls shows name; istat shows cluster list"]
  C --> D{"Are those clusters still unallocated and unreused?"}
  D -->|"Yes"| E["icat gives intact content WITH name and recorded times"]
  D -->|"Partly"| F["icat gives mixed bytes: part yours, part another file"]
  D -->|"No"| G["Content gone; metadata alone still proves a file existed"]
  B -->|"No: record reused or wiped"| H["blkls to extract unallocated space, then foremost or photorec"]
  H --> I["Content only: offset, no name, no path, no times"]
```

**Invariant.** *Recovery quality equals the provenance that survives.* Each step down the diagram keeps less. A metadata-route file stays anchored to a path and a record. A carved file is anchored only to a byte offset in your image. Pick the route that keeps the most provenance, and write down what the other route could not tell you.

### Worked → Faded Practice + Misconception Repair

**Choice made:** metadata recovery first. **Rejected:** carving first. It is faster to run and finds files with no surviving record, but it discards name and time, which are exactly what "what, and when?" needs. Carving is the fallback when the record is gone.

**Honesty note.** This session had no network and did not have the NIST image, so none of the commands below were executed here. Rather than invent tool output, each block shows the *shape* of what the tool prints, taken from Sleuth Kit documentation. Your real output replaces it in your ledger. Placeholders `$IMG`, `$OFF`, `$REF` are values you read from your own run.

**Step 0: integrity witness (≈5 min).** Record the filename and published hash from the NIST case page, then compare.

```bash
# Kali rolling; sleuthkit, foremost, testdisk from apt (record versions)
dpkg -l sleuthkit foremost testdisk | tail -n 3
sha256sum "$IMG"      # must match the hash NIST publishes for this image file; if not, stop
```

**Step 1: locate the partition (≈5 min).**

```bash
mmls "$IMG"           # shape: slot, start sector, end sector, length, description
```

Pick the NTFS data partition; its start sector is `$OFF` (LBA → bytes: `$OFF × 512`).

**Step 2: list deleted names (≈10 min).**

```bash
fls -r -d -o "$OFF'' ''$IMG"   # -d = deleted entries only
```

*Shape:* lines like `-/r * <mft>-128-<id>: <name>`. The `*` marks an unallocated entry, and `<mft>` is the record number. A suffix `(realloc)` on the record number is, as I recall, how TSK flags a record that was reused for something else. [Unverified: confirm on your build.] A name with `(realloc)` should not be trusted to describe the record's current content.

**Step 3: read the record (≈10 min).** Choose a file relevant to the case, then:

```bash
istat -o "$OFF'' ''$IMG" "$REF"
```

*Shape:* a header with `Not Allocated File`, a block of recorded timestamps, and attributes. Check whether `$DATA` is resident or non-resident, and for non-resident files read the `Clusters:` list. **Report timestamp values as "recorded in the record" only.** What each one means comes next unit.

**Step 4: extract and hash (≈5 min).**

```bash
icat -o "$OFF'' ''$IMG" "$REF" > rec.bin
sha256sum rec.bin
```

**Why this order:** each command is cheaper than the next and discriminates before you spend time on it. Hashing the image comes first because nothing else is defensible without it.

> [!question] Faded Step  
> `rec.bin` is 20 KiB, but its hash matches none of your known intact copies. Twenty minutes have passed. Name one wrong hypothesis and the cheapest command that would kill it.
>
> > [!check]- Answer & Why  
> > **Hypothesis to test:** "the recovered content is the original file." The cheapest discriminating check is whether the clusters from Step 3's `Clusters:` list now belong to another file:
> >
> > 
> >
> > ```bash
> > ifind -o "$OFF'' -d <cluster> ''$IMG"   # finds the metadata record owning that cluster
> > ```
> >
> > If it returns a different, allocated record, those clusters were reused, so `rec.bin` is partly another file's data. A mismatched hash is therefore a *result*, not a failure: record the claim as unsupported or inferred, not observed. This is also the 20-minute re-triage trigger. If no hash matches a known file by then, stop recovering and decide whether to carve or report the limit.

**Failed path, killed.** *Hypothesis: "I recovered the file, so the user had it."* Run the carving fallback and see what you get:

```bash
blkls -o "$OFF'' ''$IMG" > unalloc.blk
foremost -t pdf,jpg,doc -i unalloc.blk -o carved/
```

*Shape:* output files named by sector offset (e.g. `00012345.jpg`), plus `audit.txt` listing offsets. The content may match your evidence file, but nothing in `carved/` records a path or a time. The claim "the user had this file" needs *whose* disk and *where on it* (a path in a user's folder), and carving gives neither. The hypothesis fails because that evidence is absent.

**Misconception repair.**

- **"Carving recovers names and dates."** It cannot, because names and dates are in metadata records that carving never reads. Foremost's only naming input is an offset.
- **"Recovery success means the user deleted it."** Recovery only shows the record was marked unallocated. It does not say who did it or why. The OS, an installer, or a cleanup routine can also delete files. The filesystem has no field for "who."

**Ledger entry (spiral: ch00.it04, claim–support–falsifier).**

| Claim (one testable sentence) | Status | Supporting artifact | Falsifying artifact |
| --- | --- | --- | --- |
| Record `$REF` named `<name>` existed under `<parent>` and is now unallocated | observed | `fls` line; `istat` header | Record shows different parent or `(realloc)` |
| `rec.bin` equals the original file | unsupported until hash matches | `sha256sum` match to known copy | `ifind` shows clusters reused |
| The user deleted it | unsupported | none in the filesystem | n/a: no artifact here can decide this |

**Scoped absence entry (new idea 3).** A bare "no other copies" is indefensible. Write the scope:

> *No carved JPEG or PDF in `unalloc.blk` matched `<hash>`. Scope: partition at sector `$OFF` of image `<sha256>`; unallocated space only; foremost `<version>`, types `pdf,jpg,doc`. Not covered: slack space, other partitions, formats outside the signature list, fragmented files.*

**Timebox:** 60 minutes total for a novice. **Re-triage if** no recovered hash matches any known file after 20 minutes.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(1) Explain:** In your own words, why can a metadata-recovered file support a claim about path and time while a carved file cannot?
>
> **(2) Transfer:** On an ext4 image, `fls -d` lists a deleted name, but `icat` on its inode returns empty output (recall ch02.it03: deletion clears the inode's pointers). Name the next artifact you would check, the route if it fails, and what the carved result could claim. Write the matching scoped absence if the carve finds nothing.
>
> > [!check]- Answer & Why  
> > **(1)** Name, parent, and timestamps live in the directory entry and metadata record. Metadata recovery reads that record, so the evidence carries a path and recorded times. Carving reads only content bytes, so it keeps no record-level fields.
> >
> > **(2)** Check the jbd2 journal next: it may hold an earlier copy of the inode block from before deletion, with the extent list intact (`jls` and `jcat` can list and read journal blocks). If no useful copy exists, extract unallocated blocks with `blkls` and carve. A carved file can support "this content existed on the disk" at best, status *inferred*, with no name, path, or time. If the carve finds nothing: *"No signature match for `<types>` in unallocated blocks of partition `<offset>`, image `<sha256>`, tool `<version>`. Not covered: journal beyond the blocks read, slack, fragmented files."* Because the evidence covers only part of the disk, "nothing found" here is a bounded result, not proof the file never existed.

### Retention Anchors

- **Core primitives:** metadata recovery (record → cluster list → bytes); signature carving (bytes → guessed file); slack (allocated but unused tail of a cluster); overwritten clusters (reused, so recovered bytes may be mixed); scoped absence entry (not found + where + how + what was not covered).
- **Causal edges:** deletion clears the allocated flag, so the record and clusters survive until reuse. Reuse breaks the link between record and content. A mismatched hash therefore points first at cluster reuse.
- **Decision rule:** record present means metadata first; record gone means carve, and say what carving cannot tell you.
- **Boundary conditions:** recovery shows existence, not a deleting user. Carving never recovers names or times. Absence means "not in this scope," not "never existed." Check `(realloc)` before trusting a name.
- **Spiral and next:** a recovered record gives you timestamp values, but what each field *means* is the question for ch03.it01 (MACB and super-timelines). Until then, quote them as "recorded values."
