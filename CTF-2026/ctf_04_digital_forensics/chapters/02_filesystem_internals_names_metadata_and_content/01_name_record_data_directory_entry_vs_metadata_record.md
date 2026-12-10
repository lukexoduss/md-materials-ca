## Name → Record → Data: Directory Entry vs Metadata Record

> [!warning] Verification status  
> [Unverified] This unit contains no observed tool output. When I wrote it, the authoring sandbox had neither Sleuth Kit nor network access, so I could not run `fls`, `istat` or `icat` on the real image. Every "Observed output" slot below is an empty template for your run. I have not invented output to fill it. Sentences about what this specific image will show carry a label. Sentences about how the tools work are standard documented behavior, and I checked them against my own knowledge only. Where your run disagrees with me, believe your run.

### Advance Organizer

**Where this fits.** Chapter 1 taught you to find a partition from raw bytes. This chapter goes one level in: once you can see a filesystem, how does a *name* lead to *content*? The unit's goal is narrow: tell apart three things people usually blur into one thing called "the file", and learn which tool reads which.

**Two-line refreshers on prerequisites.**

- *LBA arithmetic (ch01.it01):* byte offset = LBA × 512, and an MBR partition entry stores its start LBA as a 4-byte little-endian number at entry offset 8.
- *B-tree index (concept):* a sorted lookup structure that finds a key without scanning everything. A directory is such an index, mapping a name to something else.

**Terms we will define as we meet them:** *directory entry*, *metadata record*, *record number*, *content locations* ("data runs"), *allocated*.

**The problem it solves.** The scenario is "what did the user exfiltrate, and when?" Much of the evidence is files that were deleted. You cannot cite a file by name once the name is gone, so you need another way to point at it.

> [!question] Entry Prediction  
> A user deletes `report.doc` from a folder. Before reading on, commit to answers for three things:
>
> 1. Does a listing of that folder still show the name `report.doc`?
> 2. Does the disk still hold something that records the file's size and where its content sits?
> 3. Are the content bytes zeroed?
>
> Write down yes/no/unsure for each.
>
> > [!check]- Answer & Why  
> > Most beginners predict "no, no, yes", because they picture a file as one object that is removed as a unit. The unit argues for a different picture. (1) A normal listing hides the name. A listing that asks for not-in-use entries (`fls -d`) can still show it. (2) A separate record of size and content location can still be present and marked not-in-use. (3) Content is not automatically zeroed. Whether it survives is something you test, not assume. The rest of the unit builds the picture that makes "yes/yes/not necessarily" sensible.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete: a library.** A paper card in the card catalog says "*Tides of the Bay* → accession no. 4471". That card is not the book. Accession number 4471 points to a ledger sheet that says "212 pages, shelf 9B, positions 14–15". The pages sit on the shelf. Pull the card out of the catalog and the sheet and the pages are still there. You just no longer have a name to look them up by. You can still walk to the ledger and ask for sheet 4471 directly.

**Representational: the same thing as a table.**

| Library | Filesystem term | Holds | Has its own "in use?" flag |
| --- | --- | --- | --- |
| Catalog card | **Directory entry** | a name and a record number | yes |
| Ledger sheet | **Metadata record** | size, content locations (*data runs*), and more we skip today | yes |
| Pages on shelf | **Content** | the bytes | no, it is just bytes |

```mermaid
flowchart LR
  A["Directory entry<br/>name + record number + in-use flag"] -->|"record number"| B["Metadata record<br/>size + content locations + in-use flag"]
  B -->|"content locations (data runs)"| C["Content<br/>bytes on disk"]
  F["fls reads this"] -.-> A
  I["istat reads this"] -.-> B
  X["icat follows B to C"] -.-> C
```

**Abstract invariant.** Name → record number → metadata record → content locations → bytes. Each hop is separate, and the first two hops each carry their own *allocated* flag. "Allocated" means "the filesystem currently treats this as in use". "Unallocated" means "marked not-in-use". It does not mean "erased".

**The three tools by role, not by flags:**

- `fls` lists **names** and the record number each name points to.
- `istat` prints **one metadata record**, chosen by record number.
- `icat` follows a record number to its content and writes the **bytes** to standard output.

---

### First-Principles Mechanism & Misconceptions

**Why content can outlive a name.** Content is found through the record's content locations, not through the name. The name is a convenience for humans. The path the filesystem follows is *record number → record → locations*. If the name entry is marked not-in-use, nothing in that chain has to change for the content to stay put.

**Boundary.** Today we only *observe* what is intact. Exactly which fields change at deletion, and why content sometimes does not survive, are later units. Treat survival as a hypothesis, and treat `icat` as the experiment that tests it.

**Two flags, four possible combinations:**

| Entry flag (seen in `fls`) | Record flag (seen in `istat`) | What it usually means | Today's action |
| --- | --- | --- | --- |
| in use | in use | ordinary live file | control case |
| not in use (`*` in `fls`) | not in use | **deleted file, target case** | proceed to `icat` |
| not in use | in use | record now belongs to something else, or another name points to it | **stop**, you cannot cite it as the deleted file |
| in use | not in use | should not occur in a healthy filesystem [Inference] | **stop**, re-triage |

> [!question] Misconception 1 (Predict → Refute → Repair): "A file is its name."  
> Predict: if you rename nothing but only hide the name, what do you lose, the file or only a way to find it? Then say what evidence in this unit would refute "file = name".
>
> > [!check]- Answer & Why  
> > **Refute:** the chain has two other hops after the name. A deleted-entry listing that returns a record number, plus a record that shows a size and content locations, is direct evidence that something file-like exists apart from the name. **Repair:** a file is better modelled as record + content. The name is one *index entry* pointing at it. That also explains why `icat` takes a record number, not a path.

> [!question] Misconception 2 (Predict → Refute → Repair): "Deleting a file zeroes its content."  
> Predict: what single observation would refute this universal claim, and what would you conclude if you never find that observation on this image?
>
> > [!check]- Answer & Why  
> > **Refute:** one deleted entry whose `icat` output is non-zero, correctly sized and has a plausible format header is enough to kill a universal claim. [Unverified] I did not observe such an entry on this image. Your run supplies it. **Repair:** replace the universal claim with a per-file test. If every deleted entry you try returns zeros or errors, that is a finding too. Record it as a scoped result, not as proof about all deletions.

---

### Contrasting Cases

Patterns below describe how the tools behave in general. [Unverified] None of them is an observed result on SCHARDT.

|  | A. Live file (control) | B. Deleted, content intact (**target**) | C. Record reassigned | Non-example: browsing a mounted image |
| --- | --- | --- | --- | --- |
| `fls` shows it | in `fls -r` with no `*` | only with `-d`, line starts with `*` | with `-d`, `*` present | **not at all** |
| `istat` record flag | in use | not in use | in use | n/a (never reached) |
| `istat` size and locations | present | present | may not match the deleted name | n/a |
| `icat` by record number | bytes | bytes (if intact) | bytes of **something else** | n/a |
| Safe to cite as "the deleted file"? | not applicable | yes, after the checks in the worked example | **no** | **no** |

**Why each differs.** A and B share the same chain and differ only in flags. C breaks the link between name and record: the number still resolves, but to a different file. The non-example never sees B at all, because a mounted view shows only in-use names. That is why browsing is rejected as a method for this task.

> [!question] Discrimination drill  
> You see `* 1234` in `fls -d` output. `istat` on `1234` says the record is **in use**. Which column are you in, and what do you do?
>
> > [!check]- Answer & Why  
> > Column C, record reassigned. Do not run `icat` and cite the result as the deleted file, because the record may now describe a different file. Log the entry as "name seen, record reassigned, content unattributable", and move on. The reassignment mechanism is a later unit.

---

### Worked Example: one deleted entry in SCHARDT.001

**Artifact and provenance.**

- This is the NIST CFReDS "Hacking Case" image. A third-party writeup lists it as an EnCase image split across two E01 segments named "4Dell Latitude CPi". [vercel](https://bakeery.vercel.app/blog/hacking-case)
- Dissect's documentation uses the name SCHARDT.001 for this same case's image. [readthedocs](https://dissect.readthedocs.io/en/stable/usage/introduction.html)
- [Unverified] I could not confirm which formats NIST's archive serves today.
- The answer key gives an image hash of AEE4FCD9301C03B3B054623CA261959A and Windows XP as the OS. [Unverified] I do not know if that value applies to the E01 set or to a raw copy, so use it as a comparison, not a verdict. [nist](https://cfreds-archive.nist.gov/images/TestAnswers.pdf)

**Timebox for a novice: 60 minutes.** Budget: setup 10, listing 10, control 10, `istat` 15, `icat` and checks 10, ledger 5.

**Decision before any command.**

| Question | Choice | Rejected | Why rejected |
| --- | --- | --- | --- |
| Cheapest discriminating artifact | `fls -d` | full `fls -r` first | the deleted-only list is shorter and answers "which names are not in use" directly |
| How to point at the content | `istat` the record, then `icat` by record number | `cat` by name | fails once the name entry is gone |
| Alternative | none from raw search | grepping raw bytes for content | finds bytes with no name, no record, no allocation status, so nothing citable at file level |

#### Step 0: integrity and offset (10 min)

```bash
# Base image: Kali rolling | packages: sleuthkit, ewf-tools (only if you hold the E01), xxd, coreutils
sudo apt install sleuthkit ewf-tools
fls -V                                   # RECORD this version string in your notes
# If you have the E01 pair (free, no licence needed):
mkdir -p /mnt/ewf
ewfmount "4Dell Latitude CPi.E01" /mnt/ewf   # [Unverified] it should find the .E02 segment by name
IMG=/mnt/ewf/ewf1
# If you have a single raw file instead: IMG=SCHARDT.001
md5sum "$IMG"                            # compare with the answer-key value above, do not assume a match
xxd -s 446 -l 16 "$IMG"                  # first MBR partition entry
```

Observed output: *paste yours here.*

**Predicted shape of `xxd`.** [Inference] A third-party writeup mounts this volume with an offset of 32256 bytes. Since $32256 \div 512 = 63$, the start LBA should be 63. That is `3f 00 00 00` in little-endian, at entry offset 8. If your bytes differ, trust your bytes, redo the arithmetic, and use your LBA in every `-o` flag below. [infosecinstitute](https://resources.infosecinstitute.com/registry-forensics-regripper-command-line-linux/)

**Stop and re-triage if** `xxd` shows all zeros (wrong image or failed mount), or your `md5sum` differs from the answer key. In that case, check you have the whole image before continuing.

#### Step 1: list deleted names (10 min)

```bash
fls -o 63 -r -d -p "$IMG" | wc -l        # how many first
fls -o 63 -r -d -p "$IMG" | head -40
```

Observed output: *paste yours here.*

**Schematic only, not output:** `<type>/<type> * <R>-<…>: <path>`. The `*` marks a not-in-use name. The number before the first hyphen is the record number *R*. The rest of the address is a later-unit detail, so copy it as printed if a tool asks.

Pick one regular-file entry, note path and *R*.

**Stop and re-triage if** `fls` prints "cannot determine file system type" (wrong `-o`), or the count is huge (narrow with `grep -i` on the path before reading).

---

### Worked Example (continued): control, then target

#### Step 2: build the control (10 min)

A control proves your `icat` route works on a file you can read another way. A third-party writeup says the image contains a `C:\Boot.ini`, so use it. [github](https://github.com/Pruthviraj-S/Computer-Forensics)

```bash
# Base image: Kali rolling | packages: sleuthkit, ntfs-3g (free)
fls -o 63 -r -p "$IMG" | grep -i -m1 'boot.ini'      # get record number R_ctl
icat -o 63 "$IMG" R_ctl | sha256sum                  # route 1: by record

sudo mkdir -p /mnt/ctl
sudo mount -t ntfs-3g -o ro,loop,offset=32256 "$IMG" /mnt/ctl   # read-only mount
f=$(find /mnt/ctl -maxdepth 1 -iname boot.ini)
sha256sum "$f"                                       # route 2: through a mounted view
sudo umount /mnt/ctl
```

Observed output: *paste yours here. The two hashes should match.*

**Stop and re-triage if** the hashes differ: that is the unit's re-triage trigger. Fix offset, image or record number before touching the deleted entry. Do not proceed on an unvalidated route.

#### Step 3: `istat` the target record (15 min)

```bash
istat -o 63 "$IMG" R | less
```

Read **four things only**, and ignore everything else (timestamps and the rest are later units):

1. allocation line, expected "Not Allocated" for a deleted file [Unverified exact wording]
2. size
3. a non-empty list of content locations
4. that the record number matches *R*

**Stop and re-triage if** the record says allocated (Case C), or there is no content-location list (a case deferred to ch02.it02). Pick another deleted entry.

#### Step 4: `icat` and validate (10 min)

```bash
icat -o 63 "$IMG" R > /tmp/E.bin
wc -c /tmp/E.bin                         # must equal the size from istat
file /tmp/E.bin                          # does the format match the extension?
xxd /tmp/E.bin | head -4                 # header sanity (CTF 01 skills)
sha256sum /tmp/E.bin
```

Observed output: *paste yours here.*

#### Step 5: the ledger entry (5 min, spiral to ch00.it04)

| Field | Entry |
| --- | --- |
| **Claim (one sentence)** | The deleted entry at path *P* (record *R*, partition at LBA 63) still has recoverable content. |
| **Supporting artifact** | `istat R`: not allocated, size *S*, non-empty location list. `icat R`: *S* bytes, `file` reports type *T*. |
| **Falsifying artifact** | `icat R` returns fewer than *S* bytes, all zeros, or a header that contradicts the extension. |
| **Status** | `icat` output exists: *observed*. Those bytes are the file's original content: *inferred*. That anyone opened, copied or sent it, or when it was deleted: *unsupported* by anything read today. |

**The failed path.**

- **Wrong hypothesis:** "absent from the directory listing means the file is gone."
- **Killing evidence:** `istat` shows a not-allocated record with a size and a content-location list, and `icat` returns bytes with a plausible header.
- **Honest caveat:** [Unverified] I could not run this on SCHARDT, so your Step 3 and Step 4 output is the evidence. If instead it shows no locations or zeros, record "content not recoverable via this record for entry *P*" as a scoped result.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back, state what `fls`, `istat` and `icat` each return, and which of the two "in use" flags each one exposes.
>
> > [!check]- Answer & Why  
> > `fls` returns names with record numbers and exposes the **entry's** flag (`*` when not in use). `istat` returns one record's details and exposes the **record's** flag. `icat` returns content bytes by following a record number and exposes neither flag. Knowing which tool reads which hop is what lets you tell "name gone" from "record gone" from "content gone".

> [!question] 2. Discrimination  
> `istat` says Not Allocated, size 8,192 bytes, a non-empty location list. `icat` returns 8,192 bytes of `00`. Which statuses go in the ledger, observed, inferred or unsupported, for "the original content survives"?
>
> > [!check]- Answer & Why  
> > *Observed:* the record is unallocated and `icat` returned 8,192 zero bytes. *Unsupported:* that the original content survived. The all-zeros output is the falsifier from your ledger row. Record it as a falsified claim for this entry, not as a tool failure.

> [!question] 3. Novel transfer  
> A teammate writes "no file called `plan.xlsx` was ever on this disk: it's not in the `fls -r` listing." Rewrite that as a defensible absence statement with scope, and name one search that would widen it.
>
> > [!check]- Answer & Why  
> > "No in-use directory entry named `plan.xlsx` appears in `fls -r` of the partition at LBA 63 in image *X* (hash *H*)." That covers only in-use names in one partition. Widen it with `fls -r -d` on the same partition. Other partitions and the unallocated gaps remain unsearched, so "never on this disk" is unsupported.

> [!question] 4. Spiral link (ch01.it01)  
> A partition's start LBA in the MBR bytes is `80 00 00 00`. Give the `-o` value and the byte offset for a mount.
>
> > [!check]- Answer & Why  
> > Little-endian `80 00 00 00` = $0x80 = 128$, so `-o 128` and offset $128 \times 512 = 65536$ bytes. The same arithmetic produced 63 and 32256 for this image's predicted start.

---

### Retention Anchors

- **Primitives:** directory entry (name + record number + in-use flag); metadata record (size + content locations + in-use flag); content (bytes).
- **Causal edges:** name → record number → record → content locations → bytes. Any hop can be marked not-in-use without the next hop changing.
- **Tool roles:** `fls` reads names, `istat` reads one record, `icat` follows a record to bytes.
- **Refuted misconceptions:** a file is its name (the chain has two more hops). Deleting zeroes content (universal claims fall to one counterexample, and survival is tested per file).
- **Discipline:** control first, `istat` before `icat`, size and header checks, and an observed/inferred/unsupported status on every line.
- **Next:** ch02.it02, NTFS MFT Record Anatomy. Everything `istat` printed that you skipped today is next.
