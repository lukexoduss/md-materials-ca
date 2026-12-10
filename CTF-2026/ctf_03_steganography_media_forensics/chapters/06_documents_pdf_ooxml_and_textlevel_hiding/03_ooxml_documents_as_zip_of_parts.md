## OOXML Documents as ZIP of Parts

### Advance Organizer

**Goal:** given a `.docx`, `.xlsx`, `.pptx` or `.pptm` file, list its internal parts, compare *which parts the document uses* with *which parts are actually in the archive*, search the XML for hidden-content flags, and extract anything the viewer never shows you.

**Prerequisites (one-line refreshers):**

- *ch02.it03, ZIP read from the end:* a ZIP is read from its End-of-Central-Directory record backwards, so tools like `unzip -l` list entries from that directory without parsing the whole file from the front.
- *ch01.it02, Tier 0:* before reading content, check type (`file`, magic bytes), metadata and strings.

**New terms, defined once:**

- **OOXML (Office Open XML):** the format behind `.docx`, `.xlsx` and `.pptx`. Each file is a ZIP archive whose entries are called **parts**. Most parts are XML text files, and some are images or other binary blobs.
- **Relationship (`.rels`) files:** small XML files that say "this part uses that part". A viewer follows these links to decide what to show.
- **Orphan part:** a part that exists in the ZIP but that no relationship file points to. A viewer never loads it.

**Applies when:** `file` reports an Office document (or ZIP) and the visible content looks ordinary or empty.

**Timebox for a novice: 20 minutes.** **Stop and re-triage if** every part is referenced *and* you found no hidden-text flag, no comment and no tracked change. In that case the payload is probably not in the package structure, so go back to Tier 0 and entropy.

**Environment (all free tools):** Ubuntu 24.04.5 LTS container (Debian family), `unzip` 6.00 (Debian build), Python 3.12.3, GNU coreutils `base64` 9.4. On your pinned Debian/Kali image, install the same packages and record `apt-cache policy unzip python3` in your transcript. You do not need PowerPoint or Word. LibreOffice is a free renderer, but a renderer shows only what the document uses, which is the problem this unit addresses.

---

> [!question] Entry Prediction  
> A 100 KB `.pptm` opens as a 58-slide deck with ordinary-looking slides. A teammate says: *"An Office file can only contain what you can see in it, so there is nothing to find."* You list the archive without opening the deck. What do you predict you will see, and what would count as evidence against your teammate?
>
> > [!check]- Answer & Why  
> > Expect far more entries than slides. The package has relationship files, themes, layouts, properties and a thumbnail, and 58 slides alone do not account for that. The evidence against your teammate is any entry that nothing points to, because a viewer renders only what relationships point to, and only what isn't marked hidden. The listing, not the viewer, is the complete inventory. This file has exactly that entry, as the next section shows.

---

### Conceptual Why + Worked Example

**Why the procedure works.** A viewer (PowerPoint, Word, LibreOffice) starts at `_rels/.rels`, follows links to the main document part, then follows that part's own `.rels` to slides, images, styles and so on. Anything outside that chain is never loaded, but it is still stored in the ZIP and still sits in the central directory that `unzip -l` reads. So there are two sets:

$$
\text{present} = \text{referenced} \cup \text{infrastructure} \cup \text{orphans}
$$

You compute `present` from the archive, `referenced` from the `.rels` files, and the difference is your queue. The diagram shows this for the artifact below.

```mermaid
graph TD
  R["_rels/.rels (root map)"] --> P["ppt/presentation.xml"]
  P --> PR["ppt/_rels/presentation.xml.rels"]
  PR --> S["58 slide parts"]
  PR --> M["slideMaster1.xml"]
  PR --> V["vbaProject.bin (macro blob)"]
  R --> T["docProps/thumbnail.jpeg"]
  H["ppt/slideMasters/hidden - NO incoming arrow"]
```

**Why this order (information gain per second).** `unzip -Z1` takes about a second and shows every part name. The relationship audit takes about a second to run and answers "is anything unused?". Extracting all 153 parts and reading them costs minutes and gives less, because you don't yet know what to read first. Opening the file in Office shows only the referenced, visible subset, which is the misconception this unit refutes.

#### The real artifact

- **Challenge:** picoCTF 2021, *MacroHard WeakEdge* (Forensics, author MADSTACKS). It is retired and publicly archived.
- **File:** `Forensics is fun.pptm`, copied from the public writeup repo `xnomas/PicoCTF-2021-Writeups` (the raw file URL ends `.../MacroHard_WeakEdge/Forensics%20is%20fun.pptm`). The challenge files belong to picoCTF.
- **Provenance:** every output below is from my own run on that file on the date of writing. The file is 100,093 bytes, which matches the size reported in a published writeup.

**Step 0. Identity and evidence hash.**  
*Reason:* Tier 0 comes first. A hash before and after proves you never modified the evidence.

```bash
# image: Ubuntu 24.04.5 (Debian family) · coreutils · file
$ sha256sum Forensics_is_fun.pptm
7cf2cf6a69a9734305e408465eb617a83dab0f77ed0bab4caee137ea0d0e64a2  Forensics_is_fun.pptm
$ file Forensics_is_fun.pptm
Forensics_is_fun.pptm: Microsoft PowerPoint 2007+
```

`file` says Office 2007+, which means ZIP container with OOXML parts. I re-ran `sha256sum` at the end and the hash was identical.

**Step 1. List parts without extracting.**  
*Reason:* it is read-only, takes one second, and shows every part name. *Rejected:* `binwalk -e` (the route most writeups take). It extracts and carves in one go, so you get noise before you have a question. It does win later, when the ZIP does not start at byte 0 (a polyglot, from ch02.it03). *Also rejected:* opening in PowerPoint, which renders only the referenced, visible subset.

```bash
# image: Ubuntu 24.04.5 · unzip 6.00
$ unzip -Z1 Forensics_is_fun.pptm | wc -l
153
$ unzip -Z1 Forensics_is_fun.pptm | grep -v -E '^ppt/(slides|slideLayouts)/'
[Content_Types].xml
_rels/.rels
ppt/presentation.xml
ppt/_rels/presentation.xml.rels
ppt/slideMasters/slideMaster1.xml
ppt/slideMasters/_rels/slideMaster1.xml.rels
ppt/theme/theme1.xml
docProps/thumbnail.jpeg
ppt/vbaProject.bin
ppt/presProps.xml
ppt/viewProps.xml
ppt/tableStyles.xml
docProps/core.xml
docProps/app.xml
ppt/slideMasters/hidden
```

I filtered out the 58 slides and the layout parts because they are repetitive. Two entries look odd at a glance. `ppt/vbaProject.bin` is normal for a `.pptm`, since the "m" means macro-enabled. `ppt/slideMasters/hidden` has no extension, sits among XML files, and is listed last, after all the standard parts.

**Step 2. Check the archive's own metadata for that entry.**  
*Reason:* `zipinfo` shows per-entry attributes and timestamps, which cost nothing extra.

```bash
# image: Ubuntu 24.04.5 · unzip 6.00 (zipinfo)
$ zipinfo Forensics_is_fun.pptm | tail -4
-rw----     2.0 fat      666 b- defS 80-Jan-01 00:00 docProps/core.xml
-rw----     2.0 fat     3784 b- defS 80-Jan-01 00:00 docProps/app.xml
-rw-ah-     2.0 fat       99 t- defN 20-Oct-23 14:31 ppt/slideMasters/hidden
153 files, 237329 bytes uncompressed, 77909 bytes compressed:  67.2%
```

The standard parts carry the ZIP epoch date (1980-01-01). The odd entry has a real 2020 timestamp and the letters `ah` in its attribute string. A Python read of the same entry gave `external_attr = 0x22` (DOS archive bit `0x20` plus hidden bit `0x02`), `create_system = 0` (MS-DOS/FAT) and `date_time = (2020, 10, 23, 14, 31, 58)`. For `docProps/core.xml` it gave `0x0` and 1980-01-01. So the entry carries the DOS *hidden* attribute, and it was added at a different time from the rest of the package.

---

### Worked Example, continued: audit, markup search, and the failed path

**Step 3. Compare referenced with present.** This script is for you to *read*, not write. The comments say what each line does.

```python
# audit_refs.py · python3 3.12.3 (standard library only)
import sys, zipfile, posixpath, re
z = zipfile.ZipFile(sys.argv[1])
present = set(z.namelist())                    # every part stored in the ZIP
referenced = set()
for name in present:
    if not name.endswith(".rels"):
        continue
    # a .rels file in <dir>/_rels/ describes parts relative to <dir>
    folder = posixpath.dirname(posixpath.dirname(name))
    xml = z.read(name).decode("utf-8", "replace")
    for target, mode in re.findall(r'Target="([^"]*)"(?:[^>]*?TargetMode="([^"]*)")?', xml):
        if mode == "External" or "://" in target:
            continue                           # links to the web are not parts
        full = target.lstrip("/") if target.startswith("/") else posixpath.normpath(posixpath.join(folder, target))
        referenced.add(full)
infra = {"[Content_Types].xml"} | {n for n in present if n.endswith(".rels")}
orphans = sorted(present - referenced - infra)
dangling = sorted(referenced - present)
print("parts in archive      :", len(present))
print("referenced by a .rels :", len(referenced & present))
print("infrastructure parts  :", len(infra & present))
print("ORPHAN (present, unreferenced):", orphans)
print("DANGLING (referenced, missing):", dangling)
```

```bash
# image: Ubuntu 24.04.5 · python3 3.12.3
$ python3 audit_refs.py Forensics_is_fun.pptm
parts in archive      : 153
referenced by a .rels : 79
infrastructure parts  : 73
ORPHAN (present, unreferenced): ['ppt/slideMasters/hidden']
DANGLING (referenced, missing): []
```

The numbers close: $79 + 73 + 1 = 153$. Two misconceptions die here. *"The archive listing shows only parts the document uses"* is false, because one part is present and unused. *"A document holds nothing beyond its visible content"* is false for the same reason. The orphan here is a non-media part, but an unreferenced image under `word/media/` or `xl/media/` shows up in exactly the same way.

There is one more sign it is a stowaway. `[Content_Types].xml` has four `Default` entries (`bin`, `jpeg`, `rels`, `xml`) and zero mentions of `hidden`, so the part has no declared content type. I did not test whether Office tolerates that.

**Step 4. Read the orphan.**  
*Reason:* it is the only item in the queue.

```bash
# image: Ubuntu 24.04.5 · unzip 6.00
$ unzip -q -o Forensics_is_fun.pptm ppt/slideMasters/hidden ppt/vbaProject.bin '[Content_Types].xml' -d out
caution: filename not matched:  [Content_Types].xml
```

Square brackets are a pattern in `unzip`'s name matching. Escape them (`'\[Content_Types\].xml'`) when you name that part. The other two parts did extract.

```bash
# image: Ubuntu 24.04.5 · coreutils 9.4 (xxd, file, wc)
$ wc -c out/ppt/slideMasters/hidden
99 out/ppt/slideMasters/hidden
$ file out/ppt/slideMasters/hidden
out/ppt/slideMasters/hidden: ASCII text, with no line terminators
$ xxd out/ppt/slideMasters/hidden | head -2
00000000: 5a20 6d20 7820 6820 5a20 7a20 6f20 6720  Z m x h Z z o g
00000010: 6320 4720 6c20 6a20 6220 3020 4e20 5520  c G l j b 0 N U
```

It is printable ASCII, with a space after every character. A length check agrees with the listing: the 99 bytes are 50 non-space characters plus 49 spaces ($50 + 49 = 99$).

**Decoding aside (not the focus of this unit).** *Base64* writes arbitrary bytes using only letters, digits, `+` and `/`. A run of such characters is the signature to recognise. Real Base64 is padded with `=` to a multiple of 4 characters; this one is 50 characters long, so it is unpadded.

```bash
# image: Ubuntu 24.04.5 · GNU coreutils base64 9.4
$ tr -d ' ' < out/ppt/slideMasters/hidden | base64 -d
flag: picoCTF{D1d_u_kn0w_ppts_r_z1p5}base64: invalid input
```

`base64` complains about the missing padding, but it still decodes everything before the complaint. The plausibility check passes: the output is printable and has flag shape.

**Step 5. Search the XML for hidden-content flags.**  
*Reason:* the orphan check covers parts nothing uses. This search covers things the document *does* use but doesn't show. It is the unit's second concept, and the table after this block says where each carrier lives.

```bash
# image: Ubuntu 24.04.5 · unzip 6.00 · GNU grep 3.11
$ unzip -q Forensics_is_fun.pptm -d full && cd full
$ grep -l 'show="0"' ppt/slides/*.xml
ppt/slides/slide37.xml
$ grep -o '<a:t>[^<]*</a:t>' ppt/slides/slide37.xml
<a:t>Not the flag </a:t>
<a:t></a:t>
$ find . -iname '*comment*' | wc -l
0
$ grep -rl -E '<w:vanish|<w:del |<w:ins ' . | wc -l
0
$ cat docProps/core.xml | grep -o '<dc:title>[^<]*</dc:title><dc:creator>[^<]*</dc:creator>'
<dc:title>Forensics is fun</dc:title><dc:creator>John</dc:creator>
```

Slide 37 carries the hidden-slide flag `show="0"`, and its text is "Not the flag". There are no comment parts and no Word-style hidden-run or tracked-change tags (those tags only exist in Word files, so the zero is expected here). The properties part names a title and an author and nothing more. (The GNU grep version was not recorded in my run; use whatever your image reports.)

**Step 6. The failed path.**  
*Wrong hypothesis (named):* "a `.pptm` means the payload is in the macro." I tested it by reading the macro blob statically (no execution):

```bash
# image: Ubuntu 24.04.5 · binutils strings
$ strings -n 8 out/ppt/vbaProject.bin | grep -i -E 'sorry|flag|pico'
sorry_but_this_isn't_it
not_flag
```

#### Hypothesis ledger

| Claim | Supporting artifact | Falsifying artifact | Verdict |
| --- | --- | --- | --- |
| Payload is in the macro | extension `.pptm`, `vbaProject.bin` present | strings show only `sorry_but_this_isn't_it`, `not_flag` | Falsified |
| Payload is in the hidden slide | `show="0"` on slide37 | its text is "Not the flag" | Falsified |
| Payload is in the orphan part | listing, audit, DOS hidden attribute, no content type | none found | Supported: decodes to flag shape |

Two decoys sat on the obvious paths, so the unit's ordering matters. The orphan was already in the queue at Step 3, one second of compute after the listing. A reader who skipped the audit and started with the macro would have spent minutes on a decoy.

**Time on this file (realistic novice):** Steps 0 to 2 about 3 min, Step 3 about 4 min (reading the script and numbers), Step 4 about 5 min (including the Base64 decode), Step 5 about 5 min. Total about 17 minutes, inside the 20-minute box. The stop condition (everything referenced, no hidden-content flag, no comment) did not fire, because the audit found an orphan.

---

### Where Hidden Content Lives (recognition table)

The grammar below comes from the OOXML standard (ECMA-376), not from a run on this file, except the `show="0"` row, which I observed.

| Format | Hidden or extra carrier | Where to look | One-line check |
| --- | --- | --- | --- |
| Word | hidden run (text with the "hidden" property) | `word/document.xml`, tag `<w:vanish/>` inside a run's properties | `grep -c '<w:vanish' word/document.xml` |
| Word | tracked change (inserted and deleted text) | `<w:ins>` and `<w:del>`, with deleted text in `<w:delText>` | `grep -c -E '<w:(ins|del) ' word/document.xml` |
| Word | comment | `word/comments.xml`, anchored in `document.xml` by `<w:commentReference>` | `ls word/comments*.xml` |
| Excel | hidden or "very hidden" sheet | `xl/workbook.xml`, attribute `state="hidden"` or `state="veryHidden"` | `grep -o 'state="[a-zA-Z]*"' xl/workbook.xml` |
| PowerPoint | hidden slide (observed) | slide XML, attribute `show="0"` | `grep -l 'show="0"' ppt/slides/*.xml` |
| All | document properties | `docProps/core.xml`, `docProps/app.xml`, sometimes `docProps/custom.xml` | `cat docProps/core.xml` |
| All | embedded or unreferenced media | `word/media/`, `xl/media/`, `ppt/media/` | run the audit script |

Document properties are the OOXML counterpart of the EXIF/ID3 carriers from Tier 0. `exiftool` reads them too, but it wasn't installed in this image, so I read the XML directly.

---

### Faded Example

**Real artifact:** UTCTF 2020, *The Legend of Hackerman, Pt. 2* (Forensics, 50 pts, retired). The challenge supplies a Word file, Hacker.docx, that shows no image when opened; the solver unzipped it, found a pile of images under word/media, and located the flag in one of them (the writeup names image23.png). [ctftime](https://ctftime.org/writeup/18662)

I could not retrieve this file, so no command output appears below. The commands are the ones you would run. You will fill in the reasoning.

**Step A.** Before opening anything, you run `______ Hacker.docx` to see every part. Fill in the command and the reason you prefer it over opening Word.

> [!question] Fill in Step A  
> What is the command, and why list before extracting or viewing?
>
> > [!check]- Answer & Why  
> > `unzip -Z1 Hacker.docx` (or `unzip -l` / `zipinfo`). It is read-only and takes about a second, and it shows all part names, so you can count the media files before reading any of them. Opening Word was rejected because it shows only the rendered, visible content, and that is what the challenge text says fails: "I can't find it."

**Step B.** The writeup says "a bunch" of images but gives no count. You run `unzip -Z1 Hacker.docx | grep ______ | wc -l`. Fill in the pattern, and say what the number changes about your next move.

> [!question] Fill in Step B  
> What pattern, and what does a count of, say, 30 versus 3 change?
>
> > [!check]- Answer & Why  
> > `grep '^word/media/'`. A count of 3 means you can simply look at each image. A count of 30 or more means you need an order, so you list sizes with `unzip -lv` and check which images the document actually uses before opening dozens of them. Scrolling through them blindly is the tool-roulette pattern this topic exists to avoid. (The actual count is [Unverified] here, because the writeup gives none.)

**Step C.** You read `______` (a `.rels` file) and note every `Target=` that points into `media/`. Name the file, then say what the *two* outcomes mean: "all images listed" versus "some images not listed."

> [!question] Fill in Step C  
> Which file, and how do the two outcomes route you?
>
> > [!check]- Answer & Why  
> > `word/_rels/document.xml.rels`. If every image is listed, the images are *referenced*, so the payload may be placed but invisible (tiny, behind other content, or covered). Then read `word/document.xml`, looking at each picture's `<wp:extent>` size and an anchor's `behindDoc` attribute (standard markup, not observed here). If some images are *not* listed, they are orphans and you simply open them directly. The writeup does not say which case applied to image23.png ([Unverified]), which is why you run the check instead of guessing. A related real case: a docx pulled out of a pcap in KnightCTF 2024 hid its flag beneath an image. That kind of flag passes the audit as "referenced" and only shows up when you look at layout. [github](https://warlocksmurf.github.io/posts/knightctf2024)

---

### Boundary Conditions & Failure Modes

**1. Every part is referenced, yet a payload exists.** The audit proves only that no *unused* part exists. It does not prove every *used* part is visible. A hidden run, hidden slide, covered image or comment survives the audit, which is why Step 5 exists. If the audit is clean and Step 5 is clean, your null result is bounded by those probes: it means "no unreferenced part, no hidden-text flag, no comment or tracked change", not "nothing is hidden". That is the stop-and-re-triage condition.

**2. The file is not a ZIP.** An encrypted OOXML file is stored in an older container format and won't unzip, so run `file` first. One CTF writeup decrypts the document with msoffcrypto-tool and a known password first, and only then pulls word/media/image1.png out with unzip. Likewise, legacy `.doc` and `.xls` files are not ZIPs at all. [ctftime](https://ctftime.org/writeup/40741)

**3. Decoys.** This very file had two: a macro full of "sorry" strings and a hidden slide reading "Not the flag". Run the plausibility check (printable ratio, flag shape) before spending time, and mark each decoy as falsified in your ledger.

**4. Listing vs. raw bytes.** `unzip -l` trusts the central directory. A ZIP with data the directory doesn't list can hide content from `unzip -l` that a carving tool such as `binwalk` would still find. This is the polyglot lesson from ch02.it03; use `binwalk` as a cross-check when file size is bigger than the listed sizes add up to. [Inference: how often this occurs in OOXML challenges is not something I measured.]

**5. Never execute.** Macros and embedded objects are read with `strings` and an editor, never opened in Office.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (same real file, your own run)  
> Fetch `Forensics is fun.pptm` from the repo named above (file size 100,093 bytes; sha256 must start `7cf2cf6a`). Using only `unzip`, `grep` and the audit script, answer: (1) How many parts are in the archive, how many are referenced, and how many are infrastructure? (2) Name the orphan and its size. (3) Is any slide hidden, which one, and what does it say? (4) How many slide files are there versus slides declared in `ppt/presentation.xml`, and what does that tell you? (5) State whether the re-triage rule fires and why. Timebox 15 minutes.
>
> > [!check]- Answer & Why  
> > (1) 153 parts, 79 referenced, 73 infrastructure. They sum with the orphan to 153. (2) `ppt/slideMasters/hidden`, 99 bytes uncompressed. (3) Yes: `ppt/slides/slide37.xml` carries `show="0"` and says "Not the flag". (4) 58 slide files on disk, and 58 `<p:sldId` entries in `presentation.xml`, so no slide is orphaned; the only orphan is the one non-slide part. The slide count is a quick check that "extra" parts are not just unlisted slides. (5) It does not fire: the audit found an orphan, so the stop condition (everything referenced and no hidden-content flag) is not met. Also confirm your final sha256 equals the first one.

> [!question] Novel case (transfer)  
> NahamCon CTF 2020, *Microsooft* (Forensics, retired). `file` identifies it as an OOXML document. Extracting it with `binwalk -e` yields a `src/` folder, and searching `oof.txt` inside it for the word "flag" solves it. You have not run anything yet. (a) Which entry in a plain `unzip -Z1` listing would have flagged this in under a minute? (b) Which audit bucket would it fall into? (c) What read-only command shows its contents without extracting?  
> [ctftime](https://ctftime.org/writeup/21531)[gitbook](https://crypt0nite.gitbook.io/writeups/ctfs/nahamcon/forensics/microsooft)
>
> > [!check]- Answer & Why  
> > (a) Any name starting with `src/`: a top-level folder that is not one of the standard package folders (`[Content_Types].xml`, `_rels/`, `docProps/`, `word/`, optionally `customXml/`) should draw your eye immediately. (b) It should land in ORPHAN, because the normal relationship files have no reason to point at a stowaway text file. [Inference: I did not run this file or inspect its `.rels`, so the audit result is predicted, not observed.] (c) `unzip -p microsooft.docx src/oof.txt | head`, which prints the part to the terminal without writing anything. Then check it with the plausibility test, printable text and flag shape, before deciding the next step. The recognition cue is the same one that solved the worked example: a part the package never refers to.

---

### Retention Anchors

**Decision triggers**

- `file` says OOXML (or ZIP with `[Content_Types].xml`): list parts with `unzip -Z1` *before* any viewer.
- A name outside the standard folders, a part with no extension or no declared content type, a DOS hidden attribute, or an odd timestamp: read that part first.
- Audit count `present − referenced − infrastructure` is greater than zero: the orphan list is your queue.
- Audit is clean: run the hidden-content search (`vanish`, `ins`/`del`, comments, `show="0"`, `state="hidden"`/`"veryHidden"`, properties).
- Clock check at 20 minutes, with every part referenced and nothing hidden-flagged: stop and re-triage.

**Invariants**

- A viewer renders only what relationships reach *and* what isn't hidden. The ZIP directory lists everything stored.
- "Referenced" does not mean "visible", and "unreferenced" does not mean "junk".
- A null result is bounded by the probes actually run.

**Common error traps**

- Opening the file in Office first and trusting what you see.
- Extracting everything and reading files at random.
- Assuming the extension tells you where the payload is (`.pptm` does not mean "macro").
- Believing a decoy ("Not the flag", "sorry_but_this_isn't_it") instead of ledgering it.
- Forgetting that `unzip` treats `[` and `]` as a pattern: escape `[Content_Types].xml`.

**Next:** ch06.it04 covers text-level channels inside document content, which this unit's XML search does not detect on its own.
