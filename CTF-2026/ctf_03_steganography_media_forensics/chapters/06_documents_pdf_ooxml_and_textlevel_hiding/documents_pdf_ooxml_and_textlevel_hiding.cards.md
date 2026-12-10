---
deck: Tech::CA-CTF::ctf_03_steganography_media_forensics
tags: [weave, ch06]
status: draft
---

<!-- anki-mod: 1796868287 -->
<!-- anki-hash: aa5943f6ac -->
<!-- anki-id: 1796868287676 -->
<!-- status: approved -->
Q: [PDF / Object Model] A page dictionary contains `/Contents 7 0 R`. What must you locate to inspect what it points to?  
A: The indirect object that begins `7 0 obj` and ends `endobj`, using its newest definition.  
Extra: `R` is a reference by object and generation number, so a later revision can redefine the target without changing the reference.
---
<!-- anki-mod: 1796868287 -->
<!-- anki-hash: 63864b28e2 -->
<!-- anki-id: 1796868287835 -->
<!-- status: approved -->
Q: [PDF / Xref] Why can a reader jump to a particular entry in a classic xref table without parsing the entries before it in that subsection?  
A: Entries are fixed-width, so the position follows from the object number.  
Extra: Each entry holds a 10-digit field, a 5-digit generation and `n` or `f`; for an in-use (`n`) entry, the first field is the byte offset.
---
<!-- anki-mod: 1796868287 -->
<!-- anki-hash: b407935d08 -->
<!-- anki-id: 1796868287967 -->
<!-- status: approved -->
Q: [PDF / Incremental Updates] Why does adding an annotation incrementally often append a new copy of the page object as well as the annotation?  
A: The page must change so its `/Annots` can reference the new annotation.  
Extra: Append-only saving cannot edit the old page in place. If `/Annots` was already a separate array object, that array can be updated instead.
---
<!-- anki-mod: 1796868288 -->
<!-- anki-hash: beb913a813 -->
<!-- anki-id: 1796868288111 -->
<!-- status: approved -->
Q: [PDF / Revision Counting] What does following `/Prev` give you that a raw count of `%%EOF` strings does not?  
A: The structural chain of indexes from newest to oldest, ignoring chance marker bytes.  
Extra: Pair each marker with a `startxref`; linearized files also use `/Prev`, so check linearization before calling each link a revision.
---
<!-- anki-mod: 1796868288 -->
<!-- anki-hash: b5dd4a7318 -->
<!-- anki-id: 1796868288245 -->
<!-- status: approved -->
Q: [PDF / Linearization Boundary] A PDF has two `%%EOF` markers. What check comes before concluding it was edited once?  
A: Check qpdf's linearization verdict.  
Extra: A linearized file can have two markers but only one revision.
---
<!-- anki-mod: 1796868288 -->
<!-- anki-hash: 47fe6e094e -->
<!-- anki-id: 1796868288370 -->
<!-- status: approved -->
Q: [PDF / Streams] `strings` finds none of the sentence visibly printed on a PDF page. What stream-level cause should you test first?  
A: A compressed content stream; check its `/Filter` and decode it.  
Extra: `FlateDecode` is zlib. A `78 9c` start is common, but other valid zlib headers exist, and font encoding can also defeat `strings`.
---
<!-- anki-mod: 1796868288 -->
<!-- anki-hash: 6d2d7f2250 -->
<!-- anki-id: 1796868288495 -->
<!-- status: approved -->
Q: [PDF / Revision Recovery] A validated incremental PDF has its first `%%EOF` starting at byte offset 680, followed by one LF. How do you recover revision 1?  
A: Copy the first 686 bytes (`offset + 6`) to a new file, then run `qpdf --check` on it.  
Extra: The five marker bytes plus one LF account for the six; the original evidence stays unchanged.
---
<!-- anki-mod: 1796868288 -->
<!-- anki-hash: b835b2c5bb -->
<!-- anki-id: 1796868288613 -->
<!-- status: approved -->
Q: [PDF / Revision Recovery] Why should an extracted revision-1 file be byte-identical to the same-length prefix of the final file?  
A: An incremental update only appends bytes.  
Extra: A mismatch under `cmp -n` means the extraction or the incremental-save assumption is wrong.
---
<!-- anki-mod: 1796868288 -->
<!-- anki-hash: b1182ed752 -->
<!-- anki-id: 1796868288766 -->
<!-- status: approved -->
Q: [PDF / Deletion] A later revision removes the only reference to a text object. Why might the text still be recoverable?  
A: Deletion made it unreferenced but did not erase its earlier bytes.  
Extra: This holds for append-only saves; a full rewrite may discard the object.
---
<!-- anki-mod: 1796868288 -->
<!-- anki-hash: 394154e540 -->
<!-- anki-id: 1796868288926 -->
<!-- status: approved -->
Q: [PDF / Invisible Text] Contrast `1 g` with `3 Tr` as text-hiding mechanisms.  
A: `1 g` paints with white fill; `3 Tr` neither fills nor strokes the glyphs.  
Extra: White text is hidden only against a matching background, while render mode 3 is invisible regardless of color.
---
<!-- anki-mod: 1796868289 -->
<!-- anki-hash: f42ed5e61f -->
<!-- anki-id: 1796868289070 -->
<!-- status: approved -->
Q: [PDF / Extraction vs Render] `pdftotext` returns a phrase that OCR of the rendered page does not. What test decides whether that text object paints anything visible?  
A: Remove it in a working copy, render both versions with identical settings, and compare hashes.  
Extra: OCR can simply miss text; identical renders show the object made no visible difference at the tested settings.
---
<!-- anki-mod: 1796868289 -->
<!-- anki-hash: af0707d7c5 -->
<!-- anki-id: 1796868289187 -->
<!-- status: approved -->
Q: [PDF / Safe Triage] PDF stats show `/OpenAction` and `/JS`. How should you inspect the file?  
A: Statically, with `qpdf` and `pdf-parser`, without opening it in a GUI reader.  
Extra: A reader may execute document actions; inspection does not require execution.
---
<!-- anki-mod: 1796868289 -->
<!-- anki-hash: 6d684a20c5 -->
<!-- anki-id: 1796868289313 -->
<!-- status: approved -->
Q: [PDF / Validation] A carved byte range ends in `%%EOF`. Why is it not yet a confirmed revision?  
A: A marker match does not establish valid PDF structure.  
Extra: Check its `startxref` and validate the candidate with `qpdf --check`.
---
<!-- anki-mod: 1796868289 -->
<!-- anki-hash: bca3b10071 -->
<!-- anki-id: 1796868289439 -->
<!-- status: approved -->
Q: [OOXML / First Contact] Why list the ZIP entries of a suspicious `.docx` before opening it in Office?  
A: The ZIP directory exposes stored parts that the viewer may never render.  
Extra: `unzip -Z1` lists names only; use `zipinfo -v` to inspect attributes and entry metadata.
---
<!-- anki-mod: 1796868289 -->
<!-- anki-hash: 6a101e19db -->
<!-- anki-id: 1796868289601 -->
<!-- status: approved -->
Q: [OOXML / Referenced vs Visible] A worksheet is reachable through relationships and marked `veryHidden`. Why does an orphan-only audit miss it?  
A: It is referenced, so it is not an orphan despite being hidden from view.  
Extra: Reachability and visibility are separate checks.
---
<!-- anki-mod: 1796868289 -->
<!-- anki-hash: d39f4cb59d -->
<!-- anki-id: 1796868289745 -->
<!-- status: approved -->
Q: [OOXML / Orphan Audit] An archive has 14 parts: 10 referenced and 3 separate infrastructure entries. What does the remainder tell you to do?  
A: Read the 1 unaccounted-for part first.  
Extra: `14 − 10 − 3 = 1`; an orphan is a lead, not proof of a payload.
---
<!-- anki-mod: 1796868289 -->
<!-- anki-hash: 3df3a72a7b -->
<!-- anki-id: 1796868289878 -->
<!-- status: approved -->
Q: [OOXML / Clean Audit] Every non-infrastructure part is referenced. What class of search comes next?  
A: Search for hidden content inside the referenced parts and document properties.  
Extra: Format-specific markers include `vanish`, tracked changes, `show="0"` and `state="hidden"`.
---
<!-- anki-mod: 1796868290 -->
<!-- anki-hash: 2c06e0b057 -->
<!-- anki-id: 1796868290023 -->
<!-- status: approved -->
Q: [OOXML / Extension Boundary] Why should a `.pptm` extension not restrict your investigation to macros?  
A: The extension permits macros but does not establish where a payload is.  
Extra: Other parts, hidden slides or properties can carry the data.
---
<!-- anki-mod: 1796868290 -->
<!-- anki-hash: a2539147c7 -->
<!-- anki-id: 1796868290183 -->
<!-- status: approved -->
Q: [OOXML / ZIP Tooling] Why can `unzip` fail to select `[Content_Types].xml` when you quote the filename normally?  
A: `unzip` itself treats square brackets as pattern syntax.  
Extra: Escape them for `unzip`, for example `'\[Content_Types\].xml'`; shell quoting alone does not disable its matching.
---
<!-- anki-mod: 1796868290 -->
<!-- anki-hash: 2d4760bf4d -->
<!-- anki-id: 1796868290353 -->
<!-- status: approved -->
Q: [OOXML / Decoys] You find a part saying "Not the flag" during triage. What should you do with that claim?  
A: Log it as a lead and continue testing the evidence.  
Extra: Text inside an artifact is data, not a verified statement about what else it contains.
---
<!-- anki-mod: 1796868290 -->
<!-- anki-hash: f6c5549937 -->
<!-- anki-id: 1796868290583 -->
<!-- status: approved -->
Q: [Unicode / First Probe] A text file displays one short line but is unexpectedly large. What should you do before choosing a decoder?  
A: Inspect it with `cat -A`, then take a character census.  
Extra: The observed characters determine which decoding hypotheses are possible.
---
<!-- anki-mod: 1796868290 -->
<!-- anki-hash: 345694a80f -->
<!-- anki-id: 1796868290761 -->
<!-- status: approved -->
Q: [Unicode / Source Integrity] Why decode from the original file instead of text pasted from its rendered view?  
A: Rendering or copy-paste can drop, normalize or change the characters carrying data.  
Extra: Hash the evidence before and after, and work without modifying it.
---
<!-- anki-mod: 1796868290 -->
<!-- anki-hash: fc6f321e69 -->
<!-- anki-id: 1796868290956 -->
<!-- status: approved -->
Q: [Unicode / Two-Symbol Channel] A census suggests exactly two hidden symbols. Why test both bit mappings?  
A: The symbols alone do not establish which means 0 and which means 1.  
Extra: Group size and bit order also need support from the dump or a plausibility check.
---
<!-- anki-mod: 1796868291 -->
<!-- anki-hash: 040fdabde8 -->
<!-- anki-id: 1796868291134 -->
<!-- status: approved -->
Q: [Unicode / Alphabet Size] A candidate channel uses exactly four symbols rather than two. How does your first encoding hypothesis change?  
A: Treat each symbol as a base-4 digit carrying two bits.  
Extra: The census gives the alphabet, not the symbol-to-digit mapping; test mappings against plausible output.
---
<!-- anki-mod: 1796868291 -->
<!-- anki-hash: 6aadad7ae1 -->
<!-- anki-id: 1796868291279 -->
<!-- status: approved -->
Q: [Unicode / False Positive] The only unusual character is one BOM at the start of a file. Why not call it a hidden message?  
A: A leading BOM has an ordinary encoding-signature role.  
Extra: A lone ZWNJ can also be legitimate; judge position, language and pattern.
---
<!-- anki-mod: 1796868291 -->
<!-- anki-hash: 2def05f4b3 -->
<!-- anki-id: 1796868291420 -->
<!-- status: approved -->
Q: [Unicode / Writeup Transfer] A writeup says the channel uses U+200B, but your census finds U+200C and U+200D. Which alphabet should drive your decoder?  
A: The one supported by your census: U+200C and U+200D are the candidates.  
Extra: A writeup describes its author's artifact or reading and may contain a mistyped code point.
---
<!-- anki-mod: 1796868291 -->
<!-- anki-hash: 4892e8ba59 -->
<!-- anki-id: 1796868291571 -->
<!-- status: approved -->
Q: [Unicode / Negative Result] Why does a clean `cat -A` result not rule out text-level hiding?  
A: Data can be encoded in choices among ordinary printable characters or spaces.  
Extra: Single versus double spaces between words can carry bits without any unusual byte.
---
<!-- anki-mod: 1796868291 -->
<!-- anki-hash: f2e16ffa96 -->
<!-- anki-id: 1796868291720 -->
<!-- status: approved -->
Q: [Document Triage / Transfer] An OOXML XML search finds no hidden-content tags, but a text node has suspicious invisible characters. What analysis is still required?  
A: A text-level Unicode census of the decoded XML text.  
Extra: Searching for document-format hiding tags does not detect channels inside the text itself, including characters written as XML references.
---
<!-- anki-mod: 1796868291 -->
<!-- anki-hash: c575958ef1 -->
<!-- anki-id: 1796868291844 -->
<!-- status: approved -->
Q: [Document Triage / Negative Results] Why should "nothing found" be recorded together with the probes you ran?  
A: The conclusion covers only what those probes could detect.  
Extra: A coverage log separates tested channels from untested ones.
---
<!-- anki-mod: 1796868291 -->
<!-- anki-hash: 22d49ff208 -->
<!-- anki-id: 1796868291968 -->
<!-- status: approved -->
Q: [Document Triage / Timeboxing] Your OOXML clock check arrives with every part referenced and no hidden flags. What is the appropriate move?  
A: Stop that line of inquiry and re-triage.  
Extra: In this unit the checkpoint is 20 minutes; it limits effort but does not prove the file is clean.
