---
deck: Tech::CA-CTF::ctf_01_bytes_encodings_file_formats
tags: [weave, ch00]
status: draft
---

<!-- anki-mod: 1796868163 -->
<!-- anki-hash: c1583b560e -->
<!-- anki-id: 1796868163963 -->
<!-- status: approved -->
Q: [Ch0 / Lab Mechanics] Why record the image digest and `dpkg -s` versions before starting a lab?  
A: It makes your observed output comparable to the manual's, so any difference is a real delta, not environment noise.  
Extra: Without the pin, version drift and your own mistake look identical.
---
<!-- anki-mod: 1796868164 -->
<!-- anki-hash: f607ea6338 -->
<!-- anki-id: 1796868164107 -->
<!-- status: approved -->
Q: [Ch0 / Lab Mechanics] Why define a flag regex (prefix plus braces) before you start decoding?  
A: It gives an objective stop condition, so a result that merely looks readable can't end the chain early.  
Extra: A readable intermediate layer is often just another encoding wrapped around the flag.
---
<!-- anki-mod: 1796868164 -->
<!-- anki-hash: d5b382bd67 -->
<!-- anki-id: 1796868164240 -->
<!-- status: approved -->
Q: [Ch0 / Lab Mechanics] How does a timebox plus a 5-minute checkpoint log change what sunk cost means?  
A: It turns sunk cost into a measurable signal: consecutive checkpoints with zero progress mean stop and re-triage.  
Extra: Without timestamps, "I'm almost there" can't be falsified.
---
<!-- anki-mod: 1796868164 -->
<!-- anki-hash: b78cef1cab -->
<!-- anki-id: 1796868164363 -->
<!-- status: approved -->
Q: [Ch0 / Lab Mechanics] A container pull or build has passed 10 minutes. What do you do?  
A: Switch to the prebuilt image and note the delta in the solve log.  
Extra: Environment setup is not the skill being trained, and logging the delta keeps later comparisons honest.
---
<!-- anki-mod: 1796868164 -->
<!-- anki-hash: 52ed1368cb -->
<!-- anki-id: 1796868164502 -->
<!-- status: approved -->
Q: [Ch0 / Lab Mechanics] Your observed output differs from the manual's. What is the correct move?  
A: Stop and log the difference before continuing.  
Extra: Pushing on stacks later results on an unexplained discrepancy, and a pinned environment is what makes that difference meaningful.
---
<!-- anki-mod: 1796868164 -->
<!-- anki-hash: 8cf70f074b -->
<!-- anki-id: 1796868164668 -->
<!-- status: approved -->
Q: [Ch0 / Lab Mechanics] Hand decoding vs using a tool: when is each appropriate?  
A: Decode by hand once to learn the shape, then use the tool for real work.  
Extra: Hand decoding trains recognition of that shape in unknown blobs, not speed.
---
<!-- anki-mod: 1796868164 -->
<!-- anki-hash: f2798a1ef1 -->
<!-- anki-id: 1796868164825 -->
<!-- status: approved -->
Q: [Ch0 / Lab Mechanics] Why is magic-style auto-detection (e.g. `file`) a checker after your own answer, never the first move?  
A: A tool-first habit skips building your own hypothesis, so you can't tell when the tool is wrong or silent.  
Extra: When `file` says `data`, it only means no rule matched, not that the content is random.
---
<!-- anki-mod: 1796868164 -->
<!-- anki-hash: 9cc22bbaf9 -->
<!-- anki-id: 1796868164981 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] Why do exactly two hex digits describe one byte?  
A: Each hex digit encodes one 4-bit nibble (weights 8-4-2-1), and a byte is two nibbles.  
Extra: This is why hex is the natural notation for bytes, and why an odd digit count is a half byte.
---
<!-- anki-mod: 1796868165 -->
<!-- anki-hash: 61fe205e06 -->
<!-- anki-id: 1796868165120 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] What byte range is printable ASCII, and how many values is that?  
A: `0x20`–`0x7e`, which is 95 values.  
Extra: Below `0x20` are control bytes (e.g. `00` NUL, `0a` LF, `0d` CR), which a gutter cannot show faithfully.
---
<!-- anki-mod: 1796868165 -->
<!-- anki-hash: be3738f8d1 -->
<!-- anki-id: 1796868165244 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] Which single bit flips ASCII case, and what is `0x6b` in upper case?  
A: The bit worth `0x20`; `0x6b` ('k') becomes `0x4b` ('K').  
Extra: Upper-case is `41`–`5a` and lower-case is `61`–`7a`, exactly `0x20` apart.
---
<!-- anki-mod: 1796868165 -->
<!-- anki-hash: e41f372991 -->
<!-- anki-id: 1796868165417 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] Contrast: byte `0x30` vs byte `0x00`.  
A: `0x30` is the printable character '0'; `0x00` is NUL, a non-printable control byte.  
Extra: Confusing them misreads "zero as a character" vs "zero as a value".
---
<!-- anki-mod: 1796868165 -->
<!-- anki-hash: bc5712040f -->
<!-- anki-id: 1796868165572 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] Contrast: `0a` vs `0d 0a`.  
A: `0a` is LF alone; `0d 0a` is CRLF, a two-byte line ending.  
Extra: Both render as plain line breaks in a text editor, which is one reason editors hide the difference.
---
<!-- anki-mod: 1796868165 -->
<!-- anki-hash: 8886f05c23 -->
<!-- anki-id: 1796868165696 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] In an xxd line, why is the hex column the truth and the gutter lossy?  
A: The gutter maps every non-printable byte to `.`, so many different byte values collapse into one symbol.  
Extra: A `.` in the gutter might be `2e`, `0a`, `00` or any other non-printable byte, so check the hex column.
---
<!-- anki-mod: 1796868165 -->
<!-- anki-hash: 6ed26a0ef8 -->
<!-- anki-id: 1796868165820 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] Why is "a gutter dot is a literal period" a failed path?  
A: In `example.com` the period is `2e`, but a dot standing in for `0a` is a newline, and the gutter can't distinguish them.  
Extra: Only the hex column disambiguates `2e` from non-printable bytes.
---
<!-- anki-mod: 1796868165 -->
<!-- anki-hash: a25fba1ab2 -->
<!-- anki-id: 1796868165953 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] How do you classify a blob from its xxd gutter, and why not use a text editor instead?  
A: Mostly dots means binary; mostly letters means text. A text editor hides NUL and CRLF.  
Extra: Hiding those bytes removes exactly the evidence you're triaging with.
---
<!-- anki-mod: 1796868166 -->
<!-- anki-hash: 98ceb103ed -->
<!-- anki-id: 1796868166105 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] Contrast: the offset column in xxd vs a byte value on that line.  
A: The offset is the position of the line's first byte; a byte value is the content at a position.  
Extra: Offset `00000010` means position 16 (0x10), not a byte whose value is 0x10.
---
<!-- anki-mod: 1796868166 -->
<!-- anki-hash: 7b657b15ff -->
<!-- anki-id: 1796868166257 -->
<!-- status: approved -->
Q: [Ch0 / Hex & ASCII] After 10 reps, hand hex-to-binary conversion still takes more than 45 seconds each. What do you do?  
A: Stop and drill the 16-entry nibble table first.  
Extra: The bottleneck is nibble lookup, not the method, and every byte is two nibble lookups.
---
<!-- anki-mod: 1796868166 -->
<!-- anki-hash: 027342a819 -->
<!-- anki-id: 1796868166417 -->
<!-- status: approved -->
Q: [Ch0 / Python Bytes] What do `b'AB'[0]` and `b'AB'[0:1]` return?  
A: `65` (an `int`) and `b'A'` (a `bytes` of length 1).  
Extra: Indexing yields an int; slicing yields bytes. Expecting `b'A'` from indexing is the classic trap.
---
<!-- anki-mod: 1796868166 -->
<!-- anki-hash: 62f1453bea -->
<!-- anki-id: 1796868166575 -->
<!-- status: approved -->
Q: [Ch0 / Python Bytes] Why is `bytes` not just "a string with a different prefix"?  
A: `bytes` is a sequence of integers 0–255 with no encoding, while `str` is text.  
Extra: That is why the two never mix without an explicit `encode` or `decode`.
---
<!-- anki-mod: 1796868166 -->
<!-- anki-hash: 69f7344040 -->
<!-- anki-id: 1796868166692 -->
<!-- status: approved -->
Q: [Ch0 / Python Bytes] Decision: when do you reach for Python bytes vs `xxd`?  
A: Use Python when you need to compute on a blob; use `xxd` when you only need to look.  
Extra: Looking needs offsets and a readable layout; computing needs indexable, composable values.
---
<!-- anki-mod: 1796868166 -->
<!-- anki-hash: 1868428c41 -->
<!-- anki-id: 1796868166814 -->
<!-- status: approved -->
Q: [Ch0 / Python Bytes] Why open an unknown file with `'rb'` rather than text mode?  
A: Text mode silently translates newlines and raises on non-UTF-8 bytes, corrupting or blocking binary data.  
Extra: The silent newline translation is the dangerous part, because nothing visibly breaks.
---
<!-- anki-mod: 1796868166 -->
<!-- anki-hash: e72f42a412 -->
<!-- anki-id: 1796868166939 -->
<!-- status: approved -->
Q: [Ch0 / Python Bytes] Why does `bytes.fromhex` require an even number of hex digits?  
A: Each byte is two nibbles, so an odd digit count leaves a half byte.  
Extra: Verify conversions with a round trip: `bytes.fromhex(x.hex()) == x`.
---
<!-- anki-mod: 1796868167 -->
<!-- anki-hash: 0283213021 -->
<!-- anki-id: 1796868167068 -->
<!-- status: approved -->
Q: [Ch0 / Python Bytes] For `x = 0xa7`, how do you get the high and low nibbles?  
A: `x >> 4` gives `0xa`; `x & 0x0f` gives `0x7`.  
Extra: One hex digit is one nibble, so shift and mask map directly onto reading the hex.
---
<!-- anki-mod: 1796868167 -->
<!-- anki-hash: c44762ed5a -->
<!-- anki-id: 1796868167183 -->
<!-- status: approved -->
Q: [Ch0 / Python Bytes] Contrast: out-of-range indexing vs out-of-range slicing on `bytes`.  
A: Indexing raises `IndexError`; slicing silently returns `b''`.  
Extra: A slice past the end can look like "no data" when it was actually a bad offset.
---
<!-- anki-mod: 1796868167 -->
<!-- anki-hash: f7abc27644 -->
<!-- anki-id: 1796868167310 -->
<!-- status: approved -->
Q: [Ch0 / Endianness] Why do the bytes alone never tell you a multi-byte integer's value?  
A: The value depends on byte order, which is extra information from the spec or the file, not from the bytes.  
Extra: A field is defined by offset, width and order, and all three come from the spec.
---
<!-- anki-mod: 1796868167 -->
<!-- anki-hash: 447e62aaf3 -->
<!-- anki-id: 1796868167439 -->
<!-- status: approved -->
Q: [Ch0 / Endianness] How does a wrong byte order corrupt an entire parse?  
A: It yields a plausible but wrong number, which gives a wrong skip distance, so every later field is misread.  
Extra: The error compounds forward, so wrong values downstream are a signal to recheck order upstream.
---
<!-- anki-mod: 1796868167 -->
<!-- anki-hash: 3ce6e93da4 -->
<!-- anki-id: 1796868167556 -->
<!-- status: approved -->
Q: [Ch0 / Endianness] What do `01 00` decode to under `<H` vs `>H`?  
A: `<H` gives 1; `>H` gives 256.  
Extra: Little-endian puts the least significant byte first.
---
<!-- anki-mod: 1796868167 -->
<!-- anki-hash: f138c0c2ab -->
<!-- anki-id: 1796868167696 -->
<!-- status: approved -->
Q: [Ch0 / Endianness] Contrast: `struct` format `@BHI` vs `<BHI`.  
A: `@BHI` is 8 bytes (native alignment padding); `<BHI` is 7 bytes.  
Extra: An explicit `<` or `>` removes padding, and `calcsize` confirms you consumed what you intended.
---
<!-- anki-mod: 1796868167 -->
<!-- anki-hash: 21d58df5cb -->
<!-- anki-id: 1796868167833 -->
<!-- status: approved -->
Q: [Ch0 / Endianness] What actually kills a wrong byte-order hypothesis?  
A: Self-consistency checks, such as chunk hops landing exactly on the file size or a length smaller than the file.  
Extra: How reasonable a value looks proves nothing.
---
<!-- anki-mod: 1796868167 -->
<!-- anki-hash: 61116a0bc3 -->
<!-- anki-id: 1796868167975 -->
<!-- status: approved -->
Q: [Ch0 / Endianness] Why can a test field of `ff ff` or `00 00` not discriminate between byte orders?  
A: Reversing identical bytes gives the same bytes, so both orders produce the same value.  
Extra: Pick test fields with distinct bytes, such as `12 34`.
---
<!-- anki-mod: 1796868168 -->
<!-- anki-hash: 4c4637e770 -->
<!-- anki-id: 1796868168122 -->
<!-- status: approved -->
Q: [Ch0 / Endianness] Network protocols are conventionally big-endian. Can you assume a file format is too?  
A: No. Each file format decides its own order, and some declare it in the file, such as ELF byte 5.  
Extra: Read the spec or header rather than relying on the network convention.
---
<!-- anki-mod: 1796868168 -->
<!-- anki-hash: 76e1f1be42 -->
<!-- anki-id: 1796868168237 -->
<!-- status: approved -->
Q: [Ch0 / Endianness] Decision: `struct` vs a slice with `int.from_bytes`?  
A: Use `struct` for several adjacent fields in one fixed record; use a slice with `int.from_bytes` for a single field.  
Extra: Avoid hand arithmetic beyond two bytes, and never accept a tool's answer you couldn't have predicted.
---
<!-- anki-mod: 1796868168 -->
<!-- anki-hash: 1d20f1ee40 -->
<!-- anki-id: 1796868168363 -->
<!-- status: approved -->
Q: [Ch0 / Shell Toolkit] What is the first move on an unknown blob, and why?  
A: `xxd | head`, because it shows the actual bytes with offsets rather than a tool's guess.  
Extra: Then use `file` and `strings` as supporting evidence.
---
<!-- anki-mod: 1796868168 -->
<!-- anki-hash: db5c95f95b -->
<!-- anki-id: 1796868168491 -->
<!-- status: approved -->
Q: [Ch0 / Shell Toolkit] `file` reports `data`. What does that mean?  
A: No magic rule matched; it does not mean the content is random.  
Extra: Keep going with `xxd` and structure analysis.
---
<!-- anki-mod: 1796868168 -->
<!-- anki-hash: 5fc12c8149 -->
<!-- anki-id: 1796868168619 -->
<!-- status: approved -->
Q: [Ch0 / Shell Toolkit] `strings` has shown no signal after 60 seconds. What do you do?  
A: Switch to `xxd` of the head and tail.  
Extra: Reading `strings` output longer hoping for signal is a known trap, since headers and trailers carry the structure.
---
<!-- anki-mod: 1796868168 -->
<!-- anki-hash: 334485d043 -->
<!-- anki-id: 1796868168737 -->
<!-- status: approved -->
Q: [Ch0 / Shell Toolkit] Write the `dd` command to extract bytes 16–23 from `f`.  
A: `dd if=f bs=1 skip=16 count=8`  
Extra: The cut is the half-open range [16, 24), and you verify it with a second method.
---
<!-- anki-mod: 1796868168 -->
<!-- anki-hash: f10b6853c6 -->
<!-- anki-id: 1796868168870 -->
<!-- status: approved -->
Q: [Ch0 / Shell Toolkit] Why does forgetting `bs=1` break a `dd` byte cut?  
A: `dd` counts in blocks of `bs` (default 512), so `skip=16` skips 8192 bytes instead of 16.  
Extra: The result still looks like valid output, which makes this error easy to miss.
