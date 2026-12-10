---
deck: Tech::CA-CTF::ctf_05_network_traffic_analysis
tags: [weave, ch00]
status: draft
---

<!-- anki-mod: 1796868343 -->
<!-- anki-hash: 6c0ed1aec0 -->
<!-- anki-id: 1796868343328 -->
<!-- status: approved -->
Q: [Ch00 / Pinned lab] Why hash the capture and make it read-only *before* running any analysis?  
A: The original is evidence, and the hash lets you prove later that it never changed.  
Extra: Without a fingerprint, any discrepancy in later results could be a corrupted or edited file, and you could not rule that out.
---
<!-- anki-mod: 1796868343 -->
<!-- anki-hash: 7e8f8e1d84 -->
<!-- anki-id: 1796868343501 -->
<!-- status: approved -->
Q: [Ch00 / Pinned lab] `tshark` prints nothing on a new capture. What is the right check before concluding the file is empty?  
A: Run `capinfos -c` to get the packet count.  
Extra: Silence can come from a filter or decode mismatch, and `capinfos` reports what the file contains regardless of what `tshark` displayed.
---
<!-- anki-mod: 1796868343 -->
<!-- anki-hash: 1dd0b52250 -->
<!-- anki-id: 1796868343650 -->
<!-- status: approved -->
Q: [Ch00 / Pinned lab] A file is named `traffic.pcap`. What decides whether it really is a capture?  
A: `capinfos` (what the tool parses), not the extension.  
Extra: An extension is just a label anyone can change, so only the tool's reading of the content is evidence.
---
<!-- anki-mod: 1796868343 -->
<!-- anki-hash: 8f325eaa4a -->
<!-- anki-id: 1796868343828 -->
<!-- status: approved -->
Q: [Ch00 / Pinned lab] Contrast: when do you reach for `tshark -Y` rather than `tcpdump -nn -r`?  
A: Use `tshark -Y` when you need protocol decoding, filtering, or field extraction. Use `tcpdump -nn -r` when the machine has no other tooling.  
Extra: `tcpdump` is the minimal fallback, while `tshark` has the dissectors you need for extraction into `/work`.
---
<!-- anki-mod: 1796868343 -->
<!-- anki-hash: 86a0a7426f -->
<!-- anki-id: 1796868343979 -->
<!-- status: approved -->
Q: [Ch00 / Pinned lab] You edit the capture "just a little" while analysing. Why is everything afterwards suspect?  
A: The file no longer matches its recorded fingerprint, so you can't tell your conclusions came from the original evidence.  
Extra: The fix is to write all derived output to `/work` and leave the original untouched.
---
<!-- anki-mod: 1796868344 -->
<!-- anki-hash: e7dbc39fba -->
<!-- anki-id: 1796868344161 -->
<!-- status: approved -->
Q: [Ch00 / Pinned lab] Why record tool versions from the running lab rather than from memory?  
A: Flags, dissectors and output formats change between versions, so only the running lab gives a reproducible record.  
Extra: Remembered versions are unverified claims about a different environment than the one you are analysing in.
---
<!-- anki-mod: 1796868344 -->
<!-- anki-hash: 1f006066bc -->
<!-- anki-id: 1796868344344 -->
<!-- status: approved -->
Q: [Ch00 / Pinned lab] `apt-get` has failed twice in the container. What should you do next, and why?  
A: Stop retrying and check the container's network.  
Extra: Two identical failures point to an environment fault, so more retries only burn time.
---
<!-- anki-mod: 1796868344 -->
<!-- anki-hash: f77dc1a598 -->
<!-- anki-id: 1796868344542 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] Why do two hex digits make exactly one byte?  
A: One hex digit encodes 4 bits, and a byte is 8 bits.  
Extra: This is why `xxd` prints bytes as pairs and why a pair ranges from `00` to `ff` (0–255).
---
<!-- anki-mod: 1796868344 -->
<!-- anki-hash: c644de55aa -->
<!-- anki-id: 1796868344739 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] Where does a byte's "meaning" come from, if the byte only holds a number 0–255?  
A: From a reading convention you infer: text encoding, file header, or transport encoding.  
Extra: The same `0x41` is `A` as ASCII, a length in a header, or part of a pixel, depending on context.
---
<!-- anki-mod: 1796868344 -->
<!-- anki-hash: 22e3462805 -->
<!-- anki-id: 1796868344946 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] What does a `.` in the right-hand column of `xxd` mean?  
A: A byte outside printable ASCII (`0x20`–`0x7e`). It is not necessarily a real period.  
Extra: Because `xxd` collapses all non-printable bytes to `.`, you must read the hex column to tell them apart.
---
<!-- anki-mod: 1796868345 -->
<!-- anki-hash: 432f84ca65 -->
<!-- anki-id: 1796868345138 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] A blob named `data.bin` starts `50 4b 03 04`. What is it, and what makes you say so?  
A: A ZIP archive, because those four bytes are the ZIP magic number.  
Extra: Magic bytes outrank the filename, and the PNG equivalent is `89 50 4e 47 0d 0a 1a 0a`.
---
<!-- anki-mod: 1796868345 -->
<!-- anki-hash: 2579ee3e89 -->
<!-- anki-id: 1796868345319 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] Why is base64 "transport, not secrecy"?  
A: It needs no key, so anyone can reverse it.  
Extra: It only re-writes bytes using `A-Z a-z 0-9 + /` so binary data survives text channels.
---
<!-- anki-mod: 1796868345 -->
<!-- anki-hash: ec282a3d0f -->
<!-- anki-id: 1796868345485 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] A decoder exits with status 0. Why is that not proof the decode was right?  
A: Decoders can "succeed" on wrong input, so you judge a decode by its output.  
Extra: Good output is printable text or a recognisable magic number. Anything else is a sign to re-triage.
---
<!-- anki-mod: 1796868345 -->
<!-- anki-hash: a0782af3d0 -->
<!-- anki-id: 1796868345629 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] Contrast: a string of only `0-9a-f` characters. Why can't its alphabet alone tell you hex from base64?  
A: Every hex character is also in the base64 alphabet, so length and context have to decide.  
Extra: Hex uses 2 characters per byte, base64 uses 4 per 3 bytes, so length and surrounding context are the discriminators.
---
<!-- anki-mod: 1796868345 -->
<!-- anki-hash: 894887aec2 -->
<!-- anki-id: 1796868345780 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] A 24-character string of `[A-Za-z0-9+/]` with no `=` is base64. How many bytes does it decode to?  
A: 18 bytes.  
Extra: Base64 turns 3 bytes into 4 characters, so 24 × 3/4 = 18, and a length divisible by 4 with no padding is consistent.
---
<!-- anki-mod: 1796868345 -->
<!-- anki-hash: 6aeb2ffd1a -->
<!-- anki-id: 1796868345933 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] The string has no `=` at the end. Does that rule out base64?  
A: No.  
Extra: Padding only appears when the byte count is not a multiple of 3 (`bases.txt` is an example without it).
---
<!-- anki-mod: 1796868346 -->
<!-- anki-hash: 57be2b7d31 -->
<!-- anki-id: 1796868346078 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] Why check alphabet and length before running a battery of decoders?  
A: Recognition costs seconds, while spraying decoders costs minutes and can produce misleading "successful" outputs.  
Extra: Spraying also invites trusting a decode that merely exits cleanly.
---
<!-- anki-mod: 1796868346 -->
<!-- anki-hash: e9753d68b0 -->
<!-- anki-id: 1796868346233 -->
<!-- status: approved -->
Q: [Ch00 / Reading bytes] What are the two triggers to stop decoding and re-triage?  
A: Three failed decoders, or output that is neither printable nor a known magic number.  
Extra: Both mean your model of the encoding is wrong, so more decoders won't fix it.
---
<!-- anki-mod: 1796868346 -->
<!-- anki-hash: 31b66f0263 -->
<!-- anki-id: 1796868346377 -->
<!-- status: approved -->
Q: [Ch00 / Python bytes] What type does `data[0]` return versus `data[0:1]` when `data` is `bytes`?  
A: `data[0]` is an `int`. `data[0:1]` is `bytes`.  
Extra: This asymmetry is the root of many `TypeError` and silent-comparison bugs.
---
<!-- anki-mod: 1796868346 -->
<!-- anki-hash: 155e917b33 -->
<!-- anki-id: 1796868346535 -->
<!-- status: approved -->
Q: [Ch00 / Python bytes] Why does `b'IHDR' == 'IHDR'` evaluate to `False` without any error?  
A: `bytes` and `str` are different types, and Python compares them as unequal rather than raising.  
Extra: Compare like with like, such as `data[12:16] == b'IHDR'`, or the check silently never fires.
---
<!-- anki-mod: 1796868346 -->
<!-- anki-hash: 8ceb01de32 -->
<!-- anki-id: 1796868346705 -->
<!-- status: approved -->
Q: [Ch00 / Python bytes] A file's first byte is above `0x7f`. How should you open it, and why?  
A: In `'rb'` mode.  
Extra: Text mode decodes bytes as characters, which can corrupt or reject binary data. Decode last, if at all.
---
<!-- anki-mod: 1796868346 -->
<!-- anki-hash: f032cd7628 -->
<!-- anki-id: 1796868346877 -->
<!-- status: approved -->
Q: [Ch00 / Python bytes] A field sits at a known offset. What is the two-step pattern to read it as a number?  
A: Slice `data[a:b]`, then `struct.unpack` the slice with the right format.  
Extra: Slicing isolates exactly the bytes the format describes, since `unpack` needs an exact-size buffer.
---
<!-- anki-mod: 1796868347 -->
<!-- anki-hash: 740e6a42e1 -->
<!-- anki-id: 1796868347045 -->
<!-- status: approved -->
Q: [Ch00 / Python bytes] You slice past the end of the data and `struct.unpack` raises. Why an unpack error and not an `IndexError`?  
A: Slicing never raises. It returns a shorter `bytes`, and `unpack` then fails on the size mismatch.  
Extra: The real fault is the offset or file length, so check `len(data)` before blaming the format string.
---
<!-- anki-mod: 1796868347 -->
<!-- anki-hash: ccb36b74d5 -->
<!-- anki-id: 1796868347257 -->
<!-- status: approved -->
Q: [Ch00 / Python bytes] Your script prints a plausible width of 256 for an image that `file` says is 65536 wide. What is the likely bug, and what caught it?  
A: Wrong byte order in the `struct` format (e.g. `<` instead of `>`), caught by an independent oracle (`file`).  
Extra: A wrong byte order still gives believable numbers, so never trust your script's output without an oracle.
---
<!-- anki-mod: 1796868347 -->
<!-- anki-hash: f10e2d2b13 -->
<!-- anki-id: 1796868347405 -->
<!-- status: approved -->
Q: [Ch00 / Python bytes] You pull a base64 string out of a log. What do you do first?  
A: Run `b64decode` (or `bytes.fromhex` for hex) to get bytes, then handle it like any other bytes.  
Extra: Once decoded, the same slicing and `struct` workflow applies, and only decode to text at the very end.
---
<!-- anki-mod: 1796868347 -->
<!-- anki-hash: 1a6f6b93b6 -->
<!-- anki-id: 1796868347558 -->
<!-- status: approved -->
Q: [Ch00 / Python bytes] The same `TypeError` appears for the third time. What should you do instead of patching again?  
A: Stop and rebuild your model of which variables are `int`, `bytes`, and `str`.  
Extra: Repeated identical errors mean your type assumptions are wrong, so a fourth patch won't fix them.
---
<!-- anki-mod: 1796868347 -->
<!-- anki-hash: 32e5bc998f -->
<!-- anki-id: 1796868347698 -->
<!-- status: approved -->
Q: [Ch00 / Python bytes] Write `ihdr.py`: take a PNG path from `sys.argv`, check the magic, check the chunk type, and print width and height.  
A:

```python
import struct, sys
d = open(sys.argv[1], 'rb').read()
assert d[:8] == b'\x89PNG\r\n\x1a\n'
assert d[12:16] == b'IHDR'
w, h = struct.unpack('>II', d[16:24])
print(w, h)
```

Extra: Width and height are big-endian 4-byte integers at offsets 16–24. The script only reads the evidence and never writes to it.
---
<!-- anki-mod: 1796868347 -->
<!-- anki-hash: ef406df300 -->
<!-- anki-id: 1796868347853 -->
<!-- status: approved -->
Q: [Ch00 / CTF mechanics] The flag format plays two roles. What are they?  
A: A search key (encoded prefix cribs) and a submission gate (`fullmatch` on bytes).  
Extra: One known prefix lets you test for plain text quickly and also validate a candidate before you submit.
---
<!-- anki-mod: 1796868348 -->
<!-- anki-hash: 1d31fa18f9 -->
<!-- anki-id: 1796868348018 -->
<!-- status: approved -->
Q: [Ch00 / CTF mechanics] Why search for the flag prefix in several encodings instead of just plain text?  
A: A known prefix gives cribs in base64, hex and so on, so you can confirm or kill the "plain text" hypothesis without scrolling.  
Extra: Each encoding turns a known string into a known pattern you can grep for.
---
<!-- anki-mod: 1796868348 -->
<!-- anki-hash: 6e4e36bb98 -->
<!-- anki-id: 1796868348208 -->
<!-- status: approved -->
Q: [Ch00 / CTF mechanics] Your base64 crib of the flag prefix finds nothing. Why is that only weak evidence?  
A: A base64 crib only matches at one alignment (offset mod 3), so a miss at that alignment doesn't rule out the flag.  
Extra: The same bytes encode differently depending on where they start in the stream.
---
<!-- anki-mod: 1796868348 -->
<!-- anki-hash: b1fcfc5865 -->
<!-- anki-id: 1796868348359 -->
<!-- status: approved -->
Q: [Ch00 / CTF mechanics] A raw-byte search for the flag finds nothing, but the flag may still be in the capture. Why?  
A: Raw-byte search can miss strings split across packets.  
Extra: Reassemble the stream first (or search the reassembled payload), since packet boundaries don't respect string boundaries.
---
<!-- anki-mod: 1796868348 -->
<!-- anki-hash: 1d9effc185 -->
<!-- anki-id: 1796868348544 -->
<!-- status: approved -->
Q: [Ch00 / CTF mechanics] A candidate flag looks perfect on screen but fails the byte-level check. What is the likely cause?  
A: A hidden `\r` or trailing space.  
Extra: `fullmatch` on bytes sees every byte, while your eyes skip invisible characters.
---
<!-- anki-mod: 1796868348 -->
<!-- anki-hash: d84967cba0 -->
<!-- anki-id: 1796868348664 -->
<!-- status: approved -->
Q: [Ch00 / CTF mechanics] Why write each hypothesis with a kill condition naming both an observation and a time?  
A: A wrong hypothesis produces no new artifacts, so a stated observation and deadline force you to drop it instead of drifting.  
Extra: With a 30-minute challenge budget, the trigger at 15 minutes is where an empty log demands a change.
---
<!-- anki-mod: 1796868348 -->
<!-- anki-hash: 96dba7ff3d -->
<!-- anki-id: 1796868348809 -->
<!-- status: approved -->
Q: [Ch00 / CTF mechanics] Triage ranks challenges by points and verbs. When should you override that ranking?  
A: When evidence disagrees, such as a "hard" challenge that shows easy artifacts early. Points and verbs are proxies [Inference].  
Extra: Re-rank on observations, because the proxies were guesses made before you had seen any data.
---
<!-- anki-mod: 1796868348 -->
<!-- anki-hash: b077becf2f -->
<!-- anki-id: 1796868348988 -->
<!-- status: approved -->
Q: [Ch00 / CTF mechanics] A string passes your local format check. Can you treat the challenge as solved?  
A: No. Only platform confirmation counts.  
Extra: Format checks catch typos and formatting errors, but they can't tell a true flag from a decoy that fits the pattern.
