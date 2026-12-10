## Chapter 0 Synthesis: Pretraining: Lab, Bytes, Python, and Truth-Checking Rules

Correction to my heading: the title should read exactly as given. Here is the sheet with the correct heading.

## Chapter 0 Synthesis: Pretraining: Lab, Bytes, Python, and Triage Rules

### Cross-Unit Mental Model Map

```mermaid
graph TD
  A["Pinned lab: versions recorded from the running lab"] --> B["Original capture is evidence: hash it, read-only"]
  B --> C["capinfos decides what the file really is"]
  C --> D["tshark -Y or tcpdump -nn -r, output goes to /work"]
  D --> E["Raw bytes and text fields to read"]
  E --> F["Bytes: hex, ASCII, magic numbers, base64"]
  F --> G["Python: rb, slice, struct.unpack, decode last"]
  G --> H["Oracle: file, xxd, or a known value"]
  H --> I["Judge a decode by its output, not its exit code"]
  J["Triage: rank pages in 15 min, 30 min per challenge"] --> K["Written hypothesis with a kill condition"]
  K --> L["Flag format: crib search and fullmatch gate"]
  L --> F
  I -->|"3 failed decoders or unrecognised output"| K
  M["No new artifacts at the 15 min trigger"] --> K
  I --> N["Candidate flag passes fullmatch on bytes"]
  N --> O["Platform confirmation is the only real proof"]
```

Read the map in three passes. The lab spine (A to D) keeps evidence trustworthy. The bytes spine (E to I) turns that evidence into meaning. The triage loop (J to O) decides when to keep going and when to change approach.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | What goes wrong if you mix them up |
| --- | --- | --- | --- |
| `capinfos` vs `tshark` printing nothing | **`capinfos`**: you need to know what the file is and how many packets it holds (`capinfos -c`). | **`tshark -Y`**: you need to filter, decode or extract fields into `/work`. | "`tshark` printed nothing, so the file is empty." Your filter matched nothing, but the file holds packets. |
| `tshark` vs `tcpdump -nn -r` | **`tshark`**: it is installed and you need decoding, filtering or extraction. | **`tcpdump -nn -r`**: no tooling is on the machine and you only need a quick read. | You waste time on `apt-get`. If it fails twice, stop and check the container network. |
| File extension vs file identity | **`capinfos` / `file`**: they are the arbiter of what the file really is. | **Extension**: a hint only. | You trust a name and analyse the wrong kind of file. |
| Byte vs character | **Byte**: a number from 0 to 255, two hex digits. | **Character**: a human symbol. ASCII covers `0x20` to `0x7e`. | You expect every byte to be readable. `xxd` shows non-printable bytes as `.`. |
| Hex vs base64 | **Hex**: 2 digits per byte, alphabet `0-9a-f`. | **Base64**: 4 characters per 3 bytes, `=` padding, no key. | Hex characters also fit the base64 alphabet, so alphabet alone cannot separate them. Length and context decide. |
| Base64 as transport vs secrecy | **Transport**: it moves bytes through text-only channels. | **Secrecy**: needs a key, which base64 never has. | You call something "encrypted" when it is only encoded. |
| Python `bytes` vs `str` | **`bytes`**: `'rb'`, slicing, `struct.unpack`. `bytes[i]` is an `int`. | **`str`**: text, only after you decode last. | `b'IHDR' == 'IHDR'` is silently `False`. Text mode on binary data raises errors or destroys it. |
| Decode "succeeded" vs decode was right | **Output check**: printable text or a known magic number. | **Exit code**: only says the decoder ran. | Decoders can succeed on wrong input. You act on garbage. |
| Flag format as search key vs submission gate | **Search key**: encoded prefix cribs (plain, hex, base64) to confirm or kill "plain text". | **Submission gate**: `fullmatch` on bytes before you submit. | A crib miss is weak evidence, because base64 matches at only one offset and strings can split across packets. A passing gate still needs platform confirmation. |
| Hypothesis vs kill condition | **Hypothesis**: what you think is happening. | **Kill condition**: a named observation and a time that proves you wrong. | With no kill condition you stay on a wrong idea until the 30 minutes are gone. |

### Interleaved Practice Set

> [!question] Problem 1: The silent file  
> A teammate gives you `evidence.pdf`, saying it's "the capture." You run `tshark -r evidence.pdf` and get no output. You are tempted to conclude it's empty, and you want to open it in a hex editor and tidy up a damaged header "just a little." What do you do, in order?

> [!check]- Answer & Why
>
> 1. **Fingerprint and lock first.** Hash the original and make it read-only. The original is evidence and is never edited in place.
> 2. **Run `capinfos`.** It shows what the file really is, and `capinfos -c` shows the packet count. The `.pdf` extension proves nothing, and empty `tshark` output proves nothing either.
> 3. **Do not edit the header.** Once you change a byte, the fingerprint no longer matches and everything after is suspect. Work on a copy in `/work` if you need to experiment.
>
> This blends the lab unit (fingerprint, `capinfos`, evidence invariant) with the error traps "empty output means empty file" and "trust the extension."

> [!question] Problem 2: The script that "works"  
> You want the image width from a PNG. Your script uses `open(path).read()` and crashes on the first byte. You switch to `'rb'`, slice `data[16:20]`, and print `struct.unpack('<I', ...)`. It prints a large, plausible-looking number, and `file` says the image is much smaller. List what went wrong and how you fix it.

> [!check]- Answer & Why
>
> - **Text mode on binary data.** The first PNG byte, `0x89`, is above `0x7f`, so use `'rb'`. Decoding to text destroys non-text data, so decode last, if at all.
> - **Wrong byte order.** `<I` is little-endian. PNG's `IHDR` fields are big-endian, so use `'>I'`. A wrong byte order gives believable numbers, which is why it is dangerous.
> - **The oracle caught it.** `file` (or `xxd`, or a known value) is what you check your own numbers against. Trust the oracle over your script until they agree.
> - **Also check the slice.** `struct.unpack` needs exactly 4 bytes for `'>I'`, and slicing past the end gives a shorter result with no error.
>
> This links the Python unit with the bytes unit (magic numbers, `xxd`) and the "get an oracle first" trigger.

> [!question] Problem 3: The crib that missed  
> The challenge flag format for this drill is `CTF{...}`. You search the capture for the plain text `CTF{`, the hex `4354467b`, and the base64 `Q1RGew==`. None match, and you have spent 15 of your 30 minutes with nothing new in your log. Your hypothesis was "the flag is sitting in plain text." What do you conclude and do?

> [!check]- Answer & Why
>
> - **The misses are not proof.** Base64 cribs match only at one offset, so a miss is weak evidence. Raw-byte search can also miss strings split across packets.
> - **But the trigger has fired.** At 15 of 30 minutes with no new artifacts, your hypothesis has met its kill condition. Write that down and change hypothesis, for example "the data is encoded or split across packets, so extract with `tshark -Y` into `/work` and inspect the bytes."
> - **Before submitting anything later**, run `fullmatch` on bytes, because a hidden `\r` or trailing space can look like a flag but fail the check. Then confirm on the platform.
>
> This blends flag-format cribs and the timebox from the CTF unit with the base64 boundary condition from the bytes unit and the extraction step from the lab unit.

> [!question] Problem 4: Two things that don't match  
> Your `apt-get install` for a tool fails, then fails again. Separately, the SHA-256 you compute for the capture does not match the hash printed in the unit notes. A classmate says both mean the lab is broken. How do you sort out what each actually tells you?

> [!check]- Answer & Why
>
> - **`apt-get` failing twice** is a trigger: stop retrying and check the container network. Meanwhile, if `tcpdump` is present, `tcpdump -nn -r` gives you a read-only first look, and anything you save goes to `/work`.
> - **The hash mismatch** is not automatically alarming. The unit's hashes belong to the author's copies, so your pinned Debian/Kali output is `[Unverified]` until you re-run it. Record your own fingerprint from your own lab. That becomes your baseline.
> - **The real alarm** is your own fingerprint changing between two of your own runs. That means the file was altered.
> - **Versions** come from the running lab, never from memory.
>
> This ties the lab invariants to the boundary condition in the bytes unit about hashes belonging to the author's copies.

### Novel Transfer Challenge

> [!question] The text file that "isn't a capture"  
> A teammate hands you `dump.pcapng` and also pastes a line they extracted with `tshark -Y` from it, saying "it's encrypted, I give up." The line is 40 characters long, has no `=` at the end, and begins `UEsDBBQA`. The platform's flag format is `CTF{...}`. You have 30 minutes for the challenge and have used 5. Describe, step by step, what you would do and what you would not do. Hint: base64 turns 3 bytes into 4 characters, and ZIP files begin `50 4b 03 04`.

> [!check]- Answer & Why
>
> 1. **Protect the evidence.** Hash `dump.pcapng`, make it read-only, and run `capinfos` to confirm it really is a capture with a non-zero packet count. Keep all your output in `/work`.
> 2. **Classify the string by alphabet and length.** The characters fit base64, and 40 is a multiple of 4. Because 40 characters is a multiple of 4 and holds a whole number of 3-byte groups' worth of text (30 bytes), `=` padding can be absent, so no `=` does not rule out base64.
> 3. **Decode the first 8 characters by hand or with Python.** `UEsDBBQA` decodes to `50 4b 03 04 14 00`. That begins with the ZIP magic bytes. So this is not encrypted, it is a base64-encoded ZIP file. Base64 is transport, not secrecy.
> 4. **Decode the whole string with `b64decode` into `bytes`, and write it to `/work` in binary mode.** Do not decode to text. Check it with `xxd` and `file` as oracles. Judge the result by its output (a recognised ZIP signature), not by the decoder's exit code.
> 5. **Then open the archive in `/work`**, never in the original's location, and look for a string matching `CTF{...}`. Test it with `fullmatch` on bytes, then confirm it on the platform.
> 6. **Timebox.** Write your hypothesis ("this blob is a base64 ZIP containing the flag") with a kill condition, for example "if the decoded bytes are not a valid ZIP, or I have no new artifacts by minute 15, I re-triage." Also re-triage after 3 failed decoders, or if the output is neither printable text nor a known magic number.
>
> What you would not do: call it encrypted, edit the capture, or try to decode it to text first. A wrong guess here costs seconds if you check the alphabet, length and magic bytes first, and minutes if you spray decoders at it. The 5 minutes used so far leaves plenty of room to follow this order.
>
> This blends all four units: evidence handling and `/work` (lab), magic numbers and base64 (bytes), `rb` and an oracle (Python), and hypothesis, kill condition, `fullmatch` and timebox (CTF mechanics).
