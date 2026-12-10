## Minimal-Edit Header Repair and Validation Loop

### Advance Organizer

**Goal.** When a file will not open, decide in under 3 minutes whether it is **mislabelled** (right bytes, wrong name) or **corrupt** (wrong bytes). Then, if it is corrupt, patch only the few bytes the format's rules say are wrong and check each patch with a program that reads the format.

**Refreshers you already own:**

- *PNG chunk walking (ch04.it01):* a PNG is an 8-byte signature followed by chunks laid out as length, type, data, CRC.
- *Magic numbers (ch01.it01):* the PNG signature is `89 50 4E 47 0D 0A 1A 0A`, always at offset 0.
- *Shell toolkit (ch00.it05):* `file`, `xxd`, `head`/`tail` and `dd` read and slice bytes.

**Three new ideas, in plain words:**

- **Minimal-edit principle.** Change the fewest bytes that make the reader accept the file. Every byte you do not touch is still evidence of what the file was.
- **In-place patching.** Overwrite bytes at a known position without rebuilding or shortening the file. Two ways: `dd conv=notrunc` or a Python `bytearray`.
- **Validate-by-parser loop.** A *parser* is any program that reads a file by the format's rules. After each patch, run the parser (`file` plus your chunk walker) and look at the verdict before patching again.

**Timebox for a novice:** 30 minutes total, with 3 of those for the first triage pass.

**Write this down before touching any byte (the stop trigger):**

> *"I will make at most 3 patches. A patch is one contiguous write of bytes whose correct value the spec tells me. If the walker is still not clean after 3, the damage is structural. I stop and go to ch05.it04."*

I count patches, not bytes, because the signature alone is 8 bytes. The idea is the same either way: a few spec-known writes, then stop.

> [!question] Entry Prediction  
> You hold two files. `flag.txt` makes `file` print `PNG image data`. `mystery` makes `file` print `data`, and its first 8 bytes are all `00`. You run `cp flag.txt flag.png` and `cp mystery mystery.png`. Predict what each viewer does, and what the second `cp` changed about the bytes.

> [!check]- Answer & Why  
> `flag.png` opens. `mystery.png` does not. `cp` changes the name, never the bytes. I confirmed this with `cmp`, which reported identical bytes after a rename. A rename can only fix a *mislabelled* file, one whose bytes were already right. `mystery` has wrong bytes, so renaming it only gives it a new name that is still wrong. The two files need different remedies, and telling them apart is the first skill in this unit.

---

### Conceptual Why + Worked Example

#### Why patching a few bytes works

A parser reads a PNG front to back. It checks the 8-byte signature first, then walks chunks. A zeroed signature makes it refuse the whole file at byte 0, even if the other thousands of bytes are perfect. So the repair is a single targeted write, not a reconstruction.

**Alternatives rejected:**

| Option | Verdict | Why |
| --- | --- | --- |
| Rename the file | Only for mislabelled files | The bytes are unchanged (observed with `cmp`) |
| Rebuild the whole file from scratch | Rejected | Slower and riskier. You cannot regenerate the pixel data, and you throw away intact evidence |
| GUI hex editor | Allowed | Fine for one edit, but nothing records what you did. A `dd` or Python line can be re-run |
| Auto-repair tool | Check afterwards | It hides which bytes were wrong. Do the repair once by hand so you know what the tool should have done |

#### Worked Example A: mislabelled (retired picoCTF 2019 "extensions", Forensics, 150 pts)

*Source-reported, not re-run here.* The challenge gives a file called `flag.txt`, and `file` reports it as a 1697 x 608 PNG image. The writeup's fix is to copy it to `flag.png` and open it. Another writeup confirms that its hex dump begins with `89 50 4E 47 0D 0A 1A 0A`. The decision rests on three points: [github](https://brootware.github.io/posts/extensions)[github](https://solivaquaant.github.io/my-small-blog/docs/pico-ctf/forensics/extensions)

- **Trigger:** the signature at offset 0 is already correct.
- **Verdict:** mislabelled, so rename only.
- **Rejected:** patching. There is nothing wrong to patch.

`[Unverified]`: I could not fetch the archived file in this environment, so I have not recorded its sha256. Download your copy from picoGym and run `sha256sum` on it before you start.

#### Worked Example B: corrupt (local drill, every output observed)

First build a known-good PNG and the chunk walker. This is the walker from ch04.it01 with one extra branch, which prints `STOP` instead of crashing when it cannot continue. Read it before you run it.

```bash
# base: Ubuntu 24.04.5 LTS | Python 3.12.3 | file 1:5.45-3build1 | xxd 2:9.1.0016-1ubuntu7.20 | coreutils 9.4
# On your pinned Debian/Kali image, record versions with `dpkg -s file xxd` and re-run.
# Equivalent output there is expected for these commands [Inference].
mkdir -p ~/lab && cd ~/lab
cat > mk.py <<'EOF'
import struct, zlib
def chunk(t, d):
    return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
w, h = 8, 4
raw = b''.join(b'\x00' + bytes([200, 30, 30]) * w for _ in range(h))
png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) \
      + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')
open('good.png', 'wb').write(png)
EOF
python3 mk.py
cat > walk.py <<'EOF'
import struct, sys, zlib
d = open(sys.argv[1], 'rb').read()
print('sig  ', d[:8].hex(' '), 'OK' if d[:8] == b'\x89PNG\r\n\x1a\n' else 'BAD')
pos = 8
while pos + 12 <= len(d):
    n, = struct.unpack('>I', d[pos:pos+4])
    t = d[pos+4:pos+8]
    if pos + 12 + n > len(d):
        print(f'{pos:5d} len={n:<6d} type={t!r} STOP: length runs past end of file ({len(d)} bytes)')
        break
    body = d[pos+8:pos+8+n]
    crc, = struct.unpack('>I', d[pos+8+n:pos+12+n])
    ok = (zlib.crc32(t + body) & 0xffffffff) == crc
    print(f'{pos:5d} len={n:<6d} type={t!r} crc={"OK" if ok else "BAD"}')
    pos += 12 + n
    if t == b'IEND': break
EOF
file good.png && python3 walk.py good.png
```

Observed:

```text
good.png: PNG image data, 8 x 4, 8-bit/color RGB, non-interlaced
sig   89 50 4e 47 0d 0a 1a 0a OK
    8 len=13     type=b'IHDR' crc=OK
   33 len=17     type=b'IDAT' crc=OK
   62 len=0      type=b'IEND' crc=OK
```

**Step 1. Copy first.** Run `cp good.png blob.png`. Every later write goes to the copy, so a bad patch never destroys the original. This costs one command.

**Step 2. Damage the copy, then triage.** Overwrite the first 8 bytes with zeros.

```bash
# base: same as above (dd from coreutils 9.4). Run in dash or bash.
printf '\000\000\000\000\000\000\000\000' | dd of=blob.png bs=1 seek=0 conv=notrunc 2>&1 | tail -1
file blob.png; xxd -l 16 blob.png; python3 walk.py blob.png
```

```text
8 bytes copied, <timing varies>
blob.png: data
00000000: 0000 0000 0000 0000 0000 000d 4948 4452  ............IHDR
sig   00 00 00 00 00 00 00 00 BAD
    8 len=13     type=b'IHDR' crc=OK
   33 len=17     type=b'IDAT' crc=OK
   62 len=0      type=b'IEND' crc=OK
```

*Read the evidence.* `file` says `data`, so its signature database found no match. The walker says `sig BAD`, yet all three chunks after it report `crc=OK`. The damage is confined to offset 0 through 7, and the rest of the file is intact. That makes this *corrupt*, not mislabelled, and it fits in one patch.

**Step 3. Patch once, using the spec's bytes.**

```bash
printf '\211PNG\r\n\032\n' | dd of=blob.png bs=1 seek=0 conv=notrunc 2>&1 | tail -1
```

Reading the flags:

- `bs=1` means one-byte units.
- `seek=0` means skip zero bytes of the *output* file before writing.
- `conv=notrunc` means do not cut the file down to what you wrote.

**Step 4. Validate with the parser, not with your eyes.**

```bash
file blob.png; python3 walk.py blob.png; cmp good.png blob.png && echo "byte-identical to original"
```

```text
blob.png: PNG image data, 8 x 4, 8-bit/color RGB, non-interlaced
sig   89 50 4e 47 0d 0a 1a 0a OK
    8 len=13     type=b'IHDR' crc=OK
   33 len=17     type=b'IDAT' crc=OK
   62 len=0      type=b'IEND' crc=OK
byte-identical to original
```

Both verdicts are clean and `cmp` confirms the patch restored the original exactly. In a real challenge you have no `good.png` to compare against, so the clean parser verdict is your only stop condition. That is why Step 4 exists.

The Python route, equivalent and re-runnable:

```bash
cat > patch.py <<'EOF'
import sys
b = bytearray(open(sys.argv[1], 'rb').read())
b[0:8] = bytes.fromhex('89504e470d0a1a0a')   # slice assignment: same length, so file size is unchanged
open(sys.argv[2], 'wb').write(b)
EOF
python3 patch.py damaged.png fixed.png
```

#### The loop as a picture

```mermaid
flowchart TD
  A[Unknown blob: copy it, record sha256] --> B[head -c 16 via xxd + file on a renamed copy]
  B --> C{First 8 bytes match the PNG signature?}
  C -- yes --> D[Mislabelled: cp to .png and open it]
  C -- no --> E{Tail shows IEND trailer 49 45 4E 44 AE 42 60 82?}
  E -- no --> X[Not a PNG, or truncated: re-triage]
  E -- yes --> F[Corrupt PNG: write down the 3-patch budget]
  F --> G[Patch one field with spec-known bytes, in place]
  G --> H[Run file + chunk walker]
  H --> I{Clean?}
  I -- yes --> J[Done: extract payload]
  I -- no, patches used less than 3 --> G
  I -- no, 3 patches spent --> S[Stop: structural damage, go to ch05.it04]
```

The diagram encodes two decisions (is the signature right, is the trailer present) and the loop's exit. The loop's exit condition is the walker's verdict, never "it looks fine".

#### Worked Example C: where the budget bites (retired picoCTF 2019 "c0rrupt", Forensics, 250 pts)

*Source-reported, not re-run here.* One writeup runs `binwalk` and sees zlib data at offset 91. It also finds the PNG trailer bytes `49 45 4E 44 AE 42 60 82` at the end of the file. It then restores the first 8 bytes to the PNG signature and fixes the IHDR chunk's length to `00 00 00 0d` and its type to `49 48 44 52`. It also says the sRGB, gAMA and pHYs chunks after IHDR needed repair, and that copying them from another PNG was the fastest route. A different writeup reports only a header fix, with the flag `picoCTF{c0rrupt10n_1847995}`. [github](https://cathymouse96.github.io/picoctf/c0rrupt)[github](https://johantannh.github.io/picoctf2019-writeup/forensics)

Here is what I take from that. **Offset 91 is a check you can do by hand:** the 8-byte signature plus the 25-byte IHDR chunk end at offset 33. An sRGB chunk is 13 bytes, gAMA is 16 and pHYs is 21, which brings you to 83. The 8 bytes of IDAT's length and type bring you to 91, where the zlib stream begins. The arithmetic matches the layout the writeup describes. `[Inference]`: I did not run it on the actual file.

The two writeups disagree about how much was damaged, so you must diff your own copy. The **trailer check** is what makes "corrupt PNG" a safe verdict. The signature, IHDR length and IHDR type are exactly three patches, so any damage beyond those lands at the budget line.

**Failed path to kill:** "rename the damaged file and it will open." Evidence: in the drill, `blob2_renamed.jpg` was still reported as `data`. `file` keys on the bytes, and no extension changes them.

---

### Faded Example

Use only the facts reported for c0rrupt in Worked Example C. Fill in the blanks before opening the answer.

1. The trailer bytes are present at the end, so the verdict is: **_____**.
2. Write the three patches as `(offset, length, bytes)` triples, in the order you would apply them: signature, IHDR length, IHDR type. Take the IHDR offsets from the layout above.
3. After patch 3, the walker still shows `BAD` on the chunk after IHDR. What do you do next, and which rule says so?

> [!question] Fill in 1–3, then open the answer

> [!check]- Answer & Why
>
> 1. **Corrupt PNG**, not mislabelled and not "not a PNG". The `IEND` trailer is intact evidence that the file really is a PNG, and the signature at offset 0 is wrong.
> 2. `(0, 8, 89 50 4E 47 0D 0A 1A 0A)`, then `(8, 4, 00 00 00 0D)`, then `(12, 4, 49 48 44 52)`. The IHDR chunk starts at offset 8, with its 4-byte length first and its 4-byte type next. Each value comes from the spec, so you are never guessing.
> 3. **Stop.** The budget is spent and the walker is still not clean, so the damage is structural, and the unit's stop trigger sends you to ch05.it04. Do not squeeze in a fourth, fifth, sixth patch. Each extra guess costs time and risks burying the real fault. One writeup copied the later chunks from a reference PNG, which is a structural repair and belongs to that later unit.

---

### Boundary Conditions & Failure Modes

| Failure | Observed or source | How it shows | Fix |
| --- | --- | --- | --- |
| `dd` without `conv=notrunc` | Observed | The file shrank from 74 bytes to 8 | Re-copy from the original, add `conv=notrunc` |
| `printf '\x89...'` in `dash` | Observed | `xxd` showed `5c78 3839` (the literal text `\x89`), not byte `89` | Use octal escapes (`\211`) or a Python `bytes.fromhex` |
| `file` says PNG but the file is still broken | Observed | In a variant where I zeroed the signature and also set the IDAT length field to `0x00000fff`, `file` reported `PNG image data, 8 x 4, ...` while the walker printed `STOP: length runs past end of file (74 bytes)` | Trust the walker as the second opinion. `file` only inspects the start. Diagnosing the stop is ch05.it04 |
| Viewer error is ambiguous | Source: in picoCTF 2018 "Forensics Warmup 2", a JPEG named `.png` made the viewer say "Not a PNG file" | A *mislabelled* file also produces a viewer error | Check the first bytes before blaming corruption |
| Hex offset passed as decimal | Observed (used `seek=33` for `xxd` offset `00000021`) | A wrong offset overwrites the wrong field | Convert hex to decimal first: `0x21` is 33 |
| Patching the only copy | Process | No way back | Step 1 of the loop: copy, then record sha256 [ctftime](https://ctftime.org/writeup/13269) |

**Stop and re-triage if:** the 3-patch budget is spent and the walker is still not clean, or the first 8 bytes are correct but `file` still says `data` (the problem is elsewhere), or no `IEND` trailer is present at the end (it may not be a complete PNG at all).

> [!question] Retrieval Check  
> After your first patch, `file` prints `PNG image data, 8 x 4, ...` but your walker prints `STOP: length runs past end of file`. Which verdict do you believe, and what do you do next?

> [!check]- Answer & Why  
> Believe the walker. `file` inspects only the start of the file, so a correct signature and IHDR can make it report PNG even when a later chunk length is wrong. The walker checks every chunk, so its `STOP` is the stronger evidence that the file is still broken. Record where it stopped and count the patch you just made against the 3-patch budget. If the budget is spent, the damage is structural and you go to ch05.it04. Do not trust the friendly `file` verdict and declare the file repaired.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem 1 (unassisted)  
> You ran `dd of=fixed.png bs=1 seek=0` with the correct 8 signature bytes, and forgot `conv=notrunc`. `ls -l` now shows `fixed.png` is 8 bytes. Say what happened to the other bytes, whether `fixed.png` can be repaired by more patches, and the one habit that would have made this a 5-second fix.

> [!check]- Answer & Why  
> Without `conv=notrunc`, `dd` truncates the output file to the length it wrote, so everything after byte 8 is gone (observed: 74 bytes became 8). The remaining 8 bytes cannot be patched back to health, because the missing data is not stored anywhere. The habit is Step 1: work on a copy. Re-copy from the original and rerun with `conv=notrunc`. That is also why you record the original's sha256 first, so you can prove which version you started from.

> [!question] Problem 2 (transfer, new artifact)  
> A public writeup of a past BroncoCTF challenge ("Magic Ways") reports these triage results:
>
> - `file` says `data`.
> - `pngcheck` says it is not a PNG.
> - `binwalk` lists zlib data at offset **41**.
> - The first 8 bytes are `DE AD BE EF 00 00 00 00`.
>
> It then reports further breakage after the signature was fixed. What is your verdict, your first patch, and your decision once the signature is right but the parser is still unhappy?

> [!check]- Answer & Why  
> The writeup reports the first fix as replacing those 8 bytes with `89 50 4E 47 0D 0A 1A 0A`, and says that more repairs followed, namely a zeroed IHDR height and the IHDR's checksum. Offset 41 supports a plain layout: 8 signature + 25 IHDR + 8 for the IDAT length and type is exactly 41, so no extra chunks sit between IHDR and the data. That makes it corrupt, not mislabelled, with a signature patch as patch 1. After the loop runs again and the parser is still unhappy, the cause is inside IHDR's own fields. Hand-editing guessed values is outside this unit, and working out *what* the right values are is the next unit's work (ch05.it02, checksum as oracle). Stop here, record where you stopped, and move on. `[Unverified]`: I have not run this file myself. [dev](https://dev.to/exploitnotes/broncoctf-magic-ways-writeup-4ck6)

---

### Retention Anchors

**Decision triggers:**

- First 8 bytes already match the spec, so **rename only**.
- First 8 bytes wrong and an intact trailer (`IEND` for PNG) at the end, so **corrupt, patch the header**.
- `file` says `data` *and* the walker stops early, so **stop at 3 patches** and go to ch05.it04.

**Invariants:**

- A rename changes the name, never the bytes (`cmp` proves it).
- A patch should keep the file the same length, so use `conv=notrunc` or a same-length `bytearray` slice.
- Spec-known bytes only: if you must guess, you have left this unit's scope.

**Error traps:**

- Fixing the extension is not fixing the file.
- Repair is not rewriting. Change a handful of bytes and leave the rest alone.
- `file` can say PNG while the structure is broken. The walker gets the last word.

**Ledger line (hand vs tool):** repair once by hand with `dd`, then once with an auto-repair tool if you have one (I have not run any here). Write down which was faster, and which told you more about *what was wrong*. The tool is faster but explains less, and the unit's goal is knowing what the tool should have done.

**Next:** ch05.it02, where a CRC that no longer matches becomes a clue instead of an obstacle.
