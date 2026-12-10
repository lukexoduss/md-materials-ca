## ZIP: Reading From the End

### Advance Organizer

**Where you are.** Chapter 4, unit 18. In ch04.it01 you walked PNG forward: fixed 8-byte signature, then repeated length, type, data and CRC. In ch03.it03 you learned that raw DEFLATE has no frame and needs `wbits=-15`. ZIP breaks the "magic at offset 0, read forward" habit, and it uses raw DEFLATE inside.

**Problem solved.** Given a blob that might be a ZIP, you will find it, list its members and extract one using only byte inspection, even when extra bytes sit in front.

**New terms (budget: three):**

- **EOCD** (end-of-central-directory record): a 22-byte-plus record, signature `50 4B 05 06`, that sits at the end of the file.
- **Central directory** (`50 4B 01 02`): a table of contents at the back. It repeats the details of each **local file header** (`50 4B 03 04`), the small header placed in front of each member's data.
- **Absolute offsets**: positions counted from the archive's first byte. Bytes added in front shift where everything really is, so readers locate the EOCD first.

> [!info] Lab and provenance (read once)
>
> - **Sample:** `six-1.16.0-py2.py3-none-any.whl` from PyPI. A wheel is an ordinary ZIP. It is a pinned public sample, not a CTF challenge. I named no retired challenge because I could not verify an archived copy. Swap one in if your unit list requires it.
> - **Derived files:** `prefixed.bin` and `streamed.zip` are built by the commands below, not downloaded.
> - **Environment:** every output below was observed on Ubuntu 24.04.5 with `unzip 6.0-28ubuntu4.1`, `file 1:5.45`, `coreutils 9.4`, Python 3.13.18 (stdlib only) and pip 26.2.1. The unit calls for Debian stable or Kali, and I did not run it there. [Unverified on Debian/Kali.] Record your own versions with `dpkg -s unzip file coreutils`.
> - **Free equivalent:** `xxd` was not installed in my environment. I used `od -A d -t x1z`, which gives the same offset, hex and ASCII columns from coreutils.

---

### Entry Prediction

> [!question] Commit before you read on  
> Take a valid ZIP and put one 23-byte line, `#!/usr/bin/env python3` plus a newline, in front of it. The ZIP's own bytes are unchanged. Predict:
>
> 1. Does `unzip -l` still list the members?
> 2. The EOCD stores `cd_size` (how long the central directory is) and `cd_off` (where it starts). Which of the two becomes wrong?
> 3. What will `file` say?

> [!check]- Answer & Why
>
> 1. **Yes.** `unzip` prints a warning and carries on (observed below).
> 2. **`cd_off` is stale and `cd_size` is still right.** `cd_off` is a position counted from the archive's start, and the start moved by 23. `cd_size` is a length, and lengths don't move.
> 3. **It reports a script**, because `file` keyed on the front (observed: `a /usr/bin/env python3 script executable (Zip archive)`).
>
> A reader survives because it never trusts the front. It finds the EOCD from the back, and then the 23 can be computed.

---

### Concrete-to-Abstract Model

#### Concrete: look at real bytes

```bash
# lab: Ubuntu 24.04.5 · pip 26.2.1 · unzip 6.0-28ubuntu4.1 · file 5.45 · coreutils 9.4
mkdir -p ~/zlab ~/zscripts && cd ~/zlab
pip download six==1.16.0 --no-deps --only-binary=:all: -d .
sha256sum six-1.16.0-py2.py3-none-any.whl
file six-1.16.0-py2.py3-none-any.whl
od -A d -t x1z -N 48 six-1.16.0-py2.py3-none-any.whl
tail -c 64 six-1.16.0-py2.py3-none-any.whl | od -A d -t x1z
```

Observed:

```text
Saved ./six-1.16.0-py2.py3-none-any.whl
8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254  six-1.16.0-py2.py3-none-any.whl
six-1.16.0-py2.py3-none-any.whl: Zip archive data, at least v2.0 to extract, compression method=deflate
0000000 50 4b 03 04 14 00 00 00 08 00 3d 72 a5 52 d2 f5  >PK........=r.R..<
...
0000032 6e 66 6f 2f 52 45 43 4f 52 44 50 4b 05 06 00 00  >nfo/RECORDPK....<
0000048 00 00 06 00 06 00 aa 01 00 00 6d 29 00 00 00 00  >..........m)....<
```

The file is 11,053 bytes. In the tail dump, `PK 05 06` starts at tail offset 42. The tail began at 11053 − 64 = 10989, so the EOCD sits at file offset $10989 + 42 = 11031$.

#### Representational: the EOCD, field by field

ZIP is **little-endian**, so use `<` in `struct`. PNG was big-endian (`>`), and mixing them up is a classic slip.

| Bytes after `PK 05 06` | Field | Value |
| --- | --- | --- |
| `00 00` | this disk number | 0 |
| `00 00` | disk holding the CD | 0 |
| `06 00` | entries on this disk | 6 |
| `06 00` | total entries | 6 |
| `aa 01 00 00` | `cd_size` | 0x1aa = 426 |
| `6d 29 00 00` | `cd_off` | 0x296d = 10605 |
| `00 00` | comment length | 0 |

The record is $4+2+2+2+2+4+4+2 = 22$ bytes, and $11031 + 22 = 11053$ is the end of the file. The central directory is also snug against the EOCD: $10605 + 426 = 11031$.

---

(svg_diagram) Layout of the prefixed copy, with arrows showing the order you read it.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 230" role="img" aria-labelledby="zt">  
<title id="zt">(svg_diagram) Prefixed ZIP layout, not to scale: the EOCD locates the central directory, which locates each local header</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5" font-family="sans-serif" font-size="12">  
<rect x="10" y="110" width="70" height="50" opacity="0.6" />  
<rect x="90" y="110" width="330" height="50" />  
<rect x="430" y="110" width="150" height="50" />  
<rect x="590" y="110" width="80" height="50" />  
<path d="M630 110 C630 62 505 62 505 108" marker-end="url(#ah)" />  
<path d="M470 110 C470 24 255 24 255 108" marker-end="url(#ah)" />  
</g>  
<g fill="currentColor" font-family="sans-serif" font-size="12" text-anchor="middle">  
<text x="45" y="139">prefix</text><text x="45" y="153">23 B</text>  
<text x="255" y="139">local header + data</text><text x="255" y="153">x6 members</text>  
<text x="505" y="139">central directory</text><text x="505" y="153">426 B</text>  
<text x="630" y="139">EOCD</text><text x="630" y="153">22 B</text>  
<text x="45" y="178">offset 0</text><text x="255" y="178">from 23</text>  
<text x="505" y="178">10628</text><text x="630" y="178">11054</text>  
<text x="570" y="82">1. found by scanning backward</text>  
<text x="360" y="40">2. entry's lho + shift</text>  
<text x="340" y="212">shift = 11054 - 426 - 10605 = 23</text>  
</g>  
</svg>

#### Abstract: the invariant

$$
\text{shift} = \text{EOCD position} - \text{cd\_size} - \text{cd\_off}
$$

Anything stored in the file as an absolute offset is correct only after adding `shift`. For an untouched ZIP, `shift` is 0.

The EOCD is the one structure whose position doesn't depend on any number stored inside the file. It is defined by its distance from the end. **Read the EOCD, then the central directory, then the local headers.**

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: walk the whole archive from the end

The decision comes first. The trigger is `file` saying "Zip archive", or `PK 05 06` showing up in the tail. The alternatives I rejected:

| Option | Why rejected |
| --- | --- |
| Scan forward from offset 0 | It misses entries and trusts local headers that may be empty (failed path, below). |
| `unzip` alone | It extracts but hides offsets and the shift. You need those when it warns or refuses. |
| CyberChef Magic mode | It would hand you plaintext without showing where the member began or why method 8 needs raw inflate. That is the fluency illusion, so it does not count as having decoded the member. I did not run CyberChef for this unit. |

Save this as `~/zscripts/zipwalk.py`. It is short enough to read line by line.

```python
import struct, sys, zlib

data = open(sys.argv[1], "rb").read()

# 1. EOCD: scan backward, at most 22 + 65535 bytes from the end
pos = data.rfind(b"PK\x05\x06", max(0, len(data) - 22 - 65535))
if pos < 0:
    sys.exit("no EOCD in last 64 KB -> truncated, re-triage (ch05.it03)")
sig, disk, cd_disk, n_disk, n_total, cd_size, cd_off, clen = struct.unpack("<4s4H2IH", data[pos:pos + 22])
shift = pos - cd_size - cd_off          # bytes sitting in front of the archive
print(f"EOCD at {pos}  entries={n_total}  cd_size={cd_size}  cd_off(stored)={cd_off}  shift={shift}")

# 2. Central directory: 46-byte fixed part + name + extra + comment, repeated
p = shift + cd_off
for i in range(n_total):
    (s, vm, vn, flags, method, t, d, crc, csize, usize,
     nlen, xlen, cmlen, dstart, iattr, eattr, lho) = struct.unpack("<4s6H3I5H2I", data[p:p + 46])
    assert s == b"PK\x01\x02", f"bad CD sig at {p}"
    name = data[p + 46:p + 46 + nlen].decode()
    p += 46 + nlen + xlen + cmlen
    # 3. Local header: 30-byte fixed part, found via the CD's offset (+ shift)
    lh = shift + lho
    (ls, lv, lflags, lmeth, lt, ld, lcrc, lcsize, lusize, lnlen, lxlen) = struct.unpack("<4s5H3I2H", data[lh:lh + 30])
    assert ls == b"PK\x03\x04", f"bad local sig at {lh}"
    start = lh + 30 + lnlen + lxlen
    raw = data[start:start + csize]
    out = zlib.decompress(raw, -15) if method == 8 else raw     # raw DEFLATE
    ok = zlib.crc32(out) == crc
    print(f"{name:34} m={method} cd_csize={csize:6} local_csize={lcsize:6} lflags={lflags:#06x} lho={lho:6} crc_ok={ok}")
```

```bash
# lab: Ubuntu 24.04.5 · Python 3.13.18 (stdlib) · run with -I so the current directory can't inject modules
python3 -I ~/zscripts/zipwalk.py six-1.16.0-py2.py3-none-any.whl
```

Observed:

```text
EOCD at 11031  entries=6  cd_size=426  cd_off(stored)=10605  shift=0
six.py                             m=8 cd_csize=  8449 local_csize=  8449 lflags=0x0000 lho=     0 crc_ok=True
six-1.16.0.dist-info/LICENSE       m=8 cd_csize=   631 local_csize=   631 lflags=0x0000 lho=  8485 crc_ok=True
six-1.16.0.dist-info/METADATA      m=8 cd_csize=   805 local_csize=   805 lflags=0x0000 lho=  9174 crc_ok=True
six-1.16.0.dist-info/WHEEL         m=8 cd_csize=    95 local_csize=    95 lflags=0x0000 lho= 10038 crc_ok=True
six-1.16.0.dist-info/top_level.txt m=8 cd_csize=     6 local_csize=     6 lflags=0x0000 lho= 10189 crc_ok=True
six-1.16.0.dist-info/RECORD        m=8 cd_csize=   289 local_csize=   289 lflags=0x0000 lho= 10259 crc_ok=True
```

Every member's CRC32 matched the one stored in the central directory.

The per-member positions come from fixed record layouts, which you can verify against the hex yourself:

| Record | Size | Fields used (offset within the record) |
| --- | --- | --- |
| Central directory entry | 46 B | method @10, crc @16, csize @20, usize @24, name length @28, extra length @30, comment length @32, local-header offset (`lho`) @42 |
| Local header | 30 B | flags @6, method @8, crc @14, csize @18, usize @22, name length @26, extra length @28 |

$$
\text{data start} = \text{shift} + \text{lho} + 30 + \text{name length} + \text{extra length}
$$

---

#### The same member, once by hand and once by tool

I use the smallest member, `top_level.txt` (`lho` = 10189, name length 34, extra length 0).

```bash
# lab: Ubuntu 24.04.5 · coreutils 9.4 (od, dd) · Python 3.13.18 · unzip 6.0-28ubuntu4.1
W=six-1.16.0-py2.py3-none-any.whl
od -A d -t x1z -j 10189 -N 70 $W          # the local header, name, and data
# BY HAND: data starts at 10189 + 30 + 34 = 10253, length 6
dd if=$W bs=1 skip=$((10189+30+34)) count=6 2>/dev/null | od -A n -t x1
dd if=$W bs=1 skip=$((10189+30+34)) count=6 2>/dev/null \
| python3 -I -c 'import sys,zlib;print(repr(zlib.decompress(sys.stdin.buffer.read(),-15)))'
# BY TOOL
unzip -p $W six-1.16.0.dist-info/top_level.txt | od -A n -c
```

Observed:

```text
0010189 50 4b 03 04 14 00 00 00 08 00 48 72 a5 52 21 3a  >PK........Hr.R!:<
0010205 fb 18 06 00 00 00 04 00 00 00 22 00 00 00 73 69  >.........."...si<
0010221 78 2d 31 2e 31 36 2e 30 2e 64 69 73 74 2d 69 6e  >x-1.16.0.dist-in<
0010237 66 6f 2f 74 6f 70 5f 6c 65 76 65 6c 2e 74 78 74  >fo/top_level.txt<
0010253 2b ce ac e0 02 00                                >+.....<
 2b ce ac e0 02 00
b'six\n'
   s   i   x  \n
```

Reading the header bytes: `08 00` is method 8 (DEFLATE), `21 3a fb 18` is the CRC (0x18fb3a21), `06 00 00 00` is the compressed size of 6, `04 00 00 00` is the uncompressed size of 4, and `22 00` is the name length of 34. The six data bytes `2b ce ac e0 02 00` are a raw DEFLATE stream with no frame, hence `-15`.

> [!todo] Solve-log line (required)  
> Time both routes yourself and write one line: `ZIP | EOCD@ | entries | shift | hand mm:ss | tool mm:ss | faster because ___`. The tool is expected to win on a clean file. The hand route earns its keep when the tool's output doesn't tell you where things are, which the prefix case below shows.

---

#### The failed path: "the first `PK 03 04` is the whole archive"

**Hypothesis:** the first local header describes the one file in this ZIP.

**What kills it:**

- The first local header names `six.py`, and the next `PK 03 04` is at offset 8485 (the `lho` of `LICENSE`).
- The EOCD says 6 entries, and the central directory lists six.
- A second kill comes from a ZIP written to a pipe. In `streamed.zip` (built below), the local headers say `local_csize=0` with flag `0x0008`, while the central directory holds the real sizes.

```bash
# lab: Ubuntu 24.04.5 · Python 3.13.18 · run in ~/zlab, which holds the wheel
python3 -I - <<'EOF' | cat > streamed.zip
import sys, zipfile
src = zipfile.ZipFile("six-1.16.0-py2.py3-none-any.whl")
out = zipfile.ZipFile(sys.stdout.buffer, "w", zipfile.ZIP_DEFLATED)
for n in ("six.py", "six-1.16.0.dist-info/WHEEL"):
    out.writestr(n, src.read(n))
out.close()
EOF
python3 -I ~/zscripts/zipwalk.py streamed.zip
```

Observed (the file is 8,873 bytes):

```text
EOCD at 8851  entries=2  cd_size=124  cd_off(stored)=8727  shift=0
six.py                             m=8 cd_csize=  8508 local_csize=     0 lflags=0x0008 lho=     0 crc_ok=True
six-1.16.0.dist-info/WHEEL         m=8 cd_csize=    95 local_csize=     0 lflags=0x0008 lho=  8560 crc_ok=True
```

Flag bit `0x0008` means "sizes come after the data". A front-to-back reader that trusts the local header would slice 0 bytes. The central directory is the reliable copy, so this unit parses from the end.

---

#### Faded step

> [!question] Fill in the blanks for the `WHEEL` member (`lho` = 10038, compressed size 95)  
> The name `six-1.16.0.dist-info/WHEEL` is 26 characters, and the extra length is 0.
>
> 1. At what offset does its data start?
> 2. Where should the next local header begin, and which member's `lho` should that match?

> [!check]- Answer & Why
>
> 1. $10038 + 30 + 26 + 0 = 10094$.
> 2. $10094 + 95 = 10189$, which equals the `lho` of `top_level.txt`.
>
> Entries are packed back to back here. Landing exactly on the next `lho` is a cheap self-check that you read the name length and size correctly.

---

#### Misconception repair: the prefix

```bash
# lab: Ubuntu 24.04.5 · unzip 6.0-28ubuntu4.1 · file 5.45 · Python 3.13.18
printf '#!/usr/bin/env python3\n' > ~/zscripts/prefix.bin
wc -c < ~/zscripts/prefix.bin
cat ~/zscripts/prefix.bin six-1.16.0-py2.py3-none-any.whl > prefixed.bin
python3 -I ~/zscripts/zipwalk.py prefixed.bin | head -1
file prefixed.bin
unzip -l prefixed.bin 2>&1 | head -4
python3 -I -c 'import zipfile;print(zipfile.is_zipfile("prefixed.bin"))'
```

Observed:

```text
23
EOCD at 11054  entries=6  cd_size=426  cd_off(stored)=10605  shift=23
prefixed.bin: a /usr/bin/env python3 script executable (Zip archive)
Archive:  prefixed.bin
warning [prefixed.bin]:  23 extra bytes at beginning or within zipfile
  (attempting to process anyway)
True
```

| Claim | Test | Result |
| --- | --- | --- |
| "A ZIP is parsed from the front." | Walk from the EOCD with a computed shift | All six CRCs matched with `shift=23`. |
| "Extra bytes before the archive make it invalid." | `unzip -l`, `zipfile.is_zipfile`, our walker | `unzip` warned, but all three succeeded. |

The stored `cd_off` of 10605 was stale. The bytes at 10605 were garbage, and `PK 01 02` sat at 10628, which is $10605 + 23$.

I tested only `unzip`, Python's `zipfile` and our script. Other readers may be stricter. [Unverified for other tools.] Note too that `file` keyed on the front and led with "script", which is a reminder that `file` reports guesses.

---

### Exit Check (Production & Transfer)

> [!question] 1. Causal explanation  
> In your own words: why does a prefixed ZIP still open, and which stored number goes stale? Why is the EOCD, and not the first `PK 03 04`, the right starting point?

> [!check]- Answer & Why  
> Readers find the EOCD by scanning backward, which doesn't depend on any stored offset. They then compute $\text{shift} = \text{EOCD pos} - \text{cd\_size} - \text{cd\_off}$. Only `cd_off` and each `lho` are absolute positions, so those are what go stale. `cd_size` and the per-member sizes are lengths and don't change. Local headers can be empty (flag `0x0008`, `local_csize=0`) and the first one doesn't reveal how many entries exist, while the central directory is the complete, authoritative list.

> [!question] 2. Transfer: predict before running  
> Someone prepends 100 bytes to the real `streamed.zip` (EOCD at 8851, `cd_size` 124, `cd_off` 8727). Give the new EOCD position, the stored `cd_off`, and the shift your script prints.

> [!check]- Answer & Why  
> The EOCD moves to $8851 + 100 = 8951$. The stored `cd_off` is still 8727, because the bytes inside the archive are unchanged. The shift is $8951 - 124 - 8727 = 100$. Whatever the size of the prefix, the shift is simply that size.

> [!question] 3. Stop condition and tool choice  
> (a) You run the backward search over the last 65,557 bytes of a blob and find no `50 4B 05 06`. What do you do, and why 65,557? (b) For a clean ZIP, which is faster, hand or tool? Name one situation where the hand route earns its keep.

> [!check]- Answer & Why  
> (a) Stop and re-triage: the file is probably truncated, so go to ch05.it03. Don't keep guessing offsets from the front. The window is $22 + 65535 = 65557$ bytes: the 22-byte EOCD plus the largest possible comment (the comment-length field is 2 bytes). (b) The tool wins on a clean file, since it is a single command. The hand route wins when the tool only warns, as `unzip` did with "23 extra bytes". It printed no per-member offsets, which you would need to slice a member out with `dd`. Your walker printed the EOCD position, the shift and each `lho`.

**Timebox.** About 45 minutes for a novice to work this unit through. In live triage, give ZIP structure 3 minutes: 1 to find the EOCD and 2 to list entries. **Stop and re-triage if** no `PK 05 06` appears in the last 65,557 bytes, or if the `PK 01 02` assertion fails at `shift + cd_off`. In that case re-run head, strings, entropy and tail instead of guessing offsets.

---

### Retention Anchors

**Core primitives**

- EOCD: signature `50 4B 05 06`, 22 bytes plus an optional comment. Fields: entries, `cd_size`, `cd_off`.
- Central directory entry: `50 4B 01 02`, 46 fixed bytes, with `lho` at offset 42.
- Local header: `50 4B 03 04`, 30 fixed bytes, then name, extra field and data.
- ZIP integers are little-endian (`<`), unlike PNG's big-endian.
- Method 8 means raw DEFLATE, so use `wbits=-15`.

**Causal edges**

- The EOCD is found from the end → it gives `cd_size` and `cd_off` → the shift follows → every `lho` is corrected → the data start comes from header, name and extra lengths.
- Prepended bytes make absolute offsets stale but leave lengths intact, so the shift recovers them.
- Local headers may carry zeros (flag `0x0008`), so the central directory wins.

**Boundary conditions**

- No EOCD in the last 65,557 bytes means a truncated file. Stop and go to ch05.it03.
- A clean ZIP has $\text{shift}=0$, and the central directory ends exactly where the EOCD begins.
- Other ZIP readers may be less forgiving than `unzip`. I did not test them.
- Next: ch04.it03 applies the same "where does the format really start and end" thinking to JPEG markers and trailing data.
