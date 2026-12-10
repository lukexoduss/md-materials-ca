## Shell Inspection Toolkit: file, xxd, strings, head/tail, dd

> [Unverified] This label covers the whole unit because one part cannot be verified from where I wrote it. I observed every output below myself, but on **Ubuntu 24.04.5 LTS**, not your pinned Debian stable or Kali-rolling image. I also had no network, so I could not fetch a retired CTF challenge. The "free equivalent" is a real file from a public distribution package (named below). I cannot verify identical versions or bytes on your image. Re-run each block, and trust your terminal over this page.

### Advance Organizer

**Goal.** Given an unknown file, run four commands (`xxd | head`, `file`, `strings -n 8`, `tail -c 64 | xxd`). Say what each one could be wrong about, then cut an exact range of bytes out of the file with `dd`.

**Prerequisites (one-line refreshers).**

- *ch00.it01:* you work inside a pinned container, keep a solve log, and stop when your timebox ends.
- *ch00.it02:* an `xxd` row is `offset: hex bytes ASCII gutter`. Printable bytes (0x20–0x7e) show as themselves in the gutter, and everything else shows as `.`.

If a row like `00000010: 93d0 9fd0 9b00 036d …` does not turn into "byte 16 is 0x93, byte 21 is 0x00" in your head, go back to ch00.it02 first. Everything below depends on it.

**New in this unit (three ideas):**

1. `file` reports a guess from a database of patterns.
2. `strings` finds runs of readable bytes, and its minimum length is a dial.
3. Bytes can be cut out by position with `head -c`, `tail -c` and `dd`.

**Timebox.** About 5 minutes for the four commands on one blob as a novice. About 30 minutes for this whole unit.

> [!question] Entry Prediction  
> You are handed `blob.bin`. `file blob.bin` prints only `data`.  
> (a) What do you conclude, and what do you run next?  
> (b) The file contains `0x00` bytes and bytes above `0x7e`. If you run `strings -n 8 blob.bin`, do you expect any output? Commit to both answers before reading on.

> [!check]- Answer & Why  
> (a) Conclude nothing yet. `data` means no rule in `file`'s database matched. That is silence, not a statement that the bytes are random. Next, look at the raw bytes with `xxd`.  
> (b) Yes. `strings` does not need a "text file". It only looks for stretches of consecutive printable bytes, and those can sit between binary bytes. The worked example shows this on exactly such a file.

### Conceptual Why + Worked Example

**The artifact.** I copied `/usr/share/gst-plugins-base/1.0/license-translations.dict` (package `libgstreamer-plugins-base1.0-0`, version `1.24.2-1ubuntu0.7`) to `blob.bin`. The new name removes the `.dict` hint, because a file's type does not depend on its extension. [Inference] Debian ships the same source package, but I cannot verify the bytes match there.

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: coreutils 9.4-3ubuntu6.3 (cp, wc, sha256sum)
mkdir -p ~/lab && cd ~/lab
cp /usr/share/gst-plugins-base/1.0/license-translations.dict blob.bin
sha256sum blob.bin; wc -c blob.bin
# observed:
# 25ebb771dd2bc53bedf66e1b4bee7e6169bd5c0eee84621e7c4ac2d91f9826c2  blob.bin
# 44604 blob.bin
```

**The order, and why it is not arbitrary:**

```mermaid
flowchart TD
  A["Unknown blob"] --> B["xxd blob, first lines: raw bytes, nothing interpreted"]
  B --> C["file blob: a second opinion, only a guess"]
  C --> D["strings -n 8 -t d blob: readable runs and where they start"]
  D --> E["tail -c 64 blob piped to xxd: does the end look like the start?"]
  E --> F{"Readable run at a known offset?"}
  F -- "yes" --> G["dd bs=1 skip=OFF count=N, then verify with a second method"]
  F -- "no, or 60 s of strings with no signal" --> H["Stop. Re-triage: xxd of head and tail"]
```

**Step 1: `xxd` first.**

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: xxd 2:9.1.0016-1ubuntu7.20
xxd blob.bin | head -4
# observed:
# 00000000: 4750 4c00 6166 0041 504c 0003 6d6b 00d0  GPL.af.APL..mk..
# 00000010: 93d0 9fd0 9b00 036d 7300 4750 4c20 284c  .......ms.GPL (L
# 00000020: 6573 656e 2041 7761 6d20 416d 2900 037a  esen Awam Am)..z
# 00000030: 685f 7477 00e9 809a e794 a8e5 85ac e585  h_tw............
```

- **What triggers it:** every blob. You have no hint yet, and this command interprets nothing.
- **Rejected alternatives:**
  - `file` first would anchor you on its verdict. It also never says which bytes it relied on.
  - `strings` first can bury you in noise (shown below).
  - `cat` can send control bytes to your terminal, which may interpret them as commands.
- **What to read:** the gutter at offset 0 already holds `GPL`, `af`, `APL`, `mk`. The dots in the gutter are not all alike. After `zh_tw` the dot is a real `00`, but the dots after that are `e9 80 9a …`, which are not zeros. A dot means "not printable", so check the hex column.

**Step 2: ask `file`, then read its answer correctly.**

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: file 1:5.45-3build1 (file-5.45)
file --version | head -2
file blob.bin
# observed:
# file-5.45
# magic file from /etc/magic:/usr/share/misc/magic
# blob.bin: data
```

`file` checks your bytes against a **signature database**: a long list of rules of the form "if the file contains these bytes, call it type X". Here, no rule matched, so it printed `data`.

> **Failed path (name it, kill it).** *Wrong hypothesis:* "`file` says `data`, so this is random or encrypted. Skip it." *Killed by:* Step 1, where readable `GPL` sits at the very first byte. Bytes chosen at random would almost never start with three printable letters, a zero, then more letters. *Misconception corrected:* `file` output is a guess from a database, not an authority. `data` is where the database ran out.

**Step 3: `strings`.**

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: binutils 2.42-4ubuntu2.10 (strings)
strings -n 8 blob.bin | head -2
for n in 4 8 20; do printf 'n=%s lines=%s\n' $n $(strings -n $n blob.bin | wc -l); done
strings -t d -n 8 blob.bin | head -3
# observed:
# GPL (Lesen Awam Am)
# LGPL (Lesen Awam Am Yang Lebih Kecil)
# n=4 lines=1037
# n=8 lines=784
# n=20 lines=473
#      26 GPL (Lesen Awam Am)
#     111 LGPL (Lesen Awam Am Yang Lebih Kecil)
#     202 Attribution-NonCommercial-NoDerivs
```

- `-n 8` means "only report runs of at least 8 readable bytes". It is a dial: lower values give more output, higher values give less.
- `-t d` prints each run's starting **offset** in decimal, which is how far it sits from the first byte (the first byte is offset 0). This is the number you need for carving.
- `blob.bin` has zero bytes and bytes above `0x7e`, yet `strings` found 784 runs. That settles the second misconception: `strings` works on any file.

**Step 4: the other end.**

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: coreutils 9.4-3ubuntu6.3 (tail), xxd 2:9.1.0016-1ubuntu7.20
tail -c 64 blob.bin | xxd
# observed (last row shown):
# 00000030: ca73 ff76 d38f f491 9295 36ab cdac 0eae  .s.v......6.....
# (the other three rows likewise show no readable run longer than 3 characters, "Jan")
```

`tail -c 64` means the last 64 **bytes**, not lines. `head -c N` is the same from the front. The tail looks nothing like the head. [Inference] The blob has at least two kinds of region. I cannot verify what the later region is with these tools.

> [!warning] Stop and re-triage if  
> You have read `strings` output for 60 seconds and nothing looks like a word, a path or a pattern you expected. Switch to `xxd` of the head and tail instead of reading on.

### Cutting bytes out: `dd`, `head -c`, `tail -c`

You want the string `strings` placed at offset 26. Count it by hand from Step 1 before trusting the tool:

- Row `00000010` starts at offset 16. The `G` is the 11th byte of that row (index 10), so it sits at 16 + 10 = **26**.
- The closing `)` is at offset 44 and the next byte (45) is `00`. A cut is the half-open range **[off, off+n)**, the same convention as Python's `d[26:45]`. So n = 45 − 26 = **19**.
- `strings -t d` said 26, which agrees with the hand count.

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: coreutils 9.4-3ubuntu6.3 (dd, head, tail, cmp), python3 3.12.3
dd if=blob.bin bs=1 skip=26 count=19 2>/dev/null | tee carve_dd.bin | xxd
head -c 45 blob.bin | tail -c 19 > carve_ht.bin; cmp carve_dd.bin carve_ht.bin && echo "dd == head|tail"
python3 -c "d=open('blob.bin','rb').read(); print(d[26:45]); open('carve_py.bin','wb').write(d[26:45])"
cmp carve_dd.bin carve_py.bin && echo "dd == python"
# observed:
# 00000000: 4750 4c20 284c 6573 656e 2041 7761 6d20  GPL (Lesen Awam
# 00000010: 416d 29                                  Am)
# dd == head|tail
# b'GPL (Lesen Awam Am)'
# dd == python
```

`dd` reads in blocks. `bs=` sets the block size in bytes, `skip=` is how many blocks to jump over, and `count=` is how many blocks to copy. With `bs=1` every number is a plain byte count. That is why it is "unambiguous for novices". It is slow because it makes one read per byte.

**Hand vs tool.** No encodings appear in this unit, so there is nothing to decode. The same discipline applies to offsets: count once by hand, then let a tool check you. CyberChef's Magic mode is never a substitute for understanding. When encodings arrive in later units, every one is decoded once by hand and once by tool.

### Faded Example

Same `blob.bin`. Goal: carve the string `strings -t d` listed at offset **202**. Step A is given. You do B to D.

```bash
# image: Ubuntu 24.04.5 LTS (observed) | pkg: coreutils 9.4-3ubuntu6.3 (dd), xxd 2:9.1.0016-1ubuntu7.20
dd if=blob.bin bs=1 skip=202 count=40 2>/dev/null | xxd
# observed (Step A, given):
# 00000000: 4174 7472 6962 7574 696f 6e2d 4e6f 6e43  Attribution-NonC
# 00000010: 6f6d 6d65 7263 6961 6c2d 4e6f 4465 7269  ommercial-NoDeri
# 00000020: 7673 0061 6600 4572                      vs.af.Er
```

> [!question] Fill in the blanks  
> **B.** The string ends just before the first `00`. What is that byte's index within this 40-byte window, and what is its absolute offset?  
> **C.** What is `count`?  
> **D.** Write the command, and name one independent check.

> [!check]- Answer & Why  
> **B.** In the last row, `7673 00` puts `00` at index 0x20 + 2 = 34 in the window. The window starts at 202, so the `00` is at absolute offset 236.  
> **C.** n = 236 − 202 = **34**. The `00` is the first byte *not* included, as in [off, off+n).  
> **D.** `dd if=blob.bin bs=1 skip=202 count=34`. Observed: `Attribution-NonCommercial-NoDerivs`, and a one-byte read at offset 236 returned `00`. For an independent check, compare against `d[202:236]` in Python, as in the previous section.  
> *Why this works:* you used the same rule as before. The end is the first excluded byte, and the length is end minus start.

### Boundary Conditions & Failure Modes

| Failure | Evidence (observed) | Consequence |
| --- | --- | --- |
| **`file` returns `data`** | `blob.bin: data`, with readable text at offset 0 | `data` means "no database rule matched". Keep going with `xxd`. |
| **Missing `bs`** | `dd if=blob.bin skip=26 count=19` copied 9728 bytes starting `20ec a080…`, not the 19-byte string | The default block is 512 bytes. You skipped 26 × 512 = 13312 bytes and copied up to 19 × 512 = 9728. |
| **Noise in `strings`** | On a second real file, `/usr/share/directfb-1.7.7/cursor.dat` (package `libdirectfb-1.7-7t64` 1.7.7-11.1ubuntu2), `file` also says `data`. `-n 4` gives 9 lines and `-n 8` gives 3, such as `'~~~9wwwT`. | A threshold shrinks noise but does not remove it. You still have to judge the lines. |
| **Real text missed** | Offsets 53–76 of `blob.bin` hold bytes above `0x7e`. `strings -t d -n 4` printed `zh_tw` (47), then jumped to  `(GPL)` (77). | By default `strings` only sees ASCII, so those bytes never appear. The `xxd` row shows them. |
| **Dial too high** | `zh_tw` is 5 characters long, so `-n 8` would drop it. | Short real strings vanish at high `n`. |
| **`bs=1` speed** | One run each, carving 40,000 bytes: 0.036 s with `bs=1` against 0.003 s with `bs=4096` (GNU `iflag=skip_bytes,count_bytes`). Same `sha256sum`. | [Inference] The gap grows with size, but I only measured one size. Use `bs=1` for small carves. |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (unassisted)  
> On `blob.bin`, `strings` never showed the bytes at offsets 53–76. **1.** Carve exactly those 24 bytes with `dd`. **2.** Say why `strings` skipped them. **3.** Write one sentence stating whether finding an offset was faster by hand or by tool, and why.

> [!check]- Answer & Why  
> **1.** `dd if=blob.bin bs=1 skip=53 count=24 2>/dev/null | xxd` gave observed output:  
> `e980 9ae7 94a8 e585 ace5 85b1 e68e 88e6`  
> `ac8a e6a2 9de6 acbe`  
> with an all-dot gutter. (A count other than 24 would stop short or run into  `(GPL)` at 77.)  
> **2.** Every byte is above `0x7e`, outside `strings`' default readable range, so no run forms.  
> **3.** `strings -t d` is faster for readable runs: one command gives the offset. By hand is the only way for these bytes, because the tool is blind to them. This is why you do both.  
> *Bonus (uses bytes vs str):* decoding with Python `d[53:77].decode('utf-8')` printed `通用公共授權條款`, so these bytes were text all along.

> [!question] Novel case (different file, same procedure)  
> Real file: `/usr/share/javascript/jquery/jquery.min.js.brotli`, copied to `b.bin` (package `libjs-jquery` 3.6.1+dfsg+~3.5.14-1, 28002 bytes). `file b.bin` prints `data`. `strings -n 4` gives 340 lines and `-n 8` gives 9 lines, starting `vnimij_<;U`. Row 0 of `xxd` reads `8162 de8a 2882 8d03 …` with a gutter of `.b..(...`. What do you conclude, and what do you do within the timebox?

> [!check]- Answer & Why  
> No readable text, no words or paths in the `strings` lines, and no recognizable pattern in the gutter. This looks like the noise case, not the `blob.bin` case. Do not conclude "random", because `file` saying `data` is silence. Do not trust the name either, since an extension is only a hint. With only these tools, the honest log entry is "unknown, nothing readable". Stop after 60 s of `strings` and compare `xxd` of the head with `tail -c 32 | xxd`, which here also shows no readable text. Then move on within the timebox. Naming what the bytes are takes tools from later units.

### Retention Anchors

**Decision triggers**

- Unknown blob → `xxd | head` first.
- `file` says `data` → keep going, since it only means no rule matched.
- `strings` shows no signal after 60 s → switch to `xxd` of head and tail.
- You need bytes [a, b) → `dd bs=1 skip=a count=b−a`, then verify with a second method.

**Invariants**

- Offset 0 is the first byte.
- A cut is the half-open range [off, off+n).
- `dd` units are blocks of `bs`.
- `strings -t d` gives the start offset of each run.

**Error traps**

- Forgetting `bs=1`.
- Off-by-one on the end byte.
- Reading `data` as "random".
- Trusting a gutter dot to mean `00`. Check the hex column.
- Reading `strings` output past 60 s hoping for signal.
