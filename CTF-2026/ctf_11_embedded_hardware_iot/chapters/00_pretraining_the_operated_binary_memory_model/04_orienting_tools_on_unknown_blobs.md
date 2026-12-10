## Orienting Tools on Unknown Blobs

### Advance Organizer

**Goal.** You hold a file whose contents you don't know. We'll call it a **blob**. `file` has answered `data`. By the end you can name the next three commands, say what each one rules in or out, and write down what you still don't know.

**Refresher (ch00.it03).** Formats announce themselves with magic bytes (fixed opening byte patterns), and multi-byte numbers can be stored big-end-first or little-end-first. That is why one format can have two byte spellings.

**When this applies:** `file` says `data` (it recognized nothing), or it names a type you can't trust yet.  
**When it doesn't:** `file` names a real type and the file behaves. Use that type's own tools instead.

**Three ideas introduced here:**

| Idea | Plain definition |
| --- | --- |
| **Signature-based identification** | Recognizing a format by a known byte pattern. `file` mostly checks the start of the file. A scanner such as `binwalk -B` looks at every position. |
| **Entropy** | A score from 0 to 8 for how unpredictable a stretch of bytes is. 0 means all bytes identical. 8 means every byte value equally likely. |
| **Tool-triage ordering** | Run the cheapest, least-committal command first (`file` → `strings` → `binwalk -B`). Each one is read-only and rules out different things. |

**Provenance.** I could not download a vendor image in the authoring environment. The worked example therefore uses a **lab-generated blob** built by the script below. It is byte-for-byte reproducible, and every output shown was observed by running these commands on that exact file. A real retired public artifact (DVRF) is assigned in the Exit Check, with no outputs claimed for it.

**Hardware note.** Every step runs on a file, so nothing here is purchase-gated. Getting a blob off a physical device comes in a later unit, where each physical step will carry a simulator path.

**Timebox (novice):** 12 minutes for Steps 0–4. Stop and re-triage at 20.

> [!question] Entry Prediction  
> You run `file mystery.bin` and it prints `mystery.bin: data`. A teammate says, "Then it's corrupted. Ask the vendor for a new copy." Predict: (a) what does `data` literally mean, and (b) can you tell from that one line whether the teammate is right?
>
> > [!check]- Answer & Why  
> > (a) `data` means **no rule in `file`'s database matched**. It reports "unrecognized", not "damaged". (b) No. An intact blob in a format `file` has no rule for gets exactly the same line as a damaged one. You will see this directly in Boundary Conditions, where the label comes out identical for an intact blob and a blob with a deliberately broken signature.

### Conceptual Why + Worked Example

**Why the order works.** The three commands differ in cost and in what a "no" tells you.

- `file` costs milliseconds but checks few positions. A "no" tells you almost nothing.
- `strings` makes one full pass and prints runs of readable characters. It finds human-meaningful content, even in a blob with no recognizable type.
- `binwalk -B` makes one full pass and searches every position for known signatures. It catches formats hiding mid-file.

You escalate because each step is cheap and none of them changes the blob. Extraction commands (for example `binwalk -e`) are deliberately not in this list. They write files and commit you to a guess before you know what is inside.

```mermaid
flowchart TD
  A["Blob in hand: record sha256 + size, view first bytes"] --> B["file blob"]
  B -->|"names a type"| C["Use that type's tools (out of scope here)"]
  B -->|"data = no rule matched"| D["strings -n 8"]
  D --> E["binwalk -B (signature at ANY position)"]
  E --> F["Entropy per 1 KiB block"]
  F --> G{"Anything identified?"}
  G -->|"yes"| H["Field note: what is known / unknown"]
  G -->|"all empty"| I["Record 'unidentified' and re-triage (later units)"]
```

**Lab setup.** Base image: `ubuntu:24.04` (where observed). Debian 12 and Kali use the same package names (`file`, `binutils`, `xxd`, `python3`). [Inference] These steps are deterministic, so the output should be identical there.

```bash
# Observed with: file 5.45, GNU strings (binutils 2.42), Python 3.12.3
cat > mkblob.py <<'EOF'
import gzip, hashlib
hdr = (b"LABFW\x00" + b"v1.0.3-lab\x00").ljust(0x100, b"\x00")
txt = (b"Lab Bootloader 0.1 (build Dec 2026)\n"
       b"console=ttyS0,115200 root=/dev/mtdblock2\n"
       b"update_url=http://192.0.2.10/update.php\n").ljust(0x300, b"\x00")
cfg = b"".join(b"setting_%03d=value_%03d\n" % (i, i) for i in range(900))
gz = gzip.compress(cfg, compresslevel=9, mtime=0)
opaque = b"".join(hashlib.sha256(b"seed%d" % i).digest() for i in range(256))
blob = hdr + txt + gz + opaque + b"\x00" * 0x400
open("lab.bin", "wb").write(blob)
print(len(blob), "bytes; sha256", hashlib.sha256(blob).hexdigest())
EOF
python3 mkblob.py
cp lab.bin mystery.bin   # always triage a COPY
```

Observed output:

```text
14210 bytes; sha256 a338de612b8e3feac66e4f3f8c43133b93770193eda9d174076c4a5127b85a2b
```

**Worked example, Steps 0–1.**

**Step 0 (about 1 min): fingerprint, then look.** Record the hash and size so you can prove later that you never altered the blob. Then glance at the first bytes, which is the ch00.it03 skill.

```bash
sha256sum mystery.bin; wc -c mystery.bin; xxd mystery.bin | head -4
```

```text
a338de612b8e3feac66e4f3f8c43133b93770193eda9d174076c4a5127b85a2b  mystery.bin
14210 mystery.bin
00000000: 4c41 4246 5700 7631 2e30 2e33 2d6c 6162  LABFW.v1.0.3-lab
00000010: 0000 0000 0000 0000 0000 0000 0000 0000  ................
```

- **Decision:** the opening bytes read `LABFW`, which is not a magic pattern you know. There is a version-like string and a long run of zero padding. That is a human-made header, not noise.
- **Alternative rejected:** an editor or `cat`. Both can mangle binary bytes on screen. `xxd` shows exact byte values.

**Step 1 (about 30 s): `file`.**

```bash
file mystery.bin
```

```text
mystery.bin: data
```

- **Decision:** record "no rule matched" and move on. Do not stop here.
- **Why:** `file` mostly inspects the start of the file, and our start is an unknown vendor-style header.

### Worked Example (continued): `strings`, signature scan, entropy

**Step 2 (about 2 min): `strings -n 8`.** `strings` prints every run of at least *n* printable characters. The default is 4. We raise it to 8, because short runs show up by chance in any random-looking bytes. The Faded Example quantifies this.

```bash
strings -n 8 mystery.bin | head -12
```

```text
v1.0.3-lab
Lab Bootloader 0.1 (build Dec 2026)
console=ttyS0,115200 root=/dev/mtdblock2
update_url=http://192.0.2.10/update.php
KR.)\RrI
KJ.)\RrI
KJ.)\RrI
KJ.)\RrI
...
```

- **Decision:** the first four lines are real text. They are a version, a banner, startup settings and a web address, so write them down as leads. The `KJ.)\RrI` lines are **noise**. The same 8 characters repeat (12 times in this blob), and they mean nothing.
- **Alternative rejected:** reading all 209 lines produced by the default `-n 4`. Most are junk, so the signal is buried.
- **Why it matters:** readable text means those bytes were *written on purpose and survived*. It proves nothing yet about the rest of the blob.

**Step 3 (about 2 min): signature scan.** This is `binwalk -B`.

```bash
# Real tool (Kali/Debian: apt install binwalk). v2 uses -B for signature scan;
# v3 (Rust rewrite) scans signatures by default [Unverified: whether -B is accepted in v3].
binwalk -B mystery.bin     # output NOT captured here; expect DECIMAL / HEXADECIMAL / DESCRIPTION columns
```

Free stand-in, no extra install. I ran it:

```bash
cat > sigscan.py <<'EOF'
import sys
d = open(sys.argv[1], "rb").read()
SIGS = {b"\x1f\x8b\x08": "gzip", b"hsqs": "squashfs (little-endian)", b"sqsh": "squashfs (big-endian)",
        b"\x7fELF": "ELF", b"PK\x03\x04": "zip", b"\x89PNG": "PNG"}
for sig, name in SIGS.items():
    i = d.find(sig)
    while i != -1:
        print(f"{i:8d}  0x{i:06x}  {name}"); i = d.find(sig, i+1)
EOF
python3 sigscan.py mystery.bin
```

```text
    1024  0x000400  gzip
```

- **Decision:** a gzip signature sits at byte 1024 (hex 0x400), far from the start. That is why `file` missed it, since it was not looking there.
- **Why the squashfs pair is in the table:** it is the same magic stored in two byte orders (`hsqs` / `sqsh`). That is the endianness point from ch00.it03.

### Worked Example (continued): entropy and the field note

**Step 4 (about 3 min): entropy per 1 KiB block.** For one block, let $p_i$ be the fraction of its bytes equal to value $i$. Then

$$
H = -\sum_{i=0}^{255} p_i \log_2 p_i
$$

```bash
cat > ent.py <<'EOF'
import sys, math, collections
d = open(sys.argv[1], "rb").read(); B = 1024
for off in range(0, len(d), B):
    c = d[off:off+B]; n = len(c); cnt = collections.Counter(c)
    h = -sum(v/n*math.log2(v/n) for v in cnt.values())
    print(f"{off:6d} 0x{off:05x}  {h:5.2f}  " + "#"*round(h*4))
EOF
python3 ent.py mystery.bin
```

| Block start | H (observed) | Reading |
| --- | --- | --- |
| 0x00000 | 1.20 | Mostly zeros and a little text, so highly predictable |
| 0x00400 – 0x01000 | 6.35, 4.95, 5.28, 5.36 | The gzip-signature region: mid-range |
| 0x01400 – 0x02c00 | 7.82, 7.83, 7.79, 7.81, 7.81, 7.82, 7.81 | Flat and near the ceiling |
| 0x03000 | 7.35 | Boundary block: random bytes mixed with zeros |
| 0x03400 | 0 (prints `-0.00`) | Zero padding |

**Why not exactly 8?** A 1,024-byte sample cannot hit the theoretical maximum by chance. About 7.8 is what a block of truly random bytes typically scores.

**Do not over-read.** The gzip region scores 5–6, not 7.8. So "compressed data always looks maximally random" is false. Entropy alone does not tell you *what kind* of data a high-scoring region holds. That interpretation is deferred to a later unit.

**Field note (your deliverable):**

1. Known: 14,210 bytes, sha256 recorded. A vendor-style `LABFW` header. Four readable startup clues. A gzip signature at 0x400. A flat high-entropy stretch from about 0x1400.
2. Unknown: what the flat region is, and what processor any code is for.
3. Route: with no device in hand and no known processor, only static work on the file is possible, so stay static.

### Faded Example

Second lab blob, same base image. It is 2,048 bytes of unstructured data, built reproducibly:

```bash
python3 -c "
import hashlib;open('r.bin','wb').write(b''.join(hashlib.sha256(b'k%d'%i).digest() for i in range(64)))"
```

Observed results (Steps 0–2 are done for you):

| Step | Command | Observed |
| --- | --- | --- |
| 1 | `file r.bin` | `r.bin: data` |
| 2a | `strings -n 8 r.bin | wc -l` | `0` |
| 2b | `strings -n 4 r.bin | wc -l` | `30` |
| 3 | `python3 sigscan.py r.bin` | *(no output)* |
| 4 | `python3 ent.py r.bin` | `7.80` and `7.79` for the two 1 KiB blocks |

> [!question]  
> Fill the blanks. (1) Why does `-n 4` give 30 lines when `-n 8` gives 0? (2) What does the empty signature scan rule out, and what does it *not* rule out? (3) What goes in the field note under "Known" and "Unknown"? (4) Is "corrupted" now supported? What is your next move?
>
> > [!check]- Answer & Why  
> > (1) Random bytes land on printable characters by chance. A byte is printable about $95/256 \approx 0.37$ of the time. A run of 4 starting at a given position has probability about $0.37^4 \times 0.63 \approx 0.012$, so 2,048 bytes yield roughly 24 such runs. We saw 30. At $n=8$ the chance collapses, so 0 lines is expected. Short "strings" in a flat blob are noise, not content.  
> > (2) It rules out *the signatures in the list* (gzip, squashfs, ELF, zip, PNG) at any position. It does not rule out formats missing from the list. It also cannot see a format whose signature bytes are damaged or absent.  
> > (3) Known: size, hash, flat entropy about 7.8 in both blocks, no readable text, no listed signature. Unknown: what the bytes are.  
> > (4) No. Nothing indicates damage, and nothing is positively identified either. Record "unidentified after the three-command triage" and stop here. Further identification is a later unit's procedure, and it is not a reason to burn another hour now.

### Boundary Conditions & Failure Modes

**The wrong hypothesis, killed:** "`file` says `data`, so the blob is corrupted." The evidence against it is `mystery.bin` itself. It is intact, `file` called it `data`, and the next three steps found text, a gzip signature and structured entropy. `data` is the label for *unrecognized*, whatever the cause.

The mistake also runs the other way. Both cases below were observed:

```bash
# Case A: break the gzip signature byte in a copy (1024 = position of the signature)
cp mystery.bin damaged.bin
printf '\x00' | dd of=damaged.bin bs=1 seek=1024 conv=notrunc 2>/dev/null
file damaged.bin; python3 sigscan.py damaged.bin; strings -n 8 damaged.bin | head -4
```

```text
damaged.bin: data
v1.0.3-lab
Lab Bootloader 0.1 (build Dec 2026)
console=ttyS0,115200 root=/dev/mtdblock2
update_url=http://192.0.2.10/update.php
```

(The signature scan printed nothing.)

```bash
# Case B: a truncated gzip file
python3 -c "
import gzip;open('t.gz','wb').write(gzip.compress(b'hello '*500, mtime=0)[:40])"
file t.gz; gzip -t t.gz; echo "rc=$?"
```

```text
t.gz: gzip compressed data, max compression, from Unix, original size modulo 2^32 9638002
gzip: t.gz: unexpected end of file
rc=1
```

| Failure mode | Evidence | Consequence |
| --- | --- | --- |
| Damaged signature | Case A: `data` is identical to the intact blob, and the scan lost its gzip hit | Looks like "unknown packed data"; triage alone cannot always tell them apart |
| Confident label on a broken file | Case B: `file` says gzip, `gzip -t` fails | A label means "the header looks like X", not "the file is healthy" |
| Short signatures cause false hits | A 3-byte pattern matches a random position with probability $2^{-24}$, so expect about $N/2^{24}$ chance hits in $N$ bytes (about 0.0008 for 14 KB, about 1 for 16 MiB) | A lone hit deep in a large blob needs corroboration. [Inference] `binwalk` adds extra checks for many signatures; do not rely on them for all. |
| Block averaging | The 0x3000 block (7.35) mixes random bytes with zeros | Boundaries between regions are fuzzy at 1 KiB resolution |

**Stop and re-triage if:**

- 20 minutes pass without a written field note.
- All three commands come back empty. Record "unidentified" and escalate rather than re-running them.
- `sha256sum` no longer matches your Step 0 record. You altered the blob, so restore the copy.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem.** A teammate hands you `x.bin`. `file` reports `data`. Without looking back: name the next three commands in order, say what each could rule in and rule out, and give one thing that would make you stop and re-triage.
>
> > [!check]- Answer & Why
> >
> > 1. `strings -n 8 x.bin`. Rules in: human-readable content such as banners, paths and addresses, and proof that those bytes survived. Rules out: nothing about the unreadable parts, since a binary region can sit beside readable text. Caution: repeated junk strings are noise.
> > 2. `binwalk -B x.bin` (or the free stand-in). Rules in: known formats hiding at any position. Rules out: only the signatures in its list, and not formats with damaged or unlisted signatures.
> > 3. Entropy per block. It shows region boundaries and which stretches look unpredictable. Rules out: "this whole blob is plain text or padding". It cannot say what a high-scoring region *is*.
> >
> > Before these, run `sha256sum` and `xxd | head`. Stop and re-triage if all three are empty (record "unidentified"), the hash changes, or 20 minutes pass without a field note. The order is cheapest and least committal first, and none of the commands modify the file.

> [!question]  
> **Novel case (real observed output).** You are given `damaged.bin` from Case A, with no hint of how it was made. `file` says `data`. `strings -n 8` shows the four clean lines and nothing else interesting. The signature scan prints nothing. Entropy shows the same plateaus as `mystery.bin`. Is the blob corrupted? What do you conclude, and what do you refuse to conclude?
>
> > [!check]- Answer & Why  
> > Conclude: the front matter is intact (four clean lines), and a long stretch of mid-to-high entropy follows with no recognized signature. Refuse: "it's corrupted" and "it's a new format". Both fit, because Case A shows a damaged signature and an unlisted format produce this same picture. Write both candidates in the field note. The tools here cannot separate them, so escalate to a later unit instead of guessing.

> [!question]  
> **Transfer to a real retired artifact (do this on your own lab machine).** Obtain *Damn Vulnerable Router Firmware* (DVRF), a public, deliberately vulnerable image published by its authors on GitHub (repository `praetorian-inc/DVRF`; [Unverified] exact filenames, so follow the README). Run Steps 0–4 and write the field note. I did not run it, so I make no claim about what `file` prints. What do you do if `file` names a type, versus if it says `data`? Which branch of the diagram applies in each case?
>
> > [!check]- Answer & Why  
> > If `file` says `data`, follow the diagram's `data` branch exactly as in the worked example. If `file` names a type, take the "names a type" branch, but still run `strings` and the signature scan. Case B showed a confident label can sit on a broken file, so verify it before trusting it. Either way the deliverable is the same: hash, size, readable clues, signature hits with positions, entropy plateaus, and an explicit Unknown list. Keep the DVRF run within the 12-minute timebox.

### Retention Anchors

**Decision triggers**

- `file` says `data` → run `strings -n 8`, then a signature scan, then entropy, in that order.
- Readable lines appear → write them down as leads. Do not call the blob healthy.
- Signature hit deep in the blob → corroborate it. A 3-byte pattern can match by chance.
- All three come back empty → record "unidentified" and re-triage later.

**Invariants**

- `data` means "no rule matched". It never means "corrupted".
- A confident `file` label means "the header looks like X". It never means "the file is intact".
- Every command in this unit is read-only. Triage a copy and keep the hash.
- Entropy tells you where the data is unpredictable. It does not tell you what the data is.

**Common error traps**

- Believing `data` means corrupted (killed by `mystery.bin` and `damaged.bin`).
- Reading hundreds of `strings` lines at `-n 4` and chasing noise.
- Reading 7.8 as "exactly encrypted" or "exactly compressed". Neither follows from the number alone.
- Running extraction before triage has told you what is there.
