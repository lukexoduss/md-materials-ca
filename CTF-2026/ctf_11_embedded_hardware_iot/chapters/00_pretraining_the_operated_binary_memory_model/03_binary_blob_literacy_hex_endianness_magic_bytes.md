## Binary Blob Literacy — Hex, Endianness, Magic Bytes

### Advance Organizer

**Where you are.** Earlier CTF units had you read ELF headers and run `file` and `strings` on ordinary Linux executables. Those files announce themselves. In embedded and hardware work you often get a file with no name, no extension, and a tool that shrugs. Here a **blob** just means a file of bytes you cannot name yet.

**The problem this unit solves.** You need to look at the first bytes of an unknown file, say what kind of thing it is, and read the numbers inside it correctly. Every later unit builds on this.

**Three ideas, all new here:**

1. **Hex, binary, and decimal** are three ways to write the same number.
2. **Magic bytes** are fixed bytes a format places at a known position so software can recognise it.
3. **Endianness** is the order in which a number wider than one byte is laid out on disk.

**Scope note.** This unit uses only files. There is no physical step, so no hardware is needed. Everything runs on a laptop.

> [!question] Entry Prediction  
> Two files sit on the same x86-64 laptop. In a PNG image, the width field holds the bytes `00 00 00 48`. In an ELF executable, a 2-byte "machine type" field holds `3e 00`. Predict: does the laptop's own CPU decide the byte order for both fields, or does something else? Commit to an answer before reading on.
>
> > [!check]- Answer & Why  
> > The format decides, not the CPU. The PNG field is read most-significant byte first, giving $0x48 = 72$. The ELF field is read least-significant byte first, giving $0x003e = 62$. A file format fixes its byte order so that any machine can read it the same way. This is the reverse of the common belief that endianness is a property of the computer you happen to be sitting at. The worked example proves it with real bytes.

### Concrete-to-Abstract Model

#### Concrete: reading hex

One **byte** is 8 bits, and a **bit** is a 0 or a 1. A byte has 256 possible values. Writing eight 0s and 1s per byte is unreadable, so we split the byte into two **nibbles** (4 bits each). Each nibble is one hex digit, `0–9` then `a–f` for 10–15.

Take the byte `0x76` (the `0x` prefix just means "this is hex"):

| Step | Work | Result |
| --- | --- | --- |
| Split into nibbles | `7` and `6` | 7, 6 |
| Each nibble to 4 bits | 7 = 0111, 6 = 0110 | `0111 0110` |
| To decimal | $7\cdot16 + 6$ | 118 |

For longer numbers, each hex digit is worth 16 times the digit to its right:

$$
0x765000 = 7\cdot16^5 + 6\cdot16^4 + 5\cdot16^3 = 7{,}340{,}032 + 393{,}216 + 20{,}480 = 7{,}753{,}728
$$

I checked this sum against Python, and the `printf` result matched (7753728). You will see this number again below.

#### Concrete: magic bytes

Three formats, three byte patterns. All three were observed in this unit's runs, and the gzip one is also fixed by the spec:

| Format | First bytes (hex) | ASCII hint | Where observed |
| --- | --- | --- | --- |
| ELF | `7f 45 4c 46` | `.ELF` | `/bin/ls` |
| PNG | `89 50 4e 47 0d 0a 1a 0a` | `.PNG....` | Git logo file on the image |
| gzip | `1f 8b 08` | none (non-printable) | inside the blob below |

The gzip specification fixes the first two bytes of every member at 0x1f and 0x8b, and says flag bit 3 is FNAME. When that flag is set, the original file name follows, zero-terminated. [ietf](https://datatracker.ietf.org/doc/html/rfc1952)[googlesource](https://gnu.googlesource.com/binutils-gdb/+/010278690441ef32d3c1089fa4fdfaeaf8cc49b7/zlib/doc/rfc1952.txt)

#### Concrete: endianness

A number wider than one byte must be spread across consecutive bytes, so someone has to pick an order.

- **Big-endian:** most significant byte first. This is how you write decimal on paper.
- **Little-endian:** least significant byte first.

The gzip RFC's own conventions figure stores the less significant byte first, so gzip's multi-byte fields are little-endian. PNG uses network byte order, which puts the most significant byte first. [rfc-editor.org +2](https://www.rfc-editor.org/rfc/rfc1952.pdf)

#### Abstract: the structure

```mermaid
flowchart LR
  A["0x00-0x1F<br/>ASCII 1550, then bytes I cannot name"] --> B["0x20-0x23<br/>ASCII tag HDR0"]
  B --> C["0x24-0x27<br/>00 50 76 00<br/>4-byte number, little-endian"]
  C --> D["0x28-0x3B<br/>other header fields<br/>left unread"]
  D --> E["0x3C to end of file<br/>1f 8b 08 = gzip stream"]
```

**Invariant.** Bytes have positions (offsets). A format assigns meaning to offsets. Magic bytes tell you which format. The format then tells you each field's width and byte order. You never guess the order from the machine you are on.

### Worked → Faded Practice + Misconception Repair

#### Environment and artifact

- **Base image:** Ubuntu 24.04.5 LTS. It is Debian-family, but I did not run on Kali or Debian. Byte values come from the files, so the blob outputs should match. Bytes in `/bin/ls` past the first 16 will differ on your distro.
- **Packages:** `xxd 2:9.1.0016-1ubuntu7.20`, `file 1:5.45-3build1`, `python3 3.12.3`. The `curl` version was not recorded.
- **Artifact:** `Firmware/DVRF_v03.bin` from Praetorian's public DVRF repository. DVRF is a deliberately vulnerable training firmware, so this is a public training sample and not a competition challenge. I fetched it from the `master` branch on 2026-12-05. Pin it by SHA-256, because a branch can change.
- **Free path / hardware:** none needed. The artifact is a file.

**Timebox for a novice: 40–50 minutes total.**

#### Step 1 — Fetch and fingerprint the file (5 min)

```bash
curl -sSL -o dvrf.bin -w "%{http_code} %{size_download}\n" \
  https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin
sha256sum dvrf.bin
```

Observed output:

```
200 7754752
1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046  dvrf.bin
```

**Stop and re-triage if** the size or hash differs. You have a different file, and every offset below is void.

#### Step 2 — Read the first 64 bytes by eye (10 min)

```bash
xxd -l 64 dvrf.bin
file dvrf.bin
```

Observed output:

```
00000000: 3135 3530 0000 0000 0c02 0801 0002 5532  1550..........U2
00000010: 4e44 0001 1f00 0000 0000 0000 0000 0000  ND..............
00000020: 4844 5230 0050 7600 f622 6843 0000 0100  HDR0.Pv..\"hC....
00000030: 1c00 0000 0827 1900 0000 0000 1f8b 0808  .....'..........
dvrf.bin: data
```

**The decision.** `file` printed `data`, which means none of its rules matched at offset 0. That tells you nothing about what the bytes are. So read the dump yourself.

| Observation | Meaning |
| --- | --- |
| Offset 0: `31 35 35 30` is ASCII `1550` | Printable text, but I do not know what it means [Unverified] |
| Offset 0x20: `48 44 52 30` is ASCII `HDR0` | A four-character tag from the maker of this file. I found no spec for it in this run [Unverified] |
| Offset 0x3c: `1f 8b 08` | Matches the gzip magic |

**Alternative rejected:** trusting `file` and giving up. A silent tool is not evidence that the bytes are meaningless.

**Stop and re-triage if** you have spent 10 minutes and see no printable tag and no magic you know. Write down the first 64 bytes and carry the problem to the next unit's tooling.

#### Step 3 — Confirm the gzip hit is real, not chance (10 min)

```bash
python3 - <<'EOF'
d = open('dvrf.bin','rb').read()
for name, pat in [("1f 8b 08", b'\x1f\x8b\x08'), ("5d 00 00", b'\x5d\x00\x00')]:
    print(name, "hits:", d.count(pat), "first at", hex(d.find(pat)))
EOF
```

Observed output:

```
1f 8b 08 hits: 1 first at 0x3c
5d 00 00 hits: 414 first at 0x192769
```

I tried `5d 00 00` as a guess at a second format. A 3-byte pattern matched 414 times in 7.7 MB, so it carries no information. A pattern that is short or common proves nothing on its own. `1f 8b 08` hit once, exactly at the end of the header. That position is the corroborating evidence. Next, parse the header fields the RFC defines:

```bash
python3 - <<'EOF'
import struct, datetime
g = open('dvrf.bin','rb').read()[0x3c:0x50]
print(g[:10].hex(' '))
print("FLG", hex(g[3]), "FNAME set:", bool(g[3] & 8))
t = struct.unpack_from('<I', g, 4)[0]
print("MTIME LE", t, datetime.datetime.fromtimestamp(t, datetime.timezone.utc).date())
print("name", g[10:g.index(b'\0',10)])
EOF
```

Observed output:

```
1f 8b 08 08 ff d9 df 56 02 03
FLG 0x8 FNAME set: True
MTIME LE 1457510911 2016-03-09
name b'piggy'
```

Every field is consistent: method byte `08`, flag bit 3 set, a sensible 2016 timestamp, and a zero-terminated name `piggy`. A random 3-byte hit would not produce all of that. I am treating this as a real gzip stream starting at 0x3c.

**Stop and re-triage if** the parsed fields come out nonsense (a flag byte with reserved bits set, or no zero terminator). Then the magic hit was chance.

#### Step 4 — The failed path: choosing the byte order of `00 50 76 00` (10 min)

**Wrong hypothesis (named):** "The four bytes at 0x24 after `HDR0` are a number, and I should read them left to right as big-endian, the way I write numbers."

```bash
python3 - <<'EOF'
import struct
d = open('dvrf.bin','rb').read()
print("file size", len(d), hex(len(d)))
print("bytes@0x24", d[0x24:0x28].hex(' '))
print("as little-endian:", struct.unpack_from('<I', d, 0x24)[0], hex(struct.unpack_from('<I', d, 0x24)[0]))
print("as big-endian:   ", struct.unpack_from('>I', d, 0x24)[0], hex(struct.unpack_from('>I', d, 0x24)[0]))
print("file size - 0x400 =", len(d) - 0x400)
EOF
```

Observed output:

```
file size 7754752 0x765400
bytes@0x24 00 50 76 00
as little-endian: 7753728 0x765000
as big-endian:    5273088 0x507600
file size - 0x400 = 7753728
```

**Evidence that kills it:** the little-endian reading lands exactly on the file size minus `0x400` (1,024). That is 7,753,728 bytes. The big-endian reading, 5,273,088, matches nothing I can check. A big-endian length is not impossible in principle, since a length can be smaller than the file. What decides it is that one reading hits a checkable number exactly and the other hits nothing.

**[Inference]:** this is a length field, measured as total file size minus a 0x400-byte offset. What that 0x400 stands for I did not determine [Unverified].

**Misconception corrected:** endianness only matters for network protocol bytes, not for files on disk. This file, sitting on disk, has a little-endian length. You also know gzip's fields are little-endian (the RFC's byte order), and PNG's are big-endian. Same disk, opposite conventions.

**Stop and re-triage if** neither reading matches any number you can check. Then it may not be one number at all, so leave the field unread and note it.

#### Faded step — reorder by hand

> [!question] Faded Practice  
> At offset 0x40 the four bytes are `ff d9 df 56`. This is the gzip MTIME field, which is little-endian. Without a computer, write the single hex number these four bytes represent. (You do not need the decimal conversion. It is 1,457,510,911, as the run above showed.)
>
> > [!check]- Answer & Why  
> > Reverse the byte order, because the least significant byte comes first on disk: `56 df d9 ff`, so $0x56dfd9ff$. Writing `ffd9df56` as the number would be the big-endian mistake. You can check by hand: $0x56 = 86$ and $86\cdot2^{24} = 1{,}442{,}840{,}576$. Adding the lower three bytes gives 1,457,510,911, the value Python printed.

#### Same laptop, opposite orders

```bash
xxd -l 4 -s 0x12 /bin/ls
xxd -l 1 -s 5 /bin/ls
xxd -s 16 -l 8 /usr/share/gitweb/static/git-logo.png
```

Observed output:

```
00000012: 3e00 0100                                >...
00000005: 01                                       .
00000010: 0000 0048 0000 001b                      ...H....
```

- **ELF.** Bytes `3e 00` at offset 0x12 read little-endian are $0x003e = 62$. Offset 5 holds `01`. The `file` output for `/bin/ls` on this image calls the file "LSB", which is how it reports little-endian. The ELF file states its own byte order.
- **PNG.** `00 00 00 48` read big-endian is 72. `file` independently reported this image as 72 x 27, which confirms the reading.

The PNG path is specific to this image. Any PNG works, though the numbers differ.

**Defender's view.** The same header read catches mislabelled files. A file named `.png` whose first four bytes are `7f 45 4c 46` is an ELF executable, whatever the extension claims.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 — Explain  
> A teammate says: "The Git logo PNG is on a little-endian laptop, so its width bytes `00 00 00 48` must be little-endian too, meaning 1,207,959,552." Explain, causally, why that reasoning is wrong and what the correct reading is.
>
> > [!check]- Answer & Why  
> > The byte order is fixed by the PNG format, not by the machine. PNG fields are most-significant-byte first, so `00 00 00 48` is $0x48 = 72$. Reading it little-endian gives 1,207,959,552, a width that is absurd for a small logo. A format picks one order so that any machine decodes the file identically, which is the point of a file format. The independent check was `file`, which reported 72 x 27.

> [!question] Exit Check 2 — Transfer  
> You receive an unnamed file that begins `89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52 00 00 00 48 00 00 00 1b`. Name the format. The two 4-byte fields after `IHDR` are width and height. What is the height, and how do you read it?
>
> > [!check]- Answer & Why  
> > The first 8 bytes are the PNG magic, so it is a PNG. The tag `49 48 44 52` is ASCII `IHDR`. The height field is `00 00 00 1b`, read big-endian because PNG is: $0x1b = 1\cdot16 + 11 = 27$. This matches the 72 x 27 that `file` reported for the real image.

### Retention Anchors

**Core primitives**

- A hex digit is a 4-bit nibble. Two make a byte.
- Magic bytes are fixed bytes at a known offset that name a format.
- Endianness is byte order for numbers wider than one byte. Little-endian puts the least significant byte first.

**Causal edges**

- The format fixes the byte order, so the same laptop can read a big-endian PNG field and a little-endian gzip field in the same minute.
- A short magic pattern matches by chance (414 hits), so confirm it by position and by whether the following header fields parse sensibly.
- A silent identifier means no rule fired. It does not mean the blob is meaningless.

**Boundary conditions**

- The ASCII tags `1550` and `HDR0` and the `0x400` offset were left unexplained [Unverified]. Do not claim what they mean without a spec.
- All outputs here come from Ubuntu 24.04.5. The `/bin/ls` bytes beyond the first 16 will differ on your system, and the PNG path is image-specific.
- This unit reads headers by hand. Tools for doing it faster on unknown blobs come in the next unit (ch00.it04).
