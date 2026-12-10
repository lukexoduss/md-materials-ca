Updated tasks, ran a command, 1 failed

Retrying the environment check to see which ext4 tools are installed.

Ran 3 commands

The sandbox is Ubuntu 24.04, not Debian stable, and the sleuthkit tools are missing. I'll try installing them and record the versions I get.

The tools are installed. Next I'll build the learner image and check whether a loop mount is possible, since journal transactions only appear on a real kernel mount.

Ran 3 commands

The loop mount works, so I can generate real jbd2 transactions. I'll create a file, snapshot the image, delete the file, snapshot again, and compare the two.

The kernel zeroed the size, link count and extent list on delete. Now I'll dump the raw `i_block` bytes to see the extent tree, and check whether the data blocks survived.

Searched the web, read a page, ran 7 commands

Forensic Challenge 7 ("Analysis of a Compromised Server") looks like the most plausible candidate. I'll fetch its page to see what the image is and where it's hosted.

Last verification before writing: confirm FS block 1031 is the root directory's block, and check the epoch values I'll cite.

Created a file, ran 2 commands, updated tasks

## ext4 Inodes, Extents, and the Journal

### Advance Organizer

**Where you are.** Chapter 2 asks how a filesystem turns a *name* into *content*, and what it leaves behind when that chain is cut. In ch02.it01 you learned that a directory entry holds only a name and an inode number, and the metadata record it points to holds everything else. This unit opens that record on ext4 and the log that protects it. Spiral link: in ch01.it02 you wrote a negative result about an unallocated gap, including where you searched. "Nothing in the journal" needs the same discipline.

**Three new ideas, pre-trained:**

- **Inode:** ext4's fixed-size metadata record (256 bytes on our image). It holds size, link count, flags, a deletion-time field (`dtime`), and a 60-byte field `i_block` that says where the data lives.
- **Extent:** one run of contiguous blocks, written as *(logical start, length, physical start)*. The **extent tree** is a 12-byte header plus 12-byte entries. Four entries fit inside `i_block`.
- **jbd2 journal:** ext4's write-ahead log. Refresher: write the intended change to a log first, apply it second, so a crash can be replayed. It lives in a reserved ring (inode 8) and stores whole 1,024-byte images of metadata blocks.

**The problem this solves.** After `rm`, which of these still exist: the name, the inode's fields, the extent entry, the data bytes, an older copy of the inode in the journal? You must label each one *observed*, *inferred* or *unsupported*.

**Environment actually used** (the brief says Debian stable; I ran Ubuntu, and the package names are the same on Debian but the versions differ, so record yours with `dpkg -l`):

| Item | Value |
| --- | --- |
| Base image | Ubuntu 24.04.5 LTS (noble), kernel 6.18.44-fc-v1252, run as root (loop mount) |
| e2fsprogs | 1.47.0-2.4~exp1ubuntu4.1 (`debugfs 1.47.0`) |
| sleuthkit | 4.12.1+dfsg-1.1ubuntu2 (`apt-get update && apt-get install -y sleuthkit`) |
| Python | 3, read-level, one script below |

**Provenance.** Every output below is from my own run of the learner-built image. I could not obtain the Honeynet image in this session, so that step is a field task with no recorded output (see the end of the worked section).

---

> [!question] Entry Prediction  
> You mount a fresh ext4 filesystem and create a 63,000-byte file. You unmount it cleanly, then mount it again and run `rm` on the file. For each item, answer **yes or no** (can you still find it in the unmounted image?) and give a one-sentence reason:  
> (a) the file's name in its directory listing; (b) the inode's size field; (c) the extent entry in the inode; (d) the file's data bytes; (e) an older copy of the inode, with size and extent intact, somewhere in the image.

> [!check]- Answer & Why  
> **(a) no, (b) no, (c) no, (d) yes, (e) yes, with a caveat.** The kernel removes the name, zeroes the inode's size and extent entry, and marks the blocks free. It never walks the freed data blocks to erase them. The journal copied whole blocks of metadata *before* the change, so an earlier copy of the inode block can survive in the ring. The caveat is the whole point of this unit. That copy lasts only until later transactions overwrite it, and nothing guarantees it will be there. You will see each answer in real output below.

---

### Concrete-to-Abstract Model

#### Concrete: create, snapshot, delete

```bash
# base: Ubuntu 24.04.5 (noble), kernel 6.18.44-fc-v1252, root.  e2fsprogs 1.47.0, sleuthkit 4.12.1
truncate -s 16M lab.img
mke2fs -q -t ext4 -L ctf04 -b 1024 -O ^resize_inode lab.img   # 1 KiB blocks keep numbers small
mkdir -p mnt && mount -o loop lab.img mnt
python3 -c "
for i in range(3000): print('EXFIL-DEMO-LINE %04d' % i)" > mnt/secret.txt   # 3000 x 21 B = 63,000 B
sync; sleep 1; sync
umount mnt; cp lab.img before_delete.img; mount -o loop lab.img mnt
rm mnt/secret.txt; sync; sleep 1; sync
umount mnt; cp lab.img after_delete.img
fls -f ext4 before_delete.img;  fls -f ext4 after_delete.img;  fls -r -d -f ext4 after_delete.img
```

Observed:

```text
d/d 11:	lost+found                      <- fls before
r/r 12:	secret.txt
V/V 4097:	$OrphanFiles
---
d/d 11:	lost+found                      <- fls after: name gone
V/V 4097:	$OrphanFiles
---
-/r * 12:	$OrphanFiles/OrphanFile-12  <- fls -r -d: TSK's own placeholder label, not a user-chosen name
```

`OrphanFile-12` is a label TSK invents for an unallocated inode that no directory entry points to. The old name is not recoverable from it. This is the ch02.it01 indirection in action: the name layer lost its entry, and the inode layer still exists.

Now the inode itself (`istat -f ext4 IMG 12`, with the timestamp block trimmed because those fields get their own unit):

```text
BEFORE                         AFTER
Allocated                      Not Allocated
Flags: Extents,                Flags: Extents,
size: 63000                    size: 0
num of links: 1                num of links: 0
Direct Blocks:                 (timestamps trimmed; "Deleted:" line now present)
9219 9220 9221 ... 9280        Direct Blocks:      <- empty
```

TSK prints extent-mapped blocks under the heading "Direct Blocks". That label is TSK's, not ext4's.

#### Representational: how the pieces connect

```mermaid
flowchart LR
  subgraph NAME["Directory block, FS block 1031"]
    D["entry: inode 12, name_len 10, secret.txt"]
  end
  subgraph REC["Inode table block, FS block 9, slot 3"]
    I["inode 12: size, links, dtime, i_block"]
  end
  subgraph MAP["i_block, 60 bytes"]
    H["header: magic, entries, max, depth"]
    E["extent: ee_block 0, len 62, start 9219"]
  end
  subgraph DATA["Data blocks 9219 to 9280"]
    B["file bytes"]
  end
  subgraph LOG["jbd2 journal, inode 8"]
    J1["jblk 4: image of FS block 9, seq 2, before delete"]
    J2["jblk 13: image of FS block 9, seq 5, after delete"]
  end
  D -->|"inode number"| I
  I --> H --> E -->|"physical start plus length"| B
  I -. "block image logged before apply" .-> J1
  I -. "block image logged before apply" .-> J2
```

#### Abstract: the invariant

**Three separate stores and one log.** Names live in directory blocks. Metadata lives in the inode table. Content lives in data blocks. Deletion edits the first two and the free-block bitmap, and never touches the third. The journal holds *copies of metadata blocks*, never content, and only until the ring is overwritten.

---

#### Decoding the 60 bytes

Inode 12 is at byte `7×1024 + 11×256 = 9984` (the inode table starts at block 7, per `dumpe2fs`; inode 12 is slot index 11). `i_block` begins 0x28 = 40 bytes in, at byte 10024:

```bash
od -A d -t x1 -j 10024 -N 60 before_delete.img     # then after_delete.img
```

```text
BEFORE
0010024 0a f3 01 00 04 00 00 00 00 00 00 00 00 00 00 00
0010040 3e 00 00 00 03 24 00 00 00 00 00 00 00 00 00 00
0010056 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
0010072 00 00 00 00 00 00 00 00 00 00 00 00
AFTER
0010024 0a f3 00 00 04 00 00 00 00 00 00 00 00 00 00 00
0010040 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
*
```

Little-endian decoding, as in CTF 01:

| Bytes | Field | Before → After |
| --- | --- | --- |
| `0a f3` | header magic `0xF30A` | unchanged: header survives |
| `01 00` | entries in use | **1 → 0** |
| `04 00` | max entries (60 B = 12 + 4×12) | unchanged |
| `00 00` | depth (0 = entries point straight at data) | unchanged |
| `00 00 00 00` | first logical block | → zeroed |
| `3e 00` | length = 62 blocks (62×1024 ≥ 63,000) | → zeroed |
| `03 24 00 00` | physical start = `0x2403` = **9219** | → zeroed |

`debugfs -R "ex <12>"` after deletion prints only the column headings. `icat -f ext4 after_delete.img 12 | wc -c` prints `0`.

### The journal as a write-ahead log

jbd2 groups changes into **transactions**. Each one is a *descriptor block* listing which filesystem blocks follow, then those block images, then a *commit block* with a timestamp. This script walks the descriptors and finds every logged copy of one inode. It assumes 1 KiB blocks, 256-byte inodes and `journal_64bit` + `journal_checksum_v3` (16-byte tags), which `dumpe2fs -h IMG` confirms for this image.

```python
#!/usr/bin/env python3
# jscan.py JOURNAL.bin INODE ITABLE_START_BLOCK NAME   (run: python3 -I jscan.py ...)
import struct, sys
BS, ISZ, MAGIC = 1024, 256, 0xC03B3998
j = open(sys.argv[1], 'rb').read()
ino, itab, name = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4].encode()
want_fsblk = itab + ((ino - 1) * ISZ) // BS
slot = (((ino - 1) * ISZ) % BS) // ISZ
n = len(j) // BS
print(f"journal blocks: {n}; inode {ino} lives in FS block {want_fsblk}, slot {slot}")
def hdr(b): return struct.unpack('>III', j[b*BS:b*BS+12])
found = 0
for b in range(n):
    m, t, seq = hdr(b)
    if m != MAGIC or t != 1: continue
    off, pos, tags = 12, b + 1, []
    while off + 16 <= BS - 4:
        blk, flags, hi, cs = struct.unpack('>IIII', j[b*BS+off:b*BS+off+16]); off += 16
        if not flags & 2: off += 16
        tags.append((pos, blk)); pos += 1
        if flags & 8: break
    commit = '?'
    if pos < n and hdr(pos)[0:2] == (MAGIC, 2):
        commit = struct.unpack('>Q', j[pos*BS+48:pos*BS+56])[0]
    for jb, fb in tags:
        if fb != want_fsblk or jb >= n: continue
        s = j[jb*BS + slot*ISZ: jb*BS + (slot+1)*ISZ]
        size = struct.unpack('<I', s[4:8])[0]; dt = struct.unpack('<I', s[0x14:0x18])[0]
        links = struct.unpack('<H', s[0x1a:0x1c])[0]
        magic, ents = struct.unpack('<HH', s[0x28:0x2c])
        ent = s[0x28+12:0x28+24].hex() if ents else '-'
        print(f"seq {seq} (commit_sec {commit}) jblk {jb} = FS{fb}: inode {ino} size={size} links={links} dtime={dt} extent_entries={ents} entry={ent}")
        found += 1
print(f"inode-table copies of inode {ino} found: {found}")
hits = [b for b in range(n) if name in j[b*BS:(b+1)*BS]]
print(f"blocks containing name {name.decode()!r}: {hits if hits else 'none'}")
body = [b for b in range(n) if b'EXFIL-DEMO-LINE' in j[b*BS:(b+1)*BS]]
print(f"blocks containing file content: {body if body else 'none'}")
```

```bash
icat -f ext4 after_delete.img 8 > journal.bin       # inode 8 = the journal
python3 -I jscan.py journal.bin 12 7 secret.txt
```

Observed:

```text
journal blocks: 1024; inode 12 lives in FS block 9, slot 3
seq 2 (commit_sec 1796425449) jblk 4 = FS9: inode 12 size=63000 links=1 dtime=0 extent_entries=1 entry=000000003e00000003240000
seq 5 (commit_sec 1796425456) jblk 13 = FS9: inode 12 size=0 links=0 dtime=1796425456 extent_entries=0 entry=-
inode-table copies of inode 12 found: 2
blocks containing name 'secret.txt': [6]
blocks containing file content: none
```

Journal block 4 is the *before* picture: size 63,000, one extent, and the entry `3e00 0000 0324 0000` that we just decoded (length 62, start 9219). Journal block 13 is the *after* picture. Journal block 6 is an image of the root directory's block (FS block 1031, confirmed with `debugfs -R "stat <2>"`) and still holds the entry `0c 00 00 00 | c8 03 | 0a | 01 | secret.txt`: inode 12, name length 10, type regular file.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: the decision at each step

**Step 1: `fsstat -f ext4 IMG` (about 2 min).**

- *Trigger:* any unknown image. This is the cheapest discriminating artifact, so it comes first.
- *Why:* it settles *which* filesystem you have. Here it reported `File System Type: Ext4`, `Compat Features: Journal, ...` and `InCompat Features: ... Extents, 64bit ...`. That tells you both the journal and the extent tree exist.
- *Alternative rejected:* going straight to an undelete tool. Such tools hide which structures were actually intact when they produced output, so you could not tell a finding from a guess.

**Step 2: `fls`, then `istat` (about 5 min).**

- *Trigger:* a name you care about.
- *Why:* `fls` shows whether any directory still points at the inode. `istat` shows whether it is allocated, its link count, and its blocks.
- *Observed:* `OrphanFile-12`, `Not Allocated`, `links 0`.

**Step 3: raw `i_block` (about 10 min).**

- *Why:* `istat` printing an empty block list is a tool's summary. The bytes show *why*: the entry count went `1 → 0` and the entry was zeroed. This is the evidence for the claim "pointers did not survive".

**Step 4: journal walk (about 15 min).**

- *Trigger:* the live inode no longer tells you where the content was.
- *Decision about tools:* `jls -f ext4` also lists the journal, but on this image its block labels for the second transaction disagreed with the bytes. `jls` printed `13: Unallocated FS Block 0` and `14: ... FS Block 9`, while the inode bytes show journal block 13 is the copy of FS block 9. I trusted the descriptor parse and the inode contents over the label. Verify any tool label against bytes before you cite it.

**Step 5: link content to the inode (about 5 min).**

- `dd if=after_delete.img bs=1024 skip=9219 count=1 | head -c 60` printed `EXFIL-DEMO-LINE 0000` lines.
- `debugfs -R "testb 9219"` said `Block 9219 not in use` after, and `marked in use` before.
- The bytes survived, and the bitmap says nothing owns them. Only the journal's *before* copy (extent start 9219, length 62) ties them to inode 12.

**What deletion changed on this kernel:**

| Item | Before | After |
| --- | --- | --- |
| Directory entry | present (journal block 6 copy) | not listed by `fls` |
| Inode size / links | 63000 / 1 | 0 / 0 |
| `dtime` | 0 | 1796425456 (Unix epoch seconds) |
| Extent entries | 1 (start 9219, len 62) | 0, entry bytes zeroed |
| Block 9219 bitmap | in use | free |
| Bytes in block 9219 | file text | same file text |

---

> [!question] Faded Step  
> Same procedure, different image. On a second image (`churn_a.img`, built identically but with different block allocation), `jscan.py` printed this *before* copy of inode 12: `entry=000000003e00000014040000`. Using the field table above, **which physical blocks did the file occupy?**

> [!check]- Answer & Why  
> Split the 12 bytes into fields: `ee_block = 00000000` (starts at logical block 0), `ee_len = 3e00` = 0x003E = **62 blocks**, `ee_start_hi = 0000`, `ee_start_lo = 14040000`. Read little-endian that is `0x00000414` = **1044**. So the file occupied blocks **1044–1105** (1044 + 62 − 1). Reading `14 04` as `0x1404` is the classic byte-order mistake; it gives 5124 and points at the wrong blocks.

---

#### The failed path: "the journal will always show the deleted file"

I tested this directly. Starting from `churn_a.img` (journal right after the delete), I ran 450 create-then-`sync` cycles followed by 450 delete-then-`sync` cycles, which is 900 more transactions, then re-ran the scan:

```text
churn_a (just after delete)  : copies of inode 12: 2 (seq 2 before, seq 3 after); name in blk [6]; content: none
churn   (after 900 more txns): journal blocks: 1024
                               inode-table copies of inode 12 found: 0
                               blocks containing name 'secret.txt': none
                               blocks containing file content: none
```

The hypothesis is dead. The ring (1,024 blocks) was overwritten, and the evidence went with it. The inode is still `Not Allocated` in `istat`, so the *fact of deletion* survives, but the name, size, and block list are gone.

**Absence statement with search scope** (the form to put in your notes): "In `churn.img`'s journal (inode 8, 1,024 blocks, scanned by `jscan.py`): no logged copy of inode 12's table slot, no block containing `secret.txt`, no block containing the content string. This supports: the journal window no longer covers the deletion. It does not support: the file never existed, or was never deleted."

#### Two misconceptions, refuted

- **"The journal is a history of user actions."** *Evidence:* journal block 4 is a raw 1,024-byte image of an inode table block, with no user, process, or syscall field in it. "A delete happened" is not stored anywhere. You infer it by *comparing* journal block 4 with journal block 13 and seeing size, links, and extent entries change. The owner `uid` in an inode names the file's owner, not who deleted it.
- **"Extent pointers always survive deletion."** *Evidence:* entry count `1 → 0` and the entry bytes zeroed. *Scope:* this is one kernel, `6.18.44-fc-v1252`. [Inference] The zeroing most likely comes from the kernel emptying the extent tree when it frees the blocks; I did not read the kernel source. Do not assume the same on the machine that produced your evidence. Run this experiment on that kernel version (`uname -r` goes in your notes).

#### Claims ledger

| Claim (one testable sentence) | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| `secret.txt` existed as inode 12 with a 62-block extent at 9219 | journal block 4 (seq 2) + journal block 6 name entry | the same slots showing a different inode number or size | **observed** (journal copy) |
| inode 12 was released | `istat`: not allocated, links 0, `dtime` ≠ 0 | allocated bit set or links > 0 | **observed** |
| the release happened at epoch 1796425456 | inode `dtime` = commit_sec of seq 5, same second | a commit time earlier than `dtime` | **inferred**: both values come from one machine clock, so agreement does not validate wall-clock time (clock skew is a bounded error you still owe an estimate for) |
| blocks 9219–9280 still hold the file's bytes | block 9219 bytes + free bitmap bit | different bytes or an owner in the bitmap | **observed** for block 9219 only; the rest of the run is **inferred** |
| which user or process deleted it | none in this image | n/a | **unsupported** |
| the file's content appears in the journal | `jscan.py`: "file content: none" | any block with the content string | **unsupported** (ext4's default `data=ordered` mode logs metadata only; observed with default mount options, `rw,relatime`) |

#### Field task: the retired public image (not run in this session)

The Honeynet Project's [Forensic Challenge 7, "Analysis of a Compromised Server"](https://honeynet.org/challenges/forensic-challenge-7-analysis-of-a-compromised-server), published March 2011 and closed to submissions on March 30, 2011, provides `victoria-v8.sda1.img.zip` (a disk image of the server's sda1 partition) plus two memory dumps. The page lists checksums but, in my fetch, no download link, and it does not say what filesystem the image uses. I could not find a trustworthy direct link, so **I have no recorded `fsstat` output for it and I'm not presenting any.** When you have the file:

```bash
# verify the zip against the hashes on the challenge page first (hash as integrity witness)
sha1sum victoria-v8.sda1.img.zip
unzip victoria-v8.sda1.img.zip && fsstat victoria-v8.sda1.img    # let fsstat auto-detect; record the full output
```

- If `File System Type` is **Ext4** with `Extents` in InCompat Features, repeat Steps 2–5 above.
- If it says **Ext3** or **Ext2**, the extent decoding does not apply, and `istat` lists blocks through the older block-map scheme instead. Ext2 has no journal at all, so "no journal" becomes your first scoped negative result.

**No-root alternative for the lab** [Unverified, not run here]: `mke2fs -d DIR` to populate an image and `debugfs -w -R "rm /secret.txt"` to delete. That exercises the inode and extent half, but `debugfs -w` writes straight to the image without a mounted kernel, so [Inference] you will not get a realistic journal.

#### Timebox and stop conditions (novice, 75 min total)

| Step | Time | Stop and re-triage if |
| --- | --- | --- |
| Build, snapshot, delete | 10 min | `mount -o loop` fails: use the alternative above and skip the journal steps |
| `fsstat`, `fls`, `istat` | 10 min | no `Extents` flag: the extent decoding does not apply to this image |
| Decode `i_block` | 15 min | header magic ≠ `0a f3`: you are at the wrong offset, recompute from `dumpe2fs` |
| Journal scan | 20 min | `jscan.py` says `found: 0`: write the absence statement and stop searching the journal |
| Churn failed-path test | 15 min | none, but expect hits to drop to zero |
| Ledger | 5 min | any row you cannot support with an artifact becomes **unsupported** |

---

### Exit Check (Production & Transfer)

> [!question] Causal Explanation  
> In your own words: why can an older copy of inode 12 sit in the journal after the live inode has been zeroed, yet the file's text never appears in the journal? And what single event removes that older copy?

> [!check]- Answer & Why  
> Write-ahead logging copies a *whole metadata block* into the ring before it is applied in place, so the pre-change image of the inode table block is logged and then left behind when the live copy is edited. File data is not logged under the default `data=ordered` mode, so no copy of the content ever enters the ring. The older copy disappears only when later transactions wrap around and overwrite those ring blocks, which is exactly what the 900-transaction churn test did.

> [!question] Novel Application  
> A hypothetical incident image shows: `fls -r -d` lists `$OrphanFiles/OrphanFile-5120`; `istat 5120` says `Not Allocated`, `links 0`, `size 0`, empty block list; `jscan.py` for inode 5120 reports `found: 0` and no name hits; and the question asks "what did the user exfiltrate from this file, and when?" (a) State what the evidence supports and what it does not. (b) Name the next artifact you would check, and why it comes before any recovery tool.

> [!check]- Answer & Why  
> **(a)** Supported (*observed*): inode 5120 was once in use and has been released; the `dtime` field, if nonzero, gives a machine-clock time for the release. Unsupported: the file's name, size, content, or block locations, because the live inode is zeroed and the journal window no longer holds a before copy. Write the absence as a scoped statement (journal inode 8, N blocks, searched by descriptor tags and by name), not as "no such file existed." Also unsupported: *who* deleted it and *whether anything was exfiltrated*. A filesystem record of deletion says nothing about where the bytes went. **(b)** Check the cheapest artifact in a *different layer* that could carry the missing fact, for example an application log, a shell history, or a network capture (the claim lives in "what left the machine"). Only then reach for a recovery tool, and only to answer a question you can already state as a one-sentence claim.

---

### Retention Anchors

**Core primitives**

- Name, inode, and data are three separate stores. Deletion edits the first two and the free bitmap.
- The extent header (`0a f3`, entries, max, depth) is followed by 12-byte entries: logical start, length, 48-bit physical start, little-endian.
- jbd2 transactions are *descriptor → block images → commit*. The ring stores metadata block images, not actions and not content.

**Causal edges**

- Unlink with the last link gone → the kernel clears size, links, and extent entries, sets `dtime`, and frees the blocks → `istat` shows a bare record, and the data bytes remain until reallocated.
- Metadata block logged before apply → an older copy can persist → it persists only until later transactions overwrite the ring.
- Comparing two logged copies of one block is the only way the journal "shows" a deletion.

**Boundary conditions**

- Everything above is observed on kernel `6.18.44-fc-v1252`, ext4 with 1 KiB blocks and `journal_64bit` + checksum v3. Re-test on the evidence's own kernel and verify tool labels against bytes.
- No journal copy, no inode-to-block link. The bytes may still be there, but nothing ties them to the file.
- Every "nothing in the journal" needs a search scope: which journal, how many blocks, scanned by what.
