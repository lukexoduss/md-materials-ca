## Chapter 3 Synthesis: Firmware Acquisition & Filesystem Extraction

This chapter is one pipeline: **get the bytes → cut out the right piece → name the filesystem → unpack it**. Each stage can fail, and each failure points back to a specific earlier decision. The practice set below mixes the units on purpose, so you practise choosing the right stage rather than just recalling one.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Vendor restricts channel<br/>deliberately or not"] -->|"sets the cost"| B["Triage cheapest first:<br/>portal, then capture, then flash dump"]
    B -->|"timebox each stage"| C["Firmware blob in hand"]
    B -.->|"both cheap channels exhausted or closed"| H["Physical flash dump"]
    H --> C
    C --> D["Offset table<br/>signatures or boot log"]
    D -->|"length = next_start - start,<br/>one unit, before typing dd"| E["Carve piece with dd"]
    E -->|"verify size first, then label"| F{"Piece is the<br/>expected size and header?"}
    F -->|"smaller than predicted"| G1["Suspect dd block size<br/>skip and count are blocks"]
    G1 --> E
    F -->|"file says data or empty"| G2["xxd the first 16 bytes<br/>at the offset"]
    G2 --> E
    F -->|"yes"| I["Read superblock:<br/>magic, version, codec id"]
    I --> J["Plain binwalk scan, then<br/>binwalk -Me with sasquatch"]
    J -->|"unpack works"| K["Root filesystem on disk"]
    J -->|"fails"| L{"Header problem or<br/>compression problem?"}
    L -->|"cannot find a known header"| M["Nonstandard label:<br/>patch magic as a diagnostic"]
    L -->|"header found, data stream chokes"| N["Check codec id;<br/>lean toward real corruption"]
    M --> J
    L -->|"flat entropy near 8 bits per byte,<br/>or two tools fail at the same offset"| B
```

Read the arrows as causes. The vendor's restrictions drive your acquisition order. The acquisition order determines what blob you carve. The carve's correctness determines whether the superblock is readable. Failures at the bottom loop back up to earlier stages, not sideways into "try another tool".

### Side-by-Side Discrimination Table

**Acquisition channels**

|  | Vendor portal | Update-channel capture | Physical flash dump |
| --- | --- | --- | --- |
| **Cost** | Lowest (~10 min timebox) | Medium (~30–45 min timebox) | Highest (hardware, risk) |
| **Use when** | The vendor published the image | Not published, but the device downloads updates | The vendor never published it **and** the update channel is closed or encrypted beyond cheap capture |
| **Failure mode** | Image is absent or incomplete | Channel is encrypted or closed | Wasted effort if a free path existed |
| **Misconception it tests** | — | — | "Firmware always requires desoldering" is false |

**Reading and diagnosing a piece**

| Confusable pair | A | B | How to tell them apart |
| --- | --- | --- | --- |
| **`dd` units** | Plain `skip=`/`count=` = **blocks** (default 512 B) | With `skip_bytes`/`count_bytes` = **bytes** | Output smaller than predicted → suspect block size first |
| **Boundary evidence** | Next signature = **upper bound** | Exact end of the piece | Measure the bytes between; don't assume the bound is the end |
| **Magic strength** | 4-byte magic (`hsqs`, `45 3d cd 28`) | 2-byte magic (JFFS2 `85 19`) | The 2-byte magic gives about 118 chance hits expected in 7.7 MB (115 and 106 observed), so it is weak alone |
| **Filesystem shape** | SquashFS/CramFS: read-only, compressed in place | JFFS2: writable log of nodes on raw flash | Different magic, different unpack tools |
| **Failure type** | **Header mismatch** (recognition fails) | **Compression mismatch** (data stream fails) | Fails at the superblock gate vs. at the first block |
| **"Nonstandard" vs "corrupted"** | Tool can't find a known header at a believable offset | Header-shaped region found, but reading data after a correct offset fails | "Can't find a SQUASHFS superblock" alone is not evidence of damage |

### Interleaved Practice Set

> [!question] **Problem 1: Which channel, and then what?**  
> A vendor's support site lists only release notes, with no downloadable image. You spend ~10 minutes on it, then ~40 minutes trying to capture the update, which turns out to be encrypted in transit beyond anything cheap. You finally dump the flash and see a SquashFS signature at byte offset 1048576 (`0x100000`) and the next signature at 7340032 (`0x700000`). **(a)** Why is the physical dump justified here? **(b)** What length do you carve? **(c)** Write a `dd` command that does it in bytes.
>
> > [!check]- Answer & Why  
> > **(a)** The vendor never published the image and the update channel is encrypted beyond cheap capture. That is exactly the boundary condition where a physical dump is correct, not wasteful. You triaged in ascending cost order and only then re-scoped to hardware.
> >
> > **(b)** `length = 7340032 − 1048576 = 6291456` bytes (6 MiB). Compute this in one unit **before** typing `dd`.
> >
> > **(c)** One valid form (GNU `dd`): `dd if=dump.bin of=rootfs.sq bs=4096 iflag=skip_bytes,count_bytes skip=1048576 count=6291456`. The byte flags tell `dd` that `skip` and `count` are bytes, not blocks. Then verify the output size first, then check the label.

> [!question] **Problem 2: A mismatched size**  
> You predicted a 6,291,456-byte piece. Your command was `dd if=dump.bin of=rootfs.sq bs=1 iflag=skip_bytes skip=1048576 count=6144`. The output file is 6,144 bytes, and `file` reports `data`. A teammate says "the dump is bad, re-acquire it." What do you say?
>
> > [!check]- Answer & Why  
> > Don't re-acquire. A `dd` result smaller than predicted means **suspect block size first**. Here `count=6144` was given without `count_bytes`, so it counts blocks, and with `bs=1` that is only 6,144 bytes. The fix is to add `count_bytes` and use the byte count 6291456 (or `bs=1M count=6`), then re-verify by size. Only after the size is right does a `file` result of `data` mean anything. If it still says `data`, compare the first 16 bytes with `xxd -s 1048576 -l 16 dump.bin` against the expected magic.

> [!question] **Problem 3: A header you don't recognise**  
> A correctly sized carve shows `73 68 73 71` at the start. `unsquashfs` says it can't find a SQUASHFS superblock. You patch those four bytes to `hsqs`, and now you get a **different** error, about reading the data stream. **(a)** What do the first four bytes tell you? **(b)** Was the patch a success? **(c)** What do you check next?
>
> > [!check]- Answer & Why  
> > **(a)** `73 68 73 71` is ASCII `shsq`, a known SquashFS variant magic. This is "nonstandard", not "corrupted": the tool simply didn't recognise the label. It is also not a reason to re-acquire the dump.
> >
> > **(b)** Only partly. A magic patch fixes **recognition** only. It cannot change which compression algorithm produced the payload. A new error means you passed the header gate and hit a second, independent failure (compression mismatch). Don't declare success because the error changed.
> >
> > **(c)** Read the codec id at superblock offset 20 (1 gzip, 2 lzma, 3 lzo, 4 xz, 5 lz4, 6 zstd) and the version at offset 28. Then use the cheapest-first ladder: a plain `binwalk` scan, then `binwalk -Me` with sasquatch installed, which covers many vendor variants. Vendor GPL source or a custom decompressor is the last resort. If it still fails after a confirmed-correct offset and codec, lean toward real corruption.

> [!question] **Problem 4: Flat entropy from a free download**  
> You grab a firmware file from the vendor portal. It is a large blob, and a `binwalk` scan finds no filesystem signatures worth trusting. Entropy is flat near 8 bits per byte, and a second tool also fails at the same offset. **(a)** Which of these is the right next move, and why? (i) Try a third unpacker. (ii) Desolder the flash chip immediately. (iii) Re-triage. **(b)** Why isn't a lone JFFS2 `85 19` hit near the start evidence of a filesystem?
>
> > [!check]- Answer & Why  
> > **(a)** (iii). Flat entropy near 8 bits per byte, or two tools failing on the same offset, means **re-triage rather than another tool**. Option (i) repeats the failed approach. Option (ii) jumps to the costliest channel, but a physical dump is right only when the vendor never published the image and cheaper channels are closed. Here the vendor did publish something, so the next step is to reconsider what this blob actually is (a packaged or protected download rather than a bare filesystem) and which channel to try next in ascending cost order. Whether a flash dump would help later depends on what you find.
> >
> > **(b)** A 2-byte magic is weak evidence. In 7.7 MB you would expect about 118 chance hits, and 115 and 106 were observed. Treat it as a lead to check with `xxd` and structure, not as proof.

### Novel Transfer Challenge

> [!question] **Unfamiliar scenario: the smart plug**  
> You are assessing a Wi-Fi smart plug you haven't seen before. The vendor has no download page. By minute ~25 of capture you recover a 16 MiB update file from the plug's cloud request. A scan gives you this signature list:
>
| Offset (hex) | What the scan reports |
| --- | --- |
| `0x000000` | kernel-looking header |
| `0x1C0000` | `73 68 73 71` |
| `0x9C0000` | a 2-byte `85 19` hit |
>
> Your goal is a readable root filesystem. **(a)** Which acquisition stage are you on, and should you move to hardware? **(b)** Compute the length to carve for the piece at `0x1C0000`, in bytes. **(c)** What caveat applies to using `0x9C0000` as the end? **(d)** After carving, unpack fails with "can't find a known header". Lay out your next three steps in order.
>
> > [!check]- Answer & Why  
> > **(a)** You are at stage 2, update-channel capture, and it **worked** within its ~30–45 min timebox. A hardware dump is not justified, because physical dump is correct only when the vendor never published the image and the update channel is closed or encrypted beyond cheap capture. Neither is true here.
> >
> > **(b)** `0x1C0000 = 1,835,008` and `0x9C0000 = 10,223,616`, so `length = 10,223,616 − 1,835,008 = 8,388,608` bytes (8 MiB). Compute it in one unit before typing `dd`. Use the byte flags, or you will skip and count in 512-byte blocks.
> >
> > **(c)** The next signature is an **upper bound** on the piece, not proof of its exact end. Also, `85 19` is a 2-byte magic, which is weak evidence on its own and could be a chance hit inside the data. So the piece may extend past `0x9C0000`, or the bound may be spurious. Verify by size first, then by label, and look at the bytes in between rather than trusting the bound or a reported size blindly.
> >
> > **(d)** In order, cheapest first:
> >
> > 1. Check the label: `xxd -s 1835008 -l 16 dump.bin`. `73 68 73 71` is `shsq`, a known variant, so this is "nonstandard", not damage.
> > 2. Run a plain `binwalk` scan, then `binwalk -Me` with sasquatch installed. This covers many vendor variants with zero manual editing.
> > 3. If that fails, patch the magic to `hsqs` as a **diagnostic** only. Then read the codec id at offset 20. If the error changes to a data-stream failure, you have a separate compression mismatch to diagnose, not a success. Vendor GPL source or a custom decompressor is the last resort. Re-acquiring the file is never the first move.
> >
> > **The chapter's rule across all four parts:** each failure is a signal about a specific earlier decision (channel, units, label, codec), so go back to that decision instead of escalating tools or cost.
