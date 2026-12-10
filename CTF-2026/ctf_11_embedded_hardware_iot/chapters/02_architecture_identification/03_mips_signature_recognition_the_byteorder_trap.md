## MIPS Signature Recognition + the Byte-Order Trap

### Advance Organizer

**Goal:** Given an ELF binary lifted from a router, decide in about 10 minutes whether it is `mips` (big-endian) or `mipsel` (little-endian). Then choose the matching `objdump`/QEMU flags, and predict what garbage looks like if you pick wrong.

**Refreshers (one sentence each):**

- *Endianness (ch00.it03):* a multi-byte number is stored most-significant byte first (big-endian) or least-significant byte first (little-endian), and the bytes on disk differ even when the value is the same.
- *ARM signature (ch02.it02):* ARM stores the return address in the Link Register (LR) via `BL` and returns with `BX LR`; MIPS has a close cousin of this idea, which is the first new concept below.

**New terms, pre-trained:**

- **Register:** a named storage slot inside the CPU. MIPS writes them with a dollar sign, so `$sp` is the **stack pointer**.
- **`$ra` (return address register):** `jal` ("jump and link") saves the address to come back to in `$ra`, and `jr $ra` jumps back. Unlike x86 `call`, nothing is pushed on the stack automatically. A function that calls others must save `$ra` to the stack itself with `sw` ("store word") and reload it with `lw`.
- **`mips` vs `mipsel`:** MIPS is an instruction set that chip vendors can wire either way round. `mips` means big-endian and `mipsel` means little-endian ("el" = little). `file` calls these **MSB** (most-significant byte first) and **LSB**.
- *Name only:* MIPS runs the one instruction after a jump before the jump takes effect (the "delay slot"). You will see it in the listing below, and you do not need it to pick the flag.

**Applies when:** you already hold an ELF file (extracting one from a firmware image is a later unit) and `file` says MIPS. **Does not apply** to headerless blobs.

**Timebox (novice):** 10 minutes, plus about 10 for the one-time tool install.  
**Stop and re-triage if:** `file` does not say ELF, or you flipped the flag once and the first function still looks like noise.

**Lab setup.** Kali needs `qemu-user-static`, `binutils-mips-linux-gnu`, `binutils-mipsel-linux-gnu` and `gdb-multiarch`.

- I could not install them (no network in my sandbox), so that install is **[Unverified here]**. Record your own `apt policy` output.
- The commands I did run were on Ubuntu 24.04 (Debian family), with `file` 5.45, GNU binutils 2.42 (`readelf`/`objdump`, x86 build only) and Python 3.12.3. The outputs below are copied from those runs.
- **No hardware is needed anywhere in this unit.** The free path is the stdlib-only Python decoder below.

> [!question] Entry Prediction  
> Two routers' binaries both come back from `file` as "ELF 32-bit … MIPS". A teammate copies a command from a write-up, `objdump -d -m mips -EB`, and runs it on both. Predict what happens for the binary whose real byte order is the *other* one. Does the tool complain?

> [!check]- Answer & Why  
> It does not complain. `-EB` tells objdump to assume big-endian when disassembling, and for the little-endian file that is the wrong assumption. [Inference from the `--help` text, since I could not run a MIPS-capable objdump.] Every 4-byte word is still a legal MIPS word, so you get a confident listing of nonsense. A different mistake fails loudly: my x86 `objdump` printed `architecture: UNKNOWN!` on a MIPS header and refused (observed below). Quiet nonsense is the dangerous symptom, which is why you confirm with a second signal.

### Conceptual Why + Worked Example

**Why the steps work.** A MIPS instruction is always exactly 4 bytes, written as one 32-bit number. The *value* of that number is fixed by the instruction set. The *order of its bytes on disk* is a build choice made by the chip vendor. Tools must be told that order, or must read it from the file header. For an ELF file, byte 5 of the header (`EI_DATA`) records it. `file` turns that byte into the words MSB or LSB, and `readelf -h` turns it into "big endian" or "little endian".

I built two 52-byte header-only fixtures. They are **synthetic, not real firmware**. This shows exactly which bytes carry the decision.

```bash
# Debian-family, Python 3.12.3, file 5.45, binutils 2.42 (observed)
cat > mkhdr.py <<'EOF'
import struct
def hdr(big):
    e = '>' if big else '<'
    ident = b'\x7fELF' + bytes([1, 2 if big else 1, 1, 0]) + b'\0'*8
    return ident + struct.pack(e+'HHIIIIIHHHHHH', 2, 8, 1, 0x400630, 0, 0,
                               0x50001005, 52, 0, 0, 40, 0, 0)
open('fix_be.elf','wb').write(hdr(True)); open('fix_le.elf','wb').write(hdr(False))
EOF
python3 mkhdr.py
for f in fix_be.elf fix_le.elf; do file $f; xxd -l 20 $f; readelf -h $f | grep -E "Data|Machine"; done
```

```text
fix_be.elf: ELF 32-bit MSB executable, MIPS, MIPS32 version 1 (SYSV)
00000000: 7f45 4c46 0102 0100 0000 0000 0000 0000  .ELF............
00000010: 0002 0008                                ....
  Data:                              2's complement, big endian
  Machine:                           MIPS R3000
fix_le.elf: ELF 32-bit LSB executable, MIPS, MIPS32 version 1 (SYSV)
00000000: 7f45 4c46 0101 0100 0000 0000 0000 0000  .ELF............
00000010: 0200 0800                                ....
  Data:                              2's complement, little endian
  Machine:                           MIPS R3000
```

Read it off the bytes. Offset 5 is `02` (big) or `01` (little). The 2-byte machine number at offset `0x12` is `00 08` or `08 00`, so even the header's own fields flip. `Machine: MIPS R3000` appears for *both*. That is just the label readelf uses for every 32-bit MIPS file, not a CPU model.

#### Worked example: two real, publicly archived router binaries

|  | Damn Vulnerable Router Firmware (DVRF) v0.3, `stack_bof_01` | Netgear DGN2200 (v4 image), `httpd` |
| --- | --- | --- |
| Source | Praetorian's DVRF, written by b1ack0wl for a Linksys E1550. | A public firmware-fuzzing write-up on the Netgear N300 (DGN2200v4) image. |
| `file` says | LSB, MIPS32 version 1, dynamically linked, uClibc loader, not stripped. | MSB, MIPS32 version 1, dynamically linked, uClibc loader, stripped. |
| Emulated with | `qemu-mipsel-static` | `qemu-mips-static` [Firmware Exploitation with JEB: Part 1 +5](https://pnfsoftware.com/blog/?p=675) |

Microsoft's separate analysis of the DGN2200v1 reached the same conclusion, calling its HTTP server a 32-bit big-endian MIPS ELF built against uClibc. [microsoft](https://www.microsoft.com/en-us/security/blog/?p=93975)

**Step 1, read the artifact that triggers the decision.** Find "MIPS" (instruction set) and MSB/LSB (byte order). DVRF says LSB and DGN2200 says MSB.  
*Rationale:* these are the only two fields that change the command line. "32-bit", "dynamically linked" and "uClibc" matter later, for making the binary run.

**Step 2, map to the name.** LSB → `mipsel`, MSB → `mips`.  
*Rejected alternative:* trusting a filename or a blog title. Neither is evidence about *this* file.

**Step 3, pick tools.**

| Byte order | objdump binary | QEMU user-mode | Debian arch name |
| --- | --- | --- | --- |
| MSB / big | `mips-linux-gnu-objdump` | `qemu-mips-static` | `mips` |
| LSB / little | `mipsel-linux-gnu-objdump` | `qemu-mipsel-static` | `mipsel` |

In Ghidra, pick the matching 32-bit MIPS big- or little-endian language entry. For raw, header-less input (`-b binary`) you must also pass `-EB` or `-EL` yourself.

**Step 4, confirm with a second signal.** Check that the first function looks like a MIPS function: `addiu $sp,$sp,-N`, then `sw $ra,…($sp)`, and at the end `lw $ra`, `jr $ra`. These five instruction words appear in public listings (a binutils mailing-list post and UW CS350 course slides). I decoded them with my own mini-decoder, so no MIPS toolchain is needed: [sourceware](https://www.sourceware.org/ml/binutils/2003-03/msg00417.html)[uwaterloo](https://student.cs.uwaterloo.ca/~cs350/F07/notes/kernel)

```bash
# python3 dis.py — stdlib-only decoder I wrote; it knows ~12 opcodes and prints .word for the rest
```

```text
bytes on disk, BE image : 27 bd ff e0 af bf 00 1c
bytes on disk, LE image : e0 ff bd 27 1c 00 bf af
-- BE image read as mips   (BE reader)
  00:  27bdffe0   addiu $sp,$sp,-32
  04:  afbf001c   sw    $ra,28($sp)
  08:  8fbf001c   lw    $ra,28($sp)
  0c:  03e00008   jr    $ra
  10:  27bd0020   addiu $sp,$sp,32
-- BE image read as mipsel (LE reader)
  00:  e0ffbd27   sc    $ra,-17113($a3)
  04:  1c00bfaf   .word 0x1c00bfaf  (opcode 0x07, not in mini-table)
  0c:  0800e003   .word 0x0800e003  (opcode 0x02, not in mini-table)
```

(The full run also shows the LE image decoding correctly as `mipsel` and as garbage as `mips`.)

**Why the garbage looks like this.** The top 6 bits of a word are the opcode. Correctly read, `0x27` begins `001001` = 9 = `addiu`. Byte-swapped, the first byte is `0xE0` = `111000` = 56 = `sc` (store-conditional), and the registers land in the wrong fields. My decoder prints `.word` for opcodes it lacks. A real disassembler will fill in *some* instruction for every word, so expect plausible-looking nonsense. [Inference]

> **Failed path, kept on purpose.**  
> *Wrong hypothesis:* "DGN2200 was MIPS and I know its recipe, so DVRF takes the same `-EB`/`qemu-mips` recipe."  
> *Evidence that kills it:* the two `file` lines differ in MSB/LSB, and the decoder run above shows a wrong-order read gives `sc` where `addiu $sp,$sp,-32` should be.  
> *Misconception corrected:* "All MIPS routers share one endianness, so a hardcoded machine type is safe." Both are MIPS32, they use opposite byte orders, and vendors choose per product.

```mermaid
flowchart TD
  A["ELF in hand"] --> B{"file says MIPS?"}
  B -- no --> X["Other family, see ARM unit"]
  B -- yes --> C{"MSB or LSB?"}
  C -- MSB --> D["mips: mips-linux-gnu-objdump, qemu-mips-static"]
  C -- LSB --> E["mipsel: mipsel-linux-gnu-objdump, qemu-mipsel-static"]
  D --> F{"First function: addiu sp, sw ra, jr ra?"}
  E --> F
  F -- yes --> G["Flag confirmed, continue analysis"]
  F -- no --> H["Flip flag once, then re-triage"]
```

### Faded Example

Another public binary: a D-Link DIR-3040 `imgdecrypt`, which the write-up's author identifies as a MIPSel binary and emulates with `qemu-mipsel-static`. Its `file` fields are: ELF 32-bit **LSB**, MIPS32 rel2, dynamically linked, uClibc loader, stripped. [github](https://gist.github.com/m-1-k-3/e5c0a105c775efc798b4fa40f0c6767c)

1. **Read:** byte order = LSB; instruction set = MIPS32 rel2 *(done for you)*.
2. **Name:** ______
3. **Tools:** objdump binary ______; QEMU binary ______
4. **Predict:** if you used the other objdump flag, the first function's prologue would show ______ instead of `addiu $sp,$sp,-N`.

> [!question]  
> Fill in steps 2, 3 and 4 before opening the answer.

> [!check]- Answer & Why  
> 2. `mipsel`, because LSB means least-significant byte first.  
> 3. `mipsel-linux-gnu-objdump` and `qemu-mipsel-static`, matching the Step 3 table.  
> 4. A byte-swapped word. The `addiu` word `27bdffxx` would read as `xxffbd27`, so you would see an unrelated opcode such as `sc`, not the stack-pointer adjustment. The test is the missing `addiu $sp` and `sw $ra` pair, not any error message.

### Boundary Conditions & Failure Modes

- **No ELF header (headerless blob).** There is no `EI_DATA` byte, so this unit's method does not apply. Handling that case is the next unit (ch02.it04).
- **Tool labels can disagree.** One DVRF write-up shows `checksec` reporting `mips64-64-little` for this 32-bit binary, while `file` and `readelf` said 32-bit. The same write-up shows readelf's "Machine: MIPS R3000" for it. Trust the header fields (`file`, `readelf -h`) over guessed labels. [csdn](https://blog.csdn.net/Ga4ra/article/details/123996878)
- **Right byte order, still will not run.** `file` also records the instruction-set level (MIPS-I, MIPS32, MIPS32 rel2) and the loader (`ld-uClibc.so.0`). A Go bug report notes many MIPS routers lack a floating-point unit, and a little-endian Go binary died with "Illegal instruction" on one. That is not an endianness problem, so flipping the flag would not fix it. [golang](https://golang.org/issue/18880)
- **Native tools fail loudly.** My x86 `objdump` reported `elf32-big` / `architecture: UNKNOWN!` and refused to disassemble: wrong toolchain, not wrong byte order.
- **Wrong QEMU binary.** I expect the loader to refuse to start it, but I did not run this and do not know the exact message. **[Unverified]**

### Exit Check (Unassisted Problem & Transfer)

**Problem.** A public CVE-2018-8941 repository from SECFORCE lists `tcapi` as ELF 32-bit MSB, MIPS32 rel2, dynamically linked, uClibc loader, stripped. State the name, the objdump binary, the QEMU binary, one confirming signal, and your stop condition. [github](https://github.com/SECFORCE/CVE-2018-8941)

> [!question]  
> Answer before expanding.

> [!check]- Answer & Why  
> MSB → `mips`; `mips-linux-gnu-objdump`; `qemu-mips-static` (the write-up emulates it this way). Confirming signal: the first function shows `addiu $sp,$sp,-N` then `sw $ra,…($sp)`, ending in `jr $ra`. Stop condition: after one flip you still see no `jr $ra`, or you reach the 10-minute timebox. Re-triage; you may be looking at data rather than code, or at a binary that needs a different fix such as a missing loader.

**Transfer.** The Go bug report above has a MIPS32 *little-endian* static binary dying with "Illegal instruction" on a router. Should you suspect a byte-order mistake?

> [!question]  
> Decide, then check.

> [!check]- Answer & Why  
> Not first. The header says LSB, and the reported cause class is hardware (no FPU), so the byte-order flag is not the lever. "Illegal instruction" is ambiguous on its own. If it appeared, the program had been loaded and started, whereas a cross-endian binary would more likely be rejected at load time. [Inference, untested here.] Check the header and the instruction-set level before touching `-EB`/`-EL`.

### Retention Anchors

**Decision triggers**

- `file` says MIPS → read **MSB or LSB next**, before choosing any tool.
- MSB → `mips`; LSB → `mipsel`.
- Listing looks wrong → check the first function for `addiu $sp` / `sw $ra` / `jr $ra`, and flip the flag at most once.

**Invariants**

- ISA and endianness are separate facts. Same MIPS32 level, opposite byte orders (DVRF vs DGN2200).
- The same 32-bit word has different bytes on disk in each order (`27 bd ff e0` vs `e0 ff bd 27`).
- `Machine: MIPS R3000` is just the readelf label for 32-bit MIPS.

**Error traps**

- Reusing a write-up's `-EB` or `qemu-mips` because the device was "also MIPS".
- Expecting an error from a wrong byte order; it yields plausible nonsense.
- Blaming byte order when the real cause is the loader, floating-point support or instruction-set level.
- Trusting guessed labels over header fields.
