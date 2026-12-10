## Chapter 2 Synthesis: Architecture Identification

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Unknown file or blob"] --> B{"Readable header?"}
    B -->|Yes| C["Read the label: ISA, width, byte order"]
    B -->|No| D["Map the image: signatures + entropy"]

    D --> E{"Container magic found?"}
    E -->|Yes| F["Unpack, then identify what is inside"]
    F --> B
    E -->|No| G{"Code-like region found?"}
    G -->|Yes| H["Form an architecture hypothesis"]
    G -->|"No: silent everywhere, flat entropy"| I["Stop guessing; re-triage, consider encryption"]

    C --> H
    H --> J{"Which fingerprints appear?"}
    J -->|"push with lr, pop to pc, bl, bx lr"| K["ARM family"]
    J -->|"addiu sp, sw ra, jr ra"| L["MIPS"]
    J -->|"Plausible nonsense or none"| M["Check region, mode, byte order, ISA"]
    M --> H

    K --> N["Check ARM vs Thumb mode"]
    L --> O["Check MSB vs LSB"]
    N --> P["Configure disassembler, emulator, compiler separately"]
    O --> P
```

### Side-by-Side Discrimination Table

| Confusable pair | Treat it as A when… | Treat it as B when… | Failure if confused |
| --- | --- | --- | --- |
| **A:** Header label **B:** Content evidence | A header exists and parses | No header, or the decode contradicts the label | Trusting a silent guess as fact |
| **A:** Right architecture **B:** Merely decodable | Prologues, calls and returns form coherent functions | Bytes decode, but control flow makes no sense | "No errors" gets mistaken for proof |
| **A:** Wrong ARM/Thumb mode **B:** Wrong architecture | Header or other evidence says ARM, and flipping mode fixes the listing | Neither mode produces coherent functions in a confirmed code region | Abandoning ARM too early |
| **A:** `bl` **B:** `b` | A call: `lr` receives the return address | A plain jump, possibly a tail call at a function's end | Wrong function boundaries and call graph |
| **A:** `bx lr` **B:** `pop {…, pc}` | Return address is still in `lr`, typical of leaf functions | Return address was saved on the stack and is popped into `pc` | Believing a function never returns |
| **A:** ISA **B:** Byte order | Asking which instruction set the words belong to | Asking how each word's bytes are arranged | `mips` used where `mipsel` is needed |
| **A:** Compressed **B:** Possibly encrypted | A container header or magic resolves inside or at the edge of the high-entropy span | Signatures are silent across the whole image **and** boundary opcode scans are empty | Calling every plateau "encrypted" |
| **A:** Entropy **B:** Signature or opcode evidence | You need to know *where* to look | You need to know *what* is there | Reading a verdict off a graph |

### Interleaved Practice Set

> [!question] Problem 1: The silent tool  
> Your disassembler cannot autodetect a raw blob. A hex dump of one region repeatedly shows these byte groups, the first near the start of apparent functions and the last two near their ends:
>
> 
>
```
e0 ff bd 27    1c 00 bf af
...
1c 00 bf 8f    08 00 e0 03
```
>
> Why did autodetection fail, what is your hypothesis, and how would you test it?

> [!check]- Answer & Why
>
> - **Why it failed:** there is no header, so there is no label to read.
> - **Hypothesis:** **little-endian MIPS** (`mipsel`).
> - **Reasoning:** reversing each group gives `27bdffe0` (`addiu $sp, $sp, -32`), `afbf001c` (`sw $ra, 28($sp)`), `8fbf001c` (`lw $ra, 28($sp)`) and `03e00008` (`jr $ra`).
> - **Test:** disassemble as 32-bit little-endian MIPS and confirm that these form coherent functions: allocate stack, save `$ra`, restore it, return.
> - **Trap:** decoded big-endian, `e0 ff bd 27` becomes an `sc` (store conditional) instruction. It is valid-looking nonsense, not an error.

> [!question] Problem 2: The strange listing  
> `file` reports a 32-bit LSB ARM executable. Your listing is full of `lt`, `vs` and `cc` suffixes and `UNDEFINED` lines. A teammate says, "The header lies. Try MIPS."
>
> After you change one setting, a function reads:
>
> 
>
```
push   {r4, lr}
mov    r4, r0
bl     0x10450
add    r0, r0, r4
pop.w  {r4, lr}
b.w    0x104c8
```
>
> What did you change? Is this a leaf function, and how does it return?

> [!check]- Answer & Why
>
> - **Change:** the decoding mode, from ARM to **Thumb**. Check mode before doubting the architecture.
> - **Not a leaf:** it makes a call with `bl`, which overwrites `lr`, so the original `lr` had to be saved.
> - **Return:** it ends in a likely **tail call**. It restores the caller's return address into `lr`, then jumps with `b.w`. The target function can return directly to the original caller.
> - **Trap:** the missing `bx lr` or `pop {…, pc}` does not mean the listing is broken.

> [!question] Problem 3: The plateau  
> An image begins with a uImage header whose architecture field says MIPS. At offset `0x40`, the bytes `5d 00 00 80 00` begin a long high-entropy span. A SquashFS superblock appears after it. An opcode scan *inside* the span finds nothing, so your teammate declares the firmware encrypted.
>
> What is wrong with that conclusion? What do you still not know about the architecture?

> [!check]- Answer & Why
>
> - **The scan was in the wrong place:** compressed and encrypted data both look like noise to an opcode scan.
> - **The evidence points to compression:** `5d …` is consistent with an LZMA header at the start of the span, and the rest of the image resolves normally. Confirm by decompressing it.
> - **Still unknown:** **byte order**. The uImage "MIPS" label does not separate `mips` from `mipsel`.
> - **Next step:** unpack, then inspect an extracted ELF for MSB or LSB. Also check the decompressed kernel for coherent function idioms.

> [!question] Problem 4: Right order, still failing  
> `file` says an extracted program is 32-bit **LSB** MIPS. A write-up for another "MIPS" router used `qemu-mips`. You use `qemu-mipsel` instead, the disassembly looks coherent, but execution stops with an illegal-instruction error. Should you switch back to `qemu-mips`?

> [!check]- Answer & Why
>
> - **No.** The header and the coherent disassembly both support little-endian.
> - **Investigate instead:** instruction-set level, floating-point support and the selected emulated CPU. Check loader and library setup too.
> - **Why:** disassembler, emulator and compiler are configured separately. A correct disassembler setting does not guarantee that the emulator's CPU model supports every instruction.
> - **Trap:** another device being "also MIPS" says nothing certain about its byte order or CPU features.

### Novel Transfer Challenge

> [!question] The unlabeled sensor update  
> You receive `sensor_update.bin` from a small battery-powered sensor. It has no recognized header, no filesystem and no high-entropy plateau.
>
> **Start of file**, read as 32-bit little-endian words:
>
> 
>
```
0x20005000  0x080001c1  0x080001d9  0x080001db
```
>
> **Trial decodes of a region further in:**
>
| Setting | Result |
| --- | --- |
| x86 | Almost no errors; no coherent functions |
| MIPS, either order | No stack or return idioms |
| ARM mode | Many odd condition suffixes and `UNDEFINED` lines |
| Thumb mode | Repeated `push {r7, lr}` … `bl` … `pop {r7, pc}`, plus short functions ending in `bx lr` |
>
> **Extra clue:** on ARM, a code pointer with its lowest bit set refers to Thumb code.
>
> 1. What is your architecture hypothesis, and which evidence supports it?
> 2. Why might the start of the file decode badly even with the correct setting?
> 3. Why is "x86 had almost no errors" weak evidence?
> 4. Do you need the physical sensor to continue?

> [!check]- Answer & Why
>
> 1. **Little-endian ARM, Thumb code.** Thumb decoding produces coherent calls and returns. The odd-valued words after the first one are consistent with Thumb code pointers, and they make sense when read little-endian.
> 2. **The start looks like a table of addresses, not instructions.** It resembles the vector table of an ARM Cortex-M microcontroller: an initial stack address followed by handler addresses. A correct dictionary still fails on non-code.
> 3. **x86 is densely encoded.** Almost any bytes decode, so a low error count does not show that the program makes sense.
> 4. **No, not for static analysis.** Continue by disassembling the file. Finding the correct load address is a further task; the `0x08000000` range is a clue, not proof. Emulation may be possible if you can model the chip. A Linux user-mode emulator is not suited to a bare-metal image. Hardware testing is an optional route.
>
> **Transferable method:** separate data from code, test hypotheses by coherent structure, then record ISA, mode and byte order as separate facts.
