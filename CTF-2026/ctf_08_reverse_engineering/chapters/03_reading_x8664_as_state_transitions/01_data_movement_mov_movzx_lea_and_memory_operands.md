## Data Movement: mov, movzx, lea and Memory Operands

### Advance Organizer

**Goal.** Take one line of x86-64 assembly and say, before stepping, which register or memory location changes and what value it receives. This unit covers three instructions: `mov`, `movzx` and `lea`.

**Refresher (ch02.it03).** An instruction is just bytes at an address, `rip` holds the address of the next instruction to run, and a disassembler decodes those bytes into text.

**New vocabulary, pre-trained here.**

- An *operand* is something an instruction works on, written after its name. In `mov rcx,0x3`, the operands are `rcx` and `0x3`.
- An *immediate* is a number written inside the instruction itself, such as `0x3`.
- A *memory operand* is anything in square brackets, such as `[rdi]`. The brackets mean "the bytes at this address".
- `BYTE PTR` means 1 byte and `QWORD PTR` means 8 bytes. They say how many bytes the access covers.

**When this procedure applies.** Use it whenever a disassembly line contains `[ ... ]`, or the name `mov`, `movzx` or `lea`.

**Artifact provenance (read this).** Rule 1 of this manual asks for a retired public challenge. I'm not using one here, for two reasons:

- The pinned candidates, picoCTF 2019 `asm1` and `asm2`, are [Unverified] here. I recall them from memory and did not fetch the binaries.
- They also lean on instructions from later units (frame setup, compares, loops). They return in the unit that introduces those, and the same procedure applies.

So this unit uses a 12-instruction training program whose full source is below. It is not a CTF challenge, but every output shown was observed by running it, and nothing was written from memory.

**Timebox (novice): 60 min.** Setup 10, worked trace 25, faded example 10, exit check 15. **Stop and re-triage if** you misread more than two lines of the trace. Then re-trace with `stepi` and `info registers` after each line and compare against your prediction.

**Setup.** All tools are free (GNU binutils and gdb). No licensed software is needed.

```bash
# Base image: debian:12 (bookworm) -- NOT run for this unit. Observed on Ubuntu 24.04.5,
# gdb 15.1-1ubuntu1~24.04.1, GNU as/ld 2.42. [Inference] Debian 12 (gdb 13.x, binutils 2.40
# [Unverified]) prints these lines identically.
docker run --rm -it --cap-add=SYS_PTRACE -v "$PWD/ch03:/w" -w /w debian:12 bash
apt-get update && apt-get install -y gdb binutils file
echo 'set disassembly-flavor intel' >> ~/.gdbinit     # Intel operand order from now on
```

```bash
cat > movlea.s <<'EOF'
        .intel_syntax noprefix
        .globl _start
        .text
_start:
        lea     rdi, [rip+table]
        mov     rcx, 3
        mov     rax, QWORD PTR [rdi]
        movzx   rbx, BYTE PTR [rdi+rcx]
        lea     rdx, [rdi+rcx*4+2]
        mov     rsi, QWORD PTR [rdi+rcx*4+2]
        nop
        .data
table:  .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88
        .byte 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00
        .byte 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
EOF
as movlea.s -o movlea.o && ld movlea.o -o movlea && file movlea
```

Observed output of `file`:

```
movlea: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped
```

That is the ch01 triage result. There is no libc, so `ltrace` and `strings` would tell you nothing here. The trace is the only way to learn what this program does.

> [!question] Entry Prediction  
> Suppose `rdi` = `0x402000` and `rcx` = 3. The bytes starting at address `0x40200e` are `ff 00 01 02 03 04 05 06`. Two instructions use the *same* bracket:
>
> 
>
```
lea rdx,[rdi+rcx*4+0x2]
mov rsi,QWORD PTR [rdi+rcx*4+0x2]
```
>
> After both run, do `rdx` and `rsi` hold the same value? Write your guess for each before opening the answer.
>
> > [!check]- Answer & Why  
> > They differ. `rdx` = `0x40200e`, which is an address. `rsi` = `0x06050403020100ff`, which is the 8 bytes found at that address, read little-endian. Both instructions compute `0x402000 + 3*4 + 2 = 0x40200e`. Only `mov` then goes and fetches the bytes. `lea` keeps the computed number. If you guessed "same", you have the most common wrong model of `lea`, and the worked example corrects it.

### Conceptual Why + Worked Example

Three rules cover everything in this unit.

1. **Intel order: destination first.** In `mov rcx,0x3` the destination `rcx` is on the left and the source `0x3` is on the right. Run `set disassembly-flavor intel` in gdb so every listing follows this order.
2. **A bracket is address arithmetic.** $$address = base + index \times scale + disp$$ The base and index are registers, the scale is 1, 2, 4 or 8, and the displacement (`disp`) is a constant. Compute this number first, every time. It is only a number until an opcode decides what to do with it.
3. **The opcode decides whether memory is touched.**
   - `mov reg, [..]` is a load: it reads the bytes at the address into the register.
   - `mov [..], reg` is a store: it writes the register's bytes to the address.
   - `movzx` is a load that reads fewer bytes than the register holds and fills the rest of the register with zeros.
   - `lea` stops at the number. The name means "load effective address".

```mermaid
flowchart LR
  A["[rdi + rcx*4 + 0x2]<br/>base + index*scale + disp"] --> B["address = 0x402000 + 3*4 + 2<br/>= 0x40200e (just a number)"]
  B --> C{"which opcode?"}
  C -->|"lea"| D["dest := 0x40200e<br/>memory NOT touched"]
  C -->|"mov or movzx, bracket on right"| E["read bytes at 0x40200e<br/>dest := those bytes"]
  C -->|"mov, bracket on left"| F["write source bytes<br/>to 0x40200e"]
```

**Decision log.** The trigger is a bracket in the listing. I rejected two alternatives:

- Reading the static listing alone fails, because `rcx` = 3 only exists at run time.
- Looking at decompiler output would hide the difference between lines 5 and 6, which is the point of this unit. A decompiler (a later tool) comes after the trace, never instead of it.

**Step 1: see the code and the data (observed).**

```
(gdb) break _start
(gdb) run
(gdb) x/6i $rip
=> 0x401000 <_start>:     lea    rdi,[rip+0xff9]        # 0x402000
   0x401007 <_start+7>:   mov    rcx,0x3
   0x40100e <_start+14>:  mov    rax,QWORD PTR [rdi]
   0x401011 <_start+17>:  movzx  rbx,BYTE PTR [rdi+rcx*1]
   0x401016 <_start+22>:  lea    rdx,[rdi+rcx*4+0x2]
   0x40101b <_start+27>:  mov    rsi,QWORD PTR [rdi+rcx*4+0x2]
(gdb) x/24xb 0x402000
0x402000:  0x11  0x22  0x33  0x44  0x55  0x66  0x77  0x88
0x402008:  0x99  0xaa  0xbb  0xcc  0xdd  0xee  0xff  0x00
0x402010:  0x01  0x02  0x03  0x04  0x05  0x06  0x07  0x08
```

All six registers (`rax rbx rcx rdx rsi rdi`) start at 0.

**Step 2: annotate and predict each line, then `stepi` and check `info registers`.** Every value below was observed in gdb.

| Line | Instruction | Annotation (rationale) | Register after |
| --- | --- | --- | --- |
| 1 | `lea rdi,[rip+0xff9]` | `rip` is the address of the *next* instruction, `0x401007`. The bracket is base + disp, so `0x401007 + 0xff9 = 0x402000`. `lea` stores that number and reads nothing. | `rdi = 0x402000` |
| 2 | `mov rcx,0x3` | The source is an immediate, so `rcx := 3`. | `rcx = 0x3` |
| 3 | `mov rax,QWORD PTR [rdi]` | Address = `rdi` = `0x402000`. Load 8 bytes, `11 22 33 44 55 66 77 88`. Little-endian puts the lowest-address byte in the lowest position. | `rax = 0x8877665544332211` |
| 4 | `movzx rbx,BYTE PTR [rdi+rcx*1]` | Address = `0x402000 + 3 = 0x402003`. Load 1 byte, `0x44`. The other 7 bytes of `rbx` become zero. | `rbx = 0x44` |
| 5 | `lea rdx,[rdi+rcx*4+0x2]` | Address = `0x402000 + 12 + 2 = 0x40200e`. `lea` keeps the number. | `rdx = 0x40200e` |
| 6 | `mov rsi,QWORD PTR [rdi+rcx*4+0x2]` | Same address, `0x40200e`. This time load 8 bytes: `ff 00 01 02 03 04 05 06`, read little-endian. | `rsi = 0x6050403020100ff` |

gdb drops the leading zero, so `0x6050403020100ff` is `0x06050403020100ff`. Confirm with the same address:

```
(gdb) x/8xb $rdx
0x40200e:  0xff  0x00  0x01  0x02  0x03  0x04  0x05  0x06
(gdb) x/gx $rdx
0x40200e:  0x06050403020100ff
```

**Spiral back to ch02.it03: why the CPU can tell lines 5 and 6 apart.** Here are the raw bytes of the three bracket instructions (observed `x/5xb`):

```
0x401011: 48 0f b6 1c 0f     movzx rbx,BYTE PTR [rdi+rcx*1]
0x401016: 48 8d 54 8f 02     lea   rdx,[rdi+rcx*4+0x2]
0x40101b: 48 8b 74 8f 02     mov   rsi,QWORD PTR [rdi+rcx*4+0x2]
```

Lines 5 and 6 end in the same bytes, `8f 02`. That pair encodes base `rdi`, index `rcx`, scale 4 and displacement 2 (decoded from the Intel instruction encoding). The only differences are the opcode byte (`8d` for `lea`, `8b` for `mov`) and the destination register field (`54` names `rdx`, `74` names `rsi`). The bracket is identical, and the opcode decides whether memory is read.

### Faded Example

A new program stores to memory. The six lines below were observed. Initially every byte from `0x402000` to `0x40201f` is `0x5a`.

```
0x401000 lea    rdi,[rip+0xff9]               # 0x402000
0x401007 mov    rcx,0x2
0x40100e mov    rax,0xffffffffffffffff
0x401015 mov    QWORD PTR [rdi+rcx*8],rax
0x401019 lea    rsi,[rdi+rcx*8+0x1]
0x40101e movzx  rdx,BYTE PTR [rsi]
```

Lines 1 to 3 are done for you:

- Line 1: `rdi := 0x402000`.
- Line 2: `rcx := 2`.
- Line 3: `rax :=`  all 64 bits set (`-1` in two's complement).

> [!question]  
> Fill in lines 4 to 6.
>
> 1. Line 4: which register changes, if any? What happens in memory, and at which address?
> 2. Line 5: what does `rsi` hold?
> 3. Line 6: what does `rdx` hold? Is it `0x5a` or something else?
>
> > [!check]- Answer & Why
> >
> > 1. **Line 4:** no register changes. The bracket is on the *left*, so it is the destination and the instruction is a store. The address is `0x402000 + 2*8 = 0x402010`. All 8 bytes `0x402010` to `0x402017` change from `5a` to `ff`. Observed `x/8xb 0x402010` afterwards: eight `0xff`.
> > 2. **Line 5:** `rsi = 0x402011` (`0x402000 + 16 + 1`). It is only an address, and `lea` reads nothing.
> > 3. **Line 6:** `rdx = 0xff`. Line 4 already overwrote `0x402011`, so the byte there is `ff`, not `5a`. Instruction order matters: a load after a store sees the stored data.

### Boundary Conditions & Failure Modes

**Failed path 1: "`lea` reads memory like `mov` does."** The evidence that kills it is a wild address. This program (observed) builds an address that points nowhere, then uses it twice:

```
0x401000 lea rdi,[rip+0xff9]          # 0x402000
0x401007 lea rdx,[rdi+0x10000000]
0x40100e mov rsi,QWORD PTR [rdx]
```

After the second line, `rdx = 0x10402000`, and nothing went wrong. The third line then gave `Program received signal SIGSEGV, Segmentation fault.` with `rip` still at `0x40100e`. `lea` never touches memory, so it cannot fault on a bad address. `mov` with a bracket can fault. If `lea` read memory, line 2 would have crashed.

**Failed path 2: reading AT&T output with Intel operand order.** gdb's default flavor is AT&T. This is the same program, listed before `set disassembly-flavor intel` (observed):

```
0x401016 <_start+22>:  lea    0x2(%rdi,%rcx,4),%rdx
0x40101b <_start+27>:  mov    0x2(%rdi,%rcx,4),%rsi
```

AT&T puts the destination *last*, and it writes registers with `%` and immediates with `$`. Read the second line with Intel habits and it looks like a store: "write `rsi` into memory at `0x40200e`". The prediction is that `rsi` stays 0 and memory at `0x40200e` becomes zeros. The observation is `rsi = 0x6050403020100ff`, and memory still reads `ff 00 01 02 03 04 05 06`. The mismatch tells you the operand order was backwards. Fix it with `set disassembly-flavor intel`, then re-read.

**Other boundaries.**

- The size word sets the byte count: `BYTE PTR` is 1 byte and `QWORD PTR` is 8. If a line shows a size or register name you have not met, label it "unknown" instead of guessing. Step it and diff `info registers` before and after to learn its effect.
- Decoding can also be wrong at misaligned addresses (ch02.it03). Trust a trace over a static listing if they disagree.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem.** Use the `table` bytes from the worked example (`0x402000` onwards). Here are six observed lines:
>
> 
>
```
0x401000 lea    rdi,[rip+0xff9]               # 0x402000
0x401007 mov    rcx,0x5
0x40100e lea    rax,[rdi+rcx*2]
0x401012 movzx  rbx,BYTE PTR [rax+0x1]
0x401017 mov    rdx,QWORD PTR [rax-0x2]
0x40101b lea    rsi,[rax+rcx*8-0x2]
```
>
> Predict `rax`, `rbx`, `rdx` and `rsi` after line 6, and say which lines read memory. Annotate each line first, as in the worked example.
>
> > [!check]- Answer & Why  
> > Observed after `stepi 6`: `rax = 0x40200a`, `rbx = 0xcc`, `rdx = 0xffeeddccbbaa99`, `rsi = 0x402030`.
> >
> > - **Line 3:** `lea`, so `rax := 0x402000 + 5*2 = 0x40200a`. No read.
> > - **Line 4:** load 1 byte at `0x40200b`, which is `0xcc`. Reads memory.
> > - **Line 5:** load 8 bytes at `0x402008`: `99 aa bb cc dd ee ff 00`. Little-endian gives `0x00ffeeddccbbaa99`, and gdb prints it without the leading zeros. Reads memory.
> > - **Line 6:** `lea`, so `rsi := 0x40200a + 40 - 2 = 0x402030`. No read. This address is past the end of the 24-byte table, and that is fine because `lea` never looks.
> >
> > Only lines 4 and 5 touch memory. If you misread more than two lines, re-trace with `stepi` and `info registers`, as the stop condition says.

> [!question]  
> **Transfer.** You find an unfamiliar disassembly in a challenge:
>
> 
>
```
lea rdx,[rdi+0x10000000]
mov rsi,QWORD PTR [rdx]
```
>
> where `rdi` = `0x402000`. Which line can crash, and what does `rdx` hold after the first line?
>
> > [!check]- Answer & Why  
> > The second line can crash, because it is a load from `rdx`. After the first line, `rdx = 0x10402000`, just a number. In the observed run, gdb reported `SIGSEGV` at the `mov`, not at the `lea`. For any line with a bracket, ask first whether the opcode is `lea` (no access, no fault) or a load or store (access, possible fault).

### Retention Anchors

**Decision triggers**

- See a `[`: compute `base + index*scale + disp` as a plain number first.
- Look at the opcode: `lea` means keep the number. `mov` or `movzx` with the bracket on the right is a load. `mov` with the bracket on the left is a store.
- Before reading any listing, check the flavor. Intel puts the destination first, and AT&T reverses it.

**Invariants**

- `lea` never reads memory and never faults on its address.
- A load of N bytes is little-endian: the lowest-address byte goes in the lowest position.
- `movzx` loads fewer bytes than the register holds and zero-fills the rest.

**Error traps**

- Treating `lea` as a load. Kill it with the wild-address run: `lea` survives, `mov` gets `SIGSEGV`.
- Misreading AT&T operand order. Kill it by predicting, stepping, and comparing, as in the observed `rsi` mismatch.
- Forgetting that a load after a store sees the new data (the faded example's `0xff`, not `0x5a`).

Next: ch03.it02 covers arithmetic, bitwise instructions and the flags they set.
