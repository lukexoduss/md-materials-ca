## Control-Flow Obfuscation and a Toy Custom VM

### Advance Organizer

**Where you are.** Chapter 8 covers targets that resist plain reading. Packers hid the code (ch08.it01). Runtime decoding hid the data (ch08.it02). In this unit the check itself is data: a small interpreter runs a byte string, and that byte string is the program.

**Prerequisites, one line each.**

- **ch08.it02:** a secret built at runtime is read by breaking *after* the code that builds it.
- **ch05.it03:** you slice backward from the failure string to the compare, then to the data feeding it.
- **ch07.it02:** a per-position transform such as `b ^ i` is undone by writing its inverse per index.

**Terms, defined once.**

- **Bytecode:** a byte string of instructions for a made-up processor.
- **Virtual machine (VM):** a native program that reads bytecode and performs each instruction.
- **Opcode:** the byte that says which instruction. **Operand:** the bytes after it that carry its arguments.
- **Handler:** the native code that performs one opcode.
- **vpc:** the VM's own "next instruction" pointer. It is a plain variable inside the native program, not the CPU's `rip`.
- **Control-flow obfuscation:** hiding the logic by making the native control-flow graph (the map of basic blocks and the jumps between them) identical for every program. The real branches live in the bytecode.

**The problem.** In Ghidra's Function Graph a VM looks like a wheel: one hub (the dispatcher) and many short spokes (handlers), whatever the check does. Reading the wheel never reveals the check.

**New ideas (three).**

1. The dispatch loop: fetch the opcode, jump through a table, loop back.
2. Logging the (opcode, operand) trace to recover the program running inside.
3. Reduction: writing that program as a short Python function.

**Artifacts, labelled honestly.**

| Role | Artifact | Provenance |
| --- | --- | --- |
| Real challenge | RCTF 2018 "Simple VM" (retired). CTFtime task 6136, writeup 10138 by Aurel300 / EmpireCTF | The VM facts below come from that public writeup's decompiled switch and instruction listing, which I re-notated. I did **not** run this binary. Its attachment was a Google Drive link, and [Unverified] it still resolves. |
| Teaching build | `tvm.c`, 25 lines, authored for this unit | Not a CTF challenge, no flag. It exists so you can read real machine code of a dispatcher, because the writeup shows only decompiler output. I compiled and ran it. |

**Environment for everything I ran:** Ubuntu 24.04.5 container, gcc 13.3.0, binutils 2.42, Python 3.12.3. On Debian 12 or Kali install `apt-get install -y gcc binutils python3 gdb`. The shapes should match but addresses may differ. [Unverified] on Debian 12. `gdb` was **not** installed in my container, so the one gdb script below is marked as not executed.

**Timebox for the real artifact:** 120 minutes. If after 40 minutes you still have no opcode table, log every dispatch and look for repeating patterns.

> [!question] Entry Prediction  
> Every VM instruction, whatever it does, must pass through one place in the native code. Suppose you set **one** breakpoint there.
>
> 1. Roughly how many breakpoints do you need to watch the *entire* VM program run?
> 2. Which two things do you read at each stop to reconstruct the program?
> 3. Name one thing this tells you that reading all the handlers would not.

> [!check]- Answer & Why
>
> 1. **One.** The dispatcher is a single loop, and the handlers jump back to it. A breakpoint there fires once per VM instruction.
> 2. **The opcode** (which instruction) and **its operand bytes** (its arguments). The vpc is also useful, because it gives you jump targets and instruction lengths.
> 3. **Which program is running.** Handlers describe what each instruction *can* do. They never say which instructions the bytecode actually uses, in what order, or with what arguments. The program is data.

### Concrete-to-Abstract Model

#### Concrete: a dispatcher you can read in machine code

`tvm.c` is an accumulator VM. It has one register `acc` and 8 opcodes. Its bytecode is the 7 bytes `01 05 04 07 03 03 00`.

```bash
# Base: Ubuntu 24.04.5 · gcc 13.3.0 · binutils 2.42   (Debian 12: apt-get install -y gcc binutils)
cat > tvm.c <<'EOF'
#include <stdint.h>
static const uint8_t prog[] = { 0x01,0x05, 0x04,0x07, 0x03,0x03, 0x00 };
int main(void) {
    unsigned pc = 0; uint8_t acc = 0;
    for (;;) {
        switch (prog[pc]) {
        case 0x00: return acc;
        case 0x01: acc = prog[pc+1];  pc += 2; break;   /* LDI  */
        case 0x02: acc = (uint8_t)(acc - prog[pc+1]); pc += 2; break; /* SUBI */
        case 0x03: acc ^= prog[pc+1]; pc += 2; break;   /* XORI */
        case 0x04: acc += prog[pc+1]; pc += 2; break;   /* ADDI */
        case 0x05: acc = (uint8_t)((acc << prog[pc+1]) | (acc >> (8 - prog[pc+1]))); pc += 2; break; /* ROLI */
        case 0x06: acc = (uint8_t)-acc; pc += 1; break; /* NEG  */
        case 0x07: pc += 1; break;                      /* NOP  */
        default:   return 255;
        }
    }
}
EOF
gcc -O0 -no-pie -fcf-protection=none -o tvm tvm.c
./tvm; echo "exit=$?"
objdump -d -M intel --no-show-raw-insn tvm | awk '/<main>:/,/ret/'   # excerpt below
```

Observed: `exit=15`. Excerpt of the disassembly:

```
  401115:	mov    eax,DWORD PTR [rbp-0x4]
  401118:	lea    rdx,[rip+0xee5]        # 402004 <prog>
  40111f:	movzx  eax,BYTE PTR [rax+rdx*1]
  401123:	movzx  eax,al
  401126:	cmp    eax,0x7
  401129:	ja     401236 <main+0x130>
  40112f:	mov    eax,eax
  401131:	lea    rdx,[rax*4+0x0]
  401139:	lea    rax,[rip+0xecc]        # 40200c <prog+0x8>
  401140:	mov    eax,DWORD PTR [rdx+rax*1]
  401143:	cdqe
  401145:	lea    rdx,[rip+0xec0]        # 40200c <prog+0x8>
  40114c:	add    rax,rdx
  40114f:	jmp    rax
```

#### Line-by-line annotation (read this before any decompiler)

| Addr | Instruction | What it does and why |
| --- | --- | --- |
| `401115` | `mov eax,[rbp-0x4]` | `[rbp-0x4]` is a local slot. It holds the **vpc**, so `eax = vpc`. |
| `401118` | `lea rdx,[rip+0xee5]` | `lea` computes an address without loading. `rdx = &prog` (`0x402004`). |
| `40111f` | `movzx eax, byte [rax+rdx]` | **Fetch:** `eax = prog[vpc]`, the opcode. |
| `401126` | `cmp eax,0x7` | Is the opcode above 7? The constant is the **highest valid opcode**. |
| `401129` | `ja 401236` | Unsigned "above" jumps to `default` (the `return 255` path). This is a bounds check. |
| `401131` | `lea rdx,[rax*4]` | `rdx = opcode * 4`. Table entries are 4 bytes each. |
| `401139` | `lea rax,[rip+0xecc]` | `rax = 0x40200c`, the table base. |
| `401140` | `mov eax,[rdx+rax]` | `eax = table[opcode]`, a 32-bit value. |
| `401143` | `cdqe` | Sign-extend it to 64 bits. The entry is a **signed offset**. |
| `40114c` | `add rax,rdx` | `rax = table base + offset` = the handler's address. |
| `40114f` | `jmp rax` | **Dispatch.** An indirect jump, since the target is a register value. |

A handler such as XORI at `401198` ends with `jmp 40123d`. That address holds `jmp 401115`, the loop back to the fetch.

The table is not absolute pointers. `objdump -s` shows 4-byte relative offsets:

```bash
# Same container as above
objdump -s -j .rodata tvm
```

```
 402000 01000200 01050407 03030000 45f1ffff
 402010 4ef1ffff 6df1ffff 8cf1ffff abf1ffff
 402020 c7f1ffff 1bf2ffff 24f2ffff
```

The first four bytes are a system constant. After them come the 7 bytecode bytes, then 1 padding byte. The table starts at `0x40200c`. Its first entry `45 f1 ff ff` is little-endian `0xfffff145`, which is −0xEBB. Add that to `0x40200c` and you get `0x401151`, the handler for opcode 0. A Python decode of the table and the bytecode gave:

```
opcode 0x00 -> handler 0x401151      opcode 0x04 -> handler 0x4011b7
opcode 0x01 -> handler 0x40115a      opcode 0x05 -> handler 0x4011d3
opcode 0x02 -> handler 0x401179      opcode 0x06 -> handler 0x401227
opcode 0x03 -> handler 0x401198      opcode 0x07 -> handler 0x401230
00: LDI 5     02: ADDI 7     04: XORI 3     06: HALT       acc at HALT = 15
```

#### Structural diagram

```mermaid
flowchart TD
  F["fetch: op = code[vpc]"] --> B{"op above MAX?"}
  B -- yes --> D0["default: halt or no-op"]
  B -- no --> T["table[op] gives handler address"]
  T --> J["jmp handler (the one indirect jump)"]
  J --> H1["handler A: update VM registers, advance vpc"]
  J --> H2["handler B: ..."]
  J --> H3["handler C: may overwrite vpc (VM branch)"]
  H1 --> F
  H2 --> F
  H3 --> F
```

#### Invariant

> **The native control flow is the same loop for every VM program. The program's control flow lives in the data: handlers that overwrite the vpc are its `if`s and `goto`s.**

So the places to look are the single indirect jump and the bytecode bytes. The 24 handlers are secondary. Time for this section: about 25 minutes for a novice.

### Worked → Faded Practice + Misconception Repair

#### Worked example: RCTF 2018 "Simple VM"

**Step 1. Recognize it (the decision).**

| Signal in the artifact | Candidate technique | Verdict |
| --- | --- | --- |
| A `while(1)` around `switch(vm_code[pc])` with 24 tiny cases. The pc advances by constants such as 1, 5 and 9. Input arrives via `getchar`. | **Dispatcher logging** | Chosen |
| A blob exists, but it is the *program*, not the answer. | Break after the decode (ch08.it02) | Rejected. It gives you bytes you cannot read without opcode meanings. |
| The bytecode is statically visible in the file image. | Write a full disassembler first | Rejected as a first move. It needs every handler understood up front. It is a good second step once a trace has told you the formats. |
| Native code is plain, with nothing to unpack. | Unpacking | Not indicated by the writeup's plain code at `0x400896`. |

A recognition cue for a stripped copy is a bounds-check constant just before an indirect jump. In `tvm` it was `cmp eax,0x7` for 8 entries. Here the switch spans opcodes `0x00` to `0x18`, so [Inference] you would expect `0x18` or an equivalent subtract.

**Step 2. Build the opcode table from the trace, not from reading.** The writeup's listing gives each instruction's address. Instruction length is simply the next address minus this one, so operand sizes fall out of the gaps. By my count the listing touches 18 of the 24 handlers. These are the ones I need, in my notation. `C` is the accumulator and `G` a second register; the writeup calls them `cond` and `global`. `M[...]` is the byte array that holds both code and data. `imm32` is a 4-byte little-endian operand.

| Op | Len | Effect | Op | Len | Effect |
| --- | --- | --- | --- | --- | --- |
| `01` | 5 | `vpc = imm32` | `10` | 1 | `G = C` |
| `03` | 5 | `C = M[imm32]` | `11` | 5 | `C += imm32` |
| `04` | 5 | `M[imm32] = C` | `12` | 1 | `C = M[G]` |
| `05` | 5 | `G = M[imm32]` | `13` | 1 | `C = M[C]` |
| `06` | 5 | `M[imm32] = G` | `15` | 5 | `G = imm32` |
| `08` | 1 | `C = ~(G & C)` (NAND) | `16` | 1 | `M[G] = C` |
| `0A` | 1 | `C = getchar()` | `17` | 1 | `C = C - G` |
| `0B` | 1 | `putchar(C)` | `18` | 5 | `if C != 0: vpc = imm32` |
| `0E` | 1 | `G += 1` | `0C` | 9 | `if M[a] != 0: M[a] -= 1, vpc = b` |

NAND means AND, then NOT. An opcode with no table entry behaves as a 1-byte no-op. The writeup also warns that byte reads must use the right sign handling (`movsx` vs `movzx`), a classic decompiler error.

**Step 3. Annotate one loop iteration.** `k` is the counter at `M[0x140]`, which starts at `0x20`. `c` is the input byte at index $i$. The input buffer starts at `0x111`, so address `0x111 + i` holds `input[i]`.

| vpc | Op | Effect | State and reason |
| --- | --- | --- | --- |
| `55` | 03 | `C = M[0x140]` | `C = k` |
| `5a` | 10 | `G = C` | `G = k` |
| `5b` | 11 | `C += 0xf1` | `C = 0x20+i+0xf1 = 0x111+i`, a pointer into the input |
| `60` | 13 | `C = M[C]` | `C = c = input[i]` |
| `61` | 04 | `M[0x143] = C` | save `c` |
| `66` | 08 | NAND | $t_1 = \lnot(k \land c)$ |
| `67` | 04 | `M[0x141] = C` | save $t_1$ |
| `6c` | 10 | `G = C` | `G = t1` |
| `6d` | 03 | `C = M[0x140]` | `C = k` |
| `72` | 08 | NAND | $t_2 = \lnot(t_1 \land k)$ |
| `73` | 04 | `M[0x142] = C` | save $t_2$ |
| `78` | 03 | `C = M[0x141]` | **dead load**, overwritten next line |
| `7d` | 03 | `C = M[0x143]` | `C = c` |
| `82` | 08 | NAND | $t_x = \lnot(t_1 \land c)$, with `G` still $t_1$ |
| `83` | 10 | `G = C` | `G = tx` |
| `84` | 03 | `C = M[0x142]` | `C = t2` |
| `89` | 08 | NAND | $r = \lnot(t_x \land t_2)$ |
| `8a` | 04 | `M[0x144] = C` | save `r` |
| `8f` | — | no-op | opcode with no handler |
| `90`–`9b` | 03,11,10,03 | `C = M[0x140]`, `C += 0xf1`, `G = C`, `C = M[0x144]` | `G = 0x111+i`, `C = r` |
| `a0` | 16 | `M[G] = C` | `input[i] = r`, an **in-place overwrite** |
| `a1`–`a7` | 05,0E,06 | `G = M[0x140]`, `G += 1`, `M[0x140] = G` | `k += 1` |
| `ac` | 0C | loop back to `55` | repeats once per flag character |

**Step 4. Reduce it to one identity.** Four NANDs in this arrangement should equal XOR. Instead of trusting algebra, I brute-forced all 65,536 pairs.

```bash
# Base: Ubuntu 24.04.5 · Python 3.12.3   (Debian 12: apt-get install -y python3)
python3 - <<'EOF'
nand=lambda a,b:(~(a&b))&0xff
def chain(c,k):
    t1=nand(k,c); t2=nand(t1,k); tx=nand(t1,c); return nand(tx,t2)
print("NAND chain == c^k for all 65536 (c,k):", all(chain(c,k)==c^k for c in range(256) for k in range(256)))
EOF
```

Observed: `NAND chain == c^k for all 65536 (c,k): True`.

**Step 5. Slice backward from the verdict (ch05.it03 applied inside the VM).** The compare loop runs at `b6` to `d3`. It reads `M[5+i]` (the expected byte) and `M[0x111+i]` (the transformed input), does `C = C - G`, and executes `ce: if C != 0 goto 0x160`. The slice runs verdict, then subtract, then the two loads, then the in-place write at `a0`, then the XOR chain. The transform is therefore **XOR with index-dependent key `0x20 + i`**, the ch07.it02 pattern in disguise.

Here is the reduction. The writeup places the expected bytes 5 bytes into the code image, where the compare loop reads `M[5+i]`.

```python
def check(inp: bytes) -> bool:               # reduction of the whole VM program
    return len(inp) == 32 and all((c ^ (0x20 + i)) == e
                                  for i, (c, e) in enumerate(zip(inp, EXPECTED)))
```

#### Getting the same trace on a binary you hold

```bash
# Base: Debian 12 / Kali, gdb from apt.  [Unverified: NOT executed by me, gdb was not installed in my container.]
# Addresses are for my tvm build; -O0 keeps vpc and acc in [rbp-4] and [rbp-5].
cat > log.gdb <<'EOF'
set pagination off
break *0x401126
commands
  silent
  printf "vpc=%u op=%#04x operand=%#04x acc=%#04x\n", *(unsigned*)($rbp-4), $eax, *(unsigned char*)(0x402005 + *(unsigned*)($rbp-4)), *(unsigned char*)($rbp-5)
  continue
end
run
EOF
gdb -batch -x log.gdb ./tvm
```

I derived what you should see from the decode above, and I did not capture it. There should be four stops: vpc 0, 2, 4, 6 with opcodes `01`, `04`, `03`, `00`, and `acc` going 0, 5, 12, 15. The operand column is meaningless for `HALT`. On a stripped, optimized binary the vpc lives in a register. Find the `movzx` that loads the opcode, break right after it, and log that register.

**Oracle bonus (ch06.it03).** In the listing, a mismatch leaves the compare loop immediately. Each correct leading character therefore adds one more pass of the 10-instruction compare body. A hit count on the dispatcher breakpoint is the instruction-count oracle, now counted in VM instructions.

#### The failed path: "read every handler first"

**Wrong hypothesis.** "I must understand all the handlers before the trace means anything."

**Evidence that kills it.**

- In `tvm`, the program uses 4 distinct opcodes out of 8. Handlers `02`, `05`, `06` and `07` never run for this input.
- In the real listing, 28 VM instructions in one loop body use only 18 distinct opcodes. A table of 18 single-instruction facts says nothing about the check. Only the *order* in the trace reveals that `66` to `89` assemble an XOR.
- A commenter on the CTFtime writeup reported about four hours to solve it, after first guessing six to eight.

The saving here is smaller than in `tvm`, because the handlers are tiny. It grows quickly when handlers are long. For a hard example, the FLARE-On 2019 #11 "vv_max" write-up by washi1337 reports about a day.

#### Misconception repair

**Claim:** "The VM's logic must be understood from the dispatcher's code alone."

**Refutation.** I changed one byte of `tvm` (the `LDI` operand `5` to `9`) and compared the two binaries:

```bash
# Same container as above
python3 -c "
d=bytearray(open('tvm','rb').read()); d[0x2004+1]=0x09; open('tvm2','wb').write(d)"
chmod +x tvm2; ./tvm; echo "tvm exit=$?"; ./tvm2; echo "tvm2 exit=$?"
bash -c 'diff <(objdump -d -M intel tvm | tail -n +3) <(objdump -d -M intel tvm2 | tail -n +3) >/dev/null && echo "disassembly identical: yes"'
cmp -l tvm tvm2 | wc -l
```

Observed: `tvm exit=15`, `tvm2 exit=19`, `disassembly identical: yes`, and `1` differing byte. The code is identical and the behaviour differs, so the code cannot tell you the behaviour. The dispatcher tells you how instructions run. Only the bytecode and its trace tell you what runs.

#### Faded step

> [!question] Faded Step: invert the check  
> The 32 expected bytes, transcribed from the writeup (they sit 5 bytes into the code image), are:
>
> `10 18 43 14 15 47 40 17 10 1d 4b 12 1f 49 48 18 53 54 01 57 51 53 05 56 5a 08 58 5f 0a 0c 58 09`
>
> Complete the inverse in Python. Where do you need to be careful, and what two sanity checks would you run on your result?
>
> 
>
```python
EXPECTED = bytes.fromhex("...")
flag = bytes(e ^ ____ for i, e in enumerate(EXPECTED))
```

> [!check]- Answer & Why  
> **Blank:** `(0x20 + i)`. XOR is its own inverse (`a ^ k ^ k == a`), so the encoder `c ^ (0x20+i)` is inverted by XORing with the same index-dependent key.
>
> **Care points:** the key depends on the position `i`, so a single constant would fail after byte 0. The counter must start at `0x20`, which I took from the writeup's listing.
>
> **Observed** (Python 3.12.3): `len = 32`, all bytes printable ASCII, all characters in `0-9a-f`, and the first four are `09a7`. The writeup shows the flag format `RCTF{...}` around a 32-hex-character body, so the shape matches. These checks confirm the *shape* only. [Unverified] against the binary itself, since I could not run it. The full proof is differential testing: feed your answer to the real binary and check the pass/fail path.

### Exit Check (Production & Transfer)

> [!question] Check 1: causal production  
> (a) Explain why one breakpoint at the dispatcher recovers the whole VM program, and why reading the handlers cannot. (b) In `tvm`, you change the **XORI operand** at file offset `0x2009` from `0x03` to `0x0f`. Predict the exit status and how many bytes of machine code change. Verify by running it.

> [!check]- Answer & Why  
> (a) Every VM instruction passes through the single `jmp rax`, so the breakpoint fires once per instruction and each stop gives opcode, operand and vpc. Handlers define what each opcode *can* do. They hold no bytes of the program.
>
> (b) `5 + 7 = 12`, then `12 ^ 15 = 3`. **Exit status 3**, and **zero** bytes of machine code change, because only the data byte at `0x2009` changes. I ran it and observed `tvm3 exit=3`.

> [!question] Check 2: transfer  
> A new VM binary shows nothing from `strings`. Its bytecode blob looks like random bytes at rest, and a small function XOR-decodes it with a 1-byte key at startup, before the dispatcher loop begins. Where do you place the logging breakpoint, and what would extracting the blob statically have given you?

> [!check]- Answer & Why  
> Break at the **dispatcher**, as before. It runs after the decode, so the opcodes it sees are already plain and you do not need the key. A static dump of the blob gives only the encoded bytes. You would also have to reproduce the decode (ch08.it02). [Inference] If the VM decodes each instruction lazily just before executing it, a whole-blob dump never exists at all, and the dispatcher log still works.

### Retention Anchors

**Core primitives**

- The dispatch loop: fetch `code[vpc]`, bounds check, table lookup, one indirect jump, loop back.
- The log: (vpc, opcode, operand bytes) per dispatch, with instruction length read off the gaps between vpc values.
- Reduction: the trace becomes pseudo-code, then a short Python function.

**Causal edges**

- A single dispatcher makes native control flow identical for every program, so the program lives only in data.
- The bounds-check constant gives the opcode-table size.
- A loop in the trace means one body can be annotated once and applied to all iterations.
- Backward slicing from the compare, applied to the trace, exposes the transform. Here it was an XOR whose key depends on the index.

**Boundary conditions**

- A trace shows only the **executed path**. The fail and success code at `0x160` and `0x176` never appeared in the writeup's listing.
- One input shows one path. Re-trace with a different input if the check could branch.
- Sign handling matters: `movsx` vs `movzx` on byte reads is a common error.
- My dispatcher annotation is from a teaching build, and the Simple VM handler facts come from a writeup, not from a run by me. Confirm both against your own binary and gdb.
