## Decompiler as Hypothesis Generator: Where It Lies

### Advance Organizer

**Where you are.** Chapter 5, unit 4. In `ch05.it03` you worked *backwards* from the failure string to the deciding branch. In `ch03.it03` you learned that a loop is a compare, a conditional jump, and a backward jump. Both skills produce an **annotated trace**: a line-by-line record of what registers and memory hold as the code runs.

**The problem this unit solves.** Ghidra's Decompile window turns assembly into C-like text called *pseudo-C*. It is fast, and it is sometimes wrong in ways that look right. If you start from the pseudo-C, you inherit its mistakes. If you start from the trace, you can *check* the pseudo-C and keep the speed.

**Rule for this unit:** the trace is evidence, and the pseudo-C is a hypothesis.

**Artifact provenance.** This unit uses `chk`, a 64-bit PIE ELF whose source is in the answer key at the end of the worked example. I built it for this unit and it is not a retired competition challenge. I found no redistributable retired challenge that shows these exact failures at a size this unit can afford. All tool output below was observed on **Ubuntu 24.04.5** with gcc 13.3.0, GNU gdb 15.1 and Ghidra 11.4.3 on OpenJDK 21.

**Timebox (novice): 60 min.** Trace 15, read pseudo-C 15, diff and fix 15, verify 15.  
**Stop and re-triage if:** the pseudo-C and the trace disagree and you cannot say why within **20 min**. Trust the trace and go back to the disassembly.

> [!question] Entry Prediction  
> The trace (below) shows `al = 0xee` for the first input byte `'K'` (0x4B). Ghidra's pseudo-C computes `(byte ^ 0xffffffa5) + i` for that byte. Predict: does that expression equal `0xee`? If not, what in the code makes the comparison still work?
>
> > [!check]- Answer & Why  
> > It does not equal `0xee`. It equals `0xffffffee`, because 0x4B ^ 0xFFFFFFA5 = 0xFFFFFFEE and i is 0. The machine code then keeps only the low byte (`movzx ecx, al` and a one-byte `cmp`). So the 32-bit value is a faithful picture of the register, but the *check* sees 8 bits. A decompiler can be literally correct and still mislead you about what matters.

### Concrete-to-Abstract Model

**Concrete: build the trace first, with no decompiler open.**

Environment for this and later blocks: `docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "$PWD":/w -w /w debian:bookworm bash`. Inside the container, install tools with `apt-get update && apt-get install -y gcc gdb binutils python3`. Without that `docker run` flag, gdb may refuse to disable ASLR. [Unverified] I did not run this in `debian:bookworm`; Debian 12's gcc 12.2 and gdb 13.1 may place instructions at different offsets. Re-read your own disassembly rather than trusting my offsets.

```bash
# Observed on: Ubuntu 24.04.5, gcc 13.3.0, binutils (objdump) from the same image
gcc -O2 -o chk chk.c
./chk 'K3yh0le!'; echo "rc=$?"
./chk 'K3yh0le?'; echo "rc=$?"
objdump -s -j .rodata chk | tail -2
```

Observed:

```text
ok 151
rc=0
(no stdout)
rc=1
 2010 ee97ded0 99cec68b
```

The `ok 151` line and the exit status `0` are your verdict channel. The 8 bytes at `.rodata+0x10` are the table the code compares against.

**The annotated trace.** `main` starts at offset `0x10a0`. gdb disables ASLR, so a PIE loads at `0x555555554000` and offsets add to that. Here is the setup and loop, read line by line:

| Offset | Instruction (Intel) | What it does |
| --- | --- | --- |
| 10ef | `mov rax,[rbx]` | `rbx` holds `argv[1]` (saved at 10c2). Loads its first 8 bytes. |
| 10f2 / 10f4 | `xor edx,edx` / `xor edi,edi` | `rdx = 0` is the loop index; `edi = 0` is a running total. |
| 10f6 | `mov r8,rsp` | `r8` is the address of a local buffer on the stack. |
| 10f9 | `lea rsi,[rip+0xf10]` | `rsi` is the *address* of the table at `.rodata+0x10`. `lea` computes an address and reads no memory. |
| 1100 | `mov [rsp],rax` | Stores those 8 bytes into the buffer. |
| 1104 / 1108 | `movzx eax,[rbx+8]` / `mov [rsp+8],al` | Copies a 9th byte (the NUL). Together with 1100 this is a 9-byte copy done inline, with no `call`. |

Now the loop body:

| Offset | Instruction | Effect (loop head 1110, back-edge 112c) |
| --- | --- | --- |
| 1110 | `movzx eax,[r8+rdx]` | `eax = buf[i]`, **zero-extended** (padded with 0 bits, so no sign). |
| 1115 | `xor eax,0xffffffa5` | Raw bytes `83 f0 a5`: the 1-byte immediate `a5` is **sign-extended** (high bit copied left) to `ffffffa5`. |
| 1118 | `add eax,edx` | Adds the index `i`. |
| 111a | `movzx ecx,al` | Keeps only the low byte: call it `t`. |
| 111d | `add edi,ecx` | `total += t`. |
| 111f | `cmp [rsi+rdx],al` | One-byte compare of table byte against `t`. Sets ZF. |
| 1122 | `jne 10d4` | Mismatch jumps to `mov eax,1` (failure). |
| 1124–112c | `add rdx,1`, `cmp rdx,8`, `jne 1110` | Back-edge until `i == 8`. |

**Observed values** from gdb, with breakpoints at the `jne` (`main+0x82`) and at the `call tens` (`main+0x8e`):

```text
# Observed on: Ubuntu 24.04.5, GNU gdb 15.1
(gdb) set disassembly-flavor intel
(gdb) break main
(gdb) run K3yh0le!
(gdb) break *main+0x82
(gdb) continue
(gdb) p/x $rdx        -> 0x0
(gdb) p/x $al         -> 0xee
(gdb) x/1xb $rsi+$rdx -> 0x555555556010 <enc>:   0xee
(gdb) p/x $edi        -> 0xee
(gdb) info registers eflags -> eflags 0x246 [ PF ZF IF ]
(gdb) continue   # i=1: $al 0x97, enc[1] 0x97, $edi 0x185
(gdb) continue   # i=2: $al 0xde, enc[2] 0xde, $edi 0x263
(gdb) x/8xb $rsp -> 0x4b 0x33 0x79 0x68 0x30 0x6c 0x65 0x21
(gdb) x/s $rsp   -> "K3yh0le!"
```

At the `call tens` breakpoint, `p $edi` printed `1515`. ZF is set at `i=0`, so `jne` is not taken. For `i=1` and `i=2` the next breakpoint was still reached, which shows the same thing.

**Structural picture.**

```mermaid
flowchart TD
    A[Annotated trace: registers and bytes observed] --> B[Open decompiler: pseudo-C = hypothesis]
    B --> C{Diff: each pseudo-C expression vs a traced value}
    C -->|agrees| D[Keep it]
    C -->|disagrees| E[Name the error class: width, sign, split variable, size]
    E --> F[Retype or rewrite the pseudo-C]
    D --> G[Re-run known input and compare to trace]
    F --> G
    G -->|matches| H[Hypothesis confirmed]
    G -->|no match after 20 min| I[Trust the trace and re-triage]
```

**Invariant:** the pseudo-C describes what the decompiler *guessed about types*. The trace describes what the CPU *did with bytes*. When they differ, the trace wins.

### Worked → Faded Practice + Misconception Repair

**Step 1: only now read Ghidra's pseudo-C.** Run it in the GUI (Decompile window on `main`) or headless. For the headless route, `analyzeHeadless` ships in Ghidra's `support/` directory. The script below is ten lines.

```java
// Dump.java — Ghidra 11.4.3, needs a JDK (OpenJDK 21 in my run; Debian 12 offers openjdk-17-jdk) [Unverified on bookworm]
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
public class Dump extends GhidraScript {
  public void run() throws Exception {
    DecompInterface di = new DecompInterface(); di.openProgram(currentProgram);
    for (Function f : currentProgram.getFunctionManager().getFunctions(true))
      if (f.getName().equals("main") || f.getName().equals("tens"))
        println(di.decompileFunction(f, 60, monitor).getDecompiledFunction().getC());
  }
}
```

```bash
# Observed on: Ubuntu 24.04.5, Ghidra 11.4.3
analyzeHeadless ./proj p1 -import chk -scriptPath ./scripts -postScript Dump.java -deleteProject
```

Observed pseudo-C (declarations and the loop; the `tens` function is below):

```c
undefined8 main(int param_1,long param_2)
{
  char *__s;  uint uVar1;  undefined4 uVar2;  size_t sVar3;  undefined8 uVar4;
  long lVar5;  int iVar6;  long in_FS_OFFSET;
  undefined8 local_28;  char local_20;  long local_10;

  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  ...
      lVar5 = 0;  iVar6 = 0;
      local_28 = *(undefined8 *)__s;
      local_20 = __s[8];
      do {
        uVar1 = (*(byte *)((long)&local_28 + lVar5) ^ 0xffffffa5) + (int)lVar5;
        iVar6 = iVar6 + (uVar1 & 0xff);
        if ((&enc)[lVar5] != (char)uVar1) goto LAB_001010d4;
        lVar5 = lVar5 + 1;
      } while (lVar5 != 8);
      uVar2 = tens(iVar6);
  ...
  __stack_chk_fail();
```

```c
ulong tens(uint param_1)
{
  return (ulong)param_1 / 10;
}
```

**Step 2: diff each expression against the trace.** Three places where the loop diverges:

| # | Pseudo-C says | Trace says | Error class | Fix |
| --- | --- | --- | --- | --- |
| D1 | `uVar1 = (… ^ 0xffffffa5) + i`, a `uint` | Only the low byte `al` is used (1111a `movzx ecx,al`; 111f one-byte `cmp`). The `0xffffffa5` is the 1-byte immediate sign-extended. | Lost width and sign | `t = (uint8_t)((c ^ 0xA5) + i)` |
| D2 | `local_28` (8 bytes) plus `local_20` (1 byte), indexed as `(long)&local_28 + lVar5` | `x/s $rsp` shows one string; offsets 1100 and 1108 are an inlined 9-byte copy | Split variable | One buffer `uint8_t buf[…]` at `rsp` |
| D3 | `int iVar6`; table `(&enc)[…]` compared to `(char)uVar1` | Table bytes are `ee 97 de d0 …` (high bit set); `edi` is only ever added to with zero-extended bytes | Wrong type, lost sign | `uint32_t sum`; `const uint8_t enc[8]` |

Two more mismatches are worth noticing but are not loop errors. `main` is `undefined8` though the code only writes `eax`. `tens` returns `ulong` while the caller stores the result in an `undefined4`. Sizes in the signature are guesses too.

**Noise, not logic.** In the disassembly, `mov rax,fs:0x28 … sub rdx,fs:0x28 / jne → __stack_chk_fail` is a **stack canary**. It is a guard value that the compiler plants before the return address and re-checks before `ret`. In pseudo-C it appears as `in_FS_OFFSET`, `local_10` and `__stack_chk_fail()`, and it never touches the password check. Likewise, `imul rax,rdx` with `0xcccccccd` followed by `shr rax,0x23` is a **magic-number division**: the compiler replaces a slow divide by multiplying by a rounded reciprocal. Here 0xCCCCCCCD = ⌈2³⁵/10⌉, so `x * 0xcccccccd >> 35` is `x / 10`. Ghidra 11.4.3 folded it back into `/ 10`. Do not count on that, so learn to recognise the pair of constants.

Other idioms you will meet are not in `chk`, so I give only their shapes. A **jump table** is an indirect `jmp [table + reg*8]` after a bounds check, used by `switch`. An **inlined string operation** is what you just saw at 1100–1108: a short copy done as one or two moves instead of a `memcpy` call.

> [!question] Faded Practice (type the accumulator)  
> Offsets 111a–111d: `movzx ecx,al`, then `add edi,ecx`. After the loop, `edi` goes to `tens`, whose pseudo-C takes a `uint`. Decide `iVar6`'s correct type and name the one instruction that proves it is not signed.
>
> > [!check]- Answer & Why  
> > `uint32_t` (unsigned int). `movzx ecx,al` zero-extends, so every addend is 0–255 and never negative. The accumulator can never go below 0, and `tens` receives it as unsigned. Max total is 8 × 255 = 2040, so here the `int` type causes no wrong result, but it is still wrong. Retyping it in Ghidra costs 10 seconds and removes a trap for later units.

> [!question] Faded Practice (size the buffer)  
> The pseudo-C has `local_28` (8 bytes) followed by `local_20` (1 byte). From the binary alone, what can you assert about the buffer's size?
>
> > [!check]- Answer & Why  
> > At least 9 bytes, starting at `rsp`: the two stores at 1100 and 1108 write `[rsp]` through `[rsp+8]`. The canary sits at `[rsp+0x18]`, so it cannot be larger than 24. The binary does not tell you whether the source declared 9, 16, or 24. [Inference] A decompiler infers sizes from the accesses it sees, so two adjacent stores give two variables. This is why a split variable appears: it is a guess about *access*, not about *declaration*.

**Failed path: the wrong hypothesis.** Hypothesis: *"Ghidra's types are right, so the check is `table[i] == (byte ^ 0xffffffa5) + i` on signed ints with a signed char table."* Test it as a model against the binary, using a known input:

```python
# Observed on: Ubuntu 24.04.5, Python 3.12.3
import struct
enc_u = bytes.fromhex('ee97ded099cec68b')
enc_s = struct.unpack('8b', enc_u)            # (-18, -105, -34, -48, -103, -50, -58, -117)
def check_wrong(inp):
    return all(enc_s[i] == (c ^ 0xffffffa5) + i for i, c in enumerate(inp))
print(check_wrong(b'K3yh0le!'))
```

Observed output: `False`. The binary prints `ok 151` and exits `0` for the same input. **Evidence that kills it:** the model rejects an input the binary accepts. The cause is the high bit: bytes above 127 become negative if the table is read as signed, and `0xffffffee` never equals `-18` or `0xee`. This is the misconception *"decompiler output is ground truth"*, and the sub-case *"an int-typed variable that is really an unsigned char"*.

**Step 3: confirm the corrected pseudo-C.** Forward model only (you do not need to invert anything yet):

```python
# Observed on: Ubuntu 24.04.5, Python 3.12.3
def model(inp):
    s = 0
    for i, c in enumerate(inp):
        t = ((c ^ 0xa5) + i) & 0xff
        s += t
        if enc_u[i] != t: return False, None
    return True, s // 10
print(model(b'K3yh0le!'), model(b'K3yh0le?'))
```

Observed: `(True, 151) (False, None)`. It matches `ok 151`/`rc 0` and the empty-output/`rc 1` run. The traced `al` values (0xee, 0x97, 0xde) and total (1515) are reproduced by the same function. Hypothesis confirmed.

> [!note]- Answer key: `chk.c` (read only after your own trace)
>
> 
>
```c
#include <stdio.h>
#include <string.h>
static const unsigned char enc[8] = {0xEE,0x97,0xDE,0xD0,0x99,0xCE,0xC6,0x8B};
__attribute__((noinline)) static unsigned tens(unsigned x) { return x / 10; }
int main(int argc, char **argv) {
    char buf[16];
    if (argc < 2) return 2;
    size_t n = strlen(argv[1]);
    if (n != 8) return 1;
    memcpy(buf, argv[1], 9);
    unsigned int sum = 0;
    for (int i = 0; i < 8; i++) {
        unsigned char c = (unsigned char)buf[i];
        unsigned char t = (unsigned char)((c ^ 0xA5) + i);
        sum += t;
        if (t != enc[i]) return 1;
    }
    printf("ok %u\n", tens(sum));
    return 0;
}
```
>
> The source says `buf[16]`; the binary alone only proves ≥ 9 bytes were used.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In your own words, explain why `0xffffffa5` appears in both the disassembly and the pseudo-C even though the programmer wrote a one-byte constant, and why that did not change the check's result.
>
> > [!check]- Answer & Why  
> > x86 has a short encoding of `xor eax, imm` with a 1-byte immediate (`83 f0 a5`). The CPU sign-extends it to 32 bits, so 0xA5 (high bit set) becomes 0xFFFFFFA5. The decompiler prints the 32-bit value it sees. The result did not change because later instructions keep only the low byte (`movzx ecx,al`, `cmp …,al`), and the low byte of `x ^ 0xFFFFFFA5` equals the low byte of `x ^ 0xA5`. The upper 24 bits are discarded before any decision.

> [!question] Transfer: recognise an idiom  
> In another binary you see `mov edx,0xaaaaaaab`, `imul rax,rdx`, `shr rax,0x21` applied to a 32-bit unsigned value. What operation is this, and how do you check your answer without running anything?
>
> > [!check]- Answer & Why  
> > Division by **3**. Check: 2³³ = 8589934592, divided by 3 = 2863311530.67, rounded up = 2863311531 = 0xAAAAAAAB, and the shift is 33 = 0x21. The method is the same one you used on `tens`: constant ≈ 2^shift / divisor, rounded up. This is an exercise computed by hand, not output from a tool. After you recognise it you can treat the three instructions as one `/ 3` and stop looking for logic in them.

> [!question] Transfer: stop condition  
> You have spent 22 minutes and the pseudo-C says a loop runs 9 times while your trace shows 8 iterations. What do you do?
>
> > [!check]- Answer & Why  
> > Trust the trace and re-triage: re-read the loop bounds in the disassembly (`cmp rdx,8` / `jne` at 1128–112c in `chk`) and your breakpoint count, then retype or rewrite the pseudo-C to match. The 20-minute rule exists because chasing the decompiler's reasoning is the expensive path and the trace is the cheap, checkable one.

### Retention Anchors

- **Primitives:** annotated trace (observed values), pseudo-C (hypothesis), zero- vs sign-extension, one-byte compare after `movzx`, canary lines, magic-number division (`imul` by a rounded reciprocal, then `shr`).
- **Causal edges:** an inlined copy becomes two stores, which become two variables. A one-byte immediate sign-extended to 32 bits becomes a `0xffffffa5` in the output. A byte above 127 read as signed becomes a negative number that never matches. A model that rejects an accepted input is the signal to stop trusting the types.
- **Boundaries:** the trace proves behaviour for the inputs you ran, not for all inputs. The binary does not tell you declared sizes or source types, only accesses. Ghidra's idiom folding (`/ 10`) is version-dependent and not guaranteed.
- **Procedure:** trace first, read pseudo-C second, diff three expressions, retype, re-run a known input, and re-triage at 20 minutes of unexplained disagreement.
- **Spiral links:** `ch03.it02` (sign and zero extension, flags), `ch03.it03` (back-edge and exit condition), `ch05.it03` (backward slice from the failure string).
