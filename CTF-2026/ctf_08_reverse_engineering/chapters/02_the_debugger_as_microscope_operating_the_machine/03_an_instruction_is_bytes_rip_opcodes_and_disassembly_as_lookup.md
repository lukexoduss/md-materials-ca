## An Instruction Is Bytes: rip, Opcodes and Disassembly as Lookup

### Advance Organizer

**Where this fits.** In ch02.it01 you learned to stop a program (`break`, `run`, `stepi`) and in ch02.it02 you learned to read memory with the `x/` lenses. This unit joins the two. The register **rip** (the "instruction pointer", a 64-bit number) holds the address of the next instruction the CPU will execute. The code at that address is only bytes, the same kind of bytes `x/8xb` printed for data. The chapter's goal is to reconstruct what an unseen binary does, and that depends on turning those bytes into instructions correctly.

**The problem it solves.** The file stores bytes and nothing else. It does not store where one instruction ends and the next begins. Whoever reads the file (the CPU, `objdump`, gdb, later a decompiler) has to recover those boundaries by decoding from a known starting point. If you start at the wrong byte, you get a plausible-looking wrong answer.

**What this unit deliberately does not do.** The instructions here (`endbr64`, `pause`, `hlt`) were chosen because they take no operands. You will treat each mnemonic as a label for a byte pattern. What the labels *do* is ch03's job. Today you only measure **length** and **position**. There is no decompiler in this unit. A decompiler starts from the boundaries you will learn to verify, so it cannot be the knowledge itself.

> [!info] Environment, timebox, stop condition
>
> - **Image:** `debian:bookworm` (Debian 12). Packages: `binutils` (objdump 2.40 per the unit spec), `gdb` (13.1 per the unit spec), `xxd`, `file`. No compiler is needed, because `as` and `ld` ship in `binutils`.
> - **Provenance of the outputs below:** every `objdump`, `xxd`, `readelf`, `file` and `nm` output in this unit was captured by actually running the commands (binutils **2.42**, Ubuntu 24.04). The authoring sandbox had no gdb and no Debian 12 image. [Inference] binutils 2.40 prints these three mnemonics identically. If yours differs, trust yours. Every gdb value below is labelled **prediction key**, because I derive it from the objdump addresses instead of pasting a transcript I did not observe.
> - **Timebox (novice):** 45 min. Setup 10, build and read objdump 10, gdb stepping 10, misaligned decode 5, faded exercises 10.
> - **Stop and re-triage if:** after three instructions you still cannot predict each length, stop guessing. Use `objdump -d` as the answer key, then retry on a *new* function (`probe2` below). If gdb cannot attach (ptrace blocked), spend at most 10 minutes on it, then finish the objdump-only half and report the gdb half as blocked.

```bash
# On the host (any Linux/macOS/WSL shell with Docker):
mkdir -p ~/ch02it03 && cd ~/ch02it03
docker run --rm -it -v "$PWD":/work -w /work debian:bookworm bash
# Inside the container:
apt-get update && apt-get install -y binutils gdb xxd file
objdump --version | head -1     # expect 2.40 on bookworm
gdb --version | head -1         # expect 13.1 on bookworm
# If gdb later complains it cannot ptrace, re-launch the container with:
#   docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "$PWD":/work -w /work debian:bookworm bash
# A warning about "disabling address space randomization" is harmless here: the binary is not PIE.
```

> [!question] Entry Prediction  
> You will build a 7-byte program whose code is `f3 0f 1e fa f3 90 f4`. It contains exactly three instructions. Stopped before the first instruction, `rip` is `0x401000`. You run one `stepi`. **Predict the new value of `rip`:** `0x401001`, `0x401002`, `0x401004`, or something else? Write your guess and your reason before reading on.

> [!check]- Answer & Why  
> It is `0x401004`. The first instruction is four bytes long (`f3 0f 1e fa`), and `rip` moves by the *length of the instruction just executed*. If you guessed `0x401001`, you applied the stride of the byte lens (`x/8xb`, which steps one byte at a time) to `rip`. `rip` is a byte address, but an instruction can span several bytes. The sections below show why, and how to check it.

### Intuition to Formalism (Concreteness Fading)

**Stage 1: Concrete (do it).** You cannot cite a retired challenge binary here without inventing its disassembly, so the worked example uses a 7-byte binary you build yourself. The retired picoGym challenge arrives later as your transfer task.

```bash
# Image: debian:bookworm, package: binutils (as, ld), xxd, file, readelf
cat > probe.s <<'EOF'
        .globl  _start
        .text
_start:
        endbr64
        pause
        hlt
EOF
as probe.s -o probe.o && ld -static -o probe probe.o
file probe
```

Observed:

```
probe: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped
```

This is a non-PIE static ELF. Addresses are fixed, so you can ignore the load base from ch02.it02 today. Next, locate the code and look at it *as bytes only*:

```bash
readelf -S probe | grep -A1 '\.text'
xxd -s 0x1000 -l 7 probe
```

Observed:

```
  [ 1] .text             PROGBITS         0000000000401000  00001000
       0000000000000007  0000000000000000  AX       0     0     1
00001000: f30f 1efa f390 f4                        .......
```

`.text` is 7 bytes long. It sits at file offset `0x1000` and is loaded at address `0x401000` (established: `readelf -S`). The `xxd` line is the same seven bytes as in the entry prediction. Nothing in it marks an instruction boundary.

Now ask the decoder:

```bash
objdump -d probe
```

Observed (header lines trimmed):

```
0000000000401000 <_start>:
  401000:	f3 0f 1e fa          	endbr64
  401004:	f3 90                	pause
  401006:	f4                   	hlt
```

**Stage 2: Representational (the trace, line by line).** This is the annotated trace the decompiler would otherwise hide.

| Address | Bytes | Length | Mnemonic (label only) | `rip` after it runs |
| --- | --- | --- | --- | --- |
| `0x401000` | `f3 0f 1e fa` | 4 | `endbr64` | `0x401000 + 4 = 0x401004` |
| `0x401004` | `f3 90` | 2 | `pause` | `0x401004 + 2 = 0x401006` |
| `0x401006` | `f4` | 1 | `hlt` | (never executed in this unit) |

Read the table as causal lines. Line 1: the decoder reads `f3`, then `0f 1e fa`, and concludes that these four bytes form one instruction, so the next one starts at `0x401004`. Line 2: the decoder reads `f3` again, then `90`, and concludes that two bytes form one instruction, so the next one starts at `0x401006`. Line 3: `f4` is a single byte.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 222" role="img" font-family="monospace" font-size="12" style="max-width:100%;height:auto">  
<title>(svg_diagram) Seven code bytes, the instruction boundaries recovered by decoding from 0x401000, rip positions, and a misaligned decode starting at 0x401002</title>  
<g fill="currentColor" text-anchor="middle">  
<text x="80" y="14" fill="`#2563eb`">rip = 0x401000</text>  
<text x="400" y="14" fill="`#2563eb`">rip = 0x401004 (+4)</text>  
<text x="560" y="14" fill="`#2563eb`">rip = 0x401006 (+2)</text>  
<text x="80" y="56">401000</text><text x="160" y="56">401001</text><text x="240" y="56">401002</text><text x="320" y="56">401003</text><text x="400" y="56">401004</text><text x="480" y="56">401005</text><text x="560" y="56">401006</text>  
<text x="80" y="84">f3</text><text x="160" y="84">0f</text><text x="240" y="84">1e</text><text x="320" y="84">fa</text><text x="400" y="84">f3</text><text x="480" y="84">90</text><text x="560" y="84">f4</text>  
<text x="200" y="132">endbr64 (4 bytes)</text><text x="440" y="132">pause (2 bytes)</text><text x="560" y="132">hlt (1)</text>  
<text x="120" y="174" font-size="11" opacity="0.7">bytes before the start are never read</text>  
<text x="240" y="196" fill="`#dc2626`">(bad)</text><text x="320" y="196" fill="`#dc2626`">cli</text>  
<text x="330" y="216" font-size="11" opacity="0.8">same bytes, decoder started at 0x401002: wrong boundaries until it re-synchronises at 0x401004</text>  
</g>  
<g fill="none" stroke="currentColor" stroke-width="1.5">  
<rect x="40" y="62" width="80" height="34" /><rect x="120" y="62" width="80" height="34" /><rect x="200" y="62" width="80" height="34" /><rect x="280" y="62" width="80" height="34" /><rect x="360" y="62" width="80" height="34" /><rect x="440" y="62" width="80" height="34" /><rect x="520" y="62" width="80" height="34" />  
<path d="M44 106 v8 H356 v-8" /><path d="M364 106 v8 H516 v-8" /><path d="M524 106 v8 H596 v-8" />  
</g>  
<g fill="none" stroke="`#2563eb`" stroke-width="1.5"><path d="M80 18 v18 m-4 -5 l4 5 l4 -5" /><path d="M400 18 v18 m-4 -5 l4 5 l4 -5" /><path d="M560 18 v18 m-4 -5 l4 5 l4 -5" /></g>  
<g fill="none" stroke="`#dc2626`" stroke-width="1.5"><path d="M204 150 v8 H276 v-8" transform="translate(0 0)" /><path d="M284 150 v8 H356 v-8" /></g>  
</svg>

**Stage 3: Abstract (the invariant).**

$$
\texttt{rip}_{\text{next}} = \texttt{rip} + \text{len}\big(\text{instruction decoded at } \texttt{rip}\big)
$$

The length is not stored anywhere. It is *computed by decoding from `rip` forward*. A decoder is therefore a **lookup**: the first byte or bytes select a row in a table, and the row says how many more bytes belong to this instruction. On x86-64 an instruction is 1 to 15 bytes long.

> [!question]  
> Fill in the next step yourself. In the table above, suppose the program were *extended* by one more instruction, a one-byte `hlt` placed right after the existing `hlt` at `0x401006`. At what address would it start, and why not `0x401007` "by default"?

> [!check]- Answer & Why  
> It would start at `0x401007`, the address right after the byte at `0x401006`. That is the same rule: `0x401006 + len(hlt) = 0x401006 + 1`. It is not "by default". It lands there because `hlt` happens to be 1 byte. The same arithmetic gave `+4` and `+2` for the first two instructions. The only reason `+1` ever shows up is a 1-byte instruction.

**Stage 4: The gdb view (prediction key, not a pasted transcript).**

```bash
# Image: debian:bookworm, package: gdb 13.1
gdb -q ./probe
```

```
(gdb) starti            # stop at the first instruction, before anything runs
(gdb) x/7xb $rip        # lens 1: seven raw bytes
(gdb) x/3i  $rip        # lens 2: three decoded instructions
(gdb) stepi
(gdb) p/x $rip
(gdb) stepi
(gdb) p/x $rip
(gdb) kill              # stop here; do not step into hlt
```

**Prediction key (derived from the objdump addresses above; check your gdb against it):**

- `starti` stops at the ELF entry point. `readelf -h probe | grep Entry` printed `Entry point address: 0x401000`, so `rip = 0x401000`.
- `x/7xb $rip` must show the bytes `f3 0f 1e fa f3 90 f4`, the same seven bytes `xxd` showed, because gdb reads the loaded copy of the same `.text`.
- `x/3i $rip` must decode to `endbr64`, `pause`, `hlt` in that order. Its `=>` marker sits on the line for the current `rip`.
- After the first `stepi`, `p/x $rip` gives `0x401004`. After the second, it gives `0x401006`.
- If your gdb disagrees on a byte or an address, that is a finding to investigate, not a typo to ignore.

The counts also differ. `x/6xb` counts **bytes**, so it covers 6 bytes, which happens to be exactly `endbr64` plus `pause` and not `hlt`. `x/3i` counts **instructions**, so it covers all 7 bytes.

> [!question]  
> Before running it, predict: what bytes would `x/6xb $rip` print at `starti`, and which instructions do they cover completely?

> [!check]- Answer & Why  
> `f3 0f 1e fa f3 90`. The first four bytes are all of `endbr64` and the last two are all of `pause`, so two whole instructions fit exactly in six bytes. The `x/` count and format letters choose the unit (bytes vs instructions) and are independent of instruction length. That independence is why the byte lens cannot tell you where instructions start.

### First-Principles Mechanism & Misconceptions

**Why lengths vary.** A byte's meaning depends on the bytes around it. In `probe`, both `endbr64` and `pause` begin with the same byte `f3`. What follows `f3` decides the instruction: `0f 1e fa` makes the 4-byte `endbr64`, and `90` makes the 2-byte `pause`. That is why a decoder cannot label a byte in isolation. It must be told *where an instruction begins* and read forward from there.

**Why `objdump` can be wrong.** `objdump -d` is a *linear sweep*. It starts at the section start (or at the `--start-address` you give) and assumes each instruction ends exactly where the next begins. It has no way to know that you began mid-instruction. gdb's `x/i` works the same way from whatever address you hand it.

**Misconception 1: "rip goes up by one each step."**

*Predict.* A learner who believes this expects `p/x $rip` to show `0x401001` after the first `stepi`.

*Refute.* The prediction key says `0x401004`, and the objdump table says `0x401000 + 4`. The belief fails the first time you measure it. Where does it come from? Your `x/8xb` experience steps one byte at a time, and `p[i]` on a `char` array stepped one unit. Those are strides of the *lens* or the *element size*, not of an instruction.

*Repair.* `rip` is a byte address. Its stride is the length of the decoded instruction, so `+1` appears only for a 1-byte instruction.

**Misconception 2 (the failed path): "A disassembly listing is true wherever it starts."**

*The wrong hypothesis.* "My listing starts at `0x401002`, and objdump printed instructions, so those are the program's instructions."

*The evidence that kills it.* Re-run the decoder from different starts on the same file (each command stops at the end of `.text`):

```bash
for a in 0x401001 0x401002 0x401003 0x401005; do
  echo "---- start $a"
  objdump -d --start-address=$a --stop-address=0x401007 probe | sed -n '/^ *4/p'
done
```

Observed:

```
---- start 0x401001
  401001:	0f 1e fa             	nop    %edx
  401004:	f3 90                	pause
  401006:	f4                   	hlt
---- start 0x401002
  401002:	1e                   	(bad)
  401003:	fa                   	cli
  401004:	f3 90                	pause
  401006:	f4                   	hlt
---- start 0x401003
  401003:	fa                   	cli
  401004:	f3 90                	pause
  401006:	f4                   	hlt
---- start 0x401005
  401005:	90                   	nop
  401006:	f4                   	hlt
```

Two lessons follow.

- **Loud failure.** Start `0x401002` prints `(bad)`. The decoder is telling you it found a byte that is not a valid instruction start.
- **Silent failure.** Start `0x401001` prints `nop %edx`, an instruction that exists but is not in the program. You read the tail of `endbr64` without its `f3` prefix and got a different, valid instruction. Nothing flags it. Do not worry about the operand `%edx` yet, since ch03 reads operands.
- **Resynchronisation.** Every wrong start rejoins the true boundaries at `0x401004`. x86 decoding often does this, but it is not guaranteed. [Inference] In longer code, a wrong start can stay wrong for much longer.

*Repair.* Start decoding at a **known boundary**: a symbol (`<_start>`), the ELF entry point from `readelf -h`, or the section start. Stripping removes the symbol, not the boundary. `strip` leaves the section label in its place:

```
0000000000401000 <.text>:
  401000:	f3 0f 1e fa          	endbr64
```

**Decision record.** The trigger is any address you must treat as code. The alternatives I rejected: reading raw bytes (the byte lens cannot show boundaries), and trusting a listing from an arbitrary start (shown above to be unreliable). For this unit, `objdump -d` from a symbol or entry point is the answer key, and gdb is the check you run against it.

### Contrasting Cases

| Case | Start | What the decoder returns | Verdict | Why |
| --- | --- | --- | --- | --- |
| A: aligned, `probe` | `0x401000` | `endbr64`, `pause`, `hlt` | Correct | Start is a real boundary; lengths 4, 2, 1 chain forward |
| B: misaligned, silent, `probe` | `0x401001` | `nop %edx`, `pause`, `hlt` | **Wrong without warning** | Starts inside `endbr64`; a valid but nonexistent instruction appears |
| C: misaligned, loud, `probe` | `0x401002` | `(bad)`, `cli`, `pause`, `hlt` | Wrong, flagged by `(bad)` | `1e` cannot start an instruction in 64-bit mode here |
| Non-example: byte lens | `x/6xb $rip` | `f3 0f 1e fa f3 90` | Not a decode at all | It never claims boundaries, so it cannot be misaligned; the error enters only at the decode step |

Now watch lengths vary inside one function, `probe2`, whose lengths are 1, 2, 4, 2, 1:

```bash
# Image: debian:bookworm, package: binutils
cat > probe2.s <<'EOF'
        .globl  _start
        .text
_start:
        nop
        pause
        endbr64
        pause
        hlt
EOF
as probe2.s -o probe2.o && ld -static -o probe2 probe2.o && objdump -d probe2 | tail -n 5
xxd -s 0x1000 -l 10 probe2
```

Observed:

```
  401000:	90                   	nop
  401001:	f3 90                	pause
  401003:	f3 0f 1e fa          	endbr64
  401007:	f3 90                	pause
  401009:	f4                   	hlt
00001000: 90f3 90f3 0f1e faf3 90f4                 ..........
```

Here `rip` goes `0x401000 → 0x401001 → 0x401003 → 0x401007 → 0x401009`, which is `+1, +2, +4, +2`. The only `+1` is the real 1-byte `nop`.

> [!question]  
> **Faded step (first row done for you).** In `probe2`, the instruction at `0x401001` has bytes `f3 90`, length 2, so `rip` after it is `0x401003`. Now do the next one: the bytes at `0x401003`. What is the length, and what is `rip` afterwards?

> [!check]- Answer & Why  
> The bytes are `f3 0f 1e fa`, length 4, so `rip` afterwards is `0x401003 + 4 = 0x401007`. The decoder recognises the four bytes as `endbr64`, the same pattern as in `probe`. The `f3` that begins this instruction is the same byte that begins `pause` two lines above. Only the following bytes tell them apart.

> [!question]  
> **Faded step (less support).** Predict the decode if you start `objdump` at `0x401004` in `probe2` (the second byte of `endbr64`). Will there be a `(bad)`? Where will the listing rejoin the true one?

> [!check]- Answer & Why  
> Observed with `--start-address=0x401004`: `401004: 0f 1e fa nop %edx`, then `401007: f3 90 pause`, then `401009: f4 hlt`. There is no `(bad)`, so this is another silent failure. The decode rejoins the true boundaries at `0x401007`. The three bytes `0f 1e fa` decode as a different instruction once the `f3` prefix is missing. Starting at `0x401005` instead gives `(bad)` and `cli` first, then rejoins at `0x401007`.

### Exit Check (Unassisted Production)

> [!question]  
> **Mechanism recall.** State, in one line, how `rip` advances after a straight-line instruction. Then say what the file does *not* store that makes this rule necessary.

> [!check]- Answer & Why  
> `rip` becomes `rip + len(instruction at rip)`. The file stores only bytes. It does not store instruction boundaries, so lengths must be recovered by decoding forward from a known start. Without that, a stride of "one" is just the byte lens's stride misapplied.

> [!question]  
> **Discrimination.** A teammate pastes `objdump -d --start-address=0x401004` output for `probe2` that begins with `nop %edx` and contains no `(bad)`. They say "no errors, so it's right." Is that sound? What one check would settle it?

> [!check]- Answer & Why  
> It is not sound. `(bad)` is not the only failure signal, and Case B shows a silent wrong decode. Settle it by re-running `objdump -d probe2` from the symbol `<_start>`. The aligned boundaries are `0x401000, 0x401001, 0x401003, 0x401007, 0x401009`. `0x401004` is not among them, so the listing began mid-instruction.

> [!question]  
> **Novel transfer.** A new function `probe3` has the bytes `f3 90 90 f3 0f 1e fa f4` at `0x401000`. Using only the byte-to-instruction pairs you have seen (`f3 90`, `90`, `f3 0f 1e fa`, `f4`), predict the boundaries and the `rip` values after the first three `stepi`s from `0x401000`. Then say what `objdump -d --start-address=0x401001` would show.

> [!check]- Answer & Why  
> Boundaries: `pause` at `0x401000` (2 bytes), `nop` at `0x401002`, `endbr64` at `0x401003` (4 bytes), `hlt` at `0x401007`. So `rip` goes `0x401002`, `0x401003`, `0x401007`. Observed from objdump: exactly these addresses. Starting at `0x401001` gives `nop` at `0x401001`, `nop` at `0x401002`, then `endbr64` and `hlt`: a silent wrong decode, because the lone `90` is a valid `nop`. Starting at `0x401004` gives `nop %edx`, then `hlt` at `0x401007`.

> [!question]  
> **Spiral link (ch02.it01 and ch02.it02) on a real retired challenge.** The picoGym challenge *GDB Test Drive* ships a binary `gdbme`. The binary is a PIE that is not stripped, and a public write-up solves it by breaking at main+99 and jumping to main+104 to skip a sleep call. (Ignore that write-up's `set disassembly-flavour intel` step for now; it uses syntax you have not met.) Using this unit's rule, explain why the two offsets differ by 5, and why people write `*(main+99)` instead of an absolute address. Do not try to recover the flag; this is a reading exercise. [infosecwriteups](https://infosecwriteups.com/picoctf-crack-gdb-test-drive-challenge-in-practice-stackzero-a461e408d52f)

> [!check]- Answer & Why  
> `break *ADDR` and `jump *ADDR` are instruction-boundary operations, so both targets must be starts of instructions. A gap of 5 means the instruction at `main+99` occupies 5 bytes, so the next instruction starts at `main+104`. [Inference] This is consistent with the write-up's description of the skipped instruction. To verify it, run `objdump -d gdbme` and confirm that no instruction starts at `main+100` through `main+103`. Jumping to `main+100` would decode from mid-instruction, the Case B failure. Because the binary is a PIE (ch02.it02), absolute addresses change with the load base, but the offset from a symbol like `main` is fixed. That is why the offsets are reusable across runs.

### Retention Anchors

- **Primitives:** `rip` = address of the next instruction. Instruction = 1 to 15 bytes. Boundaries are not stored in the file. `objdump -d` = linear sweep decode from a start address.
- **Causal edges:** bytes + known start → decode → length → `rip + length` → next start. Wrong start → wrong decode, sometimes silently.
- **Rule of thumb:** `x/Nxb` counts bytes; `x/Ni` counts instructions.
- **Refuted misconception 1:** "`rip` increments by one." Killed by `stepi` landing at `0x401004`, not `0x401001`.
- **Refuted misconception 2 (failed path):** "A listing is true from any start." Killed by `nop %edx` (silent) and `(bad)` (loud) from `0x401001` and `0x401002`. Repaired by re-disassembling from a symbol, the entry point, or the section start.
- **Next:** ch03.it01 reads what these labelled instructions *do* (data movement with `mov`, `movzx`, `lea`).
