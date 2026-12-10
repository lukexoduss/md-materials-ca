## Packed Binaries: Recognise, Unpack, Dump

### Advance Organizer

**Goal.** Given an executable whose strings, symbols and code look "wrong", decide in about 10 minutes whether it is packed. Then get the real program back by two routes: asking the packer to undo itself (`upx -d`), and letting the packer's own loader code run, then snapshotting memory.

**Two refreshers (one sentence each).**

- *ch06.it01 (targeted breakpoints):* a breakpoint or catchpoint stops the process at a chosen address or system call, so you can inspect registers and memory at that exact moment.
- *ch01.it04 (sections and symbols):* a **section** is a labelled slice of the file (`.text`, `.rodata`) listed in the section headers, and stripping removes the symbol table. A packed file may have neither.

**New terms (4).**

- **Packer:** a tool that stores a program compressed, together with a small loader that undoes the compression.
- **Stub:** that small loader. It is what the operating system actually starts.
- **OEP (original entry point):** the address where the real program's first instruction lives. When the stub finishes, it jumps there.
- **Dump:** copying a range of a running process's memory into a file.

**Pinned artifact.** picoCTF 2022 "unpackme", Reverse Engineering, 300 points. The challenge ships a binary named `unpackme-upx`, packed with UPX, and a public writeup records it as 379,116 bytes packed. The competition is over, so this counts as a retired artifact. [ctftime](https://ctftime.org/writeup/32825)

| Pin | Value |
| --- | --- |
| File | `unpackme-upx` |
| Public copy | `https://raw.githubusercontent.com/evyatar9/Writeups/master/CTFs/2022-picoCTF2022/Reverse_Engineering/300-unpackme/unpackme-upx` |
| Size / SHA-256 | 379,116 bytes / `961a57788ff73683cfa1755b42ef695ec8cc0ef53dae919a7495126ba44d4806` [Confirmed] |

Another public writeup reports a 379,188-byte packed file for the same challenge name, so copies are not byte-identical. **Run `sha256sum` before trusting any address in this unit.** [github](https://printn.github.io/posts/unpackme-picoctf)

**Environment.**

```text
Course base image : debian:12 (bookworm), package upx-ucl      <- NOT run for this unit [Unverified]
Observed on       : Ubuntu 24.04.5 LTS sandbox
                    upx-ucl 4.2.2-3 (UPX 4.2.2), GNU gdb 15.1, binutils 2.42, strace 6.8
Container recipe  : docker run --rm -it --cap-add=SYS_PTRACE -v "$PWD":/work -w /work debian:12 bash
                    apt-get update && apt-get install -y upx-ucl gdb binutils file strace python3 curl
```

Every "Observed" block below came from the Ubuntu run. On Debian the UPX banner and version may differ. Addresses starting `0x7f…` change per run, and the addresses at `0x4…` do not.

**Timebox (novice, 75 min).**

| Phase | Minutes |
| --- | --- |
| Recognise | 10 |
| `upx -d` | 5 |
| Manual unpack | 25 |
| Verify | 15 |
| Read the check | 20 |

**Stop and re-triage if the OEP is not found after 25 minutes.** Go back to the Step 3 syscall trace and break on `mprotect` or `mmap` (details in Boundary Conditions).

> [!question] Entry Prediction  
> `unpackme-upx` prints `What's my favorite number?`  and, for a wrong answer, `Sorry, that's not it!`. You run `strings` on the **packed file** and `grep` for each message. Predict (a) how many of the two messages you find, and (b) what `readelf -S` prints for a normal-looking 379 KB Linux executable like this.

> [!check]- Answer & Why  
> (a) **One of the two.** The prompt (`favorite`) appears once, at `strings` line 3558. `Sorry` and `not it` appear **zero** times (`grep -a -c` gave 0 and 0) [Confirmed]. The compressor copies some stretches verbatim when it finds no repetition to exploit, so short fragments can survive by luck. Neither "strings finds everything" nor "strings finds nothing" is the right expectation. What matters is that the picture is incomplete.  
> (b) `There are no sections in this file.` [Confirmed]. UPX on Linux rewrites the file as a loader plus compressed bytes and drops the section headers. Programs run without them, because the kernel only reads program headers.

### Conceptual Why + Worked Example

A packer works like a self-extracting archive. On disk you have a stub plus compressed bytes. The OS starts the stub, the stub rebuilds the original program in memory, and then it jumps to the OEP. The consequence is that **the real code exists only in memory, after the stub has run.** You have two ways to get at it.

1. Ask the packer's own tool to reverse the process (`upx -d`). This is fast, but it works only if the tool recognises the file's format.
2. Let the stub do the work under a debugger, stop right after the jump into the original code, and dump memory. This is slower, but it works even when step 1 is refused.

```mermaid
flowchart TD
  A["Packed file on disk: stub + compressed program"] -->|"kernel starts at entry 0x455008"| B["Stub runs"]
  B -->|"mmap: rebuild original segments at 0x400000"| C["Original image now in memory"]
  C -->|"munmap: free temporary copy of the file"| D["pop rdx ; ret"]
  D -->|"ret lands on OEP 0x401c90"| E["Original program starts: _start then main"]
  E -. "dump 0x400000 to 0x4e3000" .-> F["dump.bin"]
```

#### Step 1: Recognise (decision: which toolchain does this artifact select?)

The trigger is a mismatch. A 379 KB statically linked program should have symbols and sections, and this one has neither.

```bash
# Debian/Kali; tools: file, binutils (readelf, strings), coreutils. Observed on Ubuntu 24.04.
sha256sum unpackme-upx
file unpackme-upx
readelf -S unpackme-upx
readelf -lW unpackme-upx | head -12
strings -n 8 unpackme-upx | wc -l
```

```text
961a57788ff73683cfa1755b42ef695ec8cc0ef53dae919a7495126ba44d4806  unpackme-upx
unpackme-upx: ELF 64-bit LSB executable, x86-64, version 1 (GNU/Linux), statically linked, no section header

There are no sections in this file.

Elf file type is EXEC (Executable file)
Entry point 0x455008
There are 3 program headers, starting at offset 64
  LOAD  0x000000 0x0000000000400000 ... 0x05593a 0x05593a R E 0x1000
  LOAD  0x000000 0x0000000000456000 ... 0x000000 0x08c980 RW  0x1000
  GNU_STACK ...
259
```

Annotation, line by line:

- **`no section header`:** `file` and `readelf` agree that the section table is absent.
- **Entry `0x455008`:** the program starts near the *end* of the first segment (`0x400000 + 0x5593a = 0x45593a`), where a small stub would sit. A normal program starts near the beginning of `.text`.
- **Second `LOAD`:** its file size is `0x000000` but its memory size is `0x08c980` (575,872 bytes). It is a large empty region that is filled at run time. That is a hint that something will unpack into memory.
- **259 strings** of 8+ characters is low for a program of this size (the unpacked one has 3,132).

Next, look for the packer's own signature, and measure how random the bytes look:

```bash
strings -n 4 unpackme-upx | grep -n -i upx
dd if=unpackme-upx bs=1 skip=4096 count=348160 2>/dev/null | gzip -9 -c | wc -c   # 348,160 bytes in
```

```text
1:UPX!@
5059:$Info: This file is packed with the UPX executable packer http://upx.sf.net $
5060:$Id: UPX 3.95 Copyright (C) 1996-2018 the UPX Team. All Rights Reserved. $
5072:UPX!u
5761:UPX!
5762:UPX!
340660
```

- **`UPX!`** is a magic marker, and the `$Info:` line is a plain-text banner. This is the strongest tell [Confirmed].
- **340,660 out of 348,160 bytes** after `gzip` is 97.8%. Data that does not shrink looks random, and compressed data looks random. The unpacked `.text` (720,400 bytes) shrinks to 305,987, or 42%, for comparison [Confirmed]. A formal version of this idea is *entropy*, a 0 to 8 score of randomness per byte. I measured 7.92 for the packed range and 6.42 for the unpacked `.text`.
- **PE files differ.** A public Windows writeup identified UPX from only three section names: UPX0, UPX1 and .rsrc. Odd section names are the Windows tell, and the Linux ELF has no sections to inspect. [github](https://github.com/whiletruectf/writeups/blob/master/HSCTF7/generic-flag-checker.md)

**Alternatives rejected.** Running `ltrace` first would show the stub's calls, not the program's. Opening the file in a disassembler first spends time on the wrong code (see the failed path below).

#### Step 2: Method 1, ask the packer (`upx -t`, then `upx -d`)

```bash
cp unpackme-upx unpacked-d && upx -d unpacked-d      # upx-ucl 4.2.2; test first with: upx -t unpackme-upx
file unpacked-d
```

```text
[WARNING] bad b_info at 0x55940
[WARNING] ... recovery at 0x5593c
   1006877 <-    379116   37.65%   linux/amd64   unpacked-d
Unpacked 1 file.
unpacked-d: ELF 64-bit LSB executable, x86-64, ..., not stripped
```

- **Result:** the original appears, `not stripped`, with real section headers and symbols (`nm` shows `_start` at `0x401c90` and `main` at `0x401e73`) [Confirmed].
- **Sizes differ by tool version.** `upx -l` on the packed file reports 1,002,408 bytes as the original size, `upx -d` on 4.2.2 wrote 1,006,877 bytes, and the CTFtime writeup (UPX 3.96) printed 1,002,408. I did not determine why [Unverified]. Do not use output size as ground truth, and instead run the result.
- **The warnings** mean the file's header bookkeeping is slightly off. UPX recovered anyway.

`echo 1 | ./unpacked-d` printed `Sorry, that's not it!` with exit status 0, and the real program is back [Confirmed].

#### Step 3: Method 2, watch the stub work (annotated syscall trace)

Method 1 may be refused (Exit Check Part A shows a case). So learn to read what the stub does. `strace` prints each system call the stub makes. `mmap` asks the kernel for memory at an address, `mprotect` changes its read/write/execute permissions, and `munmap` returns it.

```bash
echo 1 | strace -f ./unpackme-upx 2>&1 | head -20   # strace 6.8; one readlink line (contains the local path) and arch_prctl omitted
```

```text
open("/proc/self/exe", O_RDONLY)        = 3
mmap(NULL, 350883, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7fe60c506000
mmap(0x7fe60c506000, 350522, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED, 3, 0) = 0x7fe60c506000
mprotect(0x7fe60c55b000, 2723, PROT_READ|PROT_EXEC) = 0
mmap(0x400000, 929792, PROT_NONE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0) = 0x400000
mmap(0x400000, 1328, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0) = 0x400000
mprotect(0x400000, 1328, PROT_READ)     = 0
mmap(0x401000, 728161, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0x1000) = 0x401000
mprotect(0x401000, 728161, PROT_READ|PROT_EXEC) = 0
mmap(0x4b3000, 163258, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0xb3000) = 0x4b3000
mprotect(0x4b3000, 163258, PROT_READ) = 0
mmap(0x4dc000, 21008, PROT_READ|PROT_WRITE, ...) = 0x4dc000
mprotect(0x4dc000, 21008, PROT_READ|PROT_WRITE) = 0
mmap(0x4e2000, 2432, PROT_READ|PROT_WRITE, ...) = 0x4e2000
munmap(0x7fe60c506000, 350883)          = 0
```

- **`open("/proc/self/exe")` plus the first two `mmap`s:** the stub opens *itself* and maps its own file (350,522 bytes) into a scratch area, so it can read the compressed data.
- **`mmap(0x400000, 929792, PROT_NONE …)`:** it reserves the whole address range where the original program must live. The length 929,792 is `0xe3000`, so the original image spans `0x400000` to `0x4e3000`.
- **Each `mmap` plus `mprotect` pair** builds one original segment and then sets its final permissions. These lengths match the unpacked file's `LOAD` table exactly:

| `mmap` at | length | Original `LOAD` (from `readelf -lW unpacked-d`) | Final perms |
| --- | --- | --- | --- |
| `0x400000` | 1328 = `0x530` | `0x400000`, size `0x530` | R |
| `0x401000` | 728161 = `0xb1c61` | `0x401000`, size `0xb1c61` | R-X (the code) |
| `0x4b3000` | 163258 = `0x27dba` | `0x4b3000`, size `0x27dba` | R |
| `0x4dc000` | 21008 = `0x5210` | `0x4dc0c0`, size `0x5150` (+ `0xc0` page offset) | RW |
| `0x4e2000` | 2432 = `0x980` | zero-filled tail of `0x4dc0c0 + 0x68c0` | RW |

- **`mprotect(0x401000, 728161, R|X)`** is the moment the unpacked code becomes runnable. If you must break earlier than in Step 4, break here.
- **`munmap(…, 350883)`** frees the scratch copy. Its length equals the first `mmap`'s length. The stub is finished with the file, and what remains is the jump.

#### Step 4: Find the jump (annotated register and stack trace)

`catch syscall munmap` in `gdb` stops at that last system call. Then single-step the instructions after it.

```bash
# gdb 15.1; run from the directory containing the file
gdb -batch -ex 'set disassembly-flavor intel' -ex 'catch syscall munmap' \
    -ex 'run < /dev/null > /dev/null' -ex 'continue' \
    -ex 'x/2i $rip-2' -ex 'x/2gx $rsp' -ex 'stepi' -ex 'stepi' \
    -ex 'info registers rip' -ex 'x/4i $rip' ./unpackme-upx
```

```text
   0x4b2c61:	syscall
=> 0x4b2c63:	pop    rdx
0x7fffffffe920:	0x0000000000000000	0x0000000000401c90
0x00000000004b2c64 in ?? ()
0x0000000000401c90 in ?? ()
rip            0x401c90            0x401c90
=> 0x401c90:	endbr64
   0x401c94:	xor    ebp,ebp
   0x401c96:	mov    r9,rdx
   0x401c99:	pop    rsi
```

(The first `catch` stop is the call, and `continue` reaches the "returned from syscall" stop at the same `rip`. Under gdb, `rdi` was `0x7ffff7fa1000` and `rsi` was `350883` at the call.)

Line by line:

- **`0x4b2c61: syscall`:** the `munmap` call we just returned from. Its address (`0x4b2c61`) is the first byte *after* the original code (`0x401000 + 0xb1c61`), so the stub left a 3-instruction tail in the padding after `.text`. I infer it must finish from there because the stub's main body at `0x455008` just got overwritten by the `mmap(0x400000, …)` [Inference].
- **`pop rdx`:** copies the top stack value (`0x0`) into `rdx`, then `rsp` moves up 8. The new top value is `0x401c90`.
- **`ret`** (the second `stepi`): pops `0x401c90` into `rip`. `ret` normally returns to a caller, and here it is used as a jump to the OEP. The stub pushed the destination earlier.
- **`0x401c90`:** `endbr64; xor ebp,ebp; mov r9,rdx; pop rsi` is the opening of a C program's `_start`, the same address `nm` reported in `unpacked-d`. That is the **OEP**.

**Decision, and alternatives rejected:**

- A hardware breakpoint on the OEP is impossible, because you do not know it yet.
- Stepping from the entry point means roughly thousands of `stepi`s through a decompression loop.
- Breaking on the last syscall is cheap, deterministic and runs in under a second. The next control transfer that lands in the freshly mapped, now-executable range is the OEP.

#### Step 5: Dump and verify

Still stopped at `0x401c90`, snapshot the image range from the strace (`0x400000` to `0x4e3000`):

```bash
gdb -batch -ex 'catch syscall munmap' -ex 'run < /dev/null > /dev/null' -ex 'continue' \
    -ex 'stepi' -ex 'stepi' -ex 'dump binary memory dump.bin 0x400000 0x4e3000' ./unpackme-upx
ls -l dump.bin
cmp -n 728161 -i 4096:4096 dump.bin unpacked-d; echo "cmp exit=$?"
```

```text
-rw-r--r-- 1 root root 929792 ... dump.bin
cmp exit=0
```

- **929,792 bytes** equals the `mmap` length.
- **`cmp exit=0`** means the dumped `.text` is byte-identical to `upx -d`'s `.text` (`-i 4096:4096` skips the first page of each file, and `-n 728161` compares the code segment). The two methods agree [Confirmed].
- **`dump.bin` is raw memory, not a runnable ELF.** `strings -n 8` finds 1,412 lines, fewer than the unpacked file's 3,132, because the dump has no section headers or symbol table.

#### Step 6: Read the check from the dump (disassembly, then decompiler)

```bash
objdump -b binary -m i386:x86-64 -M intel --adjust-vma=0x400000 --no-show-raw-insn -D \
        --start-address=0x401ef5 --stop-address=0x401f05 dump.bin | tail -6
```

```text
  401ef5:	mov    eax,DWORD PTR [rbp-0x3c]
  401ef8:	cmp    eax,0xb83cb
  401efd:	jne    0x401f42
  401eff:	lea    rax,[rbp-0x30]
  401f03:	mov    rsi,rax
```

- **`mov eax, [rbp-0x3c]`:** loads the number the program read with `scanf`. It is the local slot at `rbp-0x3c`, which `scanf` filled one call earlier.
- **`cmp eax, 0xb83cb`** compares it with a constant. This is the verdict compare, and `0xb83cb` is 754,635 in decimal.
- **`jne 0x401f42`:** if not equal, jump to the failure path.
- **`lea rax,[rbp-0x30]; mov rsi,rax`:** otherwise, prepare an argument pointing at the 16-byte local array that `main` filled with constants a few instructions earlier (it starts at `movabs rax,0x4c75257240343a41`).

Only now does the decompiler help. The Ghidra output in the public writeup shows `main` testing the input against 0xb83cb and printing the transformed array on a match, which is the same logic compressed into three lines of pseudo-C. Reimplementing `rotate_encrypt` is outside this unit's scope. [ctftime](https://ctftime.org/writeup/32825)

**Differential check.** Run both files on the same input:

```text
$ echo 754635 | ./unpackme-upx          →  What's my favorite number? picoCTF{up><_m3_f7w_ed7b0850}   exit=0
$ echo 754635 | ./unpacked-d            →  What's my favorite number? picoCTF{up><_m3_f7w_ed7b0850}   exit=0
```

Identical, so the packed file, the `upx -d` output and your understanding agree [Confirmed].

#### The failed path: "disassemble the packed file and the program is in there"

Suppose you open `unpackme-upx` in a disassembler and read from the entry point. The evidence kills this quickly:

| Evidence | Packed file | Real program |
| --- | --- | --- |
| Code after entry `0x455008`, up to the end of that segment | `0x5593a - 0x55008` = **2,354 bytes** | `.text` is 720,400 bytes |
| First instructions at entry | `push rax; push rdx; call 0x4552d7; push rbp; push rbx; push rcx; push rdx; add rsi,rdi …` (register saving, then a `call`) | `main` starts `endbr64; push rbp; mov rbp,rsp; sub rsp,0x50` |
| Bytes `3d cb 83 0b 00` (`cmp eax,0xb83cb`) | **not found** (`find` returned -1) | found at file offset 7928 (`0x1ef8`) = address `0x401ef8` |
| The 8 bytes `41 3a 34 40 72 25 75 4c` (first expected-array constant) | found once, at offset 2557 | found at 7831 |

The corrected hypothesis is that the code you can read statically is the **loader**, about 2 KB of bookkeeping with no flag logic in it. A handful of data fragments survive as literals (the prompt, one array constant), but the compare, the control flow and the error path do not. That corrects the misconception that "the logic is still visible in the packed file".

### Faded Example

Same file, new job: take the memory snapshot *yourself*, with the key steps blank.

> [!question] Faded Example: fill the four blanks  
> You have `unpackme-upx` (sha256 `961a5778…4806`) and the `strace` listing from Step 3.
>
> 1. The stub's **last** system call is `munmap`. Write the `gdb` command that stops there: `______ syscall ______`.
> 2. After that command's stop reports "returned from syscall", name the two instructions you must still execute before the program's own code runs, and the value `rip` should hold at the end.
> 3. The `strace` shows `mmap(0x400000, 929792, PROT_NONE, …)`. Compute the **end** address for your dump: `dump binary memory dump.bin 0x400000 ______`.
> 4. Write a single command that proves your dump's code matches the `upx -d` output.

> [!check]- Answer & Why
>
> 1. `catch syscall munmap`. The catchpoint fires twice per call (entry, then return). Use `continue` once after the first stop to reach the "returned" stop. This is the last system call the stub makes before leaving.
> 2. `pop rdx` and `ret`. `rip` ends at `0x401c90`. The `ret` pops the OEP the stub left on the stack.
> 3. `0x4e3000`. `0x400000 + 929792` where 929,792 = `0xe3000`. The length of the reserved range is the length of the image.
> 4. `cmp -n 728161 -i 4096:4096 dump.bin unpacked-d` (exit status 0 means identical). The `-i` skip aligns the first page in both files, and `-n` limits the comparison to the code segment's length from the table in Step 3.  
>    Why it works: the reservation `mmap` tells you the image's start and length, the last system call tells you when the stub is done, and a byte-for-byte check against an independent method tells you the snapshot is right.

### Boundary Conditions & Failure Modes

- **`upx -d` is refused.** If the magic markers are damaged, UPX will not recognise its own format. I rebuilt this case from the real file by overwriting the four `UPX!` strings (offsets 236, 349404, 379071 and 379080) with `XPX?` [Confirmed, derived sample, not a public artifact]. `upx -d` then printed `NotPackedException: not packed by UPX` and `Unpacked 0 files`, yet the program still ran correctly, and the OEP was still `0x401c90`. Recognition then rests on the other tells: no sections, tiny stub, random-looking bytes, and the `mmap` trace. In this variant the plain-text `$Info` banner still showed in `strings` (2 hits for `upx`). A variant that also scrubs it would remove that tell [Inference].
- **`upx -d` succeeds but the result does not run.** A public Windows writeup reports exactly this: the unpacked executable would not even start, so the author switched to a debugger. The memory-dump route is the fallback because it captures what the stub really built. [github](https://github.com/whiletruectf/writeups/blob/master/HSCTF7/generic-flag-checker.md)
- **Other packers, other endings.** The `munmap` then `pop rdx; ret` ending is what this stub does on this file. A different packer or stub version may end differently, for example with a plain `jmp` [Speculation, not tested]. The heuristic that carries over is "the first control transfer into the freshly mapped, now-executable region".
- **A dump is a snapshot at one instant.** It holds the program as it was at the OEP. Anything the program builds later is not in it, which is the next unit's topic.
- **A dump is not a runnable program.** No section headers or symbols (1,412 vs 3,132 strings). Treat it as raw bytes with a known base address (`0x400000`) when loading it into an analysis tool [Unverified in Ghidra, tested only with `objdump -b binary`].
- **Debugger quirks.** In some Docker setups `gdb` warns that it cannot disable address randomisation. This file is `EXEC` type, fixed at `0x400000`, so the warning should not matter here [Inference].

**Stop and re-triage if:**

- No OEP after **25 min**: stop single-stepping. Use `catch syscall mprotect` and find the call that gives a large range `R-X` (here, `0x401000`, 728,161 bytes). Run on to the next `jmp` or `ret` that lands in that range.
- No `mmap` pattern at all in `strace`: the file may not be a packer's output. Go back to Step 1.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part A, unassisted problem (about 25 min)  
> Create the variant from the real file (this is setup only):
>
> 
>
```bash
python3 - <<'EOF'
import re
d = bytearray(open('unpackme-upx','rb').read())
for m in re.finditer(b'UPX!', d): d[m.start():m.start()+4] = b'XPX?'
open('variant-nomagic','wb').write(d)
EOF
chmod +x variant-nomagic
```
>
> With no further hints: (1) show whether `upx -d` works, (2) get the original program's image from memory, (3) find the exact number the program compares your input against, and (4) prove your finding by running the program with a wrong and a right input.

> [!check]- Answer & Why  
> (1) `upx -d variant-nomagic` → `NotPackedException: not packed by UPX`, `Unpacked 0 files`. The tool relies on the markers you overwrote.  
> (2) `gdb` with `catch syscall munmap`, `run`, `continue`, two `stepi`s lands on `rip = 0x401c90` (observed identical to the original file). Dump `0x400000` to `0x4e3000`. The stub never checked the markers, so it unpacked normally.  
> (3) `objdump -b binary -m i386:x86-64 -M intel --adjust-vma=0x400000 -D dump.bin` around `0x401ef5` shows `cmp eax,0xb83cb` followed by `jne`, so the number is **754635** (`0xb83cb`).  
> (4) `echo 754635 | ./variant-nomagic` printed `What's my favorite number? picoCTF{up><_m3_f7w_ed7b0850}`. A wrong input such as `1` takes the failure path (`Sorry, that's not it!` was observed on the unpacked original).  
> Why: the variant breaks the tool's recognition, not the loader's operation, so the loader still builds the same image. Your method relied only on what the stub does, which a header edit does not change.

> [!question] Part B, transfer (about 10 min)  
> A teammate sends a different packed ELF. `upx -t` says it is UPX and `upx -d` finishes, but the result crashes immediately when run. They want to know if it is hopeless. What do you do next, which signal tells you that you found the real OEP, and what would you check before trusting your dump?

> [!check]- Answer & Why  
> It is not hopeless. This failure has a public precedent (the Windows writeup in the boundary list). Run the **original packed file** under the debugger, which is the one that runs correctly. Use `strace` to see the `mmap` and `mprotect` pairs, break at the stub's last system call or at the `mprotect` that makes a large range `R-X`, and step to the first transfer into that range. A candidate OEP looks like a program's start. In our sample it opened with `endbr64; xor ebp,ebp; mov r9,rdx; pop rsi`, the same shape as `_start`. Before trusting the dump, check the base and length against the `mmap` reservation and compare the code range against the `upx -d` output where the two overlap, since a mismatch there points at the broken unpacker's output and not at the stub.

### Retention Anchors

**Decision triggers**

- File shows no sections, few strings, a tiny code area after the entry point, and a `UPX!` marker → packed. Run `upx -t` then `upx -d` first.
- `upx -d` refuses or its output will not run → let the stub run, catch its last syscall, and dump.
- Nothing recognisable at all → `strace` and look for a reservation `mmap` followed by `mmap`/`mprotect` pairs.

**Invariants**

- The stub's reservation `mmap` gives the image's start and length (here `0x400000`, `929792`).
- The OEP is where the first control transfer into the freshly mapped, executable range lands (here `0x401c90`, `_start`).
- Two independent methods (`upx -d` and the dump) must produce the same code bytes, and a program that behaves identically on both is your proof.

**Error traps**

- Reading the stub as the program (2,354 bytes of bookkeeping).
- Trusting output sizes across UPX versions (1,002,408 vs 1,006,877 here).
- Treating `strings` as all-or-nothing (1 of 2 messages survived).
- Assuming a missing `UPX!` marker means "not packed".

> [!warning] Reviewer flags (strip before publishing)
>
> 1. **Debian 12 not exercised.** All outputs came from Ubuntu 24.04 (UPX 4.2.2). *Recommendation:* re-run the transcripts in `debian:12` before release and note the bookworm UPX version.
> 2. **The tamper variant is derived, not public.** It is built from the real file by a 4-line script. *Recommendation:* keep it, labelled as derived, since it is the only way to show the manual route without a second archive artifact. Alternatively, find a public sample with a modified stub.
> 3. **The `munmap` rule is validated on one UPX stub.** *Recommendation:* add a second archive sample (for example picoCTF 2024 "packer") before generalising it beyond UPX on Linux.
