## Runtime-Decoded Secrets: Break After the Decode

### Advance Organizer

**Goal.** When the expected password or flag is never stored as readable text, catch the program at the moment its plaintext exists in memory and read it there.

**Prerequisites (one-sentence refreshers).**

- *ch07.it01:* you found the expected-bytes array and the per-byte transform loop, then wrote the inverse function.
- *ch06.it01:* a hardware watchpoint (`watch *(char*)ADDR`) stops the program on the instruction that writes an address.

**When this applies.** All three signals together:

1. `strings -n 4 ./bin | grep -i <flag-prefix>` finds nothing, or only a fragment.
2. The compare or verdict code reads from a stack slot or a pointer returned by a function. It does not read from an address inside `.rodata` or `.data`.
3. Some loop or chain of calls writes into that slot before the compare runs.

**New ideas (3).**

1. Secrets built or decrypted at runtime leave no complete string and no cross-reference (xref) to one.
2. Break *after* the decode loop, then read the buffer with `x/s` or dump it.
3. Extracting the encoded blob statically is not enough, because the decode rule lives in the code.

**Evidence labels used below.**

| Label | Meaning |
| --- | --- |
| **[W]** | Quoted from a public writeup. I did not re-run it. |
| **[O]** | Observed by me while preparing this unit. Sandbox: Ubuntu 24.04, gcc 13.3.0, Python 3.12.3, GNU binutils. |
| **[C]** | Computed in Python from the real bytes of a sample. |

I did **not** run gdb for this unit. Every gdb output shown is **[W]**. Gdb commands on the teaching samples are templates with no output claimed. You verify them with exit status, which is **[O]**.

**Timebox (novice, whole procedure):** 60 min.

| Step | Minutes |
| --- | --- |
| Confirm the static view is empty | 10 |
| Locate the buffer and its writer | 20 |
| Break after the writer and read | 15 |
| Verify | 5 |
| Slack | 10 |

> [!question] Entry Prediction  
> You have a stripped program that takes one argument and exits with status 0 for the right secret. `strings -n 4 ./rt | grep -i demo` prints nothing. Which is the best prediction?  
> (a) The secret is not in the program at all.  
> (b) The secret is in the file, but disguised.  
> (c) The secret exists in memory only while the program runs.  
> Then say what goes wrong if you "decode" the stored bytes by trying all 256 single-byte XOR keys.

> [!check]- Answer & Why  
> The best answer is (c), usually combined with (b). In the teaching sample used below, `strings` finds nothing **[O]**. The file holds 25 encoded bytes in `.data`, and the plaintext exists only in a stack buffer after a decode loop runs.
>
> A single-byte XOR brute force fails here. In my sample, 30 of the 256 keys give all-printable output, so "printable" is too weak a test. The best-scoring key gives `3=45 88=0DDF|EQyU]G^BAHS`, which is not text **[C]**. The real key changes with the byte index (`i + 0x37`), and a one-key model cannot express that.

### Conceptual Why + Worked Example

#### Why this works

A program is a recipe, and the secret may only appear as a step of the recipe. If a loop turns encoded bytes into plaintext, the plaintext exists only **after** the loop finishes. Before the loop, the buffer holds encoded bytes. During the loop, it holds a mix of decoded and still-encoded bytes. After the loop, it holds plaintext. Read at the wrong moment and you get the wrong thing.

```mermaid
flowchart LR
  A["File on disk<br/>.data: encoded blob<br/>strings: nothing"] --> B["memcpy into buf<br/>buf = encoded bytes<br/>x/s: garbage"]
  B --> C["Decode loop<br/>buf[i] changes each pass"]
  C -->|"loop exits"| D["First instruction after the loop<br/>buf = plaintext<br/>BREAK HERE, then x/s"]
  D --> E["Compare loop vs argv[1]<br/>verdict = exit status"]
  C -.->|"stop mid-loop"| F["Half decoded<br/>prefix OK, tail garbage"]
```

This is why the exit of the loop is the right place to break, and why the last store inside the loop is the wrong one.

#### Worked Example: picoCTF 2024 "FactCheck" (reverse engineering)

**Provenance.** Public walkthrough by *mathscantor*, "picoCTF 2024 - FactCheck Walkthrough" (`mathscantor.github.io/posts/picoctf/2024/factcheck/`). The binary link given there is `artifacts.picoctf.net/c_titan/187/bin`. The 2024 competition is over. **[Unverified]** whether the link still resolves. The writeup does not state its OS, and Debian 12 ships gdb 13.1-3 (**[Inference]**: seen in another writeup's gdb banner). Re-check with `gdb --version`. picoCTF can personalise hex suffixes per account (two public writeups of a different challenge, "Hurry up! Wait!", print different suffixes, **[Inference]** it may apply here too), so your suffix may differ from the one below.

**Step 1: Static look, and why it fails.** A string search for `picoCTF` finds one hit at `0x00102005`. That is only the prefix `picoCTF{wELF_d0N3_mate_`, and the hit has an xref into `main` **[W]**. The suffix characters are separate tiny strings such as `"0"` and `"5"`. Conditional code decides which ones to append **[W]**. The complete flag never exists in the file.

**Step 2: Decide, and reject alternatives.**

| Artifact signal | Chosen technique | Rejected alternative | Why rejected |
| --- | --- | --- | --- |
| Prefix string only; `main` builds one string by appending pieces after comparisons | Break after the last append and read the buffer | Evaluate every comparison by hand | The writeup shows a long chain of conditions. The CPU has already evaluated them correctly. |
| Same | Same | Reimplement the logic in Python | Needs every fragment and every condition transcribed. Slower than running the program. |

**Step 3: Find the *last* write, by reading the trace.** Four instructions before the final append call **[W]** (the writeup's addresses, `main` at `0x555555555289` once loaded):

```text
0x55555555584c <main+1475>:  lea  rax,[rbp-0x240]  ; rax = address of the string OBJECT (Ghidra calls it local_248)
0x555555555853 <main+1482>:  mov  esi,0x7d         ; 2nd argument: 0x7d is '}' in ASCII
0x555555555858 <main+1487>:  mov  rdi,rax          ; 1st argument: the object being appended to
=> 0x55555555585b <main+1490>: call <string::operator+=@plt>  ; appends '}', the final flag character
```

**Step 4: Break and read.** The writeup sets `b *(main + 0x5d2)`, which is main+1490 (call site) **[W]**. At the hit, `x/gx $rdi` prints `0x7fffffffd530: 0x000055555556b2d0`. The object is a small struct whose first 8 bytes are a pointer to the characters. Then `x/s 0x000055555556b2d0` prints `"picoCTF{wELF_d0N3_mate_e9da2c0e"` **[W]**.

> [!question] Step-4 Pause  
> That output is missing one character compared with a valid flag. Which one, why, and what one gdb command fixes it?

> [!check]- Answer & Why  
> The closing `}` is missing. The breakpoint is *on* the call that appends it, so the call has not yet executed. After `ni` (step over one instruction), `x/s` on the same address prints `"picoCTF{wELF_d0N3_mate_e9da2c0e}"` **[W]**. The lesson is that a buffer read has a timestamp. Always ask "has the last writer run yet?"

**Step 5: The failed path.**

- **Wrong hypothesis:** "If the flag isn't in `strings` output, it isn't in the binary", followed by "so submit what the search found."
- **Evidence that kills it:** the string search finds only the prefix. The complete flag exists only in a heap buffer that `main` builds **[W]**. That buffer is inside the `[heap]` mapping `0x555555559000–0x55555557a000` **[W]**.
- **Misconception corrected:** absence from `strings` means "no contiguous printable run of this text is stored". It does not mean "this text cannot be produced".

**Step 6: A lazier variant, with a caveat.** The writeup also breaks at the function's `ret`, lists the heap with `info proc mappings`, and searches for `pico` **[W]**. This works only if the freed buffer still holds the bytes, and the writeup reports that it does. The writeup is internally inconsistent about the `ret` offset (`main+0x9ca` in prose, `main+1504` in the command), so **[Unverified]**: find your own `ret` with `objdump -d`.

**Stop and re-triage if:** the string you read after the break is still garbage or short. Check your break address against the actual last append. If it still looks wrong after 15 minutes, suspect a second stage (see Boundary Conditions).

#### The static half, in a controlled replica

FactCheck has no encoded blob to inspect. To see concept 3 (the blob alone is insufficient), I built a teaching sample. **It is not a challenge and has no flag.** The source is below. A Debian 12 compiler may lay out code differently, so re-derive every address from your own `objdump`.

```bash
# Base image: debian:12   Packages: gcc, binutils, python3 (apt-get install -y gcc binutils python3 gdb)
# Observed on Ubuntu 24.04 / gcc 13.3.0 [O]
gcc -O0 -g0 -o rt rt.c            # rt.c: 25-byte blob in .data, loop: buf[i] ^= (0x37 + i)
./rt wrong;                      echo "exit=$?"   # -> exit=1
./rt 'demo{decoded_at_runtime}'; echo "exit=$?"   # -> exit=0
strings -n 4 rt | grep -i -E 'demo|decod|runtime'; echo "grep exit=${PIPESTATUS[1]}"   # -> grep exit=1 (no match)
objdump -s -j .data rt           # .data at 0x4010 holds:  535d5455 4058585d 50242426 1c253119 353d273e 22212833 00
```

The blob (`S]TU@XX]P$$&…`) *looks* meaningful but is not. Now read the decode loop line by line, from my `objdump -d -M intel` **[O]**. The buffer `buf` is at `[rbp-0x50]` and the counter `i` is at `[rbp-0x68]`:

```text
11b7 lea   rdx,[rbp-0x50]          ; rdx = &buf[0]
11bb mov   rax,[rbp-0x68]          ; rax = i
11bf add   rax,rdx                 ; rax = &buf[i]            (pointer arithmetic)
11c2 movzx eax,BYTE PTR [rax]      ; eax = buf[i]             (one byte, zero-extended)
11c5 mov   rdx,[rbp-0x68]          ; rdx = i
11c9 add   edx,0x37                ; edx = i + 0x37           <- the INDEX-DEPENDENT key
11cc xor   edx,eax                 ; dl  = buf[i] ^ (i + 0x37) <- decoded byte
11ce lea   rcx,[rbp-0x50]          ; rcx = &buf[0]
11d2 mov   rax,[rbp-0x68]          ; rax = i
11d6 add   rax,rcx                 ; rax = &buf[i]
11d9 mov   BYTE PTR [rax],dl       ; buf[i] = decoded byte    <- the write a watchpoint catches
11db add   QWORD PTR [rbp-0x68],1  ; i = i + 1
11e0 mov   rax,[rbp-0x68]          ; (loop test; the loop is entered by a jmp to here at 11b5)
11e4 add   rax,1                   ; rax = i + 1
11e8 cmp   rax,[rbp-0x58]          ; compare with n (0x19 = 25, stored at 118b)
11ec jb    11b7                    ; unsigned below -> jump BACK: this is the loop
11ee cmp   DWORD PTR [rbp-0x74],1  ; first instruction AFTER the loop: argc vs 1
```

The decoder rule needs three facts from code, not from the blob: the source address `0x4010` (`lea rcx,[rip+0x2e6e]` at `119b`), the length `0x19`, and the key rule `i + 0x37`. A blob-only extraction cannot recover any of them. Stripping removes symbols but not the loop: after `strip`, `nm` reports "no symbols", and the loop is still at `11b7`–`11ec` **[O]**.

### Faded Example

You have `rt_stripped` (`strip -o rt_stripped rt`). From the trace above you know: the decoded buffer is at `[rbp-0x50]`; the loop ends at `11ec`; the verdict loop at `0x1244` runs `cmp cl,al` with `al` loaded from `buf[j]`.

> [!question]  
> Fill in the four blanks:
>
> 1. Which address do you pass to `break *`? (Binary is PIE. Say how gdb treats it.)
> 2. Which gdb command prints the secret at that break, and why does that expression point at the buffer?
> 3. How do you prove the string is right without any website?
> 4. Name a *wrong* break address inside the loop and say what `x/s` would show after 8 iterations.

> [!check]- Answer & Why
>
> 1. `break *0x11ee`, the first instruction after the backward `jb` at `0x11ec`. Gdb accepts file-relative addresses before `run` for PIE binaries and relocates them at start (**[Inference]**, standard gdb behaviour). Confirm on the hit with `set disassembly-flavor intel` and `x/i $pc`, which should show `cmp DWORD PTR [rbp-0x74],0x1`.
> 2. `x/s $rbp-0x50`. At `-O0`, `rbp` stays main's frame pointer after the prologue. Every access in the decode and compare loops uses `[rbp-0x50]` as the base, so that expression is the buffer. Expected string, computed from the real bytes: `demo{decoded_at_runtime}` **[C]**. No gdb output claimed.
> 3. Run `./rt_stripped 'demo{decoded_at_runtime}'; echo $?`. This printed `0` **[O]**, and a wrong argument printed `1`. The program's exit status is the oracle.
> 4. Any address inside the loop, for example `0x11db` after the store. After 8 iterations the buffer would be `demo{decP$$&\x1c%1\x195=\'>"!(3` **[C]**: a good prefix followed by still-encoded bytes. Reading it would tempt you to guess the tail.
>
> To find the buffer without reading the code, run once to the verdict compare, note the address, and restart. Then use `watch *(unsigned char *)ADDR` with a literal address. A hardware watchpoint trips after the writing instruction completes, so `$rip` shows the instruction *after* the store (here `0x11db`). Expect the first hits inside libc's `memcpy`. Continue until `$rip` is back in `main`.

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| `x/s` shows a good prefix, then garbage | Break is mid-loop, or the loop is not the last writer | Move the break to the instruction after the loop's backward jump |
| `x/s` shows readable-looking but wrong text | A **second stage** follows | Look for another backward jump below the first loop |
| `x/s` prints an empty string | Buffer not filled yet, or wrong address | Re-read the trace for the buffer base; check you are past the writer |
| Watchpoint never triggers | Address wrong, or the process was restarted with different environment or ASLR | Gdb disables ASLR by default. Re-print the address after each restart |
| Program exits or behaves differently in gdb | `ptrace(PTRACE_TRACEME)` or timing check | Use the bypass techniques from earlier units |

**Multi-stage example (a second teaching sample, [O]/[C]).** In `rt2`, two loops close at `0x11ec` and `0x1227`. After the first loop (`0x11ee`, which is `mov QWORD PTR [rbp-0x68],0x0`, a counter reset), the buffer holds this, with `\` a literal backslash **[C]**:

```text
_`hjvorjZno\b`nZc`m`x
```

It looks like text but is wrong. After the second loop (`0x1229`) it holds `demo{two_stages_here}` **[C]**.

**Stop and re-triage if:**

- After 60 minutes you have no buffer address, or
- The decoded buffer is still garbage after you have moved the break past the last backward jump you can find.

If you cannot run the binary at all, **reimplement the decoder** (ch07.it04). You already have the blob address, length and key rule from the trace.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Part A (unassisted).** You are studying `rt2` with only `objdump` and gdb. Facts from your disassembly **[O]**: two backward jumps, `0x11ec → 0x11b7` and `0x1227 → 0x11f8`. The instruction after the first jump is `mov QWORD PTR [rbp-0x68],0x0`, and after the second it is `cmp DWORD PTR [rbp-0x74],0x1`. You break at `0x11ee` and `x/s $rbp-0x50` prints `_`hjvorjZno\b`nZc`m`x`.  
> (a) Is that the secret? (b) What do you do next, and at which address? (c) How do you verify? (d) What stop-and-re-triage condition applies?
>
> **Part B (transfer).** In a different binary, a loop decodes byte `i`, compares it to `argv[1][i]` immediately, and exits on the first mismatch. A complete plaintext buffer never exists. Why does "break after the decode loop" fail, and what do you do instead?

> [!check]- Answer & Why  
> **A.** (a) No. It is the output of stage 1 only. The characters are the plaintext shifted down by 5 (`d`, `0x64`, appears as `_`, `0x5f`). (b) The counter reset at `0x11ee` marks a second loop. Continue, break at `0x1229` (the first instruction after the second `jb`), and run `x/s $rbp-0x50`. Expected `demo{two_stages_here}` **[C]**. (c) `./rt2 'demo{two_stages_here}'; echo $?` gives `0` **[O]**. (d) The decoded buffer is still garbage past the first loop's exit, so search for another writer before spending the rest of the timebox.
>
> **B.** There is no moment when the whole secret sits in memory, so there is nothing to dump. Instead, stop at the compare instruction each iteration and read the expected byte from the register that holds it (ch06.it01). A gdb command list on that breakpoint can print it. You can force the flags (`set $eflags`) so the loop continues past each mismatch and one run yields every expected byte (**[Inference]**, no output claimed). Alternatively reimplement the decoder offline (ch07.it04). The per-position brute-force approach from earlier units also works, but it costs one run per character.

### Retention Anchors

**Decision triggers**

- The compare reads a stack or heap slot, and `.rodata` / `.data` has no string for it → the secret is built at runtime.
- Find the writer with a watchpoint, then break on the first instruction *after* its backward jump.
- A counter reset right after a loop exit → another stage.

**Invariants**

- Plaintext exists only after its last writer runs. Every buffer read has a timestamp.
- A `strings` miss means "not stored as a printable run". It never means "not producible".
- Verify with a pass/fail oracle (exit status), not by whether the text looks right.

**Error traps**

- Dumping one instruction too early (FactCheck: the missing `}`).
- Dumping mid-loop and guessing the tail.
- Treating the blob as a single-byte XOR when the key depends on `i`.
- Trusting addresses from a writeup instead of your own `objdump`.
- Submitting a suffix from another account's run.

**Next:** ch08.it03 — Bytecode Targets: Python, Java and .NET Under the Same Triage.
