## Examining Memory: x/ Formats, Endianness and the Load Base

### Advance Organizer

**Where you are.** Chapter 2 gave you gdb as a microscope: break, run, step, inspect (ch02.it01). This unit teaches you to *read memory* with it. You already know from ch00.it03 that a 32-bit integer is stored with its least significant byte at the lowest address. Now you will watch that happen in a live process, and meet the problem that stops most beginners' first scripts: **the address you see in one run is not the address you will see in the next.**

**Problem solved.** You have an unseen binary and you want to read a constant, such as a key table or an expected-flag buffer. You need (a) a way to look at the same bytes three ways, and (b) a way to turn "where the file says it is" into "where it is right now."

**Artifact and honesty note.**

- **Artifact:** `lens.c`, a 7-line program I wrote and compiled for this unit. It is not a retired CTF binary. I chose this deliberately: addresses under ASLR are machine- and run-specific, so no archived challenge's printed addresses would reproduce on your machine, and I will not invent output for one. The *method* below applies unchanged to any retired PIE crackme you pick from an archive.
- **Environment I actually ran:** Ubuntu 24.04.5, gcc 13.3.0, gdb 15.1. **[Unverified]** The packet specifies Debian 12 with gdb 13.1. I did not run that image, so your exact addresses and gdb banner lines may differ. The command syntax used here is long-standing gdb behaviour **[Inference]**.
- **Your base image:** `debian:12`, then `apt install gdb gcc binutils file`. All tools are free; nothing needs hardware. **[Unverified]** If gdb prints a warning about being unable to disable address space randomization inside Docker, re-run the container with `--cap-add=SYS_PTRACE --security-opt seccomp=unconfined`. I did not test Docker here.
- **Timebox:** 50 minutes for a novice. **Stop and re-triage if** your base arithmetic disagrees with gdb twice: recheck the PIE flag with `readelf -h BINARY | grep Type` before doing anything else.

New words, defined once:

- **Load base** is the address at which the loader placed the start of your executable in the process's memory this time.
- **PIE** (position-independent executable) is a binary built so it can be placed at any base. `file` calls it `pie executable`; `readelf -h` calls it `DYN`.
- **ASLR** (address space layout randomization) is the OS feature that picks a different base on each run.

> [!question] Entry Prediction  
> `readelf -s lens` says the symbol `blob` is at `0x2010`. Inside gdb, stopped at `main`, you type `x/4xb 0x2010`. **Predict:** does gdb show the four bytes `4b 45 59 3a`, show different bytes, or refuse? Then say in one sentence what number you would have to type instead.
>
> > [!check]- Answer & Why  
> > It **refuses**: `Cannot access memory at address 0x2010` (observed, see below). The `0x2010` in the file is not an address in the running process. It is a distance from wherever the loader put the file's first byte. The address to type is **load base + 0x2010**. In my gdb run the base was `0x555555554000`, so `0x555555554000+0x2010` = `0x555555556010`, and that address did show `4b 45 59 3a`.

---

### Concrete-to-Abstract Model

**Concrete case.** Here is the whole artifact. Compile it as a PIE (the default on Debian and Ubuntu) and keep symbols:

```c
/* lens.c */
#include <stdio.h>
const unsigned char blob[16] = {'K','E','Y',':', 0x78,0x56,0x34,0x12,
                                0xef,0xbe,0xad,0xde, 'o','k',0x00,0x00};
int main(void) {
    printf("blob lives at %p\n", (const void *)blob);
    return 0;
}
```

```bash
# Debian 12 / Kali. Packages: gcc, binutils (readelf), file, gdb
gcc -O0 -g0 -pie -fPIE -o lens lens.c
```

**Step 1: static facts (no process running).** Observed on my machine:

```text
$ readelf -h lens | grep Type
  Type:                              DYN (Position-Independent Executable file)
$ readelf -S -W lens | grep -E '\.rodata|\.data'
  [18] .rodata  PROGBITS  0000000000002000 002000 000032 ...
  [25] .data    PROGBITS  0000000000004000 003000 000010 ...
$ readelf -s -W lens | grep ' blob'
    21: 0000000000002010    16 OBJECT  GLOBAL DEFAULT   18 blob
```

Reading this the way an operator does: `DYN` means PIE, so every address in the file is relative. `blob` is in section 18, `.rodata` (read-only data, from ch01.it04), at `0x2010`. Because `blob` is `const`, the compiler put it there instead of `.data`.

**Step 2: three lenses on the same 16 bytes.** `x/NFU ADDRESS` means: show **N** units, in format **F**, of size **U**. Formats: `x` hex, `s` string. Sizes: `b` byte (1), `w` word (4), `g` giant (8). Observed in gdb 15.1 at the `main` breakpoint:

```text
(gdb) x/16xb &blob
0x555555556010 <blob>:   0x4b 0x45 0x59 0x3a 0x78 0x56 0x34 0x12
0x555555556018 <blob+8>: 0xef 0xbe 0xad 0xde 0x6f 0x6b 0x00 0x00
(gdb) x/4xw &blob
0x555555556010 <blob>:   0x3a59454b  0x12345678  0xdeadbeef  0x00006b6f
(gdb) x/2xg &blob
0x555555556010 <blob>:   0x123456783a59454b  0x00006b6fdeadbeef
(gdb) x/s &blob
0x555555556010 <blob>:   "KEY:xV4\022\357\276\255\336ok"
```

(`x/4gx` would print 4 × 8 = 32 bytes, running past `blob` into its neighbour. Always compute N × size to match the span you mean.)

<svg xmlns="http://www.w3.org/2000/svg" width="100%" viewBox="0 0 680 300" role="img">  
<title>(svg_diagram) The same 16 bytes at 0x...6010 read as bytes, 4-byte words, 8-byte giants</title>  
<g font-family="monospace" font-size="12" fill="currentColor" stroke="currentColor" stroke-width="1">  
<text x="4" y="20">address</text>  
<text x="80" y="20">+0</text><text x="120" y="20">+1</text><text x="160" y="20">+2</text><text x="200" y="20">+3</text>  
<text x="240" y="20">+4</text><text x="280" y="20">+5</text><text x="320" y="20">+6</text><text x="360" y="20">+7</text>  
<text x="400" y="20">+8</text><text x="440" y="20">+9</text><text x="480" y="20">+a</text><text x="520" y="20">+b</text>  
<text x="560" y="20">+c</text><text x="600" y="20">+d</text><text x="640" y="20">+e/f</text>  
<text x="4" y="52">x/16xb</text>  
<text x="80" y="52">4b</text><text x="120" y="52">45</text><text x="160" y="52">59</text><text x="200" y="52">3a</text>  
<text x="240" y="52">78</text><text x="280" y="52">56</text><text x="320" y="52">34</text><text x="360" y="52">12</text>  
<text x="400" y="52">ef</text><text x="440" y="52">be</text><text x="480" y="52">ad</text><text x="520" y="52">de</text>  
<text x="560" y="52">6f</text><text x="600" y="52">6b</text><text x="640" y="52">00 00</text>  
<text x="4" y="82">ASCII</text>  
<text x="80" y="82">K</text><text x="120" y="82">E</text><text x="160" y="82">Y</text><text x="200" y="82">:</text>  
<text x="240" y="82">x</text><text x="280" y="82">V</text><text x="320" y="82">4</text><text x="360" y="82">.</text>  
<text x="560" y="82">o</text><text x="600" y="82">k</text>  
<rect x="74" y="100" width="164" height="30" fill="none" />  
<rect x="238" y="100" width="164" height="30" fill="none" />  
<rect x="402" y="100" width="164" height="30" fill="none" />  
<rect x="566" y="100" width="104" height="30" fill="none" />  
<text x="4" y="120">x/4xw</text>  
<text x="90" y="120">0x3a59454b</text><text x="254" y="120">0x12345678</text><text x="418" y="120">0xdeadbeef</text><text x="582" y="120">0x00006b6f</text>  
<rect x="74" y="150" width="328" height="30" fill="none" />  
<rect x="402" y="150" width="268" height="30" fill="none" />  
<text x="4" y="170">x/2xg</text>  
<text x="90" y="170">0x123456783a59454b</text><text x="418" y="170">0x00006b6fdeadbeef</text>  
<text x="4" y="210">Rule: a word/giant is printed most-significant byte FIRST,</text>  
<text x="4" y="228">but the byte at the LOWEST address is its LEAST significant byte.</text>  
<text x="4" y="246">So 4b 45 59 3a (low to high address) prints as 0x3a59454b.</text>  
<text x="4" y="276">x/s stops at the first 00 byte (after "ok"); \022 etc. are non-printable bytes in octal.</text>  
</g>  
</svg>

**Invariant (the one thing to keep):**

$$
\text{runtime address} = \text{load base} + \text{link-time address}
$$

where the link-time address is what `readelf -s` shows for a PIE, and the load base is the start of the first mapping of your binary in `info proc mappings`.

> [!warning] Correction to a common shorthand  
> "Base plus *file offset*" is only right when the section's address equals its file offset. Here `.rodata` has address `0x2000` and file offset `0x2000`, so they match. But `.data` has address `0x4000` and file offset `0x3000` (observed above). In gdb's mapping the data page sits at `0x555555558000` with offset `0x3000`: base + `0x4000` = `0x555555558000` ✓, base + `0x3000` = `0x555555557000` ✗. **Use the symbol or section *address*, not the file offset**, in the formula.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: find the base, compute the address, confirm it twice

**Step A: get the base from the live process.** Break at `main`, then list mappings. Observed (trimmed to the first rows):

```text
(gdb) break main
(gdb) run
(gdb) info proc mappings
      Start Addr           End Addr       Size     Offset  Perms  objfile
      0x555555554000     0x555555555000     0x1000        0x0  r--p   /tmp/w/lens
      0x555555555000     0x555555556000     0x1000     0x1000  r-xp   /tmp/w/lens
      0x555555556000     0x555555557000     0x1000     0x2000  r--p   /tmp/w/lens
```

*Why this step:* the loader maps the file in page-sized (`0x1000`) pieces. The first row has file offset `0x0`, so its Start Addr is where the file begins in memory: that is the load base, `0x555555554000`. The third row (offset `0x2000`, read-only) is where `.rodata` landed.

**Step B: do the arithmetic.**

| Quantity | Value | Source |
| --- | --- | --- |
| load base | `0x555555554000` | first mapping row |
| link-time address of `blob` | `0x2010` | `readelf -s` |
| sum | `0x555555556010` | base + `0x2010` |
| gdb's own answer | `0x555555556010` | `print &blob` |

They agree. Note `0x555555556010` is inside the third mapping row (`0x555555556000`–`0x555555557000`), which is a second consistency check.

**Step C: why gdb always showed the same base.** gdb turns ASLR **off** by default for the program it starts. Observed, two separate gdb sessions: both `0x555555556010`. And a native run with ASLR off (`setarch x86_64 -R ./lens`, two runs): both `0x555555556010`. So gdb's default matches a no-ASLR native run, and nothing else.

**Step D: turn ASLR on in gdb and re-check the arithmetic.** Observed, three runs with `set disable-randomization off`; the second column is `&blob` minus `0x2010`:

| Run | `&blob` | `&blob − 0x2010` (the base) |
| --- | --- | --- |
| 1 | `0x555df166c010` | `0x555df166a000` |
| 2 | `0x563cd2048010` | `0x563cd2046000` |
| 3 | `0x556db309b010` | `0x556db3099000` |

Three bases, but the **low 12 bits (`0x010`) never change** and the base always ends in `000`. That is the invariant at work: the base moves in whole pages, the offset inside the binary does not.

**Step E: native run, ASLR default** (the `printf` in `lens.c` exists for exactly this). Observed:

```text
$ ./lens
blob lives at 0x5564a62ab010
$ ./lens
blob lives at 0x55cf44049010
```

#### Decision record

| Artifact | Decision | Alternatives rejected, and why |
| --- | --- | --- |
| `readelf -h` shows `DYN`; `file` says `pie executable` | Treat every static address as base-relative | Reading `0x2010` as absolute: gdb refuses it (observed) |
| Need the base *now* | `info proc mappings`, first row with offset `0x0` | Guessing `0x555555554000`: true only when ASLR is off |
| Need a script to run natively | Have the target leak a pointer (here `printf`), or compute from a live base | Hard-coding gdb's address: see the failed path below |

#### Faded step

> [!question] Your turn  
> Using the `.data` row from `readelf -S` above (address `0x4000`, file offset `0x3000`), suppose a different variable `tbl` sits **`0x20` bytes into `.data`**, and the load base in some run is `0x555555554000`. Compute `tbl`'s runtime address. Which of the two section numbers did you use, and why would the other give a wrong answer?
>
> > [!check]- Answer & Why  
> > Link-time address of `tbl` = `0x4000 + 0x20 = 0x4020`. Runtime = `0x555555554000 + 0x4020 = 0x555555558020`. You must use the section **address** (`0x4000`), because the formula adds the base to a link-time *address*. Using the file offset (`0x3000`) gives `0x555555557020`, which lands in the previous (read-only) page, `0x555555557000`–`0x555555558000`, in the mappings above. You would read the wrong bytes, or none. If your number disagrees with gdb on a second attempt, re-triage as the timebox rule says: recheck the PIE flag first.

#### Misconception repair

**Wrong hypothesis (the failed path).** "The address `readelf` printed for `blob` (`0x2010`), or the address gdb printed for it (`0x555555556010`), is where `blob` is every time it runs."

**Evidence that kills it:**

1. `x/4xb 0x2010` in a live process: `Cannot access memory at address 0x2010`. The static number is not a runtime address.
2. A script that hard-codes `0x555555556010` (copied from gdb's default run) would hit the target only under a no-ASLR run. Native runs, observed above: `0x5564a62ab010`, then `0x55cf44049010`. Different on every run; the hard-coded value is wrong almost every time.
3. **Contrast** (observed): the same source built with `-no-pie` has `readelf -h` Type `EXEC`, `blob` at `0x402010`, and two native runs both print `0x402010`. In a non-PIE, static addresses *are* runtime addresses, which is why the misconception is easy to pick up: it is true for some binaries. The triage question is always "is it `DYN` or `EXEC`?"

**Corrected model.** A disassembler or symbol listing shows link-time addresses. For a PIE, a runtime address needs a load base, and the base is only knowable from the running process.

---

### Exit Check (Production & Transfer)

> [!question] Explain  
> In your own words: why do `x/4xw` and `x/16xb` show the same memory as `0x3a59454b` and `4b 45 59 3a`, and which of the two has the byte `0x3a` at the lowest address?
>
> > [!check]- Answer & Why  
> > Both show the same four bytes. The byte at the **lowest address** is `4b` in both; `0x3a` is at the highest of the four. A word is a number, and numbers are written most-significant digit first, while little-endian storage puts the *least* significant byte at the lowest address. `x/16xb` prints in address order; `x/4xw` assembles the four bytes into one number before printing, so the order appears reversed. This is the ch00.it03 rule, now observed live.

> [!question] Transfer  
> You are given an unknown PIE binary. `readelf -s` shows a symbol `expected` at `0x3040` in a read-only section. You break at `main` in gdb (default settings) and want its 16 bytes as hex bytes, then as a string. The first mapping row of the binary starts at `0x5555555dc000` with offset `0x0`. (a) Write the two `x/` commands. (b) A teammate runs the binary natively and gets a different `expected` address. Is that a contradiction? What single thing do they need?
>
> > [!check]- Answer & Why  
> > (a) Runtime address = `0x5555555dc000 + 0x3040` = `0x5555555df040`. Commands: `x/16xb 0x5555555df040` and `x/s 0x5555555df040` (or `x/16xb &expected` if the symbol is present; stripped binaries have no name, which is why the arithmetic matters). (b) Not a contradiction: their ASLR is on, so their load base differs; `expected` is still base + `0x3040`. They need **their** run's base (from the first mapping, or from a leaked pointer minus its link-time address). This is the recognition skill: if one number moves and the low 12 bits stay `040`, you are looking at a base shift.

---

### Retention Anchors

- **Primitives:** `x/NFU addr` (count, format `x`/`s`, size `b`/`w`/`g`); load base; link-time address; PIE (`DYN`) vs non-PIE (`EXEC`); ASLR.
- **Causal edges:** little-endian storage → word views print byte-reversed relative to byte views; PIE → addresses in `readelf` are offsets from a base; ASLR on → base differs per run, in whole pages (low 12 bits fixed); gdb defaults ASLR off → gdb's addresses match a `setarch -R` native run, not a normal native run.
- **Boundary conditions:** the formula uses section/symbol *addresses*, not file offsets (they differ for `.data` here); `-no-pie` (`EXEC`) binaries keep fixed addresses; `x/s` stops at the first `00`; `N × size` sets how many bytes you read.
- **Spiral links:** ch00.it03 (endianness, now observed); ch01.it04 (`blob` in `.rodata`, section addresses vs offsets).
- **Re-triage rule:** if the arithmetic disagrees with gdb twice, check `readelf -h` Type and the first mapping row before anything else.
