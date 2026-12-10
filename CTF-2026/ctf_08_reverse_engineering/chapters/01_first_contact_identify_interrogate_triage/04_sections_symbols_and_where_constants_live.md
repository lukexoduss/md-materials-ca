## Sections, Symbols and Where Constants Live

> [!note] Run provenance (read once)  
> The lab binaries below (`chk`, `chk2`) are **author-built teaching binaries**, not retired challenges. Every output block was produced by running the command on **Ubuntu 24.04, binutils 2.42, gcc 13.3.0**. Your target environment is Debian 12 with binutils 2.40. The flags used here (`-S`, `-s`, `-h`, `-W`, `-j`) exist in 2.40. Column layout should match, but section numbers and addresses may differ with gcc 12.2 [Inference]. Compare the *shape* of the output, not the exact numbers. A retired-challenge pointer for extra practice is at the end of the Contrasting Cases section.

### Advance Organizer

**Where this fits.** Unit ch01.it02 told you what kind of file you hold (ELF, stripped or not). Unit ch01.it03 let you interrogate it by running it (`strings`, `ltrace`, `strace`). This unit covers what to do when the interrogation comes back empty and the flag check is still somewhere in the file.

**The problem it solves.** `strings` found nothing, `ltrace` showed no `strcmp` with the answer, and you still need to find the hard-coded bytes the program compares against. That means knowing *where in the file* constants live and how to dump them.

**Four terms, pre-trained:**

- **Section**: a named, labelled byte range inside the single ELF file. It is a label on a range, not a separate file.
- **`.text`**: the machine instructions (code).
- **`.rodata`**: read-only data, i.e. constants the program may read but never change.
- **`.data` / `.bss`**: `.data` holds variables that start with a non-zero value. `.bss` holds variables that start as all zeros, and the file stores only its size, not its bytes.

You will also meet two tools: `readelf -S` (the section list) and `objdump -s` (a hex dump of a section).

**Why no register trace here.** Your course rule is that assembly is read from worked traces. Registers and instruction decoding begin in ch02. The line-by-line annotated trace in this unit is therefore a trace of *bytes in a dump*, which is the same reading habit applied one layer down.

### Entry Prediction

The next block is the source of the lab program. It stores the 8-character flag in a table where **each character occupies 4 bytes** (a 32-bit integer per character). Only the text `CTF{lab}` is the "secret".

```c
// chk.c — author-built lab, NOT a retired challenge
#include <stdio.h>
#include <string.h>
#include <stdint.h>
static const uint32_t table[] = {                 /* const -> read-only data */
    0x00000043, 0x00000054, 0x00000046, 0x0000007b,
    0x0000006c, 0x00000061, 0x00000062, 0x0000007d, 0x00000000 };
int  attempts = 3;      /* non-const, starts non-zero -> .data */
char scratch[64];       /* starts all zero            -> .bss  */
int check(const char *s) {
    size_t i;
    for (i = 0; table[i] != 0; i++)
        if ((uint32_t)(unsigned char)s[i] != table[i]) return 0;
    return s[i] == 0;
}
int main(int argc, char **argv) {
    if (argc < 2) { puts("usage: chk <flag>"); return 2; }
    if (check(argv[1])) { puts("ok"); return 0; }
    puts("no"); return 1;
}
```

> [!question] Predict before you read on  
> `strings -n 4 chk` is run on the compiled binary (`-n 4` means "print runs of at least 4 printable characters"). (a) Will `CTF{lab}` appear? (b) In which section's bytes do you expect the table to sit: `.text`, `.rodata`, `.data` or `.bss`? Commit to both answers.
>
> > [!check]- Answer & Why  
> > (a) **No.** Observed: `strings -n 4 chk | grep -n -i -E 'CTF|lab'` printed nothing and exited with status 1 (no match). Each character is stored as `43 00 00 00`, so the longest printable run is 1 character, below the 4-character minimum. (b) **`.rodata`**. The table is `const`, so the compiler places it in read-only data. If you picked `.data`, the reasoning was close but missed `const`. A non-const initialised variable goes in `.data`, and `attempts` is the one that does.

### Intuition to Formalism (Concreteness Fading)

#### Step 1. Concrete: a floor plan of one building

Think of the ELF file as one building with a floor plan. The plan lists rooms by name with a start position and a size. `.text` is the machine room, `.rodata` the locked archive, `.data` the whiteboard room (it has writing on it, and you may rewrite it), and `.bss` an *empty* room marked on the plan but never furnished. It is one building, and the plan is how you walk to a room.

#### Step 2. Representational: the real plan

```bash
# base: ubuntu:24.04 (author run) | binutils 2.42 | cmd: readelf -SW chk | grep -E ...
readelf -SW chk | grep -E 'Nr|\.text|\.rodata|\.data|\.bss|\.symtab'
```

```text
  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al
  [16] .text             PROGBITS        0000000000001060 001060 0001da 00  AX  0   0 16
  [18] .rodata           PROGBITS        0000000000002000 002000 00005c 00   A  0   0 32
  [25] .data             PROGBITS        0000000000004000 003000 000014 00  WA  0   0  8
  [26] .bss              NOBITS          0000000000004020 003014 000060 00  WA  0   0 32
  [28] .symtab           SYMTAB          0000000000000000 003048 0003c0 18     29  19  8
```

| Column | Meaning (everything is hexadecimal) |
| --- | --- |
| **Address** | Where the section is placed in the program's own numbering. |
| **Off** | Byte position of the section **inside the file on disk**. |
| **Size** | Length of the section in bytes. |
| **Flg** | `A` = loaded when the program runs, `W` = writable, `X` = executable. |

Three things to read from this table:

- `.rodata` has flags `A` only, so it is not writable or executable. That fits constants.
- `.data` has `WA`, so it is writable.
- `.bss` has type `NOBITS` and **Off `003014`, the same Off as the next section `.comment`**. It consumes zero bytes of file, which is why you can never dump `.bss` content from disk.

```mermaid
graph TD
  F["ELF file on disk: 16088 bytes, ONE file"] --> H["Header: entry point 0x1060 + section list"]
  F --> T[".text AX: code"]
  F --> R[".rodata A: read-only constants - the table lives here"]
  F --> D[".data WA: initialised variables - attempts lives here"]
  F --> B[".bss WA NOBITS: size only, zero bytes in the file"]
  F --> S[".symtab + .strtab: names. strip deletes these two"]
  T -. "labels on ranges, not separate files" .- R
```

#### Step 3. Abstract: the rule

$$
\text{file offset of an address} = \text{Off} + (\text{address} - \text{Addr})
$$

with `Off` and `Addr` taken from the section that contains the address.

For `.rodata`, `Off = Addr = 0x2000`, so address and file offset coincide. For `.data`, `Addr = 0x4000` but `Off = 0x3000`, so they differ by `0x1000`. Do not assume they match. Compute the offset whenever you pull bytes out with a tool that works on file offsets (like `xxd -s`).

### Worked Example: reading the dump line by line

**Trigger artifact:** `strings` was silent, yet the program prints `ok` for the right input. The constant must be in the file in a form `strings` can't see.

**Alternatives rejected, and why:**

- `strings -n 1`: observed 467 non-empty lines, mostly noise. Keep it for a last resort.
- `ltrace`: the source shows `check` makes no library call that carries the answer, so the library-call oracle has nothing to show. (`ltrace` is also not installed in the author sandbox.)
- A debugger: not yet introduced (ch02), and not needed.
- **Chosen:** read the section list, then dump the one section that should hold constants.

```bash
# base: ubuntu:24.04 (author run) | binutils 2.42 | cmd: objdump -s -j .rodata chk
objdump -s -j .rodata chk
```

```text
Contents of section .rodata:
 2000 01000200 00000000 00000000 00000000  ................
 2010 00000000 00000000 00000000 00000000  ................
 2020 43000000 54000000 46000000 7b000000  C...T...F...{...
 2030 6c000000 61000000 62000000 7d000000  l...a...b...}...
 2040 00000000 75736167 653a2063 686b203c  ....usage: chk <
 2050 666c6167 3e006f6b 006e6f00           flag>.ok.no.
```

**Annotated trace of line `2020`:**

| Piece | Reading | Why |
| --- | --- | --- |
| `2020` | Address of the first byte on this line. | In `.rodata`, `Off = Addr`, so this is also file offset `0x2020`. |
| `43000000` | Four bytes in **address order**: `43`, `00`, `00`, `00`. | The lowest address is printed first. |
| (value) | Little-endian: least significant byte first, so the value is `0x00000043`. | Re-read bytes right-to-left to get the number. |
| `0x43` | ASCII `C`. | ASCII table lookup. |
| `54000000`, `46000000`, `7b000000` | `0x54`=`T`, `0x46`=`F`, `0x7b`=`{`. | Same pattern. |
| `C...T...F...{...` | The right-hand ASCII column, where `.` stands for any non-printable byte. | This is exactly what `strings` sees: one letter, three dots, one letter. |

`objdump` splits each line into 4-byte groups purely for display. That grouping does **not** tell you the array's element width. You find the element width by noticing the repeating stride (`43 00 00 00 | 54 00 00 00`).

The first `0x20` bytes of `.rodata` are not ours, so start reading where the ASCII column first shows a flag-like letter. The row `2040` shows `00000000` (the terminator word) and then ordinary text (`usage: chk <flag>`), which `strings` *did* see.

**Extract and decode** (reading Python at audit level, running it as given):

```bash
# base: ubuntu:24.04 (author run) | python3 (system) | reads file offset 0x2020, 9 words
python3 - <<'EOF'
d=open('chk','rb').read()
base=0x2020
words=[int.from_bytes(d[base+4*i:base+4*i+4],'little') for i in range(9)]
print(words)
print(''.join(chr(w) for w in words if w))
EOF
```

```text
[67, 84, 70, 123, 108, 97, 98, 125, 0]
CTF{lab}
```

The `'little'` argument is the little-endian step. Reading the same bytes as big-endian would give `0x43000000`, a number far outside the ASCII range, which is a fast sanity check that you chose the right order. Verify with the program itself:

```bash
./chk 'CTF{lab}'; echo "exit=$?''; ./chk 'CTF{lac}'; echo ''exit=$?"
```

```text
ok
exit=0
no
exit=1
```

**Stop and re-triage if** you have not found a candidate array in `.rodata` or `.data` within **15 minutes**. Suspect the bytes are *built at runtime* (ch08.it02) and switch to the dynamic tools in ch02. Total novice timebox: **40 minutes** (about 10 to read the section list, 15 to locate, 10 to decode, 5 to verify).

### First-Principles Mechanism & Misconceptions

**Why the layout exists.** The compiler sorts every item by what the program may do with it. Instructions are executed, so they go in an executable range. Constants are never written, so they go in a range the loader can mark read-only. Initialised variables need their starting value stored in the file, so they go in a writable range that carries bytes. Zero-initialised variables need no stored bytes, so `.bss` keeps only a size. This sorting is why a constant array is *findable*: it sits in a predictable range with a predictable name.

**Boundary condition.** If the check builds its answer in code (computes it or assembles it byte by byte), no array exists in any section. That is the 15-minute re-triage signal above.

#### Misconception 1: code and data are separate files

> [!question] Predict → Refute  
> Your belief: "The program's constants are stored apart from its code." Use only `readelf -SW` and the `Section to Segment mapping` below to decide. Do `.text` and `.rodata` sit in the same file? What would you expect to see if they were in two files?
>
> > [!check]- Answer & Why  
> > **Refuted.** The `Off` column places `.text` at `0x1060` and `.rodata` at `0x2000` in the same 16088-byte file (`ls -l`: `chk` is 16088 bytes). The mapping below also lists both in one loadable layout, with different permissions:
> >
> > 
> >
> > ```text
> > # base: ubuntu:24.04 (author) | binutils 2.42 | cmd: readelf -lW chk (tail)
> >    03     .init .plt .plt.got .plt.sec .text .fini      (flags R E)
> >    04     .rodata .eh_frame_hdr .eh_frame               (flags R)
> >    05     .init_array .fini_array .dynamic .got .data .bss   (flags RW)
> > ```
> >
> > **Repair:** "code" and "data" are *labels with permissions* on byte ranges of one file. If they were separate files you would need an `Off` for each file, and there would be no single section table.

#### Misconception 2 (the failed path): a stripped binary has no function boundaries

**Wrong hypothesis:** "`strip` removes everything useful, so a stripped binary is one undifferentiated blob of bytes and I can't tell where anything starts."

> [!question] Predict → Refute  
> You hold `chk_s` (made with `cp chk chk_s && strip chk_s`). Name two independent things in the file that still point at code locations, then run the evidence below and check your list.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```bash
> > # base: ubuntu:24.04 (author run) | binutils 2.42
> > nm chk_s; readelf -h chk_s | grep Entry
> > objdump -d --no-show-raw-insn chk_s | grep -E 'call +[0-9a-f]+ '
> > readelf -sW chk | grep -E '0000000000001149|0000000000001090'
> > ```
> >
> > 
> >
> > ```text
> > nm: chk_s: no symbols
> >   Entry point address:               0x1060
> >     1122:	call   1040 <__cxa_finalize@plt>
> >     1127:	call   1090 <puts@plt+0x40>
> >     11eb:	call   1050 <puts@plt>
> >     1205:	call   1149 <puts@plt+0xf9>
> >     1218:	call   1050 <puts@plt>
> >     122e:	call   1050 <puts@plt>
> >      4: 0000000000001090     0 FUNC    LOCAL  DEFAULT   16 deregister_tm_clones
> >     35: 0000000000001149   127 FUNC    GLOBAL DEFAULT   16 check
> > ```
> >
> > 1. **The header's entry point**, `0x1060`, equals the start of `.text` in the section table. The program's start is stored in the header, not in the symbol table.
> > 2. **Call targets.** In this check, read the hex number after `call` only as "code at the left address hands control to this address" (what `call` does mechanically is ch02 to ch04). Target `1149` is called from `1205`, and the *unstripped* symbol table says `1149` is `check`, 127 bytes long. So the function start is recoverable even though its name is gone.
> >
> > **Caveats.** The `<puts@plt+0xf9>` label is objdump's "nearest known name plus offset", so it is misleading. Trust the number, not the label. Names that the dynamic linker needs (`puts`, `__libc_start_main`) survive in `.dynsym`. Not every function appears as a direct target: `main` at `0x11c8` is handed to `__libc_start_main` from the entry code through an indirect call, so it never shows as a bare number [Inference]. **Repair:** `strip` deletes `.symtab` and `.strtab` (names and sizes); it does not touch layout, entry point or call targets.

### Contrasting Cases

| Case | What the dump shows | Why `strings -n 4` fails or works | Decision it triggers |
| --- | --- | --- | --- |
| **A. 32-bit-per-character array** (`chk`, `.rodata` at `0x2020`) | `43 00 00 00 54 00 00 00 ...` | Fails: NULs interleave, longest run is 1. | Stride-4 pattern → read as little-endian 32-bit words. |
| **B. XOR-encoded bytes** (`chk2`, stripped; real dump below) | `19 0e 1c 21 22 35 28 27` | Fails: mostly non-printable (`0x19`, `0x0e`, `0x1c`), `!` is printable but one char alone. Observed: `strings -n 4 chk2 | grep -c -E 'CTF|xor'` printed `0`. | Not a text run → suspect a per-byte transform; test the known `CTF{` prefix (XOR is its own inverse). |
| **C. Initialised variable** (`attempts` in `.data`) | `03 00 00 00` | n/a (not text) | Writable range, value stored in the file → read it directly. |
| **Non-example: `.bss`** (`scratch`) | Nothing: type `NOBITS`, Off `0x3014` equals the next section's Off. | Nothing to see. | Don't hunt for bytes here; it's zeros created at load time. |

A side route for Case A only: `strings -e L chk` (32-bit little-endian character mode) did print `CTF{lab}` in the author run. Rejected as the *primary* method because it only works when the layout is exactly 4 bytes per character. Dumping the section works for any layout, including Case B.

```bash
# base: ubuntu:24.04 (author run) | binutils 2.42 | chk2 built from chk2.c, then strip chk2
readelf -SW chk2 | grep -E '\.text|\.rodata|\.data|\.bss'
objdump -s -j .rodata chk2
```

```text
  [16] .text             PROGBITS        0000000000001080 001080 000185 00  AX  0   0 16
  [18] .rodata           PROGBITS        0000000000002000 002000 000010 00   A  0   0  8
  [25] .data             PROGBITS        0000000000004000 003000 000010 00  WA  0   0  8
  [26] .bss              NOBITS          0000000000004010 003010 000008 00  WA  0   0  1
Contents of section .rodata:
 2000 01000200 00000000 190e1c21 22352827  ...........!"5('
```

**Extra practice (retired material; verify before relying).** A public writeup on CTFtime describes a challenge named "Hidden Strings" whose binary shows almost nothing useful under `strings`, with the flag logic driven by a table in `.rodata`. The event name and whether the binary is still archived are not stated in the excerpt I saw [Unverified]. Check CTFtime's writeup page (`https://ctftime.org/writeup/40403`) before planning around it. Apply the 15-minute rule there too. [ctftime](https://ctftime.org/writeup/40403)

### Faded Example

Locate `attempts` (declared `int attempts = 3;`) using the Off formula. The symbol table says it sits at address `0x4010` in `.data` (`readelf -sW chk`, `attempts` is `OBJECT`, size 4, section index 25).

> [!question] Fill in the steps
>
> 1. Which section holds `0x4010`, and what are its `Addr` and `Off`?
> 2. Compute the file offset.
> 3. The 4 bytes at that offset are `03 00 00 00`. What is the value, and which concept from ch00.it03 did you use?
>
> > [!check]- Answer & Why
> >
> > 1. `.data`: `Addr = 0x4000`, `Off = 0x3000`.
> > 2. $0x3000 + (0x4010 - 0x4000) = 0x3010$. Observed: `xxd -s 0x3010 -l 4 chk` printed `00003010: 0300 0000`.
> > 3. Little-endian: the least significant byte comes first, so `03 00 00 00` is the 32-bit value $3$. Using the raw address `0x4010` as the file offset would have read the wrong bytes (or none), which is the mistake the formula prevents.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back: name the four sections in this unit, say what each holds, and state which one has no bytes in the file.
>
> > [!check]- Answer & Why  
> > `.text` = code; `.rodata` = read-only constants; `.data` = initialised writable variables; `.bss` = zero-initialised variables. `.bss` has no bytes in the file because its contents are all zeros, so storing only the size (type `NOBITS`) is enough. The loader creates the zeros.

> [!question] 2. Discrimination  
> You dump `.rodata` and see `70 69 63 6f 43 54 46 7b` as one contiguous run, then later see `19 0e 1c 21`. Which of the two would `strings -n 4` have shown, and what does each pattern make you do next?
>
> > [!check]- Answer & Why  
> > The first (`pico` then `CTF{`, all printable ASCII, 8 in a row) is shown; read it directly. The second is not shown: most bytes are non-printable, and the printable `!` is one lone character. Run the prefix test: XOR the first bytes with the known `CTF{` and see whether one key fits all four.

> [!question] 3. Novel transfer (real run)  
> `chk2` is stripped and `strings` finds nothing. Using only the `.rodata` dump in the Contrasting Cases section, recover the flag. The first `0x8` bytes of `.rodata` are not ours. The flag has 8 characters.
>
> > [!check]- Answer & Why  
> > The array starts at `0x2008`: `19 0e 1c 21 22 35 28 27`. The known plaintext starts `CTF{`, so $0x19 \oplus 0x43 = 0x5a$. Check against the other three: $0x0e \oplus 0x54 = 0x5a$, $0x1c \oplus 0x46 = 0x5a$, $0x21 \oplus 0x7b = 0x5a$, so the key is the one byte `0x5a`. Because XOR is its own inverse, applying `0x5a` to every byte decodes it. Result: `CTF{xor}`. The real run `./chk2 'CTF{xor}'; echo $?` printed `0`, which confirms it. If one key had *not* fit all four, the next step would be a brute force over the 256 possible keys, with printable ASCII as the validity predicate.

> [!question] 4. Spiral link  
> (a) From ch00.it03: in `.rodata`, would `0x0000007b` stored as a 32-bit little-endian integer appear in the dump as `7b000000` or `0000007b`? (b) From ch01.it03: give one reason `strings` is a poor way to confirm the flag is *absent* from a binary.
>
> > [!check]- Answer & Why  
> > (a) `7b000000`: the least significant byte is stored at the lowest address, so it is printed first. (b) `strings` only reports runs of printable characters of at least the minimum length, so interleaved NULs (Case A) and non-printable encodings (Case B) hide a flag from it. Silence means "no long printable run", not "no flag".

### Retention Anchors

**Primitives**

- A section is a labelled byte range in one ELF file. `readelf -SW` lists them; `objdump -s -j NAME` dumps one.
- `.text` code (`AX`), `.rodata` read-only constants (`A`), `.data` initialised variables (`WA`), `.bss` size-only zeros (`NOBITS`, `WA`).
- File offset = `Off` + (address − `Addr`).
- A symbol table (`.symtab`) is an index of names; `strip` deletes the index, not the data or the code.

**Causal edges**

- Interleaved NULs or non-printable bytes → no long printable run → `strings` silent → dump the section instead.
- Constant array → stride pattern in the dump → read bytes in little-endian order → decode.
- No array in any section after 15 minutes → bytes are built at runtime → re-triage to ch08.it02 / ch02 tools.

**Refuted misconceptions**

- "Code and data are separate files" → refuted: sections are labelled ranges of one file (`Off` column, one file size).
- "A stripped binary has no function boundaries" → refuted: entry point in the header and call targets survive; only names and sizes go.
