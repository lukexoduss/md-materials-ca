## Reading a Small C Program: Strings, Pointers, argv

**Timebox: 60 minutes for a novice.** Stop and re-triage if pointer arithmetic (`p[i]`) is still opaque after you have drawn two memory diagrams. The re-triage procedure is in the Intuition section.

> [!note] Provenance and environment  
> `check.c` is a toy program written for this course as a **ground-truth oracle**: we know every byte of its behaviour, so later traces can be checked against it. It is *not* a challenge artifact. Retired-challenge worked examples start once you have tools for examining unknown binaries.
>
> Every output below was observed on **Ubuntu 24.04.5, gcc 13.3.0 (package `gcc 4:13.2.0-7ubuntu1`), `xxd 2023-10-25` (package `2:9.1.0016-1ubuntu7.20`), Python 3.12.3, x86-64**. That was the environment available when this unit was written. The course image is Debian 12 with gcc 12.2. All text lines are deterministic, so they should be identical there [Inference — not run on Debian 12]. The two address lines in `ptr.c` differ on every run anyway.
>
> 
>
```bash
# Host: any machine with Docker.  Base image: debian:bookworm (Debian 12)
docker run --rm -it -v "$PWD":/w -w /w debian:bookworm bash
# inside the container:
apt-get update && apt-get install -y gcc xxd
gcc --version | head -1     # expect a 12.2.x line [Unverified: exact build string]
```
>
> No hardware or licensed tools are needed.

### Advance Organizer

**Where this fits.** In `ch00.it01` you learned that a byte is 8 bits written as two hex digits, and that ASCII maps a byte like `0x68` to the letter `h`. In `ch00.it03` you learned that a multi-byte number is stored with its *least significant byte at the lowest address*. This unit moves one level up. It reads the *source code* of a small program that checks a guess.

**The problem it solves.** Almost every flag checker, whatever it is written in, does the same three things:

1. It takes bytes from outside (your guess).
2. It compares them against bytes hidden inside.
3. It prints a verdict.

Later units give you only a compiled file with no source. You will then need an answer key for what those three things *look like*. This unit builds that key from three ideas:

| New idea | One-line meaning |
| --- | --- |
| String as a char array ending in a NUL | A run of bytes whose end is marked by the byte `0x00` |
| Pointer | A number that is the *address* of a byte; `p[i]` means "the byte at address `p + i`" |
| `argc` / `argv` | How the program receives the words you typed after its name |

**Time budget (60 min):** read and predict, 10; build and run, 10; two memory diagrams, 15; traces, 15; exit check, 10.

### Entry Prediction

Read this program once. It is 21 lines.

```c
 1  #include <stdio.h>
 2  #include <string.h>
 3
 4  int main(int argc, char **argv) {
 5      const char *secret = "hunter2";
 6      if (argc < 2) {
 7          printf("usage: %s <guess>\n", argv[0]);
 8          return 0;
 9      }
10      const char *guess = argv[1];
11      size_t n = strlen(secret);
12      printf("strlen(secret)=%zu strlen(guess)=%zu\n", n, strlen(guess));
13      int same = (strlen(guess) == n);
14      for (size_t i = 0; i < n && same; i++) {
15          if (guess[i] != secret[i]) {
16              same = 0;
17          }
18      }
19      puts(same ? "ACCEPT" : "REJECT");
20      return 0;
21  }
```

**Reading key** (these terms are not defined anywhere else, so read them now):

| Written | Means |
| --- | --- |
| `char` | one byte, treated as a character |
| `const char *x` | `x` holds an *address* of a char; `const` promises not to change the bytes there (explained below) |
| `size_t` | an unsigned whole number used for lengths and counts |
| `strlen(x)` | count the bytes starting at address `x` up to, but not including, the first `0x00` byte |
| `%s`, `%zu` | `printf` placeholders: `%s` is filled with text, `%zu` with a `size_t` number |
| `&&` | "and" |
| `c ? a : b` | `a` if `c` is non-zero, otherwise `b` |
| `return 0;` | finish `main` (the returned number is not used in this unit) |

You build it with `gcc -Wall -o check check.c`, which printed no warnings here.

> [!question] Entry Prediction  
> Commit to answers on paper before opening the check.  
> (a) What does `./check hunter2` print? What about `./check hunter` and `./check "hunter2 x"`?  
> (b) The text `hunter2` has seven letters. How many *bytes* does it occupy in memory?
>
> > [!check]- Answer & Why  
> > Observed output, one run per command:
> >
> > 
> >
> > ```
> > $ ./check hunter2        $ ./check hunter       $ ./check "hunter2 x"
> > strlen(secret)=7 strlen(guess)=7   strlen(secret)=7 strlen(guess)=6   strlen(secret)=7 strlen(guess)=9
> > ACCEPT                   REJECT                 REJECT
> > ```
> >
> > (The three runs are shown side by side for space; each printed its own two lines.)
> >
> > (b) is **8**, not 7. A string stores one extra byte, `0x00`, after the last letter. Most people predict 7. That extra byte is the whole idea of the next section.

### Intuition to Formalism (Concreteness Fading)

#### A. The bytes of a string

**Concrete.** Here are the real bytes. In `printf`, the escape `\0` writes the byte `0x00`.

```bash
# Debian 12 / Kali, package xxd; observed on Ubuntu 24.04, xxd 2023-10-25
$ printf 'hunter2'   | xxd
00000000: 6875 6e74 6572 32                        hunter2
$ printf 'hunter2\0' | xxd
00000000: 6875 6e74 6572 3200                      hunter2.
```

The first command shows 7 bytes. The second shows 8, and `xxd` draws the last one as `.` because `0x00` is not a printable character.

**Representational.** The picture below is what the program's `secret` refers to. The variable `secret` is *not* inside the row of boxes. It is a separate box that holds the address of box 0.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 650 200" role="img" font-family="monospace" font-size="14">  
<title>(svg_diagram) Byte layout of "hunter2": a pointer variable holding the address of byte 0, eight byte cells, strlen counting the seven bytes before the NUL</title>  
<rect x="6" y="70" width="96" height="44" fill="none" stroke="currentColor" />  
<text x="54" y="89" text-anchor="middle" fill="currentColor">secret</text>  
<text x="54" y="106" text-anchor="middle" fill="currentColor" font-size="11">(an address)</text>  
<line x1="102" y1="92" x2="136" y2="92" stroke="currentColor" />  
<polygon points="138,92 130,88 130,96" fill="currentColor" />  
<g fill="none" stroke="currentColor">  
<rect x="140" y="70" width="58" height="44" /><rect x="202" y="70" width="58" height="44" />  
<rect x="264" y="70" width="58" height="44" /><rect x="326" y="70" width="58" height="44" />  
<rect x="388" y="70" width="58" height="44" /><rect x="450" y="70" width="58" height="44" />  
<rect x="512" y="70" width="58" height="44" /><rect x="574" y="70" width="58" height="44" stroke-dasharray="4 3" />  
</g>  
<g fill="currentColor" text-anchor="middle">  
<text x="169" y="62">[0]</text><text x="231" y="62">[1]</text><text x="293" y="62">[2]</text><text x="355" y="62">[3]</text>  
<text x="417" y="62">[4]</text><text x="479" y="62">[5]</text><text x="541" y="62">[6]</text><text x="603" y="62">[7]</text>  
<text x="169" y="89">68</text><text x="231" y="89">75</text><text x="293" y="89">6e</text><text x="355" y="89">74</text>  
<text x="417" y="89">65</text><text x="479" y="89">72</text><text x="541" y="89">32</text><text x="603" y="89">00</text>  
<text x="169" y="106">h</text><text x="231" y="106">u</text><text x="293" y="106">n</text><text x="355" y="106">t</text>  
<text x="417" y="106">e</text><text x="479" y="106">r</text><text x="541" y="106">2</text><text x="603" y="106">NUL</text>  
<text x="169" y="134">p+0</text><text x="231" y="134">p+1</text><text x="293" y="134">p+2</text><text x="355" y="134">p+3</text>  
<text x="417" y="134">p+4</text><text x="479" y="134">p+5</text><text x="541" y="134">p+6</text><text x="603" y="134">p+7</text>  
<text x="355" y="178">strlen = 7: bytes before the first 0x00</text>  
<text x="603" y="178">stop</text>  
</g>  
<line x1="140" y1="154" x2="570" y2="154" stroke="currentColor" />  
<line x1="574" y1="154" x2="632" y2="154" stroke="currentColor" stroke-dasharray="4 3" />  
</svg>

**Abstract rules** (these are the invariants to carry forward):

1. **String.** A C string is consecutive bytes ending at the first `0x00`. Its length is the number of bytes *before* that byte. Its storage is length + 1.
2. **Pointer.** A pointer is a number: the address of one byte. `p[i]` means "read the byte at address `p + i`", and `*p` is the same as `p[0]`. For `char`, adding 1 to the address moves one byte.

#### B. argc and argv

**Concrete.** This program prints what the operating system handed it:

```c
#include <stdio.h>

int main(int argc, char **argv) {
    printf("argc = %d\n", argc);
    for (int i = 0; i < argc; i++) {
        printf("argv[%d] = \"%s\"\n", i, argv[i]);
    }
    printf("argv[argc] is %s\n", argv[argc] == NULL ? "NULL" : "not NULL");
    return 0;
}
```

```
$ ./argv hunter2                      $ ./argv "hunter2 x" b
argc = 2                              argc = 3
argv[0] = "./argv"                    argv[0] = "./argv"
argv[1] = "hunter2"                   argv[1] = "hunter2 x"
argv[argc] is NULL                    argv[2] = "b"
                                      argv[argc] is NULL
```

Quotes make the shell hand over `hunter2 x` as *one* word.

**Representational.**

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 190" role="img" font-family="monospace" font-size="14">  
<title>(svg_diagram) argv for "./check hunter2": three pointer slots, two pointing at NUL-terminated words, the last slot NULL</title>  
<g fill="none" stroke="currentColor">  
<rect x="20" y="30" width="110" height="36" /><rect x="20" y="70" width="110" height="36" /><rect x="20" y="110" width="110" height="36" />  
<rect x="300" y="30" width="200" height="36" /><rect x="300" y="70" width="200" height="36" />  
</g>  
<g fill="currentColor">  
<text x="30" y="53">argv[0]</text><text x="30" y="93">argv[1]</text><text x="30" y="133">argv[2] = NULL</text>  
<text x="310" y="53">"./check" 00</text><text x="310" y="93">"hunter2" 00</text>  
<text x="20" y="20" font-size="12">argc = 2 (slots 0..1 are real words)</text>  
<text x="150" y="165" font-size="12">each slot holds an address; the words are separate NUL-terminated strings</text>  
</g>  
<g stroke="currentColor">  
<line x1="130" y1="48" x2="296" y2="48" /><line x1="130" y1="88" x2="296" y2="88" />  
</g>  
<g fill="currentColor"><polygon points="298,48 290,44 290,52" /><polygon points="298,88 290,84 290,92" /></g>  
</svg>

3. **argv.** `argv` is a list of pointers, one per word. `argc` counts the words, including `argv[0]`, which is the program name *as you typed it*. `argv[1]` is the first word you supplied. The list ends with a `NULL` slot.

> [!tip] Diagram drill, and the re-triage condition  
> Draw these two diagrams by hand: (1) the eight boxes for `hunter2` with `p+0 … p+7` under them, and (2) the `argv` slots for `./check hunter3`.  
> **Stop and re-triage if** `p[i]` is still unclear after both. Re-triage means switching view: run `bytes.c` (next section), which prints each index next to its hex byte, and pair every `p[i]` with one printed row until the mapping is mechanical. If it is still opaque after 15 more minutes, write down the question and move on. `ch00.it05` is a Python solver and does not need pointers, but ch02–ch04 do, so come back before then.

### First-Principles Mechanism & Misconceptions

**Why strings work this way.** C has no "string" object. Memory is only bytes. "String" is a *convention*: whoever creates one writes the letters and then a `0x00`, and whoever consumes one (`strlen`, `puts`, `printf("%s")`) walks forward from the address until it meets `0x00`. Consequences:

- Length is not stored anywhere. It is *computed* by walking, so it costs time proportional to the length (the brute-force-cost intuition from CTF 01). That is why line 11 saves `n` once.
- The compiler does not check bounds. Reading `p[i]` past the `0x00` just reads whatever byte comes next. While authoring this unit I read one byte beyond the end of a two-letter argument and got an unrelated character (`I`), not an error. That value is meaningless and not repeatable.

#### Misconception 1: "A C string knows its own length"

**Predict.** Study this program, then commit to what `strlen` returns after `s[3] = 0` and whether the storage shrinks.

```c
#include <stdio.h>
#include <string.h>

int main(void) {
    char s[] = "hunter2";
    printf("strlen=%zu storage=%zu\n", strlen(s), sizeof s);
    for (size_t i = 0; i < sizeof s; i++) {
        printf("s[%zu] = 0x%02x\n", i, (unsigned char)s[i]);
    }
    s[3] = 0;
    printf("after s[3]=0: strlen=%zu text=%s\n", strlen(s), s);
    return 0;
}
```

> [!question] Predict  
> After `s[3] = 0;`, what does `strlen(s)` return, and what does `%s` print?
>
> > [!check]- Answer & Why (the refutation)  
> > Observed:
> >
> > 
> >
> > ```
> > strlen=7 storage=8
> > s[0] = 0x68   s[1] = 0x75   s[2] = 0x6e   s[3] = 0x74
> > s[4] = 0x65   s[5] = 0x72   s[6] = 0x32   s[7] = 0x00
> > after s[3]=0: strlen=3 text=hun
> > ```
> >
> > (The eight `s[i]` lines are shown two-per-row; the program printed one per line.)
> >
> > **Refute.** If the string "knew" its length, overwriting one byte could not change it from 7 to 3. The storage did not shrink: it is still 8 bytes, and bytes 4–7 (`e r 2 NUL`) are still there. The walk now simply stops sooner.  
> > **Repair.** `strlen` means "the distance from here to the first `0x00`".

#### Misconception 2 (the failed path): "`secret` holds the text `hunter2`"

**The wrong hypothesis.** A variable named `secret` that "contains" the password would print as letters and would not change between runs. **The evidence that kills it:**

```c
#include <stdio.h>

int main(void) {
    const char *p = "hunter2";
    printf("p      = %p\n", (const void *)p);
    printf("p + 1  = %p\n", (const void *)(p + 1));
    printf("*p     = %c (0x%02x)\n", *p, (unsigned char)*p);
    printf("p[1]   = %c\n", p[1]);
    printf("*(p+1) = %c\n", *(p + 1));
    return 0;
}
```

```
# run 1                       # run 2 (same binary, immediately after)
p      = 0x5604e3571004       p      = 0x557833145004
p + 1  = 0x5604e3571005       p + 1  = 0x557833145005
*p     = h (0x68)             *p     = h (0x68)
p[1]   = u                    p[1]   = u
*(p+1) = u                    *(p+1) = u
```

Four observations:

- `p` prints as a long hex *number*, not letters.
- That number is different on each run: the leading digits changed, the last three stayed `004`. The system chooses where to place the program each run; why is a later topic.
- `p + 1` is exactly one more than `p`.
- `*p` is a single byte, `0x68` (`h`), and `p[1]` and `*(p+1)` give the same byte.

**Repair.** `p` stores an *address*. `*p` follows the address to one byte. The text lives at the other end of the address, and the address, not the text, varies between runs.

### Contrasting Cases

**What does a "walk to the first 0x00" see?**

| # | Case | Bytes in memory (hex) | Walk result | Observed |
| --- | --- | --- | --- | --- |
| 1 | `char s[] = "hunter2"` | `68 75 6e 74 65 72 32 00` | 7 | `strlen=7 storage=8` |
| 2 | same storage after `s[3] = 0` | `68 75 6e 00 65 72 32 00` | 3 | `strlen=3 text=hun` |
| 3 | argv word `"hunter2 x"` (quoted) | `68 75 6e 74 65 72 32 20 78 00` | 9 | `strlen(guess)=9` |
| 4 | **Non-example:** Python `bytes` | `68 75 6e 00 65 72 32 00` | `len` = 8 | `8 68 75 6e 00 65 72 32 00 3` (see below) |

For row 4, the command was `b=b"hun\x00er2\x00"; print(len(b), b.hex(" "), b.index(0))`. Python's `len` counts every stored byte and has no walk. Only `.index(0)`, the position of the first zero, equals the C answer, `3`. The same eight bytes give two different "lengths" depending on the convention.

**Non-example (not a valid C string).** `printf 'hunter2' | xxd` showed seven bytes with no `0x00` after them. A walker has no signal to stop there, which is why the terminator is part of the string.

**Four pointer expressions on `p = "hunter2"`:**

| Expression | Is a… | Value (from `ptr.c`) |
| --- | --- | --- |
| `p` | address | a long hex number that varies by run |
| `p + 1` | address | `p` plus 1 |
| `*p`, `p[0]` | byte | `h` (`0x68`) |
| `p[1]`, `*(p+1)` | byte | `u` |

For `char`, one step is one byte. For wider element types the step scales, which is deferred.

### Worked Example: reading the program like a machine

**Decision first.** The trigger is unseen source containing `argv[1]`, `strlen` and a `[i]` loop. Three approaches were considered:

- **Guess by running.** Rejected. Seven printable characters give about $95^7 \approx 7.0 \times 10^{13}$ candidates, and even at an optimistic million runs per second that is over two years.
- **Read only the last line.** Rejected. `puts(same ? …)` tells you the verdict channel but not the rule.
- **Trace the program top-down.** Chosen: input, then lengths, then the per-byte compare, then output.

Now trace `./check hunter3`.

| Step | Line | What happens | Why |
| --- | --- | --- | --- |
| 1 | — | The shell splits the command into 2 words: `argc = 2`, `argv[0] = "./check"`, `argv[1] = "hunter3"` | argv is the input channel |
| 2 | 5 | `secret` = address of `68 75 6e 74 65 72 32 00` | a pointer, not the bytes |
| 3 | 6 | `2 < 2` is false, skip the usage message | enough arguments |
| 4 | 10 | `guess` = a copy of the *address* in `argv[1]` | nothing is copied but a number |
| 5 | 11 | `strlen(secret)` walks `68…32`, meets `00` at index 7, returns 7 | length = distance to first zero |
| 6 | 12 | prints `strlen(secret)=7 strlen(guess)=7` | matches the observed output |
| 7 | 13 | `same = (7 == 7)` = 1 | lengths equal, so compare bytes |
| 8 | 14–18 | loop, rows below | stops at the first mismatch |
| 9 | 19 | `same` is 0, so `REJECT` |  |

| i | `guess[i]` | `secret[i]` | equal? |
| --- | --- | --- | --- |
| 0–5 | `h u n t e r` (`68 75 6e 74 65 72`) | same six bytes | yes, `same` stays 1 |
| 6 | `3` (`0x33`) | `2` (`0x32`) | **no**, so `same = 0`; the loop test `i < n && same` fails |

Observed: `strlen(secret)=7 strlen(guess)=7`, then `REJECT`. The mismatch is the byte `0x33` against `0x32`, an ASCII lookup from `ch00.it01`.

**Faded practice.** Trace each case yourself, then open the answer.

> [!question] Faded 1: `./check` (no argument)  
> What is `argc`, which line fires, and what does `argv[0]` contribute?
>
> > [!check]- Answer & Why  
> > `argc = 1`, so line 6 (`1 < 2`) is true. Line 7 prints the usage message with `argv[0]` filled in. Observed: `usage: ./check <guess>`. The program stops before it ever reads `argv[1]`, which is why the check on `argc` comes first. Reading a missing argument would be reading the `NULL` slot.

> [!question] Faded 2: `./check hunter`  
> What is `same` after line 13? Does the loop body ever run? What prints?
>
> > [!check]- Answer & Why  
> > `strlen(guess) = 6`, so `same = (6 == 7) = 0`. The loop test `i < n && same` is false immediately, so the body never runs. Observed: `strlen(secret)=7 strlen(guess)=6`, then `REJECT`. The length test acts as a cheap first filter.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> From memory, draw the 8 bytes of `"hunter2"` in memory. Say what `strlen` returns and exactly how it decides where to stop.
>
> > [!check]- Answer & Why  
> > Bytes `68 75 6e 74 65 72 32 00`. `strlen` returns 7. It starts at the address, advances one byte at a time, and stops at the first `0x00`, counting only the bytes before it. Nothing records the length; it is computed by the walk.

> [!question] 2. Discrimination  
> For `./argv "hunter2 x" b`, classify each: `argc`, `argv[1]`, `argv[1][0]`, `strlen(argv[1])`.
>
> > [!check]- Answer & Why  
> > `argc` is a count (3). `argv[1]` is an address (of the first byte of `hunter2 x`). `argv[1][0]` is a byte (`h`, `0x68`). `strlen(argv[1])` is a count (9, excluding the NUL). The quotes made the shell pass one word, which is why `argc` is 3 and not 4.

> [!question] 3. Novel transfer  
> Predict the output of `./tail_demo hunter2` before reading the answer. (Line 8 uses `+ 2`.)
>
> 
>
```c
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        return 0;
    }
    const char *q = argv[1] + 2;
    printf("%s %zu %c\n", q, strlen(q), q[1]);
    return 0;
}
```
>
> > [!check]- Answer & Why  
> > Observed: `nter2 5 t`. `argv[1] + 2` is the address of byte 2 (`n`), so `q` is a *new pointer into the middle of the same bytes*, not a copy. From there the walk reads `n t e r 2` and stops at the original NUL: 5 bytes. `q[1]` is `argv[1][3]`, which is `t`.

> [!question] 4. Failed-path discrimination  
> Two runs of `ptr` print `p = 0x5604e3571004` and `p = 0x557833145004`. A colleague says "the string changed, so the program is not deterministic". Which printed lines refute that, and why?
>
> > [!check]- Answer & Why  
> > `*p` is `h (0x68)` and `p[1]` is `u` in both runs: the *content* is identical. Only the *address* differs. The difference `p + 1` minus `p` is 1 in both runs, so the layout relative to `p` is stable. A pointer is a location, and locations can move without the bytes changing.

> [!question] 5. Spiral link (`ch00.it01`, `ch00.it03`)  
> The pointer value `0x0000557833145004` is stored as an 8-byte little-endian number. List its bytes in increasing address order. Then say whether `"hunter2"` is reversed in memory in the same way.
>
> > [!check]- Answer & Why  
> > Little-endian puts the least significant byte at the lowest address, so the order is `04 50 14 33 78 55 00 00`. The string is *not* reversed: each character is a one-byte value, so there is no byte order inside it. Characters sit in increasing-address order, `p+0 = h`, `p+1 = u`, and so on. Endianness only concerns the order *within* a multi-byte number.

### Retention Anchors

- **Primitives.** A string is bytes plus a terminating `0x00`; storage = length + 1. A pointer is a number holding an address. `p[i]` is `*(p+i)`. `argv` is a list of pointers, `argc` is how many.
- **Causal edges.** The terminator exists because no length is stored. `strlen` must walk to find the end, so its cost grows with length. A pointer holds an address, so the address can change between runs while the bytes do not. The shell splits words, so quotes decide `argc`.
- **Refuted.** *A C string knows its length*: setting `s[3] = 0` changed `strlen` from 7 to 3 while the storage stayed 8 bytes. *A pointer holds the text*: `p` printed as a varying number while `*p` stayed `h`.
- **Method.** When you meet unseen checker code, trace input, then lengths, then the byte-by-byte compare, then the verdict. Do not guess blindly: $95^7 \approx 7.0 \times 10^{13}$.
- **Next.** `ch00.it05` writes a byte-level solver in Python, unaided.
