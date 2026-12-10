## strings, ltrace and strace: Black-Box Interrogation

### Advance Organizer

**Goal.** You are handed a program you did not write. Without reading its internals, you will ask it three cheap questions and learn whether its password check can be read straight off:

- `strings` asks what text is stored inside the file.
- `ltrace` asks what library functions it calls, with their arguments.
- `strace` asks what requests it makes to the operating system.

**Refresher (ch01.it02).** `file` told you whether an artifact was ELF, whether it was "dynamically linked" or "statically linked", and whether it was "stripped". Those words decide which of today's tools has anything to look at.

**When this applies.** The artifact is a Linux ELF executable you can run in your container. It prompts for or accepts a password, or sets an exit status you care about.

**Timebox for a novice: 30 minutes.**

| Slot | Minutes |
| --- | --- |
| Container and tools setup | 5 |
| `strings` | 5 |
| `ltrace` | 5 |
| `strace` | 5 |
| Writing up what you saw | 10 |

> [!warning] Stop and re-triage if  
> You have run all three tools and none of them shows you a plain compare of your input against something you could not already see. Then the check is not a plain library compare. Stop, write down that fact, and move on to the next unit instead of re-running the same tools.

**Artifacts used.** Real, retired challenges first; two small constructed binaries are labelled as constructed.

| Label | Artifact | Provenance |
| --- | --- | --- |
| A | IOLI `crackme0x00` | The IOLI crackmes were designed by Pau Oliva Fora as a graded set of reverse-engineering exercises. The x86-64 port used here (BinaryResearch/IOLI64) rebuilds the original 32-bit Linux binaries from approximated source, built with GCC 9.3.0 on Ubuntu, and the repository was archived read-only in March 2026. |
| C | IOLI `crackme0x01` | Same repository. |
| B | `decoy` ("Vault v1") | **Constructed for this unit.** Source in the build recipe below. |
| D | `tracecheck` | **Constructed for this unit.** Source in the build recipe below. [rada](https://book.rada.re/crackmes/ioli/intro.html)[github](https://github.com/BinaryResearch/IOLI64) |

The labels are not in alphabetical order on purpose: A, B, C are the three binaries of the lab, and D appears later.

**Environment.**

```bash
# Base image: debian:12 (bookworm)
# Packages:   binutils (strings), ltrace, strace, file, gcc, git
docker run --rm -it --cap-add=SYS_PTRACE -v "$PWD":/lab -w /lab debian:12 bash
# inside the container:
apt-get update && apt-get install -y binutils ltrace strace file gcc git
git clone --depth 1 https://github.com/BinaryResearch/IOLI64
cd IOLI64/binaries && sha256sum crackme0x00 crackme0x01
```

Observed output of the last command:

```text
7e510c06da2895fd6846d1c5bc78e550b94f72bcf17a45d4804f4c959e624b49  crackme0x00
575b6ad1beaed1bee0d78d0bb7f0c32329266622f3cd761803a32a3715f86689  crackme0x01
```

If `strace` or `ltrace` answers "Operation not permitted" on every run, your container is missing the `--cap-add=SYS_PTRACE` flag shown above.

> [!warning] Verification note  
> Every output in this unit was observed in the authoring sandbox: Ubuntu 24.04.5, binutils 2.42, ltrace 0.7.3-6.4ubuntu3, strace 6.8, gcc 13.3.0. The Debian 12 image was not available there. Expect the same line shapes on Debian 12 (binutils 2.40). Hex addresses will differ, and so may exact numbers such as the `strcmp` return value. **[Unverified]** that every line matches character for character.

> [!example]- Build recipe for B and D (contains both answers; open only to build, then close)  
> Save as `decoy.c`:
>
> 
>
```c
#include <stdio.h>
#include <string.h>
int main(void)
{
    char key[9];
    char guess[64];
    key[0] = 'l'; key[1] = 'a'; key[2] = 'n'; key[3] = 't';
    key[4] = 'e'; key[5] = 'r'; key[6] = 'n'; key[7] = '7';
    key[8] = '\0';
    puts("Vault v1");
    puts("Hint: the password is admin123");
    printf("Password: ");
    if (scanf("%63s", guess) != 1) return 2;
    if (strcmp(guess, key) == 0) { puts("Access granted"); return 0; }
    puts("Access denied");
    return 1;
}
```
>
> Save as `tracecheck.c`:
>
> 
>
```c
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
int main(void)
{
    char guess[64];
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) { puts("Nothing to see here"); return 3; }
    printf("Password: ");
    if (scanf("%63s", guess) != 1) return 2;
    if (strcmp(guess, "mosaic42") == 0) { puts("Access granted"); return 0; }
    puts("Access denied");
    return 1;
}
```
>
> Build with `gcc -O0 -o decoy decoy.c && gcc -O0 -o tracecheck tracecheck.c`. Keep `-O0`: the compiler is then not asked to optimise, and `decoy`'s key stays assembled character by character.

**Lab log.** Keep one row per binary and fill the cells as you go.

| Binary | Your prediction | `strings` saw | `ltrace` saw | `strace` saw | Verdict |
| --- | --- | --- | --- | --- | --- |
| A |  |  |  |  |  |
| B |  |  |  |  |  |
| C |  |  |  |  |  |

---

### Entry Prediction

Here is what each binary does, described from its source code. In the real lab you will not have this description; it is given now so you can reason about what each tool is able to see.

- **A** compares the typed text with a fixed piece of text using the library function `strcmp`.
- **B** prints a hint line, then compares the typed text with a key the program builds one character at a time while it runs.
- **C** converts the typed text to a whole number and compares that number with a constant number.

> [!question] Entry Prediction  
> For each of A, B and C, say whether `strings`, `ltrace` and `strace` will show the expected password. Write a yes or no per tool, and a one-line reason for any "yes". Then name the one binary where you expect a trap.
>
> > [!check]- Answer & Why
> >
> > |  | `strings` | `ltrace` | `strace` |
> > | --- | --- | --- | --- |
> > | A | Yes, as a candidate: the text sits in the file | Yes: `strcmp` arguments are printed | No |
> > | B | **No.** It shows only the hint, and the hint is wrong | Yes | No |
> > | C | No: the number is not text | No: no library compare happens | No |
> >
> > The trap is **B**. `strings` reads bytes stored in the file, and B's key is never stored as text because it is assembled while running. The only password-looking text in the file is the decoy hint. `ltrace` records the arguments that actually reach `strcmp` at run time, so it sees the real key. C defeats all three tools, which is exactly the "re-triage" case from the Advance Organizer.

---

### Conceptual Why + Worked Example

#### Why three tools: three boundaries

A program touches three layers, and each tool listens at one of them.

- **`strings`** reads the file at rest, runs nothing, and prints every run of at least *n* printable ASCII characters (default 4).
- **`ltrace`** runs the program and prints each call it makes into **libc**. libc is the C standard library: a shared file of ready-made functions such as `strcmp`, `puts` and `scanf`.
- **`strace`** runs the program and prints each **system call**: a request to the **kernel**, the core of the operating system, for something the program cannot do itself, such as reading input, writing output or opening a file.

```mermaid
flowchart LR
  F["ELF file on disk"] -. "strings: reads bytes, runs nothing" .-> T["printable text"]
  F -- "execute" --> P["running program"]
  P -- "library calls: strcmp, scanf, puts (ltrace sees these)" --> L["libc shared library"]
  L -- "system calls: read, write, openat, ptrace (strace sees these)" --> K["kernel"]
```

Two consequences follow from the diagram:

1. `ltrace` and `strace` **execute** the program. Only run an unseen binary inside the container, as in CTF 01.
2. They see only the path your input takes. A wrong password shows you the wrong-password path.

#### Worked example: IOLI crackme0x00 (artifact A)

**Step 1: `file`.** The decision is whether `ltrace` has anything to attach to.

```bash
file crackme0x00 | sed 's/BuildID.*for GNU/[...] for GNU/'
```

```text
crackme0x00: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, [...] for GNU/Linux 3.2.0, not stripped
```

"Dynamically linked" means the program borrows functions from libc at run time, so a library-call boundary exists. All three tools are usable.

**Step 2: `strings`.** The decision is to filter, because the default output is long.

```bash
strings -n 6 crackme0x00 | grep -n -E "Crackme|Password|250382|Invalid|strcmp|scanf"
```

```text
3:__isoc99_scanf
5:strcmp
11:IOLI Crackme Level 0x00
12:Password: 
13:250382
14:Password OK :)
15:Invalid password!
37:strcmp@@GLIBC_2.2.5
44:__isoc99_scanf@@GLIBC_2.7
```

- Lines 3 and 5 are the names of library functions the program asks libc for. `strcmp` being on the list is a first cue that `ltrace` will be worth running.
- Lines 37 and 44 are the same names with version tags; ignore them until ch01.it04.
- Line 13, `250382`, sits between the prompt and the success message. That is suggestive, but only a **hypothesis**.

**Step 3: `ltrace` with a deliberately wrong input.** The decision is to test the hypothesis against what the program really compares. `2>&1 >/dev/null` keeps only the trace.

```bash
ltrace ./crackme0x00 <<< ABC 2>&1 >/dev/null
```

```text
puts("IOLI Crackme Level 0x00")                  = 24
printf("Password: ")                             = 10
__isoc99_scanf(0x402027, 0x7fff5e4d29c0, 0, 0)   = 1
strcmp("ABC", "250382")                          = 15
puts("Invalid password!")                        = 18
+++ exited (status 0) +++
```

Each line reads `function(arguments) = return value`:

| Line | What it means |
| --- | --- |
| `puts(...) = 24` | Printed the banner (23 characters plus a newline) |
| `printf(...) = 10` | Printed the 10-character prompt |
| `__isoc99_scanf(...) = 1` | Read your input; the return value 1 means one item was parsed. The two hex numbers are addresses that change every run; ignore them |
| `strcmp("ABC", "250382") = 15` | **The check.** Argument 1 is what you typed. Argument 2 is what the program expects. A return of 0 would mean equal. On this system the non-zero result is 15, but only "zero or non-zero" is portable |
| `puts("Invalid password!") = 18` | The wrong-path message |

**Step 4: test.**

```bash
./crackme0x00 <<< 250382; echo "exit=$?"
```

```text
IOLI Crackme Level 0x00
Password: Password OK :)
exit=0
```

Running `ltrace` with `250382` shows `strcmp("250382", "250382") = 0` followed by `puts("Password OK :)")`. The hypothesis is confirmed by the program's own behaviour, not by text proximity. Public write-ups of this level report the same password. One such write-up lists it as the password for level 0. [github](https://hkopp.github.io/2017/02/the-ioli-crackmes)

**Step 5: `strace`, for completeness.** The decision here is to learn whether the program also depends on any file or network. `-o` writes the trace to a file so it does not mix with program output, and `-e trace=...` keeps only three call types.

```bash
strace -o /tmp/t.txt -e trace=openat,read,write ./crackme0x00 <<< ABC >/dev/null; cat /tmp/t.txt
```

```text
openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3
openat(AT_FDCWD, "/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY|O_CLOEXEC) = 3
read(3, "\177ELF\2\1\1\3\0\0\0\0\0\0\0\0\3\0>\0\1\0\0\0\220\243\2\0\0\0\0\0"..., 832) = 832
read(0, "ABC\n", 4096)                  = 4
write(1, "IOLI Crackme Level 0x00\nPassword"..., 52) = 52
+++ exited with 0 +++
```

- **Lines 1 to 3** are the system loading libc. The `3` after `=` is a file descriptor, a small number the kernel hands back as a handle to the opened file. This is loader noise.
- **Line 4**: `read(0, "ABC\n", 4096) = 4`. Descriptor 0 is standard input, the stdin channel from CTF 01. The program asked for up to 4096 bytes and got 4: `A`, `B`, `C` and a newline.
- **Line 5**: `write(1, ..., 52) = 52`. Descriptor 1 is standard output. Cross-check against `ltrace`: 24 + 10 + 18 = 52. The output was sent in one write because it was not going to a terminal.
- **What is absent**: no `openat` of any data file after startup. The expected password is not read from a file; it lives inside the program, which agrees with `strcmp`.

**Alternatives rejected.** Reading the program's instructions directly would work, but costs far more than a minute per tool and is taught in later chapters. Guessing passwords by brute force has no basis here: nothing told us the search space.

---

### Faded Example

**Artifact B: `decoy`, constructed.** This is where the wrong hypothesis is named and killed.

> **Wrong hypothesis for this unit:** "The text sitting next to the prompt is the secret."

Given: `strings` output for B, and the hint it printed when run.

```bash
strings -n 6 decoy | grep -n -E "Vault|Hint|Password|Access|lantern"
```

```text
16:Vault v1
17:Hint: the password is admin123
18:Password: 
19:Access granted
20:Access denied
```

> [!question] Faded step 1  
> Which of these lines would you treat as a candidate password, and what would you try next? Name the single command that tests the candidate against what the program really compares.
>
> > [!check]- Answer & Why  
> > The candidate is `admin123`, from line 17. The right next step is `ltrace ./decoy <<< admin123 2>&1 >/dev/null`. Typing the candidate into the program only tells you it fails. A trace tells you what it was compared with, which tells you what to try instead.

> [!question] Faded step 2  
> Here is the `ltrace` result:
>
> 
>
```text
puts("Vault v1")                                 = 9
puts("Hint: the password is admin123")           = 31
printf("Password: ")                             = 10
__isoc99_scanf(0x55a1dda2a042, 0x7ffce63489f0, 0, 0) = 1
strcmp("admin123", "lantern7")                   = -11
puts("Access denied")                            = 14
```
>
> State the password, the evidence that kills the hypothesis, and why `strings` could not find the key.
>
> > [!check]- Answer & Why  
> > The password is `lantern7`: it is `strcmp`'s second argument, and the first is your typed `admin123`. A non-zero result, here -11, means mismatch. The hint line in the file is a decoy, so your hypothesis is dead. `strings` reports only text stored in the file as printable runs. The key is assembled one character at a time while the program runs, so the file never holds it as text. The check: `./decoy <<< lantern7` printed `Access granted` with exit status 0.

> [!question] Faded step 3  
> Predict whether `strace -e trace=openat,read,write ./decoy` will show `lantern7`. Then say what it does show.
>
> > [!check]- Answer & Why  
> > It will not. The comparison happens inside the program and never reaches the kernel. The observed trace ended with `read(0, "admin123\n", 4096) = 9` and `write(1, "Vault v1\nHint: the password is a"..., 64) = 64`. `strace` can show what you typed and what was printed, never what was compared in memory.

---

### Boundary Conditions & Failure Modes

| Situation | Evidence | Why | Action |
| --- | --- | --- | --- |
| `-n` set too high | `strings -n 7 crackme0x00 | grep -c 250382` printed `0`; with `-n 6` it printed `1` | `250382` has 6 characters, so a threshold of 7 drops it | Start at the default of 4 and filter with `grep`; never conclude "no string" from one `-n` |
| Compare is not a library call (artifact C) | `ltrace` of `crackme0x01` with `ABC` shows `__isoc99_scanf(...) = 0` and then straight to `puts("Invalid Password!")`; `strace` shows only `read(0, "ABC\n", 4096) = 4`; `strings` has no number | The program turns your text into a number and compares inline, so no function call carries the expected value | **Re-triage trigger fired.** Record "none of the three shows the check" and move to the next unit |
| Statically linked binary | `ltrace` on a static build of `decoy` printed `Couldn't find .dynsym or .dynstr in "/proc/464/exe"` and no calls; `strace` still showed `read` and `write` | `ltrace` listens at the boundary with shared libraries, and a static binary has none. The PID in that message will differ for you | Check `file` first; use `strings` and `strace` |
| The program notices being traced (artifact D) | See below | `ltrace` and `strace` both take over the program's one tracing slot | Name the call with `strace`, then neutralise it |

#### The tracer-detection case

```bash
ltrace ./tracecheck <<< abc 2>&1 >/dev/null
```

```text
ptrace(0, 0, 0, 0)                               = -1
puts("Nothing to see here")                      = 20
+++ exited (status 3) +++
```

```bash
strace -o /tmp/p.txt -e trace=ptrace,read,write ./tracecheck <<< abc >/dev/null; tail -n 4 /tmp/p.txt
```

```text
read(3, "\177ELF\2\1\1\3\0\0\0\0\0\0\0\0\3\0>\0\1\0\0\0\220\243\2\0\0\0\0\0"..., 832) = 832
ptrace(PTRACE_TRACEME)                  = -1 EPERM (Operation not permitted)
write(1, "Nothing to see here\n", 20)   = 20
+++ exited with 3 +++
```

- **`ltrace`** shows `ptrace(0, 0, 0, 0) = -1`: the first argument is a bare 0, with no name.
- **`strace`** decodes the same call as `PTRACE_TRACEME`, returning `EPERM`.
- **The program** refuses to continue and exits with status 3 (`echo $?` would show it).
- **Neutralising it.** `strace` can force a return value:

```bash
strace -o /tmp/q.txt -e trace=ptrace -e inject=ptrace:retval=0 ./tracecheck <<< abc >/dev/null; cat /tmp/q.txt
```

```text
ptrace(PTRACE_TRACEME)                  = 0 (INJECTED)
+++ exited with 1 +++
```

The program now proceeds to its normal wrong-password path (exit 1). `inject` ships with strace 6.8, which was observed here. **[Unverified]** for Debian 12's strace; check `strace --version` and `man strace`.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Build `tracecheck` from the recipe and do not open its source again. Make it print `Access granted` and record exit status 0. In your lab log, write which tool gave you each piece of information. Timebox: 15 minutes. Stop and re-triage if none of the three tools shows you a candidate within 15 minutes.
>
> > [!check]- Answer & Why  
> > `strings -n 6 tracecheck | grep -n -E "Nothing|Password|Access|mosaic"` printed `17:Nothing to see here`, `18:Password:` , `19:mosaic42`, `20:Access granted` and `21:Access denied`. Run it plainly with `./tracecheck <<< mosaic42; echo "exit=$?"`, which prints `Password: Access granted` and `exit=0`.
> >
> > The decisions:
> >
> > - `ltrace` is blind here: it only ever shows the `ptrace` refusal and exit 3.
> > - `strace` names that refusal.
> > - `strings` is the winning tool this time.
> >
> > The lesson is that the right tool depends on the artifact. Under tracing, this program never reaches the compare, so a trace would have told you nothing about the password. Test the `strings` candidate by running the program untraced.

> [!question] Transfer  
> `file` tells you a different binary is **statically linked** and **not stripped**. Which of the three tools do you run first, which do you expect to fail, and how would that failure look?
>
> > [!check]- Answer & Why  
> > Run `strings` and `strace` first. Expect `ltrace` to fail: the observed message on a static build was `Couldn't find .dynsym or .dynstr in "/proc/<pid>/exe"`, followed by no call lines. The reason is structural: a static binary has no shared-library boundary to listen at. Do not read the error as "the program makes no calls".

---

### Retention Anchors

**Decision triggers.**

| If the artifact shows… | Do this | Because |
| --- | --- | --- |
| Dynamically linked, readable prompt text | `strings -n 4`, filtered, then `ltrace` | Cheap and fast; `ltrace` confirms the real compare |
| `strcmp` or `strncmp` among the names in `strings` | `ltrace` with a wrong input | The expected value may appear as the second argument |
| Statically linked | `strings`, `strace` | `ltrace` has no boundary to hook |
| Program exits early under a tracer | `strace`, then `inject` | `strace` names `ptrace`; the call can be forced to succeed |
| No library compare after all three tools | Stop, note it, move to ch01.it04 | The check is inline, so these tools cannot see it |

**Invariants.**

- `strings` shows what is stored. `ltrace` and `strace` show what one run did.
- `strcmp(a, b) = 0` means equal. Only zero versus non-zero is portable.
- A candidate is a hypothesis until the program's own behaviour accepts it.

**Common error traps.**

- Treating text adjacent to the prompt as the secret (killed by `ltrace` on B).
- Setting `-n` above the length of the string you are hunting.
- Forgetting `2>&1 >/dev/null`, so the program's output mixes into the trace.
- Running an unseen binary outside the container.
- Trusting a trace from a program that detects tracing.

**Looking ahead.** C stays unsolved here. The next unit, ch01.it04 (Sections, Symbols and Where Constants Live), explains where in the file constants such as `5274` are stored and how to find one without running anything.
