## Build-Your-Own Target: gcc, ELF and Exit Status

### Advance Organizer

**Goal.** Build a 15-line flag-checker yourself, run it with right and wrong input, and record every observable result: printed text and exit status. This is your **ground-truth rig**. Later you will meet binaries whose source you cannot see, and every technique you learn (reading traces, decompiler output) gets checked against behaviour you already know for certain.

**Refresher (ch00.it04).** In C, `argv` is an array of `char *` pointers where `argv[0]` is the program's own name and `argv[1]` is the first user argument. `strcmp(a, b)` returns `0` exactly when two NUL-terminated strings match.

**Three new ideas** (jargon is explained where it first appears):

| Idea | One-line meaning |
| --- | --- |
| Compile-and-link pipeline | Source text becomes an *object file*, then the *linker* joins it with library pieces into an *ELF executable* (ELF is Linux's executable file format) |
| Exit status | A small number (0-255) every process hands back when it ends; `echo $?` shows it |
| Input channels | The three doors input can come through: `argv`, *stdin* (the standard input stream, what pipes feed), or a file |

**Apply this procedure when** you need a trustworthy reference target before attacking an unfamiliar one. **Timebox:** 30 min for a novice. **Stop and re-triage if** gcc errors persist after 10 min: switch to the Dockerfile in Step 0.

**Provenance (declared exception).** This unit's target is a self-authored teaching scaffold, not a retired challenge, and its flag `CTF{placeholder}` is a placeholder. The retired challenge it pairs with arrives in the next unit. Everything below that is run output is deterministic from the C source; confirm it in your own container. **This unit contains no assembly on purpose.** Its output is the ground truth that later assembly traces are checked against.

> [!question] Entry Prediction  
> You compiled with `gcc -c check.c -o check.o`, then run (a) `./check.o`. Separately, you have a working checker and run (b) `./check 'CTF{placeholder}' > /dev/null`. The terminal prints nothing for (b). Predict: what happens in (a)? In (b), did the check pass or fail, and what single command tells you?
>
> > [!check]- Answer & Why  
> > (a) The shell refuses: `bash: ./check.o: Permission denied`. A `.o` file is an *object file*, one half-finished piece. The compiler does not mark it executable and it has no complete entry path, so it is not a runnable program yet.  
> > (b) Silence tells you nothing. `/dev/null` threw away the text, but the process still ended with a status. Run `echo $?` immediately afterwards. Here it prints `0`, meaning pass. Wrong input would print `1`, and would also be silent under this redirect.

### Conceptual Why + Worked Example

**Why the steps work.** A *source file* is text a human wrote. The *compiler* translates it into *machine code* (raw CPU instructions stored as bytes) inside an object file. The *linker* then stitches in the standard C library pieces your code calls (`puts`, `strcmp`, `fprintf`) and produces the ELF executable. The binary is therefore **one compiled rendering of the program, not the program itself**. Change a compiler flag and you get different bytes with the same behaviour. That distinction matters later, when you must reason about behaviour rather than bytes.

```mermaid
flowchart LR
  A["check.c<br/>source text"] -->|"gcc -c: compile"| B["check.o<br/>object file, not runnable"]
  B -->|"link with C library pieces"| C["check<br/>ELF executable"]
  C -->|"run with input"| D["stdout/stderr text<br/>+ exit status"]
```

**Exit status** is the OS-level pass/fail channel. By shell convention `0` means success and non-zero means failure. Printed text is just whatever the author chose to write, so the two channels can disagree.

#### Step 0: Environment (about 8 min)

Decision: use a container, not your host gcc. Host compilers differ in version and defaults, so your results would not match this unit. Base image: **Debian 12 (bookworm)**, package `gcc` (12.2.x) plus `libc6-dev` (C headers such as `stdio.h`).

```bash
# on your host
mkdir -p ~/ctf08 && cd ~/ctf08
docker run --rm -it -v "$PWD":/work -w /work debian:12 bash
# inside the container
apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
gcc --version | head -n1
```

Expected last line: `gcc (Debian 12.2.0-…) 12.2.0`. **[Unverified]** The exact Debian revision text can differ with security updates; `12.2.0` is what matters.

**Fallback (use if apt or gcc errors persist past 10 min).** The `debian:12` tag moves over time. For stricter reproducibility, pin the digest shown by `docker images --digests`.

```dockerfile
FROM debian:12
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
```

```bash
docker build -t ctf08-gcc . && docker run --rm -it -v "$PWD":/work ctf08-gcc bash
```

#### Step 1: Write the target (about 3 min)

```bash
cat > check.c <<'EOF'
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <flag>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "CTF{placeholder}") == 0) {
        puts("Correct!");
        return 0;
    }
    puts("Wrong.");
    return 1;
}
EOF
```

It has three outcomes, so you have three exit statuses to observe:

| Condition | Text (channel) | Exit status |
| --- | --- | --- |
| wrong number of arguments | usage line (stderr) | `2` |
| `argv[1]` equals the flag | `Correct!` (stdout) | `0` |
| anything else | `Wrong.` (stdout) | `1` |

*stdout* and *stderr* are the two output streams; both appear on your terminal, but they can be redirected separately.

#### Step 2: Compile in stages (about 4 min)

```bash
gcc -O0 -g -c check.c -o check.o   # source -> object
./check.o                          # observe: refusal
gcc check.o -o check               # object -> ELF executable (the link)
ls -l check                        # now has the x (execute) permission bits
```

Decision on flags:

- `-O0` means "do no optimizing". gcc already defaults to this, but writing it documents intent. The optimizer rewrites code so it no longer follows your source order, which would make early traces harder to read. We reject `-O2` for now.
- `-g` embeds a lookup from machine code back to source line numbers. Nothing here uses it; later units do.
- `-c` stops after the object file. Normally you skip this and run `gcc -O0 -g check.c -o check` in one step. We split it once to make the pipeline visible.

Expected: gcc prints nothing on success, and `./check.o` prints `bash: ./check.o: Permission denied`. Typing `check` instead of `./check` prints `bash: check: command not found`, because the current directory is not on the shell's search path.

#### Step 3: Observe all three outcomes (about 5 min)

Always single-quote the flag so the shell cannot reinterpret `{ } $ ; |`.

```bash
./check;                    echo $?   # usage: ./check <flag>    then 2
./check 'CTF{wrong}';       echo $?   # Wrong.                   then 1
./check 'CTF{placeholder}'; echo $?   # Correct!                 then 0
```

Run `echo $?` *immediately*: every command overwrites `$?`, including a stray `ls`.

#### Step 4: The failed path, killing "silence means failure" (about 3 min)

**Wrong hypothesis:** "If it prints nothing, the check failed." Evidence:

```bash
./check 'CTF{placeholder}' > /dev/null; echo $?   # prints 0 (pass, silent)
./check 'CTF{wrong}'       > /dev/null; echo $?   # prints 1 (fail, equally silent)
```

Both runs look identical on screen, yet one passed and one failed. Silence carries no information. The exit status does.

#### Step 5: The binary is not the program (about 3 min)

```bash
gcc -O2 -g check.c -o check_O2
cmp -s check check_O2; echo $?        # expect 1: the files differ
./check_O2 'CTF{placeholder}'; echo $?   # Correct!  then 0
```

**[Inference]** The `1` is near-certain, because the optimizer changes the generated code. Same source and same behaviour, but different bytes.

### Faded Example

Now the same procedure on a variant that reads **stdin** instead of `argv`. This tests the other two input channels. It uses `fgets(buf, sizeof buf, stdin)`, which reads one line into the 64-byte char array `buf` and *keeps the trailing newline byte if one was typed*.

```bash
cat > check2.c <<'EOF'
#include <stdio.h>
#include <string.h>

int main(void) {
    char buf[64];
    if (fgets(buf, sizeof buf, stdin) == NULL) {
        return 2;
    }
    if (strcmp(buf, "CTF{placeholder}") == 0) {
        puts("Correct!");
        return 0;
    }
    puts("Wrong.");
    return 1;
}
EOF
gcc -O0 -g check2.c -o check2          # given: compile
echo 'CTF{placeholder}' | ./check2; echo $?        # (A) text and status: ____
printf 'CTF{placeholder}' | ./check2; echo $?      # (B) text and status: ____
echo 'CTF{placeholder}' > flag.txt
./check2 < flag.txt; echo $?                       # (C) text and status: ____
# (D) write one command that makes flag.txt work with ./check2: ____
```

> [!question] Fill in (A)-(D), with a reason for each.
>
> > [!check]- Answer & Why  
> > **(A)** `Wrong.` then `1`. `echo` appends a newline, so `buf` holds `CTF{placeholder}\n`. That is 17 bytes against the 16-byte string, and `strcmp` finds them different.  
> > **(B)** `Correct!` then `0`. `printf` with no `\n` sends exactly 16 bytes, so `buf` matches.  
> > **(C)** `Wrong.` then `1`. The `<` redirection feeds the file's bytes to stdin, and `echo` wrote a trailing newline into `flag.txt`. A file is the same channel as a pipe once redirected.  
> > **(D)** `printf 'CTF{placeholder}' > flag.txt` (or `echo -n …`). Then `./check2 < flag.txt` prints `Correct!` with status `0`.

### Boundary Conditions & Failure Modes

| Symptom | Cause | Fix |
| --- | --- | --- |
| `bash: gcc: command not found` | not installed | `apt-get update && apt-get install -y gcc libc6-dev` |
| `E: Unable to locate package gcc` | package lists empty | run `apt-get update` first; needs network |
| `fatal error: stdio.h: No such file or directory` | `libc6-dev` missing | install it |
| `./check 'CTF{placeholder}' | cat; echo $?` prints `0` | `$?` reports the **last** command in a pipeline (`cat`) | use `${PIPESTATUS[0]}` for the first command |
| Unquoted `./check CTF{a,b}` prints usage, status `2` | the shell expands braces into two arguments | single-quote flags |
| `./check2 'CTF{placeholder}' </dev/null` is silent, status `2` | argument sent on the wrong channel; the program only reads stdin | identify the channel before guessing flags |

- **Exit status is 8 bits.** Only values 0-255 survive (mod 256, as in your wraparound work), so `return 256;` reads back as `0`.
- **Text can lie; status can lie too.** A program may print `Correct!` and exit `1`. Neither channel is automatically the grader. Record both.
- **Your rig has the source; real targets do not.** The rig validates your readings of a binary but does not replace reading it.
- **Time:** if the rig is not working at the 30-minute mark, finish Step 3 only and carry the rest into the next unit.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Copy `check.c` to `check42.c` and change it so a wrong flag prints nothing and exits `42`, while the right flag still prints `Correct!` and exits `0`. Compile with `-O0 -g`. Predict the three outputs of `echo $?` for: no argument, `'CTF{wrong}'`, the right flag. Then predict what `./check42 'CTF{wrong}' | cat; echo $?` prints, and why.
>
> > [!check]- Answer & Why  
> > Change the final lines to `return 42;` and delete the `puts("Wrong.");` line. Statuses are `2`, `42`, `0` (the no-argument case still hits the usage branch). The piped version prints `0`: the pipeline's status is `cat`'s, not `check42`'s. Use `${PIPESTATUS[0]}` to see `42`.

> [!question] Novel case  
> A teammate's `flag.txt` makes a stdin-reading checker answer `Wrong.`. They swear the text is exactly `CTF{placeholder}`. Which single command from your toolbox exposes the real difference, and what do you expect to see?
>
> > [!check]- Answer & Why  
> > `xxd flag.txt`. Expect `4354 467b 706c 6163 6568 6f6c 6465 727d` for the 16 visible characters, plus a final byte `0a` on a second line. That is the newline an editor or `echo` added, invisible on screen but present for `strcmp`. The fix is to regenerate the file with `printf` (or `echo -n`).

### Retention Anchors

**Decision triggers**

- Unknown input channel and silent output → check `echo $?` first, then try argv, stdin and file in turn.
- A result looks wrong → rerun with `> /dev/null; echo $?` to separate text from status.
- Need a reference to validate a technique → rebuild it with `gcc -O0 -g` in the Debian 12 container.

**Invariants**

- Binary = one compiled rendering of the program; same source, different flags, different bytes, same behaviour.
- Exit status is the OS pass/fail channel: `0` = success, 0-255 only.
- `$?` is overwritten by every command and reports the last command of a pipeline.

**Error traps**

- Shell vs C: in the shell `0` means success; in a C `if`, `0` means false (`strcmp(...) == 0` means *equal*).
- `echo` appends `\n`; `printf` does not. `fgets` keeps the newline.
- Unquoted `{ } $ ; |` in a flag get interpreted by the shell.
