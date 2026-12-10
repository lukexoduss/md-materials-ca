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
