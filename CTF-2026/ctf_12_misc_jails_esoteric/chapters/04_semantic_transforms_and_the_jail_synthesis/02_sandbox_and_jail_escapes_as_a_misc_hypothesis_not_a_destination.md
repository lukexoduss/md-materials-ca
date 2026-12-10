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
