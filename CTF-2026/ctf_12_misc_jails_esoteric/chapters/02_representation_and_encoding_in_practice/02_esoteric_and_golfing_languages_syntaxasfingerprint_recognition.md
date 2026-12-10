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
