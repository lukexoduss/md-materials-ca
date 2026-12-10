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
