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
