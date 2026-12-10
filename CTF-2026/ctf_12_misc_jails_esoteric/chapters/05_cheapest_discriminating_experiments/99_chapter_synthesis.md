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
