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
