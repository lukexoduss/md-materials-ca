## Classifying Under Ambiguity

### Advance Organizer

**Goal.** Given 25 challenge statements, write three things for each: a **primary label** (the category of skill you need first), a **secondary label** (a second category, only when the statement shows you will need it), and a **confidence tag** (sure, likely, or guess). Then price the row: probability, minutes, expected value, rate. Budget: about 6 minutes for the labelling pass, roughly 14 seconds per statement ($360\text{ s} \div 25 \approx 14.4\text{ s}$).

**Refreshers (one line each).**

- *Web and pwn cues (ch02.it01):* a URL with visible cookies or headers points to web, and a host, port and ELF binary points to pwn.
- *Offline-artifact cues (ch02.it02):* a binary with no service points to reversing, capture or disk files with find or recover verbs point to forensics, and a file hidden in a file points to stego.
- *Crypto and catch-all cues (ch02.it03):* ciphertext, numbers or scheme source with recover-plaintext wording points to crypto, and no artifact or a public-information question points to misc or OSINT.

**New terms.**

- A **chain challenge** is one where the output of the first skill is the input to a second skill from a different category.
- The **going rate** is what the next team-hour earns elsewhere. This unit uses a placeholder of 1.0 point per minute (60 points per team-hour). It is an assumption for the exercises, not a rule.

**When this applies.** You have the scoreboard and the statements, and you have not opened any file. No probes run in this unit, and that is a decision. Even a 60-second `file` or `strings` probe on each statement costs $25 \times 60\text{ s} = 25\text{ min}$, more than the whole 20-minute unit.

> [!question] Entry Prediction  
> A statement (paraphrased) asks you to figure out how someone moved a flag, attaches one packet-capture file, and is worth 90 points. You label it **Forensics, sure** and price it as one skill: $p = 0.5$, 15 minutes. Predict what the capture most likely contains, and what happens to your 15 minutes.

> [!check]- Answer & Why  
> A capture of a file-transfer protocol carries *files*, not a flag in plain view. Each file is a new artifact with its own category, unknown at triage. Your 15 minutes pays for opening the capture and extracting files, and the second skill starts after the budget is spent. The mistake was budgeting one skill for a container.

### Conceptual Why + Worked Example

#### Why a second label changes the price

Each category is a separate toolchain, and moving between them has a handoff cost: you must notice the first skill's output is the second skill's input. For two skills, approximately:

$$
p_{chain} \approx p_1 \times p_2 \qquad m_{chain} \approx m_1 + m_2 + h
$$

Here $m$ is minutes and $h$ is the handoff time. Multiplying probabilities assumes the two skills fail independently, which is optimistic **[Inference]**. After multiplying, round **down** to the grid (0.05, 0.1, 0.25, 0.5, 0.75) so estimates err cautious. For example, $0.5 \times 0.5 = 0.25$ and $0.75 \times 0.5 = 0.375 \to 0.25$.

| Tag | 14-second test | Next move |
| --- | --- | --- |
| sure | two or more cues from one family, none from another | price it, move on |
| likely | one family leads; another family has a visible cue, or there is only one cue | keep both labels |
| guess | no family cue, or two families split evenly | one 15-second re-read, then step $p$ down one grid step if it is still a guess |

```mermaid
flowchart TD
  A["Read statement once: artifact, verb, delivery"] --> B{"Cues from how many families?"}
  B -->|"One"| C["Primary = that family, secondary blank"]
  B -->|"Two"| D["Primary = family of first action, secondary = other family"]
  B -->|"None"| E["Primary = best guess from artifact type"]
  C --> F["Confidence tag"]
  D --> F
  E --> F
  F --> G["Price: p x p, round down to grid; add minutes"]
  G --> H["Write EV, rate, decision vs going rate"]
```

#### Worked example: picoCTF 2021, "Trivial Flag Transfer Protocol"

*Statements here are paraphrased. Check exact wording in the picoGym archive. I did not re-run any tool. Outcomes below come from published writeups.*

The archive lists it as Forensics at 90 points, and its one-line statement asks how the flag was moved. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Forensics/Trivial%20Flag%20Transfer%20Protocol)

1. **Underline the cues.** The artifact is a capture file (delivery: attachment). The title mentions a transfer protocol.
2. **Primary: Forensics.** The artifact is a capture and the task is to find something in it. *Rejected:* Misc, because an artifact exists. Web, because there is no URL and no HTTP-visible state.
3. **Secondary: "?" (inner-file family).** A file-transfer capture is a container, and what is inside gets its own label. **[Inference]** This is an archetype-based rule, not a cue printed in the statement.
4. **Confidence: likely.** The primary label is solid and the secondary is unseen.
5. **Price it both ways** (placeholder $p$ and minutes, novice team):

| Plan | $p$ | Minutes | EV $= p \times 90$ | Rate $=$ EV $\div$ min | vs going rate 1.0 |
| --- | --- | --- | --- | --- | --- |
| One label (naive) | 0.5 | 15 | 45 | 3.0 | start |
| Two labels | 0.25 | 45 | 22.5 | 0.5 | hold |

The rate fell sixfold ($3.0 \div 0.5$), and the second label flipped the decision. **Kill criterion:** re-triage at twice your minutes estimate. The naive plan fires it at 30 minutes, in the middle of the real work. The chain-aware plan fires it at 90.

#### The failed path

**Wrong hypothesis:** "It is a capture, so it is one Wireshark skill and the flag is in the packets."

**Evidence that kills it.** The capture holds six files moved over TFTP: two text notes, three BMP images and one .deb package. Running `file` on the package shows a Debian package that installs steghide. The two notes are ROT13-shifted. Only one of the three pictures yields a hidden file with the passphrase from the plan note, and another picture rejects it. [Challenge Description +3](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Trivial-Flag-Transfer-Protocol)

That is at least three skills: network forensics, a trivial cipher, and image stego. The misconception it corrects is "every challenge belongs to exactly one category."

### Faded Example

**Case file:** picoCTF 2019, "WebNet0". It is listed as Forensics at 350 points. The statement says the authors found a packet capture and a key and asks you to recover the flag. Do the first three steps yourself, then read the numbers. [github](https://zomry1.github.io/webnet0)

> [!question] Fill the row
>
> 1. *(done for you)* Cues: capture file (attachment), the word "key", the verb "recover."
> 2. *(done for you)* Primary: Forensics.
> 3. Secondary label? Confidence tag?
> 4. Forensics skill: $p_1 = 0.5$, 20 min. The key-handling skill: $p_2 = 0.75$ because the key is supplied, 10 min. Compute $p_{chain}$ (round down to grid), total minutes, EV, and rate. What is the decision against the going rate of 1.0?

> [!check]- Answer & Why  
> **Secondary: Crypto (key material), confidence: likely.** Both families have visible cues, but the crypto part may be only a configuration step. Writeups load the key file into Wireshark's RSA keys list so the TLS stream decodes.  
> [github](https://johantannh.github.io/picoctf2019-writeup/forensics)  
> $p_{chain} = 0.5 \times 0.75 = 0.375 \to 0.25$. Minutes $= 20 + 10 = 30$. EV $= 0.25 \times 350 = 87.5$. Rate $= 87.5 \div 30 \approx 2.9$.
>
> **Decision: start.** The second label cut EV in half versus the one-label price ($0.5 \times 350 = 175$), but the rate is still well above 1.0. A second label means "price it honestly," not "avoid it."

### Boundary Conditions & Failure Modes

- **Over-labelling.** If every row gets a secondary, every row gets cut by $p$ and the table stops discriminating. Tag a secondary only when another family's cue is *visible*, or when the artifact is a container (capture, archive, image set). A plain web challenge such as picoCTF 2021 "Cookies" (a Web challenge worth 40 points whose statement asks for the best cookie and gives a site URL) is **Web, sure, no secondary**. [github](https://xyxj1024.github.io/blog/picoctf-web-exploitation)
- **Terse statements.** Some statements reveal no file format. Rereading adds no information, so tag a guess and price it.
- **The guess spiral.** If more than a third of labels are guesses ($25 \div 3 \approx 8.3$, so nine or more), stop and re-read every statement before pricing anything. Nine re-reads at 15 seconds cost about 2.25 minutes.
- **Misconception: "low confidence means skip."** Confidence changes $p$ and tells you where to re-read. The rate decides whether to attempt. A guess with a rate above the going rate is still worth starting.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Single-skill base: $p = 0.5$. Going rate: 1.0. Label, tag, price and decide on both rows. Choose minutes from 10, 20, 30 or 45.
>
> **A. picoCTF 2019, "la cifra de" (Cryptography, 200 points).** The statement says the author found a cipher in an old book, asks what it says, and gives a netcat host and port.  
> [github](https://djm89uk.github.io/picogym_c.html)  
> **B. picoCTF 2019, "c0rrupt" (Forensics, 250 points).** The statement says only that a file was found and asks you to recover the flag. [github](https://johantannh.github.io/picoctf2019-writeup/forensics)

> [!check]- Answer & Why  
> **A.** Primary: Crypto. Secondary: blank. Tag: likely. "Cipher" and "what it says" are two crypto cues. The host and port is a delivery cue, and no binary is named, so it does not point to pwn. Price: $p = 0.5$, 20 min, EV $= 100$, rate $= 5.0$. Start.
>
> **B.** Primary: Forensics (the verb "recover"). Secondary: blank. Tag: **guess**, because the file's format is not stated. Step $p$ down: 0.25. Price: 30 min, EV $= 62.5$, rate $\approx 2.1$. It is a guess but still above the going rate, so low confidence does not mean skip. Minutes can vary, but check that your rate stays on the same side of 1.0.

> [!question] Transfer  
> picoCTF 2021, "Most Cookies" (Web). The author remarks they are done with homemade encryption and that Flask session cookies should be secure enough. The challenge supplies a server source file and a site address. Give primary, secondary, tag. If a plain web challenge at the same points has $p = 0.75$, what happens to EV here? [ctftime](https://ctftime.org/writeup/26978)[github](https://mh4ck3r0n3.github.io/posts/2025/03/01/most-cookies)

> [!check]- Answer & Why  
> Primary: Web (site address, cookies). Secondary: Crypto (the encryption and security wording). Tag: likely. Price: $0.75 \times 0.5 = 0.375 \to 0.25$, so EV falls to one third of the plain-web version ($0.25 \div 0.75$), and minutes rise too. The cue that justified the secondary was in the statement text, not guessed from the archetype.

### Retention Anchors

**Decision triggers**

- Capture, archive or image set: tag secondary "?" and add minutes.
- Cue from a second family visible in the text: tag it, multiply the probabilities, and round down.
- Remote host with no ELF binary: not pwn.

**Invariants**

- Primary is the first action. Secondary is a needed second skill.
- Every row ends in $p$, minutes, EV, rate, and a decision against the going rate.
- Kill criterion for now: re-triage at 2× your minutes estimate.

**Error traps**

- One label, one skill budgeted (TFTP).
- A secondary on everything.
- Skipping a guess without computing its rate.

**Keep this table.** Columns: id, primary, secondary, tag, $p$, minutes, EV, rate, decision, and a blank "what actually happened." Chapter 7's autopsy reuses it.