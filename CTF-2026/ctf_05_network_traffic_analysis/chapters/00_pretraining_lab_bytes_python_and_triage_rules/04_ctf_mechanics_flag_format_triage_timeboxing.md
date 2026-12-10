## CTF mechanics: flag format, triage, timeboxing

### Advance Organizer

**Where you are.** This is Chapter 0, Unit 4. The earlier units gave you a pinned capture lab (`capinfos`, `tcpdump` and `tshark` each have a defined job), the habit of hashing a capture before touching it, and the byte tools (hex, Base64, `bytes.fromhex`, `base64.b64decode`, `struct.unpack`). Chapter 1 starts the real five-minute capture triage.

**The problem this unit solves.** Before the technique comes the clock. Most lost CTF time isn't spent on hard challenges. It goes to a plausible-looking lead that never produces a new fact, and to submitting strings that merely look like flags. This unit adds three small tools:

1. **Flag format validation.** Screen a candidate against the format before you submit it.
2. **Triage, then timebox.** Read first, rank, then give each challenge a fixed clock.
3. **A written stop-and-re-triage trigger.** Write down in advance the evidence that makes you abandon a hypothesis.

> [!question] Entry Prediction  
> Two retired picoGym pages, as reproduced in public archives (confirm against the live pages and save your own copy):
>
> - **Wireshark doo dooo do doo...** (picoCTF 2021, Forensics, 50 points): "Can you find the flag? shark1.pcapng."
> - **shark on wire 1** (picoCTF 2019, Forensics, 150 points): "We found this packet capture. Recover the flag." Hint: "Try using a tool like Wireshark."
>
> You have 60 minutes and haven't opened either file. Which do you start, and what would you write down before opening it?
>
> > [!check]- Answer & Why  
> > Start with the 50-point page, and write a hypothesis plus a kill condition *before* opening anything. Points are the authors' own difficulty estimate. [Inference] They are a rough proxy for expected time to flag, not a measurement. The pages also differ in shape. The first says "find" and names its file. The second says "recover", which suggests the flag needs reassembling rather than spotting (also [Inference]). Both signals point the same way, so the cheap page goes first. Opening the 150-point file first would be sinking time into whatever looks interesting. That is the failure this unit exists to prevent.

---

### Concrete-to-Abstract Model

**Concrete: the evidence you can read before opening any file.**

| Field on the page | Doo dooo (2021) | shark on wire 1 (2019) | What it tells you |
| --- | --- | --- | --- |
| Points | 50 | 150 | Author's difficulty estimate |
| Verb | "find" | "recover" | Spotting vs. reconstructing [Inference] |
| Hints | none listed | one listed | Fewer hints can mean the author expected little help to be needed |
| Attachment | a saved capture (`.pcapng`) | a saved capture (`.pcap`) | Both extensions are saved captures. Treat them the same for now. |

**Representational: the loop you run on every challenge.**

```mermaid
flowchart TD
  A[Read archived page: points, verb, hints, attachment] --> B[Write one-line hypothesis plus kill condition]
  B --> C[Set timebox: 30 min, trigger at 15 min]
  C --> D[Work: gather evidence]
  D --> E{Clock at 50 percent and no new evidence?}
  E -- yes --> F[Stop. Re-triage: new hypothesis or next challenge]
  F --> B
  E -- no --> G{Candidate string found?}
  G -- no --> D
  G -- yes --> H[Validate shape with flagcheck.py]
  H -- fail --> D
  H -- pass --> I[Submit. The platform is the only real judge]
```

**Abstract invariant.** Every minute is spent against a written hypothesis that has a written way to die. The clock's 50% mark forces the question "what is new?" A format check gates submission, but only the platform confirms a flag.

**Timeboxes for a novice.** Triage is 15 minutes across the whole set. Each challenge then gets 30 minutes in drills. The trigger fires at 15 minutes, half the box.

*"New evidence"* means a new artifact: a string you hadn't seen, a decoded layer, a file extracted, or an observation that kills the hypothesis. Re-reading the same output isn't evidence.

---

### Worked -> Faded Practice + Misconception Repair

**Worked example: hypothesis, crib, validate.** Take *Wireshark doo dooo do doo...*

**Step 1: Fix the evidence.** Hash the capture, then make it read-only. This is hash-then-analyse from earlier units. The file below is a synthetic stand-in, **not** `shark1.pcapng` and not a real flag. It holds junk bytes around a ROT13-encoded format-test string, so the mechanics are visible without spoiling any challenge.

**Step 2: Write the hypothesis and its kill condition** (on paper, before searching):

> *H1: the flag is in the capture's data as plain `picoCTF{...}` text. Abandon H1 if no hit at all by minute 15, or on the first hit that is an encoded prefix.*

**Step 3: Search for the format itself.** You know the flag starts with `picoCTF{`, so search for that prefix in its likely encodings. This is called a *crib*: known plaintext used as a search key. Here are the four prefix forms, each observed in the authoring sandbox:

| Form | Prefix |
| --- | --- |
| Plain | `picoCTF{` |
| ROT13 (each letter shifted 13 places) | `cvpbPGS{` |
| Hex | `7069636f4354467b` |
| Base64, only when the text starts at byte 0 of the encoded data | `cGljb0NU` |

Base64 of the same prefix changes when it starts at a different offset. The three offsets I computed (`cGljb0NURns=`, `QXBpY29DVEZ7`, `QUJwaWNvQ1RGew==`) share no common start. So a missed Base64 crib proves little.

```bash
# Base: Ubuntu 24.04.5 authoring sandbox (pinned Debian/Kali: re-run and diff)
# Packages: coreutils 9.4 (sha256sum, chmod, ls, tr), grep 3.11, Python 3.12.3
sha256sum standin.bin && chmod 444 standin.bin && ls -l standin.bin | cut -d' ' -f1
# observed:
# 58260b89cb5af419d3c06fa58b999f027a431fabe5978a81ac786606b20888e3  standin.bin
# -r--r--r--

grep -a -c 'picoCTF{' standin.bin
# observed: 0        <- H1 (plain text) is dead

grep -a -o -E 'picoCTF\{[^}]*\}|cvpbPGS\{[^}]*\}|7069636f4354467b|cGljb0NU' standin.bin
# observed: cvpbPGS{SBEZNG_GRFG}   <- the ROT13 crib hit
```

**Step 4: Decide.** The plain count of 0 killed H1. The ROT13 hit gives new evidence, so the clock resets to H2: *"the flag is ROT13-encoded."* Alternatives rejected: scrolling raw bytes by eye (slow, no stop rule), and trying decoders at random (no evidence selects one).

**Limit.** In a real capture, a string split across two packets has header bytes between the halves, so a raw-byte search can miss it. If the cribs all miss by minute 15, the trigger says to change approach, not to search harder.

**Step 5: Validate before submitting.** Save this as `flagcheck.py`:

```python
#!/usr/bin/env python3
import re, sys
PATTERN = re.compile(rb"picoCTF\{[^\s{}]+\}")   # screening rule, not the scoreboard's rule
for n, line in enumerate(sys.stdin.buffer.read().split(b"\n"), 1):
    if not line:
        continue
    if PATTERN.fullmatch(line):
        verdict = "PASS"
    elif PATTERN.search(line):
        verdict = "FAIL (flag-shaped text inside a longer line: strip the extra bytes)"
    else:
        verdict = "FAIL (no picoCTF{...} shape)"
    print(f"{n}: {verdict}: {line!r}")
```

```bash
# Base/packages as above (Python 3.12.3, coreutils 9.4, grep 3.11)
grep -a -o -E 'cvpbPGS\{[^}]*\}' standin.bin | tr 'A-Za-z' 'N-ZA-Mn-za-m' | python3 flagcheck.py
# observed: 1: PASS: b'picoCTF{FORMAT_TEST}'
```

**Stop and re-triage if:** no crib hit and no other new artifact at 15 minutes of a 30-minute box.

---

> [!question] Faded step  
> Now *shark on wire 1* ("recover the flag", 150 points, one hint to use Wireshark). Fill in the blanks:
>
> *H1: ______. Timebox: ___ min, trigger at ___ min. Abandon H1 if: ______.*
>
> > [!check]- Answer & Why  
> > A model answer: *H1: the flag is carried in the capture's content and needs reassembling ("recover"), not just spotting [Inference]. Timebox: 30 min, trigger at 15 min. Abandon H1 if none of the four prefix cribs hits by minute 15 and no other new artifact has appeared.* A sentence that merely restates the title ("find the flag in the pcap") is not a hypothesis, because no observation could kill it. The kill condition has to name an observation and a time. Otherwise the trigger is just a mood.

**Misconception 1: "More time on one challenge always converges."** Convergence needs new evidence. A wrong hypothesis produces re-reads, not artifacts. Keep this log in your drills. A blank template is shown here because the real log is your own data:

| Clock | Elapsed | Action | New artifact? (name it) |
| --- | --- | --- | --- |
|  |  |  |  |

If the last column is empty for 20 straight minutes, the log has killed the "keep going" hypothesis. The 50% trigger exists so you notice this at minute 15 instead of minute 60.

**Misconception 2: "A string that looks like a flag is a flag."** Test it with strings that are *obviously* just format tests, not flags from any challenge:

```bash
# Base/packages as above
printf 'picoCTF{FORMAT_TEST}\npicoctf{FORMAT_TEST}\npicoCTF{}\nflag{FORMAT_TEST}\npicoCTF{FORMAT_TEST}\r\npicoCTF{FORMAT_TEST} \npicoCTF{FORMAT TEST}\n' | python3 flagcheck.py
# observed:
# 1: PASS: b'picoCTF{FORMAT_TEST}'
# 2: FAIL (no picoCTF{...} shape): b'picoctf{FORMAT_TEST}'
# 3: FAIL (no picoCTF{...} shape): b'picoCTF{}'
# 4: FAIL (no picoCTF{...} shape): b'flag{FORMAT_TEST}'
# 5: FAIL (flag-shaped text inside a longer line: strip the extra bytes): b'picoCTF{FORMAT_TEST}\r'
# 6: FAIL (flag-shaped text inside a longer line: strip the extra bytes): b'picoCTF{FORMAT_TEST} '
# 7: FAIL (no picoCTF{...} shape): b'picoCTF{FORMAT TEST}'
```

Lines 5 and 6 look identical on screen to line 1 but carry a hidden carriage return or a trailing space. That is a common copy-paste failure, and only a byte-level check shows it. Passing is **necessary, not sufficient**. A decoy can have perfect shape, and only the platform confirms. If a CTF publishes a checksum rule, add it to this validator. The picoCTF archives I read describe no checksum.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(a) Explain.** Why does the trigger fire at 50% of the timebox, and what must you write down *before* starting for it to work?
>
> **(b) Transfer.** You have three archived pages: *Wireshark doo dooo do doo...* (50 points), *shark on wire 1* (150 points), and *Eavesdrop* (picoCTF 2022, Forensics, 300 points, "Download this packet capture and find the flag."). Give the order, one hypothesis line for the first, and its kill condition. Your timebox is 30 minutes.
>
> **(c) Timed drill (2 minutes, no notes).** Write the regex that screens `picoCTF{...}` flags and say what it cannot prove.
>
> > [!check]- Answer & Why  
> > **(a)** At 50% you still have half the box to act on a new plan, so the check is cheap. At 90% it is only a post-mortem. It works only if the hypothesis and the kill condition are written *before* work starts. Otherwise "no new evidence" gets reinterpreted as "almost there".
> >
> > **(b)** Order: 50 points, then 150, then 300, ranked by expected time to flag from points, verb and hints. [Inference] Points are only a proxy, so a page whose first look disproves the ranking is re-ranked at the 15-minute trigger. Example for the first: *H1: the flag is in the capture's data as plain or ROT13 text. Timebox 30 min, trigger at 15. Abandon if none of the four prefix cribs hits and no other new artifact has appeared by minute 15.*
> >
> > **(c)** `rb"picoCTF\{[^\s{}]+\}"` with `fullmatch`. It proves only that the string has the right shape. It cannot prove the flag is correct, because a decoy with the same shape passes. The platform is the only judge.

---

### Retention Anchors

**Core primitives**

- Flag format as both a *search key* (encoded prefix cribs) and a *submission gate* (`fullmatch` on bytes).
- Triage then timebox: 15 minutes ranking pages, 30 minutes per challenge, trigger at 15.
- A written hypothesis with a kill condition naming an observation and a time.

**Causal edges**

- Wrong hypothesis → no new artifacts → the log stays empty → the 50% trigger forces a change.
- Known prefix → cribs in several encodings → fast confirm or kill of "plain text" without scrolling.
- Hidden `\r` or trailing space → looks like a flag → fails the byte-level check.

**Boundary conditions**

- Base64 cribs only match at one offset. A miss is weak evidence.
- Raw-byte search can miss strings split across packets.
- Points and verbs are proxies [Inference]. Re-rank when evidence disagrees.
- A passing format check never replaces platform confirmation.

**Next:** ch01.it01 opens the capture file itself.
