## Passphrase-Gated Extraction Within a Timebox

### Advance Organizer

**Goal:** Given any media file that steghide/stegseek can target, run a bounded three-stage passphrase sweep — empty, context-derived, bounded wordlist — in that order, and validate success by the extracted file's header, not by the tool's exit message.

**Prerequisite refreshers (1 sentence each):**

- ch04.it02 — steghide is a coefficient-domain embedder: it writes into the DCT coefficients you mapped last unit, which is exactly why JPEG recompression destroys the payload but a passphrase, not detection, is what gates reading it back.
- ch01.it02 — Tier 0 (`file`, `exiftool`, `strings`) is where your context-derived passphrase candidates come from; you already harvested them before you knew you'd need them.

**When this procedure applies:** the carrier's magic bytes (not its extension) identify it as JPEG, BMP, WAV, or AU — the only containers steghide supports — and either `steghide --info` or `stegseek --seed` confirms embedded data is present and asks for a passphrase. If the file is PNG, GIF, or anything else, this procedure does not apply; route to the LSB-plane or chunk-carrier procedures instead.

> [!question] Entry Prediction  
> You're handed `cute-alien.jpg` from a retired capture-the-flag box. `steghide --info` confirms it holds embedded data and prompts for a passphrase. Two novices try two different first moves:
>
> - Novice A presses Enter (empty passphrase) and gives up when it fails, concluding there's no real payload.
> - Novice B skips straight to `stegseek cute-alien.jpg /usr/share/wordlists/rockyou.txt` — the full 14-million-line list — as their very first command on every JPEG they ever see.
>
> What does each novice get wrong?  
> [!check]- Answer & Why  
> Novice A is wrong because a failed **empty** passphrase says nothing about whether a payload exists — steghide's decode failing on one specific guess only rules out that guess. The next cheapest probe (context-derived passphrases) hasn't been tried yet. Novice B is wrong for a different reason: rockyou.txt-first is **roulette with a bigger list** — it's not wrong because it can't work, it's wrong because it burns 15 minutes of timebox on every file even when the real passphrase was a one-second context guess sitting in the challenge's own title or filename. Information gain per second says: cheapest, highest-probability probes first.

### Conceptual Why + Worked Example

**Why this order.** Passphrase recovery is a cost/yield problem, same as the Tier-0 sweep (ch01.it01): the empty passphrase costs under a second and catches careless challenge authors who disabled encryption or left it blank. Context-derived passphrases — words pulled from the challenge title, `exiftool` output, `strings` hits, or the filename itself — cost seconds each and catch authors who hid the key in plain sight on purpose, which is extremely common in CTF-style stego because the author wants the passphrase *findable*, not brute-forceable. Only after both of those are exhausted does a bounded wordlist attack make sense, because it is the only probe whose cost (minutes) can exceed its yield if run first.

**Branch table for this sweep:**

| Stage | Probe | Cost | Result → next step |
| --- | --- | --- | --- |
| 1 | Empty passphrase | ~1 sec | Extracts clean header → done. Fails → Stage 2. |
| 2 | Context-derived guesses (title, metadata, strings, filename) | seconds each | Extracts clean header → done. All exhausted → Stage 3. |
| 3 | Bounded wordlist (stegseek, 15-min wall clock) | up to 15 min | Hit → validate header. Timeout/exhausted → stop, re-triage carrier class. |

**Worked Example, Part 1 — context passphrase wins (TryHackMe "Agent Sudo," retired).** The box's FTP share contains `cute-alien.jpg` alongside a note hinting the images are "fake" and alien-themed. Running steghide directly against the context, rather than a wordlist, is the move:

```
# Base: Kali Linux rolling, package steghide 0.5.1
$ steghide extract -sf cute-alien.jpg
Enter passphrase: Area51
wrote extracted data to "message.txt".
```

The passphrase "Area51" is not a dictionary hit — it's a context-derived guess pulled straight from the file's own alien theme, exactly the Tier-0 harvesting from ch01.it02 applied one layer deeper. The extraction succeeded in one guess, zero wordlist time spent. Validation is the header, not the message: `file message.txt` reports ASCII text, and only then is the content trusted — the recovered text opens with a greeting to "james" and states his login password, which is unverifiable by exit code alone since steghide's "wrote extracted data" line fires even on garbage output if the compression layer happens to parse. [github](https://github.com/yaguine/agent_sudo)[infosecwriteups](https://infosecwriteups.com/agent-sudo-tryhackme-walkthrough-51f498173149)

**Worked Example, Part 2 — context fails, bounded wordlist wins (TryHackMe "Brooklyn Nine Nine," retired).** Here's the case that kills the misconception directly. First, the empty-passphrase probe:

```
$ steghide extract -sf brooklyn99.jpg
Enter passphrase:
steghide: can not uncompress data. compressed data is corrupted.
```

A novice reads steghide's report that the compressed data is corrupted as proof the file carries no real payload. That hypothesis is wrong, and the falsifying move is the next stage, not a different file. Context guesses (show title, character names, episode references) are tried and exhausted next — none land. So, with both cheaper probes spent, the bounded wordlist runs: [github](https://damo004.github.io/cybersecurity-blog/thm/brooklyn99)

```
# stegseek 0.6, installed via: sudo dpkg --install stegseek_0.6-1.deb
$ stegseek brooklyn99.jpg /usr/share/wordlists/rockyou.txt
StegSeek 0.6 - https://github.com/RickdeJager/StegSeek
[i] Found passphrase: "admin"
[i] Original filename: "note.txt".
[i] Extracting to "brooklyn99.jpg.out".
```

The password that successfully cracked the file was "admin," found after trying roughly twenty thousand candidates, and on this tool version the full list is exhausted in about two seconds in practice — well inside any 15-minute timebox. `file brooklyn99.jpg.out` confirms plain text before the content is read. The corrupted-data message from Stage 1 was never evidence of "no payload" — it was evidence of "wrong passphrase," full stop. That's the hypothesis-ledger entry: **claim** — no payload; **falsifying artifact** — a working context-or-wordlist passphrase on the identical file. [github](https://challoufghassen.github.io/posts/Brooklyn-Nine-Nine)

### Faded Example

Retired challenge: TryHackMe "Lucky Panther." You're handed `luckypanther.jpg`. Fill in the missing stages.

1. Run `steghide --info luckypanther.jpg`. Output: format jpeg, a capacity figure, and a passphrase prompt — data is present, passphrase unknown.
2. **[Your step]** — before touching any wordlist, what do you try, and from where do you source the candidates?
3. All context guesses fail. **[Your step]** — what command do you run next, with which wordlist, and what wall-clock limit do you set before you'd stop regardless of progress?
4. The tool reports a found passphrase and an extraction path. **[Your step]** — how do you confirm the extraction is real before reading or trusting its contents?

> [!check]- Answer & Why  
> **Step 2:** Pull candidates from the same Tier-0 surfaces as Agent Sudo — the room's title and theme ("panther," "lucky"), `exiftool luckypanther.jpg` output, `strings -n 6 luckypanther.jpg`, and the filename itself. Try each by hand with `steghide extract -sf`. This is cheap (seconds) and must be exhausted before any wordlist, same cost/yield logic as the worked example.  
> **Step 3:** `stegseek luckypanther.jpg /usr/share/wordlists/rockyou.txt`, with a 15-minute wall-clock cap set before starting (`timeout 900 stegseek ...` or a watch on the clock). In the public record of this exact challenge, StegSeek did recover a passphrase from the rockyou.txt list — the original write-up redacts the literal string, so treat the specific passphrase as unverifiable here and don't invent it; what's verifiable is the method and that it landed inside the timebox.  
> **Step 4:** Run `file` on the extracted output path stegseek reports, before opening it. steghide/stegseek print a success line (`wrote extracted data` / `Extracting to ...`) even when the underlying bytes are a decode artifact rather than a true match in rare edge cases on corrupted carriers — the file command's magic-byte read is the actual oracle, matching the "payload plausibility check" you already use in Tier 0. [dev](https://dev.to/saramazal/official-write-up-for-the-lucky-panther-ctf-tryhackme-room-lp8)

### Boundary Conditions & Failure Modes

- **Wrong carrier class:** steghide only parses JPEG, BMP, WAV, AU. If `file` reports PNG or GIF, this entire three-stage sweep is the wrong tool — route to LSB-plane extraction instead. Running stegseek against a PNG is a roulette signature: no stated reason, because the tool cannot act on that format at all.
- **Wordlist exhausted, no hit:** this is the re-triage trigger. It does **not** mean no payload — it means these three probes, with this wordlist, found nothing. Next moves: a larger or targeted wordlist (CeWL-generated from the challenge's own text), or reconsider whether the carrier is steghide at all versus raw LSB.
- **Timebox expires before the list finishes:** stop anyway. A partially-run 14-million-line list against a slow host is a sunk cost; log it in the coverage ledger as "rockyou.txt, N% complete, no hit" and move to the next-highest-yield probe rather than letting the clock run unbounded.
- **Audio carriers (WAV/AU):** the same three stages apply unchanged — empty, context, bounded wordlist — since steghide's passphrase gate doesn't care whether the coefficient domain underneath is JPEG DCT or audio sample encoding; the one difference is you don't yet have tools to inspect the audio's internal structure, so validation still rests on the extracted file's header, not on listening to it.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> You're given `evidence.jpg` from a retired box. `file evidence.jpg` reports JPEG. `steghide --info evidence.jpg` confirms embedded data and a capacity figure, then prompts for a passphrase. You have the challenge title, a README, and the file itself — no wordlist run yet. List your next three commands in order, state the one-sentence reason for each, and state your timebox before starting stage three.  
> [!check]- Answer & Why
>
> 1. `steghide extract -sf evidence.jpg` with an empty passphrase — near-zero cost, catches an unencrypted or author-disabled-encryption case.
> 2. `exiftool evidence.jpg` and `strings -n 6 evidence.jpg`, then `steghide extract -sf evidence.jpg` by hand with each context candidate (title words, metadata fields, filename fragments) — still seconds per try, and CTF authors routinely hide the key in plain sight rather than relying on brute force.
> 3. `stegseek evidence.jpg /usr/share/wordlists/rockyou.txt`, wall-clock capped at 15 minutes — only now, because this is the one probe whose cost can exceed its yield if run earlier.  
>    Reason for the order throughout: information gain per second, cheapest-and-most-probable first — identical logic to the Tier-0 sweep in ch01.it02 and the roulette-cost argument in ch01.it01, just applied to passphrases instead of whole tools.

> [!question] Transfer (Novel Case)  
> A retired challenge hands you `call.wav`. `file call.wav` reports WAV audio. `steghide --info call.wav` confirms embedded data and a passphrase prompt — same prompt shape as the JPEG cases above. Does your three-stage procedure change for an audio carrier, and if the bounded wordlist stage times out with no hit, what's your very next move?  
> [!check]- Answer & Why  
> The procedure itself does not change: empty, then context-derived, then bounded wordlist with the same 15-minute cap, because steghide's passphrase gate sits in front of the coefficient domain regardless of whether that domain is JPEG DCT or audio samples — the gate logic, and the header-based validation, are carrier-agnostic. If the wordlist times out, re-triage: this result is bounded by the three probes actually run with this wordlist, so the next move is either a targeted/larger wordlist or stepping back to ask whether the hidden content is steghide-gated at all versus a different audio-domain carrier you haven't been taught to inspect yet — not a conclusion that the file is clean.

### Retention Anchors

- **Decision trigger to start this procedure:** magic bytes say JPEG/BMP/WAV/AU **and** `steghide --info` (or `stegseek --seed`) confirms embedded data with a passphrase prompt.
- **Invariant — order never reverses:** empty → context-derived → bounded wordlist. Running the big wordlist first is roulette with a bigger list, not a shortcut.
- **Invariant — validate by header, not by exit message:** a tool's "wrote extracted data" / "Found passphrase" line is not proof; `file` on the output path is.
- **Error trap:** reading a steghide decode failure ("corrupted," "can not uncompress") as proof of no payload. It is proof of a wrong passphrase only — the Brooklyn Nine Nine case is the stored counterexample.
- **Timebox:** 15 minutes of wordlist wall-clock time per file. Expiry or exhaustion is the re-triage trigger, not a reason to keep extending the same list.
- **Next unit (ch04.it04):** Error Level Analysis — a JPEG recompression-artifact detector for *edits*, explicitly not a payload detector, so it will not substitute for anything in this unit's sweep.



Create a doc
