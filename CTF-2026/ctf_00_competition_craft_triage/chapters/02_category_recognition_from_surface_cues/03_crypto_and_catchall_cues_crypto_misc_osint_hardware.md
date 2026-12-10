## Crypto and Catch-All Cues: Crypto, Misc, OSINT, Hardware

### Advance Organizer

In ch02.it01 you learned that a remote host plus a web or ELF cue means a **remote-service** challenge. In ch02.it02 you learned that a file with no remote service means an **offline artifact**: reverse it, recover from it, or dig a file out of it. This unit covers what is left over, the challenges that don't fit either family cleanly.

You will learn three new shapes:

- **Crypto cue:** scrambled text or numbers, or the source of a scrambling scheme, with wording like "recover the plaintext." *Ciphertext* is the scrambled message, *plaintext* is the readable one, and a *key* is the secret that controls the scrambling.
- **Misc/OSINT cue:** no artifact at all, or a question about public information. *OSINT* (open-source intelligence) means finding answers in public sources such as maps, social posts and archives. The risk here is **unbounded search**, meaning you can't know when you've exhausted the possibilities.
- **Hardware/firmware cue:** memory dumps or schematics that may require a physical device. *Firmware* is the program stored inside a device, and a *dump* is a file copy of it.

The problem this solves is the 25-challenge triage in your goal. These categories produce the worst surprises: an hour lost to a search with no floor, or a "hardware" challenge your team can't touch.

> [!question] Entry Prediction  
> A scoreboard entry gives you an 11-letter string `UFJKXQZQUNB`, an 11-letter key `SOLVECRYPTO`, and a file called `table.txt`. Before reading on, commit to three things: the category, the first probe you'd run, and how many minutes you'd give it.

> [!check]- Answer & Why  
> **Crypto**, probe by shape, about 20 minutes. Scrambled letters plus a key plus a lookup table all point to a classical cipher, a pencil-and-paper scrambling scheme. The first probe costs no tools: compare the ciphertext length with the key length. Equal lengths suggest one key letter per ciphertext letter. If you guessed "reversing" or "forensics", note that nothing here is a program or a recoverable file. Everything needed is already in the statement.

### Intuition to Formalism (Concreteness Fading)

**Concrete: the anchor, picoCTF 2019 "Easy1" (retired, archived in picoGym).** The statement describes a one-time pad that is only secure while the key is secret, then hands you the ciphertext `UFJKXQZQUNB`, the key `SOLVECRYPTO`, and a table. The attached `table.txt` is plain ASCII text, and the ciphertext and key are both 11 characters long, so each ciphertext letter pairs with exactly one key letter. The writeups wrap the decrypted word as `picoCTF{CRYPTOISFUN}`. One writeup points out that the scheme is actually a Vigenère cipher, despite the "one time pad" wording. Treat challenge wording as flavor, not as a diagnosis. [netlify](https://0xkakashiofficial.netlify.app/posts/picogym/cryptography/easy1/)[gitbook](https://ir0nstone.gitbook.io/notes/writeups/picogym/cryptography/easy1)

**Representational: the table, as arithmetic.** Number the letters A=0, B=1, … Z=25. Each pair undoes a shift, with "mod 26" meaning "wrap around the alphabet like a clock":

| Position | Ciphertext | Key | C − K | Wrapped to 0–25 | Plain |
| --- | --- | --- | --- | --- | --- |
| 1 | U = 20 | S = 18 | 2 | 2 | C |
| 2 | F = 5 | O = 14 | −9 | 17 | R |
| 3 | J = 9 | L = 11 | −2 | 24 | Y |

**Abstract: the invariant.**

$$
P_i = (C_i - K_i) \bmod 26
$$

Here $P_i$ is the plaintext letter number, $C_i$ the ciphertext letter number, and $K_i$ the key letter number. This is one equation rearranged from "encrypt = plain + key," which you already know how to do.

**The recognition rule.** Scrambled letters or numbers, plus recover/decrypt/decode wording, plus a key or scheme in the statement, makes it **crypto**. Identify the scheme by its shape: lengths, alphabet, and size of numbers. Don't start with algebra.

### First-Principles Mechanism & Misconceptions

**Why shape works.** Classical ciphers leave fingerprints. Letters stay letters, lengths are preserved, and a key matching the ciphertext length means a position-by-position rule. The fingerprint tells you which finite set of schemes to test, and that finiteness is what makes crypto *bounded*: you know when you're done.

**Runnable evidence.** *Environment: Ubuntu 24.04.5 LTS (a Debian derivative), `python3` 3.12.3, standard library only. I did not run a Debian or Kali image. Since no packages are installed, `python3` on Kali should behave the same [Inference].*

```bash
python3 easy1.py
```

How to read `easy1.py` without writing it: `zip(ct, key)` walks both strings in lockstep, `ord()` turns a letter into a number, `% 26` wraps it, and `chr()` turns it back into a letter. The second line adds the key instead of subtracting it. The last loop tries every single shift of the whole ciphertext.

Observed output:

```text
lengths: 11 11
subtract key : CRYPTOISFUN
add key      : MTUFBSQOJGP
 0 UFJKXQZQUNB
 1 VGKLYRARVOC
 2 WHLMZSBSWPD
 3 XIMNATCTXQE
 4 YJNOBUDUYRF
 5 ZKOPCVEVZSG
 6 ALPQDWFWATH
 7 BMQREXGXBUI
 8 CNRSFYHYCVJ
 9 DOSTGZIZDWK
10 EPTUHAJAEXL
11 FQUVIBKBFYM
12 GRVWJCLCGZN
13 HSWXKDMDHAO
14 ITXYLENEIBP
15 JUYZMFOFJCQ
16 KVZANGPGKDR
17 LWABOHQHLES
18 MXBCPIRIMFT
19 NYCDQJSJNGU
20 OZDERKTKOHV
21 PAEFSLULPIW
22 QBFGTMVMQJX
23 RCGHUNWNRKY
24 SDHIVOXOSLZ
25 TEIJWPYPTMA
```

**The wrong hypothesis, killed by evidence.** "Easy" plus letters suggests a **Caesar cipher**, which shifts every letter by the same amount. The 26 lines above are every possible Caesar shift. None reads as English, and a Caesar cipher would not need an 11-letter key. Adding the key instead of subtracting it (`MTUFBSQOJGP`) also gives nonsense, and one public writeup records the same dead end. That solver also first tried combining key and ciphertext the wrong way and got a meaningless string. Caesar is rejected because the key length matches the ciphertext, and the wrong direction is rejected because the output isn't words. [scrapbox](https://scrapbox.io/cist-it/Easy1)

> [!question] Misconception check: "Crypto challenges always require heavy mathematics."  
> Predict: how much math did Easy1 need? How about "The Numbers" (picoCTF 2019, retired)? There the image shows `16 9 3 15 3 20 6 { 20 8 5 14 21 13 2 5 18 19 13 1 19 15 14 }`.

> [!check]- Answer & Why  
> **Refute:** Easy1 needed subtraction and a wrap-around. "The Numbers" is worth 50 points in one writeup and was solved by turning each number into its alphabet position. **The off-by-one failure:** mapping each number $n$ to the letter at index $n$ (with A at index 0) gives `QJDPDUG{UIFOVNCFSTNBTPO}` in my run. The statement says the flag starts with PICOCTF, and `QJDPDUG` doesn't, so the hypothesis dies on the first seven letters. Mapping $n \to n-1$ gives `PICOCTF{THENUMBERSMASON}`. **Repair:** "numbers" on the surface is a cue to *identify the encoding*. Check your decode against any known prefix before trusting it. **Boundary:** the same archive also lists RSA-named challenges such as miniRSA and b00tl3gRSA2, where number size grows. So the repaired rule is: *the size of the numbers and the presence of scheme source set the timebox. They don't set whether the challenge is crypto.* [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/https-github.com-m14ghost-picoctf-2019-writeup/cryptography-1/the-numbers)[github](https://djm89uk.github.io/picogym_c.html)

### Contrasting Cases

|  | Easy1 (crypto) | The Numbers (crypto, trivial) | BabySoC / BudgetSoC (hardware in name only) | CyberSci 2023 badge (device required) |
| --- | --- | --- | --- | --- |
| Surface cue | key, table, short ciphertext | image of numbers, flag format given | flash dump of a small chip | physical badge to dump |
| Delivery | attachment | attachment | attachment | physical object |
| First probe | length match; subtract | alphabet position check | `file`, then `strings` | none without the badge |
| Bounded? | Yes | Yes | Mostly yes | n/a |
| Free equivalent | python3, no packages | python3, no packages | the dump itself | none |

The justCTF 2024 Teaser challenges are catalogued under Misc and Forensics. In the BabySoC writeup, `file` reports only "data" for the dump. That is the magic-bytes probe from ch02.it02 coming back inconclusive. A writeup on the sequel, BudgetSoC, says strings in the dump make it obvious that it's ESP32 firmware, a small chip's program. So a `file` result of "data" means "try the next cheap probe", not "stuck". Also, one writeup notes that static analysis alone lacks runtime memory, and suggests emulating the firmware. I did not re-run these here because the network is disabled in this environment, so the `file` result above is quoted from the public writeup. [Tags: xtensa xor esp32 +2](https://ctftime.org/writeup/39209)

**Non-example: a "hardware" label that is really a remote service.** In Google CTF 2022 "hardware-weather" you get a datasheet PDF, a `firmware.c` source file, and a host and port. The challenge supplies both the attachments and a server host and port, and the writeup solves it through that connection. Despite the category name, this is remote-service plus source-given, so it belongs to the ch02.it01 family, with no device needed. [ctftime](https://ctftime.org/writeup/34551)

**Device-required case.** The CyberSci 2023 hardware challenge asks you to dump firmware from a provided hardware badge using a command-line programmer. The tool itself is free, but the badge is not. Free equivalent: **none**, unless organizers publish a dump. Label it long-shot and skip it if your team lacks the device. [github](https://github.com/UNBCTF/writeups/blob/main/Challenges/2023/cybersci2023/hardware-challenge/hardware-challenge.md)

### First-Principles Mechanism: Bounded vs Unbounded

*Bounded* means the statement carries everything needed and there is a finite list of things to try (26 alphabet shifts; one key pairing). *Unbounded* means the answer lives out in the world, each probe spawns more probes, and nothing tells you when you've looked everywhere.

**Why unbounded search carries the highest kill risk.** A finished crypto probe gives a clean yes or no. A finished search gives "not found yet", which never proves "not findable." Three failure modes show up in public writeups:

- **Hours with no floor.** One solver spent most of the first day cross-referencing nearby gas stations and restaurants. [ctftime](https://ctftime.org/writeup/33504)
- **Fresh eyes beat sunk hours.** Another team spent hours on dead ends, and a rest the next day let them find the exact location in about ten minutes. [medium](https://medium.com/@alwingt.edu/osint-challenge-writeup-0cc8690d6d73)
- **External state can break or vanish.** In DeadSec CTF 2024, the organizers acknowledged after a few hours that one search-based challenge was broken. The same Medium writeup's author found that the challenge site had been closed down by the time of writing. [github](https://warlocksmurf.github.io/posts/deadsecctf2024)[medium](https://medium.com/@alwingt.edu/osint-challenge-writeup-0cc8690d6d73)

> [!question] Misconception check: "OSINT is easy because it's just searching the web."  
> Predict: what two things can happen when you search for an answer that no crypto or hardware dump can produce?

> [!check]- Answer & Why  
> **Refute:** searching is easy to *start*, not easy to *finish*. **Repair:** you can burn an hour with no new leads, and the challenge itself can be broken or taken offline. So the timebox is set by *you* before starting, not by the challenge. **Boundary:** some OSINT *is* bounded. If the statement names a person and asks one fact tied to one public profile, a quick first probe tells you. If you can't name that first probe, you're in unbounded territory.

### Scored Decisions and Timeboxes

Every triage ends in a score. Recall from earlier units: expected value is $\text{EV} = p \times \text{points}$, and rate is $\text{rate} = \text{EV} / \text{minutes}$. Use the coarse grid for $p$: 0.05, 0.1, 0.25, 0.5, 0.75.

*Only "The Numbers" has an archived point value (50). Every other number below is a placeholder for the arithmetic. On a real scoreboard, read the points off the board.*

| Challenge | Category | p (your estimate) | Points | EV | Timebox | Rate | Stop and re-triage if |
| --- | --- | --- | --- | --- | --- | --- | --- |
| The Numbers | Crypto, bounded | 0.75 | 50 | 37.5 | 10 min | 3.75 | decode doesn't match known prefix after 2 attempts |
| Easy1 | Crypto, bounded | 0.5 | 100 (placeholder) | 50 | 20 min | 2.5 | key length ≠ ciphertext length, or 3 min pass with no named probe |
| Device-only badge | Hardware | 0.05 | 200 (placeholder) | 10 | skip | n/a | you lack the physical device |
| Unbounded OSINT | OSINT | 0.25 | 100 (placeholder) | 25 | **capped at 15 min** | 1.67 | no *new named lead* (a name, place, username or date) within 10 min |

For the OSINT row, the rate only holds if the cap is enforced. Without the cap, the true $T$ is undefined and the rate is meaningless. **If you cannot name a first probe within 3 minutes, bucket it long-shot and move on.** Keep these one-line decisions: Chapter 7's autopsy template reuses them.

> [!question] Scoring Prediction  
> Using the OSINT row (p = 0.25, 100 placeholder points), predict the rate at the 15-minute cap. Then predict what happens to the rate if the search quietly runs to 60 minutes, and how it then ranks against Easy1 and The Numbers.

> [!check]- Answer & Why  
> At the cap: $\text{rate} = 25 / 15 \approx 1.67$. At 60 minutes: $25 / 60 \approx 0.42$, far below Easy1 (2.5) and The Numbers (3.75). The EV never changed. Only the time spent did, which is why unbounded search drags down your score per minute faster than any bounded category. This is the reason the cap and the "new named lead within 10 minutes" kill criterion are set *before* you start, not discovered afterward.

```mermaid
flowchart TD
  S["Read statement and attachments"] --> Q{"What is in front of you?"}
  Q -->|"scrambled text or numbers, recover wording"| C["Crypto cue"]
  Q -->|"dump, schematic or board photo"| H["Hardware cue"]
  Q -->|"no artifact, or public-info question"| M["Misc or OSINT cue"]
  C --> C1["Bounded: test finite schemes. About 20 min"]
  H --> H1{"Where does the device live?"}
  H1 -->|"dump file given"| H2["Offline family: file, strings"]
  H1 -->|"remote service simulates it"| H3["Remote family: nc to host"]
  H1 -->|"physical device required"| H4["Long-shot. Free equivalent: none"]
  M --> M1{"Can you name a first probe in 3 min?"}
  M1 -->|"yes, finite answer space"| M2["Bounded misc. About 15 min"]
  M1 -->|"no, open-ended search"| M3["Unbounded OSINT. Hard cap, highest kill risk"]
```

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Explain in two sentences why a crypto challenge is *bounded* and an open-ended OSINT question is not. Then state what you do if no first probe comes to mind in 3 minutes.

> [!check]- Answer & Why  
> A classical cipher has a finite set of candidate schemes, so a probe returns a clear yes or no and you know when you're done. An open search can always have one more unexplored source, so "not found" never means "not findable." With no first probe after 3 minutes, bucket it long-shot and move to the next challenge. The 3-minute rule is a cheap test of whether you understand the shape at all.

> [!question] 2. Discrimination  
> Label each as crypto, hardware (offline family), hardware (remote family), hardware (device required), or unbounded OSINT, and say which has a free equivalent: (a) justCTF 2024 BabySoC, a flash dump file. (b) Google CTF 2022 hardware-weather, with `firmware.c` and a host and port. (c) the CyberSci 2023 badge.

> [!check]- Answer & Why  
> (a) Hardware, offline family. A dump is a file, so `file` then `strings` apply, and the free equivalent is the dump itself. (b) Hardware by name, remote family by shape. The device is simulated behind a host and port, so `nc` is the free equivalent. (c) Hardware, device required. There is no free equivalent for the badge, so label it long-shot.

> [!question] 3. Novel transfer  
> A past SDCTF 2025 challenge asks you to work out which cities a person named Piotr visited on each of six specific days in May. A public writeup says it combines two geolocation tasks, finding a place from clues in images, with ordinary open-source searching. Give the category, bounded or unbounded, a timebox, and a kill criterion.

> [!check]- Answer & Why  
> The writeup describes two geolocation tasks plus classic open-source searching, with one answer per day. That makes it **OSINT, unbounded**: several linked lookups and no finite candidate list. Timebox 15 minutes for a novice before re-triaging. Kill criterion: no new named lead (a city, username or date) within 10 minutes. Its "worth it" depends on points and on whether anyone on the team has done geolocation before. Without that, it's a long-shot. [ctftime](https://ctftime.org/writeup/40246)

> [!question] 4. Spiral link (ch02.it02)  
> TyphonCTF 2023 "dumbiotpart1" gives a link and a dump file. Running `file` on the dump reports a Squashfs filesystem (a compressed file-tree format). Which earlier-unit family and cue does this match, and does it need a device?

> [!check]- Answer & Why  
> `file` reports "Squashfs filesystem, little endian, version 4.0" for the dump. That is the **container cue** from ch02.it02 (a file inside a file), with a remote link as well, so the delivery mode is both attachment and remote service. No device is needed because the dump is already a file. The free equivalent for inspection is `file` and `strings`. I did not run this myself since the network is disabled here, so the `file` line is quoted from the public writeup. [ctftime](https://ctftime.org/writeup/37395)

### Retention Anchors

- **Crypto cue:** scrambled text or numbers + recover/decrypt wording + key or scheme given. First probe is by shape (length match, alphabet, number size). Verify any decode against a known prefix.
- **Bounded vs unbounded:** bounded means finite candidates, so a probe gives yes or no. Unbounded means "not found" never proves "not findable."
- **Unbounded search carries the highest kill risk.** Set the cap yourself, and make it shorter than for bounded categories.
- **Hardware label:** dump file means offline family. Simulated device behind a host and port means remote family. Physical device required with no published dump means long-shot, no free equivalent.
- **Easy1 anchor:** subtract key from ciphertext, mod 26, gives CRYPTOISFUN.
- **Causal edges:** key length = ciphertext length → per-letter scheme → rules out single-shift Caesar. Wrong direction or wrong index → nonsense output → check against known prefix.
- **Refuted:** "crypto needs heavy math" (subtraction and alphabet position solved both anchors). "OSINT is easy" (hours of dead ends, broken challenges, offline sites).
- **Stop rule:** no first probe in 3 minutes → long-shot. Every triage ends with a label, a p on the grid, EV, rate, a timebox and a kill criterion.