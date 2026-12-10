## Chapter 2 Synthesis: Category Recognition from Surface Cues

*Source basis: the four units' Retention Anchors. Items marked **(assumption)** are my additions for practice, such as point values, minute estimates, and the going rate. They are not from the units.*

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Surface cues: channel plus first artifact"] --> B["Channel proposes a family"]
  B --> C["Artifact decides the label"]
  C --> D{"Host and port present?"}
  D -->|yes| E["Remote family"]
  D -->|no| F["Offline family"]
  E --> E1["Web: URL plus cookies, headers, page source"]
  E --> E2["Pwn: host and port plus an ELF"]
  E --> E3["Host and port but no ELF: not pwn"]
  F --> F1["file output overrides the extension"]
  F1 --> F2["Reversing: program logic, find the input"]
  F1 --> F3["Forensics: record or image, find what is in it"]
  F1 --> F4["Container: file inside a file, list it"]
  A --> G["Scrambled text plus decrypt wording plus key or scheme"]
  G --> H["Crypto: first probe by shape, verify against known prefix"]
  H --> I{"Bounded or unbounded?"}
  I -->|bounded| J["Probe gives yes or no"]
  I -->|unbounded| K["Self-set cap, shorter than bounded: highest kill risk"]
  A --> HW["Hardware: dump file is offline, simulated device behind host and port is remote, physical device with no dump is long-shot"]
  C --> Q["No verb or shape match by 2:00: unlabelled, p 0.25 or lower"]
  C --> L["1, 2, or 3 or more cues map to p 0.25, 0.5, 0.75"]
  L --> M["Second-family cue: tag it, multiply, round down"]
  M --> N["Row: p, minutes, EV, rate, decision vs going rate"]
  N --> O["Kill criterion: re-triage at 2x minutes"]
  O --> P["Chapter 7 autopsy reuses this table"]
```

**Reading the map:**

- The channel (URL, host and port, file) only proposes a family. The artifact you inspect settles the label.
- Every path ends in the same row: a label, a probability from the cue-count grid, minutes, EV, rate, and a kill criterion.

### Side-by-Side Discrimination Table

| Pair | Choose A when… | Choose B when… | Failure mode if confused |
| --- | --- | --- | --- |
| **Web vs Pwn** (remote family) | **Web:** URL plus HTTP-visible state (cookies, headers, page source). | **Pwn:** remote host and port plus an ELF. The flag sits remotely, so you exploit the program. | "A URL means web" (it may only serve a download). "`nc host port` means pwn" (Based is solved by converting data). |
| **Channel vs Artifact** | **Channel:** use it to propose a family. | **Artifact:** use it to decide the label. | Treating a connection success as a category. It proves a socket, not a category. |
| **Source-given vs Black-box** | **Source-given:** you can read the code. | **Black-box:** you cannot. | Budgeting the wrong first action. |
| **Reversing vs Forensics** (offline) | **Reversing:** program logic, no service, find the input. | **Forensics:** a record or image, find what is in it. | "Any binary is pwn" (format is not task). "Any image hides stego" (check structure first). |
| **Forensics vs Container** | **Forensics:** inspect what the record or image contains. | **Container:** a file inside a file, so list it. A ZIP index at the end means an image with an appended archive still opens as an image. | Trusting the extension or the viewer instead of `file` output and a structural check. |
| **Bounded vs Unbounded** (crypto and catch-all) | **Bounded:** finite candidates, so a probe gives yes or no. | **Unbounded:** "not found" never proves "not findable." | Running an unbounded search with a bounded-style cap. Unbounded carries the highest kill risk, so set a shorter cap yourself. |
| **Primary vs Secondary** | **Primary:** the first action. | **Secondary:** a needed second skill. | Budgeting one skill when two are needed (the TFTP trap). Or putting a secondary on everything. |
| **Hardware: three states** | **Dump file:** offline family. Simulated device behind host and port: remote family. | **Physical device required, no published dump:** long-shot, no free equivalent. | Labelling every hardware challenge "hardware" instead of by where the artifact lives. |
| **Guess vs Computed skip** | **Computed:** compute the rate, then compare it to the going rate. | **Uncomputed:** skip on feel. | Skipping a guess without computing its rate. |

### Interleaved Practice Set

> [!question] Problem 1: Three first looks  
> Classify each, naming the cue that decides it.
>
> - **A:** A URL. The page source shows a cookie named `role=guest`. Nothing downloads.
> - **B:** A URL that only serves a file, `chal.bin`. There is no host or port. `file` reports ELF.
> - **C:** `nc host port` and nothing attached. The server prints a number in binary and asks for the decimal value.
>
> What is the probability for A, if you count its cues?

> [!check]- Answer & Why
>
> - **A is web.** The URL, the cookie, and the page source are all HTTP-visible state. That is three cues, so p = 0.75.
> - **B is in the offline family, probably reversing.** The URL is just a download channel, and with no host and port you leave the remote family. A program with no service means "find the input." The ELF format alone does not make it pwn. The label stays provisional until you look at what the program does.
> - **C is not pwn.** A remote host with no ELF binary is not pwn. This is the Based pattern, solved by converting data. The anchors do not name its category, so I would treat the label as uncertain and a catch-all.
> - **Why:** the channel proposed and the artifact decided. A connection that succeeds proves a socket, not a category.

> [!question] Problem 2: The sunset image  
> "Sunset" (100 pts, **assumption**) gives `sunset.png`. `file` says PNG and it opens normally, but the structure shows a ZIP index at the end. The prompt asks you to find what is inside. Assume a base estimate of 15 min and a going rate of 2 pts/min (**assumption**). Fill in the triage row: label, secondary, p, minutes, EV, rate, decision, kill criterion. Is "stego" the label?

> [!check]- Answer & Why
>
> - **Family:** offline. There is no host or port.
> - **Label:** the image carries an appended archive, so the first action is to list the container. Because it is an image, the secondary is "?", and you add minutes. Say 15 + 5 = **20 min** (**assumption**).
> - **p:** 3 cues (image, ZIP index at the end, "find what is inside" wording), so p = 0.75.
> - **EV and rate:** EV = 0.75 × 100 = 75, and rate = 75 ÷ 20 = **3.75 pts/min**. That beats 2 pts/min, so the decision is go.
> - **Kill criterion:** re-triage at 2× minutes, which is 40 min.
> - **Stego?** No. "Any image hides stego" is refuted, so check structure first. An appended archive is a structural fact, not a hidden-signal guess.

> [!question] Problem 3: Key as long as the ciphertext  
> A challenge says "decrypt this" and gives ciphertext `DCW` and key `BCD` (A=0 … Z=25). The prompt says the plaintext starts with `CA`. Which scheme does this suggest? Decode it. Is this bounded or unbounded, and what does the stop rule say?

> [!check]- Answer & Why
>
> - **Scheme:** key length equals ciphertext length, which points to a per-letter scheme. That rules out a single-shift Caesar. The first probe is by shape.
> - **Decode:** subtract key from ciphertext mod 26. D−B = C, C−C = A, W−D = T, giving **CAT**.
> - **Verify:** it matches the known prefix `CA`. A wrong direction or wrong index would give nonsense that fails this check. This is the Easy1 pattern: subtract, mod 26.
> - **Bounded:** the key is given, so the candidate set is finite and a probe gives yes or no.
> - **Stop rule:** if no first probe works within 3 minutes, mark it long-shot. Here the probe works at once, so no stop is triggered.
> - **Why:** crypto here needed only subtraction and alphabet position, not heavy math.

> [!question] Problem 4: Three on the board, one going rate  
> The going rate is 2 pts/min (**assumption**). Compute EV and rate for each, then decide go or skip. For any you skip, say what cap you would apply if you tried it anyway.
>
> - **X:** forensics, p 0.75, 100 pts, 20 min.
> - **Y:** OSINT (find where a photo was taken), p 0.25, 60 pts, 30 min.
> - **Z:** bounded crypto, p 0.5, 50 pts, 10 min.

> [!check]- Answer & Why
>
> - **X:** EV = 75, rate = 3.75 → **go**.
> - **Y:** EV = 15, rate = 0.5 → **skip**.
> - **Z:** EV = 25, rate = 2.5 → **go**.
> - **If you tried Y anyway:** OSINT is unbounded, so "not found" never proves "not findable." Set your own cap, and make it shorter than the 2× re-triage you would use for a bounded task. Expect dead ends, broken challenges, or offline sites, which is why "OSINT is easy" is refuted.
> - **Why:** each skip or go needs a computed rate, not a feel. Skipping a guess without computing its rate is an error trap.

### Novel Transfer Challenge

> [!question] "Lockbox" (150 pts, **assumption**)  
> The description reads: "Our vault server leaks an encrypted token; recover it. The key is in the attachment." You get a host and port, plus `lockbox.zip`. Listing the archive shows `vault` (an ELF) and `key.txt`.
>
> Assume 40 min for the pwn part plus 10 min for the archive and second skill, and a going rate of 1.5 pts/min (**assumption**). Build the full triage row: primary, secondary, tag, p, minutes, EV, rate, decision, kill criterion. Which error trap does budgeting only the pwn work fall into?

> [!check]- Answer & Why
>
> - **First action:** list the archive. That is a container step, and it is how you confirm the ELF exists. Without an ELF behind a remote host, this would not be pwn.
> - **Primary:** pwn. Host and port plus an ELF are 2 cues, so p = 0.5.
> - **Secondary:** crypto, tagged "?" because the work arrives in an archive. The decrypt wording and key given are 2 cues, so 0.5.
> - **Combined p:** a second-family cue is visible, so tag it and multiply: 0.5 × 0.5 = 0.25. This is already on the grid. (**Assumption:** "round down" means down to the grid value at or below the product.)
> - **Minutes:** 40 + 10 = **50**.
> - **EV and rate:** EV = 0.25 × 150 = 37.5, and rate = 37.5 ÷ 50 = **0.75 pts/min**. That is below 1.5, so the decision is **defer or skip** while a better rate exists.
> - **Kill criterion:** re-triage at 2× minutes, which is 100 min, if you do take it.
> - **Error trap:** budgeting only the pwn skill is the "one label, one skill budgeted" (TFTP) trap. The second skill and the extra minutes are what pull the rate below the going rate.
> - **What stays uncertain:** whether `vault` is actually exploitable and how the token relates to `key.txt`. You only learn that by inspecting the artifact, so the row is provisional until then.