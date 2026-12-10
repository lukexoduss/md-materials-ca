## Designing a Single Experiment That Kills Multiple Hypotheses at Once

### Advance Organizer

**Goal.** Given a challenge that fits no known category, write down a short list of structural guesses, then build **one** test whose possible results each eliminate a different part of that list.

**Where this applies.** You have a pile of files, no category label, and several plausible explanations. You are about to run one experiment per explanation, and that is the habit this unit breaks.

**Prerequisite refresher (ch05.it01).** You ranked experiments by how many hypotheses each could eliminate per minute of cost, cheapest first. This unit changes the question from "which single test is best?" to "can I assemble one test that is better than any single-purpose one?"

**Two new terms.**

- **Compound discriminating test:** one run (a script or short command chain) that produces several separate measurements, each aimed at a different hypothesis.
- **Overlapping-signal design:** choosing measurements so that one output line is read by more than one hypothesis, and each possible value of that line means something different to each of them.

**Realistic budget for a novice, whole procedure:** about 20 minutes (5 reading artifacts, 10 writing the script, 5 reading output).

**Stop and rebuild the hypothesis list if** the output fits no row of your outcome table, or if every hypothesis survives. Do not run a fifth experiment on a list that has just been shown wrong.

**Lab setup (all outputs below were observed in this environment).**

```bash
# Base image: Ubuntu 24.04.5 LTS (Debian family; the same commands work on Kali). Python 3.12.3.
# Free tools only; nothing licensed.
git clone --depth 1 --filter=blob:none --sparse https://github.com/sajjadium/ctf-archives.git
cd ctf-archives
git sparse-checkout add ctfs/TJCTF/2024/misc/roundabout ctfs/TJCTF/2024/misc/puzzling ctfs/TJCTF/2024/misc/trip
pip install pyrage==1.4.0 --break-system-packages   # observed: pyrage 1.4.0 (Kali: use a venv)
# Pillow 13.0.0.post1 and numpy 2.5.4 were already installed
```

All three challenges are retired TJCTF 2024 Misc problems, publicly archived in the `ctf-archives` repository.

> [!question] Entry Prediction  
> The "roundabout" challenge ships four files: `secret.txt`, `hint.txt`, `amontillado.txt` (a short story) and `enc.py`. Ignore `enc.py` for now. You have four guesses:  
> **A**: `secret.txt` must be brute-forced. **B**: `hint.txt` is a graph that encodes the password. **C**: the letters in `hint.txt`, read in file order, are the password. **D**: `amontillado.txt` hides a message.  
> How many separate experiments does a "one test per hypothesis" plan need, and how many do you think a well-built plan needs?

> [!check]- Answer & Why  
> The naive plan needs four runs. A well-built plan needs **one** script that reads all three data files and prints a handful of numbers: the header of `secret.txt`, the shape of `hint.txt`, and a word-segmentation check on its letters. Each hypothesis predicts a different printout, so one run sorts them. The next section builds that script and shows what it printed.

---

### Conceptual Why + Worked Example

**Why one test can do the work of several.** A hypothesis is only a prediction about what you will see. Two different hypotheses usually predict different things about the *same* file, so if you look at that file in a way that exposes both predictions, a single look separates them. Writing one test per hypothesis wastes the fact that artifacts are rich: reading `hint.txt` once costs the same whether you ask one question of it or four.

**Why a "failed" result is still progress.** A test is judged by how many hypotheses its outcomes can remove, not by whether it confirms the true one. A result that kills three guesses and confirms nothing has done more than a result that confirms one guess you already believed.

#### Step 1 — Build the hypothesis set from the dimensions

You generate the guesses from the representation / encoding / state / timing / semantics checklist rather than from intuition. Here is the set for roundabout, with the **measurement each one forces**.

| # | Dimension | Hypothesis | If true, you would see |
| --- | --- | --- | --- |
| A | mechanism / cost | `secret.txt` is brute-forceable | cheap-to-attempt cipher, short key space |
| B | representation | `hint.txt` is a graph whose edges order the letters | every edge endpoint is a node id; edge count larger than a bare chain |
| C | encoding | file-order letters of `hint.txt` spell the password | the letter string splits into dictionary words |
| D | semantics | `amontillado.txt` carries hidden content | non-ASCII bytes, odd characters |

**Decision and alternatives rejected.** The artifact that triggers this plan is the file list itself: `file *` reports `secret.txt` as `age encrypted file, scrypt recipient (N=2**19)`, so you already know it is not a classical cipher (**rejected:** treating it as XOR or a stream cipher; the magic text `age-encryption.org/v1` is a recognizable header). You also *reject* one test per row, because rows A, B, C and D can all be read off three files you will open anyway.

#### Step 2 — Write the compound test

```python
# triage_roundabout.py  (run inside ctfs/TJCTF/2024/misc/roundabout)
import re, collections, hashlib, time, statistics
raw = open("secret.txt","rb").read()
print("secret.txt header:\n" + raw.split(b"\n---")[0].decode())
nodes, edges = {}, []
for ln in open("hint.txt").read().splitlines():
    m = re.fullmatch(r"(\d+) \[(.)\];", ln)
    if m: nodes[int(m[1])] = m[2]; continue
    m = re.fullmatch(r"(\d+) -- (\d+);", ln)
    if m: edges.append((int(m[1]), int(m[2]))); continue
    print("UNPARSED:", ln)
n, m = len(nodes), len(edges)
print(f"nodes={n} edges={m} edges/nodes={m/n:.2f}")
print("all edge endpoints are node ids:", all(a in nodes and b in nodes for a,b in edges))
deg = collections.Counter()
for a,b in edges: deg[a]+=1; deg[b]+=1
print("degree min/median/max:", min(deg.values()), statistics.median(deg.values()), max(deg.values()))
print("letters in file order:", "".join(nodes.values()))
t = open("amontillado.txt","rb").read()
print("amontillado.txt non-ASCII bytes:", sum(c>127 for c in t))
t0=time.time(); hashlib.scrypt(b"guess", salt=b"x"*16, n=2**19, r=8, p=1, maxmem=2**30, dklen=32)
print(f"one scrypt(N=2**19,r=8,p=1) call: {time.time()-t0:.2f}s")
```

**Observed output (Ubuntu 24.04.5, Python 3.12.3):**

```text
secret.txt header:
age-encryption.org/v1
-> scrypt OkaTq3dYKzFWzpqRDWVcJg 19
8NHCeQJa4IWMxQ3Qk+2pJ6AVTnKaev4aIDjYECRIv9k
nodes=50 edges=199 edges/nodes=3.98
all edge endpoints are node ids: True
degree min/median/max: 4 8.0 14
letters in file order: gnenutionsdmafrnrrqderlsfiipatopnleecdtreiuiedgfna
amontillado.txt non-ASCII bytes: 0
one scrypt(N=2**19,r=8,p=1) call: 1.44s
```

The script mixes five measurements, and some outputs are read by more than one hypothesis. That is the overlapping-signal design. The line `-> scrypt ... 19` speaks to A (it names the cost setting), and the 1.44 s timing converts it into a number.

#### Step 3 — Read the outcome table

| Output line | A: brute-force | B: graph | C: file-order text | D: hidden in story |
| --- | --- | --- | --- | --- |
| `-> scrypt ... 19` and 1.44 s per guess | **killed** | — | — | — |
| endpoints all node ids; `edges/nodes` ≈ 4 | — | **supported** | — | — |
| file-order letters (checked below) | — | — | **killed** | — |
| 0 non-ASCII bytes | — | — | — | weakened (not killed) |

**Why A dies.** Even a guess of just two words from the story's 797 distinct words is $797^2 = 635{,}209$ attempts, and $635{,}209 \times 1.44\text{ s} \approx 10.6$ days. A 50-letter password is far longer than two words. Each added word multiplies the work by 797, which is about $\log_2 797 \approx 9.6$ more bits of search.

**Why C dies (the wrong hypothesis for this unit).** `gnenutionsdmafrnrrqder...` does not segment into dictionary words. A segmentation check over the story's words returned `False` for the file-order string. This corrects the misconception that "the data is stored in the order you read it": the file order was shuffled on purpose, and the ids are the only ordering information.

**Why D is only weakened.** Zero non-ASCII bytes rules out invisible Unicode tricks, but not an acrostic or a word-choice code. Honest accounting: D stays on the list as unlikely until something uses the story, and the next step shows what it actually does.

#### Step 4 — Spend the surviving signal

Edge count: $m = 199 = 49 + 150 = (n-1) + 3n$. That matches a chain of 49 true links plus $3n$ random decoy edges. This is [Inference] from the numbers alone, and the generator confirms it: `enc.py` appends `len(password) * 3` random edges. The task becomes "find the path through all 50 letters that spells dictionary words," which is what the story is for.

```text
```

```mermaid
flowchart TD
  T["one triage script on three files"] --> O1["header: age + scrypt 2**19, 1.44 s per guess"]
  T --> O2["hint.txt: ids all valid, edges about 4x nodes"]
  T --> O3["file-order letters: no word split"]
  T --> O4["story: 0 non-ASCII bytes"]
  O1 -->|kills| A["A brute-force"]
  O2 -->|supports| B["B graph encodes order"]
  O3 -->|kills| C["C file order is the text"]
  O4 -->|weakens| D["D hidden in story"]
  B --> N["next: path search that must spell dictionary words"]
```

**Resolution (verifiable, 3.5 s).** A depth-first search over the edges, pruned so that every prefix of letters can still be split into story words, found a full path. (The edge `u -- v` in the file is written as a step from `v` to `u`; the generator flips every pair, which you can check in `enc.py`.)

```python
# decrypt step (pyrage 1.4.0), password from the path search
from pyrage import passphrase
pw = "requestingpiledunderstandrampantrecoilingfriendoff"
print(passphrase.decrypt(open("secret.txt","rb").read(), pw))
```

```text
b'tjctf{like_the_hit_indie_musical_2e8a47}'
```

One decryption took 1.13 s, which matches the 1.44 s per-guess estimate in size. The story file turned out to be exactly what the search needed: a dictionary. D's "hidden message" was not there, but its role was.

**Order you would use in a real event.** `enc.py` ships with this challenge, and reading it (2 minutes) is cheaper than writing the script. In a real run, read it first. We kept it as an answer key here so you can see how far the data alone gets you, because many Misc challenges give you no generator, and the next example has none.

---

### Faded Example

**Artifact:** `ctfs/TJCTF/2024/misc/puzzling/` contains `shuffled.png` (350×350, RGBA) and a README saying "my images are all shuffled". There is no generator. The picture looks like horizontal colored streaks.

**Hypotheses (representation dimension):**

- **H1:** all pixels were permuted globally.
- **H2:** whole rows were permuted (each row intact, row order scrambled).
- **H3:** each row was cut into equal-width pieces and the pieces were permuted.

**Compound test (all three read the same two numbers):**

```python
# triage_puzzling.py  (run inside ctfs/TJCTF/2024/misc/puzzling)
import numpy as np
from PIL import Image
a = np.asarray(Image.open("shuffled.png").convert("RGB")).astype(int)
H, W, _ = a.shape
dx = np.abs(a[:, 1:] - a[:, :-1]).mean()          # left-right neighbours
dy = np.abs(a[1:] - a[:-1]).mean()                # up-down neighbours
rng = np.random.default_rng(0)
flat = a.reshape(-1, 3).copy(); rng.shuffle(flat); b = flat.reshape(H, W, 3)
base = np.abs(b[:, 1:] - b[:, :-1]).mean()        # what a full pixel shuffle would give
prof = np.abs(a[:, 1:] - a[:, :-1]).mean(axis=(0, 2))   # diff at each x -> x+1
spikes = [int(x) for x in np.where(prof > 20)[0]]
print(f"size={W}x{H}  horizontal={dx:.1f}  vertical={dy:.1f}  full-shuffle baseline={base:.1f}")
print("columns x where diff(x -> x+1) > 20:", spikes[:12], "... total", len(spikes))
print("gaps between spikes:", sorted(set(np.diff(spikes).tolist())))
```

**Observed output:**

```text
size=350x350  horizontal=13.7  vertical=71.2  full-shuffle baseline=70.6
columns x where diff(x -> x+1) > 20: [4, 9, 14, 19, 24, 29, 34, 39, 44, 49, 54, 59] ... total 69
gaps between spikes: [5]
```

> [!question] Fill in the table (steps 1 and 2 are done for you)  
> Done for you: the script prints the left-right and up-down neighbour difference, plus the full-shuffle baseline.  
> **Your steps:** (1) Which hypothesis does `horizontal=13.7` versus `baseline=70.6` kill? (2) What does the repeating gap of 5 kill, and what does it support? (3) What do you still *not* know, and what would you label it?

> [!check]- Answer & Why
>
> 1. **H1 dies.** A global pixel shuffle would leave left-right neighbours as unrelated as the baseline (70.6). They are far more alike (13.7), so pixel order inside a row is mostly preserved.
> 2. **H2 dies and H3 is supported.** If whole rows were intact, the difference at each x → x+1 would be flat across the row. Instead it spikes at x = 4, 9, 14 ... with every gap exactly 5, and 69 spikes means 70 pieces per row. Pieces are 5 pixels wide. A second experiment agrees: reordering whole rows by nearest-neighbour matching only got the mismatch down to about 53 per channel value (vs ≈71 for a random order), which is not a coherent picture.
> 3. The vertical difference (71.2) equals the baseline, so pieces were also moved up and down. That they are 5×1 slivers is **[Inference]**; whether a full reassembly is practical was **[Unverified]** here, since this unit stops at structure. One cheap script separated three structural guesses, and the "failed" row reordering is exactly what the spike pattern predicted.

---

### Boundary Conditions & Failure Modes

| Failure | What it looks like | What to do |
| --- | --- | --- |
| **Overloaded script** | A 200-line "everything" script whose output you cannot map to hypotheses | Keep each printed line tied to one row of the outcome table; if a line serves no hypothesis, delete it |
| **Overlap with no distinct outcomes** | Two hypotheses predict the *same* value for a measurement | That measurement discriminates nothing between them; add a second measurement on which they differ |
| **Expensive component** | One measurement (OCR, brute force) dominates the cost | Split it out and run the cheap lines first; cost-vs-elimination still applies |
| **All rows survive, or none fit** | Every hypothesis is still alive, or the output matches no row | Stop and rebuild the hypothesis list from the five dimensions |
| **Confirmation bias** | You only wrote measurements the favoured guess would pass | Add at least one line whose result would *embarrass* your favourite |

**Defensive reading.** The same compound view helps defenders: a design whose cost lives in a slow key-derivation setting (here, scrypt at 1.44 s per guess) makes brute force impractical without hiding anything. Decoy structure (150 fake edges) adds work for the solver but no security, because the real constraint is the dictionary.

**Timebox and stop condition (whole procedure).** About 20 minutes for a novice. Stop and rebuild the hypothesis list if the outcome table has no surviving row or no killed row.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> For "roundabout", suppose the author had **not** shipped `enc.py` and **not** shipped `amontillado.txt`. You only have `secret.txt` and `hint.txt`. Which of A, B, C can you still test in one run, which is lost, and what would you use in place of the story to prune a path search?

> [!check]- Answer & Why  
> A (header and timing) and B (graph shape) need only `secret.txt` and `hint.txt`, so they still run in one script. C (file-order letters spell words) needs *some* word list; use a general English dictionary (for example `/usr/share/dict/words` if installed) as a stand-in, and label it as a substitute because the real list is unknown. D is lost entirely, since there is no story to inspect. The path search would also lose its tight 797-word pruning, so expect it to be slower [Inference]. The lesson: a compound test degrades gracefully, because each measurement depends on specific files, and you can still run the rest.

> [!question] Transfer case  
> `ctfs/TJCTF/2024/misc/trip/` has one file, `IMG_1876.jpeg`, plus a README: "instead of coding tjctf i went on vacay where wss I flag is tjctf{place-name} no spaces, lowercase, and one word". Your hypotheses: **P** data appended after the image, **Q** a second embedded image, **R** location stored in metadata, **S** the answer is in the visible picture. Design one run. Then read this real output and say what it settles:
>
> 
>
```text
size 1094825, last FFD9 (JPEG end marker) at 1094823, trailing bytes: 0
SOI count FFD8FF: 1
EXIF: Make Apple, Model iPhone 11, Software 16.6.1, DateTime 2024:05:08 11:32:12 ...
GPS ifd: {}
```

> [!check]- Answer & Why  
> One script that (a) finds the last JPEG end marker and counts bytes after it, (b) counts JPEG start markers, and (c) dumps EXIF including the GPS block, speaks to P, Q and R in one go. The observed output kills P (0 trailing bytes), Q (only one start marker) and R (the GPS block is empty; EXIF lists only camera facts). It confirms **nothing**, and that is the point: it leaves S, so the remaining work is in the visible picture (the README asks for a place name). This answers the misconception that a test that does not confirm the true hypothesis was wasted: it removed three guesses in one run. [Unverified] what the place is; this unit does not solve it.

---

### Retention Anchors

**Decision triggers**

- You have two or more guesses and each seems to need its own test → look for one measurement all of them touch, and build the compound test.
- An artifact has a recognizable header (`age-encryption.org/v1`, JPEG markers) → read it before anything else; it often kills several guesses for free.
- A test dies on every hypothesis → stop and rebuild the list from the five dimensions.

**Invariants**

- Every printed line must map to at least one row of an outcome table, and different outcomes must mean different things to different hypotheses.
- A good test is measured by guesses eliminated, not by guesses confirmed.
- Write the table **before** running the script, so you cannot reinterpret the output afterwards.

**Common error traps**

- "One hypothesis, one test": wastes time because artifacts are rich enough to answer several questions in the same pass.
- "No confirmation means no progress": three killed guesses are three fewer places to look.
- Letting one expensive measurement hide the cheap ones: run the cheap lines first and the costly one last.

**Spiral link (ch05.it01).** Elimination count and cheapest-first ordering still apply, now to the *bundle*: score a compound test by total hypotheses eliminated per minute of writing plus running time.

**Next (ch05.it03).** Timeboxing and the Two-Dead-End Rule in Cheapest Discriminating Experiments.
