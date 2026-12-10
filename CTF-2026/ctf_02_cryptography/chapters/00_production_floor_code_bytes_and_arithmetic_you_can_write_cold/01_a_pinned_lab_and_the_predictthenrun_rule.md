## A Pinned Lab and the Predict-Then-Run Rule

### Advance Organizer

**Goal of this unit:** build a small, repeatable cryptography lab from a blank file, write down exactly which software versions it contains, and use a habit called *predict-then-run* so that every surprise gets noticed.

**Prerequisite refresher (containers):** an *image* is a frozen filesystem snapshot, a *container* is a running copy of one, and when something fails, the log or stack trace names the file, line and error type that failed.

**Two new ideas, defined now:**

- **Pinned Debian lab image.** Debian is a Linux distribution. A *Dockerfile* is a text recipe that builds an image. A *base image* is the starting snapshot named on the recipe's first line (`FROM`). *Pinned* means you name the exact snapshot, not a moving label. A tag such as `bookworm-slim` is a label the publisher can move to a newer build. A *digest* (`sha256:...`) is a fingerprint of one specific build and never moves.
- **Predict-then-run transcript.** A plain table with four columns: command, your written prediction, what you observed, and whether you were surprised. You write the prediction *before* pressing Enter.

**When this procedure applies:** at the start of every crypto challenge that ships code. The signals are an `import` line, a `requirements.txt`, a `Dockerfile`, or a solve script that uses a library you don't have. The **timebox** for a novice's first build is 30 to 45 minutes. Later builds are about 10 minutes because you reuse the Dockerfile.

**Stop and re-triage if:** the build fails twice on the *same* line, or you have spent 15 minutes on one error without being able to state a hypothesis in one sentence.

> [!question] Entry Prediction  
> You wrote a three-line Python script on your laptop that begins `from Crypto.Util.number import long_to_bytes`. It runs fine. You copy it into a brand-new Debian container that has only Python installed. Predict what happens, and name the line of the output that tells you.

> [!check]- Answer & Why  
> It fails on the first line with `ModuleNotFoundError: No module named 'Crypto'`. The last line of a Python stack trace names the error type and the missing name. Your laptop had the library installed at some point, and you forgot it was an *ingredient*. The container has only what its recipe put there. The script and its environment are one solution, and this is why the lab gets a recipe and a version record.

### Conceptual Why + Worked Example

**Why pin?** A solve is only reproducible if someone else, or you in three weeks, can rebuild the same conditions. Three things silently change between machines: the OS release, the Python version, and the library versions. Pinning the base image fixes the first, and recording `dpkg-query` output documents all three.

**Why predict first?** If you only run commands and read output, everything looks plausible afterwards, and you learn nothing about your own model of the system. A written prediction turns each result into a test. A mismatch is a *surprise*, which is the exact place your mental model is wrong.

```mermaid
flowchart TD
  A[Write prediction in the transcript] --> B[Run the command]
  B --> C{Output matches?}
  C -- yes --> D[Next command]
  C -- no --> E[Mark SURPRISE and write one-sentence hypothesis]
  E --> F[Run a command that could kill the hypothesis]
  F --> A
  D --> A
```

**Decision record (what triggers what, and what we rejected):**

| Artifact you see | Decision | Alternatives rejected, and why |
| --- | --- | --- |
| Script imports `Crypto` | Install the Debian package `python3-pycryptodome` | `pip install` on system Python: recent Debian releases (bookworm onward) refuse it with an "externally managed" error [Inference from Debian's PEP 668 policy; verify on your image]. A venv is kept for when an exact library version is demanded (see Exit Check). |
| You need a reproducible OS | `FROM debian@sha256:<digest>` | `FROM debian:latest`: the label moves, so your lab silently changes under you. |
| Slim image has no package index | `apt-get update` in the same `RUN` as `install` | Separate `RUN` lines: a cached stale index can break later installs. |

**Step 1: the Dockerfile (blank file to recipe).**

```dockerfile
# Base image: Debian (you choose the release; bookworm-slim used in this unit).
# Step A first: run `docker pull debian:bookworm-slim`, then
#   docker image inspect --format '{{index .RepoDigests 0}}' debian:bookworm-slim
# and paste the digest you got in place of the placeholder below.
FROM debian@sha256:<DIGEST-YOU-RECORDED>
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pycryptodome \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
```

Why each line: `FROM` fixes the OS. `apt-get update` downloads the package list, which the slim image doesn't ship. `--no-install-recommends` keeps the image small. The `rm -rf` deletes the package list so the image doesn't carry it.

**Step 2: build and record.** Run these on your machine:

```bash
docker build -t ctf-lab:0 .
docker run --rm ctf-lab:0 dpkg-query -W python3 python3-pycryptodome libc6
```

**I could not run Docker where this unit was written, so I show no Debian output.** Inventing it would break the rule that observed output is real. Paste *your* three lines into your transcript, and they become your lab's version record.

**Step 3: the transcript, with real output.** The commands below were actually run on **Ubuntu 24.04.5 LTS** with `python3 3.12.3-0ubuntu2.1` (the only shell available here), on a machine with no `pycryptodome` and no `pwntools`. Your Debian lab will print different numbers, and that difference is the lesson.

| Command | Prediction (written first) | Observed | Surprise? |
| --- | --- | --- | --- |
| `cat /etc/os-release | head -3` | Prints the distro name and version | `PRETTY_NAME="Ubuntu 24.04.5 LTS"`, `NAME="Ubuntu"`, `VERSION_ID="24.04"` | Yes if you assumed Debian |
| `python3 --version` | A 3.x number | `Python 3.12.3` | No |
| `dpkg-query -W python3 libc6` | Package names plus versions | `libc6:amd64 2.39-0ubuntu8.12` and `python3 3.12.3-0ubuntu2.1` | No |
| `python3 -c "import Crypto"` | Silent success (the wrong one) | `ModuleNotFoundError: No module named 'Crypto'` | **Yes** |

The last row is the unit's central lesson. The prediction "it works" was wrong, and the surprise points at the exact ingredient the lab must provide.

**Step 4: first real artifact.** CryptoHack's introductory *Hex* challenge gives this string ([cryptohack.org](https://cryptohack.org), Introduction, Encoding). It is a permanent practice archive with no timed scoring window, so I treat it as retired-equivalent. If your rules say otherwise, swap in any retired challenge. Prediction: *`bytes.fromhex` turns each pair of hex digits into one byte, so I expect printable text starting with `crypto{`.*

```bash
# Base image: any Python 3 (observed on Ubuntu 24.04.5, python3 3.12.3-0ubuntu2.1; standard library only)
python3 -c "
h='63727970746f7b596f755f77696c6c5f62655f776f726b696e675f776974685f6865785f737472696e67735f615f6c6f747d'
print(bytes.fromhex(h).decode())
"
```

Observed: `crypto{You_will_be_working_with_hex_strings_a_lot}`

This step needs no extra library, which is itself a decision: if the standard library is enough, install nothing.

### Faded Example

Fill in the two blanks, then predict before looking.

```dockerfile
FROM debian@sha256:<DIGEST-YOU-RECORDED>
RUN apt-get ______ \
 && apt-get install -y --no-install-recommends python3 ______ \
 && rm -rf /var/lib/apt/lists/*
```

Next, CryptoHack's *ASCII* challenge gives the list `[99, 114, 121, 112, 116, 111, 123, 65, 83, 67, 73, 73, 95, 112, 114, 49, 110, 116, 52, 98, 108, 51, 125]`. Write your prediction for:

```bash
python3 -c "print(bytes([99,114,121,112,116,111,123,65,83,67,73,73,95,112,114,49,110,116,52,98,108,51,125]))"
```

> [!question]  
> What are the two blanks? What do you predict is printed, including its exact first two characters?

> [!check]- Answer & Why  
> The blanks are `update` and `python3-pycryptodome`. `update` refreshes the package list that the slim image lacks. The package name is the one that provides `Crypto`.
>
> The output, observed, is `b'crypto{ASCII_pr1nt4bl3}'`. It starts with `b'` because `print` shows a *bytes* object, not a text string. Each number from 0 to 255 becomes one byte, and 99 is the ASCII code for `c`. If you predicted plain `crypto{...}` without `b'`, that is a useful surprise: `bytes` and `str` are different types, and `.decode()` is what converts one to the other.

### Boundary Conditions & Failure Modes

**Named wrong hypothesis:** *"A script that ran once will run on any image."* The evidence that kills it is the observed `ModuleNotFoundError: No module named 'Crypto'` on a clean machine. It refutes the idea that the script alone is the solution.

Other ways this procedure breaks:

- **Moving labels.** `FROM debian:bookworm-slim` today and a month from now can be different builds. Only the digest is fixed.
- **A distro package may not match what the challenge demands.** The Debian package gives you *Debian's* version of a library. Record it, and don't assume it equals the challenge author's.
- **Bad input is also a surprise worth recording.** Real observed output: `bytes.fromhex('6x')` gives `ValueError: non-hexadecimal number found in fromhex() arg at position 1`. This tells you the string contains a non-hex character, so it may not be hex at all. Re-triage the *encoding* before touching the environment.
- **No network in the build.** If `apt-get update` can't reach its mirror, the build fails, so check your network settings before the Dockerfile.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem.** A teammate hands you this Dockerfile and says "it works on mine":
>
> 
>
```dockerfile
FROM debian:latest
RUN pip install pycryptodome
```
>
> Name three separate problems with it as a *lab*, and rewrite the first two lines so that the lab is reproducible. Then write the first row of your predict-then-run transcript for the new image.
>
> **Transfer.** A challenge archive includes `requirements.txt` containing `pycryptodome==<some exact version>`, and that exact version is not the one Debian's package provides. Which route do you take, what do you record, and what is your stop-and-re-triage condition?

> [!check]- Answer & Why  
> **Unassisted problem.** The three problems are:
>
> 1. `debian:latest` is a moving label, so the OS is unrecorded and unrepeatable.
> 2. There is no `python3` or `pip` guaranteed in the base image, so the `RUN` line may fail on its first word.
> 3. On recent Debian, system-wide `pip install` is blocked by the "externally managed" policy [Inference; confirm by reading the error on your image], and nothing records which library version you got.
>
> A rewrite follows the worked example: `FROM debian@sha256:<digest you recorded>` plus `RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pycryptodome && rm -rf /var/lib/apt/lists/*`. A sample first transcript row: command `python3 -c "import Crypto; print(Crypto.__version__)"`, prediction "prints a version string, not an error", then your observed output. Writing the prediction first is what makes a failure informative.
>
> **Transfer.** Choose a virtual environment (venv), because `apt` can't give you a version of your choosing. Install `python3-venv` through `apt`, create the venv, then `pip install pycryptodome==<exact version>` inside it, and record the output of `pip freeze` alongside your `dpkg-query` lines. The decision is: *the challenge demands an exact version, so the distro package is rejected.* Stop and re-triage if the pinned version fails to install or import after two attempts. At that point suspect that the challenge was written for a different Python version, record the mismatch, and check whether the solve needs that exact library version at all before spending more time.

### Retention Anchors

**Decision triggers**

- See an `import` you don't recognise, or a stack trace ending in `ModuleNotFoundError`: the environment is missing an ingredient. Fix the recipe, not the script.
- See `FROM something:label`: ask whether the label can move. If so, pin the digest.
- A prediction fails: mark it as a surprise and write a one-sentence hypothesis before the next command.

**Invariants**

- The lab is a recipe plus a version record, and neither works without the other.
- Predictions are written *before* running, never after.
- Never paste output you did not observe. Leave the row blank until you have run it.

**Common error traps**

- Assuming "it ran once" means "it runs anywhere".
- Reading output and then retro-fitting a prediction that happens to match.
- Treating `bytes` output (`b'...'`) and `str` output as the same thing.
- Adding extra packages "just in case", which makes the version record longer and the lab less honest.
