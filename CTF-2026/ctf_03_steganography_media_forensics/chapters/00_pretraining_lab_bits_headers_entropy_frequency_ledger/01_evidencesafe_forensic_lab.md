## Evidence-Safe Forensic Lab

### Advance Organizer

**Goal.** Build a repeatable analysis lab and prove that it never changes the evidence. By the end you can:

- build a container from a pinned base image
- mount a sample read-only
- show with a hash that the sample's bytes are identical before and after
- keep a transcript that someone else can replay

**Prerequisite refresher (shell and containers).** `docker run` starts a throwaway isolated Linux environment (a *container*) from a saved template (an *image*). A pipe `|` feeds one command's output into the next. A redirect `>` writes output to a file. Every command ends with an *exit code*, where `0` means success and anything else means failure.

**Three new ideas, each defined where it first appears:**

1. A pinned base image with versioned package installs
2. A read-only evidence mount with a sha256 before and after
3. A command-and-output transcript as the unit of record

**When this applies.** Use it before touching any media file in this course. Every later technique runs inside this lab.

**Timebox.** 25 minutes for a novice. **Stop and re-triage if** the build is not working after 10 minutes. Check the mirror (the server `apt` downloads packages from) and your network or proxy settings *before* you change tools or distro.

---

> [!question] Entry Prediction  
> A teammate installs forensic tools straight onto their laptop with `apt install`, runs a "read-only" tool on `~/Downloads/sample.bin`, and writes "found it" in the team chat. Two weeks later you try to reproduce their result. Name at least **two** different things that could make your run differ from theirs, or make their evidence invalid.

> [!check]- Answer & Why
>
> 1. **Their tool versions are unknown.** `apt install` takes whatever version the mirror serves that day. Tool output can change between versions, so you cannot tell whether a difference is real.
> 2. **The sample may have been modified.** Some tools write files next to their input, or repair a file in place. Without a hash taken before the first tool ran, nobody can show the bytes are still the original.
> 3. **The command history is gone.** Shell history on a laptop is incomplete and holds no outputs.
>
> The lab is built so that each of these three problems has a recorded, checkable answer.

---

### Conceptual Why + Worked Example

#### Why each piece exists

| Piece | What it is | The failure it prevents |
| --- | --- | --- |
| **sha256** | A *hash*: a 64-character fingerprint computed from every byte of a file. Change one byte and the whole fingerprint changes. | You cannot prove "unchanged" by looking at a file. You can prove it by comparing fingerprints. |
| **Pinned base image** | The starting template, named by its *digest* (a sha256 of the image itself) rather than a name like `latest` that moves over time. | Two people building "the same" lab get different tool versions. |
| **Versioned package installs** | `apt-get install file=<version>` instead of `apt-get install file`. | Silent version drift between builds. |
| **Read-only mount (`:ro`)** | The kernel refuses every write to the mounted folder. | A tool damaging the evidence by accident. |
| **Transcript** | A text file with the image digest, package versions, and for each command its reason, command line, and observed output. | "It worked on my machine" claims nobody can check. |

#### Structure of the lab

```mermaid
flowchart LR
  H["Host: evidence/ (original) + work/sha256.before"] -->|"mounted :ro"| C["Container from pinned image digest"]
  C -->|"writes only here"| W["Host: work/ (transcript, outputs)"]
  H --> V{"sha256sum -c after the run"}
  V -->|"OK"| P["Evidence unchanged: keep going"]
  V -->|"FAILED"| X["Stop: restore from the original download, note which command wrote"]
```

Evidence goes in through a door that only opens inward. Anything the tools produce goes out through a different folder.

> [!note] Provenance of this example  
> I built the sample below with a shell command instead of downloading a retired challenge file, because the lab, not the sample, is what is being learned. **Every hash and `xxd`/`file` output shown was produced by actually running the command**, on an Ubuntu 24.04 machine with coreutils 9.4. Hash values depend only on the bytes, so they are identical on Debian. I could **not** pull a Debian image here, so the base-image digest and package versions are marked `<yours>`. You must run those commands and paste what you see. Never copy a version string from someone else's transcript. To practise on a real artifact, drop any retired, publicly archived sample (for example from a retired picoCTF challenge) into `evidence/` and repeat the same steps. Nothing below changes.

#### Worked example, step by step

**Step 1. Create the evidence and fingerprint it on the host, before any tool touches it.**

*Why first:* the "before" hash must come from the original bytes, outside the container, so no container tool could have affected it.

```bash
# Host shell. Needs: docker, coreutils (sha256sum).
mkdir -p evidence work
printf 'DRILL-SAMPLE-0001\n' > evidence/sample.bin
( cd evidence && sha256sum sample.bin ) | tee work/sha256.before
```

Observed output (run, not invented):

```
5d7fb98b2ca78baed10ab2eace18a5feccfd310775d6723c7049e7f0fe6964e9  sample.bin
```

*Why `cd evidence` first:* the hash line stores the file name. Using a bare name means the later check works from any place the file is mounted.

**Step 2. Find the base image's digest.**

*Alternatives rejected:*

- `FROM debian:latest` moves over time.
- `FROM debian:bookworm-slim` also moves, because a tag can be re-pointed at a new build.
- A digest names exactly one image forever.

```bash
# Host shell.
docker pull debian:bookworm-slim
docker image inspect --format '{{index .RepoDigests 0}}' debian:bookworm-slim
```

Observed output: `debian@sha256:<yours: 64 hex characters>` — **[Unverified here: run it and record yours]**.

For a Kali lab, substitute `kalilinux/kali-rolling`. Kali rolls forward daily, so the digest is the *only* thing that makes it reproducible.

**Step 3. Discover the package versions that digest offers, then pin them.**

*Why discover first:* a pin is only valid if that exact version exists in the image's package index.

```bash
# Host shell. Base: debian@sha256:<yours>
docker run --rm debian@sha256:<yours> sh -c \
  'apt-get update -qq && apt-cache policy file xxd'
```

Observed output: for each package, a line `Candidate: <version>` — **[Unverified here: record yours]**.

**Step 4. Build the image with those versions.**

```dockerfile
# Dockerfile. Base: Debian (pinned by digest).
FROM debian@sha256:<yours>
RUN apt-get update \
 && apt-get install -y --no-install-recommends file=<version-from-step-3> xxd=<version-from-step-3> \
 && rm -rf /var/lib/apt/lists/*
```

```bash
docker build -t forensic-lab:ctf03 .
```

Both `file` and `xxd` are free and open source. If you later meet a licensed hex editor such as 010 Editor, the free equivalent is `xxd` (command line) or ImHex (graphical).

**Step 5. Run the analysis with the evidence read-only and the network off.**

*Why `--network none`:* analysis never needs the internet. This also stops any tool from phoning home with your sample.

```bash
docker run --rm --network none \
  -v "$PWD/evidence:/evidence:ro" \
  -v "$PWD/work:/work" \
  forensic-lab:ctf03 \
  sh -c 'sha256sum /evidence/sample.bin; file /evidence/sample.bin; xxd -l 32 /evidence/sample.bin'
```

Observed output (hashes and bytes are byte-determined):

```
5d7fb98b2ca78baed10ab2eace18a5feccfd310775d6723c7049e7f0fe6964e9  /evidence/sample.bin
/evidence/sample.bin: ASCII text
00000000: 4452 494c 4c2d 5341 4d50 4c45 2d30 3030  DRILL-SAMPLE-000
00000010: 310a                                     1.
```

You know hexdumps from CTF01. Here `44 52 49 4c 4c` spells `DRILL`, and the final `0a` is the newline. The exact wording of `file`'s answer comes from a rules database that can change between releases. **[Inference]** This is one reason the image is pinned.

**Step 6. Prove the evidence did not change.**

```bash
( cd evidence && sha256sum -c ../work/sha256.before )
```

Observed output:

```
sample.bin: OK
```

**Step 7. Write the transcript.** This is the unit of record. Save it in `work/transcript.txt`.

```
IMAGE:    debian@sha256:<yours>   (tag forensic-lab:ctf03)
PACKAGES: <output of: dpkg-query -W -f='${Package} ${Version}\n' file xxd>
SAMPLE:   sample.bin  sha256 5d7fb98b2ca78baed10ab2eace18a5feccfd310775d6723c7049e7f0fe6964e9

WHY:     confirm the container sees the same bytes I fingerprinted on the host
CMD:     sha256sum /evidence/sample.bin
OUTPUT:  5d7fb98b...64e9  /evidence/sample.bin

WHY:     identify the file type from its signature (CTF01 skill)
CMD:     file /evidence/sample.bin
OUTPUT:  /evidence/sample.bin: ASCII text

AFTER:   sha256sum -c  ->  sample.bin: OK
```

The `WHY` line is mandatory. If you cannot write a reason for a command, do not run it yet.

---

### The wrong hypothesis this unit kills

> **Wrong hypothesis:** "A tool that only *reads* a file cannot change it, so hashing is paperwork."
>
> **Evidence that kills it:** some tools have repair or extract modes that write output beside their input (for example `binwalk -e` creates a `_<name>.extracted` folder in the directory where it is run), or modify the input in place. You cannot tell which tool misbehaves by reading its name. You can only tell by comparing hashes.

Here is what a modified file looks like. I simulated an "auto-repair" by appending one byte:

```bash
cp sample.bin tampered.bin && printf 'X' >> tampered.bin
sha256sum tampered.bin
xxd tampered.bin | tail -1
```

```
c1fd33dd412db0d6d7e3ee4a19e2bce8858aee96dfe351ca94a00a28a12fb147  tampered.bin
00000010: 310a 58                                  1.X
```

One extra byte (`58` is `X`) turned `5d7fb98b…` into `c1fd33dd…`, so nothing about the fingerprint resembles the original. Checking against the original hash gives:

```
sample2.bin: FAILED
exit=1
```

An exit code of `1` is what a script can test. The `:ro` flag is the first guard (the kernel refuses writes). The hash is the second guard, which catches anything the first one did not cover.

---

### Faded Example

Same lab, new sample `evidence/capture.bin`. Fill the two blanks.

```bash
# 1. fingerprint on the host
( cd evidence && sha256sum capture.bin ) > work/sha256.before

# 2. run the analysis
docker run --rm --network none \
  -v "$PWD/evidence:/evidence:____(A)____" \
  -v "$PWD/work:/work" \
  forensic-lab:ctf03 sh -c 'file /evidence/capture.bin'

# 3. ____(B)____
( cd evidence && sha256sum -c ../work/sha256.before )
```

> [!question] Faded Step  
> What goes in blank **(A)**, and what is the purpose of step **(B)**? Then answer this: the output of step 3 is `capture.bin: FAILED`. What do you do next?

> [!check]- Answer & Why  
> **(A)** is `ro`, so the kernel refuses writes to the evidence folder. **(B)** is "re-hash and compare against the before-hash", which proves the bytes are unchanged.
>
> On `FAILED`, treat the working copy as contaminated:
>
> 1. Stop running tools.
> 2. Restore `evidence/capture.bin` from the original download.
> 3. Re-check it against the hash you recorded at first download.
> 4. Note in the transcript which command ran last.
>
> Do not "fix" the file by hand. The hash only has value if it is checked against a copy you trust.

---

### Boundary Conditions & Failure Modes

| Situation | What you see | What to do |
| --- | --- | --- |
| Pinned version has left the mirror | `apt-get` prints `E: Version '…' for 'file' was not found` | Use Debian's archive at snapshot.debian.org to get that exact version, or re-pin to the current candidate and record the new version. Do **not** switch tools. |
| Name or version differs across distros | Same tool, different package name or version. Example: Debian ships ExifTool as `libimage-exiftool-perl`. A tool bundled in one release may be a separate package in another. | Run `apt-cache policy <name>` in *your* image. Never copy install lines from another distro's write-up. |
| `apt-get update` fails at build | Network or mirror error | **Stop and re-triage at 10 minutes.** Check DNS, proxy settings, and the mirror before changing anything else. If you are blocked, build once without pins, mark the transcript `PROVISIONAL`, and record versions afterwards. |
| Hash says OK but you doubt the analysis | The hash covers **file contents only** | It says nothing about timestamps or permissions, and it does not prove your conclusions are correct. It proves the evidence bytes were not altered. |
| `work/` placed inside `evidence/` | Output files appear in the hashed folder | Keep them as two separate sibling folders. |
| Hash taken *after* the first tool ran | A mismatch could never be detected | Always take the hash on the host, from the original download, first. |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> You have a downloaded file `evidence/clip.wav` and a pinned image `forensic-lab:ctf03`. Write the **sequence of actions** (not every flag) that produces a valid transcript, in order. A teammate's transcript says only: `ran binwalk -e clip.wav, found 2 files`. List **three** specific things missing from it.

> [!check]- Answer & Why  
> **Sequence:**
>
> 1. Hash on the host and save to `work/sha256.before`.
> 2. Record the image digest and package versions.
> 3. For each command, write a `WHY` line, run it in the container with the evidence mounted `:ro` and `--network none`, and paste the command and its output into the transcript.
> 4. Re-check with `sha256sum -c`.
> 5. Record the result.
>
> **Missing from the teammate's transcript:**
>
> 1. The image digest and package versions, so the run cannot be replayed.
> 2. The before and after hashes. Because `binwalk -e` writes extraction output beside the input, the original may have been touched.
> 3. The observed output and a reason. "Found 2 files" is a claim, not a recorded output.

> [!question] Transfer  
> The next file is a PDF, then a 3 GB disk image, then a short MP3. Which steps of the lab change, and which do not?

> [!check]- Answer & Why  
> **Nothing about the lab changes.** A hash works on bytes, and `:ro` works on any file, whatever the format or size. Only the tools you choose to run *inside* the container change. A 3 GB file only makes the hashing step take longer.
>
> What you must still check each time is that every tool you add is installed at a pinned version and written into the transcript header.

---

### Retention Anchors

**Decision triggers**

- About to run any tool on a sample → hash first, on the host, from the original.
- About to build an image → pin by digest, then pin package versions found with `apt-cache policy`.
- About to run a command → write the `WHY` line first.
- Setup past 10 minutes → check mirror and network settings before changing tools.

**Invariants**

- The `sha256` before and after must be identical, with evidence mounted `:ro`.
- Evidence and output live in separate folders.
- A transcript holds image digest, package versions, reason, command, and observed output.

**Common error traps**

- Believing "read-only tool" means "cannot change the evidence".
- Copying package names or versions from another distro or release.
- Treating a matching hash as proof your analysis is right.
- Recording a "version" you never saw on screen.

Next unit (ch00.it02): bit masks, shifts, and bit planes, which you will produce yourself rather than read.
