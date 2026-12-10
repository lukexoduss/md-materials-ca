## Lab and CTF Mechanics: Pinned Container, Flag Oracle, Timebox

### Advance Organizer

**Where you are:** Chapter 0, Unit 1 of 29. This is the first unit, so there is no prerequisite. It uses only what you already have: shell basics, running a container, and the idea that a Base64 string sits inside an `Authorization: Basic` header.

**The problem this unit solves:** two things silently ruin competitive security work.

1. **Unreproducible results.** You run a tool on your own machine, get output that differs from the manual's, and can't tell whether you made a mistake or the tool differs.
2. **No finish line.** You decode something, get readable text, and keep going or stop, with nothing objective telling you which.

**Terms pre-trained here:**

- **CTF (capture the flag):** a contest where each challenge hides a secret string called a *flag*.
- **Jeopardy-style:** a board of independent challenges, each worth its own points.
- **Oracle:** the scoreboard's submit box, which only answers "accepted" or "rejected".
- **Regex (regular expression):** a compact pattern that says which strings count as a match.
- **Pinned:** locked to one exact, recorded version.

**Three ideas to introduce:**

1. A pinned lab container.
2. A flag-format regex as the stop condition.
3. Timeboxing with a solve log.

> [!question] Entry Prediction  
> You decode a blob and the output is `Aladdin:open sesame`. It is clean, readable text. Predict: is this the flag? What single check could answer that question without relying on your impression of "readable"?

> [!check]- Answer & Why  
> You can't tell from readability alone. A challenge author chooses the flag's shape in advance, usually an event prefix plus braces, such as `picoCTF{...}` for picoCTF. A pattern describing that shape is a mechanical test. Readable text that fails the test is just readable text. Here it fails, as the worked example shows. Predicting "yes, it's readable, so it's done" is the exact error this unit removes.

### Concrete-to-Abstract Model

**Concrete case (a real, public artifact).** RFC 7617, the IETF standard that defines HTTP Basic authentication, gives a frozen example header value: `QWxhZGRpbjpvcGVuIHNlc2FtZQ==`. It is the Base64 form of the 19-character credential `Aladdin:open sesame`. An RFC is a permanent public archive, so the example can't change or be taken down. It is not a CTF challenge and it contains no flag, which makes it a safe place to practise the *method*.

| Artifact | Length | sha256 (computed in the authoring sandbox) |
| --- | --- | --- |
| `Aladdin:open sesame`, no trailing newline | 19 bytes | `e30592c37ff33ddbcf5bca999e379f4a73dcab070892bddee33aae1d4a02e413` |
| `QWxhZGRpbjpvcGVuIHNlc2FtZQ==`, no trailing newline | 28 bytes | `cf4d418ed3de92d71f767db5391d5a2dacd40e1ce49e75d1137e2ecf4982d844` |

**Structural model: the loop every challenge in this course follows.**

```mermaid
flowchart TD
  A[Blob arrives: start timer, open solve log] --> B[Decode ONE layer by a named method]
  B --> C{Output matches flag regex?}
  C -- yes --> D[Submit to oracle, log time, stop]
  C -- no --> E{Timebox exceeded?}
  E -- yes --> F[Stop: log state, re-triage or move on]
  E -- no --> G{Output still looks like an encoding?}
  G -- yes --> B
  G -- no --> F
```

**Invariant:** the only exit that means "solved" is the regex match. The other exits mean "stopped". "Looks readable" is not an exit at all.

### Worked → Faded Practice + Misconception Repair

#### Step 1: Pin the lab (timebox 10 min; stop and re-triage if the pull or build passes 10 min)

If the build passes 10 minutes, switch to the prebuilt image, as below, and write the difference in your log.

Free-equivalent label: Docker Desktop's licence terms depend on organisation size `[Inference]`. Docker Engine and Podman are free equivalents, and the commands below work with either. For Kali, use `kalilinux/kali-rolling` instead.

```bash
# Host: any machine with Docker Engine (or Podman)
docker pull debian:stable-slim
docker image inspect --format '{{index .RepoDigests 0}}' debian:stable-slim
mkdir -p lab && cd lab
docker run --rm -it -v "$PWD:/lab" -w /lab debian:stable-slim bash
```

The `inspect` command prints `debian@sha256:` followed by 64 characters. I did not run Debian in the authoring environment, so I will not print a digest. Record yours as the pin.

```bash
# Inside container. Base image: debian:stable-slim
dpkg -s coreutils | grep -E '^(Package|Version|Architecture):'
dpkg -s grep      | grep -E '^(Package|Version):'
```

Expected shape: `Package: coreutils`, then a `Version:` line, then `Architecture:`. The values are yours to record. Debian's trixie man pages report coreutils 9.7, but I could not confirm the current `-N` revision `[Unverified]`.

#### Step 2: Decode one layer, with the decision shown

Trigger: the artifact came from an `Authorization: Basic` header. You already know that field is Base64 of `user:password`.

| Alternative | Rejected because |
| --- | --- |
| "It's encrypted" | Basic defines no key, so there is nothing to decrypt with. |
| Try every decoder until text appears | Gives an answer without telling you what you recognised. |

```bash
# Debian stable-slim, coreutils (package: coreutils; version: whatever Step 1 recorded)
printf 'QWxhZGRpbjpvcGVuIHNlc2FtZQ==' > blob.txt
wc -c < blob.txt
base64 -d blob.txt
base64 -d blob.txt | grep -E 'picoCTF\{[^}]+\}'; echo "exit=$?"
```

Observed output, from `coreutils` 9.4 on Ubuntu 24.04 because the authoring sandbox had no Debian image: `28`, then `Aladdin:open sesame` with no newline, so your prompt follows on the same line, then `exit=1`. Base64 is a fixed standard (RFC 4648), so I expect your Debian run to match byte for byte `[Inference]`. If it doesn't, stop and find the difference before going on.

The `grep` exit status 1 means "no match". The decoded text is readable but fails the regex, so by the invariant you have **not** found a flag.

#### Step 3: Decode once by hand

Take the first four characters, `QWxh`.

| Char | Q | W | x | h |
| --- | --- | --- | --- | --- |
| Base64 alphabet position (A–Z = 0–25, a–z = 26–51, 0–9 = 52–61) | 16 | 22 | 49 | 33 |
| As 6 bits | 010000 | 010110 | 110001 | 100001 |

Join the 24 bits and regroup them into three bytes of 8 bits:

`01000001 01101100 01100001` = 65, 108, 97 = `A`, `l`, `a`.

Four Base64 characters carry three bytes, so 19 bytes become 7 groups (28 characters). The last group holds only one byte, which is why it ends in `==`. Hand time for a novice is about 2 minutes per group, so roughly 14 for all 7 `[Inference]`. The tool takes under a second.

> [!question] Faded Step: Hand Decode, Layer Two  
> Applying `base64` to the string above a second time gives `UVd4aFpHUnBianB2Y0dWdUlITmxjMkZ0WlE9PQo=`. Decode its first group `UVd4` by hand. The alphabet positions are U = 20, V = 21, d = 29, 4 = 56. Character codes you may need: 81 = `Q`, 87 = `W`, 120 = `x`.

> [!check]- Answer & Why  
> The 6-bit forms are 010100, 010101, 011101 and 111000. Joined and regrouped as 01010001 01010111 01111000, they give 81, 87, 120, which is `QWx`. That is the start of the layer-one string you already decoded, so the layer-two output is itself Base64. You recognised another layer because the output had the same alphabet-and-padding shape as the input, not because a tool said so.

> [!question] Faded Step: Hand vs Tool  
> State which of the two decodes was faster, and why you still decoded one group by hand.

> [!check]- Answer & Why  
> The tool was faster by two orders of magnitude. The hand decode earns its cost once, because it shows the 4-to-3 ratio, the `=` padding rule and the alphabet. Those are the features you use to *recognise* an encoding in an unknown blob. A tool that auto-detects the format hides exactly this recognition. Treat CyberChef's Magic mode as a checker you consult only after writing down your own answer. Used first, it is the fluency illusion in tool form.

#### Step 4: The failed path

**Wrong hypothesis:** "I'll run it on my host. Tool versions don't matter."

**Evidence that kills it, observed in the authoring sandbox:**

- `echo 'Aladdin:open sesame' | base64` printed `QWxhZGRpbjpvcGVuIHNlc2FtZQo=`. `printf` printed `...ZQ==`. These are different strings from the same text, because `echo` appends a newline.
- GNU `base64` split a 100-byte input into 2 lines. With `-w0` it produced none.

Other implementations may default differently `[Unverified]`. The rule is that observed output must match the manual's, and any mismatch is logged as a delta before you continue.

#### Misconception repair

**"Any readable string at the end is the flag."** `Aladdin:open sesame` is readable and fails the regex. The regex is the test, not your eyes.

**"More time means closer."** Minutes spent carry no progress information. Points belong to the challenge, not to your effort `[Inference: scoring varies by event]`. Use 5-minute checkpoints and log "layers peeled since last checkpoint". Two zero-progress checkpoints in a row mean re-triage.

```text
# solve.log: one line per action, filled in by you
time_utc | challenge | action | observed (first 60 chars) | regex match? | next
```

### Exit Check (Production & Transfer)

> [!question] Causal Explanation  
> A teammate says: "I decoded four layers and the output was a clean English sentence, so I'm done." Explain, using the loop, why they might not be done and what to do.

> [!check]- Answer & Why  
> The loop's only "solved" exit is a regex match against the event's flag format. Readability is not that test. The teammate should run `grep -E` with the event pattern on the output. A match gets submitted to the oracle and logged. No match means check the timebox, then either continue if the output still looks like another encoding or log the state and re-triage. The root cause is using human impression as the stop condition.

> [!question] Novel Application  
> You receive `UVd4aFpHUnBianB2Y0dWdUlITmxjMkZ0WlE9PQo=`. This blob was built by running `base64` twice on the RFC 7617 example, so the artifact is real but the chain is constructed. The event uses `picoCTF{...}`, and your timebox is 5 minutes. Describe your decisions, the layer count and the verdict. The command is:  
> `printf 'UVd4aFpHUnBianB2Y0dWdUlITmxjMkZ0WlE9PQo=' | base64 -d | base64 -d`

> [!check]- Answer & Why  
> The first group `UVd4` decodes to `QWx`, which is Base64 shaped. So you decode again, giving two layers. The output is `Aladdin:open sesame`, as observed. It fails `picoCTF\{[^}]+\}`, so the verdict is "no flag here". Log it as RFC 7617's Basic credential example, with a no-match result, and stop. The trailing `Cg==`-style tail in layer two comes from the newline that the first `base64` appended. Stopping is correct because the output no longer looks like an encoding and the regex failed. That is the "no" branch of both diamonds in the loop.

### Retention Anchors

**Core primitives:**

- A pinned container: record the image digest and `dpkg -s` versions.
- A flag regex: prefix plus braces.
- A solve log with timestamps.
- 5-minute checkpoints.

**Causal edges:**

- Pinning makes your observed output comparable to the manual's, so any difference is a real delta rather than noise.
- A regex gives an objective stop, so "readable" can't end a chain early.
- A timebox plus a checkpoint log turns sunk cost into a measurable zero-progress signal.
- Decoding by hand once teaches the shape you later recognise in unknown blobs.

**Boundary conditions:**

- If a pull or build passes 10 minutes, switch to the prebuilt image and note the delta.
- Observed output that differs from the manual's means stop and log.
- Hand decoding is for learning the shape, not for speed. Use the tool for the work.
- Magic-style auto-detection is a checker used after your own answer, never the first move.

**Next unit:** ch00.it02, Hex, Binary, ASCII and the xxd Layout.
