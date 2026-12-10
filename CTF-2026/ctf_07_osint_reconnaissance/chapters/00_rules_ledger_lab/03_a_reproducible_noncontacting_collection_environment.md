## A reproducible, non-contacting collection environment

### Advance Organizer

**Goal.** By the end you can build a lab, run a command in it, and save the command and its output as a ledger artifact. You can also predict which of your actions the target could see.

**Prerequisites, one line each.**

- **ch00.it01:** Public availability is not permission. Under the Data Privacy Act (RA 10173), collecting about real people must be lawful, proportionate and tied to a purpose, and passive collection (reading what is already public without touching the target) is the default.
- **ch00.it02:** Every claim gets a ledger row (claim, source URL, retrieval time, capture artifact) and a status label: Confirmed, Inference, Speculation or Unverified.

**Plain-language terms.**

- **Container:** a sealed, throwaway mini-computer running on your machine. When you close it, it is deleted.
- **Image:** the frozen recipe a container starts from. If two people start from the same image, they get the same tools.
- **Pinned:** you wrote down exactly which image and tool versions you used, so you can rebuild the same setup later.
- **Transcript:** a saved text copy of a command, everything it printed, and when it ran.
- **Clean browser profile:** a browser configuration with no logins, history or saved passwords.

**"Non-contacting" means** that building the lab and analysing saved captures send nothing to any target. Only collection steps do, and they are deliberate and logged.

**When this applies.** Use it before every session in this course. Scope stays as in CTF 00: retired challenges, fictional personas and consenting personas only.

**Timebox for a novice.** First build is 45 minutes. Later sessions take 5 minutes to start.

- **Stop and re-triage if** any single step passes 15 minutes, or the same error appears twice. Capture the error (the wrapper below does this), then change your approach instead of retrying.

> [!question] Entry Prediction  
> You open a private/incognito window in your everyday browser. You are still signed in to your personal social account in that browser's other windows. You search a fictional persona's name, click the result, and view the persona's profile page.  
> (a) Is this anonymous? (b) Name two parties other than you who can learn something. (c) What is the one thing incognito mode actually changes?

> [!check]- Answer & Why  
> (a) No. Incognito stops *your own browser* from saving history and cookies after the window closes. It does not change where your traffic goes or who receives it.  
> (b) The site's web server logs your network address, browser identifier and the time. Your network operator (home ISP, school, employer) sees that you connected. If you sign in to a platform inside that window, the platform knows exactly who you are, and some platforms show profile viewers to the profile owner, depending on the feature and settings.  
> (c) It changes what is stored locally. That is why incognito helps you avoid contaminating your own history, and why it does nothing for the target's view of you.  
> This is the misconception to drop: private browsing is not anonymity, and viewing from a logged-in account is not harmless, because you have just attached your identity to the visit.

### Conceptual Why + Worked Example

#### Why three pieces

| Problem | What goes wrong | Piece that fixes it |
| --- | --- | --- |
| "It worked last week" | Tools drift and settings accumulate, so you cannot reproduce a result | Disposable container from a pinned image |
| "I was logged in as myself" | Your accounts, cookies and history shape results and tip off the target | Clean browser profile, no logged-in accounts |
| "I saw it, trust me" | A claim without a saved artifact is unverifiable, even to you | Command transcript plus hash, referenced from the ledger |

#### Which actions leave a trace the target could see

| Action | Target's web server sees you? | Who else sees | Why |
| --- | --- | --- | --- |
| Typing the persona's name into a search engine | No | The search engine, your network | You are talking to the engine, not the target |
| Clicking through to the target's page | **Yes**: address, browser identifier, time, path | Hosting or CDN provider | This is an HTTP request/response to their server |
| DNS lookup of the target's domain | Indirectly. The target's authoritative DNS server sees the *resolver's* address, usually not yours | Your resolver's operator | The resolver asks the authoritative server on your behalf |
| Viewing a profile while logged in | The platform knows who you are, and may show the owner | The platform | Your account is attached to the request |
| Opening a saved copy inside a no-network container | **No** | Nobody | No packets leave |

```mermaid
flowchart LR
  subgraph HOST["Your host machine"]
    EV[("Evidence folder: transcripts, hashes, ledger")]
    subgraph CT["Disposable container, pinned image"]
      LRW["lr wrapper: command + output + exit code + hash"]
    end
    BR["Clean browser profile, no logged-in accounts"]
  end
  LRW -->|"writes (survives container deletion)"| EV
  LRW -.->|"collection mode only"| RES["DNS resolver"]
  RES --> AUTH["Target's authoritative DNS server"]
  LRW -.->|"HTTP request: target sees address, browser id, time"| WEB["Target web server"]
  BR -.->|"same trace as any HTTP request"| WEB
```

*(Solid arrow = stays on your machine. Dotted arrows = contact someone else.)*

#### Worked example: build, run, capture, read

**Artifact note.** This unit touches no challenge target. The retired challenges start in later units. The target here is `example.com`, a name IANA reserves for documentation (RFC 2606), so a test against it harms nobody. The transcripts below are real runs, not mock-ups.

**Environment honesty.** I ran the outputs below in an **Ubuntu 24.04.5 LTS** container with **outbound network disabled**, not Debian/Kali. Commands marked *not run here* are ones I did not execute. Your version strings will differ, which is the reason you record them.

**Step 1: pin the image.**

- **Trigger:** you need to be able to say "same setup" next week.
- **Rejected:** your everyday OS (mixes accounts and drifting tools), a long-lived VM (collects state you cannot account for), and a `latest` tag (it moves).

```bash
# Base image: debian:stable-slim   (free equivalent of Docker: Podman, same flags)
# NOT RUN HERE: record your own output
docker pull debian:stable-slim
docker image inspect --format '{{index .RepoDigests 0}}' debian:stable-slim
# expected shape: debian@sha256:<64 hex characters>  <- write this down
```

**Step 2: build the lab image once, then reuse it.** The built image is your pin.

```dockerfile
# Dockerfile. NOT RUN HERE
FROM debian@sha256:<digest-you-recorded>
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates
```

```bash
# NOT RUN HERE
docker build -t osint-lab:01 .
docker image inspect --format '{{.Id}}' osint-lab:01   # record this ID
```

Why `ca-certificates`: it ships the list of certificate authorities `curl` uses to check a server's certificate (CTF 00: a certificate is an identity claim, and something must vouch for it).

**Step 3: start two modes.**

```bash
mkdir -p "$HOME/osint-evidence"
# Analysis mode: no network at all
docker run --rm -it --network none -v "$HOME/osint-evidence:/evidence" osint-lab:01 bash
# Collection mode: network on, only when you mean to contact something
docker run --rm -it -v "$HOME/osint-evidence:/evidence" osint-lab:01 bash
```

`--rm` deletes the container on exit. The `-v` mount keeps `/evidence` on your host, so the lab is disposable but the evidence is not.

> The failure in Step 5 is exactly what network-off analysis mode feels like. My authoring container had no network.

### Worked Example, continued: the wrapper and the run

**Step 4: the capture wrapper `lr`.** (Observed in Ubuntu 24.04.5, bash 5.2.21, coreutils 9.4)

```bash
#!/usr/bin/env bash
# lr: run a command; save command, times, stdout+stderr, exit code; hash the file
EV="${EVIDENCE_DIR:-/evidence}"
out="$EV/run-$(date -u +%Y%m%dT%H%M%SZ).txt"
{
  echo "# started: $(date -u +%FT%TZ)"
  echo "# host: $(uname -sr)"
  echo "# cmd: $*"
  "$@" 2>&1
  echo "# exit: $?"
  echo "# ended: $(date -u +%FT%TZ)"
} | tee "$out"
sha256sum "$out'' | tee -a ''$EV/hashes.txt"
```

- **Why `2>&1`:** it folds error messages into the saved file, because failures are evidence too.
- **Why the hash:** if the file changes later, the hash will not match.
- **Why `-u`:** UTC timestamps avoid time-zone arguments later.

**Step 5: run against the target and read the result.** (Observed)

```text
$ lr curl -sS -m 5 -I https://example.com
# started: 2026-12-05T11:11:02Z
# host: Linux 6.18.44-fc-v1252
# cmd: curl -sS -m 5 -I https://example.com
curl: (6) Could not resolve host: example.com
# exit: 6
# ended: 2026-12-05T11:11:02Z
cbb09f69944ecfedd41e540ebe3b695aa86fefffd86b152b1c2a5c80a8b5c3ac  /tmp/lab/evidence/run-20261205T111102Z.txt
```

Reading it: `curl` exit code 6 means it could not turn the name into an address. That is a DNS-stage failure (CTF 00), so **no HTTP request was ever sent and there is no status code to read**. Your own hash will differ, because the timestamps are inside the file.

> [!warning] Failed path: the tempting wrong reading  
> **Wrong reading:** "example.com is down or does not exist."  
> **Evidence that kills it:**
>
> 1. Run the same way, `example.org` also failed: `curl: (6) Could not resolve host: example.org`, exit 6. Two unrelated names failing identically points at the environment, not at either site.
> 2. `/etc/resolv.conf` listed `nameserver 8.8.8.8` and `8.8.4.4`. A resolver is configured, so the path to it is the problem.
> 3. A control, `getent hosts localhost`, worked: `127.0.0.1 localhost`. Local lookup works and outside lookup does not.
>
> **Decision:** one probe is a lead, not a finding. Corroborate with an independent probe before claiming anything about the target.

Note that items 1 and 2 were run *before* I wrapped commands in `lr`. In a real ledger, a result not captured through `lr` or a screenshot is not yet evidence.

**Step 6: what did that command leave for the target?** No request reached `example.com`'s web server, so it logged nothing. Whether a DNS query left the container is **not shown by the transcript**: [Unverified]. Do not claim either way.

**Step 7: ledger rows.**

| ID | Claim | Source URL | Retrieved (UTC) | Capture artifact | Status |
| --- | --- | --- | --- | --- | --- |
| L1 | In this container, `curl -I https://example.com` failed with exit 6 "Could not resolve host" | <https://example.com> (attempted) | 2026-12-05T11:11:02Z | `run-20261205T111102Z.txt`, sha256 `cbb09f69…c3ac` | **Confirmed** (about the container only) |
| L2 | The lab had no working outbound name resolution at that time | (same) | (same) | L1 plus the uncaptured `example.org` and `resolv.conf` observations | **Inference** |
| L3 | example.com is offline | <https://example.com> | n/a | none | **Speculation**, killed by the failed-path evidence |

**Step 8: verify integrity.** (Observed)

```text
$ sha256sum -c hashes.txt
run-20261205T111102Z.txt: OK
run-20261205T111103Z.txt: OK
```

I also checked the failure mode. After appending one character to a saved transcript, `sha256sum -c` reported `FAILED` and exited 1.

### Faded Example

You ran a control through `lr`. This is the real saved transcript:

```text
# started: 2026-12-05T11:11:03Z
# host: Linux 6.18.44-fc-v1252
# cmd: getent hosts localhost
127.0.0.1       localhost
# exit: 0
# ended: 2026-12-05T11:11:03Z
209b74dcc6de5b2b74b315bb6a937ec91b6182ee6421cb031c4e908f03dafd0a  .../run-20261205T111103Z.txt
```

> [!question]  
> Fill in the ledger row L4:
>
> - **Claim:** ______ (narrow: state only what the transcript shows)
> - **Source URL:** ______
> - **Retrieved (UTC):** ______
> - **Capture artifact:** ______
> - **Status:** ______
>
> Then answer: (b) Did this command leave a trace the target could see? (c) What does it *not* tell you about `example.com`?

> [!check]- Answer & Why
>
> - **Claim:** In the lab container, the name `localhost` resolved to `127.0.0.1`. Keep it this narrow, because the transcript shows nothing more.
> - **Source URL:** none. It is a local command, so write "local command, no URL" and rely on the capture artifact.
> - **Retrieved:** 2026-12-05T11:11:03Z (copy it from the transcript, not from memory).
> - **Capture:** `run-20261205T111103Z.txt`, sha256 `209b74dc…fd0a`.
> - **Status:** Confirmed, since the transcript directly shows it.
> - **(b)** No. `localhost` is answered on the machine, so nothing was sent to any target.
> - **(c)** Nothing. It is a *control*. Its value is that it shows the lab's local tools work while outside lookups fail, which is what isolates the fault to the network path. A control is not a finding about the target.

### Boundary Conditions & Failure Modes

- **A transcript proves what your terminal saw, not what is true.** A different resolver, proxy or region can show different results. Record the path you used.
- **Pipelines hide exit codes.** In my first test, `curl --version | head -1; echo $?` printed `0` because that `$?` belongs to `head`, not `curl`. Run the command bare (as `lr` does) or use `set -o pipefail` (Bash's "fail if any step failed" setting).
- **`> file` captures only stdout.** Error messages travel on a separate stream, `stderr`, so they would be missing. That is why `lr` uses `2>&1`.
- **The `# host:` line is the host's kernel**, not your Debian/Kali image. Containers share the host kernel. Identify your image from `/etc/os-release` and the recorded image ID.
- **A clean profile hides your accounts, not your address.** A VPN shifts what the target sees but also shifts trust to the VPN operator, and it does not make unlawful processing lawful.
- **Hardware or licensed tools:** a GUI browser inside a container is awkward. The free equivalent is a separate Firefox profile on the host with no logins. Create it with `firefox-esr --no-remote --profile /tmp/osint-profile-01` (*not run here*) and confirm it is signed out of everything before use. Use Firefox's built-in screenshot tool for captures and hash the saved file.
- **Data Privacy Act boundary.** The moment a transcript or screenshot contains a real person's details, *you* are holding personal information. This is the reason CTF scope is retired, fictional or consenting personas only. Even then, keep the lab purpose-bound: store only what the ledger row needs, keep the evidence folder access-restricted, and delete raw captures when the exercise ends. The National Privacy Commission is the Philippine regulator, and "it was public" is not a legal basis for processing. Philippine registry, procurement and election records come later in the course under these same rules.
- **Re-triage if:** a pull or install exceeds 15 minutes, names will not resolve in collection mode (compare localhost against two unrelated names, then check which mode you started in), or the same error appears twice.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem.** A teammate reports: "I ran `curl -sS -I https://example.com > evidence.txt`. The file is empty, so the site returned nothing."  
> (a) Why is the file empty even if `curl` printed an error on screen?  
> (b) What would you change?  
> (c) What status label does "the site returned nothing" deserve, and why?

> [!check]- Answer & Why  
> (a) `>` redirects only stdout. `curl` writes its error message to stderr, which still prints on screen but never reaches the file.  
> (b) Use the wrapper (`lr curl …`): it merges stderr, adds the command, timestamps and exit code, and hashes the file.  
> (c) **Unverified.** An empty file with no exit code and no error text cannot separate "the site sent nothing" from "the request failed before it was sent." As in the worked example, an exit code and the error line are what tell you which stage failed.

> [!question]  
> **Transfer.** In a later unit, a retired challenge points you to a government portal (the kind that publishes company or procurement records). To read the record, the portal asks you to sign in or create an account. You are in your clean lab. What do you do, and what traces would the choices leave?

> [!check]- Answer & Why  
> **Stop and re-triage first.** Creating an account is a *different kind of action* from reading a page. It ties an identity to your visits, it may mean agreeing to terms, and it may mean giving real personal data. None of that is covered by "passive collection of a public page."
>
> 1. Re-read the challenge prompt and scope. Does it authorise an account, or provide one?
> 2. If the challenge or its instructions provide a lab account, use it inside the clean profile only.
> 3. If not, do **not** register with your personal details or sign in with your everyday account. Record the blocker in the ledger as **Unverified** and ask your instructor or the challenge notes.
>
> Either way, the portal's operator now logs your visit, which is exactly what "passive" does not do. Whether a given portal requires sign-in must be checked per portal, since access rules differ.

### Retention Anchors

**Decision triggers**

- About to touch a named target → am I in collection mode on purpose, and is it in scope?
- About to open a page → clean profile, no logged-in accounts, scope check.
- Got a result → capture it (transcript plus hash, or screenshot plus hash) *before* interpreting it.
- A single probe failed → run an independent control before claiming anything about the target.

**Invariants**

- The container is disposable and the evidence folder is not.
- Every Confirmed ledger row points at an artifact whose hash you can re-check.
- A capture shows what your path saw at that moment, nothing broader.

**Common error traps**

- "Incognito means anonymous." It does not: it only stops local storage.
- "A logged-in view is harmless." It ties your identity to the visit.
- "`latest` is fine." It moves, so pin by digest or built-image ID.
- Redirecting only stdout, or reading `$?` after a pipe, loses the failure you most need.
- "One failed load means the site is down." Probe a second name and a local control first.

**Spiral links.** Passive collection (ch00.it01) is now something you can *observe* in the trace table. The evidence ledger (ch00.it02) now has a real artifact column that you fill with a transcript and hash.

**Next:** ch01.it01 breaks one large question into smaller pieces you can check one at a time, using the lab you just built.
