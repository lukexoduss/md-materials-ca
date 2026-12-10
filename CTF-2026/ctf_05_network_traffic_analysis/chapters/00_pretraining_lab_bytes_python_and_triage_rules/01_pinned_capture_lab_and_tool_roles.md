## Pinned capture lab and tool roles

### Advance Organizer

**Goal of this unit:** build one reproducible analysis lab from a blank container, and say which tool answers which question about a capture file.

**Why it comes first:** the chapter goal is to look at an unfamiliar capture and say within 5 minutes what the traffic is and where the interesting stream is. That is only possible if the lab behaves the same every time. Otherwise you are debugging your tools instead of the traffic. Later chapters end with you writing display filters and extraction scripts from memory, against a timer, so the lab has to be solid before that starts.

**Prerequisite refresher (container basics):** a container image is a frozen filesystem you start fresh each time, and when something fails, the container's logs and error text are the first evidence you read.

**New in this unit (three things):**

1. A pinned Debian lab.
2. The roles of `capinfos`, `tcpdump` and `tshark`.
3. Hash-then-analyse: the original capture is evidence, so you fingerprint it and never write to it.

**Timebox for a novice:** 20 minutes.

**Stop and re-triage if:** `apt-get` cannot install `tshark` after 2 attempts. Check the container's network settings before anything else (see Boundary Conditions).

> [!warning] Record-slots  
> The author's sandbox could not reach Debian mirrors or the Wireshark wiki, so no version number, fingerprint, or tool output has been pasted from memory. Every `RECORD:` slot below is yours to fill from your own run. Each slot has a pass condition, so you can tell whether the run is healthy.

---

> [!question] Entry Prediction  
> You are inside a finished lab and run the command below. It prints **nothing** and returns you to the prompt. Which is the most likely explanation, and what is your next command?
>
> 
>
```
tshark -r /evidence/http.cap -Y "frame.number == 0"
```
>
> (a) The capture file is empty. (b) tshark is broken. (c) The command is fine, and the filter matches no packets.
>
> > [!check]- Answer & Why  
> > **(c).** The filter asks for frame number 0, and packet numbering starts at 1, so no packet can match. A valid filter that matches nothing prints nothing and is not an error.
> >
> > Silence is not evidence about the file. The next command is `capinfos`, which reports what is in the file without applying any filter. If it shows a non-zero packet count, hypothesis (a) is dead, and the filter or the file path is what is wrong.

---

### Conceptual Why + Worked Example

#### Why these choices

| Decision | Chosen | Rejected | Why |
| --- | --- | --- | --- |
| Base image | `debian:12`, with the digest recorded | Kali rolling | Kali rolling keeps moving, so your versions drift and your outputs stop matching your notes. Kali is the labelled alternative if you need its extra tools later. |
| Analysis tool | Terminal `tshark` | GUI Wireshark | A command can be re-run, piped to a file, and turned into a script. GUI Wireshark is the free-equivalent fallback and is fine for exploring, but it cannot be scripted. |
| Quick reader | `tcpdump` | `tshark` alone | `tcpdump` is installed on almost every Linux box you will meet. You should be able to peek at a file with it. |
| Programmatic reader | `python3-scapy` | none | Scapy is a Python library that reads packets from a file. It is installed now and used in later units. |

#### The three tools and the question each answers

```mermaid
flowchart TD
    A[Unknown capture file] --> B{What question?}
    B -->|Is this a real capture? How many packets?| C[capinfos<br/>file summary, no packet decoding]
    B -->|Quick look, any box| D[tcpdump -nn -r<br/>one line per packet]
    B -->|Decode, filter, extract, script| E[tshark -r with -Y display filter]
    E --> F[Output redirected to /work<br/>never back into /evidence]
```

#### Worked example: build the lab, fingerprint the evidence, run all three tools

The artifact is `http.cap` from the Wireshark wiki's SampleCaptures page. The wiki lists it as a minimal single request/response HTTP exchange. It is small and archived, so it suits a lab check. [wireshark](https://wiki.wireshark.org/Hyper_Text_Transfer_Protocol)

**Step 1: Dockerfile (on your host).** Base image `debian:12`, packages `tshark`, `tcpdump`, `python3-scapy`, `python3`. Installing `tshark` also provides `capinfos`; Step 4 proves this rather than asking you to trust it.

```bash
mkdir -p ~/ctf05/evidence ~/ctf05/work && cd ~/ctf05
cat > Dockerfile <<'EOF'
FROM debian:12
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      tshark tcpdump python3-scapy python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
EOF
docker build -t ctf05-lab .
docker image inspect --format '{{index .RepoDigests 0}}' debian:12
```

*Why:* `DEBIAN_FRONTEND=noninteractive` stops the install from waiting on a question nobody can answer during a build. The last command records the exact base image, so the lab can be rebuilt identically later.

- RECORD: the `debian:12` digest.
- Pass: a `sha256:` value.

**Step 2: fetch the evidence and fingerprint it (on your host).**

```bash
curl -fSL -o evidence/http.cap \
  "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/http.cap"
cd evidence && sha256sum http.cap | tee http.cap.sha256 && chmod a-w http.cap && cd ..
```

*Why:* `-f` makes curl fail on an error page instead of saving the error page under the name `http.cap`. `sha256sum` turns the whole file into a 64-character fingerprint. Change one part of the file and the fingerprint changes completely. `chmod a-w` is the first lock on the file.

- RECORD: the fingerprint.
- [Unverified] That download URL is the wiki's usual attachment path. If it fails, open the SampleCaptures page in a browser and use the `http.cap` link there.

**Step 3: start the lab with the evidence mounted read-only.**

```bash
docker run --rm -it \
  -v "$PWD/evidence:/evidence:ro'' -v ''$PWD/work:/work" ctf05-lab bash
```

*Why:* `:ro` is the second, stronger lock, because the container cannot write there even as root. `/work` is the only writable place. Every derived file goes there.

**Step 4: pin the versions (inside the container).**

```bash
dpkg -S "$(command -v capinfos)"
apt-cache policy tshark | head -3
tshark --version | head -1
tcpdump --version 2>&1 | head -1
python3 --version
python3 -c "import scapy; print(scapy.__version__)"
```

- RECORD: the `Installed:` line of `apt-cache policy`, the first line of `tshark --version`, and the other three lines.
- Pass: `dpkg -S` names the package that ships `capinfos`, `tshark` reports 4.0.x, and `python3` reports 3.11.x. If the lab reports different versions, your notes must say so.

**Step 5: verify, then ask each tool its own question.**

```bash
cd /evidence && sha256sum -c http.cap.sha256 && cd /work
capinfos /evidence/http.cap
tcpdump -nn -r /evidence/http.cap | head
tshark -r /evidence/http.cap -Y http.request | tee /work/requests.txt
```

*Why, line by line:*

- `sha256sum -c` re-checks the fingerprint. It must pass before you trust anything that follows.
- `capinfos` answers "is this a real capture, and how big?". For now read only the file-type line and the packet count.
- `tcpdump -nn` prints one line per packet. `-nn` stops it translating numbers into names. It would otherwise attempt DNS lookups, which are slow and noisy inside a container.
- `tshark -Y http.request` applies a display filter (the `-Y` flag) so that only HTTP request packets print. This is "filters, not scrolling". `tee` also saves the result in `/work`, which makes it repeatable.
- RECORD: the `Number of packets` value, and the lines `tshark` printed.
- Pass: a non-zero packet count, and at least one HTTP request line.

**Step 6: kill the wrong hypothesis.** Re-run the Entry Prediction command, then ask `capinfos` directly:

```bash
tshark -r /evidence/http.cap -Y "frame.number == 0"; echo "exit=$?"
capinfos -c /evidence/http.cap
```

- RECORD: the exit status and the packet count.
- Pass: no output from `tshark`, and a non-zero count from `capinfos`.

The packet count is the evidence that kills "tshark printed nothing, so the capture is empty". An empty-looking result means the filter or the path is wrong, so check those next.

**Step 7: prove the original is immutable.**

```bash
echo x >> /evidence/http.cap
```

- RECORD: the error text.
- Pass: the command fails and the message mentions a read-only filesystem. A fingerprint check after any accident is how you would learn the file was damaged, which is why Step 5 starts with it.

---

### Faded Example

Repeat the procedure for a second sample from the same wiki, `http_gzip.cap`. The wiki describes it as an HTTP exchange whose response is compressed. Fill the four blanks. [wireshark](https://wiki.wireshark.org/Hyper_Text_Transfer_Protocol)

```bash
# host
curl -fSL -o evidence/http_gzip.cap "<URL, same attachment folder as Step 2>"
cd evidence && sha256sum http_gzip.cap > http_gzip.cap.sha256 && ____(1)____ http_gzip.cap && cd ..
# container (evidence mounted ____(2)____)
cd /evidence && ____(3)____ http_gzip.cap.sha256 && cd /work
capinfos ____(4)____ /evidence/http_gzip.cap      # show only the packet count
tshark -r /evidence/http_gzip.cap -Y http.request > /work/gzip_requests.txt
```

> [!question] Fill blanks (1)–(4), and say why the last line writes to `/work` and not `/evidence`.
>
> > [!check]- Answer & Why
> >
> > 1. `chmod a-w`: remove write permission once the fingerprint is recorded.
> > 2. read-only (`:ro`): the container-level lock, which holds even for root.
> > 3. `sha256sum -c`: re-check the stored fingerprint before analysing.
> > 4. `-c`: `capinfos`'s packet-count option.
> >
> > The output goes to `/work` because `/evidence` is evidence. Derived files are new files. Writing them next to the original risks overwriting it and muddies which file is which. An *in-place edit* is never allowed, and the next section shows how it breaks you.

---

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | First move |
| --- | --- | --- |
| `apt-get update` or `install` fails | Container has no network, no DNS, or sits behind a proxy | Retry once. After the second failure, stop installing and check the container's network settings (see below). |
| `capinfos` says the file is not a capture | You saved an error page, or the file is damaged | `file` the download, re-fetch with `curl -fSL`, and re-hash. Never trust a file by its extension. |
| `sha256sum -c` says `FAILED` | The file changed since you fingerprinted it | Stop. Discard the file, re-download, re-hash. Any result from a changed file is untrustworthy. |
| `tshark` prints nothing | Valid filter with no matches, or wrong path | Run `capinfos -c` first; a non-zero count means the filter or path is wrong. |
| Versions differ from your notes | Different base image, or a rolling distro | Record the new versions. Do not copy the old numbers. |

**Network check for the re-triage rule:** from inside the container, try `getent hosts deb.debian.org`. If that name does not resolve, the problem is DNS or network access, not `tshark`. Fix it at the Docker or host level.

**When the procedure itself breaks:** it assumes you can install packages and reach the artifact. On a locked-down machine with no network, bring the capture file in by hand, fingerprint it on arrival, and use whatever tools are installed. The roles stay the same even if the tool names change.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] **Unassisted problem.** From a blank directory, write from memory:  
> (a) the `Dockerfile` for the lab, and the command that starts it with the evidence read-only;  
> (b) the two commands that fingerprint the capture and later verify it;  
> (c) which of `capinfos`, `tcpdump -nn -r` and `tshark -Y` you would use for each of these questions: *How many packets are in this file? Show me only the HTTP requests. What can I glance at on a machine where nothing else is installed?*
>
> > [!check]- Answer & Why  
> > (a) `FROM debian:12`; `apt-get install -y --no-install-recommends tshark tcpdump python3-scapy python3 ca-certificates` with `DEBIAN_FRONTEND=noninteractive`; run with `-v "$PWD/evidence:/evidence:ro"` and a writable `/work`.  
> > (b) `sha256sum http.cap > http.cap.sha256`, then `sha256sum -c http.cap.sha256`.  
> > (c) `capinfos -c`; `tshark -r <file> -Y http.request`; `tcpdump -nn -r <file>`.
> >
> > Each tool is chosen by the question it answers, not by habit.

> [!question] **Transfer.** A teammate hands you `suspect.pcap` in a Kali VM whose `tshark` is 4.2.x, not 4.0.x. She says "just open it and look around." What do you do first, and why is the version difference not a reason to refuse?
>
> > [!check]- Answer & Why  
> > Copy it into a read-only evidence location, fingerprint it, and record the versions you actually have. Then run `capinfos` before any filter. The procedure does not depend on a specific `tshark` version. It depends on knowing what you are running and on not altering the original. Different versions are expected, and noting them keeps your results explainable. Kali rolling is the labelled alternative base for exactly this reason.
> >
> > The wrong-hypothesis check also carries over: if `tshark` prints nothing, run `capinfos` before concluding anything.

---

### Retention Anchors

**Decision triggers**

- New capture file: fingerprint, lock, `capinfos`, and only then analyse.
- Need decoding, filtering or extraction: `tshark -Y` into `/work`.
- No tooling on the machine: `tcpdump -nn -r`.
- `apt-get` fails twice: stop and check the container network.

**Invariants**

- The original is evidence: hashed, read-only, never edited in place.
- Versions are recorded from the running lab, never from memory.
- Output goes to `/work`.

**Error traps**

- "`tshark` printed nothing, so the file is empty": check `capinfos -c`, which shows a non-zero count.
- Editing the capture "just a little" while analysing: the fingerprint no longer matches, and everything after is suspect.
- Trusting a file's extension: `capinfos` is the arbiter of what the file really is.
