## Web and Server Access Logs as Exfiltration Evidence

### Advance Organizer

**Where you are.** Chapter 6, unit 25 of 38. In ch06.it01 you read login records (auth logs, journald, wtmp/btmp) to answer *who got in, and when*. This unit answers the next question: *what did the server send back, to whom, and how many bytes?*

**HTTP refresher (one sentence each).** A client sends a *request line* (`METHOD PATH VERSION`) plus headers. The server answers with a three-digit *status code* and a body. A web server's **access log** is a text file with one row per request it has finished answering.

**Problem solved.** You are handed a disk image and asked, "what did the attacker take, and when?" The access log can give a *ceiling* on what left the server, but it can never prove what the client kept. This unit teaches you to compute that ceiling, state its caveats, and name what the log cannot support.

**Three new ideas (defined where first used):**

1. The **bytes-sent field** as size evidence.
2. **Status 200 vs 206** and Range requests.
3. **Proxy headers and the log's time zone.**

**The artifact.** This is Ali Hadi's Challenge #1, "Web Server Case," a retired public dataset: a company's web server was breached through its website, and the case files are archived on archive.org (`dfir-case1`). The Apache log sits at `/xampp/apache/logs/access.log` inside the image. The site is DVWA (Damn Vulnerable Web Application, a training site with deliberate flaws), including a page that reads files from the server's own disk (a *local file inclusion*, or LFI, flaw). [website/dfir.html at main · ashemery/website · GitHub +2](https://github.com/ashemery/website/blob/main/dfir.html)

> [!warning] Provenance of outputs in this unit  
> I did not run these commands against the image while authoring. The only case-specific numbers and rows quoted here come from public write-ups, each cited. Everywhere else the output is marked **RECORD**: you run the command and write down what you see. That keeps every output in your notes real.

> [!question] Entry Prediction  
> In this case the attacker used the LFI page to read a file from the server's disk. The log row for that request says status `200` and a size of `B` bytes. Predict: is `B` the size of the file the attacker read? Commit to yes or no, and give one reason.

> [!check]- Answer & Why  
> **No, not directly.** The LFI page does not send the file as a download. It pastes the file's text *inside its own HTML page*, so the response is a fixed amount of page markup (headers, menus, footer) plus the file's content. The `B` in the row counts all of it. `B` therefore overstates the file's size by the page overhead. You can estimate that overhead from a request that read a file of known size, which is how the model below works.

### Concrete-to-Abstract Model

**Concrete case.** One public write-up shows an early row where the client's user-agent string identifies *sqlmap* (an automated SQL-injection tool). It requests the `/dvwa/vulnerabilities/sqli/` page, at 11:15:40 in the write-up's timeline, with status 302 and a size field of 1. Two things follow. A request line does not mean "a file left," because this row's response was a redirect with a size of 1. And the time on that row is in whatever zone the server's clock was set to (more below). [blogspot](https://betweentwodfirns.blogspot.com/2017/03/)

**The fields you will use.** Format template with placeholders (not case data):

```plaintext
CLIENT - - [DD/Mon/YYYY:HH:MM:SS ±ZZZZ] "METHOD PATH HTTP/x.y" STATUS BYTES "REFERER" "USER-AGENT"
```

With awk's default whitespace splitting, `$1` is the client address, `$4` the time, `$5` the zone offset (with a trailing `]`), `$6` the method, `$7` the path plus query string, `$9` the status and `$10` the bytes. This fits Apache's *combined* format.

**Structural diagram.**

```mermaid
flowchart TD
    A["One access-log row"] --> B{"Status code"}
    B -->|"200"| C["BYTES = body bytes the server wrote for this response"]
    B -->|"206"| D["BYTES = one slice of the object, chosen by a Range request"]
    B -->|"304 or HEAD"| E["BYTES is 0 or dash: no body sent"]
    B -->|"4xx or 5xx"| F["BYTES = small error page"]
    C --> G["Ceiling on content = BYTES minus page overhead"]
    D --> H["Need Range header to place the slice - not in default log"]
    G --> I["Falsifiers: baseline read, file size on disk, compression, proxy"]
    H --> I
```

**What each status does to the bytes field:**

| Status | Meaning | What `BYTES` measures | What you may NOT conclude |
| --- | --- | --- | --- |
| 200 | Normal reply | Body bytes written for this one response | That the client received all of them, or that the file's own size equals it |
| 206 | Partial Content: the client sent a *Range* header asking for a byte slice | The size of that slice only | That summing slices rebuilds the file (slices can overlap, repeat, or leave gaps) |
| 304 | Not Modified: client already holds a copy | Zero or `-` | That anything was transferred |
| 4xx/5xx | Error | A small error page | That nothing sensitive leaked (error text can leak) |

**Invariant.** A row bounds what the *server wrote* into *one* response. It never proves what any client kept. A *set* of rows bounds a transfer only if you can show the rows are non-overlapping, complete, and about the same object.

### Worked → Faded Practice + Misconception Repair

**Decision up front (cheapest discriminating artifact first).** The question is "how much left, when?" Counting requests answers a different question, namely who is noisy. **Chosen:** group by client, path and status, and sum the bytes. **Rejected:** counting requests per client. One write-up reports the attacker address `192.168.56.102` making 4398 requests. Because sqlmap sends thousands of tiny probes, that count tells you the tool was noisy, not that much data left. Also rejected: `grep 200`, which also matches `200` inside a path or inside a byte count. Use field positions instead. [medium](https://ondiongge.medium.com/digital-forensic-ashemery-challenge-1-web-server-case-557eda26d41f)

**Timebox: 75 minutes for a novice.** Re-triage if the log's time zone cannot be established (Step 3).

**Environment.** Base image: `debian:stable-slim` (or any Debian stable). Install:

```bash
apt-get update && apt-get install -y gawk coreutils sleuthkit
awk --version | head -1; fls -V
```

**RECORD:** your gawk and Sleuth Kit versions. (Debian's default `awk` is mawk. Install `gawk` explicitly so everyone runs the same tool.) The image is published with hashes, so run `sha256sum` or `md5sum` on your download and compare against the published hash file before trusting it.

#### Step 1: Extract the log (≈20 min)

The write-ups open the image in FTK Imager (a licensed tool). The free equivalent is The Sleuth Kit, the package `sleuthkit` on Debian:

```bash
mmls image.dd                       # RECORD: the NTFS partition's start sector
fls -o <START_SECTOR> -r image.dd | grep -i access.log   # RECORD: the inode of \xampp\apache\logs\access.log
icat -o <START_SECTOR> image.dd <INODE> > access.log
```

If your download is an E01 file, mount it read-only with `ewfmount` (package `ewf-tools`) first and point the commands at the exposed raw file. Also `fls | grep` for other Apache logs (rotated copies, `error.log`) and record what you find. That list is your *rotation scope*.

**Stop and re-triage if** `icat` gives an empty or zero-length file after 20 minutes. Re-check the partition offset.

#### Step 2: Coverage window and sanity checks (≈10 min)

```bash
wc -l access.log
head -1 access.log; tail -1 access.log          # coverage window = these two timestamps
awk '{print $9}' access.log | sort | uniq -c | sort -nr
awk 'NF<10' access.log | wc -l                  # rows that break the field positions
awk '$1=="192.168.56.102"' access.log | wc -l   # checkpoint against the published figure
```

**RECORD** all outputs. If you have the same file, the last count should equal the published 4398. A mismatch means a different file or a field error, so stop and fix that first. (The address `192.168.56.x` is a private lab range, which fits a direct connection with no proxy in front. [Inference] Step 3 tests it.)

> [!info] Two facts about row order  
> Apache's `%t` field records when the request was *received*, but a row is written when the response *finishes*. File order is therefore completion order, so sort by time before building a timeline.

#### Step 3: Establish the log's time zone (≈20 min)

Apache writes `%t` in the *server's local time* with a numeric offset, so the offset in `$5` tells you the zone the server clock was using. Convert with $t_{UTC} = t_{local} - \text{offset}$. A public write-up pivots on an account creation at about 09:00 UTC on 2 September 2015, yet the rows it cites sit at 11:15 and 11:25. [Inference] That gap *could* be a two-hour local offset, but verify it rather than assume. [blogspot](https://betweentwodfirns.blogspot.com/2017/03/)

Independent anchor: NTFS stores times in UTC. `access.log`'s own modified time must be at or just after its last row's timestamp, because Apache appends a row and the file's modified time follows.

```bash
istat -z UTC -o <START_SECTOR> image.dd <INODE>   # RECORD: $STANDARD_INFORMATION "File Modified"
tail -1 access.log | awk '{print $4, $5}'         # RECORD: last row's local time and offset
```

The difference should be small and close to the offset in `$5`. Offsets come in 15-, 30- and 60-minute steps, so round to the nearest plausible one. That also bounds your clock-skew error.

**Stop and re-triage if** after 30 minutes the anchor and the offset disagree by more than a few minutes. Then report all times as "local, offset unverified" and do not merge them with UTC artifacts.

#### Step 4: Group by client, path and status (≈15 min)

```bash
awk '{ split($7,p,''?''); k=$1"\t"p[1]"\t"$9; n[k]++; b[k]+=$10 }
     END { for (k in n) printf "%s\t%d\t%d\n", k, n[k], b[k] }' access.log \
| sort -t$'\t' -k5,5nr | head -20
```

Here `$10` can be `-` (no body), which awk treats as 0. The output columns are client, path, status, request count, summed bytes. **RECORD:** the top rows by bytes. Compare this to the top rows by request count, and write one sentence on how they differ.

**Stop and re-triage if** the sum of the byte column is dominated by one row you cannot explain. Open that row's raw line before building on it.

#### Step 5: Partial-content test and the LFI baseline (≈10 min)

```bash
awk '$9==206' access.log | wc -l                  # RECORD
grep -i 'data.txt' access.log                     # RECORD: baseline row(s)
```

One write-up says the attacker used LFI at `/dvwa/vulnerabilities/fi/` to read files, including `data.txt`, which contains "Hello". A 5-byte file gives you the page's overhead. Model: if a row's size is $b = h + c$ (overhead $h$ plus content $c$) and the baseline is $b_0 = h + 5$, then [blogspot](https://betweentwodfirns.blogspot.com/2017/03/ashemerycom-challenge-1-web-server-case.html)

$$
c \approx b - b_0 + 5
$$

> [!question] Faded Step  
> Your command in Step 5 prints `0` for the 206 count. Write (a) the exact sentence you put in your findings, and (b) one thing that would still make "no partial downloads" wrong. Then say what you would check to confirm the baseline model is sound.

> [!check]- Answer & Why  
> (a) "No rows with status 206 in `access.log` (coverage: first-to-last timestamp from Step 2; rotation scope: only the Apache log files listed in Step 1)." This is a *scoped absence* and a real result. (b) A file could have been fetched in chunks by other means, or served by a different virtual host or a rotated log you did not find, so the absence covers only the scope you searched. To check the baseline: find a *second* LFI row for another small file whose size you know. If $h$ is constant, its row size differs from the first baseline by exactly the length difference. Compression or dynamic tokens in the page would break this, and then the model is falsified and you drop to "at most $b$ bytes."

#### The failed path

**Wrong hypothesis:** "Every `200` row means the full file left the server." **Killed by:** the LFI rows. Their size includes page markup, and for a `.php` target the server would *execute* the file rather than paste its source. In both cases `BYTES` is not the file's size. A `206` row would kill the hypothesis from the other side, since it is only a slice. Neither the 206 count nor the baseline can be asserted from memory, so you take them from your own Step 5 record.

#### Misconception repair

| Misconception | Refutation from the artifact |
| --- | --- |
| "Each request line equals one complete file transfer." | The `302` row above has a size of 1. A `206` row is a slice. A `200` row on a page that includes a file contains markup plus content. A row is one *response*, not one file. |
| "Access logs record request bodies." | One write-up notes that the POST requests to `/dvwa/vulnerabilities/exec/` show no parameters in the log. The log keeps the request line (so a GET's query string is visible), not the POST body. The case ships a memory image that can fill such gaps. That is a different artifact class, covered later, and it is not used here. [blogspot](https://betweentwodfirns.blogspot.com/2017/03/ashemerycom-challenge-1-web-server-case.html) |

#### Step 6: Write the finding as a claim

| Item | Content |
| --- | --- |
| **Claim** (one sentence) | "Between $T_1$ and $T_2$ (UTC), client `192.168.56.102` caused the server to send at most $N$ bytes of file content through `/dvwa/vulnerabilities/fi/`." |
| **Supporting artifacts** | The specific rows, the Step 3 offset derivation, the baseline row |
| **Falsifying artifacts** | A 206 row for the same path; a second baseline that breaks the model; the target file's real size from `istat`; a compressed response; a proxy in front (the client column would then show the proxy, not the attacker) |
| **Status** | Row existence and bytes: *observed*. Content size: *inferred*. Receipt by the attacker, or what the content was: *unsupported* (no packet capture, and the body is not in the log) |

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In two or three sentences, explain why summing the `BYTES` column over rows for one path gives a figure that can be wrong in both directions as an estimate of the file size.

> [!check]- Answer & Why  
> It can be *too high* when responses include page markup (the LFI page) or when overlapping 206 slices count the same bytes twice. It can be *too low* when the log lacks rows (rotation, another virtual host) or when a connection dropped partway. The column measures what the server wrote per response, so you must show the rows are complete, non-overlapping and about the same object before treating the sum as a file size.

> [!question] Exit Check 2: Novel application  
> *Practice scenario, with symbols only (no real data).* A different Debian server sits behind a reverse proxy (a program that forwards visitors' requests to it). Its access log shows three rows for `/backup.tar.gz`, all with status `206`, bytes $b_1, b_2, b_3$, and `istat` gives the file's on-disk size $S$, with $b_1 + b_2 + b_3 = S$. All three rows show the same client address, which is the proxy's own. The log's offset field reads `+0000`. (a) What can you claim? (b) What can you not? (c) Which extra evidence would you ask for?

> [!check]- Answer & Why  
> (a) *Observed:* three partial responses for that path, whose sizes sum to $S$. *Inferred (weakly):* that a client may have fetched the whole file in pieces. (b) You cannot claim the file was fully received. Overlapping or repeated ranges can sum to $S$ without covering every byte, and the default log does not record which range was asked. You also cannot name the real client, since the column shows the proxy. Nor can you read `+0000` as proof of UTC. It states only the offset the server used, and the proxy's log may use a different zone. (c) The proxy's own log, or the `X-Forwarded-For` header if it was logged (the header a proxy uses to pass on the real visitor's address, which a client can also forge), and a log format that records the Range header. Client-side evidence, such as a browser's downloads table from ch05.it01, would test receipt.

### Retention Anchors

- **Core primitives:** the access-log row; the bytes-sent field (body bytes of one response, `-` when none); status code; the zone offset in `%t`; coverage window; scoped absence.
- **Causal edges:**
  - Status 206 comes from a Range request, so the bytes cover one slice.
  - An LFI page pastes a file into its HTML, so bytes = overhead + content, and a baseline read lets you subtract the overhead.
  - `%t` is local server time, so you need an offset before merging with UTC artifacts, and NTFS's UTC modified time on the log file gives an independent anchor.
  - A proxy hides the real client address, so the client column is evidence about the proxy until an `X-Forwarded-For` header or the proxy's own log says otherwise.
- **Boundary conditions:**
  - Default combined format omits request bodies and the Range header.
  - Compression changes the byte count.
  - Rotation limits what the log covers.
  - A log row proves the server sent bytes, never that anyone received or kept them.
  - Every finding has a claim, a supporting artifact and a falsifier, and "no 206 rows in this scope" is a result.
