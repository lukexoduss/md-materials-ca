## Chapter 6 Synthesis: Linux and Server-Side Evidence

This chapter's three units all teach one habit: say exactly what an artifact shows, what it can't show, and over what time window. Use the map to see how the pieces connect, the table to avoid mixing up lookalikes, and the practice set to rehearse them together.

### Cross-Unit Mental Model Map

```mermaid
graph TD
  subgraph SRC["Evidence sources"]
    W["wtmp / btmp: 384-byte records, type 7 login, type 8 logout, tv_sec UTC"]
    A["auth.log: local time, no year"]
    H[".bash_history: written at shell exit"]
    P["Persistence: cron, systemd units, authorized_keys"]
    L["Access log: %t local time, status, bytes sent"]
  end

  R["Rotation / retention"] -->|"shrinks"| CW["Coverage window"]
  CW -->|"so"| SIL["Silence is ambiguous"]

  W -->|"size mod 384 not 0"| RT["Re-triage layout: 384 bytes is the x86-64 glibc assumption"]
  W --> TZ["Time normalization: need zone offset and year"]
  A --> TZ
  L --> TZ
  TZ -->|"anchor with an independent artifact"| TL["Merged UTC timeline"]

  W -->|"separate programs write separate logs"| DIS["Disagreement between logs is data"]
  A --> DIS

  H -->|"SIGKILL, crash, HISTFILE override, HISTFILESIZE trim"| NOLINE["No line, no file"]
  H -->|"mtime predates window"| PIV["Pivot to persistence and auth logs"]
  PIV --> P
  P -->|"cross-check mtime against ctime"| TL

  L -->|"206 = Range request"| SLICE["Bytes cover one slice"]
  L -->|"LFI page: overhead + content"| BASE["Subtract baseline overhead"]
  L -->|"proxy in front"| PROXY["Client column describes the proxy until XFF or proxy log says otherwise"]
  L -->|"row proves server sent"| NOREC["Not proof of receipt or retention"]

  SIL --> SCOPE["Scoped absence: not in this file, directory, image, window"]
  NOLINE --> SCOPE
  DIS --> RULE["Finding = claim + supporting artifact + falsifying artifact + window"]
  TL --> RULE
  SLICE --> RULE
  BASE --> RULE
  PROXY --> RULE
  NOREC --> RULE
  SCOPE --> RULE
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if confused |
| --- | --- | --- | --- |
| **wtmp vs btmp** | You want completed logins and logouts (type 7 login, type 8 logout). | You want failed login attempts. | Treating a quiet btmp as "no attacks" without checking rotation and coverage. |
| **Binary timestamp vs auth.log timestamp** | The record is a binary `tv_sec`: little-endian epoch, UTC, year implied. | The record is an auth.log line: local time, no year, no zone. | Merging the two without a zone offset and year, which shifts events by hours or a whole year. |
| **History file mtime vs per-command time** | You need to know when the file was last written, which is roughly when a shell exited. | Per-command times exist only if `HISTTIMEFORMAT` was set beforehand. | Reading mtime as "when the commands ran" or inventing a timeline from it. |
| **Empty history vs scoped absence** | You can name the scope: "not in this file for this user as of its last write". | You'd be claiming no commands were run, which the artifact can't support. | Concluding "no activity" when SIGKILL, a crash or a `HISTFILE` override may have lost the in-memory history. |
| **Status 200 vs 206** | A 200 row's bytes are the whole response body, possibly with page overhead. | A 206 row came from a Range request, so its bytes are one slice. | Reading one 206 row as the whole file, or summing 206 rows without caveats. |
| **Client column vs real client** | No proxy sits in front, so the address is the connecting host. | A proxy exists, so the address is evidence about the proxy until `X-Forwarded-For` or the proxy's log says otherwise. | Attributing the activity to the proxy's address, or to the wrong host. |
| **Row says "sent" vs "received"** | You're stating what the server transmitted. | You'd need client-side or network evidence to say it arrived or was kept. | Claiming exfiltration succeeded from the access log alone. |
| **Same size vs same content** | You're doing a quick sanity check on layout (is `size mod 384 = 0`?). | You need to know two copies are identical, so compare hashes or records. | Calling two files "identical" because their byte counts match. |
| **mtime vs ctime (persistence files)** | You want the last content write as the file claims it. | You want the metadata-change time as a cross-check against mtime. | Trusting one timestamp. [Inference] A mismatch is a lead to record and investigate, not proof by itself. |

### Interleaved Practice Set

**Procedure reminders.** Timebox the procedure to 75 minutes. Run the `size mod 384` check and write a coverage statement before reading any record. The Hadi HDFS image and Honeynet SotM #29 are public practice sources, but [Unverified] I could not confirm which of them retain `wtmp`, `btmp` or `auth.log`, so check each one first. Attach E01 images read-only, for example with `ewfmount`.

> [!question] **Problem 1: One login, three clocks**  
> You have three artifacts from one server:
>
> - A `wtmp` type 7 record for user `deploy` with `tv_sec = 1700000000`.
> - An auth.log line: `Nov 15 06:13:20 srv sshd[812]: Accepted publickey for deploy from 203.0.113.9`.
> - An access-log row timestamped `[15/Nov/2023:06:12:58 +0800]`.
>
> (a) Can you tie the auth.log line to the `wtmp` record? What do you need to assume? (b) Where does the year in your merged timeline come from? (c) What does the access-log row tell you about ordering? (d) Write the falsifier.

> [!check]- Answer & Why  
> **(a)** Yes, with a stated assumption. `tv_sec = 1700000000` is 2023-11-14 22:13:20 UTC. The auth.log time is local, so it only matches if the server's offset is +0800: 06:13:20 local is 22:13:20 UTC. The access log's `%t` shows +0800, which gives an independent offset. [Inference] Assuming the same host clock setting applies to auth.log is reasonable but still an assumption, so state it.
>
> **(b)** auth.log has no year, so the year comes from the other artifacts (`wtmp`'s epoch value and the access log's `%t`). It is never read from auth.log itself.
>
> **(c)** 06:12:58 +0800 is 22:12:58 UTC, 22 seconds before the login. That is an ordering observation only. It doesn't show the same actor made both events.
>
> **(d)** Claim: `deploy` logged in over SSH at 22:13:20 UTC on 14 Nov 2023. Support: `wtmp` type 7 plus the auth.log line. Falsifier: evidence that auth.log's clock is not at +0800, because then the times don't match, or a `wtmp` copy whose record for that second differs. Window: the first-to-last record of each retained file.
>
> **Why:** it combines the timestamp rules from the login unit with the `%t` offset from the web-log unit.

> [!question] **Problem 2: "The attacker never typed a command"**  
> A colleague reports that `/home/deploy/.bash_history` has 40 old lines, none relevant, and its mtime is three weeks before the incident window. They conclude no commands were run. `HISTTIMEFORMAT` status is unknown. What can you actually claim, and where do you go next?

> [!check]- Answer & Why  
> **Supportable claim:** "No relevant commands appear in this file, for this user, as of its last write." That is a scoped absence.
>
> **Why the broader claim fails:** history lives in memory first and reaches the file at shell exit. A SIGKILL, a crash or a `HISTFILE` override means no line and no file. A `HISTFILESIZE` smaller than the file can also destroy old lines on the next write. Without `HISTTIMEFORMAT`, there are no per-command times to anchor anything.
>
> **Next:** the mtime predates the window, so pivot rather than re-reading history. Check the named persistence places (cron, systemd units, `authorized_keys`) and record each file's mtime against its ctime. Check `wtmp` and auth.log for logins and logouts by that user in the window.
>
> **Falsifier for "no commands run":** a persistence artifact created in the window, or a login for `deploy` in the window.

> [!question] **Problem 3: How much left the web server, and to whom?**  
> Two access-log rows, default combined format, from a PHP page that pastes files into its HTML:
>
> - `10.0.0.5 ... "GET /view.php?page=notes HTTP/1.1" 200 1350` where `notes` is a 10-byte file.
> - `10.0.0.5 ... "GET /view.php?page=../../../srv/data/export.csv HTTP/1.1" 200 5350`.
>
> (a) Estimate the size of the file read. (b) What assumption does that estimate need? (c) Can you say who received the data, or that it was kept?

> [!check]- Answer & Why  
> **(a)** The baseline row gives overhead of 1,350 − 10 = 1,340 bytes. The second row's content is about 5,350 − 1,340 = **4,010 bytes**.
>
> **(b)** It assumes the same page template and no compression, since compression changes the byte count. It also assumes both rows are real full responses (status 200, not a Range slice).
>
> **(c)** No. A row proves the server sent bytes, never that anyone received or kept them. `10.0.0.5` is a client column value, and if a proxy sits in front, it describes the proxy. [Inference] A private address makes a proxy plausible, so look for `X-Forwarded-For` or the proxy's own log.
>
> **Why:** it applies "bytes = overhead + content" together with the proxy and receipt limits.

> [!question] **Problem 4: Silent btmp, same-size wtmp**  
> From a practice image you copy out `btmp` (1,000 bytes) and `wtmp` (1,920 bytes). A backup `wtmp` is also 1,920 bytes. You find no btmp record for the suspect IP and a teammate wants to write "no brute-force activity; the two wtmp copies are identical." Evaluate the claims.

> [!check]- Answer & Why  
> **btmp:** 1,000 mod 384 = 232, which is not 0, so re-triage. [Inference] The 384-byte layout is for x86-64 glibc, so the platform may differ, and truncation or corruption is also possible. Don't parse records until you've resolved this. `wtmp`'s 1,920 bytes is 5 × 384, so the layout check passes.
>
> **Silence:** rotation → shorter window → silence is ambiguous. State the coverage window (first and last record, plus rotated files you found) and write "no btmp record for this IP in this file and window."
>
> **"Identical" copies:** same size is not same content. Hash both files or compare record by record. If they differ, the difference is data.
>
> **Why:** it links the size check, the rotation causal edge and the "same size ≠ same content" edge.

### Novel Transfer Challenge

> [!question] **File-share server: build one defensible finding**  
> You are given a Linux server that shares a data folder over a web server (unfamiliar to you, but its log uses the default combined format with `%t` showing `+0800`). Artifacts:
>
> - **Access log** (oldest retained row `15/Nov/2023:06:00:03 +0800`, older logs rotated away): five rows from `10.0.0.5` for `GET /share/db_dump.tar.gz`, all status 206. Bytes sent: 1,048,576 four times and 524,288 once, between 06:41:02 and 06:41:09.
> - **On disk:** `db_dump.tar.gz` is 4,718,592 bytes.
> - **`wtmp`:** 2,304 bytes. It has a type 7 record for `admin` at `tv_sec = 1700000000`. auth.log has `Nov 15 06:13:20 ... Accepted password for admin`.
> - **`/home/admin/.bash_history`:** no relevant lines, mtime three weeks before the incident.
> - **A cron file:** mtime 06:00 on 15 Nov (local), ctime two days later.
>
> Task: (a) Write the strongest supportable finding as claim, supporting artifact, falsifying artifact and window. (b) List three things you cannot claim. (c) Give two next steps.

> [!check]- Answer & Why  
> **(a) Finding**
>
> - **Claim:** In the retained log window, the web server sent `db_dump.tar.gz` to client address `10.0.0.5` in five partial responses totaling 4,718,592 bytes (4 × 1,048,576 + 524,288), which equals the file's size on disk. That is consistent with one full read in non-overlapping slices.
> - **Support:** the five 206 rows, and the on-disk size. Each 206 row covers one slice, and the sum matches.
> - **Falsifier:** proxy or `X-Forwarded-For` evidence showing `10.0.0.5` is not the requesting client, or evidence the file's size or content differed at transfer time. Also any Range information showing overlapping slices, because the default format omits the Range header, so overlap can't be ruled out from this log alone.
> - **Window:** from `15/Nov/2023:06:00:03 +0800` (06:00:03 local, 22:00:03 UTC on 14 Nov) to the last retained row. Rotation means earlier requests are unknown.
>
> **Corroboration, not proof:** the `wtmp` record (22:13:20 UTC) and auth.log (06:13:20 local) agree under a +0800 offset. The 206 rows at 06:41 local follow the login by about 28 minutes. That is consistent ordering, but it doesn't show the same actor.
>
> **(b) Cannot claim**
>
> 1. That `admin` (or any person) downloaded the file: the client column may be a proxy, and a login before the transfer doesn't link the two.
> 2. That the data was received or kept: the log proves sending only.
> 3. That no commands were run, or that nothing happened before the window: history is a scoped absence, and rotation makes silence ambiguous. (A fourth: that the cron file is malicious, because a mtime/ctime mismatch is a lead only.)
>
> **(c) Next steps**
>
> 1. Get the proxy's log or an `X-Forwarded-For` field to resolve who `10.0.0.5` represents. Also look for older rotated logs to extend the window.
> 2. Pivot from the stale history to persistence: inspect cron, systemd units and `authorized_keys`, recording mtime against ctime. Hash the `wtmp` copies you hold, since the 2,304-byte size is 6 × 384 and passes the layout check but says nothing about content.
>
> **Why:** it needs the wtmp/auth.log time rules, the scoped-absence logic from shell history and persistence, and the 206, proxy and "sent, not received" limits from the web-log unit, all within one finding that has a claim, a falsifier and a window.
