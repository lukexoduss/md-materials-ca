## Network, Handles, and File Objects in Memory

### Advance Organizer

**Where you are.** This is Chapter 7, unit 29 of 38. In ch07.it03 you learned that `pslist` walks the kernel's live process list while `psscan` scans raw memory for process records. A process that has exited or been unlinked can therefore appear in one and not the other. You also know network layering: a TCP connection is two (address, port) endpoints plus a protocol. This unit applies the same walk-versus-scan idea to network records, then adds two more kinds of kernel record.

**The problem.** The case question is "what did the user exfiltrate, and when?" A memory image holds *records of kernel objects*, not a transcript. For each record you must say which sentence it supports and which it cannot.

**Three new terms** (all defined here, in plain words):

- **Connection entry / socket entry.** A kernel record of a network endpoint. A *socket* is an endpoint a program created. A *connection* is a socket joined to one specific remote address. Both carry fields such as addresses, ports, and the owning process ID (PID).
- **Handle.** A small number a process uses to refer to a kernel object it has open (a file, a registry key, a socket). Each process has a *handle table*, and `Hnds` in `pslist` counts its entries.
- **File object.** The kernel's in-memory record that some code opened a path. It holds the name, access flags, and counters. It does not hold the file's contents.

> [!warning] Provenance and environment (read before running anything)  
> **Artifact:** `cridex.vmem`, a retired public Volatility Foundation sample of a Cridex trojan infection. Per `imageinfo`, the suggested profiles are WinXPSP2x86 and WinXPSP3x86, so this is Windows XP.  
> **Plan change, with evidence.** The planned tool was `netscan`. A public notes file on this same image records that `netscan` is not supported on this XP profile. A Volatility 3 walkthrough reaches the same dead end after `windows.info` succeeds on the image. The version table in the Volatility 3 v1.0.0 `netscan` source excerpt starts at Windows Vista builds. The same technique (scan memory for network records) is exposed on XP as `connscan` and `sockets` in Volatility 2.6.x.  
> **I did not execute these commands.** Every output block below is quoted from a public write-up of this same image, with the source named. Re-run each command and diff it against the quote. Record the version banner your tool prints.  
> **Timebox:** 60 minutes for a novice. Stop-and-re-triage conditions are given per step. [first steps to volatile memory analysis dcbd4d2d56a1 +3](https://medium.com/@zemelusa/first-steps-to-volatile-memory-analysis-dcbd4d2d56a1)

> [!question] Entry Prediction  
> On `cridex.vmem`, a scan for TCP connection records finds **two** entries, both owned by PID 1484, on local ports 1037 and 1038. A walk of the live connection list shows only **one** (port 1038). Predict which explanation is most likely, and what you would check next:  
> (a) one connection closed, but its record still sits in memory;  
> (b) the scan double-counted one connection;  
> (c) malware hid one connection from the list.

> [!check]- Answer & Why  
> **(a) is the leading hypothesis, and its status is *inferred*, not observed.** It is the same pattern as `psscan` finding a process `pslist` misses. A scan reads raw memory, which can still hold a record the kernel has stopped listing. (b) is unlikely because the two entries differ in local port and remote IP. (c) produces the same list-versus-scan pattern, so the two outputs alone cannot exclude it. The next check is whether any other structure (the socket list, process records) disagrees with the live list.

---

### Concrete-to-Abstract Model

**Concrete case.** Here is what each plugin printed for `cridex.vmem`, with `Hnds` taken from `pslist`.

The `connscan` run prints two connection rows with the columns Offset(P), Local Address, Remote Address, and Pid. [scribd](https://www.scribd.com/document/432497071/Cridex-Malware-Memory-Analysis)

```text
# Kali rolling | Volatility 2.6.x (Python 2) | quoted from a public write-up, not re-run here
$ python2 vol.py -f cridex.vmem --profile=WinXPSP2x86 connscan
Offset(P)  Local Address             Remote Address            Pid
---------- ------------------------- ------------------------- ---
0x02087620 172.16.112.128:1038       41.168.5.140:8080         1484
0x023a8008 172.16.112.128:1037       125.19.103.198:8080       1484
```

The `pslist` run in a public walkthrough shows the owner as explorer.exe, PID 1484, parent 1464, 415 handles, start 2012-07-22 02:42:36 UTC. [github](https://github.com/LaGelee/Writeups-for-all/blob/main/TryHackMe/THM_Volatility_WALKTHROUGH_WRITEUP.md)

```text
$ python2 vol.py -f cridex.vmem --profile=WinXPSP2x86 pslist     (selected rows; Hnds is column 6)
0x821dea70 explorer.exe  1484 1464 17 415 0 0 2012-07-22 02:42:36 UTC+0000
0x81e7bda0 reader_sl.exe 1640 1484  5  39 0 0 2012-07-22 02:42:36 UTC+0000
```

The `sockets` listing includes a row for PID 1484 on port 1038, protocol 6 (TCP). The retrieved copy cut off its Create Time column, so I do not reproduce a value for it. [medium](https://medium.com/@zemelusa/first-steps-to-volatile-memory-analysis-dcbd4d2d56a1)

```text
0x82240d08     1484   1038      6 TCP             0.0.0.0
```

**Representational model.** Each box is a separate kernel record. Dashed arrows point at things the records do not contain.

```mermaid
flowchart LR
  P["Process record<br/>explorer.exe PID 1484<br/>start 02:42:36 UTC"]
  C["Connection entry<br/>172.16.112.128:1038 to 41.168.5.140:8080<br/>owner PID 1484"]
  S["Socket entry<br/>PID 1484 port 1038 TCP<br/>has a Create Time column"]
  H["Handle table<br/>415 entries"]
  F["File object<br/>path + access flags + counters"]
  X1["Bytes sent / payload"]
  X2["Disk presence / who opened / when"]
  P -->|"PID field names owner"| C
  P -->|"PID field names owner"| S
  P -->|"holds"| H
  H -->|"points at open objects"| F
  C -.->|"not stored"| X1
  F -.->|"not stored"| X2
```

**Abstract invariant.** A kernel-record listing proves that *a record with those field values existed in RAM*. Every claim beyond the printed fields (bytes moved, content, intent, disk presence, a person) needs a different artifact.

---

### Worked -> Faded Practice + Misconception Repair

#### Worked example: attribute the connection (≈ 35 min)

**Step 1: fix the OS before choosing a plugin (≈ 5 min).** Run `imageinfo`. The write-up output reports DTB 0x2fe000 and KDBG 0x80545ae0 alongside the XP profile suggestion. Those are the same values quoted in the profile line above. With Volatility 3, `windows.info` also works here. Its reported kernel base is 0x804d7000 with Is64Bit False and IsPAE True. [medium](https://medium.com/@zemelusa/first-steps-to-volatile-memory-analysis-dcbd4d2d56a1)[github](https://0xskar.github.io/posts/TryHackMe-Volatility)

- **Decision:** XP means the XP-era scan plugins (`connscan`, `sockets`).
- **Rejected:** `netscan`, which is unsupported on this OS (see the provenance note).
- **Rejected:** searching raw bytes for the IP address. That shows the address is present somewhere but gives no owner. An IP is also not a hostname: the entry holds the address, not the name DNS resolved. Naming the server needs a DNS or log artifact.
- **Stop and re-triage if:** the tool prints an unsupported-OS or symbol-download error and ten minutes have passed. Switch plugin family. Do not fight symbols.

**Step 2: scan for connection records (≈ 5 min).** The `connscan` output is above: two rows, one owner PID.

**Step 3: list-walk versus scan (≈ 5 min).** One public analysis runs `connections` and `connscan` together because `connscan` also surfaces artifacts of earlier connections. The notes file on this image reports that `connections` shows only a single entry, local port 1038 and PID 1484. I have not seen that command's verbatim output. Re-run it. [blogspot](https://sempersecurus.blogspot.it/2012/08/cridex-analysis-using-volatility.html)[github](https://github.com/RossCampbellDev/Volatility/blob/main/cridexvmem.md)

- **Inference:** the 1037 entry is a leftover record.
- **Why only "inferred":** the `connscan` columns include no state field, so the output never says "closed".

**Step 4: attach process and time (≈ 10 min).**

- The owner is explorer.exe, started 02:42:36 UTC (`pslist` row above).
- Check `psscan` as well. One analysis reports no discrepancy between `pslist` and `psscan`, and notes that parent 1464 appears in neither. Agreement lowers, but does not remove, the chance that PID 1484 is a reused number. [blogspot](https://sempersecurus.blogspot.it/2012/08/cridex-analysis-using-volatility.html)
- `connscan` prints **no time column**. The only time fields available are the owner's start time and the `sockets` Create Time. One analysis reads the port-1038 socket as created roughly two minutes after the process started. That is secondhand, so re-read the column yourself. [sempersecurus](http://www.sempersecurus.org/2012/08/cridex-analysis-using-volatility.html)
- **[Inference]** The `sockets` row shows local address 0.0.0.0 while `connscan` shows 172.16.112.128. That fits the two records capturing different moments: the socket as first bound, the connection once joined to a remote peer. It would explain why a socket time is not a connection time.
- **Stop and re-triage if:** the owner PID shows an exit time, or appears only in `psscan`. Treat the entry as possibly stale or PID-reused, downgrade every owner claim to *inferred*, and stop searching for times.

**Step 5: write the ledger.** Every finding is a claim, its supporting artifact, and its falsifier.

| # | Claim (one sentence) | Status | Supporting artifact | Falsifying artifact |
| --- | --- | --- | --- | --- |
| 1 | A process record explorer.exe PID 1484, start 02:42:36 UTC, exists. | observed | `pslist` row 0x821dea70 | `psscan` showing PID 1484 only as a different or exited image |
| 2 | A connection entry 172.16.112.128:1038 → 41.168.5.140:8080 names PID 1484. | observed | `connscan` row 0x02087620 | none for existence; a reused PID would falsify "owner is explorer.exe" |
| 3 | Entry 1037 → 125.19.103.198:8080 is not a live connection. | inferred | in `connscan`, absent from the `connections` list (reported) | a `connections` row for 1037 |
| 4 | These connections began no earlier than 02:42:36 UTC. | inferred | owner start in `pslist` | a socket Create Time earlier than the owner start |
| 5 | Data was sent to 41.168.5.140. | unsupported | none | needs a byte or content artifact; the row has no such field |
| 6 | The user exfiltrated data. | unsupported | none | needs account, intent, and content artifacts |

**Scoped absence entry.** *Not found: any byte-count or payload field, in the columns printed by `connscan` and `sockets` on `cridex.vmem` (Volatility 2.6.x, as quoted).* This means those records have no such field. It does **not** mean zero bytes moved.

**Spiral link.** In ch06.it03, a web or proxy log row carried a bytes-sent field, which counted as size evidence. A memory connection entry has no equivalent. The two artifacts answer different questions.

#### Failed path (killed on purpose)

**Wrong hypothesis:** "A connection entry means data was sent." **Killed by:** the entry's four printed columns (offset, local, remote, PID) contain no counter, and the socket row has none either. A connection record can describe a connection that was set up and never carried a payload. Existence of the record is all it shows.

> [!question] Faded Step 1  
> A teammate writes: "Memory shows the user's browser sent customer data to 125.19.103.198 at 02:43." Using only the ledger above, rewrite this as (i) the strongest supported sentence, and (ii) what the original gets wrong in three places.

> [!check]- Answer & Why  
> **(i)** "A connection entry to 125.19.103.198:8080 names PID 1484 (explorer.exe, started 02:42:36 UTC) as owner; the entry appears stale." **(ii)** First, the owner is explorer.exe, not a "browser". Second, no data or customer content is shown, because the record has no payload field. Third, "02:43" has no source: `connscan` prints no time, and the only bound is "not before 02:42:36". Each correction removes a claim the artifact cannot carry.

#### Handles and file objects (≈ 15 min)

**Handles.** The `Hnds` column gives the size of each process's handle table: 415 entries for explorer.exe, 39 for reader_sl.exe. An analyst on this image used the `handles` command with a type filter (Mutant) for PIDs 1484 and 1640. Use `-t File` for files: [blogspot](https://sempersecurus.blogspot.it/2012/08/cridex-analysis-using-volatility.html)

```text
# Kali rolling | Volatility 2.6.x
$ python2 vol.py -f cridex.vmem --profile=WinXPSP2x86 handles -p 1484 -t File
# Observed output: [Unverified] — I have no verifiable output for this exact run. Record yours and keep it in the ledger.
```

A handle row links a *who* (the process) to a *what* (the object). A handle-table entry carries no timestamp. That limit decides everything below.

**filescan.** `filescan` scans memory for file objects, whether or not any process currently holds them open. The following is a real row from a retired public CTF image (Windows XP SP3 x86), showing a hit for a file named flag.img under an Administrator profile path. [github](https://s1lenc3-chenmo.github.io/2020/03/11/%E9%AB%98%E6%A0%A1%E6%88%98%E5%BD%B9CTF%E9%83%A8%E5%88%86writeup/)

```text
# Kali rolling | Volatility 2.6.x | quoted from a public CTF write-up
$ volatility -f data.vmem --profile=WinXPSP3x86 filescan | grep flag
0x0000000001155f90      1      0 R--rwd \Device\HarddiskVolume1\Documents and Settings\Administrator\flag.img
```

The columns are physical offset, pointer count (`#Ptr`), handle count (`#Hnd`), access and sharing flags, then the path. `#Hnd` is 0, so no process held it open at that moment. The path begins `\Device\HarddiskVolume1`, which is the kernel's device name, not a drive letter. One write-up treats that device as the C: drive. That mapping is system-specific. You confirmed it with MountedDevices earlier in this course. [leetdev](https://leetdev.net/blog/post/btlo-memory-analysis-ransomware-writeups)

> [!question] Faded Step 2  
> Fill in the blanks for the row above. **Claim:** "A file object named ___ existed in kernel memory." **Status:** ___. Then give the status of each of these, with one falsifying or missing artifact each: (a) the file exists on disk now; (b) the user Administrator opened it.

> [!check]- Answer & Why  
> **First claim:** `...\Administrator\flag.img` existed as a file object; status *observed*. **(a) unsupported.** A file object proves an open request named that path during this boot. It says nothing about the file system's state now. You would check the MFT or a directory listing from the disk image. **(b) unsupported.** The row has no handle owner (`#Hnd` is 0), no time, and no account. A service, scanner, or indexer can create the same object. You would need an open handle plus a user-attributed artifact.

#### Misconception repair

**"A netscan entry shows what data moved."** Refuted by the ledger: the entry stores endpoints, PID, and a record's existence. Content and size live in other artifacts: server logs with bytes-sent, packet captures, or proxy logs.

**"A filescan hit means the user opened the file."** Refuted by Faded Step 2: no timestamp, no account, and the handle count was 0. The hit is evidence about a *path name in a kernel record*.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (causal explanation)  
> In one paragraph, explain why a `connscan` row plus a `pslist` row can support the sentence "PID 1484 owned a connection to 41.168.5.140:8080" but cannot support "explorer.exe sent data to 41.168.5.140 at 02:43". Name the missing field for each half.

> [!check]- Answer & Why  
> The first sentence uses fields that are printed: the owner PID in the connection row and the process name in the process row. The second needs a **byte or content field** (absent from the connection record) and a **time field** (absent from `connscan` on XP). The only time on hand is the owner's start, which is a lower bound, not an event time. Joining records by PID gives attribution. It cannot create fields the records lack.

> [!question] Exit Check 2 (transfer to a different retired image)  
> A Honeynet Project write-up on `Bob.vmem` lists `pslist` and `sockets` output. Its `sockets` rows for PID 880 show ports 1185 and 30301, both TCP (6), created Sat Feb 27 20:12:36 2010, while `pslist` shows svchost.exe 880 started Fri Feb 26 03:34:07 2010. Neither time carries a timezone label. (1) State the strongest supported claim about when those sockets were created. (2) Can you say the process "started communicating" at 20:12:36? (3) Can you convert to UTC? [muni](https://dior.ics.muni.cz/~valor/pv204/bob-vmem-analysis.pdf)

> [!check]- Answer & Why  
> **(1)** Two TCP socket records owned by PID 880 carry Create Time 20:12:36 on Feb 27 in the tool's printed clock, about 41 hours after the owner started. **(2) No.** The Create Time belongs to the *socket*, and a socket's creation is not the first byte or the moment of connection. A long-running process can create new sockets any time. **(3) No.** The output has no timezone label, so any conversion is a guess. Timezone handling needs a labelled source, as with the UTC+0000 suffix on the Cridex rows.

---

### Retention Anchors

**Core primitives**

- A connection or socket entry is a kernel record: endpoints, PID, and sometimes a Create Time. It holds no payload.
- A handle links a process to an open kernel object. Handle-table entries carry no timestamp.
- A file object records an opened path: name, flags, counters. It holds no contents and no time.
- Time fields differ per plugin. XP `connscan` has none, and `sockets` has a socket Create Time.

**Causal edges**

- The PID field joins connection, socket, and process records into an attribution chain.
- Walking the live list versus scanning raw memory is the same method as `pslist` versus `psscan`, and a disagreement points to a stale or unlisted record.
- The OS version decides which scan plugin family applies. `netscan` targets Vista and later.

**Boundary conditions**

- Stale entries and reused PIDs lower the status of an owner claim to *inferred*. Re-triage when the owner has exited.
- A socket time is not a connection time and not a data time.
- No byte field means "unknown", never "nothing was sent". Absence is scoped to the columns you read.
- Filescan evidence never shows disk presence, user access, or content.
