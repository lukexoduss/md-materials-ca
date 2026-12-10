## Timed drill: export, carve, verify

### Advance Organizer

**Goal.** On an unseen capture, in 15 minutes or less:

1. Say which protocol carried a file.
2. Get the file out with commands you type from memory.
3. Prove the file is intact before you submit anything.

**Three terms, defined once:**

- An **object** is a whole file or message that the tool stitches back together from many packets.
- **Carving** means cutting the bytes of one TCP stream out yourself, because the exporter did not.
- An **oracle** is a known-good value to compare against. It can be a published hash, a magic-byte signature, or a flag format.

**Refreshers.**

- *ch04.it02:* you can follow a stream, cut its bytes out, and check the magic bytes.
- *ch04.it03:* FTP uses a control channel (USER, PASS, RETR commands) and a separate data channel (the PASV port) that carries the file bytes.

**Spiral links.**

- *ch04.it01:* HTTP object export is the first stop, not the only stop.
- *ch03.it04:* find the stream, follow it, decode it. Carving reuses that loop.

**Applies when** triage points at a cleartext protocol moving bytes. **Does not apply when** the bulk of the bytes sit in a flow you cannot read (see Boundary Conditions).

**Lab pin and artifacts**

| Item | Value |
| --- | --- |
| Base image | Kali rolling, or Debian 12 |
| Packages | `tshark` (Wireshark 4.x; ≥ 4.0.0 is needed for FTP-data export), `python3` (stdlib only), `file`, `coreutils` (`sha256sum`), `unzip` |
| Artifact set | Unit 42 "Wireshark Tutorial: Exporting Objects From a Pcap" by Brad Duncan (published 2024-03-01, first published 2019). Five pcaps in `Wireshark-tutorial-extracting-objects-5-pcaps.zip` at `github.com/PaloAltoNetworks/Unit42-Wireshark-tutorials`, ZIP password `infected` |
| Tool version context | Unit 42 asks for Wireshark 3.6.2 or later and shows version 4.2.2 |
| Pcap pin | I did not fetch the pcaps, so I cannot give you their hashes. Run `sha256sum` on first download and keep that value as your pin. |
| Handling | These pcaps carry live Windows malware. Analyse on Linux, never execute anything, and save carved files as `.bin`. [paloaltonetworks](https://unit42.paloaltonetworks.com/?p=98978) |

**Honesty about outputs.** I could not run a lab while writing this. Output marked **Published** is from Unit 42, who ran Wireshark 4.2.2 on Xubuntu. Output marked **[Unverified]** is what the command should print. Your real pass test is always the hash or format check, not my prediction.

**Clock for the drill (15 min)**

| Minute | Do | Gate |
| --- | --- | --- |
| 0–2 | Pin, triage, write the one-sentence verdict | Verdict names a protocol |
| 2–5 | Control channel or object list | **Stop and re-triage** if no HTTP or FTP objects are found by minute 5. Go back to the protocol hierarchy and look for an encrypted or tunnelled flow. |
| 5–10 | Export, then reconcile the count | Exporter count equals what the traffic promised |
| 10–13 | Verify against the pass condition you wrote | All checks pass |
| 13–15 | Write the verdict and evidence | Hash recorded |

A first pass through the worked example below will take a novice 25–30 minutes. The 15-minute target is for the drill itself.

---

> [!question] Entry Prediction  
> You run an HTTP object export on a capture and the output folder is empty. A teammate says, "No files in this capture." Name two separate ways that conclusion can be wrong.

> [!check]- Answer & Why
>
> 1. **Wrong protocol.** The HTTP exporter only rebuilds files that travelled over HTTP. A file sent over FTP or SMB is invisible to it.
> 2. **Exporter coverage is incomplete even for the right protocol.** In the capture below, Wireshark's FTP-data export listed the HTML files but not five executables that the same session had retrieved.
>
> An empty export is evidence about the exporter, not about the capture.

---

### Conceptual Why + Worked Example

**Why the steps work.** A pcap stores packets, not files. An exporter is a program that knows how one protocol frames a file, so it only helps where the protocol is recognised and the transfer looks the way it expects. Carving works for any cleartext transfer because the bytes of a file are the payload of one TCP stream. If you can pick the stream, you can rebuild the file. Verification matters because both paths can silently give you a truncated or wrong object.

**Artifact:** `Wireshark-tutorial-extracting-objects-from-a-pcap-5-of-5.pcap`. Published description: a Windows host retrieves executables from an FTP server and sends stolen data back to the same server.

#### Step 0: Pin (read-only evidence)

```bash
# Kali rolling / Debian 12; unzip, coreutils
unzip -P infected Wireshark-tutorial-extracting-objects-5-pcaps.zip
P=Wireshark-tutorial-extracting-objects-from-a-pcap-5-of-5.pcap
sha256sum "$P" | tee pcap5.sha256
chmod a-w Wireshark-tutorial-extracting-objects-from-a-pcap-*.pcap
```

Output: none captured. The digest is yours to save. If `unzip` rejects the archive's compression method, try `7z x -pinfected` from `p7zip-full` **[Unverified which the archive needs]**.

#### Step 1: Triage and write the verdict (minutes 0–2)

```bash
capinfos "$P"
tshark -r "$P" -q -z io,phs
tshark -r "$P" -q -z conv,tcp
```

**[Unverified]:** FTP should appear in the protocol hierarchy. The conversation table should show a long-lived control connection plus several shorter data connections.

**Verdict written down:** "FTP session. Files move on data connections opened by commands on the control channel. Look at the FTP commands, then the data streams."

---

#### Step 2: Read the control channel (minutes 2–5)

```bash
tshark -r "$P" -Y 'ftp.request.command or (ftp-data and tcp.seq eq 1)'
```

**Published** (Unit 42 used this filter):

- USER and PASS lines appear.
- RETR requests follow for `q.exe`, `w.exe`, `e.exe`, `r.exe` and `t.exe`.
- STOR requests then send HTML log files back roughly every 18 seconds.

**Decision.**

- `ftp.request.command` puts the commands on screen.
- `tcp.seq eq 1` is the relative sequence number of a stream's first data byte, so it keeps one row per data connection.
- **Rejected:** scrolling the whole capture, which is slow.
- **Rejected:** `ftp` alone, which shows replies you do not need yet.

**Expectation recorded:** 5 executables retrieved, plus HTML uploads.

#### Step 3: The naive path, and why it fails (minutes 5–8)

```bash
mkdir -p out_http out_ftp
tshark -r "$P" -q --export-objects http,out_http
tshark -r "$P" -q --export-objects ftp-data,out_ftp
ls -l out_http out_ftp
```

Run `tshark --export-objects help` first and use the exact protocol name it prints.

**Published (GUI equivalent):** the FTP-data object list holds the HTML files but **none of the five `.exe` files**. Unit 42 does not say why. **[Unverified]:** tshark should list the same.

**Reconcile.** Step 2 promised 5 executables. The exporter delivered 0. That gap is the signal to carve.

**Wrong hypothesis killed.** "No HTTP objects means no files" is false here, because the files moved over FTP. "The exporter gave me files, so I have all the files" is also false.

---

#### Step 4: Find the data streams (minutes 8–9)

```bash
tshark -r "$P" -Y 'ftp-data.command contains ".exe" and tcp.seq eq 1' \
  -T fields -E separator='|' -e tcp.stream -e ftp-data.command
```

**Published:** one data stream per `.exe`. The Info column of the first result reads `(SIZE q.exe)`, so the command text is **not always RETR**. Match the filename, not the verb. **[Unverified]:** 5 rows. Stream numbers are not published.

#### Step 5a: Write the pass condition BEFORE running anything (minute 9)

```text
ACCEPT each file only if ALL hold:
 1. first two bytes are 4d 5a ("MZ", the Windows executable signature)
 2. `file` output begins "PE32 executable"
 3. sha256 equals the published value for that filename
 4. 5 files carved = 5 RETR commands seen
Otherwise: not accepted; re-triage.
```

In a real CTF, check 3 usually has no published value. Replace it with a format parse or the flag-format check, and keep the rest.

#### Step 5b: Carve and verify with a script (minutes 9–13)

```python
#!/usr/bin/env python3
# carve_ftp_exe.py - Debian 12 / Kali rolling; python3 stdlib + tshark (Wireshark >= 4.0.0)
import hashlib, os, re, subprocess, sys

pcap = sys.argv[1]
OUT = "out_carve"
os.makedirs(OUT, exist_ok=True)

# Published SHA-256 values (Unit 42, Table 3). The oracle for THIS lab only.
EXPECTED = {
    "q.exe": "ca34b0926cdc3242bbfad1c4a0b42cc2750d90db9a272d92cfb6cb7034d2a3bd",
    "w.exe": "08eb941447078ef2c6ad8d91bb2f52256c09657ecd3d5344023edccf7291e9fc",
    "e.exe": "32e1b3732cd779af1bf7730d0ec8a7a87a084319f6a0870dc7362a15ddbd3199",
    "r.exe": "4ebd58007ee933a0a8348aee2922904a7110b7fb6a316b1c7fb2c6677e613884",
    "t.exe": "10ce4b79180a2ddd924fdc95951d968191af2ee3b7dfc96dd6a5714dbeae613a",
}

def tshark(*args):
    return subprocess.run(["tshark", "-r", pcap, *args],
                          check=True, capture_output=True, text=True).stdout

# 1. Which TCP streams are FTP data connections for .exe files?
streams = {}
for row in tshark("-Y", 'ftp-data.command contains ".exe" and tcp.seq eq 1',
                  "-T", "fields", "-E", "separator=|",
                  "-e", "tcp.stream", "-e", "ftp-data.command").splitlines():
    idx, _, cmd = row.partition("|")
    m = re.search(r"[A-Za-z0-9_.-]+\.exe", cmd)   # filename only: no slashes, no path tricks
    if idx and m:
        streams[idx] = m.group(0)

# 2. Raw hex of one stream -> bytes
def carve(stream):
    out = tshark("-q", "-z", f"follow,tcp,raw,{stream}")
    side = {0: bytearray(), 1: bytearray()}
    for line in out.splitlines():
        text = line.strip()
        if text and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", text):   # skip header lines
            side[1 if line.startswith("\t") else 0] += bytes.fromhex(text)
    return bytes(max(side.values(), key=len))   # a download flows one way: keep the bigger side

# 3. Carve, save as .bin, test the pass condition
bad = 0
print(f"{'name':8} {'bytes':>9} {'MZ':3} sha256")
for idx, name in sorted(streams.items(), key=lambda kv: int(kv[0])):
    data = carve(idx)
    ok_magic = data[:2] == b"MZ"
    ok_hash = EXPECTED.get(name) == hashlib.sha256(data).hexdigest()
    with open(os.path.join(OUT, name + ".bin"), "wb") as f:
        f.write(data)
    print(f"{name:8} {len(data):>9} {'yes' if ok_magic else 'NO':3} {'MATCH' if ok_hash else 'MISMATCH'}")
    bad += not (ok_magic and ok_hash)
sys.exit(1 if bad or len(streams) != 5 else 0)
```

```bash
python3 carve_ftp_exe.py "$P''; echo ''exit=$?"
file out_carve/*.bin
```

**[Unverified]:** five rows with `MZ yes` and `MATCH`, then `exit=0`. Byte counts are not published, so I give none.

**Published `file` result for `q.exe`:** `PE32 executable (GUI) Intel 80386, for MS Windows`. Newer `file` releases may word this differently **[Inference]**, so test for the prefix "PE32 executable".

**Alternatives rejected.**

- GUI Follow Stream, then Save As (Unit 42's method). It works, but it is not repeatable under a clock.
- Trusting the exporter list. It missed the executables.
- Hashing only. A hash with no published value tells you nothing.

#### Representational view: the decision

```mermaid
flowchart TD
  A["Pin: sha256sum pcap, read-only"] --> B["Triage: protocol hierarchy + conversations"]
  B --> C{"Which readable protocol carries bytes?"}
  C -->|"HTTP"| D["export-objects http"]
  C -->|"SMB or mail"| E["export-objects smb or imf"]
  C -->|"FTP"| F["export-objects ftp-data, then reconcile with control channel"]
  C -->|"Nothing readable by minute 5"| G["STOP: back to protocol hierarchy"]
  D --> H["Verify: magic, file, size, hash vs pass condition written first"]
  E --> H
  F --> I{"Every file the commands promised exported?"}
  I -->|"Yes"| H
  I -->|"No"| J["Carve: follow,tcp,raw,N then bytes.fromhex"]
  J --> H
```

**The abstract rule:** export, reconcile the count against the traffic, carve what is missing, and accept nothing that has not passed a condition you wrote before looking.

---

### Faded Example

**Artifact:** pcap 1 of 5. **Published:** filtering on `http.request` shows two GET requests to smart-fax[.]com, one ending in .doc and one in .exe. Triage says HTTP, so the exporter is the right first tool. Fill in the blanks. [paloaltonetworks](https://unit42.paloaltonetworks.com/?p=98978)

```bash
P1=Wireshark-tutorial-extracting-objects-from-a-pcap-1-of-5.pcap
mkdir -p out_http1
tshark -r "$P1" -q ______ http,out_http1       # (a)
ls out_http1                                   # (b) why before typing any filename?
head -c 8 out_http1/* | xxd                    # (c) what do you expect for each file?
file out_http1/*
sha256sum ______                               # (d)
```

Also: **(e)** The HTTP object list has a Content-Type column. Do you trust it for the `.exe`?

> [!question] Fill in (a)–(e) and state your pass condition in one line.

> [!check]- Answer & Why
>
> - **(a)** `--export-objects`.
> - **(b)** `ls` first. One filename is `Invoice&MSO-Request.doc`, and `&` is a shell operator, so it must be quoted. Copy what `ls` prints. Do not retype it from memory.
> - **(c)** Expect `4d5a` (MZ) for the `.exe`. Expect `d0cf 11e0 a1b1 1ae1` for the `.doc`. That is the signature of the old OLE2 Office container, which `file` reports as "Composite Document File V2".
> - **(d)** `sha256sum out_http1/*`. Hash everything, because the exporter may write other objects too.
> - **(e)** No. The column shows what the server *claimed*. Unit 42 notes that malware hosts sometimes label executables as something else. Magic bytes decide.
>
> **Published results:**
>
| Object | `file` output | SHA-256 |
| --- | --- | --- |
| `Invoice&MSO-Request.doc` | Composite Document File V2 Document, Microsoft Office Word | `f808229aa516ba134889f81cd699b8d246d46d796b55e13bee87435889a054fb` |
| `knr.exe` | PE32 executable (GUI) Intel 80386, for MS Windows | `749e161661290e8a2d190b1a66469744127bc25bf46e5d0c6f2e835f4b92db18` |
>
> **Pass condition:** "Two objects: one OLE2 magic, one MZ; both hashes match the table."

---

### Boundary Conditions & Failure Modes

| Failure | Symptom | Response |
| --- | --- | --- |
| Exporter incomplete | Control channel promised N files and the exporter gave fewer | Carve the missing streams (Step 4–5) |
| Wrong protocol exporter | Empty folder | Re-triage. Try `smb`, `imf`, or `ftp-data`. |
| Loss in the capture | SMB list shows less than 100% for a file. Unit 42's rule is that anything under 100% is a corrupt or incomplete copy. | Reject the copy. Check `tcp.analysis` retransmission and out-of-order flags. |
| Truncated capture | Captured length is shorter than original length (snaplen) | The file cannot be complete. Say so; do not submit. |
| Label lies | Content-Type disagrees with magic bytes | Trust the bytes |
| Carved file parses as `data` | `file` says `data`, no MZ | Wrong direction or wrong stream. Check the other side and the stream number. |
| No readable transfer | Protocol hierarchy shows the volume in an encrypted (TLS) or tunnelled flow | **Stop.** This procedure does not apply. Return to triage; later chapters cover it. |

**Safety.** These are live samples. Never execute them, and keep the `.bin` suffix.

---

### Exit Check (Unassisted Problem & Transfer)

Close this page. Timebox: **10 minutes** for both parts.

> [!question] **Problem A (unassisted, re-triage).** Artifact: pcap 3 of 5, a June 2019 Trickbot infection on the cliffstone[.]net network. At minute 5, `--export-objects http` has produced an empty folder. From memory, write (1) the re-triage command, (2) the export command, (3) the completeness check, and (4) the verify commands. State your pass condition before you run anything.

> [!check]- Answer & Why
>
> 1. **Re-triage:** `tshark -r "$P3" -q -z io,phs` (and `-z conv,tcp`). The empty export means "wrong protocol", not "no files". You are looking for SMB.
> 2. **Export:** `mkdir out_smb; tshark -r "$P3" -q --export-objects smb,out_smb`
> 3. **Completeness:** in the object list the Content Type column must read `[100.0%]`. Under 100% means a corrupt or incomplete copy (Unit 42's rule).
> 4. **Verify:** `file out_smb/*` and `sha256sum out_smb/*`.
>
> **Pass condition:** two PE32 executables, both complete, with these hashes:
>
> - `59896ae5f3edcb999243c7bfdc0b17eb7fe28f3a66259d797386ea470c010040` (~712 kB)
> - `cf99990bee6c378cbf56239b3cc88276eec348d82740f84e9d5c343751f82560` (~115 kB)
>
> **Published context:** the two objects came from host `\\10.6.26[.]6\C$` (the domain controller), at packets 7058 and 7936, under `\WINDOWS\`. The SMB list has other entries, so hash everything and look for the two matches rather than expecting only two files.
>
> **Why:** the minute-5 gate caught a wrong-protocol guess. The completeness check and the hashes catch a bad copy.

> [!question] **Problem B (novel case, no hash published).** Artifact: pcap 4 of 5, which holds about five seconds of spambot traffic over unencrypted SMTP. Unit 42 says filtering on `smtp.data.fragment` reveals 50 subject lines. Export the messages and write a pass condition that does not depend on a known hash.

> [!check]- Answer & Why
>
> 
>
```bash
P4=Wireshark-tutorial-extracting-objects-from-a-pcap-4-of-5.pcap
tshark -r "$P4" -Y smtp.data.fragment | wc -l          # expect 50 (published) [Unverified wc]
mkdir out_imf; tshark -r "$P4" -q --export-objects imf,out_imf
ls out_imf | wc -l                                      # reconcile with the line above
python3 - <<'EOF'
import email, glob
n = 0
for p in sorted(glob.glob("out_imf/*")):
    with open(p, "rb") as f:
        m = email.message_from_binary_file(f)
    assert m["Subject"] is not None and m["From"] is not None, p
    n += 1
print(n, "messages parsed")
EOF
```
>
> **Pass condition (written first):** the exported count equals the filter count (50, per Unit 42); every file parses as an email; each has `From` and `Subject` headers. Where no hash exists, the oracle becomes **format parse plus a count that reconciles**. IMF is Internet Message Format, saved as `.eml`. Never open the messages in a mail client on a live machine.

---

### Retention Anchors

**Decision triggers**

- Empty export means the exporter failed, not that the capture has no files. Re-triage.
- Count what the control channel or the filter promised, then count what the exporter delivered. A gap means carve.
- Minute 5 with no HTTP or FTP objects means back to the protocol hierarchy.

**Invariants**

- The pcap is read-only evidence. Pin it first.
- The pass condition is written before the extraction runs.
- Magic bytes beat labels. A hash only helps when you have something to compare it to.
- The script is the deliverable, so the next capture is a one-line rerun.

**Error traps**

- Matching `RETR` when the data stream's command text read `SIZE q.exe`.
- Typing a filename with `&` unquoted.
- Treating `[100.0%]` below 100 as "close enough".
- Executing a carved sample. Never.

**Written verdict template:** "This is *(protocol)*. The file is in *(stream N / object list)*. It passed *(checks)*, sha256 *(…)*."
