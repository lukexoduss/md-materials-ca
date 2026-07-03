## Windows Event Log Analysis — EVTX Format and Key Event IDs

### Underlying Concept: How Windows Event Logging Works

Windows Event Logging is a centralized OS subsystem that records system, security, and application activity as structured, timestamped records. Since Windows Vista, logs are stored in the **EVTX** (Windows XML Event Log) format, a binary format that encodes each event as XML internally, using the Windows Event Log API (`wevtsvc.dll`) and the ETW (Event Tracing for Windows) infrastructure as one of its sources.

Each event record contains:

- **Event ID** — a numeric code identifying the event type, scoped to the log/provider that generated it
- **Provider/Source** — the component that logged the event (e.g., `Microsoft-Windows-Security-Auditing`)
- **Timestamp** — in UTC, using FILETIME (100-nanosecond intervals since 1601-01-01)
- **Record Number** — a sequential, log-specific counter, useful for detecting gaps (deleted/cleared records)
- **Event Data / XML payload** — structured fields specific to that event type (e.g., logon type, process name, IP address)
- **Keywords, Level, Task, Opcode** — metadata for filtering/severity classification

EVTX files use a binary chunk structure: a file header, followed by 64KB chunks, each containing multiple binary XML (BinXML) event records. BinXML is a tokenized, templated encoding of XML designed to reduce redundancy across similar events sharing a schema — this is why parsing EVTX requires a dedicated parser rather than a plain-text reader.

### CTF Application: What This Looks Like as a Challenge

A forensics challenge in this category typically provides:

- One or more `.evtx` files (commonly `Security.evtx`, `System.evtx`, `Application.evtx`, or PowerShell/Sysmon operational logs)
- A prompt asking you to reconstruct an attacker's actions: initial access, lateral movement, persistence, or exfiltration
- Sometimes a partially corrupted or cleared log, requiring recovery of carved records

**Recognition cues:**

- File extension `.evtx`
- Challenge narrative referencing "a Windows host was compromised," "identify how the attacker logged in," or "find the malicious process"
- Provided alongside memory dumps or disk images in a broader DFIR (Digital Forensics and Incident Response) challenge

### Tools and Why They Work

**python-evtx / `evtx_dump`** — parses the BinXML chunk structure directly and outputs XML or JSON. This works at a low level because it implements the documented (and reverse-engineered) EVTX chunk/record layout, including handling of templates that BinXML uses to compress repeated structure.

```
evtx_dump Security.evtx > security.xml
```

- No flags needed for basic use; output is XML by default. The tool walks each chunk's record list sequentially, reconstructing full XML from the template + substitution values stored per record.

**Get-WinEvent / wevtutil (if working in a Windows VM or via Wine)**

```
wevtutil qe Security.evtx /f:text > out.txt
```

- `qe` = query events
- `/f:text` = output format as readable text (alternative: `/f:xml`)

  This uses the native Windows Event Log API, so it correctly resolves message templates and localized strings that raw XML parsing sometimes cannot.

**Chainsaw** — a Rust-based EVTX hunting tool built specifically for DFIR/CTF triage, applying Sigma-like detection rules against event logs.

```
chainsaw hunt Security.evtx --mapping mapping.yml -r rules/
```

- `hunt` = run detection rules against the log
- `--mapping` = field mapping file translating EVTX fields to rule fields
- `-r` = path to detection rule directory

  This works because it pre-indexes events by ID and timestamp, then pattern-matches against known malicious sequences (e.g., failed logon bursts followed by a success).

**Hayabusa** — similar purpose to Chainsaw, Sigma-rule-based, often faster for large log sets; commonly available on security-focused Linux distributions. [Unverified] whether it is pre-installed on BlackArch specifically — verify package availability before relying on it in a live competition.

### Important Event IDs (Security.evtx)

| Event ID | Meaning | CTF Relevance |
| --- | --- | --- |
| 4624 | Successful logon | Confirms attacker gained access; check Logon Type field |
| 4625 | Failed logon | Brute-force indicator when seen in high volume |
| 4634 / 4647 | Logoff | Establishes session duration |
| 4672 | Special privileges assigned to new logon | Indicates admin-level access |
| 4688 | New process created | Core artifact for tracing executed commands; check `CommandLine` field if auditing is enabled |
| 4697 | Service installed | Common persistence mechanism |
| 4720 | User account created | Attacker establishing backdoor account |
| 4732 | Member added to security-enabled local group | Privilege escalation via group membership |
| 4768 / 4769 | Kerberos TGT/service ticket requested | Relevant to Kerberoasting or Golden Ticket detection |
| 4776 | Credential validation attempt | NTLM auth tracing |
| 1102 | Audit log cleared | Strong anti-forensic indicator — attacker covering tracks |

**Logon Type values (within Event 4624/4625) matter for interpretation:**

- Type 2 — Interactive (console)
- Type 3 — Network (e.g., SMB, PsExec-style access)
- Type 10 — RemoteInteractive (RDP)

[Inference] A Type 10 logon followed closely by a 4688 process creation event for an unusual binary is a common pattern representing RDP-based interactive attacker activity — this is a reasoning pattern based on how these event types are typically used, not a confirmed rule enforced by Windows itself.

### Other Logs Worth Checking

- **System.evtx** — service start/stop events, driver loads
- **Microsoft-Windows-PowerShell%4Operational.evtx** — Event ID 4104 logs script block content, critical for recovering obfuscated PowerShell payloads
- **Microsoft-Windows-Sysmon%4Operational.evtx** (if Sysmon was installed) — much richer process, network, and file creation telemetry than default Windows auditing; Event ID 1 (process creation) and 3 (network connection) are especially high-value

### Worked Example Pattern

1. Extract all Event ID 4624/4625 records, sort by timestamp, and look for a cluster of 4625 (failures) immediately preceding a 4624 (success) — brute-force success pattern.
2. Note the source IP or workstation name field in the successful 4624 event.
3. Search 4688 events shortly after that logon timestamp for suspicious process names (`powershell.exe`, `cmd.exe`, `certutil.exe`, `mshta.exe`) or unusual `ParentProcessName` relationships.
4. If Event ID 4104 (PowerShell script block logging) is present, extract the decoded script content — often the flag or a lead to it is embedded directly in a Base64-encoded command line.
5. Check for Event ID 1102 near the end of the timeline — if present, the attacker attempted to clear logs, and a record number gap analysis can help estimate what data may be missing.

**Diagram: EVTX Analysis Workflow (svg_diagram)**

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 400">
<text x="450" y="30" text-anchor="middle" font-size="18" font-weight="bold" fill="#1a1a2e">EVTX Analysis Workflow (svg_diagram)</text>
<rect x="20" y="70" width="160" height="60" rx="6" fill="#e8f0fe" stroke="#4a6fa5" />
<text x="100" y="95" text-anchor="middle" font-size="12" fill="#1a1a2e">Acquire .evtx</text>
<text x="100" y="112" text-anchor="middle" font-size="12" fill="#1a1a2e">file(s)</text>
<rect x="230" y="70" width="160" height="60" rx="6" fill="#e8f0fe" stroke="#4a6fa5" />
<text x="310" y="95" text-anchor="middle" font-size="12" fill="#1a1a2e">Parse with</text>
<text x="310" y="112" text-anchor="middle" font-size="12" fill="#1a1a2e">evtx_dump / wevtutil</text>
<rect x="440" y="70" width="160" height="60" rx="6" fill="#e8f0fe" stroke="#4a6fa5" />
<text x="520" y="95" text-anchor="middle" font-size="12" fill="#1a1a2e">Filter by</text>
<text x="520" y="112" text-anchor="middle" font-size="12" fill="#1a1a2e">Event ID</text>
<rect x="650" y="70" width="160" height="60" rx="6" fill="#e8f0fe" stroke="#4a6fa5" />
<text x="730" y="95" text-anchor="middle" font-size="12" fill="#1a1a2e">Correlate by</text>
<text x="730" y="112" text-anchor="middle" font-size="12" fill="#1a1a2e">timestamp / user</text>
<rect x="230" y="200" width="160" height="60" rx="6" fill="#fdf0e8" stroke="#a5704a" />
<text x="310" y="225" text-anchor="middle" font-size="12" fill="#1a1a2e">Logon events</text>
<text x="310" y="242" text-anchor="middle" font-size="12" fill="#1a1a2e">4624 / 4625</text>
<rect x="440" y="200" width="160" height="60" rx="6" fill="#fdf0e8" stroke="#a5704a" />
<text x="520" y="225" text-anchor="middle" font-size="12" fill="#1a1a2e">Process creation</text>
<text x="520" y="242" text-anchor="middle" font-size="12" fill="#1a1a2e">4688 / Sysmon 1</text>
<rect x="650" y="200" width="160" height="60" rx="6" fill="#fdf0e8" stroke="#a5704a" />
<text x="730" y="225" text-anchor="middle" font-size="12" fill="#1a1a2e">PowerShell</text>
<text x="730" y="242" text-anchor="middle" font-size="12" fill="#1a1a2e">script block 4104</text>
<rect x="350" y="320" width="220" height="60" rx="6" fill="#eafbea" stroke="#4a9a5a" />
<text x="460" y="345" text-anchor="middle" font-size="12" fill="#1a1a2e">Reconstruct attacker</text>
<text x="460" y="362" text-anchor="middle" font-size="12" fill="#1a1a2e">timeline / extract flag</text>
<line x1="180" y1="100" x2="230" y2="100" stroke="#333" marker-end="url(#arrow)" />
<line x1="390" y1="100" x2="440" y2="100" stroke="#333" marker-end="url(#arrow)" />
<line x1="600" y1="100" x2="650" y2="100" stroke="#333" marker-end="url(#arrow)" />
<line x1="520" y1="130" x2="310" y2="200" stroke="#333" marker-end="url(#arrow)" />
<line x1="520" y1="130" x2="520" y2="200" stroke="#333" marker-end="url(#arrow)" />
<line x1="520" y1="130" x2="730" y2="200" stroke="#333" marker-end="url(#arrow)" />
<line x1="310" y1="260" x2="440" y2="320" stroke="#333" marker-end="url(#arrow)" />
<line x1="520" y1="260" x2="480" y2="320" stroke="#333" marker-end="url(#arrow)" />
<line x1="730" y1="260" x2="540" y2="320" stroke="#333" marker-end="url(#arrow)" />
</svg>

### Practical Notes and Caveats

- [Inference] Event ID 4688 command-line auditing (`CommandLine` field population) requires the "Include command line in process creation events" Group Policy setting to be enabled on the source system — if absent in a challenge log, this is likely why command-line data is missing, though the exact configuration state of a given challenge VM cannot be confirmed without documentation from the challenge author.
- Record number gaps (non-sequential `EventRecordID` values) can indicate manual log tampering, but gaps can also occur under normal log rotation/wrapping — do not treat gaps alone as conclusive evidence without corroborating context.
- Timestamps in EVTX are stored in UTC; if a challenge scenario references "local time," a timezone offset conversion step is likely required and should not be assumed without explicit challenge instructions.

**Related Topics**

- Sysmon configuration and event schema (Event IDs 1–29)
- Shimcache and Amcache artifact analysis for execution evidence
- Windows Registry forensics (UserAssist, RunMRU, ShellBags)
- Volume Shadow Copy and Prefetch analysis for execution timeline reconstruction
- Timeline correlation across multiple artifact sources (log2timeline/plaso)