## Memory Forensics — Credential Dumping from Memory Images

### Underlying Concept

Windows caches credential material in memory for active sessions so users don't have to re-authenticate for every service that needs their identity (SSO, network shares, RDP, domain authentication). This material is held by the **Local Security Authority Subsystem Service** (`lsass.exe`), which manages authentication packages — MSV1_0 (NTLM), Kerberos, WDigest, CredSSP, and others — each maintaining its own in-memory credential cache in a package-specific data structure.

A live memory dump captures `lsass.exe`'s process memory at the moment of acquisition, including these cached structures. Depending on which authentication packages are active and what protections are configured, this can include NTLM hashes, Kerberos tickets (TGTs/service tickets), and in older/misconfigured systems, cleartext passwords (via the legacy WDigest provider). This is distinct from the on-disk `SAM` hive, which stores only the local account NTLM hashes at rest — LSASS memory can expose domain credentials and session material that never touches the SAM hive at all.

The extraction task is: locate `lsass.exe`'s memory region within the dump, identify the authentication package data structures, and either parse them directly or reconstruct enough of the process's memory space to run tooling designed for live LSASS memory (such as Mimikatz) against the offline dump.

### What the Challenge Looks Like

- A memory image where the prompt asks to recover a domain user's password, NTLM hash, or Kerberos ticket
- A standalone LSASS memory dump file (often named `lsass.dmp`, produced by tools like `procdump` or Task Manager's "Create dump file") rather than a full system memory image
- Prompt phrasing referencing "credential theft," "lateral movement," "domain admin," or "Mimikatz"

### How to Recognize It

- File is specifically an LSASS process dump (smaller than a full system image, often tens to hundreds of MB) — `file` may show it as a Windows minidump (`MDMP` magic bytes) if produced via `procdump` or similar
- Alternatively, a full system memory image where LSASS credential material is the stated objective
- Challenge narrative involves privilege escalation or lateral movement following initial compromise

### Tool and Technique

**For full system memory images — Volatility 3:**

```bash
vol.py -f memory.dmp windows.hashdump
```

- Recovers local SAM-based NTLM hashes, as covered in the registry hive extraction topic. This does not extract LSASS-cached domain credentials or Kerberos material.

```bash
vol.py -f memory.dmp windows.pslist | grep lsass
```

- Confirms `lsass.exe`'s PID within the image, needed for targeted memory extraction.

```bash
vol.py -f memory.dmp windows.memmap --pid <lsass_PID> --dump
```

- `--pid <lsass_PID>` — restricts extraction to LSASS's address space
- `--dump` — writes LSASS's mapped pages to a file that approximates (but is not identical in format to) a live process dump, suitable as input to offline credential-parsing tools

**For direct LSASS minidumps or Volatility-extracted memory — Mimikatz (offline mode) or pypykatz:**

```bash
pypykatz lsa minidump lsass.dmp
```

- `lsa` — selects the LSA (Local Security Authority) credential-parsing subcommand
- `minidump` — specifies the input is a Windows minidump-format file
- `lsass.dmp` — the target file
- `pypykatz` is a pure-Python reimplementation of Mimikatz's LSA-parsing logic, useful on Linux/Arch where running actual Windows-native Mimikatz against a live process isn't applicable — this is explicitly an **offline, dump-file mode**, not live memory injection.

On Windows with actual Mimikatz (if the environment allows it):

```
sekurlsa::minidump lsass.dmp
sekurlsa::logonpasswords
```

- `sekurlsa::minidump` — loads a minidump file as Mimikatz's target instead of a live process
- `sekurlsa::logonpasswords` — walks LSASS's internal logon session list and, for each session, queries each loaded authentication package (`msv1_0`, `kerberos`, `wdigest`, `tspkg`, `livessp`) for cached credential material associated with that session

### Why It Works at a Low Level

Each authentication package registered with LSASS maintains its own linked list of logon session credential structures. For MSV1_0 (NTLM), this includes the NT hash associated with each active logon session, stored because NTLM authentication requires the hash (not the plaintext) for challenge-response computation — the hash itself is effectively a "password equivalent" for authentication purposes, which is why its recovery from memory is significant.

For WDigest (a legacy protocol supporting HTTP Digest authentication), the specification requires the **plaintext** password to be available for its own challenge-response computation, so on systems where this provider is active, LSASS retains a reversibly-encrypted (not hashed) copy of the plaintext in memory. [Inference] Since Windows 8.1/Server 2012 R2, this provider is disabled by default via the `UseLogonCredential` registry value, though systems can be misconfigured to re-enable it, and whether it is active in any given challenge memory image cannot be assumed without checking that image's registry state directly.

Mimikatz's/pypykatz's core technique is: locate LSASS's in-memory encryption key material (used by LSASS to protect these structures via `LsaProtectMemory`/`CryptProtectMemory`-style calls), then walk the known (version-dependent) offsets of each authentication package's internal linked-list structures, decrypting each entry as it's found. This is why these tools maintain per-Windows-build offset tables — the internal LSASS structure layout changes between major OS builds, and a tool version mismatched to the target OS build can fail to parse correctly or return incomplete/incorrect results. [Unverified] I cannot confirm the exact current internal structure offsets used by any specific pypykatz/Mimikatz release without inspecting that tool's source directly; this is version- and build-dependent information I do not have verified access to for the current tool state.

### Worked Example Pattern

1. Identify LSASS's PID in a full memory image:
```bash
vol.py -f mem.dmp windows.pslist | grep -i lsass
```

2. Extract LSASS's memory region:
```bash
vol.py -f mem.dmp windows.memmap --pid 624 --dump
```
- Produces a `.dmp`-style output file for PID 624 (example PID) in the working directory.

3. Parse the extracted memory for credential material:
```bash
pypykatz lsa minidump pid.624.dmp
```
- Output, if successful, lists logon sessions with associated username, domain, NT hash, and — if WDigest was active and unprotected at capture time — a decrypted password field. [Inference] Whether any given field is populated depends entirely on which authentication packages were active and what credential material existed in that session at the time of capture; this cannot be assumed present in every scenario.

4. If Kerberos tickets are recovered, they can be extracted in `.kirbi` format for pass-the-ticket analysis or offline cracking (see Password Cracking topics) — [Unverified] the specific extraction subcommand syntax depends on the tool version in use, and I do not have a verified current reference for it to cite here without risk of providing an inaccurate command.

5. Cross-reference the recovered username/domain against process ownership (`windows.pslist` process `Owner` fields) and network connections (`windows.netscan`) to build an attack narrative: which account was compromised, what it accessed, and where it connected.

**Key Points**
- LSASS memory can expose credential material (hashes, tickets, sometimes plaintext) that never appears in the on-disk SAM hive, making it a distinct and often higher-value target than registry-based hash dumping.
- `pypykatz` provides an offline, Linux-native path for parsing LSASS dumps without requiring a live Windows environment.
- Recovery of any specific credential type (plaintext, NTLM hash, Kerberos ticket) depends on which authentication packages were active and what sessions existed at capture time — this is scenario-dependent and not something that can be assumed to always succeed. [Inference]

Diagram of the LSASS credential extraction path:

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 380">
\<style\>text { font-family: Arial, sans-serif; }\</style\>
<text x="400" y="28" text-anchor="middle" font-size="18" font-weight="bold" fill="#222">LSASS Credential Structures (svg_diagram)</text>

<rect x="300" y="55" width="200" height="55" rx="6" fill="#eaf3ff" stroke="#4a90d9" stroke-width="2" />
<text x="400" y="78" text-anchor="middle" font-size="13" font-weight="bold" fill="#1a4d80">lsass.exe process</text>
<text x="400" y="96" text-anchor="middle" font-size="11" fill="#333">logon session list</text>

<rect x="60" y="160" width="200" height="70" rx="6" fill="#eafff0" stroke="#3aa35a" stroke-width="2" />
<text x="160" y="185" text-anchor="middle" font-size="12" font-weight="bold" fill="#1a6634">MSV1_0 (NTLM)</text>
<text x="160" y="205" text-anchor="middle" font-size="11" fill="#333">NT hash per session</text>
<text x="160" y="220" text-anchor="middle" font-size="11" fill="#333">always present if logged on</text>

<rect x="300" y="160" width="200" height="70" rx="6" fill="#fff5e6" stroke="#d98c1a" stroke-width="2" />
<text x="400" y="185" text-anchor="middle" font-size="12" font-weight="bold" fill="#8a5a00">Kerberos</text>
<text x="400" y="205" text-anchor="middle" font-size="11" fill="#333">TGT / service tickets</text>
<text x="400" y="220" text-anchor="middle" font-size="11" fill="#333">domain sessions only</text>

<rect x="540" y="160" width="200" height="70" rx="6" fill="#ffeaea" stroke="#c0392b" stroke-width="2" />
<text x="640" y="185" text-anchor="middle" font-size="12" font-weight="bold" fill="#8a1a1a">WDigest</text>
<text x="640" y="205" text-anchor="middle" font-size="11" fill="#333">reversibly-encrypted</text>
<text x="640" y="220" text-anchor="middle" font-size="11" fill="#333">plaintext (legacy/if enabled)</text>

<line x1="400" y1="110" x2="160" y2="160" stroke="#555" stroke-width="2" marker-end="url(#arrow3)" />
<line x1="400" y1="110" x2="400" y2="160" stroke="#555" stroke-width="2" marker-end="url(#arrow3)" />
<line x1="400" y1="110" x2="640" y2="160" stroke="#555" stroke-width="2" marker-end="url(#arrow3)" />

<rect x="200" y="280" width="400" height="70" rx="6" fill="#f0f0f0" stroke="#888" stroke-width="2" />
<text x="400" y="305" text-anchor="middle" font-size="13" font-weight="bold" fill="#333">pypykatz / Mimikatz (offline minidump mode)</text>
<text x="400" y="325" text-anchor="middle" font-size="11" fill="#333">locate LSASS key material → walk build-specific offsets → decrypt</text>

<line x1="160" y1="230" x2="300" y2="280" stroke="#3aa35a" stroke-width="1.5" stroke-dasharray="4,3" />
<line x1="400" y1="230" x2="400" y2="280" stroke="#d98c1a" stroke-width="1.5" stroke-dasharray="4,3" />
<line x1="640" y1="230" x2="500" y2="280" stroke="#c0392b" stroke-width="1.5" stroke-dasharray="4,3" />
</svg>

Extraction workflow:

```mermaid
flowchart TD
    A[Acquire memory image or LSASS dump] --> B{Full system image or standalone LSASS dump?}
    B -->|Full image| C[windows.pslist: find lsass.exe PID]
    C --> D[windows.memmap --pid --dump: extract LSASS region]
    B -->|Standalone dump| E[Use file directly]
    D --> F[pypykatz lsa minidump]
    E --> F
    F --> G{Credentials recovered?}
    G -->|NTLM hash| H[Pass to Password Cracking pipeline]
    G -->|Kerberos ticket| I[Offline ticket cracking / pass-the-ticket analysis]
    G -->|None found| J[Check auth package availability, session state]
```

**Related Topics**
- Memory Forensics — Registry hive extraction from memory (prior topic)
- Memory Forensics — Network connection extraction from memory
- Password Cracking — Cracking NTLM hashes with hashcat/John the Ripper
- Password Cracking — Kerberoasting and offline Kerberos ticket cracking
- Memory Forensics — Process injection detection (`malfind`, `hollowfind`)
- Investigation — Building attacker timelines from cross-referenced forensic artifacts

I cannot verify the exact current internal LSASS structure offsets, pypykatz/Mimikatz version-specific parsing logic, or Kerberos ticket export subcommand syntax without direct inspection of that tool's source code at the time of use; these points are labeled [Unverified] or [Inference] above rather than stated as confirmed fact.