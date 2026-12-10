## Memory Forensics — Network Connection Extraction

### Underlying Concept

When a process opens a network socket, the operating system kernel maintains data structures tracking that connection's state: local/remote IP addresses, ports, protocol, and socket status (ESTABLISHED, LISTENING, CLOSE_WAIT, etc.). On Linux, these live in structures like `struct socket`, `struct sock`, and are indexed in kernel hash tables (`tcp_hashinfo` for TCP). On Windows, the kernel maintains `_TCP_ENDPOINT` and `_TCPT_OBJECT` (older systems) or partition-table structures in `tcpip.sys`.

A memory dump (RAM snapshot) captures these kernel structures at the moment of acquisition. Network connections are often short-lived and leave no disk artifact — the process may have exfiltrated data or established a C2 (command and control) channel that was torn down before disk forensics began. This makes memory the only forensic source for many network-based indicators of compromise.

The extraction process is fundamentally a structured search: locate known kernel object signatures in a flat memory image, validate them against internal consistency checks (pointer sanity, checksums, structure size), and reconstruct human-readable connection tuples.

### What the Challenge Looks Like

- A `.vmem`, `.raw`, `.dmp`, `.mem`, or `.lime` file provided as the challenge artifact
- Challenge prompt referencing "what did the malware communicate with," "find the C2 server," "recover the exfiltration IP," or "what port was used"
- Often paired with a `.pcap` for cross-referencing, or standalone when no network capture was taken
- Sometimes the flag is literally an IP:port pair or encoded within connection metadata

### How to Recognize It

- File size typically 512MB–16GB, binary format
- `file` command may show `data` (memory dumps have no fixed magic bytes in general, though LiME format has a header)
- Prompt language mentioning "acquired from a compromised host," "triage image," or "dump"
- If a `.pcap` is absent but the story is network-related, memory is the intended source

### Tool and Technique

**Volatility 3** (successor to Volatility 2, actively maintained) is the standard tool.

```bash
vol.py -f memory.dmp windows.netscan
```

- `-f memory.dmp` — specifies input memory image
- `windows.netscan` — plugin that pool-scans for `_TCP_ENDPOINT`, `_TCP_LISTENER`, `_TCP6_ENDPOINT`, `_UDP_ENDPOINT` structures across all of physical memory, not just active kernel lists. This matters because "pool scanning" finds connections even after the kernel has partially unlinked them, which `netstat`-style walking (via `windows.netstat`, an older approach) would miss.

Equivalent for Linux memory images:

```bash
vol.py -f memory.lime linux.netstat
```

- `linux.netstat` walks the kernel's socket hash tables and cross-references them against the process file descriptor table, so each connection is attributed to a PID/process name.

First, identify the OS profile/symbol table (Volatility 3 auto-detects via `isfinfo` or you supply an ISF/symbol file):

```bash
vol.py -f memory.dmp windows.info
```

- `windows.info` — extracts kernel version, build number, and architecture, needed to select the correct symbol table for accurate structure offsets.

### Why It Works at a Low Level

`windows.netscan` operates on **pool tag scanning**: the Windows kernel pool allocator tags each allocation with a 4-byte identifier (e.g., `TcpE` for TCP endpoint objects). The plugin scans raw physical memory for these tag signatures, then applies the known structure layout (from Microsoft symbol files, `.pdb`) to interpret the surrounding bytes as a `_TCP_ENDPOINT`. This works even on **freed or partially overwritten** pool allocations, because Windows doesn't always zero memory immediately on deallocation — remnants persist until reallocated. This is why pool scanning can recover connections that were already closed, which is forensically valuable for catching short-lived C2 beacons.

Validation checks applied by the plugin include: pointer fields must point within valid kernel address ranges, the embedded `Owner` process pointer must resolve to a plausible `EPROCESS` structure, and port/address fields must fall within valid ranges. [Inference] These heuristics reduce false positives from memory regions that coincidentally match the tag bytes, though the exact validation logic depends on the Volatility plugin implementation and OS version and is not something I can verify beyond the publicly documented plugin behavior.

On Linux, `linux.netstat` instead walks live kernel structures (`tcp_hashinfo`, `udp_hash`) using symbol offsets from a matching System.map/BTF/DWARF symbol package — this is a **structure-walking** approach rather than pool scanning, meaning it generally only recovers connections still referenced by the kernel at dump time, not remnants of closed sockets. [Unverified] Whether a given Linux memory forensics scenario retains closed-socket remnants depends on allocator behavior (SLUB/SLAB) and is not something that can be stated as a general guarantee.

### Worked Example Pattern

1. Confirm OS and get symbol info:
```bash
vol.py -f mem.dmp windows.info
```

2. Enumerate all network artifacts, including terminated ones:
```bash
vol.py -f mem.dmp windows.netscan
```
Output columns typically include: Offset, Proto, LocalAddr, LocalPort, ForeignAddr, ForeignPort, State, PID, Owner, Created.

3. Cross-reference suspicious PID against process list:
```bash
vol.py -f mem.dmp windows.pslist
```
- `windows.pslist` walks the `EPROCESS` doubly linked list (`ActiveProcessLinks`) to enumerate running/recently-terminated processes with PID, PPID, and creation time.

4. If the process was terminated and unlinked from the active list, use:
```bash
vol.py -f mem.dmp windows.psscan
```
- `psscan` uses the same pool-scanning technique as `netscan`, applied to `_EPROCESS` pool tags, to find processes hidden from or removed by the active list — useful if malware performed DKOM (Direct Kernel Object Manipulation) unlinking to hide itself from `pslist`.

5. Extract the identified foreign IP/port as the candidate flag, or use it to pivot into memory strings/dump analysis:
```bash
vol.py -f mem.dmp windows.memmap --pid <PID> --dump
```
- `--pid <PID>` — restricts the memory map to the target process's address space
- `--dump` — writes the process's mapped memory pages to disk for further string/YARA analysis (e.g., searching for the C2 protocol handshake or embedded credentials)

**Key Points**
- Pool scanning (`netscan`, `psscan`) recovers artifacts that structure-walking approaches (`netstat`, `pslist`) miss, at the cost of potential false positives requiring manual validation
- Always cross-reference network connections with process listings to attribute activity, and check for signs of DKOM if expected processes are missing from `pslist`
- Memory-derived timestamps (`Created` field) are useful for building a timeline alongside `.evtx` or `.pcap` artifacts if present in the challenge

Diagram of the pool-scan recovery advantage over structure-walking:

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 420">
\<style\>
text { font-family: Arial, sans-serif; }
\</style\>
<text x="400" y="30" text-anchor="middle" font-size="18" font-weight="bold" fill="#222">Network Connection Recovery Methods (svg_diagram)</text>

<rect x="40" y="70" width="320" height="140" rx="8" fill="#eaf3ff" stroke="#4a90d9" stroke-width="2" />
<text x="200" y="95" text-anchor="middle" font-size="14" font-weight="bold" fill="#1a4d80">Structure Walking (netstat)</text>
<text x="60" y="120" font-size="12" fill="#333">Walks live kernel hash tables</text>
<text x="60" y="140" font-size="12" fill="#333">Only finds ACTIVE connections</text>
<text x="60" y="160" font-size="12" fill="#333">Fast, low false-positive rate</text>
<text x="60" y="185" font-size="12" fill="#a33" font-style="italic">Misses closed/unlinked sockets</text>

<rect x="440" y="70" width="320" height="140" rx="8" fill="#eafff0" stroke="#3aa35a" stroke-width="2" />
<text x="600" y="95" text-anchor="middle" font-size="14" font-weight="bold" fill="#1a6634">Pool Scanning (netscan)</text>
<text x="460" y="120" font-size="12" fill="#333">Scans raw physical memory for tags</text>
<text x="460" y="140" font-size="12" fill="#333">Finds active AND remnant connections</text>
<text x="460" y="160" font-size="12" fill="#333">Slower, needs structure validation</text>
<text x="460" y="185" font-size="12" fill="#1a6634" font-style="italic">Recovers closed C2 sessions</text>

<rect x="240" y="280" width="320" height="100" rx="8" fill="#fff5e6" stroke="#d98c1a" stroke-width="2" />
<text x="400" y="305" text-anchor="middle" font-size="14" font-weight="bold" fill="#8a5a00">Physical Memory Image</text>
<text x="260" y="330" font-size="12" fill="#333">Kernel pool allocations tagged</text>
<text x="260" y="350" font-size="12" fill="#333">(e.g. "TcpE") persist until reused</text>

<line x1="400" y1="280" x2="240" y2="210" stroke="#4a90d9" stroke-width="2" marker-end="url(#arrow)" />
<line x1="400" y1="280" x2="560" y2="210" stroke="#3aa35a" stroke-width="2" marker-end="url(#arrow)" />
</svg>

Flow of the triage process:

```mermaid
flowchart TD
    A[Acquire memory image] --> B[windows.info: identify OS/build]
    B --> C[windows.netscan: pool-scan for socket structures]
    C --> D{Connection found?}
    D -->|Yes, active| E[windows.pslist: attribute to process]
    D -->|Yes, but PID missing from pslist| F[windows.psscan: detect DKOM-hidden process]
    E --> G[windows.memmap --dump: extract process memory]
    F --> G
    G --> H[String/YARA search for C2 indicators or flag]
```

**Related Topics**
- Memory Forensics — Process injection detection (`malfind`, `hollowfind`)
- Memory Forensics — Registry hive extraction from memory (`hivelist`, `printkey`)
- Memory Forensics — DKOM detection and hidden process recovery
- Traffic Analysis — Correlating `.pcap` captures with memory-derived connection tuples
- Memory Forensics — Extracting command history and shell artifacts (`cmdline`, `consoles`)
- Memory Forensics — YARA scanning across physical memory (`yarascan`)

[Unverified] Exact plugin output field names and availability may differ between Volatility 3 versions and the specific OS/symbol table used; verify against the plugin documentation or `vol.py windows.netscan --help` for the version installed in your environment.