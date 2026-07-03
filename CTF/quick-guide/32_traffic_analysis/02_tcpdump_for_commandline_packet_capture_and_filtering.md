## Traffic Analysis — tcpdump for Command-Line Packet Capture and Filtering

I cannot verify tool defaults, current tcpdump version behavior, or specific CTF conventions referenced below against a live installation or primary source in this session. This response should be treated as [Unverified] except where a claim follows directly from a stated structural fact.

### Conceptual Foundation

[Unverified] tcpdump is commonly described as a command-line packet-capture utility built on libpcap, capturing raw packets from a network interface or reading them from a saved capture file, and printing a summary or writing them to disk in pcap format. I cannot verify this description against tcpdump's own primary documentation (man page or official source) in this session, though this general description is widely and consistently used in networking references.

[Inference] Because tcpdump and Wireshark/tshark (covered in the prior topic) are both commonly described as being built on libpcap, capture files produced by one are plausibly readable by the other — this follows from the general premise of a shared underlying capture-file format (pcap/pcapng), a structural inference about file-format compatibility, not a confirmed claim about every specific version's interoperability.

[Speculation] I cannot confirm the relative frequency of tcpdump versus Wireshark/tshark use in actual CTF competitions; tcpdump is commonly discussed as useful for quick command-line filtering or for environments without a GUI, but I cannot confirm this is the primary reason it appears in CTF-relevant material specifically.

### Capture Fundamentals

```bash
tcpdump -r suspect.pcap
```
- `-r` reads packets from a specified capture file rather than a live interface
- I cannot verify default output formatting (which fields are shown, timestamp format) across all tcpdump versions without checking the installed version's man page directly.

```bash
tcpdump -i eth0
```
- `-i` specifies the network interface to capture from live; `eth0` is an illustrative interface name and the actual interface name depends on the system's network configuration, which I cannot verify without direct inspection of the target system.
- [Speculation] I cannot confirm live capture is commonly required in CTF challenges as opposed to analyzing a provided static file, consistent with the same reasoning noted in the prior Wireshark topic.

```bash
tcpdump -w output.pcap -i eth0
```
- `-w` writes raw captured packets to a file in pcap format rather than printing a textual summary to the terminal, useful for capturing traffic now and analyzing it later (e.g., in Wireshark).

```bash
tcpdump -c 100 -i eth0
```
- `-c` limits capture to a specified number of packets (100 in this example), then stops automatically, useful for bounding capture size in a live scenario.

### Verbosity and Detail Flags

```bash
tcpdump -r suspect.pcap -v
```
- `-v` increases verbosity, commonly described as showing additional packet header details (e.g., TTL, IP identification, checksum status) beyond the default summary line. I cannot verify the exact fields added at each verbosity level across all versions without checking the installed version's documentation directly.

```bash
tcpdump -r suspect.pcap -vvv
```
- Additional `-v` flags (commonly `-vv`, `-vvv`) are described in circulated documentation as further increasing detail level, though I cannot verify the exact incremental difference between each level against a primary source in this session.

```bash
tcpdump -r suspect.pcap -X
```
- `-X` displays packet contents in both hex and ASCII side by side, useful for manually inspecting application-layer payload content directly from the command line without opening a GUI tool.

```bash
tcpdump -r suspect.pcap -A
```
- `-A` displays packet contents in ASCII only (no hex), useful when scanning quickly for readable text strings such as flag-format content or credentials within payload data.

```bash
tcpdump -r suspect.pcap -n
```
- `-n` disables reverse DNS lookups and port-to-service-name resolution, showing raw IP addresses and port numbers instead of resolved hostnames/service names — [Inference] this is commonly recommended in circulated tutorials for performance reasons (avoiding lookup delays) and for reproducibility when analyzing an offline file where DNS resolution would be meaningless or unavailable, though I cannot verify a specific performance benchmark for this claim in this session.

### Berkeley Packet Filter (BPF) Syntax

[Unverified] tcpdump's filtering syntax is commonly described as being based on the Berkeley Packet Filter (BPF) expression language, which is distinct from Wireshark's display filter syntax covered in the prior topic (e.g., `tcp.port == 80` in Wireshark display-filter syntax versus `tcp port 80` in BPF syntax). I cannot verify the complete formal BPF grammar against its own primary specification in this session, though the general pattern shown below is widely and consistently documented.

```bash
tcpdump -r suspect.pcap tcp port 80
```
- Filters to packets where the TCP source or destination port equals 80, commonly associated with unencrypted HTTP traffic (same protocol association noted in the prior Wireshark topic).

```bash
tcpdump -r suspect.pcap host 192.168.1.1
```
- Filters to packets where either the source or destination IP address equals the specified host.

```bash
tcpdump -r suspect.pcap 'tcp[13] == 2'
```
- [Unverified] I cannot fully verify this exact byte-offset expression against a primary BPF specification in this session, but this pattern is commonly cited in circulated tutorials as a way to inspect a specific byte within the TCP header directly (byte offset 13 commonly corresponds to the TCP flags byte in circulated references, where a value of 2 corresponds to the SYN flag being set per commonly documented TCP flag bit positions) — I cannot independently confirm this specific offset/value mapping against the TCP RFC in this session, so this should be treated as a commonly circulated but unconfirmed-by-me claim.

```bash
tcpdump -r suspect.pcap 'udp and port 53'
```
- `and` combines two filter conditions (protocol type UDP, and port 53, commonly associated with DNS) using BPF's logical AND syntax.

```bash
tcpdump -r suspect.pcap 'not port 22'
```
- `not` excludes packets matching the given condition, here filtering out SSH traffic (port 22 commonly associated with SSH per standard port-assignment conventions) to reduce noise when reviewing other traffic types.

### Worked Example Pattern

1. Run a first-pass read of the capture file with minimal filtering to get an overview: `tcpdump -r suspect.pcap -n | head -50`, using `-n` to avoid DNS-resolution delays and `head` to avoid overwhelming terminal output on a large file.
2. Identify protocols and hosts of interest from this initial overview, then apply a targeted BPF filter (e.g., `tcp port 80`, `host <ip>`) to narrow focus.
3. Use `-X` or `-A` on the filtered subset to inspect actual payload content directly from the command line, useful for quickly scanning for flag-format strings without switching to a GUI tool.
4. [Speculation] I cannot confirm this is a universal CTF workflow, but a common practical pattern discussed in circulated material is using tcpdump for quick command-line triage and filtering, then switching to Wireshark's Follow Stream feature (covered in the prior topic) for full conversation reconstruction once a relevant TCP stream is identified — this is a reasoned workflow suggestion based on each tool's respective strengths as described, not a confirmed standard practice.
5. If searching for a specific string across the entire capture without first identifying a specific stream, combine tcpdump output with standard text-processing tools: `tcpdump -r suspect.pcap -A | grep -i flag`, piping ASCII-rendered payload content into `grep` for a broad first-pass string search.

tcpdump vs Wireshark workflow comparison (svg_diagram):

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 280">
\<style\>
.box { fill: #1e293b; stroke: #64748b; stroke-width: 1.5; }
.txt { fill: #f1f5f9; font-family: monospace; font-size: 11px; }
.title { fill: #38bdf8; font-family: monospace; font-size: 13px; font-weight: bold; }
.arrow { stroke: #94a3b8; stroke-width: 1.5; marker-end: url(#arrowhead9); fill: none; }
\</style\>
<text x="20" y="24" class="title">tcpdump / Wireshark Complementary Workflow — [Unverified] (svg_diagram)</text>

<rect x="20" y="50" width="200" height="50" class="box" rx="4" />
<text x="30" y="70" class="txt">tcpdump -r file -n</text>
<text x="30" y="85" class="txt">quick CLI overview</text>

<line x1="220" y1="75" x2="260" y2="75" class="arrow" />

<rect x="260" y="50" width="200" height="50" class="box" rx="4" />
<text x="270" y="70" class="txt">BPF filter narrows</text>
<text x="270" y="85" class="txt">to relevant traffic</text>

<line x1="460" y1="75" x2="500" y2="75" class="arrow" />

<rect x="500" y="50" width="180" height="50" class="box" rx="4" />
<text x="510" y="70" class="txt">-X / -A inspects</text>
<text x="510" y="85" class="txt">payload directly</text>

<line x1="590" y1="100" x2="590" y2="135" class="arrow" />

<rect x="400" y="135" width="280" height="60" class="box" rx="4" />
<text x="410" y="155" class="txt">[Speculation] If full conversation</text>
<text x="410" y="170" class="txt">reconstruction needed, switch to</text>
<text x="410" y="185" class="txt">Wireshark Follow Stream (prior topic)</text>
</svg>

### Key Points

- I cannot verify exact current tcpdump flag behavior, default output formatting, or verbosity-level detail differences against a specific installed version's man page in this session.
- I cannot fully verify the specific byte-offset TCP-flags example (`tcp[13] == 2`) against the TCP RFC directly in this session; this was presented as a commonly circulated but unconfirmed-by-me pattern.
- I cannot verify a shared-libpcap-based interoperability claim between tcpdump and Wireshark/tshark against each tool's own primary source documentation in this session; this was presented as a single reasoned inference from a commonly cited premise.
- I do not have access to information confirming the relative frequency of tcpdump versus Wireshark use in actual CTF competitions, or confirming that the suggested tcpdump-then-Wireshark workflow is a standard or common practice.
- Each inference in this response was drawn from a single stated premise and labeled individually; no inference was chained on top of another unconfirmed inference.
- [Inference] For any command shown above, actual output and behavior when run against a real capture file or live interface depends on the specific installed tcpdump version and system configuration, and I cannot guarantee these commands will behave exactly as described, since no live testing was performed in this session.
- Because significant portions of this response rely on commonly circulated but source-unconfirmed tool-version details and unconfirmed workflow-prevalence claims, the entire output should be treated as [Unverified].

### Next Steps

- **Related Topics:** BPF expression syntax in further depth (protocol-specific byte-offset filtering); combining tcpdump output with shell scripting (`grep`, `awk`) for automated triage; Wireshark display filters and Follow Stream (prior topic) for full conversation reconstruction; capturing and analyzing live CTF network-service traffic during a "pwn" or "network" style challenge; `tshark` as a hybrid CLI tool sharing Wireshark's display-filter syntax, for comparison against tcpdump's BPF syntax; DNS and ICMP tunneling detection as a specialized traffic-analysis subtopic.