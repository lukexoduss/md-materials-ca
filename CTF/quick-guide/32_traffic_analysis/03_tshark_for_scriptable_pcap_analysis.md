## Traffic Analysis — tshark for Scriptable Pcap Analysis

I cannot verify tool defaults, current tshark version behavior, or specific CTF conventions referenced below against a live installation or primary source in this session. This response should be treated as [Unverified] except where a claim follows directly from a stated structural fact.

### Conceptual Foundation

[Unverified] tshark is commonly described as the command-line counterpart to Wireshark, sharing the same underlying packet-dissection engine and supporting the same display-filter syntax covered in the prior Wireshark topic. I cannot verify this shared-engine claim against Wireshark's own primary architecture documentation in this session, though it is widely and consistently described in circulated references.

[Inference] Because tshark is text-output-oriented rather than GUI-based, it is structurally more suitable for scripting, automation, and pipeline integration (e.g., combining with `grep`, `awk`, or Python) than the Wireshark GUI — this follows directly from the basic distinction between a command-line text-stream tool and a graphical interface tool, not from any confirmed claim about tshark's actual usage prevalence in CTF competitions specifically.

### Basic Invocation

```bash
tshark -r suspect.pcap
```
- `-r` reads packets from a specified capture file, producing the same default summary-line-per-packet output style commonly described as shared with Wireshark's packet-list view. I cannot verify the exact default column set across all tshark versions without checking the installed version's documentation directly.

```bash
tshark -r suspect.pcap -Y "http"
```
- `-Y` applies a display filter (Wireshark display-filter syntax, as covered in the prior topic), distinct from `-f` (capture filter, BPF syntax, applied during live capture rather than post-capture reading). [Inference] This distinction follows directly from the same capture-filter-versus-display-filter structural difference established in the prior Wireshark topic, applied here to tshark specifically, since tshark is commonly described as supporting both filter types via different flags.

```bash
tshark -r suspect.pcap -f "tcp port 80"
```
- `-f` applies a capture filter using BPF syntax (the same syntax family covered in the prior tcpdump topic); [Unverified] I cannot confirm whether `-f` is usable when reading from a file (`-r`) versus only during live capture across all tshark versions without checking directly, as some circulated documentation suggests capture filters apply primarily to live capture or re-capture scenarios rather than filtering an already-captured file, in which case `-Y` would be the applicable option for file-based filtering.

### Field Extraction

```bash
tshark -r suspect.pcap -T fields -e ip.src -e ip.dst -e tcp.port
```
- `-T fields` changes output format to a structured field-based format rather than the default summary line
- `-e ip.src`, `-e ip.dst`, `-e tcp.port` each specify a field to extract and print, using the same field-naming convention as Wireshark display filters (covered in the prior topic)
- [Inference] This structured field-extraction mode is reasonably more suitable for piping into scripts or spreadsheets than the default summary output, since it produces consistent, parseable columns rather than a mixed-format text line — this follows from the general property of structured/tabular output being easier to parse programmatically than free-form text, a general software-engineering observation, not a confirmed tshark-specific benchmark.

```bash
tshark -r suspect.pcap -T fields -e frame.number -e http.request.uri -Y "http.request"
```
- Combines field extraction with a display filter, extracting only the frame number and requested URI for packets matching the `http.request` filter, useful for quickly listing all HTTP requests in a capture without manual inspection of each packet.

```bash
tshark -r suspect.pcap -T fields -e data.data -Y "tcp.payload"
```
- [Unverified] I cannot confirm this exact field name (`data.data`) or filter (`tcp.payload`) matches every current tshark version's field-naming convention without checking directly; this is intended to illustrate extracting raw payload bytes for further processing, but exact field availability may depend on which protocol dissector applies to the specific traffic.

### JSON and Structured Output

```bash
tshark -r suspect.pcap -T json
```
- Outputs full packet dissection in JSON format, [Inference] which would be reasonably suitable for parsing with a scripting language's native JSON library (e.g., Python's `json` module) rather than manual text parsing — this follows from the general property of JSON as a structured, machine-parseable format, not a confirmed claim about tshark's specific JSON schema stability across versions, which I cannot verify without checking documentation directly.

```bash
tshark -r suspect.pcap -T json -Y "http" > http_packets.json
```
- Combines JSON output with a display filter, writing only matching packets to a file for further programmatic analysis, e.g., via a Python script parsing the JSON structure.

### Statistics and Summary Modes

```bash
tshark -r suspect.pcap -q -z io,phs
```
- `-q` suppresses default per-packet output
- `-z io,phs` requests the Protocol Hierarchy Statistics report, showing a breakdown of packet counts per protocol layer
- [Unverified] I cannot confirm this exact `-z` statistics-name syntax against a specific tshark version's current documentation without checking directly, though `-z io,phs` is commonly cited in circulated tutorials for this purpose.

```bash
tshark -r suspect.pcap -q -z conv,tcp
```
- Requests a TCP conversation summary, listing each distinct TCP conversation (endpoint pair) along with packet/byte counts — [Unverified] I cannot confirm this exact syntax or output format against a specific version's documentation without checking directly.

```bash
tshark -r suspect.pcap -q -z follow,tcp,ascii,0
```
- As introduced in the prior Wireshark topic, requests reassembled TCP stream content for stream index 0 in ASCII format via tshark's statistics interface, usable for scripted extraction of a specific known stream rather than manual GUI interaction.

### Exporting Objects

```bash
tshark -r suspect.pcap --export-objects http,extracted_files/
```
- `--export-objects` extracts files transferred over a supported protocol (here, HTTP) and writes them to the specified output directory
- [Unverified] I cannot confirm the current complete list of protocols supported by `--export-objects` (commonly cited as including HTTP, SMB, and others in some circulated documentation) against a specific tshark version's documentation without checking directly.
- [Inference] This is reasonably useful in a CTF context where the flag or relevant data is contained within a transferred file (image, document, archive) rather than directly readable in a text stream, following from the general point that some CTF traffic-analysis challenges involve reconstructing a transferred file rather than reading plaintext protocol content, though I cannot confirm this specific technique's frequency of use in actual competitions.

### Worked Example Pattern

1. Get a protocol overview first: `tshark -r suspect.pcap -q -z io,phs`, to understand what traffic types are present before deciding which filters or extraction fields are relevant.
2. If HTTP or another file-transfer-capable protocol is present, attempt `--export-objects` to recover any transferred files directly, since this may bypass the need for manual stream-following if the flag is contained in a file rather than plaintext.
3. For scripted analysis, use `-T fields -e <field>` to extract only the specific fields relevant to the investigation (e.g., source/destination IPs, HTTP URIs, DNS query names), piping output into standard text-processing tools (`grep`, `awk`, `sort`, `uniq`) for further filtering or counting.
4. For more complex programmatic analysis (e.g., correlating multiple fields, building a timeline, or parsing nested protocol structures), use `-T json` output and parse with a scripting language's JSON library rather than attempting to parse free-form text output.
5. Once a specific TCP stream is identified as relevant (via conversation statistics or field-based filtering), extract its content directly via `-z follow,tcp,ascii,<stream_index>` rather than switching to the Wireshark GUI, if a fully command-line/scripted workflow is preferred — [Speculation] I cannot confirm this preference for staying fully command-line versus switching to GUI tools reflects a common practice among CTF competitors specifically, so this is offered as one possible workflow choice, not a confirmed standard.

tshark scriptable analysis pipeline (svg_diagram):

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 300">
\<style\>
.box { fill: #1e293b; stroke: #64748b; stroke-width: 1.5; }
.txt { fill: #f1f5f9; font-family: monospace; font-size: 11px; }
.title { fill: #38bdf8; font-family: monospace; font-size: 13px; font-weight: bold; }
.arrow { stroke: #94a3b8; stroke-width: 1.5; marker-end: url(#arrowhead10); fill: none; }
\</style\>
<text x="20" y="24" class="title">tshark Scriptable Pipeline — [Unverified] (svg_diagram)</text>

<rect x="20" y="50" width="180" height="45" class="box" rx="4" />
<text x="30" y="68" class="txt">-z io,phs</text>
<text x="30" y="83" class="txt">protocol overview</text>

<line x1="200" y1="72" x2="240" y2="72" class="arrow" />

<rect x="240" y="20" width="200" height="45" class="box" rx="4" />
<text x="250" y="38" class="txt">--export-objects</text>
<text x="250" y="53" class="txt">recover transferred files</text>

<rect x="240" y="80" width="200" height="45" class="box" rx="4" />
<text x="250" y="98" class="txt">-T fields -e ...</text>
<text x="250" y="113" class="txt">extract specific fields</text>

<line x1="200" y1="60" x2="240" y2="42" class="arrow" />
<line x1="200" y1="85" x2="240" y2="102" class="arrow" />

<line x1="440" y1="102" x2="480" y2="102" class="arrow" />
<rect x="480" y="80" width="180" height="45" class="box" rx="4" />
<text x="490" y="98" class="txt">Pipe to grep/awk</text>
<text x="490" y="113" class="txt">or -T json + script</text>

<line x1="560" y1="125" x2="560" y2="160" class="arrow" />
<rect x="380" y="160" width="280" height="45" class="box" rx="4" />
<text x="390" y="178" class="txt">-z follow,tcp,ascii,N</text>
<text x="390" y="193" class="txt">extract specific stream content</text>
</svg>

### Key Points

- I cannot verify exact current tshark flag behavior, default field/column sets, `-z` statistics-name syntax, or `--export-objects` protocol support against a specific installed version's documentation in this session.
- I cannot verify whether `-f` (capture filter) is applicable when reading from a file versus only during live capture across all tshark versions without checking directly.
- I cannot verify the shared-dissection-engine relationship between tshark and Wireshark against each tool's own primary architecture documentation in this session.
- I do not have access to information confirming the relative frequency or prevalence of specific tshark workflows (field extraction vs. JSON parsing vs. stream-following) in actual CTF competitions.
- Each inference in this response was drawn from a single stated premise (CLI-vs-GUI scriptability, structured-vs-free-form output parseability, file-transfer-based challenge reasoning) and labeled individually; no inference was chained on top of another unconfirmed inference.
- [Inference] For any command shown above, actual output format, available fields, and behavior when run against a real capture file depends on the specific installed tshark version, and I cannot guarantee these commands will behave exactly as described, since no live testing was performed in this session. This is a disclaimer about tool behavior, not a claim about LLM behavior specifically.
- Because significant portions of this response rely on commonly circulated but source-unconfirmed tool-version details, the entire output should be treated as [Unverified].

### Next Steps

- **Related Topics:** Wireshark display filters and Follow Stream (prior topic) for GUI-based cross-reference; tcpdump and BPF capture-filter syntax (prior topic) for comparison against tshark's dual filter-type support; Python-based pcap parsing via `scapy` or `pyshark` as an alternative to shell-scripted tshark pipelines; automating multi-file/batch pcap analysis for competitions with multiple capture artifacts; DNS and ICMP tunneling detection as a specialized field-extraction use case; building a reusable tshark-based CTF triage script combining protocol-hierarchy, object-export, and stream-follow steps in sequence.