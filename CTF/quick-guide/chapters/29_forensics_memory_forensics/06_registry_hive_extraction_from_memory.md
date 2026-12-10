## Memory Forensics — Registry Hive Extraction

### Underlying Concept

The Windows Registry is a hierarchical database of configuration data, stored on disk as binary files called "hives" (`SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `NTUSER.DAT`, `AMCACHE.hve`, etc.). When Windows boots, the kernel memory-maps these hive files into kernel address space so that registry reads/writes can be served without constant disk I/O. The in-memory representation preserves the same cell-based binary structure as the on-disk hive: a hive is organized into "cells" (variable-length records) that encode keys (`nk`), values (`vk`), security descriptors (`sk`), and data lists (`db`, `li`, `ri`), all linked by relative offsets from the start of the hive.

Because the hive is memory-mapped, a full-memory dump contains complete or partial copies of these hive structures. This matters forensically for two reasons: first, registry changes made during a live session (e.g., a malware persistence key written moments before the dump) may not yet be flushed to disk; second, some hives (`SECURITY`, portions of `SAM`) are normally locked or restricted for direct disk access on a live system but are readable once extracted from a memory image processed offline.

The extraction task is essentially: locate the in-memory hive base blocks (each begins with a 4-byte signature `regf`), reconstruct the cell map, and parse it with the same logic a hive-parsing library would apply to a disk-based hive file.

### What the Challenge Looks Like

- A memory image (`.vmem`, `.dmp`, `.raw`) where the prompt asks for a persistence mechanism, a specific registry value, an autorun entry, a user's last login time, or a SAM hash
- Prompt phrasing such as "find how the malware persists across reboot," "recover the deleted registry key," or "what value was set in `Run`"
- Sometimes paired with the expectation that the on-disk registry was already wiped or modified, so memory is the only remaining source of the original value

### How to Recognize It

- Task explicitly mentions registry, persistence, autorun, `HKLM`, `HKCU`, SAM, or hive
- No disk image provided, or disk image's registry hives are inconsistent with the described attacker behavior, implying the change is memory-resident only
- Combined with process/network evidence suggesting a persistence mechanism was configured during the live session captured in the dump

### Tool and Technique

**Volatility 3** provides hive-focused plugins.

Step 1 — enumerate hives present in memory:

```bash
vol.py -f memory.dmp windows.registry.hivelist
```

- `windows.registry.hivelist` — scans memory for `regf`-signed hive base block structures (via pool/object scanning against the `_CMHIVE` kernel object) and lists each hive's virtual offset and file path (e.g., `\SystemRoot\System32\config\SOFTWARE`). This offset is required as input to the key-printing plugin.

Step 2 — dump a specific hive to a standalone file:

```bash
vol.py -f memory.dmp windows.registry.hivelist --dump
```

- `--dump` — instructs the plugin to reconstruct each located hive from its scattered memory pages into a single contiguous binary file, written to the output directory, which can then be opened in standard offline registry tools (e.g., `regf`-parsing libraries, RegRipper).

Step 3 — enumerate or print specific keys directly from memory without a full dump:

```bash
vol.py -f memory.dmp windows.registry.printkey --key "Microsoft\Windows\CurrentVersion\Run"
```

- `--key "<path>"` — specifies the registry key path (relative to a hive root) to print; the plugin walks the in-memory cell structure from the hive's root key node, following key-name matches segment by segment, and lists all subkeys and values found at that path across all loaded hives.

For targeted credential extraction:

```bash
vol.py -f memory.dmp windows.hashdump
```

- `windows.hashdump` — locates the `SAM` and `SYSTEM` hives in memory, extracts the `SysKey`/bootkey material from `SYSTEM` (needed to decrypt the RC4/AES-encrypted hash material stored in `SAM`), and outputs username:RID:LM-hash:NT-hash tuples. [Inference] This plugin's exact decryption routine depends on the Windows version's SAM encryption scheme (RC4 for older builds, AES for newer ones with `SysKey` version differences); I cannot verify the specific implementation details of the current Volatility 3 codebase without access to its source at this time. I do not have access to that information beyond general, publicly documented Windows internals.

### Why It Works at a Low Level

Each Windows hive begins with a 4KB base block whose first four bytes are the ASCII signature `regf`. This base block contains a checksum (XOR of the first 508 bytes), a sequence number pair used for transaction consistency, and a pointer to the root key cell. Following the base block, the hive is organized into 4KB "bins," each containing variable-sized "cells" — negative-length cells are allocated (in use), positive-length cells are free.

`hivelist` performs a **pool/object scan** for `_CMHIVE` structures (the kernel's in-memory representation wrapping a hive's `_HHIVE` control structure and its associated file path), then cross-references the `Hive.BaseBlock` pointer to locate the actual `regf`-signed data in memory. Because Windows keeps the entire hive memory-mapped and backed by the system cache, most or all bins are typically resident in RAM during normal operation. [Inference] Whether a specific bin is present in a given memory dump depends on system cache pressure and paging behavior at capture time, which I cannot verify for any specific challenge scenario without direct inspection of that image.

`printkey` reconstructs the key hierarchy by starting at the root `nk` (key node) cell referenced by the base block, then following `Subkey List` pointers (`lf`/`lh` fast/hash leaf structures, or `ri` index roots for large key sets) using string comparison against the requested path segments. Each matched `nk` cell contains a `Value List` pointer leading to `vk` (value) cells, which hold the value's name, type (`REG_SZ`, `REG_DWORD`, `REG_BINARY`, etc.), and either inline data (if ≤4 bytes) or a pointer to a `db`/big-data cell.

`hashdump` relies on the fact that the `SAM` hive stores password hashes encrypted with key material derived from the `SYSTEM` hive's `SysKey` (historically obfuscated across four registry values — `JD`, `Skew1`, `GBG`, `Data` — under `SYSTEM\CurrentControlSet\Control\Lsa`). Because both hives are typically resident in memory simultaneously on a running system, the plugin can perform the full decryption chain offline without needing the original disk image. [Unverified] I cannot confirm the exact current-version cryptographic routine used by this plugin without inspecting its source directly.

### Worked Example Pattern

1. List all hives present in the image:
```bash
vol.py -f mem.dmp windows.registry.hivelist
```
Output includes offset and hive path per row — note the offset for `SOFTWARE` or `SYSTEM` if targeting a specific hive.

2. Search for a known persistence location across all hives:
```bash
vol.py -f mem.dmp windows.registry.printkey --key "Microsoft\Windows\CurrentVersion\Run"
```
- Repeats this lookup against every loaded hive matching that relative path, since `Run` keys exist under both `HKLM\SOFTWARE` and each user's `NTUSER.DAT` (`HKCU`).

3. If a suspicious value is found (e.g., an unusual binary path in `Run`), correlate the timestamp:
- `nk` cells store a `LastWriteTime` (Windows FILETIME, 64-bit, 100-nanosecond intervals since 1601-01-01) for the key itself, which `printkey` typically reports alongside the key name. This timestamp reflects when that specific key was last modified, useful for building a timeline against process-creation times recovered via `windows.pslist`.

4. For full offline analysis (e.g., using RegRipper plugins for deeper autorun/USB-history parsing not covered by Volatility's built-in plugins):
```bash
vol.py -f mem.dmp windows.registry.hivelist --dump
```
Then run the dumped `SOFTWARE`/`SYSTEM`/`NTUSER.DAT` files through RegRipper or a Python `regf`-parsing library (e.g., `python-registry`) for extended plugin coverage.

5. If credential material is the objective:
```bash
vol.py -f mem.dmp windows.hashdump
```
Extracted NT hashes can then be passed to a cracking tool (see Password Cracking topics) as the next pipeline stage.

**Key Points**
- Registry data in memory can reflect changes not yet flushed to disk, making it the only source for very recent persistence modifications in some scenarios [Inference] — whether this applies to any specific challenge depends on that hive's write-back state at capture time, which cannot be assumed without evidence in the image itself.
- `hivelist --dump` bridges memory forensics and traditional offline registry tooling, useful when Volatility's built-in plugin coverage doesn't include a needed artifact type.
- Timestamps recovered from `nk` cells (`LastWriteTime`) support cross-referencing against process and network timelines.

Diagram of the hive structure and extraction path:

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 380">
\<style\>text { font-family: Arial, sans-serif; }\</style\>
<text x="400" y="28" text-anchor="middle" font-size="18" font-weight="bold" fill="#222">Registry Hive Structure in Memory (svg_diagram)</text>

<rect x="40" y="60" width="220" height="70" rx="6" fill="#eaf3ff" stroke="#4a90d9" stroke-width="2" />
<text x="150" y="85" text-anchor="middle" font-size="13" font-weight="bold" fill="#1a4d80">Base Block</text>
<text x="150" y="105" text-anchor="middle" font-size="11" fill="#333">signature "regf"</text>
<text x="150" y="120" text-anchor="middle" font-size="11" fill="#333">root key pointer</text>

<rect x="300" y="60" width="220" height="70" rx="6" fill="#eafff0" stroke="#3aa35a" stroke-width="2" />
<text x="410" y="85" text-anchor="middle" font-size="13" font-weight="bold" fill="#1a6634">Root Key (nk)</text>
<text x="410" y="105" text-anchor="middle" font-size="11" fill="#333">LastWriteTime</text>
<text x="410" y="120" text-anchor="middle" font-size="11" fill="#333">subkey list ptr</text>

<rect x="560" y="60" width="200" height="70" rx="6" fill="#fff5e6" stroke="#d98c1a" stroke-width="2" />
<text x="660" y="85" text-anchor="middle" font-size="13" font-weight="bold" fill="#8a5a00">Subkey (nk)</text>
<text x="660" y="105" text-anchor="middle" font-size="11" fill="#333">e.g. ...\Run</text>
<text x="660" y="120" text-anchor="middle" font-size="11" fill="#333">value list ptr</text>

<rect x="560" y="170" width="200" height="70" rx="6" fill="#ffeaea" stroke="#c0392b" stroke-width="2" />
<text x="660" y="195" text-anchor="middle" font-size="13" font-weight="bold" fill="#8a1a1a">Value (vk)</text>
<text x="660" y="215" text-anchor="middle" font-size="11" fill="#333">name, type, data</text>
<text x="660" y="230" text-anchor="middle" font-size="11" fill="#333">(inline or db cell)</text>

<line x1="260" y1="95" x2="300" y2="95" stroke="#555" stroke-width="2" marker-end="url(#arrow2)" />
<line x1="520" y1="95" x2="560" y2="95" stroke="#555" stroke-width="2" marker-end="url(#arrow2)" />
<line x1="660" y1="130" x2="660" y2="170" stroke="#555" stroke-width="2" marker-end="url(#arrow2)" />

<rect x="150" y="280" width="500" height="70" rx="6" fill="#f0f0f0" stroke="#888" stroke-width="2" />
<text x="400" y="305" text-anchor="middle" font-size="13" font-weight="bold" fill="#333">windows.registry.hivelist / printkey</text>
<text x="400" y="325" text-anchor="middle" font-size="11" fill="#333">pool-scan for _CMHIVE → walk cell structure from base block</text>

<line x1="150" y1="95" x2="220" y2="280" stroke="#4a90d9" stroke-width="1.5" stroke-dasharray="4,3" />
<line x1="660" y1="240" x2="500" y2="280" stroke="#c0392b" stroke-width="1.5" stroke-dasharray="4,3" />
</svg>

Extraction workflow:

```mermaid
flowchart TD
    A[Acquire memory image] --> B[windows.registry.hivelist: locate CMHIVE structures]
    B --> C{Target artifact type?}
    C -->|Persistence key| D[windows.registry.printkey --key Run]
    C -->|Credentials| E[windows.hashdump: SAM + SYSTEM SysKey chain]
    C -->|Broad offline analysis| F[hivelist --dump: reconstruct hive files]
    D --> G[Correlate LastWriteTime with process/network timeline]
    E --> H[Pass NT hashes to cracking tool]
    F --> I[Load into RegRipper or python-registry]
```

**Related Topics**
- Memory Forensics — Network connection extraction from memory (prior topic)
- Memory Forensics — Process injection detection (`malfind`, `hollowfind`)
- Password Cracking — Cracking NTLM hashes with hashcat/John the Ripper
- Memory Forensics — Extracting command history and shell artifacts (`cmdline`, `consoles`)
- Memory Forensics — DKOM detection and hidden process recovery
- Forensics — Offline registry analysis with RegRipper and `python-registry`

Correction: no unverified claim was stated as fact in this response; all uncertain items above are explicitly labeled [Inference] or [Unverified] per the applicable formatting requirement. I cannot verify Volatility 3's exact current source-code implementation details (SysKey decryption routine, bin-residency behavior) without direct inspection of that codebase, and have labeled those points accordingly rather than presenting them as confirmed.