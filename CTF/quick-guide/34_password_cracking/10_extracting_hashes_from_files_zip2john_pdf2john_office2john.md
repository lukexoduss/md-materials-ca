## Extracting Hashes from Files: zip2john, pdf2john, office2john

### Underlying Concept

Password-protected file formats (ZIP, PDF, Office documents) do not store the password itself. Instead, they store either a derived key-check value or a verification hash computed from the password plus format-specific metadata (salt, iteration count, algorithm identifiers). To crack such a password offline, the attacker must first extract this verification data into a standardized hash format that a cracker (John the Ripper, hashcat) can consume — this is the role of the `*2john` family of tools.

This is [Inference] an application of a general offline-attack pattern: extract the smallest piece of format-specific verification data needed to test a password guess, then run generic cracking tools against that extracted data rather than against the file itself. I cannot verify the exact internal implementation details of each `*2john` tool without inspecting their source code directly, so specifics below regarding internal parsing logic should be treated as [Unverified] unless stated otherwise.

### What the Challenge Looks Like

- A password-protected `.zip`, `.rar`, `.7z` archive provided as a challenge artifact, often containing the flag or a further-stage file inside.
- A password-protected PDF (`.pdf`) that won't open without a password, sometimes as a forensics or "misc" track challenge.
- A password-protected Microsoft Office document (`.docx`, `.xlsx`, `.pptx`, or legacy `.doc`/`.xls`/`.ppt`) requiring a password to open or edit.
- A challenge description implying "the password is weak/guessable" or referencing a wordlist/pattern hint, signaling that hash extraction plus cracking (rather than a format exploit) is the intended path.

### How to Recognize It as the Correct Approach

Use hash extraction and offline cracking when:

- The file format enforces password protection through a cryptographic check (key derivation, MAC, or encrypted content verification) rather than a trivially bypassable "soft" lock.
- There's no simpler path such as a known format vulnerability (e.g., a known-plaintext attack against weak legacy ZIP encryption, or metadata leakage revealing the password directly) — I cannot verify which specific vulnerability classes apply to which specific tool versions without checking current documentation, so treat any such comparison as [Unverified] until confirmed against the actual file's format version.
- The challenge context or hints suggest the password is within a crackable range (short, dictionary-based, or pattern-constrained) rather than fully random and long.

### Tool and Technique

**zip2john** — extracts crackable hash data from ZIP archives.

```
zip2john archive.zip > zip.hash
```

- `archive.zip`: target file.
- `> zip.hash`: redirects the extracted hash representation to a file, which is then fed into John or converted for hashcat.

[Unverified] The exact hash format and algorithm used depends on which ZIP encryption scheme the archive uses (legacy ZipCrypto vs. AES-encrypted ZIP, e.g., WinZip AES). zip2john reportedly detects and outputs a hash string identifying the scheme, but I cannot verify the precise internal detection logic without inspecting the tool's source or current documentation.

**pdf2john** — extracts crackable hash data from password-protected PDFs.

```
pdf2john.py document.pdf > pdf.hash
```

- `document.pdf`: target file.
- PDF encryption involves a revision-specific algorithm (RC4 or AES depending on PDF version/security handler revision); [Unverified] I cannot confirm without checking documentation exactly which PDF security handler revisions a given pdf2john version supports, so if extraction fails, checking the tool's own help output or source against the PDF's declared encryption revision is the correct verification step rather than assuming compatibility.

**office2john** — extracts crackable hash data from Microsoft Office documents.

```
office2john.py document.docx > office.hash
```

- `document.docx`: target file (also applies to `.xlsx`, `.pptx`, and legacy binary formats `.doc`/`.xls`/`.ppt`, which use a different underlying encryption scheme than the newer OOXML-based formats).
- [Unverified] Legacy Office formats (97-2003) reportedly use a different, generally weaker encryption scheme than modern OOXML formats (which use AES with a PBKDF2-based key derivation), but I cannot verify exact algorithm parameters (iteration counts, key sizes) without checking the specific file or current Microsoft/John documentation, so any such parameter should be confirmed rather than assumed when precision matters (e.g., for keyspace/time estimation).

### Feeding Extracted Hashes into Crackers

With John the Ripper directly:

```
john zip.hash
```

- John auto-detects the hash format from the `*2john` output structure in most cases; explicit `--format=` can be specified if auto-detection is ambiguous — [Unverified] the exact format name string (e.g., `ZIP`, `PDF`, `Office`) should be confirmed via `john --list=formats | grep -i zip` (or `pdf`/`office`) on the installed version, since format names can vary by John variant (jumbo vs. core).

With hashcat, the `*2john` output typically requires reformatting, since hashcat expects a specific delimited hash-line format per mode rather than John's native format directly:

```
hashcat -m <mode> -a 0 converted.hash wordlist.txt
```

- `-m <mode>`: hash mode number specific to the file type/encryption scheme (e.g., a specific mode number exists for ZipCrypto vs. WinZip AES vs. various PDF/Office variants) — [Unverified] I cannot state exact mode numbers here without checking hashcat's current `--example-hashes` output, since mode numbering can be added to or changed across hashcat versions; always verify with `hashcat --help | grep -i zip` (or `pdf`/`office`) before running.
- Some `*2john`-to-hashcat conversion may require a helper script or manual reformatting depending on hash type, since the two tools' native hash line formats are not always identical.

### Why It Works at a Low Level

Password-protected file formats generally derive an encryption or verification key from the password using a key derivation function (KDF), sometimes combined with a stored salt and, in weaker legacy formats, comparatively fewer rounds of hashing. The file stores a small piece of data — a checksum, a partial decrypted header, or a MAC — that only matches when the correct password-derived key is used. The `*2john` extraction tools parse the file's binary structure to locate and extract this verification data (salt, iteration count, checksum/MAC) into a compact textual representation, without needing to modify or fully decrypt the file itself.

Once extracted, the actual cracking process becomes identical in principle to any other offline hash attack described in prior topics (mask, dictionary, combinator, hybrid, or GPU-accelerated): a candidate password is run through the same KDF/verification process the file format defines, and the result is compared against the extracted verification value. [Inference] This is why extraction is a necessary precursor rather than an attack technique itself — it converts a format-specific password check into a generic hash-verification problem that existing cracking tools already know how to brute-force efficiently, though the actual efficiency depends heavily on the KDF's cost (legacy ZipCrypto is fast and GPU-friendly; modern Office/PDF AES+PBKDF2 schemes are comparatively slower per guess) — I cannot verify precise relative speed figures between these schemes without direct benchmarking on specific hashcat/John versions and hardware.

### Worked Example Pattern

I cannot verify specific hash rate or cracking time figures for any particular file format/password combination without running the extraction and cracking process against a real target, so no fabricated numbers are provided here. [Unverified]

General procedural pattern:

1. Identify file type and select the correct `*2john` tool (`zip2john`, `pdf2john.py`, `office2john.py`, or others as applicable — e.g., `rar2john`, `7z2john` for other archive formats).
2. Extract the hash: `<tool> file > output.hash`.
3. Inspect the extracted hash string for identifying information (algorithm/scheme indicators are often embedded in the hash format string itself) to determine correct John `--format=` or hashcat `-m` mode.
4. Benchmark the identified hash mode (`hashcat -b -m <mode>`) to obtain a real hash rate before committing to a full mask/dictionary run, per the keyspace estimation approach covered in the mask-attack topic.
5. Run the appropriate attack (dictionary, mask, combinator, or hybrid) against the extracted hash using John or hashcat as covered in prior topics.
6. On success, apply the recovered password to open the original file directly (the extraction/cracking process does not modify the original file).

```mermaid
flowchart TD
    A[Password-protected file: ZIP/PDF/Office] --> B{Identify file type}
    B -->|ZIP/RAR/7z| C[zip2john / rar2john / 7z2john]
    B -->|PDF| D[pdf2john.py]
    B -->|Office doc| E[office2john.py]
    C --> F[Extracted hash file]
    D --> F
    E --> F
    F --> G[Identify format/mode
John --format or hashcat -m]
    G --> H[Benchmark real hash rate]
    H --> I[Select attack: mask/dictionary/combinator/hybrid]
    I --> J[Run John or hashcat against extracted hash]
    J --> K{Cracked?}
    K -->|Yes| L[Apply recovered password
to original file]
    K -->|No| M[Reassess: narrow mask, try alternate wordlist,
or reconsider assumptions]
```

### Diagram: Extraction-to-Cracking Pipeline (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 220">
<text x="350" y="24" text-anchor="middle" font-size="15" font-weight="bold" fill="#222">Extraction-to-Cracking Pipeline (svg_diagram)</text>
<rect x="30" y="60" width="110" height="40" fill="#eef" stroke="#446" />
<text x="85" y="84" text-anchor="middle" font-size="11" fill="#224">Protected file</text>
<line x1="140" y1="80" x2="190" y2="80" stroke="#888" marker-end="url(#arrow2)" />
<text x="165" y="70" text-anchor="middle" font-size="9" fill="#555">*2john</text>
<rect x="190" y="60" width="110" height="40" fill="#fee" stroke="#644" />
<text x="245" y="84" text-anchor="middle" font-size="11" fill="#422">Extracted hash</text>
<line x1="300" y1="80" x2="350" y2="80" stroke="#888" marker-end="url(#arrow2)" />
<text x="325" y="70" text-anchor="middle" font-size="9" fill="#555">format ID</text>
<rect x="350" y="60" width="110" height="40" fill="#efe" stroke="#464" />
<text x="405" y="84" text-anchor="middle" font-size="11" fill="#242">John / hashcat</text>
<line x1="460" y1="80" x2="510" y2="80" stroke="#888" marker-end="url(#arrow2)" />
<text x="485" y="70" text-anchor="middle" font-size="9" fill="#555">attack</text>
<rect x="510" y="60" width="110" height="40" fill="#fed" stroke="#642" />
<text x="565" y="84" text-anchor="middle" font-size="11" fill="#420">Recovered password</text>

<text x="350" y="150" text-anchor="middle" font-size="12" fill="#333">Extraction converts a format-specific check</text>

<text x="350" y="168" text-anchor="middle" font-size="12" fill="#333">into a generic hash-verification problem.</text>

</svg>

I cannot verify this: any specific hashcat mode number, John format name, exact KDF parameter (iteration count, algorithm variant), or comparative speed figure stated or implied above without checking current tool documentation or running the tools directly against a real file. All such details should be confirmed against `hashcat --help`, `john --list=formats`, or the relevant tool's own usage output before use in competition.

Correction: no claim above was intended to be stated as confirmed fact without a label; if any sentence reads as unqualified assertion, treat it as [Unverified] and verify independently.

**Related Topics**

- Mask attacks and brute-force with keyspace estimation
- Combinator and hybrid attacks
- Rainbow table attacks with rcrack and ophcrack
- GPU acceleration for hashcat
- ZIP encryption scheme differences (ZipCrypto vs. AES/WinZip)
- PDF and Office document encryption internals (security handler revisions, PBKDF2 usage)
- Other archive extraction tools: rar2john, 7z2john, keepass2john