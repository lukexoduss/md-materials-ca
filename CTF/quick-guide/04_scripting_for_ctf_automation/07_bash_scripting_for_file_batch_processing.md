## Bash Scripting for File Batch Processing

### Overview

Bash scripting for batch file processing is a foundational CTF automation skill. In competitions, you frequently receive dozens of encoded files, image sets, log dumps, or cipher outputs that must be processed uniformly. Writing a Bash script to automate repetitive operations — decoding, hashing, filtering, renaming, extracting — transforms a 40-minute manual slog into a 10-second pipeline. The underlying mechanism is the Unix philosophy: small composable tools chained via pipes and redirections, orchestrated by shell control flow.

---

### The Underlying Model: How Bash Processes Files

At the OS level, Bash invokes child processes via `fork()` + `exec()`. When you write a loop over files, each iteration spawns one or more subprocesses. The shell handles:

- **Globbing** — pattern expansion by the shell before execution (`*.txt` becomes `a.txt b.txt c.txt`)
- **Word splitting** — tokenizing on `IFS` (Internal Field Separator, default: space/tab/newline)
- **Redirection** — wiring file descriptors (stdin=0, stdout=1, stderr=2) between processes

Understanding this prevents common pitfalls (filenames with spaces breaking loops, glob order assumptions, subshell variable scoping).

---

### Recognizing When Batch Processing Is Needed

In a CTF, batch processing is the solution when you see:

- A zip containing 500 numbered `.txt` files each holding one Base64 chunk
- A directory of images where one contains a hidden flag (steganography brute-force)
- A packet capture with hundreds of HTTP responses to filter
- A set of encoded strings where you must try multiple decodings and grep for `flag{`
- Log files requiring pattern extraction and frequency analysis

The signal: **volume + uniform structure + single logical operation repeated**.

---

### Core Constructs

#### Looping Over Files

**`for` loop with glob:**

```bash
for f in /path/to/dir/*.txt; do
    echo "Processing: $f"
    cat "$f" | base64 -d
done
```

- `*.txt` — glob expanded by the shell; matches all `.txt` files in the directory
- `"$f"` — always quote variables; prevents word splitting on filenames with spaces
- `base64 -d` — decode Base64 from stdin

**`while read` loop (safer for arbitrary filenames):**

```bash
find . -name "*.enc" -print0 | while IFS= read -r -d '' f; do
    openssl enc -d -aes-256-cbc -in "$f" -out "${f%.enc}.dec" -k "ctfpassword"
done
```

- `find . -name "*.enc" -print0` — finds files recursively; `-print0` separates with null byte instead of newline, safe for filenames with spaces/newlines
- `IFS=` — disables field splitting inside `read`
- `read -r` — raw mode; disables backslash interpretation
- `-d ''` — sets the delimiter to null byte, matching `-print0`
- `"${f%.enc}.dec"` — parameter substitution: strips `.enc` suffix, appends `.dec`

---

#### Parameter Expansion (String Manipulation Without External Tools)

```bash
f="challenge_007.b64.txt"

echo "${f##*/}"        # basename:     challenge_007.b64.txt
echo "${f%.*}"         # strip last ext: challenge_007.b64
echo "${f%%.*}"        # strip all ext: challenge_007
echo "${f/.b64/}"      # replace first: challenge_007.txt
echo "${f//0/O}"       # replace all:   challenge_OO7.b64.txt
echo "${f^^}"          # uppercase:     CHALLENGE_007.B64.TXT
echo "${f:10:3}"       # substring [10..12]: 007
```

These run entirely in the shell process — no `sed`, `awk`, or `python` subprocess overhead.

---

#### Conditionals and File Tests

```bash
for f in files/*; do
    if [[ -f "$f" && -s "$f" ]]; then        # is regular file AND non-empty
        result=$(strings "$f" | grep -oP 'flag\{[^}]+\}')
        if [[ -n "$result" ]]; then
            echo "FOUND in $f: $result"
        fi
    fi
done
```

Common file test operators:

| Operator | Meaning |
| --- | --- |
| `-f` | Regular file |
| `-d` | Directory |
| `-s` | Non-empty file |
| `-r` | Readable |
| `-x` | Executable |
| `-e` | Exists (any type) |

---

#### Arrays for Collecting Results

```bash
declare -a hits=()

for f in dump/*.bin; do
    if strings "$f" | grep -q 'flag{'; then
        hits+=("$f")
    fi
done

echo "Found ${#hits[@]} candidates:"
printf '%s\n' "${hits[@]}"
```

- `declare -a hits=()` — explicit array declaration
- `hits+=("$f")` — appends element
- `${#hits[@]}` — array length
- `printf '%s\n' "${hits[@]}"` — safe multi-element print (handles spaces in names)

---

### Practical CTF Patterns

#### Pattern 1: Decode-and-Grep Pipeline

You have 200 files each containing a Base64 string. One decodes to something containing `flag{`.

```bash
#!/usr/bin/env bash
# decode_grep.sh — decode every .b64 file, grep for flag pattern

INDIR="./encoded"
PATTERN='flag\{[^}]+\}'

for f in "$INDIR"/*.b64; do
    decoded=$(base64 -d < "$f" 2>/dev/null)
    if echo "$decoded" | grep -qP "$PATTERN"; then
        echo "[HIT] $f"
        echo "$decoded" | grep -oP "$PATTERN"
    fi
done
```

- `base64 -d < "$f"` — feeds file as stdin to `base64 -d`; `< "$f"` is a shell redirection (opens file, wires to stdin)
- `2>/dev/null` — suppresses Base64 decode errors (malformed padding) to stderr sink
- `$()` — command substitution; captures stdout into variable
- `-qP` — `-q` suppresses output (exit code only); `-P` enables PCRE regex

---

#### Pattern 2: Parallel Processing with `xargs`

For CPU-bound tasks across many files, parallelize:

```bash
find ./images -name "*.png" -print0 \
    | xargs -0 -P 8 -I {} bash -c 'zsteg "{}" 2>/dev/null | grep -i flag && echo "FILE: {}"'
```

- `-print0` / `-0` — null-delimited pipeline (safe filenames)
- `-P 8` — run up to 8 parallel processes
- `-I {}` — placeholder; `{}` is replaced by each filename
- `bash -c '...'` — each worker spawns its own shell to run the compound command

**Warning:** output from parallel jobs interleaves. For clean output, write per-file result files and aggregate after:

```bash
find ./images -name "*.png" -print0 \
    | xargs -0 -P 8 -I {} bash -c \
      'out=$(zsteg "{}" 2>/dev/null | grep -i flag); [[ -n "$out" ]] && echo "{}: $out" >> results.txt'
```

---

#### Pattern 3: Multi-Stage Pipeline (Decode → Decompress → Extract)

```bash
#!/usr/bin/env bash
# multi_stage.sh — b64 decode → gunzip → extract flag

for f in stage1/*.b64; do
    name="${f##*/}"          # strip directory
    base="${name%.b64}"      # strip extension

    base64 -d < "$f" 2>/dev/null \
        | gunzip 2>/dev/null \
        | strings \
        | grep -oP 'flag\{[^}]+\}' \
        >> found_flags.txt

    echo "Processed: $base"
done

sort -u found_flags.txt
```

Each `|` hands stdout of one process to stdin of the next — no temp files needed. `sort -u` deduplicates at the end.

---

#### Pattern 4: Hash Comparison (File Identity / Integrity Checking)

```bash
#!/usr/bin/env bash
# find_unique.sh — identify files with unique MD5 hashes (one may differ)

declare -A seen=()

for f in files/*; do
    hash=$(md5sum "$f" | awk '{print $1}')
    seen["$hash"]+=" $f"
done

for hash in "${!seen[@]}"; do
    count=$(echo "${seen[$hash]}" | wc -w)
    if [[ $count -eq 1 ]]; then
        echo "UNIQUE FILE (hash=$hash): ${seen[$hash]}"
    fi
done
```

- `declare -A seen=()` — associative array (hash map); keys are MD5 hashes, values accumulate filenames
- `md5sum "$f" | awk '{print $1}'` — extracts only the hash field
- `${!seen[@]}` — expands to all keys of associative array

---

#### Pattern 5: Extracting Byte Ranges (Binary Carving)

```bash
#!/usr/bin/env bash
# carve.sh — extract bytes 512..1023 from each .bin, check for magic bytes

for f in dumps/*.bin; do
    chunk=$(dd if="$f" bs=1 skip=512 count=512 2>/dev/null | xxd -p | tr -d '\n')
    magic="${chunk:0:8}"    # first 4 bytes in hex = 8 hex chars

    case "$magic" in
        89504e47) echo "$f: PNG"  ;;
        ffd8ffe0) echo "$f: JPEG" ;;
        25504446) echo "$f: PDF"  ;;
        *)        echo "$f: Unknown ($magic)" ;;
    esac
done
```

- `dd if="$f" bs=1 skip=512 count=512` — reads exactly 512 bytes starting at byte offset 512; `bs=1` means block size 1 byte, `skip` and `count` operate in blocks
- `xxd -p` — plain hex dump (no address/ASCII columns)
- `tr -d '\n'` — removes newlines from xxd output
- `${chunk:0:8}` — Bash substring: characters 0–7 (first 4 hex bytes)

---

#### Pattern 6: Rename/Reorder Files by Extracted Content

```bash
#!/usr/bin/env bash
# reorder.sh — files contain a sequence number on line 1; rename to seq_NNN.txt

for f in parts/*.txt; do
    seq=$(head -1 "$f" | tr -d '[:space:]')    # read first line, strip whitespace
    if [[ "$seq" =~ ^[0-9]+$ ]]; then
        newname="$(printf 'seq_%03d.txt' "$seq")"
        mv "$f" "parts/$newname"
        echo "Renamed $f -> parts/$newname"
    fi
done
```

- `head -1 "$f"` — prints only first line
- `tr -d '[:space:]'` — strips all whitespace characters
- `=~ ^[0-9]+$` — Bash regex match (no external `grep`); validates pure numeric
- `printf 'seq_%03d.txt' "$seq"` — zero-padded 3-digit formatting

---

#### Pattern 7: Frequency Analysis Across Files

```bash
#!/usr/bin/env bash
# freq.sh — count occurrences of each unique line across all log files

cat logs/*.log \
    | grep -oP '\b\w{8,}\b' \
    | sort \
    | uniq -c \
    | sort -rn \
    | head -20
```

- `cat logs/*.log` — concatenates all logs to stdout
- `grep -oP '\b\w{8,}\b'` — extracts words of 8+ characters (potential tokens/hashes)
- `sort` — mandatory before `uniq` (uniq only collapses adjacent duplicates)
- `uniq -c` — prefixes each unique line with its count
- `sort -rn` — reverse numeric sort (highest count first)
- `head -20` — top 20 results

---

### Error Handling and Robustness

```bash
#!/usr/bin/env bash
set -euo pipefail
# -e: exit immediately on any command failure
# -u: treat unset variables as errors
# -o pipefail: pipeline fails if ANY stage fails (not just last)

trap 'echo "Error on line $LINENO"; exit 1' ERR
# trap: runs handler on ERR signal (non-zero exit from any command)

INDIR="${1:?Usage: $0 <input_dir>}"
# :? — if $1 is unset or empty, print error message and exit
```

**Key Points:**

- Always use `set -euo pipefail` in non-interactive batch scripts
- Quote every variable: `"$f"` not `$f`
- Use `[[ ]]` not `[ ]` — the former is a Bash built-in (faster, supports `=~`, no word splitting surprises)
- Redirect stderr with `2>/dev/null` when a command failing on some inputs is expected

---

### Mermaid: Batch Processing Flow

validinvalidyesnoInput DirectoryGlob / findLoop: for each fileValidate file tests: -f, -s, -rProcess: decode / hash /extractSkip / logResult matches pattern?Collect to array or resultsfilePost-loop: sort,deduplicate, report

---

### Debugging Techniques

```bash
# Trace execution — prints each command before running it
bash -x script.sh

# Dry run — echo commands instead of running
for f in files/*.enc; do
    echo "Would run: openssl enc -d -in '$f'"
done

# Step-by-step: add set -x / set +x around suspect sections
set -x
result=$(some_complex_command "$f")
set +x
```

- `bash -x` — enables xtrace; each expanded command is printed to stderr prefixed with `+`
- The `echo` dry-run pattern is invaluable before running destructive operations (`rm`, `mv`, encryption) on batches

---

### Performance Considerations

| Approach | Speed | Use When |
| --- | --- | --- |
| `for` loop + subprocess per file | Slow | Simple, few files |
| `xargs -P N` | Fast | Independent per-file tasks |
| `awk` / `sed` single pass | Fastest | Text transformation on concatenated input |
| Python subprocess via Bash | Flexible | Complex logic, Bash limitations hit |

[Inference] For fewer than ~100 files with lightweight operations, loop overhead is negligible. For thousands of files or heavy per-file computation (cryptographic operations, image processing), `xargs -P` with core-count parallelism typically reduces wall time proportionally to available cores, though actual speedup depends on I/O bottlenecks.

---

### Complete Worked Example: CTF Batch Decode Challenge

**Scenario:** You receive a directory `challenge/` containing 300 files named `part_000` through `part_299`. Each file contains a hex-encoded string. When decoded and assembled in numeric order, they form a gzip archive containing the flag.

```bash
#!/usr/bin/env bash
set -euo pipefail

INDIR="./challenge"
OUTDIR="./decoded"
FINAL="assembled.gz"

mkdir -p "$OUTDIR"

# Step 1: Decode each hex file to binary
for f in "$INDIR"/part_*; do
    name="${f##*/}"                         # e.g. part_042
    num="${name#part_}"                     # e.g. 042
    xxd -r -p "$f" > "$OUTDIR/$num.bin"    # hex → binary
    echo "Decoded: $name"
done

# Step 2: Assemble in numeric order
# 'sort -n' sorts filenames numerically, not lexicographically
cat $(ls "$OUTDIR"/*.bin | sort -t'/' -k2 -n) > "$FINAL"
# ls + sort gives ordered list; cat concatenates in that order

# Step 3: Decompress and extract flag
gunzip -c "$FINAL" | strings | grep -oP 'flag\{[^}]+\}'
```

**Output:**

```
Decoded: part_000
Decoded: part_001
...
Decoded: part_299
flag{bash_batch_master_1337}
```

- `xxd -r -p` — reverse hex dump (`-r`), plain format (`-p`): converts hex text back to binary
- `ls ... | sort -t'/' -k2 -n` — splits path on `/`, sorts by field 2 (filename) numerically; avoids lexicographic ordering where `part_10` < `part_9`
- `$(...)` in `cat $(...)` — command substitution provides the ordered filename list as arguments to `cat`

---

**Related Topics:**

- Python scripting for CTF automation (pwntools, pycryptodome batch ops)
- `awk` and `sed` for structured text extraction in CTF log analysis
- `find` advanced usage: `-exec`, `-newer`, `-size`, permission filters
- `xargs` deep dive: argument splitting, parallelism, input shaping
- Bash process substitution (`<(cmd)`) for diff and multi-source merging
- `jq` for batch processing JSON-structured CTF outputs
- Binary file inspection: `file`, `binwalk`, `xxd` scripted workflows
- Cron and `inotifywait` for live CTF feed automation
- Scripting with `curl` for automated web challenge interaction