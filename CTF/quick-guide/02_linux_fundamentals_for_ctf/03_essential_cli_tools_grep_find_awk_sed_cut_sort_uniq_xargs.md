This skill is not relevant here — it's for frontend design. Proceeding directly with the CTF content.

---

## Linux CLI Mastery for CTF — grep, find, awk, sed, cut, sort, uniq, xargs

These tools are the backbone of shell-based CTF work. Nearly every category — forensics, OSINT, traffic analysis, reverse engineering, and password cracking — involves processing text, searching files, or chaining data through pipelines. Mastery here translates directly to speed and precision during competitions.

---

### Underlying Concept: Unix Philosophy and Text Streams

Unix tools operate on the principle that programs should do one thing well and communicate through text streams. In CTF, this means:

- Data flows through **stdin → process → stdout**
- Tools are composed with pipes (`|`) and redirections (`>`, `<`, `2>`)
- The shell itself becomes a scripting environment

Every tool covered here reads from stdin or a file and writes to stdout, making them inherently composable. Understanding this lets you build ad hoc analysis pipelines without writing a single Python script.

---

### grep — Pattern Search

#### Concept

`grep` (Global Regular Expression Print) scans input line-by-line and prints lines matching a regular expression. It uses POSIX BRE by default, POSIX ERE with `-E`, and Perl-compatible regex with `-P`.

#### CTF Application

Finding flags, embedded strings, credentials, headers, or patterns in large files, binaries, and directory trees.

#### Syntax and Flags

```bash
grep [OPTIONS] PATTERN [FILE...]
```

| Flag | Meaning |
|------|---------|
| `-r` | Recurse into directories |
| `-i` | Case-insensitive matching |
| `-n` | Show line numbers |
| `-o` | Print only the matching portion, not the whole line |
| `-P` | Perl-compatible regex (enables `\d`, `\w`, lookaheads, etc.) |
| `-a` | Treat binary files as text |
| `-l` | Print only filenames that match, not the lines |
| `-v` | Invert match — print lines that do NOT match |
| `-E` | Extended regex (alternation `|`, `+`, `?` without escaping) |
| `-c` | Count matching lines per file |
| `--include=` | Filter filenames when used with `-r` |
| `-z` | Null-delimited input (useful for filenames with spaces) |

#### Why It Works

`grep` applies the regex as a finite automaton scan per line. The `-o` flag is critical in CTF: it extracts only the matched substring, not the surrounding noise. `-P` enables PCRE which supports complex captures and lookaheads not available in POSIX BRE/ERE.

#### Worked Example

**Scenario:** A forensics challenge gives you a 50MB web server log. You need to extract all Base64-looking strings.

```bash
# Extract candidate base64 strings (4+ chars of base64 alphabet)
grep -oP '[A-Za-z0-9+/]{20,}={0,2}' access.log | sort -u
```

- `-o` — emit only the match, not the full log line
- `-P` — use PCRE for the `{20,}` quantifier and `={0,2}` trailer
- `sort -u` — deduplicate results (piped; covered below)

```bash
# Search recursively for flag format in all files
grep -rna --include="*.txt" -P 'CTF\{[^}]+\}' ./extracted/
```

- `-r` — recurse
- `-n` — show line numbers for context
- `-a` — treat binary files as ASCII text
- `--include="*.txt"` — only scan `.txt` files
- `-P 'CTF\{[^}]+\}'` — match flag pattern

```bash
# Find lines NOT containing "200 OK" (errors only)
grep -v "200 OK" access.log
```

---

### find — Filesystem Search

#### Concept

`find` traverses a directory tree and evaluates expressions against each inode. Unlike `grep`, it operates on filesystem metadata (name, size, permissions, timestamps, type) rather than file content.

#### CTF Application

Locating hidden files, recently modified files, SUID binaries, files with unusual permissions, or files matching specific naming patterns in extracted archives or mounted disk images.

#### Syntax and Flags

```bash
find [PATH] [EXPRESSION]
```

| Expression | Meaning |
|------------|---------|
| `-name "*.log"` | Match filename (case-sensitive glob) |
| `-iname "*.LOG"` | Case-insensitive name match |
| `-type f` | Regular files only (`d` = dirs, `l` = symlinks) |
| `-size +1M` | Files larger than 1 MB (`+` = greater, `-` = less, no prefix = exact) |
| `-mtime -1` | Modified within last 1 day (`-mmin` for minutes) |
| `-perm /4000` | Files with SUID bit set (any of the bits) |
| `-perm 0777` | Exact permission match |
| `-empty` | Empty files or directories |
| `-exec CMD {} \;` | Execute CMD for each result (`{}` is the filename placeholder) |
| `-exec CMD {} +` | Batch execution — passes multiple files at once (faster) |
| `-print0` | Print results null-delimited (safe for filenames with spaces) |
| `-maxdepth N` | Limit recursion to N levels |
| `-not` / `!` | Negate expression |
| `-o` | Boolean OR between expressions |

#### Why It Works

`find` evaluates its expression tree left-to-right with short-circuit logic. Understanding this lets you order expressions by cost: cheap checks (type, name) before expensive ones (content search via `-exec grep`). The `-print0` / `xargs -0` pairing is important for robustness with unusual filenames.

#### Worked Example

**Scenario:** You've mounted a disk image and need to find SUID root binaries, recently modified files, and any file named `flag`.

```bash
# Find SUID binaries (privilege escalation relevance)
find /mnt/image -perm /4000 -type f 2>/dev/null
```

- `/4000` — match if SUID bit is set (octal 4000)
- `2>/dev/null` — suppress permission denied errors

```bash
# Find files modified in the last 10 minutes
find /mnt/image -mmin -10 -type f
```

- `-mmin -10` — modification time less than 10 minutes ago

```bash
# Find any file named "flag" (case-insensitive)
find / -iname "flag" -type f 2>/dev/null
```

```bash
# Find and grep — locate flag strings inside all .php files
find /var/www -name "*.php" -exec grep -l "flag" {} +
```

- `-exec ... {} +` — batch mode; passes multiple files per grep invocation, faster than `\;`

```bash
# Find empty files (potential decoy or placeholder)
find . -empty -type f
```

---

### awk — Pattern-Action Text Processor

#### Concept

`awk` is a full programming language oriented around pattern-action rules. It splits each input line into fields automatically (default delimiter: whitespace). The structure of an `awk` program is:

```
/pattern/ { action }
```

If pattern matches the current line, the action runs. Both are optional: omitting pattern means "all lines"; omitting action defaults to `{ print }`.

**Built-in variables:**

| Variable | Meaning |
|----------|---------|
| `$0` | Entire current line |
| `$1`, `$2`, ... | Fields 1, 2, ... |
| `NF` | Number of fields in current line |
| `NR` | Current line (record) number |
| `FS` | Input field separator (default: whitespace) |
| `OFS` | Output field separator |
| `RS` | Record separator (default: newline) |

#### CTF Application

Extracting specific columns from structured output, computing statistics, transforming data formats, filtering lines by field values, and building inline reports from logs or tool output.

#### Syntax and Flags

```bash
awk [OPTIONS] 'PROGRAM' [FILE...]
```

| Flag | Meaning |
|------|---------|
| `-F ':'` | Set field separator to `:` |
| `-v VAR=val` | Set a variable before execution |
| `-f script.awk` | Read program from file |

#### Why It Works

`awk` tokenizes each line by `FS`, storing fields as `$1..$NF`. Actions execute in a miniature C-like language with associative arrays, arithmetic, string functions, and printf. Its strength is structured data: CSVs, `/etc/passwd`, log files, compiler output.

#### Worked Example

**Scenario:** A network traffic dump has been parsed into a CSV: `timestamp,src_ip,dst_ip,protocol,length`. You want IPs that sent more than 100 packets.

```bash
awk -F ',' 'NR>1 { count[$2]++ } END { for (ip in count) if (count[ip] > 100) print ip, count[ip] }' traffic.csv
```

- `-F ','` — fields split on comma
- `NR>1` — skip header line
- `count[$2]++` — increment associative array keyed by source IP
- `END { ... }` — runs after all lines are processed
- `for (ip in count)` — iterate the associative array

```bash
# Extract username and UID from /etc/passwd
awk -F ':' '{ print $1, $3 }' /etc/passwd
```

- `$1` — username field, `$3` — UID field

```bash
# Print lines where 5th field (size) exceeds 1000
awk '$5 > 1000' access.log
```

```bash
# Sum all values in column 4
awk '{ sum += $4 } END { print sum }' data.txt
```

---

### sed — Stream Editor

#### Concept

`sed` applies editing commands to a stream of text line by line. It maintains a *pattern space* (current line) and an *hold space* (secondary buffer). The most common command is substitution: `s/regex/replacement/flags`.

#### CTF Application

In-place transformation of files, stripping noise from tool output, reformatting data for other tools, and quick regex replacements on the fly without opening an editor.

#### Syntax and Core Commands

```bash
sed [OPTIONS] 'SCRIPT' [FILE...]
```

| Option | Meaning |
|--------|---------|
| `-i` | Edit file in-place (use `-i.bak` to keep a backup) |
| `-n` | Suppress automatic printing (print only on explicit `p`) |
| `-E` | Use extended regex |
| `-e 'cmd'` | Add multiple commands inline |

| Command | Meaning |
|---------|---------|
| `s/pat/rep/` | Substitute first match |
| `s/pat/rep/g` | Substitute all matches on line |
| `s/pat/rep/i` | Case-insensitive substitute |
| `p` | Print the pattern space |
| `d` | Delete (skip) the current line |
| `q` | Quit after this line |
| `y/abc/xyz/` | Transliterate characters |
| `Nd` | Delete line N |
| `/pattern/d` | Delete lines matching pattern |
| `=` | Print current line number |

#### Why It Works

`sed` processes input as a stream: it never loads the whole file into memory. Each line is read into the pattern space, commands are applied, and the pattern space is printed (unless `-n` suppresses it). This makes it memory-efficient for large files common in forensics challenges.

**Backreferences in substitution:**

```
s/\(foo\)\(bar\)/\2\1/   # BRE: swaps "foo" and "bar"
s/(foo)(bar)/\2\1/        # ERE with -E
```

#### Worked Example

**Scenario:** A file contains hex dumps with address prefixes. You want only the hex values, no addresses.

```bash
# Remove leading address like "0x00001234: " from each line
sed -E 's/^0x[0-9a-fA-F]+:\s+//' hexdump.txt
```

- `-E` — extended regex
- `^0x[0-9a-fA-F]+:` — matches the hex address prefix
- `\s+` — trailing whitespace

```bash
# Delete all blank lines
sed '/^\s*$/d' file.txt
```

- `/^\s*$/` — matches lines with only whitespace
- `d` — delete them

```bash
# Extract only lines matching a pattern (like grep -o equivalent)
sed -n '/flag{/p' output.txt
```

- `-n` — suppress default print
- `/flag{/p` — print only matching lines

```bash
# Replace all occurrences of "password" with "[REDACTED]"
sed -i.bak 's/password/[REDACTED]/gi' config.txt
```

- `-i.bak` — edit in-place, backup original as `.bak`
- `g` — all occurrences per line
- `i` — case-insensitive

---

### cut — Column Extractor

#### Concept

`cut` extracts specific byte positions, character positions, or delimited fields from each line. It is simpler and faster than `awk` for straightforward column extraction.

#### CTF Application

Quickly isolating a single field from structured text — IP addresses from a colon-delimited line, usernames from `/etc/passwd`, the Nth column of CSV output — without writing full `awk` programs.

#### Syntax and Flags

```bash
cut [OPTIONS] [FILE...]
```

| Flag | Meaning |
|------|---------|
| `-d 'DELIM'` | Set field delimiter character |
| `-f N` | Extract field N (1-indexed) |
| `-f N,M` | Extract fields N and M |
| `-f N-M` | Extract fields N through M |
| `-f -M` | Fields 1 through M |
| `-f N-` | Fields N through end |
| `-c N-M` | Extract characters N through M (by position) |
| `-b N-M` | Extract bytes N through M |
| `--complement` | Extract everything EXCEPT specified fields |

#### Why It Works

`cut` is a simple field tokenizer. It does not support multi-character delimiters or regex — for that, use `awk -F`. Its value is speed and simplicity in pipelines where the delimiter is a single known character.

#### Worked Example

```bash
# Extract usernames from /etc/passwd (field 1, colon-delimited)
cut -d ':' -f 1 /etc/passwd
```

- `-d ':'` — delimiter is colon
- `-f 1` — first field

```bash
# Extract IP addresses from a log (assuming "IP: 1.2.3.4" format, space-delimited)
grep "IP:" access.log | cut -d ' ' -f 2
```

```bash
# Extract characters 5 through 12 of each line (useful for fixed-width formats)
cut -c 5-12 data.txt
```

```bash
# Extract all fields except field 3
cut -d ',' -f 1,2,4- data.csv
# Alternatively:
cut -d ',' --complement -f 3 data.csv
```

---

### sort — Line Sorter

#### Concept

`sort` orders lines of text. By default it performs a locale-aware lexicographic sort. It supports numeric sort, reverse sort, field-based sort, and stable sort.

#### CTF Application

Ordering IP addresses, timestamps, or word frequencies; preparing input for `uniq`; ranking results from analysis pipelines.

#### Syntax and Flags

```bash
sort [OPTIONS] [FILE...]
```

| Flag | Meaning |
|------|---------|
| `-n` | Numeric sort (compares as numbers, not strings) |
| `-r` | Reverse order |
| `-u` | Unique — discard duplicates (like `sort | uniq`) |
| `-k N` | Sort by field N |
| `-k N,N` | Sort by field N only (not through end of line) |
| `-t CHAR` | Field delimiter |
| `-h` | Human-readable numeric sort (1K < 1M < 1G) |
| `-f` | Case-insensitive sort |
| `-R` | Random shuffle |
| `-s` | Stable sort (preserve original order of equal lines) |
| `-o FILE` | Write output to FILE (allows sorting in-place) |

#### Why It Works

`sort` uses an external merge sort, making it capable of sorting files larger than RAM by spilling to disk. `-k N,N` is important: `-k 2` means "from field 2 to end of line", which may sort on more than you intend. `-k 2,2` sorts strictly on field 2.

#### Worked Example

```bash
# Numeric sort of a list of numbers
sort -n numbers.txt
```

```bash
# Sort by second field (e.g., frequency counts) descending
sort -k 2 -n -r word_counts.txt
```

```bash
# Sort IP addresses correctly (IP sort = 4-field numeric)
sort -t '.' -k1,1n -k2,2n -k3,3n -k4,4n ip_list.txt
```

- `-t '.'` — split on dot
- `-k1,1n` — sort by field 1 numerically, field 1 only

```bash
# Sort a wordlist and remove duplicates for clean input
sort -u wordlist.txt -o wordlist_clean.txt
```

---

### uniq — Duplicate Filter

#### Concept

`uniq` filters adjacent duplicate lines. Because it only compares **adjacent** lines, input almost always needs to be sorted first. It can also count occurrences, making it a simple frequency counter.

#### CTF Application

Deduplicating extracted strings, counting occurrences of IPs, URLs, or tokens in logs, and finding unique entries in large datasets.

#### Syntax and Flags

```bash
uniq [OPTIONS] [INPUT [OUTPUT]]
```

| Flag | Meaning |
|------|---------|
| `-c` | Prefix each line with its count |
| `-d` | Print only duplicate lines (lines that appear more than once) |
| `-u` | Print only unique lines (lines that appear exactly once) |
| `-i` | Case-insensitive comparison |
| `-f N` | Skip first N fields before comparing |
| `-s N` | Skip first N characters before comparing |

#### Why It Works

`uniq` maintains the previous line in memory and compares it to the current one. It only works correctly on sorted input because non-adjacent duplicates are treated as distinct lines.

#### Worked Example

```bash
# Count URL frequency in an access log
awk '{print $7}' access.log | sort | uniq -c | sort -rn | head -20
```

- `awk '{print $7}'` — extract the URL field (field 7 in Common Log Format)
- `sort` — group identical URLs adjacently
- `uniq -c` — count each group
- `sort -rn` — sort by count descending
- `head -20` — top 20 results

```bash
# Show only lines that appear more than once
sort file.txt | uniq -d
```

```bash
# Show only truly unique lines (no duplicates)
sort file.txt | uniq -u
```

---

### xargs — Argument Builder

#### Concept

`xargs` reads items from stdin (newline or null-delimited) and passes them as arguments to a command. It bridges the gap between tools that produce output (find, grep) and commands that expect arguments (not stdin).

#### CTF Application

Applying a command to every result from `find` or `grep`, batch-processing files, running tools on lists, and building parallel execution pipelines.

#### Syntax and Flags

```bash
xargs [OPTIONS] [COMMAND [INITIAL-ARGS]]
```

| Flag      | Meaning                                                |
| --------- | ------------------------------------------------------ |
| `-I {}`   | Replace `{}` with each item (one item per invocation)  |
| `-n N`    | Pass at most N arguments per command invocation        |
| `-P N`    | Run N processes in parallel                            |
| `-0`      | Expect null-delimited input (pair with `find -print0`) |
| `-a FILE` | Read items from FILE instead of stdin                  |
| `-r`      | Don't run command if stdin is empty                    |
| `-t`      | Print each command before executing (verbose/debug)    |
| `-p`      | Prompt before each execution                           |

#### Why It Works

Many commands (`file`, `md5sum`, `strings`, `chmod`) do not read from stdin — they expect filename arguments. `xargs` converts a stream of names into a properly batched argument list. Without `xargs`, you'd need a `while read` loop. The `-0` / `find -print0` pairing handles filenames containing spaces or newlines safely.

#### Worked Example

**Scenario:** You have a directory of extracted files. You want to run `file` on all of them to identify types, and then run `strings` on all ELF binaries.

```bash
# Run 'file' on all files found by find
find ./extracted -type f -print0 | xargs -0 file
```

- `find ... -print0` — null-terminate filenames
- `xargs -0` — consume null-terminated input safely
- `file` — called with a batch of filenames

```bash
# Run strings on each ELF, saving output per file
find . -type f -print0 | xargs -0 -I {} sh -c 'file "{}" | grep -q ELF && strings "{}" > "{}.strings"'
```

- `-I {}` — substitute `{}` with filename
- `sh -c '...'` — run a mini shell pipeline per file
- `grep -q ELF` — silently check if file is ELF
- `&&` — only run strings if file is ELF

```bash
# Compute MD5 of all .bin files in parallel (4 threads)
find . -name "*.bin" -print0 | xargs -0 -P 4 md5sum
```

- `-P 4` — run 4 concurrent `md5sum` processes

```bash
# Delete all .tmp files found by find (safe version)
find /tmp -name "*.tmp" -print0 | xargs -0 -r rm
```

- `-r` — do nothing if find returns nothing (avoids `rm` with no arguments)

---

### Composing Pipelines — The CTF Mindset

The real power emerges when these tools are chained. Here is a reference pipeline pattern for each major CTF task:

**Extract and rank strings from a binary:**
```bash
strings -n 8 binary | sort | uniq -c | sort -rn | head -30
```
- `-n 8` — only strings 8+ characters (reduces noise)
- Count and rank by frequency to surface likely constants, keys, flags

**Find credentials in a web app dump:**
```bash
grep -rPi 'password\s*[=:]\s*\S+' /var/www/ | cut -d ':' -f 2- | sort -u
```
- `-rPi` — recursive, PCRE, case-insensitive
- `cut -d ':' -f 2-` — remove the filename prefix grep adds, keep everything after first colon

**Count unique IPs from a PCAP-parsed log:**
```bash
tshark -r capture.pcap -T fields -e ip.src | sort | uniq -c | sort -rn
```
- Pipe tshark field output directly into the sort/uniq frequency pipeline

**Locate and decode Base64 flags:**
```bash
grep -roa '[A-Za-z0-9+/]\{20,\}=*' dump/ | awk -F ':' '{print $2}' | sort -u | while read b; do
  echo "$b" | base64 -d 2>/dev/null | strings
done
```
- `grep -roa` — recursive, binary-safe, print only match
- `awk -F ':'` — strip filename prefix
- `base64 -d 2>/dev/null` — decode, suppress errors on non-base64
- `strings` — extract printable chars from decoded output

**Find recently modified files and check them:**
```bash
find /challenge -mmin -60 -type f -print0 | xargs -0 file | grep -i "text\|ASCII"
```
- Combines `find` (metadata filter), `xargs` (argument building), and `grep` (content filter)

---

### Regex Quick Reference for CTF

These patterns recur constantly across grep/sed/awk use:

| Pattern | Matches |
|---------|---------|
| `[A-Za-z0-9+/]{20,}={0,2}` | Base64-encoded strings |
| `[0-9a-fA-F]{32}` | MD5 hash |
| `[0-9a-fA-F]{40}` | SHA1 hash |
| `[0-9a-fA-F]{64}` | SHA256 hash |
| `\b(?:\d{1,3}\.){3}\d{1,3}\b` | IPv4 address |
| `CTF\{[^}]+\}` | Generic CTF flag (adjust prefix) |
| `flag\{[0-9a-f_]+\}` | Lowercase hex-style flag |
| `-----BEGIN [A-Z ]+-----` | PEM certificate/key header |
| `[A-Z2-7]+=*` | Base32 (uppercase alpha + 2-7) |

---

### Common Pitfalls and CTF-Specific Traps

**`sort` before `uniq`** — `uniq` only filters adjacent duplicates. Forgetting `sort` first is a frequent bug that produces incorrect counts.

**`-k N` vs `-k N,N` in sort** — `-k 2` sorts from field 2 to end of line (effectively the rest of the line). Use `-k 2,2` to sort on field 2 alone.

**`grep` on binary files** — Without `-a`, `grep` may refuse to search binary files or produce garbled output. Always add `-a` when scanning extracted archives or memory dumps.

**`xargs` and spaces in filenames** — Never pipe plain `find` output to `xargs` without `-print0` / `-0`. A filename with a space breaks the argument list silently.

**`sed -i` without backup** — `-i` modifies the file in-place with no undo. Use `-i.bak` during CTF work to preserve originals, especially on challenge files.

**`cut` vs `awk` for multi-space delimiters** — `cut` treats each delimiter character as a separator; consecutive spaces create empty fields. Use `awk` when the delimiter is "any whitespace run."

---

**Related Topics**

- **Bash scripting fundamentals** — loops, conditionals, functions, and process substitution for building reusable CTF tooling
- **Regular expressions in depth** — PCRE syntax, lookaheads/lookbehinds, named capture groups for complex extraction tasks
- **tr, wc, head, tail, tee** — complementary text-processing tools rounding out the pipeline toolkit
- **xxd, od, hexdump** — hex-level file inspection tools; essential for binary forensics and steganography
- **strings and objdump** — binary analysis CLI tools that feed directly into the pipelines shown here
- **tshark / tcpdump CLI usage** — traffic analysis at the command line; pipelines directly into sort/uniq/awk frequency analysis
- **Bash process substitution** — `<()` and `>()` for piping between tools that expect filenames, not streams
- **jq** — JSON stream processor; the `awk` equivalent for modern web challenge output and API responses
- **Python one-liners from CLI** — `python3 -c` for arithmetic, encoding, and decoding tasks that exceed shell math
- **strace and ltrace basics** — tracing syscalls and library calls, useful when `strings`/`grep` alone don't surface the flag