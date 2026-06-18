## Linux Fundamentals for CTF — Shell Scripting: Bash Basics, Conditionals, Loops, Functions

### Underlying Concepts

A Bash script is an ordered sequence of shell commands interpreted line by line by `/bin/bash`. The interpreter is not a compiler — there is no separate compilation phase. Each line is parsed, expanded, and executed in order. Understanding the execution model matters for CTF scripting because errors are often caused by expansion order, word splitting, or subshell scoping rather than logic errors.

Bash is dynamically typed and untyped by default — every variable is a string unless declared otherwise with `declare`. Arithmetic happens in a separate evaluation context. This design, inherited from the original Bourne shell, produces surprising behavior that CTF challenges occasionally exploit directly (jail escapes, wildcard injection, command injection via unquoted variables).

---

### Script Anatomy and Execution Model

```bash
#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'
```

- `#!/usr/bin/env bash` — shebang; instructs the kernel to invoke `bash` as the interpreter; using `env` locates `bash` via `PATH` rather than hardcoding `/bin/bash`, which may differ across systems
- `set -e` — exit immediately if any command returns a non-zero exit code
- `set -u` — treat unset variables as errors; prevents silent bugs from typos in variable names
- `set -o pipefail` — a pipeline's exit code is the last non-zero exit code among its commands, not just the last command; without this, `false | true` returns 0
- `IFS=$'\n\t'` — restricts word splitting to newlines and tabs; prevents accidental splitting on spaces in filenames or output

**Key Point:** `set -euo pipefail` is the standard defensive header for CTF automation scripts. Omitting it causes scripts to silently continue past failed commands.

---

### Variables

```bash
name="value"
echo "$name"
echo "${name}"
echo "${name:-default}"
echo "${name:+alternate}"
echo "${#name}"
echo "${name:2:4}"
echo "${name/old/new}"
echo "${name^^}"
echo "${name,,}"
```

- `"$name"` — always quote variable references to prevent word splitting and glob expansion
- `${name}` — explicit delimiters; required when the variable name is adjacent to other characters: `${name}suffix`
- `${name:-default}` — use `default` if `name` is unset or empty
- `${name:+alternate}` — use `alternate` if `name` is set and non-empty; use empty string otherwise
- `${#name}` — length of the string
- `${name:2:4}` — substring starting at offset 2, length 4
- `${name/old/new}` — replace first occurrence of `old` with `new`; `${name//old/new}` replaces all
- `${name^^}` — uppercase all characters; `${name,,}` lowercases all

#### Arrays

```bash
arr=("alpha" "beta" "gamma")
echo "${arr[0]}"
echo "${arr[@]}"         # all elements, each as separate word
echo "${#arr[@]}"        # count
echo "${arr[@]:1:2}"     # slice: elements 1 and 2

for item in "${arr[@]}"; do
    echo "$item"
done
```

**Key Point:** Always use `"${arr[@]}"` (quoted, with `@`) to iterate arrays. `${arr[*]}` joins all elements into one string. `${arr[@]}` without quotes triggers word splitting on each element.

#### Associative Arrays

```bash
declare -A map
map["key1"]="val1"
map["key2"]="val2"
echo "${map[key1]}"
for key in "${!map[@]}"; do
    echo "$key => ${map[$key]}"
done
```

`declare -A` — required to declare an associative array; without it, Bash treats the variable as an indexed array and ignores string keys.

---

### Arithmetic

```bash
x=5
y=$((x * 3 + 2))
((x++))
((x += 10))
echo $((16#ff))     # hex to decimal: 255
echo $((2**8))      # exponentiation: 256
```

- `$(( ))` — arithmetic expansion; evaluates and substitutes the result as a string
- `(( ))` — arithmetic command; evaluates but does not substitute; returns exit code 0 if result is non-zero, 1 if zero — used in conditionals
- `16#ff` — Bash base notation: `base#number`

**CTF use case — compute XOR key:**

```bash
plain=0x41
cipher=0x62
key=$(( plain ^ cipher ))
printf "Key: 0x%x\n" "$key"
```

---

### Conditionals

#### test, [ ], and [[ ]]

```bash
[ -f file.txt ]         # file exists and is a regular file
[ -d /tmp/dir ]         # directory exists
[ -z "$var" ]           # string is empty
[ -n "$var" ]           # string is non-empty
[ "$a" = "$b" ]         # string equality
[ "$a" != "$b" ]        # string inequality
[ "$a" -eq "$b" ]       # integer equality
[ "$a" -lt "$b" ]       # integer less-than
```

`[[ ]]` is a Bash keyword (not a command) and is preferred:

```bash
[[ -f file.txt ]]
[[ "$var" == pattern* ]]    # glob matching on right side
[[ "$var" =~ ^[0-9]+$ ]]   # regex matching with =~
[[ -f a && -f b ]]          # logical AND inside [[ ]]
```

**Key Points:**
- `[ ]` is POSIX `test`; it is a command and subject to word splitting — always quote variables inside it
- `[[ ]]` is a Bash keyword; no word splitting inside, supports `&&`, `||`, `=~`, and glob on the right side
- `=~` — right-hand side is an ERE (extended regular expression); do not quote the regex or it becomes a literal string match

#### if / elif / else

```bash
if [[ "$status" -eq 0 ]]; then
    echo "success"
elif [[ "$status" -eq 1 ]]; then
    echo "partial"
else
    echo "failed"
fi
```

#### case

```bash
case "$filetype" in
    *.png|*.jpg)
        echo "image"
        ;;
    *.pcap)
        echo "capture"
        ;;
    *)
        echo "unknown"
        ;;
esac
```

`case` is cleaner than chained `elif` for matching against patterns. Each pattern is a glob. `|` separates alternatives. `;;` terminates a branch. `;&` falls through to the next branch (Bash 4+).

**CTF use case — dispatch by file magic:**

```bash
magic=$(file -b "$1")
case "$magic" in
    *gzip*)   gunzip -c "$1" ;;
    *base64*) base64 -d "$1" ;;
    *ELF*)    strings "$1" | grep flag ;;
    *)        cat "$1" ;;
esac
```

---

### Loops

#### for — range and list

```bash
for i in {1..10}; do
    echo "$i"
done

for i in $(seq 1 100); do
    echo "$i"
done

for file in *.txt; do
    echo "Processing $file"
done
```

- `{1..10}` — brace expansion; generates a list at parse time; supports `{start..end..step}` e.g. `{0..100..5}`
- `seq 1 100` — command substitution; generates numbers at runtime; supports non-integer steps
- `*.txt` — glob expansion; if no files match and `nullglob` is not set, the literal `*.txt` is passed — always check

#### C-style for loop

```bash
for ((i=0; i<256; i++)); do
    printf "\\x$(printf '%02x' $i)" | ./oracle
done
```

This is the standard pattern for brute-forcing a single-byte key range.

#### while

```bash
while IFS= read -r line; do
    echo "Line: $line"
done < input.txt

while IFS= read -r line; do
    echo "Line: $line"
done < <(./generator)
```

- `IFS=` — clear IFS for this read; prevents stripping leading/trailing whitespace
- `-r` — raw mode; backslashes are not treated as escape characters
- `< <(./generator)` — redirect from process substitution; loop runs in current shell, not a subshell, so variables persist after the loop

#### Reading binary-safe output

Standard `read` stops at null bytes. For binary output:

```bash
while IFS= read -r -d '' chunk; do
    process "$chunk"
done < <(./binary_producer)
```

`-d ''` — sets the delimiter to null byte `\0`; reads null-delimited records instead of newlines.

#### until

```bash
until [[ -f /tmp/flag.txt ]]; do
    sleep 0.5
done
cat /tmp/flag.txt
```

`until` loops while the condition is false (inverse of `while`). Useful for polling in CTF automation.

#### Loop control

```bash
for i in {1..100}; do
    result=$(./check "$i")
    if [[ "$result" == *"flag"* ]]; then
        echo "Found at $i: $result"
        break
    fi
done

for file in *.bin; do
    [[ -s "$file" ]] || continue    # skip empty files
    process "$file"
done
```

- `break` — exit the innermost loop; `break 2` exits two levels
- `continue` — skip to next iteration; `continue 2` skips to next iteration of the outer loop

---

### Functions

```bash
decrypt() {
    local input="$1"
    local key="$2"
    echo "$input" | openssl enc -d -aes-256-cbc -k "$key"
}

result=$(decrypt "ciphertext" "password")
```

- `local` — scopes the variable to the function; without `local`, all variables are global
- `"$1"`, `"$2"` — positional parameters; `$0` is the function name (or script name when outside a function)
- `$@` — all arguments as separate words; `$*` joins them with the first character of IFS
- `$#` — number of arguments

#### Return values

Bash functions return an exit code (0–255), not a value. To return data, use command substitution or a global variable:

```bash
get_flag() {
    local data="$1"
    FLAG=$(echo "$data" | base64 -d | strings | grep -oP 'flag\{[^}]+\}')
}

get_flag "$(cat encoded.txt)"
echo "$FLAG"
```

Or print to stdout and capture:

```bash
decode_layer() {
    echo "$1" | base64 -d
}

result=$(decode_layer "aGVsbG8=")
```

#### Default arguments and validation

```bash
run_exploit() {
    local host="${1:-localhost}"
    local port="${2:-4444}"

    if [[ -z "$host" || -z "$port" ]]; then
        echo "Usage: run_exploit <host> <port>" >&2
        return 1
    fi

    nc "$host" "$port"
}
```

#### Recursive functions

```bash
decode_recursive() {
    local data="$1"
    local depth="${2:-0}"

    if (( depth > 20 )); then
        echo "$data"
        return
    fi

    if echo "$data" | base64 -d &>/dev/null 2>&1; then
        decode_recursive "$(echo "$data" | base64 -d)" $((depth + 1))
    else
        echo "$data"
    fi
}
```

**Key Point:** Bash has no tail-call optimization. Deep recursion [Inference] is likely to hit stack limits or become slow for large depths; prefer iterative loops for depth > ~100.

---

### Exit Codes and Error Handling

```bash
command || { echo "command failed" >&2; exit 1; }
command && echo "success"

if ! command; then
    echo "failed" >&2
fi
```

- `||` — execute right side only if left side returns non-zero
- `&&` — execute right side only if left side returns zero
- `{ }` — group commands; the braces execute in the current shell (unlike `( )` which creates a subshell)
- `!` — negate exit code; `! command` returns 0 if command fails, 1 if it succeeds

**Trap for cleanup:**

```bash
TMPFILE=$(mktemp)
trap 'rm -f "$TMPFILE"' EXIT

./binary > "$TMPFILE"
grep flag "$TMPFILE"
```

`trap 'cmd' SIGNAL` — executes `cmd` when the given signal is received. `EXIT` fires on any exit, including errors. Essential for cleaning up temp files in CTF scripts.

---

### String Processing Patterns

```bash
# Extract between delimiters
line="prefix:flag{abc123}:suffix"
flag="${line#*flag\{}"          # remove prefix up to and including "flag{"
flag="${flag%\}*}"              # remove from "}" onward
echo "$flag"                    # abc123
```

- `${var#pattern}` — remove shortest match of pattern from the front
- `${var##pattern}` — remove longest match from the front
- `${var%pattern}` — remove shortest match from the end
- `${var%%pattern}` — remove longest match from the end

**CTF use — strip wrapper from flag:**

```bash
raw="CTF{s3cr3t_k3y}"
inner="${raw#CTF\{}"
inner="${inner%\}}"
echo "$inner"    # s3cr3t_k3y
```

---

### Complete CTF Automation Script Pattern

```bash
#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:?Usage: $0 <target_ip>}"
PORT=8080
WORDLIST="/usr/share/wordlists/rockyou.txt"
OUTDIR=$(mktemp -d)
trap 'rm -rf "$OUTDIR"' EXIT

log() { echo "[*] $*" >&2; }
die() { echo "[!] $*" >&2; exit 1; }

fetch_challenge() {
    local url="http://${TARGET}:${PORT}/challenge"
    curl -sf "$url" || die "Failed to fetch challenge from $url"
}

try_password() {
    local password="$1"
    local response
    response=$(curl -sf -X POST \
        -d "password=${password}" \
        "http://${TARGET}:${PORT}/login") || return 1
    echo "$response" | grep -q "flag" && echo "$response"
}

main() {
    log "Fetching challenge..."
    local challenge
    challenge=$(fetch_challenge)
    log "Challenge: $challenge"

    log "Starting brute force..."
    while IFS= read -r password; do
        result=$(try_password "$password") || continue
        if [[ -n "$result" ]]; then
            log "Password found: $password"
            echo "$result" | grep -oP 'flag\{[^}]+\}'
            exit 0
        fi
    done < "$WORDLIST"

    die "No password found"
}

main "$@"
```

**Key structural choices:**
- `${1:?msg}` — positional parameter with error message; script exits with the message if `$1` is unset
- All logic in `main()` — keeps global scope clean
- `log()` writes to stderr; `die()` exits with error; stdout is reserved for actual output (flags)
- `try_password` returns non-zero on curl failure, allowing `|| continue` to skip without killing the script under `set -e`

---

### Bash Quirks Relevant to CTF Jail Escapes

Some CTF challenges restrict which characters or commands are available in a Bash environment. Understanding expansion order enables bypasses:

```bash
# Command from variable
cmd="cat /flag"
$cmd

# Command from array
a=(c a t)
"${a[*]}" /flag

# Glob-based command execution (if /bin/cat exists)
/???/??t /flag        # matches /bin/cat

# Arithmetic to generate characters
printf "\\$(printf '%03o' 99)"   # prints 'c' (ASCII 99)

# Here-string without echo
: <<< "$(cat /flag)"    # reads flag into shell (output suppressed, but useful in some contexts)
```

[Inference — whether specific bypass techniques succeed in a given jail depends entirely on what restrictions are applied; these are patterns to recognize, not guaranteed methods.]

---

**Related Topics**
- `awk` as a scripting language — field processing, arithmetic, associative arrays in one-liners
- `sed` for stream editing — substitution, deletion, address ranges in CTF pipelines
- Python scripting for CTF — replacing Bash when binary data, sockets, or complex logic is needed
- `xargs` and `parallel` — parallelizing brute-force loops
- Bash jail escapes — restricted shells, `rbash`, character filtering, glob injection
- `pwntools` scripting — `process()`, `remote()`, `sendline()`, `recvuntil()` as structured replacements for Bash socket scripts
- `expect` scripting — automating interactive programs that cannot be piped
- Signal handling and job control — `trap`, `wait`, `bg`, `fg` in multi-process CTF automation