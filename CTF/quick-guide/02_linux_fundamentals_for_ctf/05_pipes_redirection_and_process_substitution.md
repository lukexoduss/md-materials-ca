## Linux Fundamentals for CTF — Pipes, Redirection, and Process Substitution

### Underlying Concepts

The Unix philosophy treats everything as a file or a stream of bytes. Processes communicate through file descriptors — integer handles that point to open files, sockets, pipes, or terminal devices. Every process inherits three standard file descriptors by default:

| FD | Name | Default Target |
|----|------|---------------|
| 0 | stdin | keyboard |
| 1 | stdout | terminal |
| 2 | stderr | terminal |

Pipes and redirection are mechanisms to rewire these file descriptors at the shell level before a process even starts executing. Process substitution is a Bash extension that creates temporary named pipes (FIFOs) to allow commands to masquerade as file arguments.

Understanding this at the FD level — not just the shell syntax level — is what allows you to construct complex CTF pipelines without guessing.

---

### Redirection

#### Output Redirection

```bash
command > file.txt
command >> file.txt
command 2> errors.txt
command &> all.txt
command 2>&1
```

- `>` — truncates and writes stdout (FD 1) to a file
- `>>` — appends stdout to a file
- `2>` — redirects stderr (FD 2) to a file
- `&>` — redirects both stdout and stderr to a file (Bash shorthand for `2>&1 >file`)
- `2>&1` — duplicates FD 2 to point wherever FD 1 currently points; order matters — `2>&1 > file` is different from `> file 2>&1`

**Key Points:**
- `2>&1` means "make stderr go to the same place stdout is currently going"
- `> file 2>&1` redirects stdout to file first, then stderr joins stdout — both go to file
- `2>&1 > file` redirects stderr to the current stdout (terminal), then stdout to file — stderr still prints to terminal

**CTF relevance:** Many CTF binaries print flags to stderr to foil naive piping. Redirecting stderr is essential.

```bash
./binary 2>&1 | grep flag
./binary > /dev/null 2>&1   # silence everything
./binary 2>/dev/null        # suppress error noise, keep flag output
```

#### Input Redirection

```bash
command < file.txt
command << EOF
data
EOF
command <<< "string"
```

- `<` — feeds a file as stdin
- `<<` — here-document; inline multi-line input until the delimiter
- `<<<` — here-string; feeds a single string as stdin

**Example — feeding a wordlist into a custom checker:**

```bash
./checker < /usr/share/wordlists/rockyou.txt
```

**Example — here-string for quick base64 decode:**

```bash
base64 -d <<< "aGVsbG8gd29ybGQ="
```

**Output:**
```
hello world
```

---

### Pipes

#### Basic Pipe

```bash
command1 | command2
```

A pipe creates an anonymous in-kernel buffer (not a file). The shell connects stdout of `command1` to stdin of `command2` via a `pipe(2)` syscall, then forks both processes to run concurrently. The kernel manages backpressure — if the reader is slow, the writer blocks.

**Key Point:** Both sides of a pipe run as separate subprocesses. Variable assignments inside a pipe do not persist in the parent shell.

**CTF example — extract flag from noisy binary output:**

```bash
./noisy_binary | grep -oP 'flag\{[^}]+\}'
```

- `grep -oP` — `-o` prints only the matching part, `-P` enables Perl-compatible regex

#### Chaining Multiple Pipes

```bash
cat encoded.txt | base64 -d | xxd | grep -i "flag"
```

Each stage processes the stream in sequence. This is the core CTF pipeline pattern.

#### Piping stderr Through a Pipe

The pipe `|` only connects stdout. To include stderr:

```bash
command 2>&1 | grep pattern
```

Or in Bash 4+:

```bash
command |& grep pattern
```

`|&` is shorthand for `2>&1 |`.

---

### Named Pipes (FIFOs)

```bash
mkfifo /tmp/mypipe
command1 > /tmp/mypipe &
command2 < /tmp/mypipe
```

A FIFO is a named pipe that exists in the filesystem. Unlike anonymous pipes, both ends can be opened independently, including from separate terminals or processes. The `&` backgrounds `command1` so it does not block waiting for a reader.

**CTF relevance:** Useful when two processes need to exchange data but cannot be directly piped (e.g., a binary that only reads from a file path, not stdin).

```bash
mkfifo /tmp/payload
python3 exploit.py > /tmp/payload &
./vulnerable_binary /tmp/payload
```

---

### Process Substitution

#### Syntax

```bash
command <(other_command)
command >(other_command)
```

Bash creates a temporary FIFO (or `/dev/fd/N` on Linux) and passes its path as a string argument to `command`. The inner command runs asynchronously, reading or writing through that FIFO.

`<(cmd)` — substitutes a readable file descriptor; `cmd`'s stdout is readable at the given path  
`>(cmd)` — substitutes a writable file descriptor; writes to the path go to `cmd`'s stdin

**Key Point:** The substituted value looks like a file path (`/dev/fd/63`) but is actually a file descriptor. Commands that `stat()` the path or require seekable files may fail. Commands that simply `open()` and `read()` work fine.

#### Practical Example — diff two command outputs without temp files

```bash
diff <(./binary input_a) <(./binary input_b)
```

Without process substitution you would need:

```bash
./binary input_a > /tmp/a
./binary input_b > /tmp/b
diff /tmp/a /tmp/b
```

#### CTF Example — compare decoded outputs

```bash
diff <(base64 -d file1.b64) <(base64 -d file2.b64)
```

#### CTF Example — tee to multiple consumers

```bash
./decoder | tee >(xxd > hex.txt) >(strings > strings.txt) | grep flag
```

- `tee` duplicates stdin to both its stdout and the given file/process
- `>(xxd > hex.txt)` — one copy goes through `xxd` and into `hex.txt`
- `>(strings > strings.txt)` — another copy goes through `strings`
- The main pipe continues to `grep flag`

---

### /dev/stdin, /dev/stdout, /dev/stderr, /dev/fd/N

Linux exposes file descriptors through `/dev/fd/` and the convenience symlinks `/dev/stdin`, `/dev/stdout`, `/dev/stderr`. These allow programs that expect a filename to use a file descriptor instead.

```bash
cat /dev/stdin          # read from your own stdin
openssl enc -d -aes-256-cbc -in /dev/stdin -out /dev/stdout
```

**CTF relevance:** Some CTF binaries check whether their input is a regular file using `fstat`. Passing `/dev/stdin` may bypass naive checks while still allowing piped input. [Inference — actual behavior depends on how the binary performs the check; not guaranteed.]

---

### /dev/null and /dev/zero

```bash
command > /dev/null 2>&1     # discard all output
dd if=/dev/zero bs=1M count=10 | ...  # generate null bytes
```

- `/dev/null` — discards all writes; reads return EOF
- `/dev/zero` — produces an infinite stream of null bytes on read
- `/dev/urandom` — produces cryptographically random bytes (useful for CTF fuzzing)

---

### Combining Patterns: CTF Pipeline Examples

#### Pattern 1 — Decode, crack, extract

```bash
cat challenge.txt | base64 -d | gunzip | strings | grep -i flag
```

Each stage peels one layer. This pattern applies to almost every multi-layer encoding challenge.

#### Pattern 2 — Binary output piped to hex viewer

```bash
./oracle_binary | xxd | less
```

Useful when a binary produces non-printable output and you need to inspect the raw bytes.

#### Pattern 3 — Feed binary input to a program

```bash
python3 -c "import sys; sys.stdout.buffer.write(b'\x00\x41\x42\x0a')" | ./target
```

- `sys.stdout.buffer.write` — writes raw bytes to stdout, bypassing text encoding
- This is the standard way to inject null bytes or non-ASCII bytes via pipe

#### Pattern 4 — Capture both stdout and stderr to separate files while viewing live

```bash
./binary > >(tee stdout.log) 2> >(tee stderr.log >&2)
```

`>(tee stdout.log)` passes stdout through tee (logging to file and passing through), and similarly for stderr.

#### Pattern 5 — While loop reading piped lines

```bash
./generator | while IFS= read -r line; do
    echo "Processing: $line"
done
```

- `IFS=` — prevents leading/trailing whitespace stripping
- `-r` — prevents backslash interpretation
- Critical for CTF automation scripts that process binary output line by line

---

### Subshell Implications for CTF Scripting

Pipes run commands in subshells. This has a concrete consequence:

```bash
./binary | while read line; do
    FLAG="$line"
done
echo "$FLAG"   # prints nothing — FLAG was set in a subshell
```

**Fix using lastpipe (Bash 4.2+):**

```bash
shopt -s lastpipe
./binary | while read line; do
    FLAG="$line"
done
echo "$FLAG"   # now works — last pipe segment runs in current shell
```

Or use process substitution to avoid the subshell entirely:

```bash
while read line; do
    FLAG="$line"
done < <(./binary)
echo "$FLAG"   # works
```

`< <(./binary)` — redirects stdin from the output of `./binary` run via process substitution; the while loop runs in the current shell.

---

### exec for Persistent Redirection

```bash
exec 3>/tmp/log.txt     # open FD 3 for writing
echo "data" >&3         # write to FD 3
exec 3>&-               # close FD 3
```

`exec` with redirection (but no command) rewires file descriptors for the entire remaining shell session. This is useful in CTF bash scripts that need persistent logging or communication channels without spawning subshells.

```bash
exec 5<>/dev/tcp/10.10.10.10/4444   # open TCP connection as FD 5
echo "hello" >&5
cat <&5
```

The `/dev/tcp/host/port` pseudo-device in Bash opens a TCP socket without needing `nc`. This is a common technique in CTF reverse shell one-liners.

---

### Quick Reference Diagram

```mermaid
flowchart LR
    A[Process A stdout FD1] -->|pipe| B[Process B stdin FD0]
    C[Process A stderr FD2] -->|2>&1| A
    D[file.txt] -->|< redirect| B
    E[Process B stdout FD1] -->|> redirect| F[output.txt]
```

---

### Common CTF Mistakes and Fixes

| Mistake | Symptom | Fix |
|--------|---------|-----|
| Forgetting `2>&1` | Flag in stderr not captured | Add `2>&1` before pipe |
| Variable lost after pipe | Script variable empty after loop | Use `< <(cmd)` or `shopt -s lastpipe` |
| Binary needs seekable file | Process substitution fails | Use temp file or named pipe |
| Null bytes break `read` | Loop stops early | Use `while IFS= read -r -d '' line` or Python |
| Buffering delays output | Pipeline appears to hang | Use `stdbuf -oL` or `unbuffer` |

**stdbuf example:**

```bash
stdbuf -oL ./binary | grep flag
```

- `-oL` — set stdout to line-buffered mode; output is flushed after each newline rather than waiting for a full buffer, preventing the pipeline from appearing to hang on programs that buffer stdout when not connected to a terminal

---

**Related Topics**
- `awk`, `sed`, `tr`, and `cut` for stream processing in CTF pipelines
- Bash scripting for CTF automation — loops, conditionals, arrays
- `xargs` and parallel execution for brute-force scripting
- `/dev/tcp` and `/dev/udp` for Bash-native socket communication
- `strace` and `ltrace` — tracing syscalls and library calls involving file descriptors
- Python `subprocess` and `pwnlib.tubes` for replacing shell pipelines in exploit scripts
- Signal handling and process groups in multi-process CTF scripts
- `socat` as a supercharged `nc` for complex I/O redirection scenarios