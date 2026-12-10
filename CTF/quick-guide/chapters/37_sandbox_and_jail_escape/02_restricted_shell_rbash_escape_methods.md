## Restricted Shell (rbash) Escape Methods

### Underlying Concept

A restricted shell (`rbash`, or bash invoked with `-r`/`--restricted`) is a mode of Bash that disables a specific set of operations after the shell starts, rather than implementing a genuine sandbox at the OS/kernel level. Restricted mode is enforced entirely inside the Bash interpreter itself, by disabling certain builtin behaviors: changing directories (`cd`), modifying `PATH`, `SHELL`, or `ENV` variables, using command names containing `/`, redirecting output with `>`, `>>`, and a few others.

The core weakness underlying nearly every rbash escape is that **restricted mode only limits what the shell interpreter itself will directly do — it does not limit what any program executed by that shell can do**, and it does not limit ways of reaching a different, non-restricted shell or interpreter. If an attacker can get *any* other program to execute a command on their behalf — a text editor, a pager, an interpreter with shell-out functionality — that program runs without rbash's restrictions, because the restriction is a property of the specific bash process, not of the user's OS-level permissions.

[Inference] This characterization follows from how restricted shell mode is commonly described in Bash documentation and CTF writeups as an application-layer restriction rather than a kernel-level sandboxing mechanism; I have not independently verified every specific behavioral claim against Bash source code, so treat implementation specifics as something to confirm against the actual `bash` man page or source for the version in use.

### Recognizing the Challenge

An rbash-style challenge typically presents as:

- SSH or local shell access that immediately drops you into a shell where `cd`, `export PATH=`, or running binaries by full path fails with a restriction error
- A shell prompt that behaves mostly normally but silently or explicitly rejects certain commands
- A limited `PATH` pointing only to a small set of allowed binaries in a specific directory

[Unverified] I cannot verify the exact error message text bash produces in restricted mode without checking a live bash instance or its documentation directly; error message wording may differ across bash versions and should be confirmed against the target rather than assumed.

### Escape Category 1: Shell-Out From an Allowed Program

**Technique**: Many common Unix utilities have a built-in ability to spawn a subshell or execute arbitrary commands, originally intended as a convenience feature (e.g., running a shell command without leaving a pager or editor). If any such program is reachable via the restricted shell's `PATH`, invoking its shell-out functionality produces a new, non-restricted shell process.

**Examples of programs with shell-out capability**:

- `vi`/`vim` — `:!/bin/sh` from command mode
- `less`/`more` — `!/bin/sh` while viewing a file
- `awk` — `awk 'BEGIN {system("/bin/sh")}'`
- `find` — `find . -exec /bin/sh \;`
- `python`/`perl`/other interpreters, if reachable — `os.system('/bin/sh')` or equivalent

**Why it works at a low level**: The restriction lives in the rbash process itself, specifically in how it validates commands before executing them (checking for `/` in command names, refusing to modify certain variables, etc.). Once rbash calls `fork()`/`exec()` to run an *allowed* program like `vi`, that new process is a completely separate process image running with the user's normal permissions and is not itself bash — it has no knowledge of or inheritance from rbash's internal restriction flags. Anything that program does, including spawning its own child shell via `system()` or `exec()`, is entirely outside rbash's control.

[Inference] This is a reasoned explanation based on standard process model behavior (fork/exec creating an independent process not bound by the parent shell's internal interpreter state); I have not verified this against bash's specific internal restriction implementation source code.

### Escape Category 2: Environment and PATH Manipulation via Allowed Vectors

**Technique**: Restricted bash blocks *direct* assignment to `PATH`, `SHELL`, and `ENV` from within the interactive shell, but this protection can sometimes be bypassed if:

- A script or startup file executed by the rbash session (e.g., something sourced before restriction is fully applied) sets these variables
- An allowed command accepts environment variable overrides as part of its invocation syntax (e.g., `env VAR=value command`, if `env` itself is reachable)
- SSH is used to connect with a forced command or environment override that executes before rbash's restrictions take effect (`ssh user@host -t "command"`, if the SSH configuration allows arbitrary command execution rather than routing everything through the restricted shell)

**Why it works**: Restricted mode is typically only fully enforced from the point the shell finishes its startup sequence — behavior during startup file sourcing (`.bashrc`, `.bash_profile`, or equivalent) can differ, and if any part of that startup sequence is user-writable or influenced by user-supplied environment variables, it may be possible to inject commands that run before restrictions are locked in. [Unverified] I cannot verify the exact ordering/timing of when bash applies restricted-mode enforcement relative to startup file sourcing without checking bash source or documentation directly for the specific version involved; this varies by configuration and should not be assumed without testing.

### Escape Category 3: Abusing Allowed Binaries With File-Write or Exec Primitives

**Technique**: Even without a direct shell-out, some binaries reachable in a restricted `PATH` allow writing new files or overwriting existing ones (which restricted bash blocks via redirection operators like `>`, but which the *binary itself* is not prevented from doing internally), or allow specifying an alternate binary to execute as a sub-process.

**Examples**:

- `scp`/`rsync` with certain flag combinations historically allowing local command execution or arbitrary file placement, if reachable
- `tar` with `--checkpoint-action=exec=` allowing command execution during archive processing
- Text editors saving a modified `PATH` script that gets picked up if the restricted `PATH` directory itself is writable

**Why it works**: Each of these is an example of restricted bash correctly blocking its *own* redirection/execution syntax while having no visibility into or control over what an allowed external binary does internally with its own file I/O or subprocess logic. The restriction is syntactic (blocking certain shell operators and builtins), not semantic (it doesn't understand or prevent equivalent behavior achieved through a different program's independent functionality).

[Inference] This is a generalized pattern reasoned from the nature of restricted-mode enforcement being interpreter-level rather than OS-level; specific binary behaviors (e.g., whether a particular `tar` or `rsync` version supports a given flag) are version-dependent and [Unverified] without checking that specific binary's documentation or man page.

### Worked Example Pattern

1. Confirm you're in a restricted shell — attempt `cd /tmp` or `export PATH=/bin:$PATH` and observe the rejection
2. Enumerate the allowed `PATH` and reachable binaries — restricted shells commonly place allowed binaries in a single directory (e.g., `echo $PATH`, then list that directory's contents if readable)
3. Check each reachable binary against known shell-out capability categories above
4. If a text editor or pager is reachable, attempt its shell-escape syntax first, since this is typically the most reliable single technique when available
5. Once a non-restricted shell process is spawned, confirm restriction is actually lifted (attempt `cd`, `export PATH=`, or running a binary by absolute path) before proceeding further in the CTF objective

### Diagram: Restriction Boundary and Escape Points

```mermaid
flowchart TD
    A[rbash session: restricted PATH, no cd, no PATH edit] --> B{Reachable allowed binary}
    B -->|Editor/pager with shell-out| C["Spawn /bin/sh via :! or !"]
    B -->|Interpreter reachable| D["system()/exec() call from within interpreter"]
    B -->|find/awk/tar with exec option| E["Exec primitive within binary's own logic"]
    C --> F[New unrestricted shell process]
    D --> F
    E --> F
    F --> G[cd, PATH edit, absolute path execution all succeed]
```

### Key Points

- I cannot verify the exact restricted-mode behavior of any specific bash version without checking that version's documentation or source directly — [Unverified] general mechanisms described here reflect commonly cited CTF/security documentation patterns, not a single confirmed authoritative source covering every bash version
- The foundational reason rbash escapes are possible is that restriction enforcement is interpreter-level, not OS/kernel-level — [Inference] this is a single reasoned conclusion, stated once, not chained further into additional unverified sub-claims
- Whether any specific binary (vi, awk, find, tar, rsync, etc.) is reachable and exploitable in a given rbash environment depends entirely on that environment's specific `PATH` configuration — [Unverified] I have no way to confirm which binaries are present or exploitable without direct access to the target environment
- No claim in this document should be read as a guarantee that any listed technique will succeed against a specific target; behavior depends on shell version, configured `PATH`, binary versions, and system-specific hardening, none of which I can verify from here
- I am not able to independently confirm bash's internal source-level implementation of restricted mode enforcement; explanations above are based on commonly described behavior patterns in security documentation, presented as [Inference] where reasoning is involved

### Related Topics

- GTFOBins-style enumeration of Unix binaries with privilege escalation or shell-escape functionality (a closely related but distinct reference resource commonly used in CTF/pentest contexts)
- SUID/SGID binary abuse for privilege escalation, adjacent to but distinct from restricted shell escape
- chroot jail escape techniques (a different, filesystem-namespace-based restriction category)
- Python and other language sandbox/jail escape (object-model traversal, distinct mechanism from shell restriction bypass)
- Linux capabilities and namespace isolation as OS-level alternatives to application-level shell restriction