## Seccomp and AppArmor Bypass via Allowed Syscalls

### Underlying Concept: Allowlists and Their Gaps

Seccomp (secure computing mode) and AppArmor are Linux Security Modules (LSMs) and kernel filtering mechanisms that restrict what a process can do beyond standard discretionary permissions. They operate on different layers:

- **Seccomp** filters at the syscall level. A seccomp-bpf profile defines which syscalls a process may invoke, often with argument-level filtering. If a syscall is not on the allowed list (or is explicitly blocked), the kernel denies it — typically returning `EPERM` or killing the process, depending on the configured action.
- **AppArmor** is a path-based mandatory access control (MAC) system. It restricts what files, capabilities, and network operations a process may perform, defined per-binary via profiles.

A bypass in this category does not mean defeating the filter directly — it means finding a syscall or capability combination that the profile *permits* but that was not anticipated to be dangerous in combination. This is fundamentally a policy-completeness problem: the profile author's mental model of "safe syscalls" may not account for how those syscalls interact with each other or with the container's remaining kernel exposure.

### Recognizing the Challenge

CTF challenges in this category typically present as:

- A container or sandboxed process with a **custom, restrictive seccomp profile** explicitly shown to the player (e.g., a JSON allowlist file) or discoverable via `/proc/self/status`.
- A description implying "the sandbox blocks most syscalls but you still have RCE" or "escape this jail using only the following syscalls."
- An AppArmor profile provided or referenced (e.g., `aa-status`, or a `.profile` file included in challenge files).
- A binary that clearly cannot call standard escape syscalls like `execve` directly, forcing indirect technique discovery.

**Detection commands inside the sandboxed process:**

```bash
cat /proc/self/status | grep Seccomp
```

A `Seccomp` value of `2` indicates a seccomp-bpf filter is active (`0` = disabled, `1` = strict mode). [Unverified — I cannot confirm this mapping applies identically across all kernel versions without checking the specific kernel's `seccomp.h` definitions in that environment.]

```bash
aa-status
cat /proc/self/attr/current
```

`aa-status` (if available and permitted) lists loaded AppArmor profiles and their enforcement mode. `/proc/self/attr/current` shows the AppArmor profile and mode (`enforce` or `complain`) applied to the current process. [Unverified — availability of `aa-status` inside a restricted sandbox depends on what tools were left accessible, which varies per challenge.]

If the seccomp profile itself is provided as a challenge file (common in well-designed CTFs), inspect it directly:

```bash
cat seccomp_profile.json
```

Look for the `"defaultAction"` field and the `"syscalls"` allowlist array — this defines the complete permitted surface.

### Technique 1: Syscall Allowlist Gap Analysis

**What it is:** Given an explicit allowlist, the core task is identifying which permitted syscalls, in combination, provide equivalent capability to a blocked one.

**Why it works at a low level:** Many dangerous operations can be achieved through multiple syscall paths. If a profile blocks `execve` but permits `ptrace`, `process_vm_writev`, or `mmap` with `PROT_EXEC`, code execution may still be achievable without ever calling the blocked syscall directly.

**Worked example pattern:**

Assume a profile blocks `execve` and `execveat`, but permits `open`, `mmap`, `mprotect`, and `write`. This combination allows manually mapping and executing a payload:

```c
// Pattern, not verified against a specific target environment
int fd = open("/proc/self/mem", O_RDWR);
void *mem = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, offset);
mprotect(mem, size, PROT_READ | PROT_WRITE | PROT_EXEC);
memcpy(mem, shellcode, shellcode_len);
((void(*)())mem)();
```

- `mmap` with `PROT_EXEC` in the allowed set means the profile author blocked the "obvious" execution syscall (`execve`) but did not consider that memory can still be marked executable and jumped into directly.
- `mprotect` toggling a page to executable after writing shellcode into it is the standard technique whenever `execve`-family calls are blocked but memory-protection syscalls remain open.

[Inference] Whether this specific combination succeeds in a given challenge depends entirely on which syscalls that challenge's profile actually permits — this is a general pattern, not a claim about any specific environment's behavior.

### Technique 2: `ptrace`-Based Escape

**What it is:** If `ptrace` is permitted (a common oversight since it's frequently needed for legitimate debugging tools), a sandboxed process can attach to another process — potentially one running outside the seccomp filter's scope, such as a process in a different PID namespace context or one visible if `hostPID`/shared PID namespace conditions apply (see prior pod-escape material).

**Why it works at a low level:** `ptrace` grants the calling process the ability to read/write the target's memory and registers, and to control its execution. A seccomp filter restricts syscalls made by the *attached* process, not necessarily syscalls made *through* `ptrace` manipulation of a different, unfiltered process.

**Detection:**

```bash
grep ptrace seccomp_profile.json
```

**Exploitation pattern:**

```bash
strace -p <pid>
```

If `strace` (which relies on `ptrace`) succeeds against a process outside the current seccomp scope, memory inspection and potentially injection become possible via manual `ptrace(PTRACE_POKETEXT, ...)` calls.

I cannot verify that any specific target process will be attachable — this depends on `CAP_SYS_PTRACE`, the kernel's `yama.ptrace_scope` sysctl setting, and PID namespace configuration, none of which can be assumed without inspecting the actual environment. [Unverified]

### Technique 3: AppArmor Path-Based Bypass

**What it is:** Because AppArmor is path-based rather than inode-based, it can be circumvented through path manipulation techniques that resolve to a restricted file via a route the profile did not explicitly restrict.

**Why it works at a low level:** An AppArmor rule like `deny /etc/shadow r,` restricts the literal path `/etc/shadow`. If the process has access to `/proc/*/root/` (a symlink to a process's filesystem root, viewable through its own procfs entry) or can create hardlinks/bind-mounts that expose the same inode under a different path, the profile's path-matching logic may not recognize the alternate route as the same restricted resource.

**Example pattern:**

```bash
ls -la /proc/self/root/etc/shadow
cat /proc/self/root/etc/shadow
```

[Inference] Whether this specific path bypasses a given AppArmor profile depends on how that profile's rules were written (e.g., whether `/proc/**` access is also restricted) — this is not a general guarantee against all AppArmor configurations.

**Symlink/bind-mount pattern:**

```bash
mount --bind /etc/shadow /tmp/shadow_copy
cat /tmp/shadow_copy
```

This requires `CAP_SYS_ADMIN` for the bind mount itself, meaning this technique is more relevant when AppArmor confinement coexists with a capability set that shouldn't logically be present alongside strict path confinement — itself a sign of policy-gap misconfiguration.

### Technique 4: Signal and IPC Syscall Abuse

**What it is:** Syscalls related to signals (`kill`, `tgkill`) or inter-process communication (`shmget`, `shmat`, message queues) are sometimes left in allowlists because they appear benign in isolation, but can be leveraged to interfere with or manipulate processes outside the immediate sandbox scope if namespace isolation is also weak.

**Why it works at a low level:** `kill`/`tgkill` sending signals to a process the sandboxed process has permission to signal (same UID, or shared PID namespace) can, in specific circumstances, disrupt a monitoring or supervisor process, or — in combination with a race condition — interrupt a privileged operation mid-execution. [Speculation] Any claim that signal-based interruption reliably produces exploitable state corruption is highly dependent on the specific supervisor code's signal handling and cannot be treated as a general technique without a concrete vulnerable target.

### Diagram: Bypass Reasoning Flow

```mermaid
flowchart TD
    A[Obtain seccomp/AppArmor profile] --> B[Enumerate allowed syscalls<br/>and permitted paths]
    B --> C{execve family blocked<br/>but mmap+mprotect allowed?}
    C -- Yes --> D[Manual shellcode mapping<br/>+ PROT_EXEC toggle]
    C -- No --> E{ptrace permitted?}
    E -- Yes --> F[Attach to unfiltered<br/>process, manipulate memory]
    E -- No --> G{AppArmor path rule<br/>with alternate route available?}
    G -- Yes --> H[Access via /proc/*/root<br/>or bind-mount alias]
    G -- No --> I[No clear bypass identified<br/>from available profile info]
    D --> J[Code execution outside<br/>intended restriction]
    F --> J
    H --> J
```

### Distinguishing Facts from Inferences in This Domain

- **Fact:** Seccomp filters syscalls based on syscall number and, optionally, argument values via BPF rules evaluated in-kernel.
- **Fact:** AppArmor enforces path-based access control rather than inode-based control, which is a structurally different model from capability-based restriction.
- [Inference] Whether any specific syscall combination yields code execution depends entirely on which syscalls a given profile permits — the patterns above describe general reasoning approaches, not confirmed exploits against any particular challenge.
- [Unverified] Claims about `ptrace_scope` sysctl defaults, specific kernel version behavior, or whether a specific bind-mount/symlink technique defeats a specific AppArmor profile — none of these can be confirmed without direct inspection of the target environment's actual configuration.

I do not have access to information about how any specific CTF platform configures its seccomp or AppArmor profiles. All techniques above describe general reasoning patterns for allowlist gap analysis, not confirmed behavior against a named challenge or platform.

**Related Topics:**

- BPF filter internals and how seccomp-bpf programs are constructed and evaluated
- `yama.ptrace_scope` sysctl and its effect on `ptrace` availability across processes
- Return-oriented programming (ROP) as an alternative to direct shellcode injection when `mprotect`/`PROT_EXEC` combinations are also blocked
- AppArmor profile syntax deep dive (`deny`, `audit`, path globbing rules)
- Landlock LSM as a newer, unprivileged sandboxing alternative and its comparison to seccomp
- gVisor and Kata Containers as sandboxing approaches that reduce reliance on syscall allowlisting alone