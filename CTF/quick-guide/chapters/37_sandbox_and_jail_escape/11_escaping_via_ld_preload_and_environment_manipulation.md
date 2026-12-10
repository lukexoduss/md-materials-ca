## Escaping via LD_PRELOAD and Environment Manipulation

### Underlying Concept

Dynamic linking on Linux resolves symbols (function calls to shared library code) at load time via the dynamic linker/loader, `ld.so`. Before a program's normal library search order is applied, the loader checks an environment variable called `LD_PRELOAD`. Any shared object (`.so`) listed in `LD_PRELOAD` is loaded first, and its symbols take priority over symbols with the same name in later-loaded libraries, including libc.

This means a function such as `malloc`, `system`, `strcmp`, or `read` can be redefined by an attacker-supplied `.so` file, and every subsequent call to that function — from any part of the program, including other libraries — will silently resolve to the attacker's version instead of the real one. This is a legitimate mechanism used for debugging, profiling, and instrumentation (e.g., `valgrind`, `strace`-like tools), which is exactly why it exists and is not itself a vulnerability — it becomes an escape/privilege primitive only when an attacker can control the environment of a process that will later run with different privileges or in a different context (e.g., a sandboxed executor, a setuid binary, a restricted shell that still spawns subprocesses).

Related environment variables with similar effect:

- `LD_LIBRARY_PATH` — adds directories to the shared library search path, so a malicious library can be found before the legitimate one.
- `LD_AUDIT` — an even more powerful, lesser-known hook mechanism that runs an auditing library at load time before `LD_PRELOAD` in the resolution order.

[Unverified] The exact precedence ordering between `LD_AUDIT` and `LD_PRELOAD` can vary by glibc version; consult the `ld.so(8)` man page for the version installed in the target environment rather than assuming a fixed order.

### What the Challenge Looks Like

CTF sandbox/jail challenges built around this technique typically present one of these patterns:

- A restricted shell or "calculator"/"template evaluator" that blocks dangerous syscalls or filters keywords (`system`, `exec`, `/bin/sh`) but still allows the user to set or influence environment variables before a subprocess is spawned.
- A program that runs as a different (higher-privileged) user via `setuid`/`sudo`, and the challenge asks you to find a way to get code execution as that user.
- A "safe" wrapper script that calls another binary (e.g., a compiled C program) without sanitizing the environment it inherits.
- Challenges that expose an upload mechanism for a shared library and then execute a target program with a controllable environment, effectively handing you `LD_PRELOAD` directly.

### How to Recognize It

Look for these signals:

- The challenge binary or wrapper is dynamically linked (`file challenge` shows "dynamically linked", not "statically linked").
- You have some control — direct or indirect — over environment variables passed to a `fork`/`exec` call. This includes challenges where you can set env vars via a web form, a config file, or a shell that resets restricted commands but not `env`/`export`.
- There is a privilege boundary: the process that execs is running as a different user/UID than you, or is running inside a container/namespace you want to escape.
- Source code (if given) shows use of `system()`, `popen()`, `execve()` with `environ` inherited, or a shell script that does not explicitly clear the environment (no `env -i` before exec).

### Why It Works at a Low Level

1. When a dynamically linked ELF binary starts, the kernel's `execve()` hands control to the interpreter specified in the `.interp` section, normally `/lib64/ld-linux-x86-64.so.2`.
2. `ld.so` reads `LD_PRELOAD` from the environment array passed to `execve()`. This environment is inherited from the parent process unless explicitly cleared.
3. `ld.so` `dlopen()`s every object listed, in order, before resolving the program's own dependencies.
4. Symbol resolution follows a global symbol table build order: preloaded objects register their symbols first, so later lookups for the same symbol name (via the PLT/GOT for lazily bound functions, or direct resolution) find the attacker's definition first.
5. If the target process later escalates privilege improperly (e.g., a `setuid` binary that does not drop `LD_PRELOAD` honoring for security reasons), the attacker's code runs with the elevated privilege. [Fact, standard glibc behavior] Note: glibc explicitly disables `LD_PRELOAD` (and most `LD_*` variables) for binaries with the `setuid`/`setgid` bit when the real and effective UID/GID differ — this is a documented `secure-execution mode` — so this specific escalation path against real setuid binaries is generally not exploitable via `LD_PRELOAD` directly. It is much more commonly exploitable in CTF *jail* contexts where the privilege boundary is a sandboxed subprocess spawned by a non-setuid parent (e.g., a Python/Node judge script running as root or as a different container user), not a true setuid ELF binary.

$$\text{execve()} \rightarrow \text{ld.so reads } \texttt{LD\_PRELOAD} \rightarrow \text{dlopen(attacker.so)} \rightarrow \text{symbol table override} \rightarrow \text{hooked function called instead of libc's}$$

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 360" font-family="monospace" font-size="13">
<text x="400" y="24" text-anchor="middle" font-size="15" font-weight="bold">LD_PRELOAD Symbol Resolution Order (svg_diagram)</text>
<rect x="30" y="60" width="180" height="50" rx="6" fill="#fde68a" stroke="#92400e" />
<text x="120" y="90" text-anchor="middle">execve() call</text>
<rect x="270" y="60" width="220" height="50" rx="6" fill="#bfdbfe" stroke="#1e3a8a" />
<text x="380" y="82" text-anchor="middle">ld.so reads env</text>
<text x="380" y="98" text-anchor="middle">(incl. LD_PRELOAD)</text>
<rect x="550" y="60" width="230" height="50" rx="6" fill="#bbf7d0" stroke="#065f46" />
<text x="665" y="82" text-anchor="middle">dlopen(attacker.so)</text>
<text x="665" y="98" text-anchor="middle">loaded FIRST</text>
<line x1="210" y1="85" x2="265" y2="85" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
<line x1="490" y1="85" x2="545" y2="85" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
<rect x="270" y="150" width="280" height="60" rx="6" fill="#fecaca" stroke="#7f1d1d" />
<text x="410" y="175" text-anchor="middle">Global symbol table built:</text>
<text x="410" y="193" text-anchor="middle">attacker's malloc/system/etc</text>
<text x="410" y="209" text-anchor="middle">registered before libc's</text>
<line x1="665" y1="110" x2="500" y2="150" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
<rect x="60" y="260" width="300" height="60" rx="6" fill="#e5e7eb" stroke="#111827" />
<text x="210" y="285" text-anchor="middle">Program calls system("ls")</text>
<text x="210" y="303" text-anchor="middle">resolves via PLT/GOT</text>
<rect x="460" y="260" width="300" height="60" rx="6" fill="#ddd6fe" stroke="#4c1d95" />
<text x="610" y="285" text-anchor="middle">Attacker's system() runs</text>
<text x="610" y="303" text-anchor="middle">instead of libc's — RCE</text>
<line x1="410" y1="210" x2="260" y2="260" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
<line x1="360" y1="290" x2="455" y2="290" stroke="#333" stroke-width="2" marker-end="url(#arrow)" />
</svg>

### Tools and Techniques

- **`gcc -shared -fPIC` — building the malicious shared object.** `-shared` produces a `.so` instead of an executable; `-fPIC` generates position-independent code, required for shared libraries so they can be loaded at arbitrary addresses.
- **Constructor functions** — using `__attribute__((constructor))` on a function in the `.so` runs that function automatically at load time (before `main()` of the target), which is useful when you cannot guarantee the hooked function will actually be called.
- **`ltrace` / `strace`** — to determine which libc functions the target binary actually calls, which tells you what to hook. `strace -f target` traces syscalls including `execve` with environment; `ltrace target` traces library calls to identify hookable function names.
- **`LD_LIBRARY_PATH` hijacking** — as an alternative to `LD_PRELOAD` when preload is filtered/blocked; requires a library name collision instead of a symbol table race.
- **`env`, `export`** — for setting the variable in a jail shell if direct `export LD_PRELOAD=...` is not filtered.

### Worked Example Pattern

A common CTF pattern: a restricted shell (jail) blocks common commands via a blacklist wrapper but permits arbitrary Python string input evaluated with a `subprocess.run(cmd, env=os.environ, shell=True)` call, and the flag is readable only by a different user that the launcher script `su`'s into.

1. **Recon.** Run `file` on any provided binary; check if it is dynamically linked. Use `ltrace`/`strace` to see if it calls `system()`, `popen()`, or similar libc functions.
2. **Confirm environment inheritance.** Check whether your shell's environment variables persist into the privileged subprocess — e.g., can you `export FOO=bar` and have a later privileged step's `env` output show `FOO=bar`?
3. **Write the hook.**

```c
// evil.c
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor))
void hijack() {
    setuid(0);           // if privilege allows, drop to root's UID space
    system("/bin/sh");   // spawn a shell using the REAL system(), not recursively hooked
}
```

4. **Compile.**

```bash
gcc -shared -fPIC -o /tmp/evil.so evil.c
```

`-shared` builds a `.so`; `-fPIC` ensures the code is relocatable; `-o` specifies the output path (commonly written to `/tmp` because it is world-writable in most jail environments).

5. **Set and trigger.**

```bash
export LD_PRELOAD=/tmp/evil.so
```

Then invoke whatever action in the jail causes a subprocess `exec` to occur (running any allowed command is often sufficient, since the constructor fires at load time regardless of which function is actually called from within the target program).

6. **Result.** If the executed program is dynamically linked and does not run in glibc's secure-execution mode (i.e., it is not a true setuid binary with differing real/effective UID), the constructor executes with whatever privilege the exec'ing process holds, dropping a shell.

**Key Points**

- `LD_PRELOAD` overrides symbol resolution at load time for dynamically linked binaries, not statically linked ones.
- Constructor functions (`__attribute__((constructor))`) execute automatically without needing the target program to call your hooked function by name.
- glibc's secure-execution mode disables `LD_PRELOAD` for real setuid/setgid binaries — this technique targets sandboxed subprocess spawning contexts, not genuine `setuid` privilege escalation, in most cases. [Inference] based on documented glibc behavior; the exact scope of "secure-execution mode" triggers should be verified against `ld.so(8)` for the specific libc version in the target environment, since behavior can vary.
- Statically linked binaries (`file` shows "statically linked") are not vulnerable to this technique because there is no dynamic symbol resolution step to hijack.

**Related Topics**

- Sandbox/Jail Escape — `LD_AUDIT` as a stealthier alternative hook mechanism
- Sandbox/Jail Escape — GOT/PLT overwrite in binary exploitation contexts (related symbol-resolution attack surface, but at the ELF/memory-corruption level rather than the environment level)
- Sandbox/Jail Escape — Python `sys.path` and module shadowing as a language-level analog to `LD_PRELOAD`
- Binary Exploitation — Return-to-libc and `system()` redirection via GOT overwrite
- Linux Fundamentals — Understanding `setuid`/`setgid` bits and glibc secure-execution mode
- Machine Exploitation — Environment variable injection via cron jobs and inherited shells