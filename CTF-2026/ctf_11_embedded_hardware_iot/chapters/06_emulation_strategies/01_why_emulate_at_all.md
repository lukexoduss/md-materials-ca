## Why Emulate At All

### Advance Organizer

You are at **ch06.it01**, the first unit of *Emulation Strategies* — the chapter that sits between "I have a filesystem" and "I have a confirmed bug." Two prior units feed directly into this one:

- **ch02.it04** gave you a repeatable architecture-ID procedure: `file` → `strings` → `binwalk -B` entropy scan → opcode-frequency heuristics when the header is missing or lying to you.
- **ch03.it04** gave you a full extraction pipeline: `binwalk -e`, magic-byte patching when the automatic path fails, and a SquashFS/JFFS2 root filesystem sitting on disk.

So you now have a real root filesystem and a pile of ARM or MIPS ELF binaries pulled out of it. Your CTF08 instinct says: open the interesting one in a disassembler and read it, the same way you'd read a stripped x86 crackme. This unit's only job is to break that instinct where it needs breaking — to show you a binary class where reading the code is necessary but *not sufficient*, and to name why, before the next unit hands you the fix.

> [!question] Entry Prediction  
> You extract `usr/sbin/httpd` — the web-admin binary — from a real consumer router image. You confirm its architecture with `file` (ch02.it04), copy it to a box with a matching CPU, and simply execute it, exactly as you would an x86 ELF from a CTF08 challenge. What do you predict happens?
>
> [!check]- Answer & Why  
> In the documented real case this unit uses (a Netgear R6700 `httpd`), the binary did **not** run cleanly. It produced a run of startup printouts and then died with a segmentation fault when researchers attempted to run the extracted httpd binary directly to see if it worked, and it ended in a segmentation fault after a series of printouts. It didn't print a clean usage error, and it didn't serve a login page. The honest prediction, once you've seen this class of binary before, is "it probably crashes or hangs partway through startup" — not "it just works like a normal Linux binary." [medium](https://medium.com/csg-govtech/when-you-have-no-money-and-want-to-find-bugs-in-routers-cd9786856bdc)

---

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario.** Think of a car's dashboard wiring diagram. The diagram tells you, with total certainty, which wire carries the signal from the coolant-temperature sensor to the "engine hot" light. What it cannot tell you is whether the light is on *right now* — that depends on a sensor reading that only exists while the engine is actually running. Reading the diagram harder never produces that reading.

**The real technical case.** The Netgear R6700's `httpd` binary is the web server behind the router's admin pages. Nearly every settings page it renders has to read and write persistent configuration — admin password, WAN mode, Wi-Fi SSID — that must survive a reboot. Consumer router vendors solve this with a small reserved flash partition plus a kernel-mediated key-value API, conventionally exposed to userspace as `nvram_get(key)` / `nvram_set(key, value)`. The same blog that documented the crash confirms the binary's dependence on this API directly: a subset of the nvram calls used by httpd includes vendor-specific wrapper functions such as acosNvramConfig, alongside the standard nvram_get and nvram_set calls. On the real device, a kernel driver backs every one of those calls with real flash contents. Off the device — your analysis box has no such driver, no such flash partition, and no such key. [medium](https://medium.com/csg-govtech/when-you-have-no-money-and-want-to-find-bugs-in-routers-cd9786856bdc)

**Representational view — what each vantage point actually shows you:**

| Vantage point | What you observe | What it tells you | What it cannot tell you |
| --- | --- | --- | --- |
| Disassembly (static) | a branch to an imported `nvram_get` symbol, args in `$a0`/`r0`, result tested in `$v0`/`r0` | the call exists; which key string is passed; the shape of the branch | the actual string the call returns on this device |
| Real device, running | `nvram_get("wan_proto")` → `"pppoe"` | the one true execution path for this device's config | nothing it needs to — it's happening |
| Your box, naive execution | `nvram_get("wan_proto")` → undefined behavior | — | whether you even reach the code you care about |

**Abstract invariant rule.** Any instruction whose operand or control-flow decision is populated by a call into code you did not extract — a kernel driver, a peripheral, a backing store that lives on the original device — cannot be fully resolved by reading the disassembly of the extracted binary alone. Call this **runtime-dependent behavior**: execution path, return values, and crash/no-crash status that depend on state which exists only while code is actually executing in its native environment, not on anything recoverable from static bytes.

---

### First-Principles Mechanism & Misconceptions

**Why this happens, causally.** SoC vendors ship NVRAM as a *shared*, narrow API precisely because dozens of CGI/`httpd` handlers all need the same few hundred config keys, and a real filesystem would be slower and less wear-level-friendly on raw flash than a dedicated key-value partition. That economic shortcut is exactly what breaks when you lift the binary out of its home: the shared library or syscall path the binary expects is gone, so the call has nothing to read. The vendor's own error-handling for "key not found" is frequently undertested, because on a real device that path almost never fires — so off-device it tends to manifest as a null-pointer dereference, an unbounded retry loop, or a silent early exit, not a graceful error message. This is this unit's second new term: the **hardware/NVRAM stub problem** — the specific failure where vendor hardware-abstraction calls have no backing implementation outside the original device, and the resulting crash/hang is a side effect of *missing environment*, not a bug in the logic you're trying to study.

This is not a one-off artifact of a single binary. A later, independent writeup on the same router family's `circled` daemon (the vulnerable component behind **CVE-2022-27644** and **CVE-2022-27646**) reports the identical failure signature: repeated failed attempts to execute the binary, traced to missing NVRAM values and library calls that behave differently outside the real device's environment, and frames the root cause the same way: the firmware is missing components it depends on for successful emulation, most importantly the flash-backed configuration store conventionally called NVRAM. The maintainers of FIRMADYNE, a general-purpose firmware emulation framework, document this as their single most common support ticket: a process crashing with a segmentation fault from an invalid read at address zero is usually traced back to the process requesting an NVRAM key that the emulation environment has no stored value for. Three independent sources, three different binaries, one mechanism. [Emulating Netgear R6700V3 circled binary (CVE-2022–27644, CVE-2022–27646) Part 2 +2](https://medium.com/@INTfinitySG/1-2-emulating-netgear-r6700v3-circled-binary-cve-2022-27644-cve-2022-27646-part-2-cf1571493117)

**Boundary condition — when this does *not* apply.** The problem is scoped to code that touches persistent device state or other peripherals (NVRAM, GPIO, flash `mtd` devices, watchdog timers). A pure parsing or arithmetic routine *inside the same binary* — a JSON tokenizer, a string-length check, a checksum function — has no such dependency and remains exactly as statically resolvable as any CTF08 x86 crackme. The hardware/NVRAM stub problem is a property of specific call sites, not of "embedded binaries" as a category.

> [!question] Misconception Check  
> You've disassembled `httpd`, traced the branch right after the `nvram_get("http_passwd")` call, and you can see exactly which comparison the login check performs on the result. Is that enough to predict what happens when you try to run the binary?
>
> [!check]- Answer & Why  
> No — and this is the misconception this unit exists to correct: *"static analysis alone is always sufficient once you have the binary."* Reading the branch tells you the **happy-path hypothesis** — what the code does *if* `nvram_get` returns a real password string. It tells you nothing about the **failure path**: whether the vendor's stub returns an empty string, a null pointer, or never returns at all when the backing store is absent. In the real R6700 case, the crash researchers hit wasn't in the login-check logic they were trying to study — it was in unrelated stub-handling code upstream, discovered only by attempting execution and watching the printouts stop. **Repair:** treat "this call touches `nvram_get`/`acosNvramConfig`/any hardware-abstraction function" as a flag meaning *"you will need to confirm this dynamically before you trust any claim about what this code does,"* not as something extra reading will resolve.

**Stop-and-retriage condition for this unit's reasoning:** if you've spent more than ~15–20 minutes reading disassembly trying to *predict* what a hardware-abstraction call returns, and the extracted filesystem has no bundled defaults file for that key, stop. That is the signal that you've hit the ceiling of static analysis for this call site — not a sign to read harder. (The actual next step is next unit's content; this unit's job is only to get you to recognize the ceiling.)

---

### Contrasting Cases

| Binary | Touches persistent hardware/NVRAM state? | Is static analysis alone sufficient? | Evidence |
| --- | --- | --- | --- |
| Netgear R6700 `httpd` | Yes — `nvram_get`/`nvram_set`/`acosNvramConfig` throughout | No — crashed on naive execution, failure path invisible in the happy-path branch | Segmentation fault after startup printouts on first naive run attempt |
| Netgear R6700V3 `circled` (CVE-2022-27644, CVE-2022-27646) | Yes — same NVRAM dependency, independently confirmed | No — same failure class on an unrelated binary | Missing NAND/NVRAM-backed components blocked successful emulation of this binary as well |
| DVRF `stack_bof_01` (MIPS, retired training firmware) | No — operates purely on a stack buffer it receives as input | Yes — the overflow offset and the smashed return-address slot are fully visible in the disassembled function | Confirmed as a self-contained MIPS stack-overflow exercise with no device-peripheral calls in its vulnerable path in its documented walkthrough as a MIPS-targeted buffer-overflow binary |
| A stripped x86 crackme (CTF08 baseline) | No — pure self-contained logic | Yes — this is the case your CTF08 instincts were built for | n/a — your existing workflow already handles this correctly [When You Have No Money and Want to Find Bugs in Routers: Emulating Embedded Devices for Vulnerability Research +2](https://medium.com/csg-govtech/when-you-have-no-money-and-want-to-find-bugs-in-routers-cd9786856bdc) |

**Causal structure of the failing case (R6700 `httpd`):**

```mermaid
flowchart TD
    A["Binary calls nvram_get(key)"] --> B{Running on real device?}
    B -->|Yes: kernel driver + flash partition present| C["Driver reads real key-value store"]
    C --> D["Returns actual config string, code takes one real branch"]
    B -->|No: binary executed standalone, off-device| E["No driver, no proc entry, no flash partition for that key"]
    E --> F["Vendor stub returns null / empty / never returns"]
    F --> G["Caller dereferences bad pointer, or loops waiting"]
    G --> H["SIGSEGV, hang, or silent exit before reaching the code you wanted to study"]
```

---

### Exit Check (Unassisted Production)

> [!question] Mechanism Recall  
> In your own words, explain why a call to `nvram_get()` executed off-device is more likely to crash the process than to simply return an empty string.
>
> [!check]- Answer & Why  
> Because the vendor's stub code for "key not found" is rarely exercised on the real device (the flash partition is almost always populated), it is undertested. Off-device, the backing driver/partition doesn't exist at all, so the call commonly returns a null pointer or an unpopulated structure rather than a clean empty-string fallback — and the caller, written assuming a real string always comes back, dereferences that bad pointer.

> [!question] Discrimination  
> Binary A: a stripped x86 crackme from a CTF08-style RE challenge. Binary B: an extracted ARM `/usr/sbin/httpd` from a router image. Which one is subject to the hardware/NVRAM stub problem, and on what basis do you decide — architecture, file size, or something else?
>
> [!check]- Answer & Why  
> Binary B. The deciding factor is neither architecture nor size — it's whether the binary's control flow depends on calls into hardware-abstraction/config APIs that have no backing implementation off the original device. Binary A is pure self-contained logic (same category as DVRF's `stack_bof_01`); Binary B imports and relies on `nvram_get`/`acosNvramConfig`-style calls, which is the actual trigger condition.

> [!question] Novel Transfer  
> You extract a new firmware blob and find a binary that calls `gpio_read(PIN_RESET_BUTTON)` instead of anything named `nvram_*`. You've never seen this function name before. Is this still an instance of runtime-dependent behavior, and would you expect it to fail the same way off-device?
>
> [!check]- Answer & Why  
> Yes on both counts, by the abstract rule, not by memorizing a function name: `gpio_read()` reads the electrical state of a physical pin — state that exists only on the real hardware. Off-device there is no pin, so the call has nothing to read, exactly analogous to `nvram_get()` having no flash partition. You'd predict the same crash/hang/wrong-value failure mode, for the same structural reason — the function name is new, the mechanism (a call into state that doesn't travel with the binary) is not.

> [!question] Integration with Established Concepts  
> How does "runtime-dependent behavior" relate to the static-vs-dynamic-analysis triage framing you already built in CTF08?
>
> [!check]- Answer & Why  
> It's the same meta-skill, applied to a new failure mode. CTF08 taught you that some questions (what's the input that reaches this check?) are cheaper to answer by running code than by tracing it by hand. This unit shows a case where dynamic confirmation isn't just *cheaper* — for the failure path specifically, it's the only way to find out what actually happens, because the needed state was never present in the bytes you extracted in the first place.

---

### Retention Anchors

**New primitives**

- **Runtime-dependent behavior** — execution path, return values, or crash status that depend on state existing only while code runs in its native environment; not recoverable from disassembly alone.
- **Hardware/NVRAM stub problem** — the specific embedded-systems case where vendor hardware-abstraction calls (`nvram_get`, `acosNvramConfig`, `gpio_read`, etc.) have no backing implementation off the original device, so calling them off-device commonly crashes, hangs, or returns garbage rather than failing cleanly.

**Causal edge to remember**  
`hardware-abstraction call site → is the real backing store/driver present? → (yes: real value, one determined branch) / (no: null/garbage/no-return → crash or hang before reaching the code you wanted to study)`

**Refuted misconception**  
"Static analysis alone is always sufficient once you have the binary" — true for self-contained logic (crackmes, DVRF-style stack overflows), false the instant a call site reaches into hardware-abstraction or persistent-config APIs; the failure path on those call sites is only observable by execution, which is the problem the next unit's toolkit exists to solve.
