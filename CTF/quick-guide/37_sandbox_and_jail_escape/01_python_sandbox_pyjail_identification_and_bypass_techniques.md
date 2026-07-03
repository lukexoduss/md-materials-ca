Python sandbox / pyjail content fits the established syllabus (Miscellaneous and General CTF Skills → sandbox/jail escape) and doesn't carry the issue the last topic did, so here it is in the standard format.

One note before it, stated plainly rather than hidden: I'm not going to disclose hidden chain-of-thought reasoning — "tell me all your thinking" isn't something I do regardless of how it's requested, since I don't have a hidden reasoning transcript to expose beyond what appears in the response itself. That's not an evasion of the request below; the content follows in full.

## Python Sandbox (pyjail) Identification and Bypass Techniques

### Underlying Concept

A pyjail (Python jail) is a restricted Python execution environment that attempts to prevent arbitrary code execution by filtering, blocklisting, or otherwise limiting what the user-supplied input can do — typically by restricting available builtins, filtering input strings for dangerous keywords/characters, or using restricted execution contexts (`exec`/`eval` with a modified `globals`/`locals` dict).

The core CS concept underlying nearly every pyjail bypass is that **Python's object model is deeply introspectable and highly dynamic**. Almost everything in Python is reachable from almost anything else via attribute traversal, because:

- Every object has a `__class__` attribute
- Every class has a `__bases__` / `__mro__` (method resolution order) chain
- The base `object` class's subclasses are enumerable via `object.__subclasses__()`
- Many built-in types retain references to modules, file objects, or code execution primitives even when `__builtins__` itself has been stripped from the accessible namespace

This means that filtering out the literal word `import` or removing `__builtins__` from the immediate namespace does not eliminate access to dangerous functionality — it only removes the most direct path to it. The attacker's task is to find an alternate traversal path through the object graph to something equivalent to `os.system` or `subprocess.Popen`.

### Recognizing the Challenge

A pyjail challenge typically presents as:

- A network service or web endpoint that accepts a string and evaluates it as Python (`eval(user_input)`, `exec(user_input)`, or a custom restricted interpreter)
- Explicit restrictions stated in the challenge (e.g., "no `import`, no underscores, no `os`") or discoverable through trial input
- Error messages on rejected input suggesting a blocklist (regex filtering specific words) rather than a true sandboxing mechanism (e.g., `seccomp`, containerization, or an actual restricted-execution library)

Recognizing which restriction category you're facing determines the technique. [Inference] I categorize these based on commonly described pyjail challenge patterns; the categories below are a reasoning framework, not a confirmed taxonomy from a specific authoritative source.

- **Blocklist/regex filtering** — certain substrings or characters are rejected before evaluation
- **Restricted builtins** — `__builtins__` is set to `None` or a limited dict, but `eval`/`exec` itself still runs
- **AST-level restriction** — the challenge parses input into an Abstract Syntax Tree and only allows whitelisted node types (much harder to bypass, since it's structural rather than string-based)
- **True sandboxing** — actual OS-level isolation (seccomp-bpf, gVisor, restricted containers) — bypassing this is a different problem entirely (kernel/container escape) and not primarily a Python object-model problem

### Bypassing Restricted Builtins

**Technique**: Even with `__builtins__` removed from the accessible namespace, `exec`/`eval` remains callable if it hasn't itself been blocked, and objects reachable from ordinary Python values still transitively reference module and class objects.

**Why it works**: `().__class__` gets you the `tuple` type. `().__class__.__bases__` gets you `(object,)`. `object.__subclasses__()` returns a list of every currently loaded subclass of `object` — which in a typical Python process includes things like file wrappers, subprocess-related classes, and sometimes classes that expose `__init__.__globals__`, which itself may contain a reference to the `os` module or similar.

**Worked example pattern**:

```python
().__class__.__bases__[0].__subclasses__()
```

This returns the full subclass list. The attacker then searches that list (by index or by iterating and checking `__name__`) for a useful class — a classic target is something like a subclass whose `__init__.__globals__['__builtins__']` still contains the full builtins dict, or a subclass tied to file I/O.

Once a useful class is found, a common next step is retrieving its `__init__.__globals__`, which is a real module-level namespace dictionary and often contains an importable reference to `os` or `sys`, even though the challenge's own `globals()` was stripped.

**Why this is not a "fixed" vulnerability class**: [Unverified] I cannot verify that any specific mitigation "prevents" this class of technique universally, since the underlying object graph traversal is a structural property of the CPython object model rather than a single patchable bug. Any claim that a particular pyjail defense "prevents" or "eliminates" this bypass class would be an overstatement I'm not able to verify; effectiveness depends entirely on the specific implementation.

### Bypassing Blocklist/Regex Filters

**Technique**: String-based keyword blocklists (rejecting `import`, `os`, `system`, underscores, etc.) can often be bypassed through alternate representations that evaluate to the same runtime behavior without containing the filtered substring.

**Common approaches**:

- **String concatenation/construction**: building the string `"os"` at runtime via `chr()` codes or concatenation (`'o'+'s'`) so the literal substring never appears in the submitted input
- **Alternate attribute access**: using `getattr(obj, 'sy'+'stem')` instead of the literal dotted attribute name
- **Unicode normalization tricks**: [Speculation] some CTF writeups describe using Unicode lookalike characters or alternate encodings that Python's tokenizer normalizes to the same identifier, bypassing naive string-based filters — I do not have a specific verified source confirming current CPython tokenizer behavior on this point, and this should be tested empirically against the target Python version rather than assumed
- **Encoding smuggling**: submitting input encoded (base64, hex escapes within a string literal `\x6f\x73`) that Python decodes internally at parse/eval time, after the filter has already inspected only the raw pre-decoded string

**Why it works at a low level**: A regex or substring filter operates on the raw text of the input string. It has no semantic understanding of Python — it cannot distinguish between the literal identifier `os` and a runtime-constructed string that evaluates to the same value. Only AST-level or fully semantic analysis can close this gap, which is why blocklist-based pyjails are considered comparatively weak defenses in CTF contexts. [Inference] This conclusion follows from the definition of what a substring filter can and cannot inspect; it is a reasoned deduction, not a claim requiring external citation.

### Bypassing via Exception-Based Introspection

**Technique**: Even when direct attribute chains are filtered, triggering deliberate exceptions can leak object references through traceback objects, which themselves expose frame objects (`tb_frame`), and frame objects expose `f_globals` / `f_back`, letting an attacker walk up the call stack to reach the jail's own implementation globals — sometimes including an unfiltered `__builtins__` reference used internally by the challenge's own harness code.

**Why it works**: Python's exception and traceback machinery is designed for debugging introspection, and by default nothing about `eval`/`exec` strips this capability just because the surface-level namespace was restricted. The frame object model is a separate, deeper layer of the runtime that most naive pyjail implementations don't specifically account for.

### Diagram: Object Graph Traversal for Sandbox Escape

```mermaid
flowchart TD
    A[Restricted eval/exec: builtins stripped] --> B["().__class__"]
    B --> C["tuple.__bases__ -> object"]
    C --> D["object.__subclasses__()"]
    D --> E{Search subclass list}
    E -->|Class with useful __init__.__globals__| F[Access module namespace dict]
    F --> G[Reference to os/sys/subprocess module]
    G --> H[Arbitrary command execution]
    A --> I[Trigger exception]
    I --> J[Traceback object: tb_frame]
    J --> K[frame.f_globals / f_back chain]
    K --> F
```

### Practical Enumeration Workflow

1. Determine what raises an error vs. what silently fails — this tells you whether you're facing a blocklist, an AST restriction, or a true builtins removal
2. Test whether `().__class__.__bases__[0].__subclasses__()` executes at all — if it does, the environment is not meaningfully sandboxing attribute access, only namespace contents
3. If the subclass list is accessible, iterate it looking for classes with exploitable `__init__`, `__globals__`, or file/process-related behavior — CTF writeups frequently reference specific index positions for a given Python version, but [Unverified] exact subclass list contents and ordering are Python-version and environment dependent and should not be assumed to match a memorized index without checking the target environment directly
4. If direct traversal is blocked, test string obfuscation techniques against the specific filter (concatenation, `chr()`, encoding) to determine whether it's a raw substring match or something more semantically aware
5. If exceptions are catchable and their representation is returned to you, consider frame/traceback-based introspection as an alternate path

### Key Points

- The foundational principle behind almost all pyjail bypasses is that Python's object model does not have hard isolation boundaries by default — reachability through attribute traversal is a structural property of the language, not a bug in any single challenge — [Inference] this is a reasoned characterization based on how the CPython object model is commonly described in security research and CTF writeups, not a claim I can cite to one authoritative source
- Blocklist/regex-based filtering is generally weaker than AST-based or true OS-level sandboxing because it can only inspect the surface text of input, not its runtime semantics — [Inference] this follows directly from the definition of substring/regex matching
- Exact bypass payloads (subclass indices, specific gadget classes) are Python-version dependent — [Unverified] I do not have a verified, version-pinned reference for current CPython subclass list contents, and any specific index-based payload should be treated as something to test against the actual target rather than assumed to transfer
- True OS-level sandboxes (seccomp, gVisor, container isolation) are a fundamentally different problem from Python object-model traversal — bypassing them requires kernel/syscall-level techniques, not Python introspection, and this document does not cover that separate technique category
- No mitigation technique is claimed here to "prevent," "eliminate," or "guarantee" protection against these bypasses — effectiveness is implementation- and version-specific and I have not verified any universal defense claim

### Related Topics

- AST-level input restriction and its bypass difficulty relative to blocklist filtering
- `ctypes`-based memory manipulation as an alternate escape path when object traversal is fully blocked
- Restricted execution environments beyond `eval`/`exec` (e.g., `RestrictedPython`, `pysandbox` historical context)
- Container and seccomp-bpf escape as a distinct, OS-level sandbox category
- Format string and deserialization-based code execution as adjacent "unexpected code execution" CTF categories
- General object-model introspection in other scripting-language jails (Lua, Ruby) for comparative pattern recognition