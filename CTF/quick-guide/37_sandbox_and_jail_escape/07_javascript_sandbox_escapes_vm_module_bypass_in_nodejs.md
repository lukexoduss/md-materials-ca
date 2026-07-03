## JavaScript Sandbox Escapes: Node.js `vm` Module Bypass

### Underlying Concept: What `vm` Actually Isolates

Node.js's built-in `vm` module (`vm.runInNewContext`, `vm.runInContext`, `vm.Script`) creates a new V8 JavaScript execution context with a fresh global object. This is frequently mistaken for a security sandbox, but the Node.js documentation itself states that `vm` is **not** a security mechanism for running untrusted code. [Fact — this is explicitly documented behavior, not an inference.]

The core issue: a "context" in V8 isolates the *global object* (so `global`, `Math`, `Array`, etc. inside the sandbox are distinct objects from the host's), but it does **not** isolate the underlying JavaScript engine, the process, or its access to Node.js internals if any bridge exists between contexts. If the sandboxed code can obtain a reference to *any* object or function originating from the host context (the "outer" Node.js process), it may be able to walk that object's prototype chain or constructor chain back to something like `Function` or `process`, which are not sandboxed.

This is fundamentally a **reference leakage** problem: the isolation boundary is the global object, not the object graph reachable from constructors and prototypes.

### Recognizing the Challenge

CTF challenges in this category typically present as:

- A web application or CLI tool that evaluates user-supplied JavaScript using `vm.runInNewContext()`, `vm.runInContext()`, or a wrapper library built on `vm` (e.g., older versions of `vm2`).
- Challenge source code showing something like:

```js
  const vm = require('vm');
  const result = vm.runInNewContext(userInput, {});
```

- A description mentioning "JS sandbox," "code evaluation," or "expression evaluator."
- The application passing some object into the sandbox context (even a seemingly harmless one), which is often the actual leak vector.

**Detection approach:** Read the provided source. The presence of `vm.runInNewContext` or `vm.runInContext` (as opposed to `vm.runInThisContext`, which is explicitly *more* dangerous, or a fully separate process/worker-based isolation) is the primary signal. If a third-party sandboxing library is used, checking its version against known CVEs is the next step. [Inference — whether a specific version is vulnerable requires checking that library's changelog/CVE history directly; this cannot be assumed from the library name alone.]

### Technique 1: Constructor Chain Escape (Classic Pattern)

**What it is:** Every object in JavaScript (except those created with `Object.create(null)`) has a prototype chain ending in `Object.prototype`, and every function has a `.constructor` property pointing back to `Function`. If any object at all is reachable inside the sandbox — even one the sandbox creates itself — its constructor chain can potentially be walked to reach `Function`, and `Function`'s constructor can compile and execute arbitrary code as if it were `eval`.

**Why it works at a low level:** `vm.runInNewContext` isolates the *global* object but the sandboxed code still runs as real JavaScript with real language semantics. `({}).constructor.constructor` resolves to the `Function` constructor within whatever realm that object belongs to. If that realm's `Function` constructor is the *host's* `Function` (not sandboxed), calling it compiles code that executes with the host realm's privileges — including access to `require`.

**Worked example pattern:**

```js
// Classic vm escape pattern
(function(){}).constructor('return process')().mainModule.require('child_process').execSync('id')
```

Breaking this down:

- `(function(){}).constructor` retrieves the `Function` constructor.
- Calling it with a string body (`'return process'`) compiles and returns a new function that, when invoked, returns the `process` global — but critically, **only if `process` is reachable from the realm that `Function` constructor belongs to**.
- `.mainModule.require(...)` uses the retrieved `process` object's module system to load `child_process` and execute a shell command.

[Inference] Whether this exact one-liner succeeds depends entirely on whether `vm.runInNewContext` was called with an object that shares realm-level access to `process`, or whether the specific Node.js version's context creation fully isolates `Function`. This is not a claim that this payload works universally against all `vm`-based sandboxes.

### Technique 2: Passed-In Object Leakage

**What it is:** Sandboxes often need to expose *some* functionality to the sandboxed code (a logging function, a data object, an API surface). The `contextObject` parameter to `vm.runInNewContext(code, contextObject)` is exactly this — and if any function or object passed in was created in the host context (rather than newly constructed inside the sandbox), its prototype chain leads back to the host's real, unsandboxed globals.

**Why it works at a low level:** A function reference, regardless of which context it's *called from*, retains a reference to the realm (global object) in which it was *defined*. Its `.constructor` therefore resolves to that original realm's `Function`, not a sandboxed one.

**Detection pattern (from inside sandboxed code, exploratively):**

```js
// If a context object exposes any function, e.g. `log`
log.constructor.constructor('return process')()
```

If `log` was defined in the host's module scope and merely passed into the sandbox's context object, its `.constructor` chain is the host's real `Function`, bypassing the sandbox entirely.

[Inference] This assumes the challenge's context object includes at least one function or complex object reference from outside the sandbox — a common but not universal pattern. Challenges that only pass primitive values (strings, numbers) into the context object close this specific vector, requiring Technique 1's approach instead.

### Technique 3: `vm2` Library-Specific Escapes (Historical)

**What it is:** `vm2` was a popular third-party library built to provide stronger sandboxing than the built-in `vm` module, using techniques like proxying the sandbox's global object and intercepting `Function` constructor calls. However, several CVEs were disclosed against it over time involving error/stack-trace based escapes, `Proxy` handler trap inconsistencies, and async-related context leaks.

[Unverified] I do not have access to confirm the current, complete list of `vm2` CVEs or whether the library remains maintained/recommended as of this conversation's timeframe — this requires checking the library's own security advisories or CVE database directly rather than relying on general knowledge, since sandbox-escape libraries are an active target for continuously discovered bypasses and any specific CVE list I might state risks being incomplete or outdated.

**General pattern for library-specific escapes:** These typically involve triggering an error inside the sandbox and inspecting the resulting `Error.prepareStackTrace` callback or stack frames, since V8's stack trace API can expose references to calling-context functions that the library's proxying logic did not anticipate needing to intercept.

```js
// Generic pattern illustrating the category — not a working exploit against any specific vm2 version
Error.prepareStackTrace = (err, stack) => stack;
new Error().stack[0].getThis();
```

[Speculation] Whether this specific pattern succeeds against any particular `vm2` version is not something I can confirm without testing against that exact version and its patch state. This is presented only to illustrate the *category* of stack-trace-based escape, not as a working payload.

### Technique 4: Node.js Built-in Module Access via Realm Confusion

**What it is:** Even when `Function` itself is properly sandboxed by a library, some escapes rely on Node.js-specific globals like `require`, `module`, or `Buffer` being reachable through less obvious paths — for example, through certain built-in error objects, `process.binding()` (deprecated but historically present), or timer callback contexts (`setTimeout`, `setInterval`) that execute in a different realm than expected.

[Inference] The general principle — that any bridge between sandbox and host realm, however indirect, can potentially be walked back to dangerous globals — is consistent with the reference-leakage model described earlier. Specific working payloads for this category depend on the exact Node.js version and sandboxing library in use, and I do not have a verified, current example to provide without testing against a specific target.

### Diagram: Escape Reasoning Flow

```mermaid
flowchart TD
    A[Untrusted JS runs in vm context] --> B{Any object/function passed<br/>into context from host?}
    B -- Yes --> C[Walk .constructor chain<br/>from that reference]
    B -- No / Unknown --> D[Try local constructor chain:<br/>function.constructor.constructor]
    C --> E{Reaches host Function<br/>constructor?}
    D --> E
    E -- Yes --> F[Compile + execute code<br/>in host realm]
    E -- No --> G{Third-party library<br/>e.g. vm2 in use?}
    G -- Yes --> H[Check for known CVEs /<br/>stack-trace-based escapes]
    G -- No --> I[No clear escape path<br/>identified from available info]
    F --> J[Access process / require<br/>= sandbox escape]
    H --> J
```

### Distinguishing Facts from Inferences in This Domain

- **Fact:** Node.js's official documentation states the `vm` module is not a security mechanism and should not be used to run untrusted code without additional isolation (e.g., separate processes, `Worker` threads with restricted permissions, or OS-level sandboxing).
- **Fact:** JavaScript's prototype chain and `.constructor` property are language-level features, not sandbox-specific — this behavior is standard ECMAScript semantics.
- [Inference] Whether a specific escape payload succeeds depends on the exact sandboxing implementation, Node.js version, and what (if anything) is passed into the sandboxed context — none of the payloads above are guaranteed to work against any given target without direct testing.
- [Unverified] Any claim about the current security status, maintenance state, or complete vulnerability history of specific third-party libraries like `vm2` — this requires direct verification against that project's own advisories, which I do not have live access to confirm here.

I do not have access to information confirming which specific Node.js version or sandboxing library any particular CTF challenge uses. All payloads above illustrate general reasoning categories for constructor-chain and realm-leakage escapes, not confirmed working exploits.

**Related Topics:**

- Node.js `Worker` threads and `--experimental-permission` flag as more robust isolation alternatives to `vm`
- V8 isolates and realms: the actual engine-level isolation boundary versus context-level isolation
- Proxy trap enumeration for auditing custom sandbox implementations
- Prototype pollution as a related but distinct JavaScript vulnerability class
- Browser-based JavaScript sandbox escapes (iframe sandboxing, CSP bypass, `postMessage` origin confusion)
- Python `eval`/`exec` sandbox escapes as a cross-language comparison of the same reference-leakage principle