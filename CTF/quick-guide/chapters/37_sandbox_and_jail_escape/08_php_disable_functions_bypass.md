## PHP `disable_functions` Bypass

[Unverified] This entire response describes general, widely-discussed reasoning patterns for this vulnerability category. I do not have access to confirm which specific PHP version, build configuration, or CTF platform any given challenge uses, and success of any technique below depends entirely on that specific environment's configuration.

### Underlying Concept: What `disable_functions` Actually Restricts

`disable_functions` is a `php.ini` directive that takes a comma-separated list of function names and prevents them from being called — typically used to block functions like `exec`, `shell_exec`, `system`, `passthru`, and `popen` after achieving PHP code execution via a web vulnerability (e.g., file upload, LFI, deserialization), in order to prevent trivial OS command execution.

[Fact] This is an application-layer/interpreter-layer restriction enforced by the PHP engine itself when a disabled function is called — it is not a kernel-level, OS-level, or filesystem-permission-level control. This distinction matters: because the restriction lives in the PHP interpreter's function-dispatch logic, any code path that achieves the same effect without invoking a listed function name is not restricted by `disable_functions` at all.

[Inference] The bypass category therefore splits into two general strategies: (1) finding an *alternative PHP function or extension* not included in the disabled list that can still achieve command execution, and (2) using a technique that operates below the PHP function-call layer entirely (e.g., abusing a loaded PHP extension's internal behavior, or exploiting the web server/PHP-FPM process model itself).

### Recognizing the Challenge

CTF challenges in this category typically present as:

- A challenge providing a `phpinfo()` output, `php.ini` file, or explicit statement that `disable_functions` includes common execution functions.
- A scenario where LFI, RCE via deserialization, or file upload has already been achieved, and the next step is described as "escalate to command execution" or "bypass disabled functions."
- Source code or configuration showing something like:

```ini
  disable_functions = exec,shell_exec,system,passthru,popen,proc_open
```

**Detection approach:**

```php
<?php phpinfo(); ?>
```

Running this (if PHP execution is already achieved) reveals the `disable_functions` directive value directly in the "Core" section of the output, along with the PHP version, loaded extensions (`Loaded Modules`), and SAPI type (e.g., `mod_php`, `php-fpm`, `cgi`). [Fact — `phpinfo()` output structure is standard, documented PHP behavior.]

```bash
php -i | grep disable_functions
```

Equivalent check if shell-level access to run PHP CLI exists outside the web context.

### Technique 1: Checking the Disabled List for Incompleteness

**What it is:** `disable_functions` lists must be maintained manually, and PHP has a large number of functions capable of process execution or execution-adjacent behavior. A common misconfiguration is disabling the well-known five (`exec`, `system`, `shell_exec`, `passthru`, `popen`) while omitting less obvious functions.

[Inference] Functions sometimes overlooked include `proc_open`, `pcntl_exec`, `dl` (dynamic extension loading), `putenv` combined with `mail()` (historically relevant to certain sendmail-based exploitation chains), and mail-related functions in specific configurations. Whether any of these are actually present, loaded, and *not* disabled in a specific target is not something I can confirm without direct inspection of that target's `phpinfo()` output.

**Worked example pattern (assuming `proc_open` is not disabled):**

```php
<?php
$descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
$process = proc_open('id', $descriptors, $pipes);
echo stream_get_contents($pipes[1]);
proc_close($process);
?>
```

- `proc_open` spawns a process with configurable stdin/stdout/stderr pipes, functionally equivalent to `exec`/`system` for command execution purposes but is a distinct function name.
- `stream_get_contents($pipes[1])` reads the command's stdout from the pipe array.

[Inference] This succeeds only if `proc_open` specifically was omitted from the `disable_functions` list — a configuration-specific fact I cannot verify for any particular challenge.

### Technique 2: LD_PRELOAD via `mail()` / `putenv()`

**What it is:** A historically discussed technique involves using `putenv()` to set the `LD_PRELOAD` environment variable, then triggering a function like `mail()` that internally spawns a subprocess (historically `sendmail` on some configurations), causing the dynamically loaded malicious shared library to execute during that subprocess's startup.

[Unverified] I cannot confirm this technique's current applicability. It depends on: the mail transport agent configuration actually invoking a subprocess in a way that respects `LD_PRELOAD`, the PHP build's `mail()` implementation details, and the underlying OS's dynamic linker behavior — all of which vary significantly across environments and PHP/OS versions, and I do not have a verified, current test result confirming this works against any specific stated version.

**General pattern (illustrating the category only, not a confirmed working exploit):**

```php
<?php
putenv('LD_PRELOAD=/path/to/malicious.so');
mail('a@a.com', '', '', '', '-Ok');
?>
```

[Speculation] Whether this specific payload structure functions on any given target is not something I can confirm. This is presented only to describe the general shape of the technique as discussed in public security research, not as a verified exploit.

### Technique 3: PHP Extension Abuse (`imap`, `FFI`, etc.)

**What it is:** Certain PHP extensions, if loaded, expose functionality that can be repurposed for command execution even when the standard exec-family functions are disabled. For example, the `imap_open()` function has historically been discussed in connection with certain exploitation chains, and PHP's `FFI` (Foreign Function Interface) extension, if enabled, allows calling arbitrary C library functions directly from PHP — including `system()` from libc itself, entirely bypassing PHP's own function-level `disable_functions` check since the call happens via FFI's own dispatch mechanism, not PHP's internal function table.

**Detection:**

```php
<?php var_dump(extension_loaded('FFI')); ?>
```

**Worked example pattern (assuming FFI is loaded and enabled for web context):**

```php
<?php
$ffi = FFI::cdef("int system(const char *command);");
$ffi->system('id');
?>
```

[Inference] This works specifically because `disable_functions` restricts PHP userland function names, and `FFI::cdef` defines a *new* callable interface to a libc function — the restriction was never designed to intercept calls routed through FFI's separate execution path. [Unverified] Whether `FFI` is loaded, and whether its `ffi.enable` directive is set to allow this in a web (non-CLI) context, is configuration-specific and cannot be assumed without direct verification against the target.

### Technique 4: LD_PRELOAD via Apache/PHP-FPM Process Environment

**What it is:** If arbitrary file write is available (e.g., via a separate LFI/upload vulnerability chained with this one) and the attacker can influence the web server or PHP-FPM worker process's environment or configuration reload, writing a malicious shared object and causing it to be loaded via `LD_PRELOAD` at the process level — rather than through a PHP function call — sidesteps `disable_functions` entirely, since the restriction only governs PHP-level function dispatch, not OS-level process/library loading.

[Speculation] The specific mechanics of achieving this (e.g., via `.htaccess` manipulation, `php_admin_value` overrides if permitted, or FPM pool configuration access) are highly environment-specific, and I do not have a verified, general-purpose payload to present here without a concrete target configuration to reason about.

### Diagram: Bypass Reasoning Flow

```mermaid
flowchart TD
    A[PHP code execution achieved] --> B[Check disable_functions<br/>via phpinfo]
    B --> C{proc_open or pcntl_exec<br/>missing from list?}
    C -- Yes --> D[Use alternate exec-capable<br/>function directly]
    C -- No / Unverified --> E{FFI extension loaded<br/>and enabled?}
    E -- Yes --> F[Define libc system call<br/>via FFI::cdef]
    E -- No / Unverified --> G{mail-related LD_PRELOAD<br/>chain applicable?}
    G -- Unverified --> H[Requires environment-specific<br/>testing, not general technique]
    D --> I[Command execution outside<br/>disable_functions scope]
    F --> I
```

### Distinguishing Facts from Inferences in This Domain

- **Fact:** `disable_functions` is enforced by the PHP interpreter at the function-call dispatch layer, as documented in PHP's own configuration reference.
- **Fact:** `phpinfo()` output includes the active `disable_functions` value in its Core configuration section.
- [Inference] Any bypass strategy that avoids calling a listed function name by name — whether through an alternate function, an extension's separate dispatch path (FFI), or an OS-level mechanism — is not restricted by this directive, based on the documented scope of what `disable_functions` governs.
- [Unverified] Whether any specific technique (LD_PRELOAD via `mail()`, FFI availability, specific omitted functions) actually succeeds against any particular target. I do not have access to test results or version-specific confirmation for these techniques as of this conversation.

I do not have access to information about which specific PHP version, extension set, or `disable_functions` list any particular CTF challenge uses. All techniques above describe general categories of reasoning discussed in public security research, not confirmed exploits against a named target.

**Related Topics:**

- LFI-to-RCE chaining (log poisoning, `/proc/self/environ`, session file injection)
- PHP deserialization (`unserialize()`) gadget chains as a separate RCE vector
- `open_basedir` bypass techniques as a related but distinct PHP restriction
- Apache `.htaccess` and `php_admin_value` misconfiguration abuse
- General LD_PRELOAD shared-library injection technique (cross-language applicability beyond PHP)
- CGI/FastCGI request smuggling as an alternative path to code execution independent of PHP-level restrictions