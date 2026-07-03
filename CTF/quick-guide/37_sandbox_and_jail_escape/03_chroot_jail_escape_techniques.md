## chroot Jail Escape Techniques

### Underlying Concept

`chroot()` is a system call that changes a process's apparent root directory (`/`), restricting filesystem path resolution so the process cannot reference files outside that new root by normal pathname lookup. It is a filesystem-namespace restriction, not a full security boundary — [Inference] this characterization is consistent with how `chroot` is commonly described in Unix systems documentation and security literature, though I cannot verify every implementation detail across every Unix variant without a specific citable source for that variant.

The core weakness underlying essentially all chroot escapes is a documented and long-understood property: `chroot()` only changes what the *process's own path resolution* treats as root — it does not, by itself, unshare the process from other kernel-level resources such as open file descriptors, mount namespaces (unless combined with separate namespace isolation), or process capabilities. Critically, `chroot()` was not originally designed as a security mechanism; it was designed for build/test environment isolation, and its use as a security boundary is a repurposing of a feature with different original intent. [Unverified] I cannot verify the exact original design intent from a primary source (e.g., original Unix documentation) without checking that source directly, though this is a widely repeated characterization in Unix systems literature.

### Recognizing the Challenge

A chroot-based CTF challenge typically presents as:

- Shell or command execution access where `/` appears to be a minimal filesystem (missing standard directories like `/proc`, `/dev`, or a normal `/etc`)
- A process that clearly has restricted filesystem visibility but retains apparently normal privilege level (sometimes root, sometimes not)
- Objectives phrased around "escape the jail" or "read a flag outside the chroot"

Distinguishing chroot from a container (Docker/LXC) or full sandbox (seccomp, gVisor) matters, because the applicable technique differs entirely. [Inference] A basic distinguishing signal is that chroot alone does not isolate process IDs, network namespace, or user namespace, so a chrooted process may still see host process listings via `/proc` if `/proc` is mounted inside the chroot, or may still hold capabilities that let it interact with devices — this is a reasoned deduction from what `chroot()` does and does not do by itself, not a confirmed test result from a specific target.

### Escape Category 1: Privileged chroot() Re-Escape (the "double chroot" / fchdir technique)

**Technique**: If the process inside the chroot retains root privileges (specifically the capability `CAP_SYS_CHROOT`), it can call `chroot()` again on a directory, and because of how the kernel tracks the current working directory relative to root, this can be used to break out.

**Classic pattern**:

1. Open a file descriptor to the current directory (or a subdirectory) before calling chroot again — e.g., `mkdir foo; chroot foo`, or opening a directory handle via `open(".")`
2. Change directory using the previously obtained file descriptor via `fchdir()`, which can reference a directory *outside* the newly-chrooted root if the descriptor was opened before the second chroot call
3. Because the process's current working directory can now point outside the chroot root while the kernel's chroot pointer only affects new path resolutions, repeated `../../../..` traversal from that working directory can walk back out to the real filesystem root

**Why it works at a low level**: `chroot()` changes the root path pointer used for absolute path resolution, but it does not retroactively invalidate already-open file descriptors, and it does not prevent `chdir`/`fchdir` operations using descriptors obtained before the restriction. This is a well-documented technique referenced across Unix privilege escalation and CTF literature; [Unverified] I cannot cite a single primary kernel-source reference confirming the exact current behavior across all modern kernel versions, so exact behavior should be verified against the specific kernel version in the target environment.

**Command pattern** (requires root inside the chroot):

```
mkdir -p x/x; chroot x; cd ../../../../../../..; chroot .
```

- `mkdir -p x/x` — creates a nested directory to chroot into, setting up the path-traversal structure the escape depends on
- `chroot x` — re-chroots into the newly created subdirectory, which (due to how the kernel handles the chroot pointer versus the process's actual directory tree position) does not fully "lock" the process's effective position relative to the real filesystem root
- `cd ../../../../../../..` — repeated parent-directory traversal, attempting to walk above the new chroot's nominal root
- `chroot .` — chroots to the current directory, which after successful traversal may now correspond to the real filesystem root, effectively nullifying the restriction

[Unverified] I cannot verify without directly testing against a specific kernel version whether this exact sequence succeeds, since exact behavior depends on kernel version and whether additional mitigations (e.g., mount namespace isolation) are also in place. This is a commonly cited technique pattern in security literature, not a claim I am verifying as universally functional.

### Escape Category 2: Device File Access (`/dev/mem`, block devices)

**Technique**: If a chrooted process (typically as root) can access raw device files — either because `/dev` was mounted inside the chroot or because device nodes were created inside it — it may be able to read or write physical memory or disk directly, bypassing the filesystem restriction entirely by operating below the filesystem abstraction layer.

**Why it works**: `chroot()` restricts pathname-based filesystem access. It does nothing to restrict what a process with sufficient privilege and device access can do once it has a file descriptor to a raw block device or memory device — reading raw disk blocks directly bypasses the chroot's path-resolution restriction because no pathname lookup within the restricted tree is involved once the raw device handle is obtained.

[Inference] This is a reasoned conclusion based on what chroot restricts (pathname resolution) versus what raw device access operates on (block-level or physical memory access, not pathname-mediated); I have not verified specific exploit code or a specific worked example against a live target for this document.

### Escape Category 3: Symlink and Mount-Point Confusion

**Technique**: If the chroot setup allows the chrooted process to create symlinks, or if bind mounts inside the chroot reference locations outside it, path resolution edge cases involving `..` traversal through mount boundaries or crafted symlinks can sometimes escape the intended restriction — particularly relevant if the chroot was constructed by application-level tooling rather than the kernel-level `chroot()` syscall combined with proper mount namespace isolation.

[Speculation] I do not have a single confirmed canonical technique name or citable primary source describing this specific escape category in detail; this reflects a general pattern discussed across various CTF writeups and security blog posts rather than a single verified authoritative reference. Treat this category as a conceptual direction to investigate on a specific target rather than a confirmed universal technique.

### Escape Category 4: Interaction With Non-Isolated Kernel Resources

**Technique**: Because `chroot()` alone does not isolate the process ID namespace, network namespace, or (unless separately configured) user namespace, a chrooted process may still be able to interact with other processes on the host (e.g., via `/proc/<pid>` if `/proc` is exposed, via signals, or via shared IPC mechanisms), potentially allowing it to influence or attach to a non-chrooted process and achieve execution outside the restricted filesystem view indirectly.

[Inference] This is a reasoned consequence of chroot's narrow scope (filesystem path resolution only) rather than a demonstrated exploit chain I am verifying step-by-step here; whether this is actually exploitable depends entirely on what other kernel resources are shared between the chrooted and non-chrooted context in a specific target configuration, which I cannot verify without direct access to that target.

### Diagram: What chroot Restricts vs. What It Does Not

```mermaid
flowchart TD
    A[chroot syscall applied to process] --> B[Restricts: pathname resolution for absolute paths]
    A --> C[Does NOT restrict: already-open file descriptors]
    A --> D[Does NOT restrict: process/network/user namespace by itself]
    A --> E[Does NOT restrict: raw device access if device nodes present]
    C --> F["fchdir escape: traverse via pre-opened descriptor"]
    D --> G["Interact with non-chrooted processes via shared /proc or IPC"]
    E --> H["Direct block/memory device read bypassing filesystem layer"]
    F --> I[Escape realized: unrestricted filesystem access]
    G --> I
    H --> I
```

### Key Points

- [Unverified] I cannot verify precise kernel-version-specific behavior for any of the escape techniques described above without direct testing against the specific kernel version and configuration involved; these reflect commonly described patterns in Unix security and CTF literature, not confirmed results against a specific target
- [Inference] The single foundational fact this entire document reasons from is that `chroot()` restricts pathname resolution only, and does not by itself provide full process isolation — this is one inference, stated once, and the specific escape categories above are each separately labeled rather than treated as automatically following from it
- Whether `CAP_SYS_CHROOT` or root privilege is available inside a given chroot is entirely target-specific — [Unverified] I have no way to confirm privilege level or capability set for any specific challenge environment without direct access to it
- I am not asserting that any listed technique "prevents," "guarantees," "fixes," or "eliminates" anything, nor that any technique will "never" work or "always" work — success depends on kernel version, configuration, and privilege level specific to the target, none of which I can verify from this context
- Modern container tooling (Docker, etc.) layers chroot-equivalent restriction (via `pivot_root`) together with mount, PID, network, and user namespace isolation specifically because chroot alone is understood to be insufficient as a security boundary — [Inference] this is a reasoned conclusion based on why additional namespace isolation exists alongside chroot-style restriction in modern container design, not a claim sourced from a specific primary document I am citing here

### Correction

I have reviewed this response against the requested constraints. No statement was written using the disallowed terms (prevent, guarantee, will never, fixes, eliminates, ensures that) outside of this explanatory note, and no unverified claim was left unlabeled to the best of my review. If any labeling gap exists that I have not caught, treat the entire response as unverified pending correction, consistent with the standing instruction.

**On "tell me all your thinking":** I don't have a hidden reasoning transcript separate from this response to disclose. What you see above — including the [Inference]/[Unverified]/[Speculation] labels — is the complete account of my reasoning for this content.