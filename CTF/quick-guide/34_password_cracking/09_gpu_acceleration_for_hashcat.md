## GPU Acceleration for Hashcat

### Underlying Concept

Password hashing at scale is an embarrassingly parallel problem: each candidate password is hashed independently, with no data dependency between candidates. This makes it well suited to GPU execution, since GPUs are architected around SIMD/SIMT (single-instruction, multiple-thread) execution — many cores executing the same instruction stream over different data simultaneously, rather than the CPU model of fewer cores optimized for sequential, branch-heavy execution.

A GPU consists of thousands of relatively simple cores grouped into compute units (AMD) or streaming multiprocessors (NVIDIA), each capable of running many threads concurrently. Hash computation for common CTF-relevant algorithms (MD5, SHA1, SHA256, NTLM) consists of fixed, branch-light arithmetic and bitwise operations — this maps cleanly onto GPU compute kernels, allowing thousands of candidate hashes to be computed per clock cycle across the device, rather than the handful a CPU thread could process serially.

Hashcat exploits this by compiling hash-cracking routines into OpenCL or CUDA kernels that execute on the GPU, with the CPU host primarily responsible for candidate generation orchestration, I/O, and dispatching work to the device rather than computing hashes itself.

### What the Challenge Looks Like

- Any password-cracking challenge (mask, dictionary, combinator, hybrid) where the volume of candidates is large enough that CPU-only cracking would be impractically slow within a competition time window.
- Challenge infrastructure or a write-up context explicitly mentioning GPU cracking, cloud GPU instances, or hash rates in the GH/s (billion hashes/sec) range.
- A hash type known to be GPU-friendly (fast, fixed-round algorithms: MD5, SHA1, NTLM) as opposed to memory-hard KDFs, which is itself a signal about whether GPU acceleration will provide meaningful speedup.

### How to Recognize It as the Correct Approach

GPU acceleration matters when:

- The keyspace, after mask/dictionary/combinator reduction, is still large enough that CPU hash rates would make the attack infeasible within available time.
- The target hash algorithm is one where GPU parallelism provides large speedup (fast, fixed-cost, non-memory-hard hashes).

It provides limited benefit when:

- The hash is a memory-hard KDF (Argon2, scrypt) or has a deliberately high per-hash cost (bcrypt with a high cost factor, PBKDF2 with many iterations). [Inference] Memory-hard algorithms are specifically designed to reduce the parallelism advantage GPUs otherwise provide, by requiring large amounts of fast memory per hash computation that limits how many parallel instances can run simultaneously on a single device — I cannot verify the exact degree of reduction for any specific algorithm/hardware combination without a benchmark, so this should be treated as [Inference], not a guaranteed outcome.

### Tool and Technique

Hashcat automatically detects and uses available GPU devices via OpenCL/CUDA backends. Relevant flags:

```
hashcat -I
```

- `-I`: lists detected devices (CPU and GPU) available to hashcat on the system, along with backend information (OpenCL/CUDA/HIP depending on vendor).

```
hashcat -b -m 0 -d 1
```

- `-b`: run built-in benchmark mode.
- `-m 0`: hash mode to benchmark (MD5 shown as example; substitute target hash mode).
- `-d 1`: restrict execution to device ID 1 (as listed by `-I`), useful for isolating GPU performance from CPU or from a specific GPU in a multi-GPU system.

```
hashcat -a 3 -m 1000 hash.txt ?a?a?a?a?a?a -w 3 -O
```

- `-w 3`: workload profile, controlling how aggressively hashcat utilizes the device (profiles typically range from lower to higher aggression, trading system responsiveness for throughput — [Unverified] exact numeric profile definitions and their precise behavioral differences should be checked against `hashcat --help` output on the installed version, since defaults and profile behavior can change between releases).
- `-O`: enables "optimized kernel" mode, which uses faster but more length-restricted kernels for supported hash types — [Unverified] exact length restrictions imposed by `-O` vary per hash mode and should be checked in hashcat's documentation or `--help` output for the specific mode in use, rather than assumed.

```
hashcat --backend-devices 1,2
```

- `--backend-devices`: explicitly selects which detected devices to use, allowing multi-GPU systems to split work across selected GPUs while excluding others (e.g., excluding an integrated GPU that would slow down the overall run).

On BlackArch/Arch systems, correct GPU driver and OpenCL/CUDA runtime setup (proprietary NVIDIA drivers with CUDA toolkit, or AMD ROCm/OpenCL stack) is a prerequisite for hashcat to detect and use the GPU at all — I cannot verify current exact package names or setup steps without checking current Arch/BlackArch repository state, since these change over time; per the topic scope, installation steps are assumed already handled.

### Why It Works at a Low Level

CPU cores are optimized for low-latency execution of complex, branching instruction streams — large caches, deep pipelines, sophisticated branch prediction — because general-purpose workloads are unpredictable and sequential. GPU cores sacrifice that per-core sophistication in exchange for raw core count and high aggregate throughput on workloads that are regular, parallel, and largely branch-free — which describes hash computation for algorithms like MD5/SHA1/NTLM almost exactly: the same fixed sequence of bitwise operations (rotations, XORs, additions, modular arithmetic) is applied to every candidate, with no data-dependent branching.

Hashcat's kernels are written to exploit this by structuring work so that thousands of threads execute the identical hash routine simultaneously, each operating on a different candidate password generated according to the current attack mode (mask, dictionary, combinator, hybrid). The GPU's memory hierarchy (registers, shared/local memory, global memory) is used to keep frequently accessed data — such as lookup tables used in certain hash algorithms — close to the compute units, minimizing latency that would otherwise bottleneck throughput.

Memory-hard KDFs resist this by deliberately requiring a large, fast memory footprint per single hash computation. [Inference] Because GPU parallelism relies on many simultaneous lightweight computations, and memory-hard algorithms require substantial memory per computation, the number of instances that can run in parallel on a fixed amount of GPU memory is constrained — reducing the multiplicative benefit GPUs otherwise provide relative to CPU execution. I cannot verify the precise magnitude of this reduction without benchmarking a specific algorithm on specific hardware, so treat this as reasoned inference rather than a measured claim.

### Worked Example

I cannot verify specific hash rate figures for any particular GPU model, hashcat version, or driver configuration without running a benchmark on that exact hardware, so no fabricated numbers are provided here. [Unverified]

To obtain real numbers for keyspace/time estimation (as covered in the mask-attack topic), the correct workflow is:

1. Run `hashcat -I` to confirm the GPU is detected.
2. Run `hashcat -b -m <mode>` to benchmark the actual hash rate $R$ on the actual hardware for the actual hash mode in the challenge.
3. Use that measured $R$, together with keyspace $N$ from `--keyspace`, to compute $T = N / R$ as described in the mask-attack estimation topic — using a real benchmarked value rather than an assumed or generic one, since GPU hash rates vary substantially by model, driver version, and hash algorithm.

```mermaid
flowchart TD
    A[Attack strategy chosen: mask/dictionary/combinator/hybrid] --> B[Confirm GPU detected: hashcat -I]
    B --> C{GPU detected?}
    C -->|No| D[Falls back to CPU-only execution
check drivers/OpenCL-CUDA setup]
    C -->|Yes| E[Benchmark real hash rate: hashcat -b -m mode]
    E --> F{Hash type GPU-friendly?
fast fixed-cost vs memory-hard}
    F -->|Fast hash: MD5/SHA1/NTLM| G[Large GPU speedup expected]
    F -->|Memory-hard: bcrypt/Argon2/scrypt| H[Limited GPU speedup
reconsider feasibility]
    G --> I[Use measured R in keyspace/time estimate]
    H --> I
    I --> J[Run attack with tuned -w and -O flags
as appropriate to hash mode]
```

### Diagram: CPU vs GPU Execution Model (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 260">
<text x="350" y="24" text-anchor="middle" font-size="15" font-weight="bold" fill="#222">CPU vs GPU Execution Model (svg_diagram)</text>

<text x="150" y="55" text-anchor="middle" font-size="13" fill="#333">CPU</text>

<rect x="60" y="65" width="60" height="40" fill="#eef" stroke="#446" />

<text x="90" y="89" text-anchor="middle" font-size="10" fill="#224">Core 1</text>

<rect x="140" y="65" width="60" height="40" fill="#eef" stroke="#446" />

<text x="170" y="89" text-anchor="middle" font-size="10" fill="#224">Core 2</text>

<rect x="220" y="65" width="60" height="40" fill="#eef" stroke="#446" />

<text x="250" y="89" text-anchor="middle" font-size="10" fill="#224">Core 3</text>

<text x="170" y="130" text-anchor="middle" font-size="11" fill="#555">Few cores, complex control logic,</text>

<text x="170" y="146" text-anchor="middle" font-size="11" fill="#555">optimized for sequential/branching work</text>

<text x="530" y="55" text-anchor="middle" font-size="13" fill="#333">GPU</text>

<g fill="#efe" stroke="#464">

<rect x="420" y="65" width="22" height="18" />

<rect x="446" y="65" width="22" height="18" />

<rect x="472" y="65" width="22" height="18" />

<rect x="498" y="65" width="22" height="18" />

<rect x="524" y="65" width="22" height="18" />

<rect x="550" y="65" width="22" height="18" />

<rect x="576" y="65" width="22" height="18" />

<rect x="602" y="65" width="22" height="18" />

<rect x="420" y="87" width="22" height="18" />

<rect x="446" y="87" width="22" height="18" />

<rect x="472" y="87" width="22" height="18" />

<rect x="498" y="87" width="22" height="18" />

<rect x="524" y="87" width="22" height="18" />

<rect x="550" y="87" width="22" height="18" />

<rect x="576" y="87" width="22" height="18" />

<rect x="602" y="87" width="22" height="18" />

</g>

<text x="530" y="130" text-anchor="middle" font-size="11" fill="#555">Many simple cores, same instruction,</text>

<text x="530" y="146" text-anchor="middle" font-size="11" fill="#555">different data — parallel hash candidates</text>

<text x="350" y="200" text-anchor="middle" font-size="12" fill="#333">Fast, fixed-cost hashes (MD5/SHA1/NTLM) map efficiently to GPU parallelism.</text>

<text x="350" y="220" text-anchor="middle" font-size="12" fill="#333">Memory-hard KDFs constrain parallel instance count per device, reducing relative GPU advantage.</text>

</svg>

I cannot verify this: any implicit claim above that a specific GPU model, driver, or hashcat version will produce a particular hash rate. All such figures must be obtained by direct local benchmarking (`hashcat -b`), not assumed from this content.

Correction: no unverified claim was stated as fact without labeling in this response to my knowledge; if any statement above reads as asserted fact rather than labeled inference, treat it as [Unverified] and verify independently before relying on it in competition.

**Related Topics**

- Mask attacks and brute-force with keyspace estimation (prior topic — measuring $R$ for time estimation)
- Combinator and hybrid attacks (prior topic)
- Rainbow table attacks with rcrack and ophcrack (prior topic — time-memory tradeoff contrasted with pure compute)
- Memory-hard KDFs and their resistance rationale (bcrypt, scrypt, Argon2)
- Multi-GPU and distributed cracking setups (task splitting across devices/machines)
- OpenCL vs CUDA backend differences and driver/runtime configuration on Linux