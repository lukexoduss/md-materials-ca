## Parallelism and Threading for Speed: concurrent.futures

### Overview

In CTF competitions, speed is frequently the constraint that separates a solved challenge from a timeout. Sequential brute-force, wordlist attacks, port scanning, and hash cracking loops are often too slow to complete within a competition window — or against a server with a session expiry timer. Python's `concurrent.futures` module provides a high-level, consistent interface for both thread-based and process-based parallelism, abstracting away the complexity of manual thread management, queues, and synchronization primitives.

The underlying question is: **why is your loop slow, and which kind of parallelism fixes it?**

---

### Underlying Concepts

#### The Two Bottleneck Types

Every slow loop is bottlenecked by one of two resources:

**I/O-bound:** The CPU is idle, waiting for a network response, disk read, or subprocess to return. The bottleneck is latency — the time the CPU spends doing nothing while waiting for an external system. HTTP requests, DNS lookups, and file reads are I/O-bound.

**CPU-bound:** The CPU is fully occupied computing — hashing, decoding, parsing, running cryptographic operations. The bottleneck is compute throughput. Hash cracking, image analysis, entropy calculation, and compression are CPU-bound.

The distinction matters because Python's Global Interpreter Lock (GIL) prevents true simultaneous CPU execution across threads in the same process:

|Bottleneck|Use|Why|
|---|---|---|
|I/O-bound|`ThreadPoolExecutor`|Threads release GIL during I/O; true concurrency achieved|
|CPU-bound|`ProcessPoolExecutor`|Separate processes have separate GILs; true parallelism|

#### The GIL in Detail

The GIL is a mutex inside CPython that allows only one thread to execute Python bytecode at a time. However, threads release the GIL during system calls — including network I/O (`socket.recv`), file I/O (`read`), and `time.sleep`. This means:

- 100 threads each waiting on HTTP responses can genuinely overlap their wait periods
- 100 threads each computing SHA-256 hashes cannot overlap — they serialize on the GIL

[Inference] For pure CPU-bound work, `ProcessPoolExecutor` achieves near-linear speedup up to the number of physical cores, though actual speedup depends on inter-process communication overhead and workload granularity.

---

### `concurrent.futures` Architecture

```mermaid
flowchart TD
    A[Main Process] --> B[Executor\nThreadPool or ProcessPool]
    B --> C[Worker 1]
    B --> D[Worker 2]
    B --> E[Worker N]
    C --> F[Future 1]
    D --> G[Future 2]
    E --> H[Future N]
    F --> I[as_completed / result]
    G --> I
    H --> I
    I --> J[Main: process results]
```

**Key abstractions:**

- **Executor** — manages a pool of workers; `submit()` sends work, `map()` maps a function over an iterable
- **Future** — represents the eventual result of a submitted task; analogous to a promise
- **`as_completed()`** — yields futures as they finish (not in submission order); critical for early exit and live progress
- **`executor.map()`** — simpler interface; yields results in submission order; blocks until each result is available in sequence

---

### `ThreadPoolExecutor` — I/O-Bound CTF Work

#### Basic Pattern

```python
#!/usr/bin/env python3
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

BASE = "https://target.ctf/user"
TOKEN = "known_token"
WORKERS = 50    # number of concurrent threads

def check_id(uid):
    """Returns (uid, data) if flag found, else (uid, None)"""
    try:
        r = requests.get(
            f"{BASE}/{uid}",
            headers={"Authorization": f"Bearer {TOKEN}"},
            timeout=5    # never omit timeout; hung threads block shutdown
        )
        if r.status_code == 200:
            data = r.json()
            text = str(data)
            if "flag{" in text or "ctf{" in text:
                return uid, data
    except requests.RequestException:
        pass    # network errors: skip silently
    return uid, None

with ThreadPoolExecutor(max_workers=WORKERS) as executor:
    # Submit all tasks upfront; executor manages the queue
    futures = {executor.submit(check_id, uid): uid for uid in range(1, 1001)}
    # dict comprehension: maps Future -> uid for reverse lookup

    for future in as_completed(futures):
        uid = futures[future]    # retrieve which uid this future was for
        try:
            result_uid, data = future.result()
            if data is not None:
                print(f"[+] FLAG at UID={result_uid}: {data}")
                # Cancel remaining futures (best-effort; running tasks complete)
                for f in futures:
                    f.cancel()
                break
        except Exception as e:
            print(f"[!] UID={uid} raised: {e}")
```

- `ThreadPoolExecutor(max_workers=50)` — creates a pool of 50 threads; threads are reused across submitted tasks
- `executor.submit(fn, arg)` — schedules `fn(arg)` on the pool; returns a `Future` immediately (non-blocking)
- `{executor.submit(...): uid for uid in range(...)}` — future-to-argument mapping; needed because `as_completed` yields futures in completion order, losing the original argument
- `as_completed(futures)` — iterator that yields each `Future` as its underlying task finishes; does not block until all are done
- `future.result()` — blocks until this specific future is done, then returns the value or re-raises any exception the worker raised
- `f.cancel()` — requests cancellation of pending (not yet started) futures; already-running tasks finish regardless
- `timeout=5` in `requests.get` — prevents threads from hanging indefinitely on unresponsive servers; without this, the executor may never shut down cleanly

#### Choosing `max_workers`

[Inference] For HTTP-bound workloads:

- Too few workers: underutilizes available network bandwidth
- Too many workers: exhausts server connection limits, triggers rate limiting, or hits OS file descriptor limits

A common heuristic for I/O-bound work: start with `min(32, os.cpu_count() + 4)` (the default in Python 3.8+), then tune upward based on server tolerance. For CTF targets, 20–100 workers is typical.

```python
import os
WORKERS = min(100, os.cpu_count() * 10)
```

---

### `ProcessPoolExecutor` — CPU-Bound CTF Work

#### Hash Preimage Search

```python
#!/usr/bin/env python3
from concurrent.futures import ProcessPoolExecutor, as_completed
import hashlib
import itertools
import string

TARGET_HASH = "1a79a4d60de6718e8e5b326e338ae533"    # MD5 to crack
CHARSET = string.ascii_lowercase + string.digits
LENGTH = 5

def check_chunk(candidates):
    """
    Receives a list of candidate strings.
    Returns the matching plaintext or None.
    CPU-bound: each process runs this independently.
    """
    for candidate in candidates:
        h = hashlib.md5(candidate.encode()).hexdigest()
        if h == TARGET_HASH:
            return candidate
    return None

def chunk_iterable(iterable, size):
    """Split an iterable into chunks of given size."""
    it = iter(iterable)
    while True:
        chunk = list(itertools.islice(it, size))
        if not chunk:
            break
        yield chunk

# Generate all candidates as strings
all_candidates = (
    "".join(p) for p in itertools.product(CHARSET, repeat=LENGTH)
)

CHUNK_SIZE = 10_000     # candidates per process batch
WORKERS = 8             # match physical core count

with ProcessPoolExecutor(max_workers=WORKERS) as executor:
    futures = {
        executor.submit(check_chunk, chunk): i
        for i, chunk in enumerate(chunk_iterable(all_candidates, CHUNK_SIZE))
    }

    for future in as_completed(futures):
        result = future.result()
        if result is not None:
            print(f"[+] Found: {result}")
            for f in futures:
                f.cancel()
            break
```

- `ProcessPoolExecutor` — spawns separate OS processes; each has its own GIL and Python interpreter
- `itertools.islice(it, size)` — takes at most `size` items from the iterator lazily; avoids materializing the full search space in memory
- Generator expression `(... for p in itertools.product(...))` — lazy; produces candidates on demand, not all at once
- Chunking is critical: submitting 10M individual tasks overwhelms the IPC queue; batching into 10k-candidate chunks amortizes task dispatch overhead
- `CHUNK_SIZE` tuning: [Inference] chunks too small → IPC overhead dominates; chunks too large → poor load balancing (a process gets stuck on a large chunk while others idle)

#### Why Not `ThreadPoolExecutor` Here

```python
# WRONG for CPU-bound — threads serialize on GIL, no speedup
with ThreadPoolExecutor(max_workers=8) as executor:
    ...  # 8 threads computing hashes still runs at ~1 thread speed
```

---

### Shared State and Thread Safety

Threads share memory; processes do not. Shared mutable state in threads requires synchronization.

#### Thread-Safe Result Collection with `threading.Lock`

```python
#!/usr/bin/env python3
from concurrent.futures import ThreadPoolExecutor
import threading
import requests

results = []
results_lock = threading.Lock()
# Lock: mutual exclusion primitive; only one thread holds it at a time

def probe(path):
    r = requests.get(f"https://target.ctf/{path}", timeout=5)
    if r.status_code == 200:
        with results_lock:
            # 'with lock' acquires on entry, releases on exit (even on exception)
            results.append((path, r.text))

with open("/usr/share/seclists/Discovery/Web-Content/common.txt") as f:
    paths = [line.strip() for line in f if line.strip() and not line.startswith("#")]

with ThreadPoolExecutor(max_workers=40) as executor:
    executor.map(probe, paths)
    # map() blocks until all tasks complete; results collected via side effect

print(f"[+] Found {len(results)} paths")
for path, body in results:
    print(f"  /{path}: {len(body)} bytes")
```

- `threading.Lock()` — creates a mutex; `with results_lock` is the context manager form of `acquire()`/`release()`
- `list.append()` is actually thread-safe in CPython due to the GIL, but using a lock is correct practice and necessary for compound operations (check-then-modify patterns)
- `executor.map(probe, paths)` — simpler than `submit` + `as_completed` when you don't need per-result callbacks or early exit; blocks until all are done

#### `threading.Event` for Early Exit Signal

```python
#!/usr/bin/env python3
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import requests

found_event = threading.Event()
# Event: a flag that can be set() by one thread and checked by others via is_set()

def try_password(password):
    if found_event.is_set():
        return None    # another thread found it; skip work

    try:
        r = requests.post(
            "https://target.ctf/login",
            json={"username": "admin", "password": password},
            timeout=5
        )
        if r.status_code == 200 and "flag" in r.text:
            found_event.set()    # signal all other workers
            return password
    except requests.RequestException:
        pass
    return None

with open("/usr/share/wordlists/rockyou.txt", encoding="latin-1") as f:
    wordlist = [line.strip() for line in f]

with ThreadPoolExecutor(max_workers=30) as executor:
    futures = {executor.submit(try_password, w): w for w in wordlist}
    for future in as_completed(futures):
        result = future.result()
        if result:
            print(f"[+] Password: {result}")
            break
```

- `threading.Event()` — a boolean flag with thread-safe `set()`, `clear()`, and `is_set()` methods
- `found_event.is_set()` check at the start of each worker — fast short-circuit; threads that haven't started their HTTP request skip immediately rather than making unnecessary network calls
- `found_event.set()` — unblocks any thread calling `event.wait()` and makes subsequent `is_set()` return `True`

---

### `executor.map()` vs `submit()` + `as_completed()`

```python
# map() — simpler, results in submission order, blocks per result
with ThreadPoolExecutor(max_workers=20) as executor:
    for result in executor.map(check_id, range(1, 1001), timeout=30):
        # timeout: raises TimeoutError if a result takes longer than N seconds
        if result:
            print(result)

# submit() + as_completed() — flexible, results in completion order, supports early exit
with ThreadPoolExecutor(max_workers=20) as executor:
    futures = [executor.submit(check_id, uid) for uid in range(1, 1001)]
    for future in as_completed(futures, timeout=60):
        result = future.result()
        if result:
            print(result)
            break
```

**Key Points:**

- `map()` yields results in the order tasks were submitted — if task 1 is slow, you wait for it even if tasks 2–100 are done
- `as_completed()` yields in wall-clock completion order — faster tasks unblock first; essential when you want to act on the first hit
- `map()` is appropriate when you need all results and order matters (assembling ordered chunks)
- `submit()` + `as_completed()` is appropriate for early exit, progress reporting, and heterogeneous task durations

---

### Practical CTF Patterns

#### Pattern 1: Parallel Directory Brute-Force

```python
#!/usr/bin/env python3
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

BASE = "https://target.ctf"
WORKERS = 50
INTERESTING_CODES = {200, 201, 301, 302, 401, 403, 500}

def probe_path(path):
    try:
        r = requests.get(f"{BASE}/{path}", timeout=4, allow_redirects=False)
        # allow_redirects=False: capture redirect responses (301/302) before following
        if r.status_code in INTERESTING_CODES:
            return path, r.status_code, len(r.content)
    except requests.RequestException:
        pass
    return None

with open("/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt") as f:
    wordlist = [l.strip() for l in f if l.strip() and not l.startswith("#")]

with ThreadPoolExecutor(max_workers=WORKERS) as executor:
    futures = {executor.submit(probe_path, p): p for p in wordlist}
    for future in as_completed(futures):
        result = future.result()
        if result:
            path, code, size = result
            print(f"[{code}] /{path} ({size} bytes)")
```

#### Pattern 2: Parallel Hash Cracking with `ProcessPoolExecutor`

```python
#!/usr/bin/env python3
from concurrent.futures import ProcessPoolExecutor, as_completed
import hashlib

TARGET = "5f4dcc3b5aa765d61d8327deb882cf99"    # MD5("password")

def crack_chunk(words):
    for word in words:
        if hashlib.md5(word.encode()).hexdigest() == TARGET:
            return word
    return None

def chunked(lst, n):
    for i in range(0, len(lst), n):
        yield lst[i:i+n]

with open("/usr/share/wordlists/rockyou.txt", encoding="latin-1", errors="ignore") as f:
    words = [l.strip() for l in f]

CHUNK = 5000
WORKERS = 8    # match nproc output

with ProcessPoolExecutor(max_workers=WORKERS) as executor:
    futures = {executor.submit(crack_chunk, chunk): i
               for i, chunk in enumerate(chunked(words, CHUNK))}
    for future in as_completed(futures):
        result = future.result()
        if result:
            print(f"[+] Cracked: {result}")
            for f in futures:
                f.cancel()
            break
```

#### Pattern 3: Async-Style Fan-Out with Rate Limiting

```python
#!/usr/bin/env python3
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
import time
import threading

# Semaphore limits concurrent in-flight requests regardless of thread count
# Useful when server rate-limits by concurrent connection count
sem = threading.Semaphore(10)
# Semaphore(N): at most N threads inside the 'with sem' block simultaneously

def probe(uid):
    with sem:    # acquire slot; blocks if 10 others are already inside
        try:
            r = requests.get(f"https://target.ctf/api/user/{uid}", timeout=5)
            time.sleep(0.05)    # polite delay inside the semaphore
            return uid, r.json()
        except Exception:
            return uid, None

with ThreadPoolExecutor(max_workers=50) as executor:
    futures = {executor.submit(probe, uid): uid for uid in range(1, 500)}
    for future in as_completed(futures):
        uid, data = future.result()
        if data and "flag" in str(data):
            print(f"[+] UID={uid}: {data}")
```

- `threading.Semaphore(10)` — internal counter initialized to 10; `with sem` decrements on entry, increments on exit; blocks when counter reaches 0
- Having 50 threads but a semaphore of 10 means 50 threads are ready to work but only 10 are in the network call simultaneously — decouples thread pool size from concurrency limit

#### Pattern 4: Chunked Processing with Progress Reporting

```python
#!/usr/bin/env python3
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
import sys

def check(candidate):
    r = requests.post("https://target.ctf/verify",
                      json={"token": candidate}, timeout=5)
    return candidate, r.status_code == 200

candidates = [f"{i:04x}" for i in range(0x10000)]
# f"{i:04x}": formats integer as lowercase hex, zero-padded to 4 digits
# range(0x10000): 0 to 65535 — all 4-hex-digit tokens

total = len(candidates)
done = 0

with ThreadPoolExecutor(max_workers=40) as executor:
    futures = {executor.submit(check, c): c for c in candidates}
    for future in as_completed(futures):
        candidate, hit = future.result()
        done += 1

        # Progress bar to stderr (doesn't pollute stdout results)
        print(f"\r[{done}/{total}] {done*100//total}%", end="", file=sys.stderr)

        if hit:
            print(f"\n[+] Token: {candidate}", file=sys.stdout)
            break

print(file=sys.stderr)    # newline after progress bar
```

- `f"{i:04x}"` — format spec: `04` = zero-pad to 4 chars, `x` = lowercase hexadecimal
- `print(..., end="", file=sys.stderr)` — carriage return (`\r`) overwrites the current line; progress goes to stderr so stdout stays clean for piping results
- `done += 1` — not protected by a lock here; in CPython, integer increment is GIL-protected for this use case, but [Inference] correctness guarantees for shared counters are implementation-specific

---

### Exception Handling in Futures

```python
from concurrent.futures import ThreadPoolExecutor, as_completed

def risky(x):
    if x == 42:
        raise ValueError("bad input")
    return x * 2

with ThreadPoolExecutor(max_workers=4) as executor:
    futures = {executor.submit(risky, i): i for i in range(100)}
    for future in as_completed(futures):
        try:
            result = future.result()
            # future.result() re-raises any exception the worker raised
        except ValueError as e:
            i = futures[future]
            print(f"[!] Task {i} failed: {e}")
        except Exception as e:
            print(f"[!] Unexpected: {e}")
```

**Key Points:**

- Exceptions in worker functions are captured inside the `Future` object and re-raised when `.result()` is called
- Without a `try/except` around `future.result()`, a single worker exception silently kills that result branch
- Always wrap `future.result()` in exception handling in CTF scripts — targets often return malformed JSON, close connections abruptly, or have intermittent errors

---

### Shutdown and Cleanup

```python
import signal
from concurrent.futures import ThreadPoolExecutor

executor = ThreadPoolExecutor(max_workers=20)

def handle_sigint(sig, frame):
    print("\n[!] Interrupted — shutting down executor")
    executor.shutdown(wait=False, cancel_futures=True)
    # wait=False: don't block waiting for running tasks to finish
    # cancel_futures=True: cancel all pending (not yet started) futures
    raise SystemExit(0)

signal.signal(signal.SIGINT, handle_sigint)
# Register handler for Ctrl-C (SIGINT)
```

- `executor.shutdown(wait=True)` — default behavior when exiting `with` block; waits for all futures
- `cancel_futures=True` — Python 3.9+; cancels queued work that hasn't started yet
- `wait=False` — returns immediately; already-running tasks finish in background (daemon threads)

---

### Comparison: `concurrent.futures` vs Alternatives

|Tool|Parallelism Type|Best For|Complexity|
|---|---|---|---|
|`concurrent.futures`|Thread / Process|General CTF automation|Low|
|`asyncio` + `aiohttp`|Cooperative async|Massive HTTP concurrency (1000+)|Medium|
|`multiprocessing`|Process|Fine-grained IPC, shared memory|High|
|`threading`|Thread|Manual lock management|High|
|`subprocess` + `xargs`|Process|Wrapping CLI tools|Low|

[Inference] For most CTF scenarios, `concurrent.futures` hits the sweet spot: readable, sufficient performance, minimal boilerplate. `asyncio` + `aiohttp` outperforms it for extremely high concurrency (thousands of simultaneous connections) but requires a fundamentally different programming model.

---

### Worked Example: Full Parallel Brute-Force with Session Chaining

**Scenario:** A challenge requires: (1) obtain a session cookie from `/start`, (2) brute-force a 4-hex-digit token at `/check` using that session, (3) extract the flag. Sessions are per-connection so each thread needs its own session.

```python
#!/usr/bin/env python3
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
import threading
import sys

BASE = "https://token.ctf"
WORKERS = 30
found = threading.Event()

def try_token(token):
    """Each call creates its own session — no shared state."""
    if found.is_set():
        return None

    s = requests.Session()
    try:
        # Step 1: obtain session cookie
        s.get(f"{BASE}/start", timeout=5)

        # Step 2: submit token
        r = s.post(f"{BASE}/check",
                   json={"token": token},
                   timeout=5)

        if r.status_code == 200:
            data = r.json()
            if data.get("result") == "correct":
                found.set()
                return token, data.get("flag")
    except requests.RequestException:
        pass
    finally:
        s.close()    # release connection back to pool
    return None

candidates = [f"{i:04x}" for i in range(0x10000)]
total = len(candidates)
done = 0

with ThreadPoolExecutor(max_workers=WORKERS) as executor:
    futures = {executor.submit(try_token, t): t for t in candidates}

    for future in as_completed(futures):
        done += 1
        print(f"\r[{done}/{total}]", end="", file=sys.stderr)

        try:
            result = future.result()
            if result:
                token, flag = result
                print(f"\n[+] Token: {token}")
                print(f"[+] FLAG:  {flag}")
                sys.exit(0)
        except Exception as e:
            pass

print("\n[-] Not found", file=sys.stderr)
```

**Output:**

```
[38291/65536]
[+] Token: 95a3
[+] FLAG: flag{concurrent_token_cracked}
```

- Per-thread `requests.Session()` — each thread owns its own session (cookies, connection pool); no shared state means no locks needed for the HTTP layer
- `s.close()` in `finally` — releases the session's underlying connections; prevents file descriptor exhaustion over 65536 iterations
- `sys.exit(0)` inside `with` block — triggers executor `__exit__`, which calls `shutdown(wait=True)`, which cancels pending futures and waits for running ones

---

**Related Topics:**

- `asyncio` + `aiohttp` for cooperative async HTTP at scale
- `multiprocessing.Pool` and shared memory (`multiprocessing.Value`, `Array`) for fine-grained IPC
- `threading.Semaphore` and `threading.Barrier` for advanced synchronization patterns
- `queue.Queue` for producer-consumer pipeline architectures in CTF tooling
- `tqdm` integration with `concurrent.futures` for progress bars
- `ProcessPoolExecutor` with `initializer` for per-process setup (loading wordlists once per process)
- Rate limiting and backoff strategies: `tenacity` library for retry with exponential backoff
- `asyncio.Semaphore` for async concurrency throttling
- Profiling parallelism bottlenecks: `cProfile`, `py-spy`, GIL contention analysis
