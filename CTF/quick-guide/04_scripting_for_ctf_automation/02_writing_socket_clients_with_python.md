## Writing Socket Clients with Python for CTF Automation

### The Underlying Concept: Sockets and the BSD Socket API

A **socket** is an operating system abstraction representing one endpoint of a bidirectional communication channel. At the kernel level, a socket is a file descriptor — on Linux, everything is a file, and sockets are no exception. You can `read()`, `write()`, and `close()` them just like regular files.

The BSD socket API (which Python wraps) models a communication session as:

$$\text{Connection} = (\text{IP}_{src}, \text{Port}_{src}, \text{IP}_{dst}, \text{Port}_{dst}, \text{Protocol})$$

For CTF purposes, you almost always work with:
- **TCP** (`SOCK_STREAM`) — reliable, ordered, connection-oriented. Used for netcat-style challenges.
- **UDP** (`SOCK_DGRAM`) — unreliable, unordered, connectionless. Occasionally used in network challenges.

The TCP connection lifecycle relevant to CTF scripting:

```mermaid
sequenceDiagram
    participant C as Client (your script)
    participant S as CTF Server
    C->>S: SYN
    S->>C: SYN-ACK
    C->>S: ACK (connection established)
    C->>S: send() — your payload
    S->>C: recv() — server response
    C->>S: FIN
    S->>C: FIN-ACK
```

---

### Why Socket Clients in CTF

Netcat (`nc`) works for manual interaction, but CTF challenges frequently require:
- Solving a math or crypto challenge **within a timeout** (e.g., 3 seconds)
- Interacting across **multiple rounds** with changing data
- Parsing server output, computing a response, and sending it back — **programmatically**
- Automating brute force over a network service
- Handling **binary data** (not just printable ASCII)

Python's `socket` module gives you the raw control needed. `pwntools` (`pwn`) wraps it further and is the standard CTF library.

---

### Raw Python `socket` Module

#### Basic TCP Client Skeleton

```python
import socket

HOST = 'challenge.ctf.example'
PORT = 1337

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.connect((HOST, PORT))
    
    # Receive the banner/prompt
    data = s.recv(4096)
    print(data.decode())
    
    # Send a response (must include newline if server expects line input)
    s.sendall(b'hello\n')
    
    # Receive reply
    reply = s.recv(4096)
    print(reply.decode())
```

**Key Points:**
- `AF_INET` — address family IPv4. Use `AF_INET6` for IPv6.
- `SOCK_STREAM` — TCP. Use `SOCK_DGRAM` for UDP.
- `s.connect((HOST, PORT))` — initiates the 3-way handshake.
- `s.recv(4096)` — reads **up to** 4096 bytes. Does not guarantee you receive everything the server sent in one call. This is critical.
- `s.sendall(b'...')` — unlike `send()`, loops internally until all bytes are delivered to the kernel buffer.
- Data is always **bytes**, not strings. Encode/decode explicitly.

---

### The `recv()` Problem: Incomplete Reads

`recv(n)` returns *up to* `n` bytes. If the server sends 200 bytes, your first `recv(4096)` might return only 100. This is a fundamental property of TCP — it is a byte stream, not a message protocol.

#### Read Until Delimiter

```python
def recv_until(s, delimiter: bytes) -> bytes:
    buf = b''
    while delimiter not in buf:
        chunk = s.recv(1)          # read one byte at a time
        if not chunk:
            break                  # connection closed
        buf += chunk
    return buf
```

**When to use:** Server prompts end with a known string like `> `, `? `, or `\n`.

**Performance note:** Reading one byte at a time is slow but reliable for small messages. For high-throughput cases, read larger chunks and search the buffer.

#### Read Exactly N Bytes

```python
def recv_exactly(s, n: int) -> bytes:
    buf = b''
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed before receiving all data")
        buf += chunk
    return buf
```

**When to use:** Binary protocols where packet size is fixed or encoded in a header.

---

### Pwntools: The CTF Standard

`pwntools` (`from pwn import *`) wraps sockets into a `remote()` object with built-in framing, logging, and utility functions. It is the correct tool for almost all CTF socket scripting.

#### Connecting

```python
from pwn import *

# TCP remote connection
io = remote('challenge.ctf.example', 1337)

# Local process (for binary exploitation testing)
io = process('./challenge_binary')

# Context sets architecture, OS, log level
context.log_level = 'debug'   # prints all send/recv traffic
context.arch = 'amd64'
```

**Key Points:**
- `remote()` and `process()` share the same interface — you can swap between remote exploit and local testing by changing one line.
- `context.log_level = 'debug'` is invaluable — it shows every byte sent and received, color-coded.

#### Core recv Methods

```python
io.recv(n)              # receive up to n bytes
io.recvn(n)             # receive exactly n bytes (blocks until complete)
io.recvline()           # receive until \n (includes the newline)
io.recvuntil(b'> ')     # receive until the delimiter string is found
io.recvall()            # receive until EOF (connection closes)
io.clean()              # discard any buffered data
```

**Key Points:**
- All `recv*` methods have a `timeout` parameter: `io.recvuntil(b'> ', timeout=5)`.
- They return `bytes`. Decode with `.decode()` or use `io.recvline().decode().strip()`.

#### Core send Methods

```python
io.send(b'data')            # send raw bytes
io.sendline(b'data')        # send bytes + b'\n'
io.sendafter(b'> ', b'42')  # wait for prompt, then send
io.sendlineafter(b'> ', b'42')  # wait for prompt, then send + newline
```

`sendlineafter` is the most commonly used pattern for prompt-response challenges. It combines `recvuntil` + `sendline` in one call.

---

### Worked Example: Math Challenge Bot

**Challenge description:** Server sends arithmetic problems. Solve 100 in under 30 seconds. Get the flag.

**Example server output:**
```
Welcome! Solve 100 math problems to get the flag.
Problem 1: What is 4827 * 193?
> 
```

```python
from pwn import *
import re

io = remote('challenge.ctf.example', 1337)

# Consume the welcome banner
io.recvuntil(b'problems to get the flag.\n')

for i in range(100):
    # Wait for the problem line
    line = io.recvuntil(b'> ').decode()
    
    # Extract the expression using regex
    # Matches patterns like "What is 4827 * 193?"
    match = re.search(r'What is (.+?)\?', line)
    if not match:
        print("Unexpected format:", line)
        break
    
    expr = match.group(1).strip()
    
    # Evaluate safely — eval() is acceptable here since we control the input source
    # In production: avoid eval() on untrusted data
    result = eval(expr)
    
    io.sendline(str(result).encode())
    print(f"Problem {i+1}: {expr} = {result}")

# After all problems, receive the flag
response = io.recvall(timeout=3)
print(response.decode())

io.close()
```

**Why `eval()` here:** The expression comes from the CTF server, not from user input. The risk model is different from production code. Still, prefer `ast.literal_eval()` or a custom parser for non-arithmetic expressions.

---

### Worked Example: Binary Protocol Client

**Challenge:** Server sends a 4-byte little-endian integer indicating payload length, then that many bytes of data. You must XOR the payload with key `0xAA` and send back the result prefixed with the same 4-byte length header.

```python
from pwn import *
import struct

io = remote('challenge.ctf.example', 9999)

while True:
    # Read 4-byte length header (little-endian unsigned int)
    header = io.recvn(4)
    if not header:
        break
    
    length = struct.unpack('<I', header)[0]  # '<' = little-endian, 'I' = uint32
    
    if length == 0:
        # Server signals done
        flag = io.recvall()
        print(flag)
        break
    
    # Read exactly `length` bytes
    payload = io.recvn(length)
    
    # XOR each byte with 0xAA
    result = bytes(b ^ 0xAA for b in payload)
    
    # Send back: 4-byte length header + result
    io.send(struct.pack('<I', len(result)) + result)
```

**Key Points:**
- `struct.pack('<I', n)` — packs integer `n` as a 4-byte little-endian unsigned int.
- `struct.unpack('<I', data)` — returns a **tuple**; index `[0]` for the single value.
- Format string characters: `<` little-endian, `>` big-endian, `I` uint32, `H` uint16, `B` uint8, `Q` uint64.

---

### Worked Example: Timing-Sensitive / Parallel Connections

Some challenges require opening many connections quickly (e.g., brute force a PIN over the network):

```python
from pwn import *
import threading

HOST = 'challenge.ctf.example'
PORT = 4444
found = threading.Event()
flag_result = []

def try_pin(pin: int):
    if found.is_set():
        return
    try:
        io = remote(HOST, PORT, level='error')  # suppress per-thread logging
        io.recvuntil(b'PIN: ')
        io.sendline(str(pin).encode())
        response = io.recvline().decode().strip()
        if 'flag' in response.lower() or 'CTF{' in response:
            flag_result.append(response)
            found.set()
            print(f"[+] PIN: {pin:04d} => {response}")
        io.close()
    except Exception:
        pass

threads = []
for pin in range(10000):
    t = threading.Thread(target=try_pin, args=(pin,))
    threads.append(t)
    t.start()
    if len(threads) >= 50:               # throttle: max 50 concurrent connections
        for th in threads:
            th.join()
        threads = []

for th in threads:
    th.join()
```

[Inference] Many CTF servers will rate-limit or ban IPs if connections arrive too fast. Throttling to 20–50 concurrent connections is a reasonable starting heuristic, but behavior varies by challenge server.

---

### Handling SSL/TLS

Some challenges wrap the service in TLS:

```python
import socket, ssl

context = ssl.create_default_context()
context.check_hostname = False          # CTF certs are often self-signed
context.verify_mode = ssl.CERT_NONE    # disable cert verification for CTF use

raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
raw_sock.connect(('challenge.ctf.example', 4443))
tls_sock = context.wrap_socket(raw_sock, server_hostname='challenge.ctf.example')

tls_sock.sendall(b'hello\n')
print(tls_sock.recv(4096))
```

With pwntools:

```python
io = remote('challenge.ctf.example', 4443, ssl=True, ssl_verify=False)
```

---

### Setting Timeouts

Without a timeout, `recv()` blocks indefinitely. In CTF, this causes scripts that hang silently on unexpected server output.

```python
# Raw socket
s.settimeout(5.0)           # raises socket.timeout after 5 seconds on any blocking call

# pwntools per-call
io.recvuntil(b'> ', timeout=10)

# pwntools global
io.timeout = 5
```

**Pattern for debugging hangs:** Set `context.log_level = 'debug'` first. You will see exactly where the script stops receiving. Then inspect what the server is actually sending at that point.

---

### Encoding and Data Conversion Utilities

CTF socket challenges frequently mix binary and encoded data:

```python
from pwn import *

# Integer <-> bytes
p32(0xdeadbeef)             # pack as 4-byte little-endian: b'\xef\xbe\xad\xde'
p64(0xdeadbeef)             # pack as 8-byte little-endian
u32(b'\xef\xbe\xad\xde')   # unpack 4-byte little-endian -> int
u64(b'\xef\xbe\xad\xde\x00\x00\x00\x00')  # unpack 8-byte

# Hex
enhex(b'\xde\xad')          # -> 'dead'
unhex('dead')               # -> b'\xde\xad'

# Base64
b64e(b'data')               # encode
b64d('ZGF0YQ==')            # decode

# XOR
xor(b'hello', b'key')       # cyclic XOR of two byte strings
xor(b'hello', 0x41)         # XOR every byte with a single value
```

---

### Typical CTF Socket Script Template

```python
#!/usr/bin/env python3
from pwn import *
import re, struct

# ── Connection ──────────────────────────────────────────────────
HOST = 'challenge.ctf.example'
PORT = 1337
context.log_level = 'info'     # change to 'debug' when debugging

io = remote(HOST, PORT)
# io = process('./local_bin') # swap for local testing

# ── Interaction ─────────────────────────────────────────────────
banner = io.recvuntil(b'> ')
log.info(f"Banner: {banner.decode()}")

# ... challenge-specific logic here ...

# ── Flag extraction ─────────────────────────────────────────────
io.sendlineafter(b'> ', b'final_payload')
result = io.recvall(timeout=3)

flag = re.search(rb'[A-Z0-9_]+\{[^}]+\}', result)
if flag:
    log.success(f"Flag: {flag.group().decode()}")
else:
    log.warning("Flag not found. Raw output:")
    print(result)

io.close()
```

---

### Common Failure Patterns and Diagnostics

| Symptom | Likely Cause | Fix |
|---|---|---|
| Script hangs at `recvuntil` | Delimiter not present in server output | Enable `debug` logging; check actual server output |
| `EOFError` immediately | Server closed connection (wrong response or banned IP) | Check if you need to solve a proof-of-work first |
| Garbled output | Binary data decoded as UTF-8 | Use `.decode('latin-1')` or work in raw bytes |
| Correct answer rejected | Newline missing or extra whitespace | Use `sendline()` not `send()`; strip server output before parsing |
| `ConnectionRefused` | Wrong host/port, or VPN/network issue | Verify with `nc` manually first |
| Partial recv | Large response split across packets | Use `recvn()`, `recvall()`, or delimiter-based reading |

---

### Proof-of-Work Bypass Pattern

Many CTF servers prepend a PoW to prevent brute force. Common pattern:

```
Solve PoW: sha256(XXXX + "3f9a1b2c") starts with "0000"
```

```python
import hashlib, itertools, string

def solve_pow(prefix: str, suffix: str, difficulty: int) -> str:
    """Find X such that sha256(X + suffix) starts with difficulty leading zeros."""
    target = '0' * difficulty
    charset = string.ascii_letters + string.digits
    for length in range(1, 10):
        for candidate in itertools.product(charset, repeat=length):
            guess = ''.join(candidate)
            h = hashlib.sha256((guess + suffix).encode()).hexdigest()
            if h.startswith(target):
                return guess
    return ''

# Parse from server, solve, send
line = io.recvline().decode()
# e.g., "sha256(XXXX + '3f9a1b2c') starts with '0000'"
suffix = re.search(r"'([0-9a-f]+)'", line).group(1)
difficulty = len(re.search(r"'(0+)'", line.split('starts')[1]).group(1))
solution = solve_pow('', suffix, difficulty)
io.sendlineafter(b'> ', solution.encode())
```

[Inference] PoW format varies per CTF. The pattern above is illustrative; parse the specific format from your challenge's server output.

---

**Related Topics**

- Pwntools `tubes` in depth — `process()`, `ssh()`, `listen()` for reverse shells
- Automating binary exploitation — sending shellcode and ROP chains over sockets
- Writing pwntools scripts for heap exploitation challenges
- Parsing binary protocols with `struct` and `ctypes`
- Async socket clients with `asyncio` for high-concurrency CTF brute force
- Interacting with HTTP APIs in CTF — `requests` and `httpx` patterns
- Proof-of-work solving strategies — hashcash, GPU acceleration
- Building interactive CTF scripts with `pwntools` tubes and interactive mode