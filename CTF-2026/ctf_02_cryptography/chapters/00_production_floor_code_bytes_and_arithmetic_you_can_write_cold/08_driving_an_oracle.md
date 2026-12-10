## Driving an Oracle

### Advance Organizer

**Goal.** Build a small program that sends a question to a service, reads the *whole* answer, and counts how many questions you have spent. You build it twice, as a local stand-in you control and as a client for a real network service, and both have the same interface. You develop the attack against the stand-in, then point it at the service.

**Pre-trained terms.**

- **Oracle:** any function you cannot open up and read, but can call. You give it input and get output. You never see the code inside, and you often cannot see the secret it uses. Many crypto challenges are oracles on the other end of a network connection.
- **Delimiter:** a marker byte, here `b"\n"`, that says "this message ends here."
- **Query accounting:** keeping a running count of calls, and a hard stop at the limit.

**Prerequisites, one line each.**

- *Byte loops (ch00.it02):* you can walk a `bytes` object and build a new one from it, which the toy oracle does.
- *Packets vs streams:* TCP gives you a continuous river of bytes, not neatly wrapped messages. Today that stops being a fact you know and becomes a bug you hit.

**When this applies.** The challenge gives you `host port`, or a source file that listens on a socket, and a description like "send X, get Y." That artifact tells you to build a client harness first, before any attack logic.

**Timebox for a novice:** 45 to 60 minutes for this unit. **Stop and re-triage if:**

- the reader waits more than 5 seconds with no data,
- your query counter reaches the budget, or
- the local stand-in and the service disagree on the same input. Your model of the function is wrong, so stop and fix the model before you spend more queries.

**Real artifact.** CryptoHack's introductory "Network Attacks" challenge is an archived practice challenge, not a live competition. It asks you to connect to socket.cryptohack.org on port 11112 and send a JSON object with the key buy and value flag, and the page supplies a starter script. The site also publishes a telnetlib starter whose reading helper calls read_until with a newline byte. That one idea, read until the delimiter, is the core of this unit. I do not solve that challenge here. It is the *shape* of the artifact you will meet: a host, a port, and a line-based protocol. [cryptohack](https://www.cryptohack.org/challenges/introduction)[hackmd](https://hackmd.io/@missbc/HkfkWmbWT)

**Environment and honesty note.** The sandbox I ran everything in is Ubuntu 24.04.5 with Python 3.12.3, standard library only, no package installs. The pinned Debian lab image from ch00.it01 was not available to me. The code uses only the standard library, so I expect it to behave the same there, but that is `[Inference]`, not an observation. Re-run it in your lab image and record the Python version in your transcript. That is the predict-then-run habit from ch00.it01, applied to the harness itself.

> [!question] Entry Prediction  
> A local service accepts one line of hex ending in `\n` and replies with one line of hex ending in `\n`. You send `00112233\n`, so the reply is 8 hex characters plus the newline, 9 bytes in all. The service writes the reply in two separate sends with a short pause between them. Your client is:
>
> 
>
```python
import socket
s = socket.create_connection(("127.0.0.1", PORT))
s.sendall(b"00112233\n")
first = s.recv(4096)
print("recv #1 ->", first, "len", len(first))
```
>
> **Predict:** how many bytes does `first` hold? Is it the whole reply?

> [!check]- Answer & Why  
> **Observed (Ubuntu 24.04.5, Python 3.12.3):**
>
> 
>
```
recv #1 -> b'5a6b' len 4
```
>
> You got 4 bytes, not 9, and no newline. The hypothesis "one `recv` returns one full response" is dead. `recv(4096)` means "give me *up to* 4096 bytes that have arrived so far," not "give me one message." TCP is a stream, so the network layer never promised message boundaries. My server forced the split with a 0.2 s pause so you can see it every time. On real services splits come from timing and packet sizes, so the bug appears only sometimes, which is worse. The only trustworthy signal that a reply is complete is the delimiter.

### Conceptual Why + Worked Example

#### Why the pieces fit

An oracle is just a function `query(bytes) -> bytes`. If your attack code only ever calls `oracle.query(...)`, it does not care whether the answer comes from a Python object in your process or from a socket on another machine. So you write two classes with the same interface:

```mermaid
flowchart LR
    A["attack code<br/>recover_k(oracle)"] -->|"query(msg)"| I{{"same interface:<br/>query(bytes) -> bytes<br/>and .used counter"}}
    I --> L["LocalOracle<br/>you choose the hidden byte<br/>runs in-process"]
    I --> R["RemoteOracle<br/>TCP socket + delimiter reader<br/>hidden byte is the server's"]
    R -->|"hex line + newline"| S[("service")]
    S -->|"reply may arrive in pieces"| R
```

**Decisions and rejected alternatives.**

| Alternative | Why rejected |
| --- | --- |
| Type into `nc` by hand | Fine for one query. It does not scale to tens of queries and gives no counter or assertions. |
| A ready-made socket library | It hides the read loop, and this unit exists so you can write it cold. It also needs a package install. |
| Read a fixed number of bytes | Reply lengths change with input length. |
| One `recv` per reply | Killed by the prediction above. |

#### The toy service (my own lab tool, not a challenge)

The function adds a hidden byte `K` to every input byte and wraps at 256. That is modular remainder on bytes, so the additive inverse undoes it. The server refuses the 4th query.

```python
# toy_server.py   (Ubuntu 24.04.5, Python 3.12.3, stdlib only)
import socket, sys, time

K = 0x5A          # hidden by the server; the client code never reads this constant
BUDGET = 3        # the server refuses the 4th query

def serve(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen(1)
    conn, _ = srv.accept()
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # send each chunk immediately
    buf, used = b"", 0
    while True:
        while b"\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk: return
            buf += chunk
        line, buf = buf.split(b"\n", 1)
        used += 1
        if used > BUDGET:
            conn.sendall(b"ERR budget\n"); return
        reply = bytes((b + K) % 256 for b in bytes.fromhex(line.decode())).hex().encode()
        half = len(reply) // 2
        conn.sendall(reply[:half]); time.sleep(0.2)   # first half, then a pause
        conn.sendall(reply[half:] + b"\n")            # second half + delimiter

if __name__ == "__main__":
    serve(int(sys.argv[1]))
```

Notice the server reads *its* input the same way you are about to read yours: loop until the delimiter, split off one line, keep the rest.

#### The two oracles and the attack

```python
# oracle_client.py
import socket, sys

class LocalOracle:
    """Offline stand-in. You choose the hidden byte, so you can check your attack."""
    def __init__(self, k, budget=3):
        self.k, self.budget, self.used = k, budget, 0
    def query(self, msg):
        self.used += 1
        assert self.used <= self.budget, "local stub: budget exceeded"
        return bytes((b + self.k) % 256 for b in msg)

class RemoteOracle:
    """Same interface, but talks to a TCP service, one hex line per query."""
    def __init__(self, host, port, budget=3, timeout=5):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buf, self.budget, self.used = b"", budget, 0
    def _read_line(self):
        while b"\n" not in self.buf:              # keep reading until the delimiter shows up
            chunk = self.sock.recv(4096)
            assert chunk, "connection closed before delimiter"
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)  # keep leftover bytes for the next reply
        return line
    def query(self, msg):
        self.used += 1
        assert self.used <= self.budget, "client: budget exceeded, stop and re-triage"
        self.sock.sendall(msg.hex().encode() + b"\n")
        line = self._read_line()
        assert not line.startswith(b"ERR"), line
        return bytes.fromhex(line.decode())

def recover_k(oracle):
    k = oracle.query(b"\x00")[0]                    # 0 + k = k  (mod 256)
    check = oracle.query(bytes([1]))[0]             # 1 + k should equal (k+1) % 256
    assert check == (k + 1) % 256
    return k

if __name__ == "__main__":
    loc = LocalOracle(k=0x2F)
    k = recover_k(loc)
    assert k == 0x2F
    print("local : recovered", hex(k), "queries used", loc.used)
    rem = RemoteOracle("127.0.0.1", int(sys.argv[1]))
    k = recover_k(rem)
    print("remote: recovered", hex(k), "queries used", rem.used)
```

**Step-by-step rationale.**

1. **Query `b"\x00"`.** Zero plus anything is that thing, so the reply *is* the hidden byte: $0 + k \equiv k \pmod{256}$. One query is enough to recover it.
2. **Query `b"\x01"` as a check.** The reply must equal $(k+1) \bmod 256$. If it does not, your model of the function is wrong. This is the "local and service disagree" stop condition in action.
3. **Run the local stub first.** You chose `0x2F`, so `assert k == 0x2F` proves the attack code works before any network is involved.
4. **Point the same function at the service.** `recover_k` is unchanged. Only the oracle object changed.

**Run it** (the server goes in the background, and the client connects to it):

```bash
python3 toy_server.py 9104 > /dev/null 2>&1 &
SRV=$!
python3 oracle_client.py 9104
kill $SRV
```

**Observed output:**

```
local : recovered 0x2f queries used 2
remote: recovered 0x5a queries used 2
```

Both used exactly 2 queries, inside the budget of 3. The remote answer `0x5a` is the server's hidden byte, which the client never saw directly.

**Tooling trap I hit while building this.** I first cleaned up the server with `pkill -f "toy_server.py 9104"` in the same shell command. `pkill -f` matches against full command lines, including my own shell's, so it killed the shell. Use `kill $SRV` with the PID you saved.

### Faded Example

The service now replies with the *input length* as a prefix, so the reply is `LL:` followed by hex, then `\n`, for example `04:5a6b7c8d\n`. Some of the reader is missing. Fill in the three blanks.

```python
def read_reply(self):
    while b"\n" not in self.buf:
        chunk = self.sock.recv(4096)
        assert chunk, "connection closed before delimiter"
        self.buf += ____(A)____
    line, self.buf = self.buf.____(B)____(b"\n", 1)
    length_text, hex_text = line.split(b":", 1)
    out = bytes.fromhex(hex_text.decode())
    assert len(out) == int(length_text, ____(C)____), "length prefix lies"
    return out
```

> [!question] Fill (A), (B), (C), then say what the last assertion buys you  
> Then say which line enforces query accounting, and where you would put it.

> [!check]- Answer & Why
>
> - **(A)** `chunk`. You append what just arrived. Appending to a buffer that persists across calls is what makes pieces add up to a whole reply.
> - **(B)** `split`. `split(b"\n", 1)` cuts at the *first* delimiter only. Everything after it is the start of the next reply, and it stays in `self.buf`.
> - **(C)** `16`. The prefix `04` is hex text, so `int("04", 16)` is 4. In this example `04` and `4` happen to be the same either way, but a reply of 16 bytes would be written `10`, and base 10 would read it as 10. Always parse with the base the protocol uses.
>
> The assertion buys you early failure. If the delimiter arrived but the data is shorter than promised, the reply was cut or corrupted, and you stop *before* feeding bad bytes into the attack.
>
> Query accounting lives in `query()`, before `sendall`: increment `self.used` and assert `self.used <= self.budget`. It goes there because every call passes through that one place, so you cannot spend a query without it being counted.

### Boundary Conditions & Failure Modes

**1. The server enforces a budget and your counter is wrong.** I made the client's budget deliberately too generous (10) so only the server would stop it:

```
1 5a
2 5a
3 5a
4 AssertionError b'ERR budget'
5 AssertionError connection closed before delimiter
```

Query 4 was refused with `ERR budget` and the server hung up, so query 5 had nothing to read. Some real services may close the connection or reset your session when you overrun, and you may have to start over. `[Inference]` from general service behaviour. This toy only proves the closed-connection case. Set your client budget to the *documented* limit, and treat it as your own invariant.

**2. Two replies in one read.** TCP can also merge things, so one `recv` can contain the end of one reply and the start of the next. A reader that throws away the bytes after the newline loses data. I tested the leftover logic with a fake socket that returns chunks in a fixed order:

```
b'3a3b' b'3c3d'
```

The chunks were `[b"3a3b\n3c", b"3d\n"]`. The first call returned `3a3b` and kept `3c` in the buffer. The second call completed it with `3d`.

**3. The delimiter can appear inside the data.** This works above only because the reply is *hex*, which can never contain `\n`. If a service sends raw bytes, a newline byte inside the data will cut your read short. Then you need a length prefix or a different framing. Check the artifact for the framing before you trust `\n`.

**4. No timeout.** Without `timeout=5`, a silent service hangs your script forever. A hang is information too. Either you got the framing wrong (you are waiting for a delimiter that never comes) or the service wants more input.

**5. The stub and the service disagree.** Same input, different output means your function model is wrong. Fix that before querying more, and do not hand-adjust the stub to "make it match" without understanding why.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (unassisted)  
> A service spec says: *"Send one line of hex. The reply is each input byte XORed with a hidden byte `k`, hex-encoded, one line. Budget: 3 queries."*
>
> 1. Write a `LocalOracle`-style stub for this spec with the same `query` / `.used` interface, including the budget assertion.
> 2. Recover `k` using as few queries as possible, and assert the result against the `k` you chose for the stub.

> [!check]- Answer & Why
>
> 
>
```python
class XorStub:
    def __init__(self, k, budget=3): self.k, self.budget, self.used = k, budget, 0
    def query(self, msg):
        self.used += 1
        assert self.used <= self.budget
        return bytes(b ^ self.k for b in msg)

def recover_xor_k(o): return o.query(b"\x00")[0]

o = XorStub(0xC3); k = recover_xor_k(o)
assert k == 0xC3 and o.used == 1
```
>
> **Observed:** the final assertion passed, and printing `hex(k)` and `o.used` gave `0xc3 1`.
>
> **Why one query is enough.** XOR is self-inverse, and $0 \oplus k = k$. The reply to a zero byte *is* the hidden byte, the same trick as adding 0 in the modular case. A second query would be a sanity check like step 2 of the worked example, which you may choose to spend since the budget allows it.

> [!question] Transfer (novel case)  
> A reader like `_read_line` receives chunks from the socket in this order: `b"aa"`, `b"bb\ncc"`, `b"dd\nee\n"`. It is called three times. What does each call return, and what is left in the buffer afterwards?

> [!check]- Answer & Why  
> **Observed with a fake socket feeding exactly those chunks:**
>
> 
>
```
b'aabb' b'ccdd' b'ee' leftover: b''
```
>
> - Call 1: the buffer `aa` has no newline, so it reads again and gets `aabb\ncc`. It returns `aabb` and keeps `cc`.
> - Call 2: `cc` has no newline, so it reads `dd\nee\n`. The buffer is now `ccdd\nee\n`. It returns `ccdd` and keeps `ee\n`.
> - Call 3: `ee\n` already contains the delimiter, so it does **no read at all** and returns `ee`.
>
> The lesson is that a reply can span several reads, and one read can hold several replies. The persistent buffer plus the `split(b"\n", 1)` rule handles both.

### Retention Anchors

**Decision triggers**

- A challenge gives `host port` and a "send X, get Y" description: **build a client class and a local stub with the same `query` interface before any attack logic.**
- You are about to call `recv`: **ask "what marks the end of this message?"** and loop until it shows up.
- The service has a limit on queries: **count every call in one place, and stop at the documented limit.**

**Invariants**

- A stream has no message boundaries. Only the delimiter or a length prefix does.
- Bytes after the delimiter belong to the *next* reply, so keep them.
- The attack function takes an oracle object. It never knows whether it is local or remote.
- Develop against a stub whose secret *you* chose, so you can assert the answer.

**Error traps**

- Assuming one `recv` equals one reply (observed: 4 of 9 bytes).
- Throwing away the leftover buffer after a split.
- Trusting `\n` as the delimiter when the data is raw bytes that may contain it.
- Setting your client budget looser than the service's.
- No timeout, so a framing mistake becomes an infinite hang.

**Spiral link.** Record the Python version and the exact commands in your transcript, as in ch00.it01. A harness whose output you cannot reproduce in the pinned lab image is not finished.
