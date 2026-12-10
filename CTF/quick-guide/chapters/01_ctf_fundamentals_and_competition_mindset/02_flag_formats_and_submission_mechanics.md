## Flag Formats and Submission Mechanics

Understanding flag formats is not merely administrative — it directly affects your ability to automate flag extraction, triage false positives, and script solutions efficiently. The flag *is* the proof of exploit; knowing its structure lets you work backward from the goal.

---

### What a Flag Is, Computationally

A flag is a unique, secret string embedded in a challenge artifact or served by a challenge service. Its properties:

- **Uniqueness**: each challenge (and sometimes each team, in A-D) has a distinct flag
- **Verifiability**: the server can confirm it without storing it in plaintext, often via hash comparison or a signing scheme
- **Format predictability**: the prefix and structure are known, which enables known-plaintext attacks in crypto/rev challenges

Flags are essentially nonces scoped to a challenge instance. In A-D, they function as capability tokens — possessing the flag string proves you successfully interacted with a target service.

---

### Standard Flag Formats

#### Static Prefix + Freeform Body

The dominant pattern across competitions:

```
CTF{some_flag_content_here}
picoCTF{th1s_1s_4_fl4g}
flag{example_flag_value}
HTB{h4ck_th3_b0x}
DUCTF{d0wn_und3r}
```

Structure:

```
<PREFIX>{<BODY>}
```

- **Prefix**: competition-specific, announced before or during the event
- **Body**: arbitrary string, typically alphanumeric with underscores, hyphens, or punctuation
- **Delimiters**: `{` and `}` almost universally; occasionally `[` `]` or none

#### Case Sensitivity

Flag bodies are case-sensitive in most competitions. `CTF{Flag}` ≠ `CTF{flag}`. Submission interfaces typically normalize the prefix to uppercase but preserve body case. [Inference] If a platform rejects your flag, verify case before assuming the flag is wrong.

#### Regex Pattern for Extraction

For scripting and automation:

```python
import re

FLAG_PATTERN = re.compile(r'[A-Z0-9_]{2,10}\{[^}]+\}', re.IGNORECASE)

def extract_flags(data: str) -> list[str]:
    return FLAG_PATTERN.findall(data)
```

When the prefix is known:

```python
PREFIX = "CTF"
pattern = re.compile(rf'{re.escape(PREFIX)}\{{[^}}]+\}}')
```

**Key Points**
- `[^}]+` matches any character except the closing brace — handles special characters in flag body
- The `re.escape` call handles prefixes with regex metacharacters (rare but possible)
- For binary output, decode with `errors='replace'` before regex matching

---

### Competition-Specific Variations

#### picoCTF

Flags always follow `picoCTF{...}`. The platform is persistent; flags don't rotate. The body often contains readable clues:

```
picoCTF{n0t_3ncrypt3d_efb77fc6}
```

The hex suffix is typically a short hash or challenge ID, not meaningful to solve.

#### HackTheBox (CTF Events)

Event flags: `HTB{...}`. Machine flags (non-CTF platform): user and root flags are 32-character MD5-like hex strings with no wrapper:

```
3b4c2d1e8f9a0b7c6d5e4f3a2b1c0d9e
```

These are stored in `/home/<user>/user.txt` and `/root/root.txt` respectively.

#### DEFCON CTF (Finals)

Historically uses team-specific flags in A-D format — the flag is tied to a team's service instance. Format varies by year and organizer (OOO, Shellphish, etc.). [Unverified] Past formats have included base64-encoded signed tokens rather than static strings.

#### CTFtime-listed events

CTFtime (ctftime.org) aggregates competitions. Each lists its flag format in the competition description. Always check before the event starts — some use non-standard formats like:

```
ASIS{<sha256_of_something>}
0CTF{<md5_lowercase>}
```

---

### Flag Verification Mechanisms

Understanding *how* the server verifies flags informs your threat model and helps debug submission failures.

#### Direct String Comparison

The simplest model: submitted flag is compared against a stored string.

```python
# Server-side pseudocode
if submitted == stored_flag:
    award_points(team, challenge)
```

Vulnerable to timing attacks in theory, but [Inference] no CTF platform is known to use this as an attack surface in competition.

#### Hash Comparison

Some platforms store `hash(flag)` and compare against `hash(submitted)`:

```python
import hashlib
if hashlib.sha256(submitted.encode()).hexdigest() == stored_hash:
    award_points(...)
```

This matters when: you're trying to verify a flag offline, or when the challenge itself involves recovering a hash preimage.

#### HMAC / Signed Tokens (A-D)

In Attack-Defense, flags rotate per round and are often HMACs:

$$\text{flag} = \text{HMAC}_{K}(\text{team\_id} \| \text{round\_id})$$

The game server verifies by recomputing the HMAC. This means:
- Flags from previous rounds are cryptographically invalid
- You cannot forge a flag without the key $K$
- Stealing a flag proves you had access to that team's service at that specific round

```mermaid
sequenceDiagram
    participant GS as Game Server
    participant S as Victim Service
    participant A as Attacker

    GS->>S: Plant flag = HMAC_K(team||round)
    A->>S: Exploit service
    S->>A: Returns flag string
    A->>GS: Submit flag
    GS->>GS: Verify HMAC_K(team||round) matches
    GS->>A: Accept / Reject
```

**Key Points**
- Flag expiry is enforced cryptographically, not just by database TTL
- Submitting a valid flag from a previous round will be rejected even if the string is correct

---

### Submission Interfaces

#### Web UI (CTFd, rCTF)

The standard path: navigate to challenge → enter flag → submit. CTFd's submission endpoint:

```
POST /api/v1/challenges/attempt
Content-Type: application/json

{
  "challenge_id": 42,
  "submission": "CTF{your_flag_here}"
}
```

Response codes:
- `200` with `{"success": true, "data": {"status": "correct"}}` — correct
- `200` with `{"success": true, "data": {"status": "incorrect"}}` — wrong flag
- `200` with `{"success": true, "data": {"status": "already_solved"}}` — duplicate
- `429` — rate limited

#### API Submission (Scripted)

For automated pipelines or when running many exploit attempts:

```python
import requests

SESSION = requests.Session()
CTFD_URL = "https://ctf.example.com"

def login(username, password):
    nonce_resp = SESSION.get(f"{CTFD_URL}/login")
    # CTFd embeds a nonce in the login form
    nonce = extract_nonce(nonce_resp.text)
    SESSION.post(f"{CTFD_URL}/login", data={
        "name": username,
        "password": password,
        "nonce": nonce
    })

def submit_flag(challenge_id: int, flag: str) -> str:
    resp = SESSION.post(
        f"{CTFD_URL}/api/v1/challenges/attempt",
        json={"challenge_id": challenge_id, "submission": flag}
    )
    data = resp.json()
    return data.get("data", {}).get("status", "unknown")
```

**Key Points**
- CTFd uses a CSRF nonce on login; you must extract it from the HTML form before posting credentials
- The session cookie persists across requests when using `requests.Session()`
- Rate limiting is typically per-IP or per-team; [Inference] aggressive scripted submission may trigger temporary bans

#### Netcat Submission

Some competitions run a flag submission service over raw TCP:

```bash
nc flags.ctf.example.com 31337
# Server: Enter flag:
CTF{your_flag_here}
# Server: Correct! +500 points
```

Scriptable with:

```bash
echo "CTF{your_flag_here}" | nc flags.ctf.example.com 31337
```

Or in Python:

```python
import socket

def submit_nc(host, port, flag):
    with socket.create_connection((host, port)) as s:
        data = s.recv(1024)  # read prompt
        s.sendall((flag + "\n").encode())
        return s.recv(1024).decode()
```

---

### Flag Extraction Patterns in Practice

Different challenge types embed flags differently. Knowing extraction patterns by category reduces time spent searching.

#### File/Binary Challenges

```bash
# strings: dump printable sequences ≥4 chars
# -n 8: raise minimum length to reduce noise
# grep for prefix
strings -n 8 binary_file | grep -i 'ctf{'

# xxd + grep for hex-encoded flag prefix
# CTF{ in hex: 43 54 46 7b
xxd binary_file | grep '4354 467b'

# If flag body might be split across offsets:
# use binwalk to identify embedded sections first
binwalk binary_file
```

#### Network Traffic (PCAP)

```bash
# tshark: extract all TCP stream data, search for flag pattern
tshark -r capture.pcap -Y "tcp" -T fields -e data \
  | xxd -r -p \
  | grep -oP '[A-Z]{2,10}\{[^}]+\}'

# Follow specific stream
tshark -r capture.pcap -z follow,tcp,ascii,0
```

#### Process Output / Remote Services

```bash
# Pipe exploit output directly to grep
python3 exploit.py | grep -oP 'CTF\{[^}]+\}'

# If output is binary:
python3 exploit.py | strings | grep -i 'ctf'
```

#### Encoded Flags

Flags are frequently encoded rather than encrypted in beginner-intermediate challenges. Common layers:

| Encoding | Detection | Decode |
|---|---|---|
| Base64 | `[A-Za-z0-9+/]+=*` pattern, length divisible by 4 | `base64 -d` |
| Hex | `[0-9a-f]+`, even length | `xxd -r -p` or `bytes.fromhex()` |
| ROT13 | Readable but shifted, `Pgs{` = `Ctf{` | `tr 'A-Za-z' 'N-ZA-Mn-za-m'` |
| URL encoding | `%XX` sequences | `python3 -c "import urllib.parse; print(urllib.parse.unquote(...))"` |
| Base85/Base32 | Longer than expected for content | `base64 -d` (b85), `base32 -d` |

**Example**

You receive: `Q1RGe3RoMXNfMXNfZmxhZ30=`

```bash
echo "Q1RGe3RoMXNfMXNfZmxhZ30=" | base64 -d
# CTF{th1s_1s_flag}
```

The `=` padding and character set immediately identify base64. This recognition-before-decoding habit saves time.

---

### Common Submission Failures and Debugging

#### Wrong Case

```
CTF{Flag_Here}  !=  CTF{flag_here}
```

Check competition rules; some normalize to lowercase, most don't. Always copy-paste rather than retype.

#### Trailing Whitespace or Newline

Common when using `echo` without `-n` or copying from terminal output:

```bash
# Bad: appends newline
echo "CTF{flag}" | nc host port

# Good:
echo -n "CTF{flag}" | nc host port
# or
printf "CTF{flag}\n" | nc host port  # intentional newline for prompt-based services
```

In Python:

```python
flag = flag.strip()  # always strip before submitting
```

#### Partial Flag

Some challenges serve flags in chunks across multiple steps. If your flag fails validation:
- Check if the challenge description mentions multiple parts
- Verify you have the complete string including both delimiters
- Check for null bytes in binary output truncating your capture: `repr()` the bytes before decoding

#### Encoding Artifact

If you decoded a flag from a layer (base64, hex), check that the decoded output doesn't have another encoding layer. Multi-layer encoding is common in beginner challenges:

```python
import base64

def peel_layers(data: bytes, max_layers=5) -> bytes:
    for _ in range(max_layers):
        try:
            decoded = base64.b64decode(data)
            if decoded != data:
                data = decoded
                continue
        except Exception:
            break
    return data
```

[Inference] Behavior of `base64.b64decode` on non-base64 input is not guaranteed to raise cleanly in all cases — the `validate=True` parameter improves reliability.

#### Already Solved

Platforms track per-team solves. Submitting a correct flag you already submitted returns a non-error response but no additional points. In team environments, check the scoreboard before spending time on a challenge someone else on your team solved.

---

### Flag as an Exploit Primitive

In more advanced challenges, the flag format itself is part of the puzzle:

- **Known-plaintext crypto attacks**: if you know `CTF{` is the first four bytes of plaintext, you can derive key material in XOR, stream cipher, or ECB mode block alignment attacks
- **Format string challenges**: the flag might be on the stack; knowing its prefix helps you identify it among leaked memory values
- **SQL injection**: `WHERE flag LIKE 'CTF{%'` confirms the flag column even without full extraction
- **Timing attacks**: comparing character-by-character with a known prefix leaks information about the flag structure

**Key Points**
- Treat the flag format as a cryptographic primitive: it's known plaintext
- The `{` character (0x7b) and `}` (0x7d) are high-value anchors in binary search

---

### Automation Skeleton for Flag Hunting

For challenges where you're fuzzing or iterating many inputs:

```python
import re
import subprocess

FLAG_RE = re.compile(rb'[A-Z]{2,10}\{[^}]+\}', re.IGNORECASE)

def run_and_extract(cmd: list[str], input_data: bytes = b"") -> list[bytes]:
    result = subprocess.run(
        cmd,
        input=input_data,
        capture_output=True
    )
    combined = result.stdout + result.stderr
    return FLAG_RE.findall(combined)

# Example usage
flags = run_and_extract(["./challenge_binary"], input_data=b"A" * 64)
for f in flags:
    print(f"Found: {f.decode(errors='replace')}")
```

**Key Points**
- Searching both `stdout` and `stderr` catches flags printed as error messages (common in rev/pwn)
- `errors='replace'` prevents crashes on binary garbage surrounding the flag string

---

**Related Topics**

- CTFd API internals: authentication, challenge metadata, scoreboard endpoints
- Automated flag submission pipelines for A-D (per-round extraction and submit loops)
- Known-plaintext attacks using flag prefixes (XOR, stream ciphers, ECB block alignment)
- Encoding recognition and multi-layer decoding automation
- Binary analysis with `strings`, `binwalk`, `xxd` for flag extraction
- PCAP flag extraction with `tshark` and `scapy`
- Flag format as a heap/stack landmark in pwn challenges
- Score optimization strategy: triage, first blood timing, dynamic point decay