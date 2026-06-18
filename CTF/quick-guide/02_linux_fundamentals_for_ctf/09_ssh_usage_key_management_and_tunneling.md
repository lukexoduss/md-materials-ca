## SSH Usage, Key Management, and Tunneling for CTF

---

### Underlying Concept: What SSH Is at the Protocol Level

SSH (Secure Shell) is a cryptographic network protocol operating at the application layer, designed for secure remote login and arbitrary command execution over an untrusted network. It runs on TCP port 22 by default and replaces plaintext predecessors like Telnet and rlogin.

The protocol has two major versions: SSHv1 (deprecated, broken) and SSHv2 (current standard). Nearly all modern systems use SSHv2.

**How the handshake works (simplified):**

1. TCP connection established to port 22
2. Both sides exchange protocol version strings
3. Key exchange (KEX) negotiated — commonly `curve25519-sha256` or `diffie-hellman-group14-sha256`
4. A shared session key is derived without transmitting it over the wire (Diffie-Hellman or ECDH)
5. Server authenticates itself to the client using its **host key** (prevents MITM)
6. Client authenticates to the server — via password, public key, or other methods
7. An encrypted, integrity-verified channel is established; all further traffic is encapsulated

```
Client                          Server
  |                               |
  |---- TCP SYN ----------------> |
  |<--- TCP SYN-ACK ------------- |
  |---- SSH version string -----> |
  |<--- SSH version string ------- |
  |---- KEX_INIT (algos) -------> |
  |<--- KEX_INIT (algos) --------- |
  |---- ECDH key share ----------> |
  |<--- ECDH key share + host sig- |
  |---- (verify host key) -------> |   <-- this is where TOFU or known_hosts applies
  |---- userauth request --------> |
  |<--- userauth success --------- |
  |==== encrypted channel ======== |
```

In CTF context, SSH is used for:
- Gaining initial access to challenge boxes (HackTheBox, TryHackMe, CTF competition machines)
- Pivoting through networks in multi-host challenges
- Exfiltrating files via `scp` or `rsync`
- Port forwarding to reach internal services
- Sometimes SSH itself is the *target* of the challenge (key cracking, misconfig exploitation)

---

### The `known_hosts` File

When you connect to an SSH server for the first time, your client stores the server's **host public key** in `~/.ssh/known_hosts`. On subsequent connections it verifies the key matches — if it doesn't, SSH aborts with a stern warning.

**CTF relevance:** In lab/CTF environments, machines are frequently rebuilt or their IPs reassigned. You will often hit this error:

```
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
```

Fix with:
```bash
ssh-keygen -R <hostname_or_ip>
# Removes the stale entry from known_hosts
```

Or suppress host key checking entirely for a disposable CTF box (never do this on real infrastructure):
```bash
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null user@target
# StrictHostKeyChecking=no  : accept any host key without prompting
# UserKnownHostsFile=/dev/null : discard the key instead of storing it
```

---

### Key Generation and Management

#### Key Types

| Type | Command Flag | Key Length | Notes |
|---|---|---|---|
| RSA | `-t rsa` | 2048–4096 bit | Widely supported, larger keys |
| Ed25519 | `-t ed25519` | 256-bit curve | Preferred — smaller, faster, more secure |
| ECDSA | `-t ecdsa` | 256/384/521-bit | Less common in CTF use |
| DSA | `-t dsa` | 1024-bit | Deprecated, broken at 1024 |

**Generating a key pair:**
```bash
ssh-keygen -t ed25519 -C "ctf_label" -f ~/.ssh/ctf_key
# -t ed25519     : key algorithm
# -C "ctf_label" : comment embedded in public key (cosmetic)
# -f             : output file path; generates ctf_key (private) and ctf_key.pub (public)
```

You will be prompted for a passphrase. For CTF boxes you frequently re-connect to, a passphrase adds friction — use `ssh-agent` to cache it:

```bash
eval $(ssh-agent -s)   # start agent, set environment variables
ssh-add ~/.ssh/ctf_key  # load private key into agent memory
```

#### File Permissions — Critical

SSH is paranoid about file permissions and will refuse to use keys with overly permissive modes:

```bash
chmod 700 ~/.ssh           # directory: owner rwx only
chmod 600 ~/.ssh/id_ed25519  # private key: owner rw only
chmod 644 ~/.ssh/id_ed25519.pub  # public key: world-readable is fine
chmod 600 ~/.ssh/authorized_keys
chmod 600 ~/.ssh/config
```

If permissions are wrong, SSH silently ignores the key and falls back to password auth. This is a common stumbling block in CTF.

#### The `authorized_keys` File

On the *server* side, `~/.ssh/authorized_keys` contains public keys of clients permitted to log in. Format is one key per line:

```
ssh-ed25519 AAAA...base64... optional_comment
```

**CTF attack relevance:** If you gain write access to a user's home directory, you can append your public key to their `authorized_keys` and log in directly — no password needed. This is a classic privilege escalation step.

```bash
echo "ssh-ed25519 AAAA...your_pubkey..." >> /home/victim/.ssh/authorized_keys
chmod 600 /home/victim/.ssh/authorized_keys
ssh -i ~/.ssh/your_key victim@target
```

---

### The SSH Config File

`~/.ssh/config` lets you define per-host settings, eliminating repetitive flags:

```
Host ctfbox
    HostName 10.10.10.50
    User ctfuser
    Port 2222
    IdentityFile ~/.ssh/ctf_key
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null

Host pivot
    HostName 192.168.1.20
    User ubuntu
    IdentityFile ~/.ssh/pivot_key
    ProxyJump ctfbox
```

After this config, `ssh ctfbox` expands to the full connection. The `ProxyJump` directive (covered below) chains connections automatically.

---

### Finding and Cracking SSH Keys in CTF

A common CTF pattern: you find a private key in a file, backup, git repo, `.bash_history`, or web-accessible path. The key may be passphrase-protected.

**Recognizing an SSH private key:**
```
-----BEGIN OPENSSH PRIVATE KEY-----
...base64...
-----END OPENSSH PRIVATE KEY-----
```

Older RSA format:
```
-----BEGIN RSA PRIVATE KEY-----
```

**Cracking the passphrase with `john`:**

```bash
ssh2john id_rsa > id_rsa.hash
# ssh2john : converts SSH private key into john-compatible hash format

john id_rsa.hash --wordlist=/usr/share/wordlists/rockyou.txt
# --wordlist : dictionary attack using rockyou
```

**With `hashcat`** — extract the hash first, then identify mode. Modern OpenSSH keys use mode `22921` (bcrypt-pbkdf); older RSA keys use mode `22931` or similar. [Inference] Hashcat mode numbers change between versions; verify with `hashcat --example-hashes | grep -A2 SSH`.

**Weak key detection:** If the challenge provides an RSA public key and hints at a weak key generation, check for small `e`, repeated primes, or use `RsaCtfTool`:
```bash
python3 RsaCtfTool.py --publickey key.pub --private
```

This is more relevant to crypto challenges but sometimes appears in machine exploitation when the SSH key itself is the crypto vulnerability.

---

### Port Forwarding and Tunneling

This is the most CTF-critical SSH skill. Tunneling lets you route traffic through an SSH connection — essential when a challenge machine has internal services not exposed externally.

#### Conceptual Model

```
Your machine <===SSH tunnel===> Jump host <--- internal network --->  Target service
```

SSH multiplexes arbitrary TCP streams inside an established encrypted channel. The OS on either end believes it is talking to a local socket; the actual bytes travel through SSH.

#### Local Port Forwarding (`-L`)

Forwards a port on *your* machine to a destination reachable from the *SSH server*.

```bash
ssh -L 8080:127.0.0.1:80 user@jumphost
# -L local_port:dest_host:dest_port
# Bind port 8080 on localhost
# Forward traffic to 127.0.0.1:80 AS SEEN FROM jumphost
# (127.0.0.1 here means jumphost's own loopback)
```

**CTF scenario:** An internal web app runs on `localhost:80` of the target machine. You have SSH access. After this command, `curl http://localhost:8080` on your machine hits the web app.

With a non-loopback internal target:
```bash
ssh -L 3306:192.168.1.50:3306 user@jumphost
# Reach MySQL at 192.168.1.50:3306 (internal network host) via jumphost
# mysql -h 127.0.0.1 -P 3306 now works locally
```

#### Remote Port Forwarding (`-R`)

Forwards a port on the *SSH server* to a destination reachable from *your machine*. Used for reverse shells and callbacks.

```bash
ssh -R 9001:127.0.0.1:4444 user@your_vps
# -R remote_port:local_host:local_port
# Bind port 9001 on the VPS
# Anything connecting to VPS:9001 reaches your local port 4444
```

**CTF scenario:** You have a reverse shell listener on your local port 4444, but the target machine can only reach your VPS (not your local machine directly). This forwards the callback through the VPS.

#### Dynamic Port Forwarding / SOCKS Proxy (`-D`)

Creates a SOCKS5 proxy on your local machine that tunnels all connections through the SSH server. Most flexible option — routes arbitrary TCP traffic.

```bash
ssh -D 1080 user@jumphost
# -D local_socks_port
# Creates SOCKS5 proxy at localhost:1080
# All traffic sent through it appears to originate from jumphost
```

Then configure tools to use the proxy:

```bash
# proxychains (configure /etc/proxychains.conf to use socks5 127.0.0.1 1080)
proxychains nmap -sT -Pn 192.168.1.0/24
# -sT : TCP connect scan (required — proxychains can't forward raw packets)
# -Pn : skip ping (ICMP doesn't tunnel through SOCKS)

# curl
curl --socks5 127.0.0.1:1080 http://internal.service/

# Firefox: set SOCKS5 proxy to 127.0.0.1:1080 in network settings
```

#### Jump Hosts / `ProxyJump` (`-J`)

Chains SSH connections through intermediate hosts transparently:

```bash
ssh -J user1@hop1,user2@hop2 user3@final_target
# -J : comma-separated list of jump hosts
# SSH opens a TCP channel through hop1, then through hop2, then connects to final_target
# Each hop is a full SSH connection; keys must be available for each
```

Or in config:
```
Host final_target
    ProxyJump hop1,hop2
```

**Why this is better than chaining manually:** `ProxyJump` uses SSH's native channel multiplexing (`-W` internally). The alternative — nesting SSH sessions inside each other — is fragile and doesn't forward the agent properly.

#### Agent Forwarding (`-A`)

Forwards your local `ssh-agent` to the remote host, allowing the remote to use your local keys for onward connections without copying private keys:

```bash
ssh -A user@jumphost
# From jumphost, you can now: ssh user@internal_host
# Using your local keys — they never leave your machine
```

**Security warning:** Agent forwarding is dangerous on untrusted hosts. A root user on `jumphost` can hijack the agent socket and impersonate you. In CTF, use it freely; in real engagements, use `ProxyJump` instead.

---

### Flags Reference for Complex Scenarios

```bash
ssh -fNT -L 8080:127.0.0.1:80 user@target
# -f : go to background after authentication (fork to background)
# -N : do not execute a remote command (tunnel only, no shell)
# -T : disable pseudo-TTY allocation (appropriate for pure forwarding)
# Together: background tunnel with no interactive shell
```

```bash
ssh -o ConnectTimeout=5 -o ServerAliveInterval=30 user@target
# ConnectTimeout     : fail fast if unreachable (seconds)
# ServerAliveInterval: send keepalive every 30s to prevent idle disconnects
```

---

### Worked CTF Walkthrough Pattern

**Scenario:** HackTheBox-style machine. You find credentials `lowpriv:password123`. SSH is on port 22. An internal service runs on `127.0.0.1:8888` (not exposed externally). After getting a shell, you find `/home/lowpriv/.ssh/id_rsa` with a passphrase.

**Step 1 — Initial access:**
```bash
ssh lowpriv@10.10.10.100
```

**Step 2 — Forward internal service:**
```bash
ssh -L 8888:127.0.0.1:8888 lowpriv@10.10.10.100 -fNT
# Now browse http://localhost:8888 on your machine
```

**Step 3 — Crack the found private key:**
```bash
ssh2john /home/lowpriv/.ssh/id_rsa > hash.txt
john hash.txt --wordlist=/usr/share/wordlists/rockyou.txt
# Output: id_rsa:sunshine99
```

**Step 4 — Use cracked key to escalate:**
```bash
ssh -i id_rsa -l root 10.10.10.100
# Or try other users found in /etc/passwd
```

**Step 5 — Pivot to a second machine found internally:**
```bash
ssh -D 1080 lowpriv@10.10.10.100 -fNT
proxychains ssh admin@192.168.1.50
```

---

### Identifying SSH Challenges

| Observation | Likely Challenge Type |
|---|---|
| Private key file provided or found | Key cracking (ssh2john + john) |
| RSA public key only | Crypto attack (RsaCtfTool, weak key) |
| Internal port visible in `netstat`/`ss` | Local port forwarding |
| Multi-hop network diagram | ProxyJump / dynamic forwarding |
| `.ssh/authorized_keys` writable | Persistence / key injection |
| SSH on non-standard port | Simple — just use `-p <port>` |
| SSH config file found | Reveals hosts, keys, usernames |

---

### `scp` and `sftp` for File Transfer

```bash
scp -P 2222 -i ~/.ssh/ctf_key user@target:/path/to/file ./local/
# -P (uppercase) : port (lowercase -p in ssh, uppercase in scp — common mistake)
# -i             : identity file
# -r             : recursive directory copy

sftp -P 2222 user@target
# Interactive; use get/put/ls inside the session
```

---

### SSH Escape Sequences

When inside an SSH session, the escape character `~` (tilde) enables out-of-band control:

| Sequence | Action |
|---|---|
| `~.` | Disconnect immediately (useful for hung sessions) |
| `~C` | Open command line to add port forwards without reconnecting |
| `~#` | List forwarded connections |
| `~?` | Show all escape sequences |

**`~C` is particularly useful in CTF:** You're already connected and realize you need a port forward. Instead of reconnecting:
```
~C
ssh> -L 8080:127.0.0.1:80
Forwarding port.
```

---

### Common Misconfigurations to Exploit

**`PermitRootLogin yes`** — Can SSH directly as root if you have root's password or key.

**`PasswordAuthentication yes`** + weak password — Brute-force with `hydra`:
```bash
hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://10.10.10.100
# -l : single username
# -P : password wordlist
```

**World-readable `authorized_keys` or private keys** — Check `.ssh` directories when you have filesystem access.

**SSH agent socket accessible** — `$SSH_AUTH_SOCK` environment variable; if you can access another user's socket, you can use their keys:
```bash
SSH_AUTH_SOCK=/tmp/ssh-xxxx/agent.1234 ssh-add -l
SSH_AUTH_SOCK=/tmp/ssh-xxxx/agent.1234 ssh user@otherhost
```

**`GatewayPorts yes` in `sshd_config`** — Remote forwards bind on all interfaces, not just loopback. [Inference] This is occasionally a CTF challenge element where the misconfiguration enables lateral movement.

---

**Related Topics**

- `proxychains` and `chisel` for non-SSH tunneling scenarios
- `socat` for TCP relay and port forwarding without SSH
- Reverse shells over SSH and shell stabilization techniques
- Network pivoting with `ligolo-ng` and `ssf`
- SSH certificate-based authentication (CA keys, `ssh-keygen -s`)
- OpenSSL and RSA key format conversion (`pem`, `der`, `pkcs8`)
- Password cracking with `hydra` and `medusa` against SSH
- CTF challenge type: SSH as crypto target (weak RSA host keys, CVE-2008-0166 Debian weak keys)
- `autossh` for persistent tunnel maintenance
- `tmux` and `screen` for session persistence over unstable SSH connections