## Setting Up a CTF Workspace and VM Environment

---

### Underlying Concepts: Why Environment Isolation Matters

Before tooling specifics, understand the architectural reasoning. CTF challenges frequently involve:

- Running untrusted binaries that may contain actual malware or exploits
- Hosting local services that bind to network interfaces
- Installing conflicting tool versions for different challenge types
- Kernel-level operations (eBPF, `/proc` manipulation, custom syscalls) that can destabilize a host
- Network traffic that should not leak to your actual machine or LAN

The workspace design goal is **reproducibility + isolation + speed**. You want an environment that spins up fast, contains the right tools, does not pollute your host, and can be snapshotted or destroyed without consequence.

Since you are on Arch Linux with BlackArch, you already have the host-level foundation. The question is how to layer VM-based isolation and workspace organization on top of it.

---

### Host Environment Baseline (Arch + BlackArch)

Your host Arch system with BlackArch repos is already a capable CTF platform for challenges that do not require isolation. Understand what you have before adding layers.

#### Verify BlackArch Repository Access

```bash
# Confirm BlackArch repo is active in pacman config
grep -A3 'blackarch' /etc/pacman.conf

# Sync and check available tool count
sudo pacman -Sy
pacman -Sl blackarch | wc -l
```

`pacman -Sl blackarch` — lists all packages in the BlackArch repo. Piping to `wc -l` gives you a count (typically 2800+). This confirms the repo is live and indexed.

#### Key Host-Level Tools to Verify

```bash
# Binary exploitation baseline
which gdb pwndbg pwntools checksec ropper ROPgadget

# Crypto and encoding
which openssl python3 sage hashcat john

# Web
which burpsuite ffuf gobuster sqlmap

# Forensics and stego
which binwalk foremost volatility steghide stegsolve

# Reversing
which ghidra radare2 jadx strings file objdump
```

If any are missing, install from BlackArch:

```bash
sudo pacman -S blackarch-forensics blackarch-crypto blackarch-webapp
# Or by individual tool:
sudo pacman -S pwndbg ropper python-pwntools
```

---

### Virtualization Architecture Decision

Three patterns are common in CTF setups. Choose based on your hardware and challenge types.

```mermaid
graph TD
    A[Challenge Type] --> B{Requires kernel ops\nor is untrusted binary?}
    B -- No --> C[Run on host Arch directly]
    B -- Yes --> D{Need Windows or\nspecific OS?}
    D -- Yes --> E[Full VM: VirtualBox or VMware]
    D -- No --> F{Need fast spin-up\nor disposable env?}
    F -- Fast/disposable --> G[Docker container]
    F -- Full isolation --> H[KVM/QEMU VM]
```

**Pattern 1 — Host-only:** Most rev, crypto, stego, OSINT, and web challenges. No isolation overhead needed.

**Pattern 2 — Docker containers:** Replicating challenge environments (when a Dockerfile is provided), running specific libc versions for pwn challenges, disposable web servers. Fast, lightweight, filesystem-isolated but shares the host kernel.

**Pattern 3 — Full KVM/QEMU VM:** Running untrusted malware samples in forensics, Windows-specific challenges, kernel exploitation, anything touching `/dev` or requiring a different kernel version.

---

### KVM/QEMU Setup for Full VM Isolation

KVM is preferred over VirtualBox on Arch for performance and kernel integration. [Behavior may vary depending on CPU virtualization support and kernel module state.]

#### Verify Hardware Virtualization Support

```bash
# Check CPU virtualization flags
grep -E 'vmx|svm' /proc/cpuinfo | head -1
# vmx = Intel VT-x, svm = AMD-V
# Empty output means virtualization is disabled in BIOS or unsupported

# Check KVM module status
lsmod | grep kvm
```

#### Install KVM Stack

```bash
sudo pacman -S qemu-full virt-manager libvirt dnsmasq bridge-utils
sudo systemctl enable --now libvirtd
sudo usermod -aG libvirt,kvm $USER
# Log out and back in for group membership to take effect
```

`virt-manager` — GUI frontend for libvirt/QEMU, easiest for VM lifecycle management.  
`dnsmasq` — Provides DHCP/DNS for the virtual NAT network.  
`bridge-utils` — Required for bridged networking configurations.

#### Creating a Kali or Ubuntu CTF VM

For a dedicated CTF VM, Kali Linux is the conventional choice due to pre-installed tool density. Ubuntu 22.04 is preferable if you want a clean, controlled environment.

```bash
# Download Kali installer ISO (verify SHA256 against official site)
wget https://cdimage.kali.org/kali-2024.2/kali-linux-2024.2-installer-amd64.iso

# Create a virtual disk image (qcow2 = QEMU copy-on-write, supports snapshots)
qemu-img create -f qcow2 /var/lib/libvirt/images/ctf-kali.qcow2 80G
# -f qcow2: format selection — qcow2 supports thin provisioning and snapshots
# 80G: virtual disk ceiling; actual file grows as needed
```

Then import and install via `virt-manager` GUI or:

```bash
virt-install \
  --name ctf-kali \
  --ram 4096 \
  --vcpus 4 \
  --disk path=/var/lib/libvirt/images/ctf-kali.qcow2,format=qcow2 \
  --cdrom /path/to/kali-linux-2024.2-installer-amd64.iso \
  --os-variant debian11 \
  --network network=default \
  --graphics spice
```

`--ram 4096` — Allocates 4 GB RAM. Increase for memory-heavy tasks (Volatility, Ghidra).  
`--vcpus 4` — Virtual CPU count. Match to physical core count or slightly below.  
`--os-variant debian11` — Tells libvirt the OS type for driver optimization.  
`--network network=default` — Connects to libvirt's NAT network (internet access, isolated from LAN).  
`--graphics spice` — SPICE protocol for display; better performance than VNC.

#### VM Snapshots — Critical CTF Workflow

Snapshots are the most important VM feature for CTF work. Take a clean snapshot after OS install and tool setup, before touching any challenge.

```bash
# List VMs
virsh list --all

# Take a named snapshot
virsh snapshot-create-as ctf-kali "clean-baseline" \
  --description "Fresh install, tools configured, no challenge artifacts"

# List snapshots for a VM
virsh snapshot-list ctf-kali

# Revert to a snapshot (instant)
virsh snapshot-revert ctf-kali clean-baseline

# Delete a snapshot
virsh snapshot-delete ctf-kali clean-baseline
```

`virsh snapshot-create-as` — Creates a snapshot with a human-readable name and description, stored in the qcow2 image.  
`snapshot-revert` — Rolls the entire VM state (RAM, disk, CPU registers if running) back to the snapshot point. Takes seconds.

**CTF workflow:** Revert to `clean-baseline` before each challenge that involves running untrusted code. Take a challenge-specific snapshot after initial recon so you can revisit without re-running setup steps.

---

### Docker for Challenge Environment Replication

Many CTF web and pwn challenges provide a Dockerfile. Running the challenge locally in Docker gives you a faithful replica of the remote environment — same libc, same service, same filesystem layout.

#### Basic Challenge Container Workflow

```bash
# Build from provided Dockerfile
docker build -t ctf-chal-web01 .
# -t: tag the image with a name for easy reference

# Run with port forwarding
docker run -d -p 8080:80 --name web01 ctf-chal-web01
# -d: detached (background)
# -p 8080:80: map host port 8080 to container port 80
# --name: assign a human-readable container name

# Get a shell inside the running container
docker exec -it web01 /bin/bash
# -i: interactive (keep stdin open)
# -t: allocate a pseudo-TTY

# View service logs
docker logs -f web01
# -f: follow (tail -f equivalent)
```

#### Libc Version Pinning for Pwn Challenges

This is one of the most important Docker use cases in CTF. Exploits targeting heap or stack behavior are often libc-version-specific. Running the exact same libc as the remote server is not optional for reliable exploitation.

```bash
# Dockerfile pattern for a pwn challenge with specific Ubuntu version
FROM ubuntu:20.04
COPY vuln /challenge/vuln
RUN chmod +x /challenge/vuln
CMD ["/challenge/vuln"]
```

```bash
# Build and run
docker build -t pwn-chal .
docker run -it pwn-chal

# Extract the libc from the container for local analysis
docker cp pwn-chal:/lib/x86_64-linux-gnu/libc.so.6 ./libc.so.6
# docker cp: copy files between container filesystem and host
```

After extracting libc, use `patchelf` to redirect your local binary to use this exact libc version:

```bash
# Patch binary to use extracted libc
patchelf --set-interpreter /path/to/ld-linux.so.2 \
         --set-rpath /path/to/libc-dir ./vuln
# --set-interpreter: override the dynamic linker path
# --set-rpath: set the runtime library search path
```

[Behavior of patchelf may vary depending on binary type and original ELF metadata. Verify with `ldd ./vuln` after patching.]

---

### Workspace Directory Structure

Consistent directory organization pays compounding dividends across competitions. A chaotic workspace introduces friction at the worst moments.

```
~/ctf/
├── competitions/
│   ├── 2024-googlectf/
│   │   ├── web/
│   │   │   ├── challenge1/
│   │   │   │   ├── notes.md        ← running log during competition
│   │   │   │   ├── source/         ← challenge files
│   │   │   │   ├── exploit/        ← your scripts
│   │   │   │   └── artifacts/      ← tool output, screenshots
│   │   ├── pwn/
│   │   ├── crypto/
│   │   └── misc/
├── tools/
│   ├── custom/                     ← your own scripts and utilities
│   └── configs/                    ← tool config files (gdbinit, etc.)
├── writeups/
│   └── 2024-googlectf/
│       └── web-challenge1.md
├── reference/
│   ├── cheatsheets/
│   ├── wordlists/                  ← symlink to /usr/share/wordlists
│   └── techniques/                 ← personal technique notes
└── vms/
    └── snapshots/                  ← exported VM snapshots if needed
```

Create this scaffold once with a shell function or alias:

```bash
# Add to ~/.bashrc or ~/.zshrc
ctf-new() {
    # Usage: ctf-new 2024-googlectf web challenge-name
    COMPETITION=$1; CATEGORY=$2; CHALLENGE=$3
    BASE=~/ctf/competitions/$COMPETITION/$CATEGORY/$CHALLENGE
    mkdir -p "$BASE"/{source,exploit,artifacts}
    touch "$BASE/notes.md"
    echo "# $CHALLENGE — $COMPETITION ($CATEGORY)" > "$BASE/notes.md"
    echo "Started: $(date)" >> "$BASE/notes.md"
    cd "$BASE"
}
```

---

### Terminal and Shell Configuration

The terminal setup has real impact on CTF velocity. Key configuration targets:

#### Tmux for Multi-Pane Workflow

```bash
# ~/.tmux.conf — minimal CTF-oriented config
set -g mouse on                        # Enable mouse scrolling and pane selection
set -g history-limit 50000             # Large scrollback for long tool output
set -g base-index 1                    # Start window numbering at 1
bind | split-window -h -c "#{pane_current_path}"   # Split horizontal
bind - split-window -v -c "#{pane_current_path}"   # Split vertical
```

**Typical CTF tmux layout:**

```
┌─────────────────────┬──────────────────┐
│                     │  notes.md (vim)  │
│   main work pane    ├──────────────────┤
│   (gdb / scripts)   │  netcat listener │
├─────────────────────┴──────────────────┤
│         tool output / logs             │
└────────────────────────────────────────┘
```

#### Shell Aliases for CTF Speed

```bash
# Add to ~/.bashrc or ~/.zshrc

# Quick Python server for file transfer
alias pyserve='python3 -m http.server 8000'

# Decode base64 from clipboard
alias b64d='xclip -o | base64 -d'

# Hex dump with xxd, 16 bytes per line
alias hd='xxd -g1'

# Quick netcat listener
alias ncl='nc -lvnp'
# Usage: ncl 4444
# -l: listen mode, -v: verbose, -n: no DNS, -p: port

# Pwntools template generator
alias pwn-template='python3 -c "
from pwn import *
print(open(\"/dev/stdin\").read())" '
```

---

### Python Virtual Environment for CTF Tooling

Python tool version conflicts are a common source of friction. Isolate CTF Python dependencies:

```bash
# Create a dedicated CTF virtualenv
python3 -m venv ~/.venvs/ctf
source ~/.venvs/ctf/bin/activate

# Core CTF Python packages
pip install pwntools       # Binary exploitation framework
pip install pycryptodome   # Cryptographic primitives
pip install requests       # HTTP interaction
pip install flask          # Quick local server for SSRF callbacks
pip install sympy          # Symbolic math for crypto
pip install z3-solver      # SMT solver for constraint satisfaction
pip install angr            # Binary analysis framework
pip install mrcrypt         # Miscellaneous crypto helpers

# Add activation to shell config for auto-activation in CTF dirs
# Or use a direnv .envrc in ~/ctf/
```

Add to `~/.zshrc` or `~/.bashrc`:

```bash
# Auto-activate CTF venv when entering ~/ctf
function cd() {
    builtin cd "$@"
    if [[ "$PWD" == $HOME/ctf* ]] && [[ -z "$VIRTUAL_ENV" ]]; then
        source ~/.venvs/ctf/bin/activate
    fi
}
```

---

### GDB Configuration for Pwn Challenges

GDB with pwndbg (or peda/gef as alternatives) is central to binary exploitation. Baseline configuration:

```bash
# ~/.gdbinit
set disassembly-flavor intel       # Intel syntax (AT&T is hostile to human eyes)
set follow-fork-mode child         # Follow child process on fork (useful for servers)
set detach-on-fork off             # Keep parent attached after fork
set pagination off                 # Disable "Press Enter to continue" interruptions
source /usr/share/pwndbg/gdbinit.py    # Load pwndbg (path may vary)
```

`set follow-fork-mode child` — When a binary forks, GDB switches to debugging the child process instead of the parent. Essential for forking servers.  
`set detach-on-fork off` — Keeps both parent and child attached simultaneously. [Behavior with complex multi-fork scenarios may vary.]  
`set pagination off` — Prevents GDB from pausing on long output. Critical when running automated scripts through GDB.

---

### Network Configuration for CTF VMs

Understanding your VM network topology prevents connectivity confusion during competition.

```mermaid
graph TD
    A[Host Arch Linux] --> B[virbr0 NAT bridge\n192.168.122.1]
    B --> C[ctf-kali VM\n192.168.122.x]
    B --> D[Internet via host NAT]
    A --> E[lo - localhost]
    C -- "Challenge traffic\n(isolated from LAN)" --> D
```

**NAT mode (default):** VM reaches internet through host NAT. VM is not directly reachable from LAN. Appropriate for most CTF challenges.

**Host-only mode:** VM and host communicate directly, no internet. Use for challenges requiring a local network lab (pivoting, AD challenges).

**Bridged mode:** VM gets a real LAN IP. Use only when you explicitly need the VM reachable from other machines. [Exposing CTF VMs with untrusted binaries in bridged mode on a shared network carries risk.]

```bash
# Check current VM network assignment
virsh domiflist ctf-kali
# Lists interfaces, their types (network/bridge), source network, and MAC address

# Define a host-only network
cat > /tmp/hostonly.xml << 'EOF'
<network>
  <name>ctf-hostonly</name>
  <bridge name='virbr1'/>
  <ip address='192.168.200.1' netmask='255.255.255.0'/>
</network>
EOF
virsh net-define /tmp/hostonly.xml
virsh net-start ctf-hostonly
virsh net-autostart ctf-hostonly
```

---

### Shared Folders Between Host and VM

Avoid re-downloading tools or transferring files through the network when working between host and VM.

```bash
# Mount host directory into KVM VM via virtiofs (modern, high performance)
# Add to VM XML config via virsh edit ctf-kali:
# <filesystem type='mount' accessmode='passthrough'>
#   <source dir='/home/user/ctf'/>
#   <target dir='ctf-share'/>
#   <driver type='virtiofs'/>
# </filesystem>

# Inside the VM, mount it:
sudo mount -t virtiofs ctf-share /mnt/ctf-share
```

Alternatively, for simpler setups, use a local HTTP server on the host:

```bash
# Host: serve ~/ctf directory
cd ~/ctf && python3 -m http.server 8888
# VM: fetch files
wget http://192.168.122.1:8888/competitions/challenge/source/vuln
```

`192.168.122.1` is the default libvirt NAT gateway — the host's address as seen from the VM.

---

### Sanity Check Script

Run this at the start of each competition to verify your environment is ready:

```bash
#!/usr/bin/env bash
# ~/ctf/tools/custom/ctf-check.sh

echo "=== CTF Environment Check ==="

tools=(gdb python3 pwndbg nc nmap burpsuite ghidra binwalk \
       strings objdump file openssl hashcat john ffuf sqlmap)

for t in "${tools[@]}"; do
    if command -v "$t" &>/dev/null; then
        echo "[OK]  $t"
    else
        echo "[!!]  $t NOT FOUND"
    fi
done

echo ""
echo "=== Python Packages ==="
python3 -c "import pwn, Crypto, requests, sympy, z3; print('[OK]  Core packages present')" \
    2>/dev/null || echo "[!!]  Some Python packages missing"

echo ""
echo "=== VM Status ==="
virsh list --all 2>/dev/null || echo "[!!]  libvirtd not running or virsh unavailable"

echo ""
echo "=== Wordlists ==="
ls /usr/share/wordlists/ 2>/dev/null || echo "[!!]  /usr/share/wordlists not found"
```

```bash
chmod +x ~/ctf/tools/custom/ctf-check.sh
```

---

### Wordlists and Reference Data

Wordlists are infrastructure, not an afterthought. On BlackArch/Arch:

```bash
# Install rockyou and common lists
sudo pacman -S wordlists

# Verify locations
ls /usr/share/wordlists/
# Expect: rockyou.txt.gz, dirb/, dirbuster/, etc.

# Decompress rockyou if gzipped
sudo gunzip /usr/share/wordlists/rockyou.txt.gz

# Symlink into your reference directory
ln -s /usr/share/wordlists ~/ctf/reference/wordlists
```

Additional high-value wordlists:

```bash
# SecLists — the most comprehensive CTF wordlist collection
git clone https://github.com/danielmiessler/SecLists \
    ~/ctf/reference/SecLists --depth=1
# --depth=1: shallow clone, avoids downloading full git history (~1.5GB saved)
```

Key SecLists directories for CTF:

- `Discovery/Web-Content/` — directory and file fuzzing
- `Passwords/` — password cracking
- `Fuzzing/` — format string, SQLi, XSS payloads
- `Usernames/` — username enumeration
- `Miscellaneous/` — encoding lists, common patterns

---

**Related Topics:**

- GDB and pwndbg deep dive: commands, heap inspection, scripting with Python
- Docker-based challenge replication for pwn and web
- pwntools scripting environment and exploit template patterns
- Setting up a local AD lab for Windows/domain challenges
- Network traffic capture and analysis setup (Wireshark, tcpdump on VM interfaces)
- Ghidra project configuration and shortcut optimization
- Burp Suite workspace setup for web CTF challenges
- Managing multiple Python tool versions with pyenv
- tmux scripting for automated CTF session layouts