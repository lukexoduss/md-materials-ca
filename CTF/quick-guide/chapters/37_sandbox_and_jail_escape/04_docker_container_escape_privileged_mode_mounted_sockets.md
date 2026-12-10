## Docker Container Escape: Privileged Mode and Mounted Sockets

### Underlying Concept: Containers Are Not VMs

Docker containers share the host kernel. Isolation comes from Linux namespaces (PID, mount, network, UTS, IPC, user), cgroups (resource limiting), and capabilities (fine-grained root privilege splitting) — not from hardware virtualization. This means any misconfiguration that lets a process inside the container interact with host-level kernel interfaces, devices, or the Docker daemon itself can collapse the isolation boundary entirely.

The three properties a container escape typically abuses:

- **Namespaces** control what a process can *see* (its own PID tree, its own mounts).
- **Capabilities** control what a process can *do* (even as UID 0 inside the container).
- **Cgroups** control what a process can *consume*.

A privileged container, or a container with an exposed control-plane socket, effectively disables one or more of these boundaries.

### Recognizing the Challenge

CTF forensics/pwn/misc challenges signal this category when:

- You're given a shell inside a Docker container (via a web exploit, SSH, or direct access) and the flag is stated to be "on the host."
- `id` shows `uid=0(root)` inside the container.
- `cat /proc/1/status | grep CapEff` shows a full or near-full capability bitmask (e.g., `0000003fffffffff`).
- `ls -la /var/run/docker.sock` or `/run/docker.sock` exists and is accessible.
- `mount` or `/proc/self/mountinfo` reveals host paths mounted into the container (`/`, `/host`, `/var/lib/docker`, etc.).
- Challenge description mentions "container," "sandbox," "isolated environment," or explicitly `--privileged`.

### Technique 1: Privileged Mode Escape

**What it is:** `--privileged` disables nearly all Docker security features — it grants all Linux capabilities, disables seccomp filtering, disables AppArmor/SELinux confinement, and allows access to all host devices.

**Why it works at a low level:** With `CAP_SYS_ADMIN` and access to `/dev`, a privileged container can mount the host's block devices directly, since device nodes for the host disks are exposed inside the container's `/dev` tree (or can be created with `mknod`).

**Detection inside the container:**

```bash
cat /proc/self/status | grep Cap
capsh --decode=0000003fffffffff
```

`capsh --decode` translates the hex capability bitmask into human-readable capability names. A full bitmask (all 1s across the relevant bits) indicates privileged mode. [Unverified — the exact bitmask value varies by kernel version and capability set size; treat the number above as illustrative, not a fixed constant.]

**Exploitation pattern:**

```bash
fdisk -l
```

Lists block devices visible to the container. In privileged mode this typically includes the host's underlying disk (e.g., `/dev/sda1`) even though it's not part of the container's designated filesystem.

```bash
mkdir /mnt/host
mount /dev/sda1 /mnt/host
chroot /mnt/host /bin/bash
```

- `mount` attaches the host block device's filesystem into the container's namespace at `/mnt/host`.
- `chroot` changes the apparent root directory for the current process to that mount point, giving a shell with the host's actual filesystem as root.

Once inside, host files (including likely flag locations like `/root/flag.txt` or `/etc/shadow`) are directly readable, and if `/mnt/host` includes systemd or cron directories, persistent host-level command execution is possible by writing a malicious unit file or cron job. [Inference — this specific persistence step depends on what init system and cron setup the host uses, which is not knowable without inspecting the mounted filesystem.]

### Technique 2: Mounted Docker Socket Escape

**What it is:** The Docker daemon (`dockerd`) listens on a Unix socket at `/var/run/docker.sock`. This socket is the full control API for Docker — anyone who can write to it can create, start, and configure containers with arbitrary mount points and privileges. If a container has this socket bind-mounted in (a common pattern for CI/CD tooling, e.g., `-v /var/run/docker.sock:/var/run/docker.sock`), any process inside that container effectively has root-equivalent control over the host's Docker daemon, and therefore the host.

**Why it works at a low level:** The Docker socket doesn't authenticate the caller beyond filesystem permissions. If the socket file is present and read/writable inside the container namespace, the container process can speak the Docker Engine API directly, requesting a new container that mounts the host root filesystem.

**Detection:**

```bash
ls -la /var/run/docker.sock
which docker
```

**Exploitation pattern (with `docker` CLI present in the container):**

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it --rm alpine chroot /host sh
```

- `-H unix:///var/run/docker.sock` tells the Docker CLI to communicate over the mounted socket rather than a default local one.
- `-v /:/host` bind-mounts the **host's** root filesystem into the newly spawned container at `/host`. This works because the request goes to the host's Docker daemon, which mounts from the host's own filesystem view, not the calling container's.
- `--rm` removes the container after exit; `-it` allocates an interactive TTY.
- `chroot /host sh` pivots into the host filesystem, yielding an effective host root shell.

**If the `docker` CLI binary isn't available inside the container,** the same effect can be achieved by speaking the API directly with `curl` against the Unix socket:

```bash
curl --unix-socket /var/run/docker.sock -X POST -H "Content-Type: application/json" \
  -d '{"Image":"alpine","Cmd":["chroot","/host","sh"],"Binds":["/:/host"],"Tty":true}' \
  http://localhost/containers/create
```

This calls the Docker Engine REST API's container-create endpoint with a JSON body specifying the image, command, and bind mount, mirroring what the CLI does internally. [Unverified — exact endpoint path and required fields can change across Docker API versions; check `docker version` / API version compatibility if this fails.]

### Diagram: Escape Decision Flow

```mermaid
flowchart TD
    A[Shell inside container] --> B{id shows uid=0?}
    B -- No --> C[Look for local priv-esc<br/>unrelated to container escape]
    B -- Yes --> D{docker.sock accessible?}
    D -- Yes --> E[Use docker.sock to spawn<br/>new container with host mount]
    D -- No --> F{Full capabilities /<br/>privileged mode?}
    F -- Yes --> G[Mount host block device<br/>via /dev, then chroot]
    F -- No --> H[Check specific capabilities:<br/>CAP_SYS_ADMIN, CAP_SYS_PTRACE,<br/>CAP_DAC_READ_SEARCH]
    E --> I[Host root shell]
    G --> I
    H --> I
```

### Related Capability Abuses Worth Recognizing

Beyond full privileged mode and the socket, individual leaked capabilities can also enable escape, and CTF challenges sometimes isolate just one to test understanding of that specific mechanism:

- **`CAP_SYS_ADMIN` alone** (without full privileged mode): can still allow mount operations and, on vulnerable kernel versions, `release_agent` cgroup escape techniques. [Inference — the classic `release_agent` technique relies on cgroup v1 being in use; cgroup v2 changes this attack surface and success is kernel/config dependent.]
- **`CAP_SYS_PTRACE`**: allows attaching to and manipulating processes outside expected boundaries if PID namespace isolation is also weak, potentially injecting into a host process if PID namespaces are shared.
- **`CAP_DAC_READ_SEARCH`**: bypasses file read permission checks, historically exploited (e.g., CVE-2019-5736 in `runc`) to overwrite the host `runc` binary from inside a container during container startup/attach. [Unverified as a general claim — this specific CVE and technique should be verified against current runc/Docker versions before assuming applicability.]

### Defensive Notes for Recognition Purposes

Understanding what a *hardened* setup looks like helps identify which escape path a challenge is testing:

- Rootless Docker removes the daemon's own root privilege, narrowing the socket-based escape.
- User namespace remapping (`userns-remap`) maps container root to an unprivileged host UID, which [Inference] would reduce the impact of a chroot-based filesystem escape since the escaping process would not actually hold host root, though this depends on the specific remap configuration.
- Seccomp and AppArmor profiles (disabled by `--privileged`) restrict which syscalls are callable at all, which is why their absence is a strong signal in privileged-mode detection.

**Related Topics:**

- Kernel capability enumeration and `capsh`/`getcap`/`setcap` deep dive
- Cgroup v1 `release_agent` breakout technique (detailed walkthrough)
- CVE-2019-5736 `runc` binary overwrite mechanics
- Kubernetes pod escape (privileged pods, hostPath volumes, `hostPID`/`hostNetwork`)
- Namespace-specific escapes (PID namespace `nsenter`, network namespace pivoting)
- Linux capabilities reference table (all 40 capabilities and their individual risk)