## tmux and screen for Session Management in CTF

---

### Underlying Concept: Terminal Multiplexers and Process Persistence

When you run a process in a terminal, it is a child of that terminal's shell, which is itself a child of the terminal emulator (or SSH session). The kernel tracks this relationship through the **process group** and **session** (in the POSIX sense — distinct from tmux "sessions"). When the parent dies — your SSH connection drops, your terminal emulator closes, you close a tab — the kernel sends `SIGHUP` to the entire process group. By default, most processes terminate on `SIGHUP`.

Terminal multiplexers break this parent-child relationship by inserting a **server process** that owns the PTY (pseudo-terminal). Your terminal connects to the server as a *client*. If the client disconnects, the server and all its child processes continue running. You reconnect later and reattach to the same state.

```
Without multiplexer:
  [SSH connection] --> [bash] --> [nmap scan]
  SSH drops         --> SIGHUP --> nmap dies

With tmux:
  [tmux server] owns PTY
       |
  [bash] --> [nmap scan]   <-- these survive
       |
  [client A] (your SSH session) <-- this can die and reconnect
```

This is essential in CTF for:
- Long-running scans (`nmap`, `gobuster`, `hashcat`) that outlive unstable VPN connections
- Maintaining multiple parallel workstreams (recon in one pane, exploit dev in another)
- Sharing sessions during team CTF events (multiple people in the same tmux session)
- Keeping reverse shell listeners alive while you work elsewhere

---

### tmux Architecture

tmux has three levels of hierarchy:

```
Server (one per user, background daemon)
└── Session (named workspace, survives detach)
    └── Window (like a browser tab)
        └── Pane (split within a window)
```

Every pane is an independent PTY with its own shell process. Sessions are independent; you can have one session for web exploitation and another for pwn, switch between them instantly.

---

### tmux: Core Usage

#### Starting and Attaching

```bash
tmux
# Start a new unnamed session (named "0", "1", etc. automatically)

tmux new -s ctf
# new         : create new session
# -s ctf      : name it "ctf"

tmux attach -t ctf
# attach      : reattach to existing session
# -t ctf      : target session named "ctf"

tmux a
# Shorthand: attach to most recently used session

tmux ls
# List all sessions: name, windows, creation time, attached status

tmux kill-session -t ctf
# Terminate session and all its processes
```

#### The Prefix Key

All tmux keybindings are preceded by the **prefix** — default `Ctrl+b`. You press prefix, release, then press the command key. This is different from holding Ctrl+b+key simultaneously.

| Keybinding | Action |
|---|---|
| `Prefix d` | Detach from session (session keeps running) |
| `Prefix $` | Rename current session |
| `Prefix s` | List and switch sessions interactively |
| `Prefix (` / `)` | Switch to previous/next session |

#### Window Management

| Keybinding | Action |
|---|---|
| `Prefix c` | Create new window |
| `Prefix ,` | Rename current window |
| `Prefix n` / `p` | Next / previous window |
| `Prefix 0-9` | Jump to window by number |
| `Prefix w` | Interactive window list |
| `Prefix &` | Kill current window (with confirmation) |

#### Pane Management

| Keybinding | Action |
|---|---|
| `Prefix %` | Split pane vertically (left/right) |
| `Prefix "` | Split pane horizontally (top/bottom) |
| `Prefix arrow` | Move focus to pane in direction |
| `Prefix z` | Zoom pane to full window (toggle) |
| `Prefix x` | Kill current pane |
| `Prefix {` / `}` | Swap pane with previous/next |
| `Prefix Space` | Cycle through pane layouts |
| `Prefix q` | Show pane numbers briefly; type number to jump |

**Resizing panes** — hold prefix and use arrow keys, or:
```
Prefix :resize-pane -D 5
# Command mode resize: -D down, -U up, -L left, -R right, number = cells
```

#### Copy Mode (Scrollback)

tmux captures terminal output in a scrollback buffer. This is critical when a tool dumps a long output and scrolls off screen.

```
Prefix [          : enter copy mode
Arrow keys / PgUp : scroll
/                 : search forward
?                 : search backward
q                 : exit copy mode
Space             : start selection (vi mode)
Enter             : copy selection to tmux clipboard
Prefix ]          : paste tmux clipboard
```

Enable vi keys in copy mode (recommended):
```bash
# In ~/.tmux.conf:
setw -g mode-keys vi
```

#### tmux Command Mode

`Prefix :` opens a command prompt at the bottom of the screen. Useful for commands you don't have a keybinding for:

```
Prefix :
> new-window -n recon
> split-window -h
> send-keys -t recon "nmap -sV 10.10.10.100" Enter
  # send-keys : type into a pane programmatically
  # -t recon  : target window named "recon"
```

`send-keys` is useful in scripts that automate CTF setup — spawn a session, open windows, start tools automatically.

---

### tmux Configuration (`~/.tmux.conf`)

The default prefix `Ctrl+b` is ergonomically awkward. Most practitioners remap it:

```bash
# Remap prefix to Ctrl+a (screen-style) or Ctrl+Space
unbind C-b
set-option -g prefix C-a
bind-key C-a send-prefix

# Reload config without restarting
bind r source-file ~/.tmux.conf \; display "Reloaded"

# Vi-style pane navigation
bind h select-pane -L
bind j select-pane -D
bind k select-pane -U
bind l select-pane -R

# Mouse support (click to select pane/window, drag to resize)
set -g mouse on

# Start window and pane numbering at 1 (easier to reach on keyboard)
set -g base-index 1
setw -g pane-base-index 1

# Increase scrollback buffer
set -g history-limit 50000

# Visual bell instead of audio
set -g visual-bell on

# Vi copy mode
setw -g mode-keys vi
bind-key -T copy-mode-vi v send-keys -X begin-selection
bind-key -T copy-mode-vi y send-keys -X copy-selection-and-cancel
```

Apply changes to a running server:
```bash
tmux source-file ~/.tmux.conf
# Or Prefix :source-file ~/.tmux.conf
```

---

### tmux Scripting for CTF Setup

Rather than manually arranging your workspace every engagement, script it:

```bash
#!/bin/bash
# ctf-setup.sh — spawn a ready CTF workspace
TARGET=$1  # e.g., ./ctf-setup.sh 10.10.10.100

tmux new-session -d -s main -n recon
# -d        : detached (don't attach yet)
# -s main   : session name
# -n recon  : first window name

tmux new-window -t main -n web
tmux new-window -t main -n exploit
tmux new-window -t main -n notes

# Send initial commands
tmux send-keys -t main:recon "nmap -sC -sV -oN nmap_initial.txt $TARGET" Enter
tmux send-keys -t main:web "gobuster dir -u http://$TARGET -w /usr/share/wordlists/dirb/common.txt" Enter
tmux send-keys -t main:notes "nvim notes.md" Enter

# Split the recon window for a netcat listener
tmux split-window -t main:recon -h
tmux send-keys -t main:recon.right "nc -lvnp 4444" Enter
# main:recon.right : window "recon", right pane

tmux attach -t main
```

---

### GNU Screen: Core Usage

`screen` is older than tmux, has fewer features, but is present on virtually every Unix system — including minimal CTF targets where tmux may not be installed. Knowing `screen` is essential for post-exploitation session persistence on victim machines.

#### Starting and Attaching

```bash
screen
# Start new unnamed session

screen -S ctf
# -S : name the session

screen -ls
# List sessions:
# 12345.ctf   (Detached)

screen -r ctf
# -r : reattach to session named "ctf"

screen -r 12345
# Reattach by PID if name is ambiguous

screen -d -r ctf
# -d : detach if already attached elsewhere, then reattach
# Useful when your SSH dropped but screen thinks you're still connected
```

#### Escape Key

`screen` uses `Ctrl+a` as its escape key (prefix). Same pattern as tmux — press `Ctrl+a`, release, then press command key.

| Keybinding | Action |
|---|---|
| `Ctrl+a d` | Detach |
| `Ctrl+a c` | Create new window |
| `Ctrl+a n` / `p` | Next / previous window |
| `Ctrl+a "` | List windows interactively |
| `Ctrl+a 0-9` | Jump to window by number |
| `Ctrl+a A` | Rename current window |
| `Ctrl+a k` | Kill current window |
| `Ctrl+a S` | Split horizontally (top/bottom) |
| `Ctrl+a |` | Split vertically (left/right) |
| `Ctrl+a Tab` | Move focus to next pane |
| `Ctrl+a [` | Enter copy/scroll mode |
| `Ctrl+a ]` | Paste |
| `Ctrl+a ?` | Show all keybindings |

#### Screen Logging

```bash
screen -L -S ctf
# -L : enable logging to screenlog.0 in current directory
# All output in this session is saved to file — useful for capturing tool output
```

Inside a session:
```
Ctrl+a H   : toggle logging on/off
```

#### `screen` on Target Machines (Post-Exploitation)

When you have a reverse shell on a target and want to maintain persistence across reconnects:

```bash
# On target — check if screen is available
which screen

# Start a persistent background session
screen -dmS persist bash
# -dm    : start detached (daemon mode)
# -S persist : session name

# Later, reattach
screen -r persist
```

This is particularly valuable in CTF scenarios where your reverse shell is over a fragile connection. Running your post-exploitation work inside `screen` means if the shell dies, the processes continue and you can reconnect.

---

### Comparison: tmux vs screen

| Feature | tmux | screen |
|---|---|---|
| Pane splitting | Native, flexible | Basic (added later) |
| Scripting/automation | Excellent (`send-keys`, `new-session`) | Limited |
| Availability on targets | Less common | Near-universal |
| Session sharing | Trivial (`tmux attach` from another terminal) | Possible but more complex |
| Scrollback | Configurable, large | Limited by default |
| Config syntax | Cleaner | More complex |
| Active development | Yes | Minimal |

**CTF rule of thumb:** Use `tmux` on your own machine. Use `screen` on target machines where you can't install packages.

---

### Session Sharing in Team CTF

tmux allows multiple clients to attach to the same session simultaneously — all participants see the same terminal state in real time.

```bash
# Both teammates SSH to the same box (or use tmux server sharing):
tmux new -s shared        # teammate A creates session
tmux attach -t shared     # teammate B attaches to same session
# Both see identical output; both can type
```

For read-only observation (teammate B watches but doesn't interfere):
```bash
tmux attach -t shared -r
# -r : read-only
```

For separate views of the same session (different window focus per client):
```bash
tmux new-session -t shared
# Creates a new session *grouped* with "shared"
# Both sessions share windows but can have different active window
```

---

### `nohup` and `disown`: Lightweight Alternatives

When a terminal multiplexer is not available or the task is simple, `nohup` and `disown` provide basic persistence.

```bash
nohup command &
# nohup  : ignore SIGHUP; redirect stdout/stderr to nohup.out
# &      : background immediately

# If you forgot to use nohup:
some_long_command &
disown %1
# disown : remove job from shell's job table
# %1     : job number (from `jobs`)
# Process now has no parent tracking it; survives shell exit
# (SIGHUP behavior depends on kernel/shell config — not as reliable as tmux)
```

`nohup` and `disown` do not give you reattachment. They only prevent the process from dying. Use tmux/screen when you need to return to an interactive session.

---

### Practical CTF Workflow Layout

A common tmux layout for an active CTF machine:

```
Window 0: recon
┌─────────────────────┬─────────────────────┐
│  nmap -sC -sV ...   │  nc -lvnp 4444      │
│  (initial scan)     │  (listener)         │
└─────────────────────┴─────────────────────┘

Window 1: web
┌─────────────────────────────────────────────┐
│  gobuster / ffuf / burpsuite CLI            │
└─────────────────────────────────────────────┘

Window 2: exploit
┌─────────────────────────────────────────────┐
│  python3 exploit.py / pwndbg / gdb          │
└─────────────────────────────────────────────┘

Window 3: shell
┌─────────────────────────────────────────────┐
│  active reverse shell / post-exploitation   │
└─────────────────────────────────────────────┘

Window 4: notes
┌─────────────────────────────────────────────┐
│  nvim notes.md                              │
└─────────────────────────────────────────────┘
```

---

### Capturing and Exporting Output

In CTF, you sometimes need to capture long outputs — full `strings` output on a binary, complete `ltrace` log, gobuster results — without manually scrolling and copying.

```bash
# Pipe directly to file (preferred)
strings ./binary | tee strings_output.txt
# tee : write to file AND stdout simultaneously

# tmux pipe-pane: log all pane output to file
Prefix :pipe-pane -o "cat >> /tmp/pane_log.txt"
# -o : only log output (not input)
# Toggle off with: Prefix :pipe-pane

# tmux capture-pane: snapshot current pane buffer
tmux capture-pane -p -t main:0 > snapshot.txt
# -p : print to stdout instead of clipboard
# -t : target pane
# Capture scrollback (not just visible):
tmux capture-pane -p -S -32768 -t main:0 > full_buffer.txt
# -S -32768 : start from 32768 lines back (max history)
```

---

**Related Topics**

- `zellij`: modern Rust-based terminal multiplexer with built-in layout system
- `reptyr`: re-parent a running process into a new terminal (attach to process you forgot to tmux)
- Shell job control: `fg`, `bg`, `jobs`, `Ctrl+Z`, `&`
- `script` command for full terminal session recording (useful for CTF write-ups)
- `tee` and output redirection patterns in long-running CTF tool pipelines
- Reverse shell stabilization: upgrading a raw netcat shell to a full PTY inside tmux
- `byobu`: wrapper around tmux/screen with additional status bar and keybindings
- SSH `ControlMaster` / `ControlPersist` for connection multiplexing without a full multiplexer
- Persistent reverse shell via tmux on a compromised target (post-exploitation persistence)