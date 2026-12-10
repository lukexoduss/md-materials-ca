## Operated Virtual Memory: Maps, Translation, and What a Dump Is

**CTF 04 · Ch 7/10 · Unit 26/38 (ch07.it01)** · Timebox: **75 min** · Prerequisites: basic Linux shell (pipes, `grep`, `cd`, `ls`), and enough Python to read and audit a short script.

> **Provenance.** Output labelled *observed* was captured on **Ubuntu 24.04.5 (Debian-derived), not Debian stable**, kernel `6.18.44-fc-v1252`, x86-64, in a virtual machine, as root. These steps have not been run on Debian. Your addresses, process IDs and frame numbers will differ. The public sample image in the last lab was **not** downloaded or run.

### Advance Organizer

So far your evidence has mostly come from storage: partitions, file records, logs, databases. This chapter moves to **RAM**, the working memory that programs use while running. A **memory image** (or **dump**) is a file holding a copy of that RAM.

The problem to solve: you find an interesting string at some position in a dump. What does the position tell you? To answer, you first need to see how a running program's addresses relate to RAM.

| Term | Plain meaning |
| --- | --- |
| Process | One running program, identified by a number (PID) |
| Address | A numbered byte position, written in hexadecimal (`0x…`) |
| Virtual address | The address the program uses. It is private to that process |
| Physical address | The position in RAM (in a virtual machine, the RAM the guest sees) |
| Page / frame | A 4096-byte (`0x1000`) block of virtual space / of physical RAM |
| PFN | Page frame number: which frame. Frame start = PFN × 4096 |
| Mapping | A continuous range of virtual addresses with the same permissions and source |
| Anonymous / file-backed | Memory with no file behind it / memory showing a file's contents |
| Heap / stack | Two traditional areas for a program's working data and its call and startup data |
| Page cache | Frames where the kernel keeps file contents |

**New ideas in this unit:** mapping layout, address translation, memory image as a copy of physical RAM, and (as support) the page cache.

| Timebox | Minutes | Stop and re-triage if |
| --- | --- | --- |
| Predict and set up | 10 | `holder.py` prints no PID line |
| Maps and reading memory | 20 | You cannot say which mapping type holds a hit |
| Translation | 20 | Every PFN is `0x0` (you are not privileged enough) |
| Contrasting cases | 10 | Output contradicts the model and you cannot say why |
| Sample image | 10 | The archive will not download |
| Exit check | 5 | You are re-reading instead of answering |

> [!question] Entry Prediction  
> A program receives the text `CTF04-MARK-7f3a9c` on its command line. It also writes that text into 8 consecutive virtual pages, in the page order 5, 2, 7, 0, 3, 6, 1, 4. It writes the text to a file and maps that file.
>
> Write down: (1) how many places you expect to find the text in this one process, (2) which mapping labels will hold it, and (3) whether the 8 pages will sit in 8 neighbouring frames, in page order.

> [!check]- Answer & Why  
> In the observed run: (1) **14** places. (2) Unlabelled anonymous mappings, the mapped file and `[stack]`, with **none in `[heap]`**. (3) The frames were neighbours as a set, but **not in page order**.
>
> You write a string once in source code, but the running system can hold many copies. Where each lands depends on how the memory was obtained, not on what the bytes mean.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: build the target

**Decision.** *Trigger:* you need ground truth, meaning bytes you placed yourself. *Chosen:* a small live process you control. *Rejected:* diagrams alone (you never operate paging); starting with an unknown dump (you cannot tell whether your reasoning is wrong).

Use a disposable Debian VM and a root shell (`sudo -i`). Reading another process's memory and seeing real PFNs both need privilege. A container may block these even as "root".

```bash
# Base: Debian stable intended. Record YOUR versions.
head -1 /etc/os-release; uname -r; python3 --version
dpkg-query -W coreutils grep util-linux python3 libc6
mkdir -p ~/ctf04-ch07 && cd ~/ctf04-ch07
```

Observed on the capture machine (values only): Ubuntu 24.04.5, `python3.12 3.12.3-1ubuntu0.17`, `coreutils 9.4-3ubuntu6.3`, `grep 3.11-4build1`, `util-linux 2.39.3-9ubuntu6.6`, `libc6 2.39-0ubuntu8.12`. All Python below ran as `/usr/bin/python3.12`; the third-party packages needed are none.

Save as `holder.py`:

```python
#!/usr/bin/env python3
"""Put one marker in several kinds of memory, then wait to be examined."""
import ctypes, mmap, os, signal, sys

marker = sys.argv[1].encode()
PAGE = mmap.PAGESIZE

# Eight virtually consecutive private pages, written in a deliberately odd order
anon = mmap.mmap(-1, 8 * PAGE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
for step, page in enumerate([5, 2, 7, 0, 3, 6, 1, 4]):
    rec = marker + b"|page=%d|step=%d" % (page, step)
    anon[page * PAGE : page * PAGE + len(rec)] = rec
base = ctypes.addressof(ctypes.c_char.from_buffer(anon))

# The same bytes once more, arriving through a file
with open("marker.txt", "wb") as f:
    f.write(marker + b"\n")
fd = os.open("marker.txt", os.O_RDONLY)
view = mmap.mmap(fd, 0, prot=mmap.PROT_READ)
_ = view[0]                                   # touch it
view_addr_line = [l for l in open("/proc/self/maps") if "marker.txt" in l]  # unused

signal.signal(signal.SIGUSR1, lambda *a: None)
child = os.fork()
if child == 0:
    signal.pause()                            # wait for SIGUSR1
    anon[0:5] = b"CHILD"                      # child writes to page 0
    signal.pause()
else:
    print(f"parent={os.getpid()} child={child} anon_base={base:#x}", flush=True)
    signal.pause()
```

**Audit it:** `mmap(-1, …)` asks for anonymous memory. `fork` makes a child process that starts with the same view of memory. `pause` parks each process so you can examine it.

#### Concrete: read the mappings

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3 · coreutils 9.4
python3 holder.py CTF04-MARK-7f3a9c > holder.out &
sleep 1; cat holder.out
P=$(sed -E 's/parent=([0-9]+).*/\1/' holder.out)
C=$(sed -E 's/.*child=([0-9]+).*/\1/' holder.out)
B=$(sed -E 's/.*anon_base=//' holder.out)
cat /proc/$P/maps
```

Observed (lines selected by hand, spacing compressed):

```text
parent=309 child=311 anon_base=0x7fd3000c9000

00400000-00420000         r--p 00000000 fe:00 85      /usr/bin/python3.12
00420000-00703000         r-xp 00020000 fe:00 85      /usr/bin/python3.12
00a29000-00ba7000         rw-p 00628000 fe:00 85      /usr/bin/python3.12
19234000-193bd000         rw-p 00000000 00:00 0       [heap]
7fd2ffc00000-7fd2ffe00000 rw-p 00000000 00:00 0
7fd3000c9000-7fd3000d1000 rw-p 00000000 00:00 0
7fd3002ae000-7fd3002af000 r--s 00000000 fe:00 811445  /root/ctf04-ch07/marker.txt
7ffc36474000-7ffc36499000 rw-p 00000000 00:00 0       [stack]
```

Columns: address range (end not included), permissions (`r` read, `w` write, `x` execute, `p` private, `s` shared), offset into the file, device, inode, name.

| What you see | Mapping type |
| --- | --- |
| A path and a non-zero inode | File-backed |
| `[heap]`, `[stack]` | Anonymous, labelled by the kernel |
| Inode 0 and no name | Anonymous, unlabelled |

#### Concrete: read a known string through `/proc/PID/mem`

`/proc/PID/mem` is a file-like window onto the process. You seek to a **virtual** address and read. `maps` tells you which addresses are valid.

**Decision.** *Chosen:* `maps` then `mem`, which shows each step and does not require attaching a debugger by hand. *Rejected:* a debugger such as `gdb`, which stops the target and hides the address arithmetic you are learning.

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
# Page 5 of the buffer starts 5 * 4096 bytes after its base
python3 -c "
f=open('/proc/$P/mem','rb',0); f.seek($B+5*4096); print(f.read(31))"
```

Observed:

```text
b'CTF04-MARK-7f3a9c|page=5|step=0'
```

Now search **every readable mapping**. Save as `scan.py`:

```python
#!/usr/bin/env python3
"""Find a byte string in every readable mapping of one live process."""
import struct, sys

pid, needle = int(sys.argv[1]), sys.argv[2].encode()
PAGE = 4096
mem = open(f"/proc/{pid}/mem", "rb", 0)
pagemap = open(f"/proc/{pid}/pagemap", "rb", 0)
searched, unread = 0, []

for line in open(f"/proc/{pid}/maps"):
    f = line.split(maxsplit=5)
    lo, hi = (int(x, 16) for x in f[0].split("-"))
    perms, name = f[1], f[5].strip() if len(f) > 5 else "(anonymous)"
    if "r" not in perms:
        unread.append(f"{name} {perms}"); continue
    try:
        mem.seek(lo)
        buf = mem.read(hi - lo)
    except (OSError, OverflowError, ValueError) as e:
        unread.append(f"{name} {type(e).__name__}"); continue
    searched += 1
    if len(buf) != hi - lo:
        unread.append(f"{name} short read")
    i = buf.find(needle)
    while i != -1:
        va = lo + i
        pagemap.seek(va // PAGE * 8)
        e, = struct.unpack("<Q", pagemap.read(8))
        pfn = e & ((1 << 55) - 1)
        phys = f"{pfn * PAGE + va % PAGE:#x}" if (e >> 63) and pfn else "n/a"
        print(f"va={va:#x} {perms} phys={phys:<12} {name}")
        i = buf.find(needle, i + 1)

print(f"searched {searched} mappings; not (fully) read: {unread}")
```

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
python3 scan.py $P CTF04-MARK-7f3a9c
```

Observed:

```text
va=0x7fd2ffc489d0 rw-p phys=0x120a949d0  (anonymous)
va=0x7fd2ffc53350 rw-p phys=0x11bbe3350  (anonymous)
va=0x7fd2ffdad998 rw-p phys=0x120868998  (anonymous)
va=0x7fd2ffdaead8 rw-p phys=0x12086cad8  (anonymous)
va=0x7fd3000c9000 rw-p phys=0x120913000  (anonymous)
va=0x7fd3000ca000 rw-p phys=0x120916000  (anonymous)
va=0x7fd3000cb000 rw-p phys=0x120911000  (anonymous)
va=0x7fd3000cc000 rw-p phys=0x120914000  (anonymous)
va=0x7fd3000cd000 rw-p phys=0x120917000  (anonymous)
va=0x7fd3000ce000 rw-p phys=0x120910000  (anonymous)
va=0x7fd3000cf000 rw-p phys=0x120915000  (anonymous)
va=0x7fd3000d0000 rw-p phys=0x120912000  (anonymous)
va=0x7fd3002ae000 r--s phys=0x107991000  /root/ctf04-ch07/marker.txt
va=0x7ffc364942d6 rw-p phys=0x11d0a72d6  [stack]
searched 58 mappings; not (fully) read: ['[vvar] OSError', '[vvar_vclock] OSError', '[vsyscall] --xp']
```

**Negative evidence is a result.** Write it with its scope:

> No ASCII match for `CTF04-MARK-7f3a9c` in `[heap]` of PID 309 at the time of the scan. 58 mappings searched; `[vvar]`, `[vvar_vclock]` and `[vsyscall]` not read. Child process, other encodings and matches straddling two mappings not covered.

"The text is on the heap because programs keep strings there" is falsified for this run. [Inference] The four hits in the large anonymous mapping are copies held by the Python interpreter's own memory manager; the scan shows where they are, not which object made them.

#### Representational: translate virtual to physical

The processor cannot use a virtual address directly on RAM. For each process the kernel maintains **page tables**: lookup tables that say which frame, if any, holds each virtual page.

Split an address into two parts. Only the first is translated:

| Step | Worked value (first hit above) | Why |
| --- | --- | --- |
| Virtual address | `0x7fd2ffc489d0` | What the program uses |
| In-page offset (last 3 hex digits) | `0x9d0` | 4096 = `0x1000`; position inside a page is unchanged |
| Virtual page number (the rest) | `0x7fd2ffc48` | This is what gets looked up |
| PFN from the lookup | `0x120a94` | Chosen by the kernel |
| Physical address | `0x120a94` followed by `9d0` = `0x120a949d0` | PFN × 4096 + offset |

On common x86-64 systems the lookup is a tree of four table levels, each indexed by 9 bits of the virtual page number (some hardware uses five). For `0x7fd3000c9000` the indices are 255, 332, 0, 201, with offset 0. That split is arithmetic; you did not observe the tables themselves. `/proc/PID/pagemap` gives you only the **result**: one 8-byte entry per virtual page.

Save as `xlate.py`:

```python
#!/usr/bin/env python3
"""Translate virtual addresses of one process using /proc/PID/pagemap."""
import struct, sys

pid = int(sys.argv[1])
with open(f"/proc/{pid}/pagemap", "rb", 0) as pm:
    for arg in sys.argv[2:]:
        va = int(arg, 16)
        pm.seek(va // 4096 * 8)
        e, = struct.unpack("<Q", pm.read(8))
        present, swapped = e >> 63 & 1, e >> 62 & 1
        pfn = e & ((1 << 55) - 1) if present else 0
        phys = f"{pfn * 4096 + va % 4096:#x}" if pfn else "n/a"
        print(f"va={va:#x} present={present} swapped={swapped} pfn={pfn:#x} phys={phys}")
```

Bit 63 means present in RAM, bit 62 means swapped out to disk, and bits 0–54 hold the PFN when present.

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
A=$(python3 -c "print(' '.join(hex($B+i*4096) for i in range(8)))")
python3 xlate.py $P $A
```

Observed:

```text
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x120913 phys=0x120913000
va=0x7fd3000ca000 present=1 swapped=0 pfn=0x120916 phys=0x120916000
va=0x7fd3000cb000 present=1 swapped=0 pfn=0x120911 phys=0x120911000
va=0x7fd3000cc000 present=1 swapped=0 pfn=0x120914 phys=0x120914000
va=0x7fd3000cd000 present=1 swapped=0 pfn=0x120917 phys=0x120917000
va=0x7fd3000ce000 present=1 swapped=0 pfn=0x120910 phys=0x120910000
va=0x7fd3000cf000 present=1 swapped=0 pfn=0x120915 phys=0x120915000
va=0x7fd3000d0000 present=1 swapped=0 pfn=0x120912 phys=0x120912000
```

#### The trap: one run would have fooled you

Sort the pages by physical frame and read off the order in which they were written. Run 2 is a second launch of the same program.

| Position in RAM (low → high) | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Run 1: virtual page | 5 | 2 | 7 | 0 | 3 | 6 | 1 | 4 |
| Run 1: write step | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| Run 2: virtual page | 3 | 6 | 1 | 4 | 5 | 2 | 7 | 0 |
| Run 2: write step | **4** | **5** | **6** | **7** | **0** | **1** | **2** | **3** |

Run 2 frames were `0x1214d8`–`0x1214da` and `0x1214dc` (steps 4–7), then `0x12151c`–`0x12151f` (steps 0–3).

In run 1, physical order matched write order exactly. In run 2, the **later** writes sit at **lower** addresses. Neither run followed virtual page order. Local runs of order can appear, but an offset is not a timestamp.

#### Abstract: the invariant

```mermaid
flowchart LR
  subgraph PARENT["Parent 309: virtual"]
    P0["0x7fd3000c9000"]
    P1["0x7fd3000ca000"]
    P2["0x7fd3000cb000"]
  end
  subgraph CHILD["Child 311: virtual, after its write"]
    C0["0x7fd3000c9000"]
  end
  subgraph RAM["Physical frames, in address order"]
    F0["0x107991: page cache of marker.txt"]
    F1["0x11fb70: holds CHILD-MARK"]
    F2["0x120911"]
    F3["0x120913: holds CTF04-MARK"]
    F4["0x120916"]
  end
  subgraph OTHER["Two later processes: virtual"]
    S1["PID 356 view of marker.txt"]
    S2["PID 357 view of marker.txt"]
  end
  P0 --> F3
  P1 --> F4
  P2 --> F2
  C0 --> F1
  S1 --> F0
  S2 --> F0
```

1. A virtual address means something only **together with a process**.
2. Translation works **page by page**. Neighbouring virtual pages need not be neighbouring frames.
3. A physical-memory image copies **RAM frames**. It is organised by physical location, not by process, filename or time.

### First-Principles Mechanism & Misconceptions

**Why translate at all?** It lets each process have its own private address space, lets the kernel place data in any free frame, lets processes share a frame, and lets a page be promised before any frame is assigned.

**Why many copies?** Data is moved by copying. In this run the same text existed as the startup argument on the stack, as interpreter-held copies, as 8 buffer writes and as file contents in the page cache: 14 hits in 14 different frames.

You can check the stack hit rather than assume it. The kernel records where a process's argument strings begin and end:

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
# Run against a live holder.py
python3 -c "
f=open('/proc/$P/stat').read().rsplit(')',1)[1].split()
s,e=int(f[45]),int(f[46]); print('arg_start',hex(s),'arg_end',hex(e))
"
python3 scan.py $P CTF04-MARK-7f3a9c | grep -F '[stack]'
```

Observed (a separate launch, started as `/usr/bin/python3.12`):

```text
arg_start 0x7ffffb26e2b8 arg_end 0x7ffffb26e2e8
va=0x7ffffb26e2d6 rw-p phys=0x11cde92d6  [stack]
```

The hit is `0x1e` = 30 bytes past the start: `/usr/bin/python3.12` plus its zero byte is 20, and `holder.py` plus its zero byte is 10.

#### Misconception 1: "Virtual addresses are offsets in the dump"

> [!question] Predict  
> You read page 0 at virtual address `0x7fd3000c9000`. If you open a physical image at file offset `0x7fd3000c9000`, will you find the marker?

> [!check]- Answer & Why  
> **Refute:** no. That number is about 140 TB; the machine had about 8 GB of RAM. The page was in frame `0x120913`, physical address `0x120913000`.
>
> **Repair:** virtual address → (this process's page tables) → physical address → (the image's layout) → file offset. These are two separate steps.

The second step matters even on a simple machine, because physical address space has **holes**:

```bash
# Base: Ubuntu 24.04 (not Debian) · grep 3.11 · run as root
grep -i 'system ram' /proc/iomem
```

Observed:

```text
00001000-0009fbff : System RAM
00100000-bfffffff : System RAM
100000000-23fffffff : System RAM
```

An image file may record such holes in different ways. So **do not assume file offset = physical address** until you know the layout. That is the next unit's job.

#### Misconception 2: "Memory contents are in time order"

> [!question] Predict  
> In a dump, string A is at a lower offset than string B. Was A written first?

> [!check]- Answer & Why  
> **Refute:** unknown. Run 2 above put steps 4–7 below steps 0–3.
>
> **Repair:** time needs its own evidence, such as a timestamp stored in the data itself or an outside record. Position alone supports no ordering claim.

#### The failed path: "A dump is a file-system-like listing"

**Wrong hypothesis:** "The dump lists processes the way a directory lists files. Find the process, and its memory follows as one block."

**Evidence that kills it:** one process's 14 hits spread from frame `0x107991` to `0x120a94`; 8 consecutive virtual pages landed in shuffled frames; one frame served two different processes.

**Correction:** storage has directory entries and metadata records that you follow. A physical copy of RAM is just frames. Structure has to be **reconstructed** from data inside it; how comes in later units.

#### Boundary conditions

| Condition | What it means for your claim |
| --- | --- |
| Page never touched | No frame of its own, so nothing of it to copy |
| Page swapped to disk | Not in RAM. The capture machine had no swap, so this was not observed |
| One `maps` line | Not necessarily one allocation. In run 2 the 8-page buffer sat inside a 21-page line |
| Reading through `mem` | Can change what is in RAM (next section) |
| Virtual machine | "Physical" means the guest's view of RAM |
| String not found | Absent *in the searched ranges and encodings* only |

**Stop and re-triage if** you cannot name the mapping type of a hit from its `maps` line. Spend 5 minutes matching the address to a range by hand before running anything else.

### Contrasting Cases

#### A. Same virtual address, different frames

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3 · holder from run 1
python3 xlate.py $P $B; python3 xlate.py $C $B
kill -USR1 $C; sleep 1
python3 xlate.py $P $B; python3 xlate.py $C $B
python3 -c "
for p in ($P,$C):
    f=open(f'/proc/{p}/mem','rb',0); f.seek($B); print(p, f.read(17))"
```

Observed:

```text
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x120913 phys=0x120913000
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x120913 phys=0x120913000
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x120913 phys=0x120913000
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x11fb70 phys=0x11fb70000
309 b'CTF04-MARK-7f3a9c'
311 b'CHILD-MARK-7f3a9c'
```

Parent and child first shared a frame. When the child wrote, the kernel gave it a private copy (called **copy-on-write**).

#### B. Different virtual addresses, same frame

Save as `share.py`:

```python
#!/usr/bin/env python3
"""Map an existing file read-only, report the frame behind its first page."""
import ctypes, mmap, os, struct

fd = os.open("marker.txt", os.O_RDONLY)
m = mmap.mmap(fd, 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
first = m[0]                                   # touch, never write
va = ctypes.addressof(ctypes.c_char.from_buffer(m))
with open("/proc/self/pagemap", "rb", 0) as pm:
    pm.seek(va // 4096 * 8)
    e, = struct.unpack("<Q", pm.read(8))
print(f"pid={os.getpid()} va={va:#x} file_backed={e >> 61 & 1} pfn={e & ((1 << 55) - 1):#x}")
```

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
python3 share.py; python3 share.py
```

Observed:

```text
pid=356 va=0x7fade2f1e000 file_backed=1 pfn=0x107991
pid=357 va=0x7ff913cf8000 file_backed=1 pfn=0x107991
```

Both point at the page-cache frame for the file.

#### C. Mapped, but no frame yet

Save as `lazy.py`:

```python
#!/usr/bin/env python3
"""Mapped is not the same as backed by a frame."""
import ctypes, mmap, struct

m = mmap.mmap(-1, 2 * 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
base = ctypes.addressof(ctypes.c_char.from_buffer(m))

def show(label):
    with open("/proc/self/pagemap", "rb", 0) as pm:
        pm.seek(base // 4096 * 8)
        e0, e1 = struct.unpack("<2Q", pm.read(16))
    print(f"{label:<28} page0 present={e0 >> 63}  page1 present={e1 >> 63}")

show("just mapped")
m[0] = 1
show("after writing page 0")
with open("/proc/self/mem", "rb", 0) as mem:
    mem.seek(base + 4096)
    print("page1 bytes via mem:", mem.read(8))
show("after reading page 1 via mem")
```

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
python3 lazy.py
```

Observed:

```text
just mapped                  page0 present=0  page1 present=0
after writing page 0         page0 present=1  page1 present=0
page1 bytes via mem: b'\x00\x00\x00\x00\x00\x00\x00\x00'
after reading page 1 via mem page0 present=1  page1 present=1
```

The read itself made page 1 present. **Your instrument can disturb the thing measured.** `scan.py` reads every readable mapping, so it can do this too.

#### Non-example: a zero that is not "frame zero"

```bash
# Base: Ubuntu 24.04 (not Debian) · util-linux 2.39.3 · python3.12 3.12.3
setpriv --reuid=65534 --regid=65534 --clear-groups python3 -c "
import struct,ctypes,mmap
m=mmap.mmap(-1,4096); m[0]=1
b=ctypes.addressof(ctypes.c_char.from_buffer(m))
f=open('/proc/self/pagemap','rb',0); f.seek(b//4096*8); e,=struct.unpack('<Q',f.read(8))
print('uid 65534: present=',e>>63,' pfn=',hex(e&((1<<55)-1)))
"
```

Observed:

```text
uid 65534: present= 1  pfn= 0x0
```

The page is present, but the kernel hides the PFN from users without the `CAP_SYS_ADMIN` privilege. This is **withheld data**, not a location. Clean up your holder processes with `kill $C $P`.

#### Faded example: a public sample image

**Artifact:** the **Cridex** sample (Windows XP SP2, 32-bit), listed on the [Volatility Foundation Memory Samples page](https://www.github.com/volatilityfoundation/volatility/wiki/Memory-Samples) with a download at `http://files.sempersecurus.org/dumps/cridex_memdump.zip`.

> **Handling.** This is an image of a malware-infected machine. Keep it in an isolated VM, in its own empty directory, and execute nothing from it. The link is old, third-party and plain HTTP, and its availability was not checked. Record your download's SHA-256.

**Decision.** *Trigger:* you have a dump and a known string. *Chosen:* a raw byte search that reports offsets. *Rejected for now:* Volatility analysis commands (next units); treating the offset as an address inside a process.

Save as `findoff.py`:

```python
#!/usr/bin/env python3
"""Report every file offset of a string, as ASCII and as UTF-16LE."""
import mmap, sys

path, text = sys.argv[1], sys.argv[2]
with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
    print(f"size={len(m)} bytes")
    for enc in ("ascii", "utf-16-le"):
        needle, hits = text.encode(enc), []
        i = m.find(needle)
        while i != -1:
            hits.append(i)
            i = m.find(needle, i + 1)
        print(f"{enc}: {len(hits)} hit(s)")
        for h in hits[:10]:
            print(f"  offset={h:#x} page={h // 4096:#x} in_page={h % 4096:#x}")
```

First, a plumbing test on your own file (this is **not** the sample):

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
python3 findoff.py marker.txt CTF04-MARK-7f3a9c
```

Observed:

```text
size=18 bytes
ascii: 1 hit(s)
  offset=0x0 page=0x0 in_page=0x0
utf-16-le: 0 hit(s)
```

Then the sample. Set `IMG` to the extracted image's full path:

```bash
# Base: Debian stable · python3 (record version) · OUTPUT NOT CAPTURED
sha256sum "$IMG"
python3 -I ~/ctf04-ch07/findoff.py "$IMG" explorer.exe
```

> [!question] Faded steps: predict before running, then fill in
>
> 1. Expected number of hits (none, one, or many), and why?
> 2. Do the first 10 hits sit in neighbouring pages?
> 3. For one hit, what is the claim, its support, and its falsifier?
> 4. What can you **not** conclude?

> [!check]- Answer & Why
>
> 1. [Inference] Many: a Windows program name is likely to be held in several places, in ASCII and in two-byte UTF-16LE. This is a prediction; trust your output over it.
> 2. No contiguity should be assumed. Record the `page=` values and see.
> 3. Claim: "the bytes of `explorer.exe` occur at file offset O of the image with SHA-256 H." Support: your command and output. Falsifier: re-reading offset O of that same file gives different bytes.
> 4. Which process holds it, its virtual address, when it was written, whether a program of that name was running, or whether file offset O equals a physical address. `page=` here is a 4096-byte **file** block, not a confirmed PFN.

**Stop and re-triage if** the download or extraction is not working after 10 minutes. Do not hunt for random mirrors; skip the sample and note it as not examined.

#### Findings ledger

| Claim (live run 1) | Supporting artifact | Would falsify it | Status |
| --- | --- | --- | --- |
| PID 309 held the marker in `[stack]` | `scan.py` hit at `0x7ffc364942d6` | Re-read of that address on the same live process, unchanged, lacks the bytes | Observed |
| Buffer pages 0–7 were not in frame order | `xlate.py` output | PFNs rising in page order | Observed |
| Interpreter made the 4 other anonymous copies | Hits in an unlabelled mapping | Tracing shows another writer | Inferred |
| Marker was never in `[heap]` | One scan found none | A heap hit at any other moment | **Unsupported** (only "not found at scan time") |

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking: a process has virtual address `0x7f14cb213abc`, and its page is in frame `0x12151f`. Give the physical address and explain which part was translated.

> [!check]- Answer & Why  
> `0x12151fabc`. The last three hex digits, `abc`, are the position within the 4096-byte page and are unchanged. The virtual page number `0x7f14cb213` is looked up in that process's page tables and replaced by the PFN `0x12151f`.

> [!question] 2. Discrimination  
> Which is true of each? (a) Two processes show the same virtual address. (b) Two processes show the same PFN. (c) `present=1 pfn=0x0` for an unprivileged user.

> [!check]- Answer & Why  
> (a) Says nothing about sharing: each address is interpreted through its own page tables. (b) They point at the same frame at that moment, hence the same bytes. (c) The PFN is withheld; it does not locate the page.

> [!question] 3. Novel transfer  
> Suppose an image is made by joining the three `System RAM` ranges above end to end with no padding. At what file offset is physical address `0x120913000`?

> [!check]- Answer & Why  
> Range 1 length: `0x9fbff − 0x1000 + 1 = 0x9ec00`. Range 2 length: `0xbff00000`. Position inside range 3: `0x120913000 − 0x100000000 = 0x20913000`. Sum: `0x9ec00 + 0xbff00000 + 0x20913000 = 0xE08B1C00`.
>
> The offset differs from the address by about 1 GiB. The layout here is hypothetical; the point is that you must know it before converting.

> [!question] 4. Negative evidence  
> A teammate searches a dump for a password in ASCII, finds nothing, and writes "the password was never in memory." Repair the statement.

> [!check]- Answer & Why  
> "No ASCII match for the password in this image (hash, size, tool recorded)." It does not cover other encodings, copies split across non-neighbouring frames, data swapped to disk, data no longer in RAM when copied, or moments before the copy was made.

> [!question] 5. Spiral link (ch01.it01)  
> You turned an LBA into a disk byte offset by multiplying by the sector size. What is the memory counterpart, and where does the analogy break?

> [!check]- Answer & Why  
> PFN × 4096 + in-page offset = physical address, just as LBA × sector size gives a byte offset (512 bytes in your MBR exercise). It breaks in two places. An MBR partition is one contiguous run described by a start and a count, while a process's virtual range is translated page by page. And a physical address becomes a **file** offset only once you know the image layout, much as a partition-relative sector needs the partition's start added.

> [!question] 6. Production  
> From memory, list the steps to go from "a live PID and a known string" to "its physical address", with the file used at each step.

> [!check]- Answer & Why  
> (1) `/proc/PID/maps`: find readable ranges. (2) `/proc/PID/mem`: seek to each range and search, giving virtual addresses. (3) `/proc/PID/pagemap`: seek to (address ÷ 4096) × 8, check bit 63, take bits 0–54. (4) PFN × 4096 + (address mod 4096). Needs privilege, and the result holds only for that moment.

### Retention Anchors

**Primitives**

- `maps` = which virtual ranges exist. `mem` = their bytes. `pagemap` = which frame, if any.
- Physical address = PFN × 4096 + in-page offset.
- A physical-memory image is a copy of RAM, organised by location.

**Causal edges**

- Per-process page tables → same virtual address can mean different frames.
- Page-by-page placement → neighbouring virtual data can be scattered.
- Copying and the page cache → one string, many physical locations (and sometimes one frame, many processes).
- No frame in RAM → nothing there to copy.

**Refuted**

- "Virtual address = dump offset."
- "Lower offset = earlier."
- "A dump is a directory-like listing."
- "Strings live on the heap."
- "Not found = never existed."

**Sources**

- [Linux kernel: pagemap (v6.18)](https://www.kernel.org/doc/html/v6.18/admin-guide/mm/pagemap.html)
- [Linux kernel: Yama ptrace scope](https://docs.kernel.org/admin-guide/LSM/Yama.html)
- [Volatility Foundation: Memory Samples](https://www.github.com/volatilityfoundation/volatility/wiki/Memory-Samples)
- [Debian 13.8 release announcement](https://www.debian.org/News/2026/20261121) (current Debian stable point release found; not the capture system)

**Next:** ch07.it02, acquisition, image formats and Volatility 3 symbols.
