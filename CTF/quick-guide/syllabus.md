## Table of Contents: CTF Competition Mastery: Web Exploitation, Cryptography, Reverse Engineering, Binary Exploitation, Forensics, Steganography, OSINT, Traffic Analysis, Password Cracking, Machine Exploitation, and Investigation, Miscellaneous and General CTF Skills (encoding, scripting, logic puzzles, Linux fundamentals, sandbox/jail escape) for Competitive Cybersecurity

### CTF Fundamentals and Competition Mindset

- Understanding CTF formats: Jeopardy, Attack-Defense, King of the Hill
- Flag formats and submission mechanics
- CTF platform familiarity: PicoCTF, CTFd, rCTF, ICTF
- Time management and challenge triage strategies
- Team coordination and role specialization
- Writeup culture: reading and writing post-mortems
- Setting up a CTF workspace and VM environment
- CTF resource aggregation: CTFtime, GitHub repos, Discord communities

### Linux Fundamentals for CTF

- Filesystem hierarchy and navigation
- File permissions, ownership, and special bits (SUID, SGID, sticky)
- Essential CLI tools: grep, find, awk, sed, cut, sort, uniq, xargs
- Process management: ps, top, kill, jobs, fg, bg
- Pipes, redirection, and process substitution
- Shell scripting: bash basics, conditionals, loops, functions
- Environment variables and shell configuration
- Package management: apt, pacman, pip, cargo
- SSH usage, key management, and tunneling
- tmux and screen for session management
- File archiving and compression: tar, zip, gzip, bzip2, 7z
- Symbolic and hard links
- /proc and /sys filesystems
- Cronjobs and scheduled tasks
- User and group management

### Encoding and Data Representation

- ASCII, Unicode, UTF-8, UTF-16 encoding
- Base16 (hex), Base32, Base64, Base85, Base58 encoding and decoding
- Binary, octal, decimal, hexadecimal conversions
- URL encoding and HTML entity encoding
- ROT13, ROT47, and Caesar cipher variants
- Morse code, Braille, Baudot, and other symbolic encodings
- QR codes, barcodes, and 2D symbol decoding
- Recognizing encoding type from ciphertext appearance
- CyberChef usage and recipe chaining
- Custom alphabets and non-standard base encodings

### Scripting for CTF Automation

- Python for CTF: essential libraries (pwntools, requests, pycryptodome)
- Writing socket clients with Python
- Automating HTTP interactions with requests and httpx
- Parsing HTML with BeautifulSoup and lxml
- Regex in Python for flag extraction
- Scripting binary interactions with pwntools
- Bash scripting for file batch processing
- Interacting with APIs and JSON responses
- Writing brute-force and fuzzing loops
- Parallelism and threading for speed: concurrent.futures
- z3 SMT solver for constraint solving
- SageMath for mathematical CTF problems
- angr for symbolic execution scripting

### Web Exploitation Fundamentals

- HTTP protocol: methods, headers, status codes, cookies, sessions
- Browser developer tools usage for CTF
- Burp Suite: intercepting, repeating, scanning, intruder
- curl and httpie for manual HTTP interaction
- robots.txt, sitemap.xml, and hidden path discovery
- Source code review: HTML comments, JS files, inline secrets
- Directory and file fuzzing with ffuf, gobuster, feroxbuster
- Virtual host and subdomain enumeration
- Cookie manipulation and session token analysis
- HTTP parameter pollution and hidden parameters

### Web Exploitation: Injection Attacks

- SQL injection fundamentals: error-based, union-based
- Blind SQL injection: boolean-based and time-based
- Second-order SQL injection
- NoSQL injection: MongoDB operator injection
- SQLmap usage and tamper scripts
- Command injection: OS command injection patterns
- Blind command injection and out-of-band exfiltration
- Server-side template injection (SSTI): Jinja2, Twig, Freemarker
- LDAP injection
- XPath injection
- Email header injection

### Web Exploitation: Client-Side Attacks

- Cross-site scripting (XSS): reflected, stored, DOM-based
- XSS filter bypass techniques
- Content Security Policy (CSP) analysis and bypass
- Cross-site request forgery (CSRF)
- Clickjacking and UI redressing
- Prototype pollution in JavaScript
- DOM clobbering
- postMessage vulnerabilities
- Browser cache poisoning
- Open redirect exploitation

### Web Exploitation: Access Control and Logic Flaws

- Insecure direct object reference (IDOR)
- Broken authentication: weak tokens, predictable IDs
- JWT attacks: algorithm confusion, none algorithm, weak secrets
- OAuth2 misconfigurations and token hijacking
- Password reset logic flaws
- Race condition exploitation in web apps
- Business logic abuse and workflow bypass
- Mass assignment and parameter binding vulnerabilities
- GraphQL introspection, batching attacks, and IDOR via GraphQL

### Web Exploitation: Server-Side Vulnerabilities

- Server-side request forgery (SSRF): basic, blind, chained
- SSRF bypass techniques: IP encoding, DNS rebinding, redirects
- XML external entity injection (XXE): file read, SSRF, blind XXE
- Insecure deserialization: PHP, Java, Python pickle, Ruby Marshal
- File upload vulnerabilities: extension bypass, MIME type confusion
- Path traversal and directory traversal
- Local file inclusion (LFI) and remote file inclusion (RFI)
- PHP wrappers: php://filter, php://input, data://
- Log poisoning for LFI-to-RCE
- HTTP request smuggling: CL.TE and TE.CL variants

### Web Exploitation: Modern and Advanced Topics

- WebSocket vulnerabilities and message manipulation
- HTTP/2 specific attack surface
- CORS misconfiguration exploitation
- Cache poisoning and cache deception
- Subdomain takeover
- CRLF injection and response splitting
- Server-side prototype pollution
- Web cache poisoning via unkeyed headers
- Reverse proxy and load balancer confusion attacks
- Container metadata endpoint abuse (IMDS, 169.254.169.254)

### Cryptography: Classical Ciphers

- Caesar cipher and ROT-N variants
- Vigenère cipher and Kasiski examination
- Substitution ciphers and frequency analysis
- Affine cipher
- Playfair cipher
- Rail fence and transposition ciphers
- Polybius square and ADFGVX cipher
- Bacon cipher and steganographic classical ciphers
- Enigma machine principles
- Automated classical cipher solvers: quipqiup, dcode.fr

### Cryptography: Symmetric Encryption

- AES modes: ECB, CBC, CTR, GCM, CFB, OFB
- ECB mode penguin attack and block pattern analysis
- CBC bit-flipping attack
- CBC padding oracle attack
- CTR mode keystream reuse attack
- Stream cipher vulnerabilities: XOR keystream reuse
- DES and 3DES weaknesses
- RC4 biases and vulnerabilities
- Initialization vector (IV) reuse attacks
- Key size and brute-force feasibility

### Cryptography: Asymmetric Encryption and RSA

- RSA fundamentals: key generation, encryption, decryption
- RSA small public exponent attack (e=3, Håstad's broadcast)
- RSA common modulus attack
- RSA Wiener's attack on small private exponent
- RSA low-entropy prime factoring with Fermat's method
- RSA factoring with known MSBs or LSBs of p
- Coppersmith's method and small message attacks
- RSACTFTool usage and automation
- Chinese Remainder Theorem in RSA contexts
- Textbook RSA malleability

### Cryptography: Elliptic Curve Cryptography

- ECC fundamentals: points, group law, scalar multiplication
- ECDSA signature scheme
- ECDSA nonce reuse attack (k-reuse)
- Invalid curve attacks
- Small subgroup attacks
- Pohlig-Hellman algorithm for weak curve orders
- Baby-step giant-step and Pollard's rho for ECDLP
- Curve parameter manipulation vulnerabilities
- Lattice attacks on biased nonces

### Cryptography: Hashing and MACs

- MD5, SHA-1, SHA-256, SHA-3 properties and use cases
- Hash length extension attacks
- MD5 collision attacks and chosen-prefix collisions
- HMAC construction and security properties
- Hash-and-MAC forgery when MAC is applied incorrectly
- Password hashing: bcrypt, scrypt, Argon2 vs MD5/SHA1
- Rainbow table attacks and salting
- Birthday attacks and collision probability

### Cryptography: Advanced and Miscellaneous

- Diffie-Hellman key exchange and discrete logarithm
- Pohlig-Hellman on weak DH groups
- LCG (linear congruential generator) cracking
- Mersenne Twister state recovery
- Secret sharing: Shamir's Secret Sharing
- Zero-knowledge proof concepts
- Lattice-based cryptography and LLL algorithm
- Hidden number problem
- Bleichenbacher's attack on PKCS#1 v1.5
- Timing side-channel attacks

### Reverse Engineering: Tools and Environment

- Static vs dynamic analysis methodology
- Ghidra: installation, project setup, decompiler usage
- IDA Free and IDA Pro basics
- Binary Ninja fundamentals
- Radare2 and Cutter
- objdump, readelf, nm, strings for quick triage
- file and binwalk for initial file identification
- ltrace and strace for library and syscall tracing
- GDB with PEDA, pwndbg, and GEF for dynamic analysis
- x64dbg and OllyDbg for Windows binaries

### Reverse Engineering: Binary Formats and Architecture

- ELF format: sections, segments, symbols, relocations
- PE format: headers, sections, imports, exports
- Mach-O format basics
- x86 and x86-64 assembly fundamentals
- ARM and AArch64 assembly basics
- MIPS and RISC-V assembly overview
- Calling conventions: cdecl, stdcall, fastcall, System V AMD64 ABI
- Stack frame layout and function prologue/epilogue
- Endianness and data representation in memory
- Packed and obfuscated binary identification

### Reverse Engineering: Analysis Techniques

- String analysis and xref hunting
- Identifying crypto constants and known byte patterns
- Control flow graph (CFG) analysis
- Recognizing standard library functions without symbols
- Decompiler output cleanup and variable renaming
- Anti-debugging detection and bypass: IsDebuggerPresent, ptrace checks
- Anti-disassembly tricks and overlapping instructions
- Self-modifying code analysis
- Virtualization-based obfuscation (VM protectors)
- Code emulation with Unicorn Engine

### Reverse Engineering: Scripting and Automation

- Ghidra scripting with Python and Java
- IDA Python scripting
- Binary Ninja HLIL scripting
- angr for symbolic execution and path exploration
- Frida for dynamic instrumentation
- PIN tool for binary instrumentation
- Writing custom unpackers
- Automating patch application and binary diffing
- Extracting embedded resources and data from binaries

### Reverse Engineering: Non-Native Formats

- .NET binaries: dnSpy, ILSpy, dotPeek decompilation
- Java bytecode: Jadx, CFR, Procyon decompilation
- Python: decompiling .pyc with uncompyle6, decompile3
- WebAssembly (WASM) reverse engineering
- Lua bytecode analysis
- Android APK reverse engineering: apktool, jadx
- iOS IPA analysis basics
- Unity and game engine binary analysis
- Brainfuck, Whitespace, Malbolge, and esoteric language reversing
- Firmware extraction and analysis

### Binary Exploitation: Memory and Architecture Concepts

- Virtual memory layout: stack, heap, BSS, data, text segments
- Stack growth direction and frame structure
- Heap allocator internals: glibc malloc, tcmalloc, jemalloc
- Memory alignment and padding
- System calls and the Linux kernel interface
- x86-64 register set and usage conventions
- Instruction pointer, stack pointer, and base pointer roles
- Address space layout randomization (ASLR)
- Position-independent executables (PIE)
- NX/DEP: non-executable stack and data

### Binary Exploitation: Stack Exploitation

- Stack buffer overflow fundamentals
- Finding overflow offsets with pattern_create and pwntools cyclic
- Overwriting return addresses
- Shellcode writing and injection
- Return-to-libc attacks
- ROP chain construction: finding gadgets with ROPgadget, ropper
- Stack pivoting techniques
- ret2plt and ret2dlresolve
- SROP (sigreturn-oriented programming)
- One-gadget and magic gadget usage

### Binary Exploitation: Heap Exploitation

- glibc malloc chunk structure: metadata, headers, footers
- Free list management: fastbins, smallbins, largebins, unsorted bin
- Heap overflow and off-by-one vulnerabilities
- Use-after-free (UAF) exploitation
- Double-free vulnerabilities
- Fastbin dup and tcache poisoning
- Unsafe unlink exploit
- House of Force
- House of Einherjar
- House of Spirit, Lore, Orange, Rabbit
- Tcache dup and tcache key bypass
- Largebin attack
- Overwriting __malloc_hook, __free_hook, __realloc_hook
- FSOP: file stream oriented programming

### Binary Exploitation: Mitigation Bypass

- Stack canary detection and bypass techniques
- ASLR bypass: info leaks, partial overwrites, brute force
- PIE bypass via relative addressing and leaks
- NX bypass via ROP and ret2libc
- Full RELRO vs partial RELRO implications
- FORTIFY_SOURCE and safe unlinking bypass
- Seccomp sandbox analysis with seccomp-tools
- Seccomp bypass: allowed syscall abuse, architecture confusion
- Control flow integrity (CFI) concepts and bypass approaches
- Shadow stack and CET bypass concepts

### Binary Exploitation: Miscellaneous Techniques

- Format string vulnerabilities: %n, %x, arbitrary read/write
- Format string exploitation for stack leaks
- Integer overflow and underflow exploitation
- Off-by-one and off-by-null bugs
- Type confusion vulnerabilities
- Race conditions in binaries (TOCTOU)
- Signal handler exploitation
- Kernel exploitation basics: ret2usr, kernel ROP
- Bypassing prctl PR_SET_DUMPABLE
- Exploiting setuid binaries

### Forensics: File Analysis

- File signature (magic bytes) identification
- Hex editor usage: hexedit, xxd, HxD, ImHex
- Metadata extraction: exiftool, exiv2
- File carving with foremost, scalpel, photorec
- Binwalk for embedded file extraction
- Identifying and repairing corrupted file headers
- Analyzing archive formats: zip, rar, 7z, tar internals
- Password-protected archive cracking: fcrackzip, john, hashcat
- PDF analysis: pdfid, pdf-parser, peepdf
- Office document analysis: oletools, olevba, oledump

### Forensics: Disk and Filesystem Analysis

- Disk image formats: raw/dd, E01, vmdk, qcow2
- Mounting disk images: mount, losetup, libguestfs
- Filesystem types: ext2/3/4, NTFS, FAT32, exFAT
- Autopsy and Sleuth Kit for disk forensics
- Deleted file recovery: photorec, testdisk, extundelete
- MFT analysis for NTFS
- inode analysis in ext filesystems
- Alternate data streams (ADS) in NTFS
- Partition table analysis: MBR, GPT
- Volume shadow copy and snapshot analysis

### Forensics: Memory Forensics

- Memory image acquisition concepts
- Volatility 2 and Volatility 3 framework usage
- Process listing and hidden process detection
- DLL injection and code injection detection
- Network connection extraction from memory
- Registry hive extraction from memory
- Credential dumping from memory images
- Extracting files and artifacts from memory dumps
- Timeline reconstruction from memory
- Malware analysis via memory forensics

### Forensics: Log and Artifact Analysis

- Windows event log analysis: evtx format, important event IDs
- Linux syslog, auth.log, and journal analysis
- Bash history and shell artifact recovery
- Browser artifact analysis: history, cookies, cache
- Registry analysis: hive structure, key paths of interest
- Prefetch, shimcache, amcache analysis
- LNK file and jump list analysis
- Email forensics: .eml, .pst, .mbox parsing
- USB and device connection artifacts
- Timeline creation with log2timeline and plaso

### Steganography

- Visual steganography: LSB in images (PNG, BMP, JPEG)
- StegSolve for image plane analysis
- zsteg for PNG and BMP LSB detection
- steghide for JPEG and WAV steganography
- Stegseek for fast steghide brute-forcing
- Outguess and F5 algorithm detection
- JPEG quantization table anomalies
- Audio steganography: spectrogram analysis with Sonic Visualiser, Audacity
- DTMF tone decoding and audio Morse code
- LSB steganography in WAV audio
- MP3Stego and audio file hiding techniques
- Video steganography: frame extraction and analysis
- Text steganography: whitespace, zero-width characters, Unicode homoglyphs
- Null cipher and acrostic message extraction
- OpenStego and other GUI stego tool detection
- Steganalysis: chi-square test and RS analysis concepts
- Braille and tactile encoding in image challenges
- Color channel manipulation and palette-based hiding

### Traffic Analysis

- Wireshark fundamentals: capture, display filters, follow stream
- tcpdump for command-line packet capture and filtering
- tshark for scriptable pcap analysis
- Protocol identification and dissection
- TCP stream reconstruction
- HTTP traffic extraction: credentials, files, sessions
- HTTPS/TLS traffic: decryption with session keys or private keys
- DNS traffic analysis: exfiltration detection, tunneling
- DNS tunneling tools: iodine, dnscat2 identification
- FTP, SMTP, POP3, IMAP credential extraction
- 802.11 wireless pcap analysis: WPA handshake capture and cracking
- VoIP and RTP stream reconstruction
- ICMP tunneling detection
- SMB and Kerberos traffic analysis
- Decoding custom and unknown protocols from pcap

### OSINT

- Google dorking: advanced search operators
- Reverse image search: Google Lens, Yandex, TinEye
- Username enumeration: Sherlock, WhatsMyName
- Domain and IP investigation: WHOIS, DNS history, ASN lookup
- Shodan and Censys for internet-exposed asset discovery
- Email investigation: header analysis, breach databases
- Social media OSINT: Twitter/X, LinkedIn, Instagram metadata
- Geolocation from image EXIF and visual landmark analysis
- GeoGuessr-style visual geolocation techniques
- Wayback Machine and web archive investigation
- Pastebin and code repository secret hunting
- GitHub OSINT: commit history, deleted content, user correlations
- Certificate transparency logs: crt.sh
- Phone number OSINT: carrier lookup, breach exposure
- Dark web OSINT concepts and Tor directory services
- Maltego for link analysis and graph-based OSINT

### Password Cracking

- Hash identification: hashid, hash-identifier, example formats
- Hashcat modes, rules, and attack types
- John the Ripper usage and rule-based cracking
- Dictionary attacks with rockyou.txt and custom wordlists
- Rule-based mutations: hashcat rules, john rules
- Mask attacks and brute-force with keyspace estimation
- Combinator and hybrid attacks
- Rainbow table attacks with rcrack and ophcrack
- GPU acceleration for hashcat
- Extracting hashes from files: zip2john, pdf2john, office2john
- NTLM, NTLMv2, and NetNTLM cracking
- Kerberos AS-REP roasting and TGS roasting hash cracking
- WPA/WPA2 handshake cracking with aircrack-ng and hashcat
- bcrypt and slow hash cracking strategy
- Building and curating targeted wordlists with CeWL and mentalist

### Machine Exploitation and Penetration Testing Fundamentals

- Penetration testing methodology: recon, scan, exploit, post-exploit
- Network scanning with nmap: host discovery, port scan, service version, OS detection
- Service enumeration: SMB, FTP, SSH, RDP, HTTP
- Vulnerability scanning with OpenVAS and Nessus basics
- Metasploit Framework: search, use, set, run, sessions
- Manual exploitation without Metasploit
- Exploit-DB and searchsploit usage
- CVE research and PoC identification
- Initial foothold: web shell upload, RCE exploitation
- Spawning stable shells: Python pty, socat, rlwrap

### Post-Exploitation and Privilege Escalation

- Linux enumeration: LinPEAS, LinEnum, manual checklist
- Windows enumeration: WinPEAS, Seatbelt, PowerUp
- SUID/SGID binary abuse for Linux privesc
- Sudo misconfiguration exploitation: GTFOBins
- Writable cron job and PATH hijacking
- Kernel exploit identification and usage
- Token impersonation: Juicy Potato, PrintSpoofer, RoguePotato
- DLL hijacking on Windows
- AlwaysInstallElevated MSI abuse
- Active Directory enumeration: BloodHound, ldapdomaindump
- Kerberoasting and AS-REP roasting
- Pass-the-hash and pass-the-ticket
- Lateral movement techniques: PSExec, WMI, WinRM
- Data exfiltration methods and avoiding detection

### Sandbox and Jail Escape

- Python sandbox (pyjail) identification and bypass techniques
- Restricted shell (rbash) escape methods
- chroot jail escape techniques
- Docker container escape: privileged mode, mounted sockets
- Kubernetes pod escape concepts
- Seccomp and AppArmor bypass via allowed syscalls
- JavaScript sandbox escapes (vm module bypass in Node.js)
- PHP disable_functions bypass
- Java SecurityManager bypass concepts
- WAF bypass for web-based sandbox challenges
- Escaping via LD_PRELOAD and environment manipulation

### Logic Puzzles and Miscellaneous CTF Skills

- Number theory puzzles: modular arithmetic, GCD, prime factoring
- Constraint satisfaction and SMT solving with z3
- Game theory and combinatorial puzzle solving
- Regular expression puzzles and construction
- Quine and self-referential code challenges
- Code golf: solving in fewest bytes/characters
- Esoteric programming language execution and translation
- Polyglot file construction
- Timezone, date, and time format puzzles
- Automated CAPTCHA solving concepts
- Spreadsheet formula exploitation (CSV injection, DDE)
- LaTeX injection
- YAML and TOML deserialization quirks
- Unicode normalization and homoglyph attacks
- Terminal escape code injection

### CTF Tooling and Environment Mastery

- pwntools full API: tubes, ELF, ROP, context, gdb integration
- GDB scripting and automation
- Docker for reproducible challenge environments
- Creating and using virtual machines for isolated analysis
- REMnux and FlareVM for malware/forensics work
- KALI Linux and Parrot OS tool ecosystem
- Installing and managing CTF tool collections
- Writing and maintaining personal CTF cheat sheets
- Building custom wordlists and signature databases
- Version control for exploit scripts and notes with git

### CTF Practice Platforms and Skill Progression

- PicoCTF for beginner to intermediate training
- HackTheBox: machines, challenges, and Sherlocks
- TryHackMe guided learning paths
- pwn.college for binary exploitation depth
- CryptoHack for cryptography training
- Root-Me challenge archive
- OverTheWire wargames: Bandit, Natas, Leviathan, Narnia
- CTFtime for competition scheduling and team tracking
- Reversing.kr and crackmes.one for RE practice
- ImaginaryCTF and DiceCTF for advanced challenges
- Building a personal CTF lab with intentionally vulnerable VMs
- Participating in live CTFs and post-competition writeup study
