---
deck: Tech::CA-CTF::Common-Ports
tags: [ctf, networking, enumeration, ports]
status: approved
---

<!-- anki-mod: 1796871558 -->
<!-- anki-hash: 30e1e712f4 -->
<!-- anki-id: 1796871558186 -->
Q: [T1 Port → Service] What service runs on TCP `21`?
A: FTP (File Transfer Protocol — control channel).
Extra: Mnemonic: "21 = drinking age, open bar for Anonymous login." First triage check: test anonymous access (`anonymous:anonymous`), inspect banner version, and check if uploaded files map to a web root.
---
<!-- anki-mod: 1796871540 -->
<!-- anki-hash: 1c9a9d720c -->
<!-- anki-id: 1796871540854 -->
Q: [T1 Port → Service] What service runs on TCP `22`?
A: SSH (Secure Shell).
Extra: Encrypted remote login and file transfer (SFTP/SCP). First triage check: grab the OpenSSH banner for OS fingerprinting (e.g., Ubuntu/Debian release) and check if password auth or key-based auth is accepted.
---
<!-- anki-mod: 1796871541 -->
<!-- anki-hash: 17a8cc27f3 -->
<!-- anki-id: 1796871541000 -->
Q: [T1 Port → Service] What service runs on TCP `23`?
A: Telnet (unencrypted remote terminal).
Extra: Mnemonic: "22 is SSH; 23 is its plaintext cousin." First triage check: connect with `nc` or `telnet` to read the banner, look for default credentials, or watch for cleartext credentials in PCAPs.
---
<!-- anki-mod: 1796871541 -->
<!-- anki-hash: 957b387499 -->
<!-- anki-id: 1796871541149 -->
Q: [T1 Port → Service] What service runs on TCP `25`?
A: SMTP (Simple Mail Transfer Protocol).
Extra: Handles server-to-server email routing. First triage check: inspect the banner and test `VRFY`, `EXPN`, or `RCPT TO` for user enumeration, plus check for open mail relay misconfigurations.
---
<!-- anki-mod: 1796871541 -->
<!-- anki-hash: 069893d330 -->
<!-- anki-id: 1796871541303 -->
Q: [T1 Port → Service] What service runs on UDP/TCP `53`?
A: DNS (Domain Name System).
Extra: Translates hostnames to IPs. First triage check: query `TXT`, `MX`, `NS`, and `SRV` records, and test for zone transfer (`AXFR`) over TCP to discover hidden subdomains.
---
<!-- anki-mod: 1796871541 -->
<!-- anki-hash: 303fd44b80 -->
<!-- anki-id: 1796871541449 -->
Q: [T1 Port → Service] What service runs on UDP `69`?
A: TFTP (Trivial File Transfer Protocol).
Extra: Lightweight, unauthenticated UDP file transfer used for PXE boot and network device configs. First triage check: since TFTP has no directory listing, guess common filenames (`config`, `boot.ini`, `pxelinux.cfg/default`).
---
<!-- anki-mod: 1796871541 -->
<!-- anki-hash: fab45d5077 -->
<!-- anki-id: 1796871541589 -->
Q: [T1 Port → Service] What services run on TCP `80` and `443`?
A: HTTP (`80`) and HTTPS (`443`).
Extra: First triage check: inspect response headers, `robots.txt`, SSL/TLS certificate SANs/CNs (for virtual hostnames), and run directory/vhost enumeration.
---
<!-- anki-mod: 1796871541 -->
<!-- anki-hash: 77c66628c6 -->
<!-- anki-id: 1796871541718 -->
Q: [T1 Port → Service] What service runs on TCP/UDP `88`?
A: Kerberos (KDC — Key Distribution Center).
Extra: Ticket-based authentication used in Windows Active Directory. First triage check: seeing port 88 immediately flags an AD Domain Controller—enumerate valid usernames and check for AS-REP roastable accounts.
---
<!-- anki-mod: 1796871541 -->
<!-- anki-hash: 43064cbfb5 -->
<!-- anki-id: 1796871541843 -->
Q: [T1 Port → Service] What service runs on TCP `110`?
A: POP3 (Post Office Protocol v3 — plaintext email retrieval).
Extra: Downloads mail from a server (often deleting it afterward). First triage check: check banner and test discovered credentials to read local user mail spools.
---
<!-- anki-mod: 1796871541 -->
<!-- anki-hash: 60918d931a -->
<!-- anki-id: 1796871541970 -->
Q: [T1 Port → Service] What service runs on TCP/UDP `111`?
A: RPCbind / Portmapper (SunRPC).
Extra: Maps RPC program numbers to dynamic ports (commonly paired with NFS on `2049`). First triage check: query `rpcinfo -p <target>` to list registered RPC services and versions.
---
<!-- anki-mod: 1796871542 -->
<!-- anki-hash: 4387ec4887 -->
<!-- anki-id: 1796871542091 -->
Q: [T1 Port → Service] What service runs on UDP `123`?
A: NTP (Network Time Protocol).
Extra: Mnemonic: "1-2-3, count the seconds." First triage check: check for clock skew (critical for Kerberos tickets!) and query NTP status/peer info if `monlist` or readvars is exposed.
---
<!-- anki-mod: 1796871542 -->
<!-- anki-hash: fd0e82ecc2 -->
<!-- anki-id: 1796871542211 -->
Q: [T1 Port → Service] What service runs on TCP `135`?
A: MSRPC (Microsoft RPC Endpoint Mapper).
Extra: Windows equivalent of Linux `rpcbind`—directs clients to dynamic high-port RPC services (DCOM, WMI). First triage check: query the endpoint mapper to identify exposed Windows RPC interfaces.
---
<!-- anki-mod: 1796871542 -->
<!-- anki-hash: aaf10cfc1d -->
<!-- anki-id: 1796871542342 -->
Q: [T1 Port → Service] What services run on TCP `139` and `445`?
A: NetBIOS Session Service (`139`) and Direct SMB (`445`).
Extra: Windows/Samba file and printer sharing. First triage check: test null/guest sessions to list shares (`smbclient -L`), check SMB signing status, and inspect share permissions.
---
<!-- anki-mod: 1796871542 -->
<!-- anki-hash: d0fb7a8255 -->
<!-- anki-id: 1796871542468 -->
Q: [T1 Port → Service] What service runs on TCP `143`?
A: IMAP (Internet Message Access Protocol — plaintext email).
Extra: Unlike POP3 (`110`), IMAP syncs folders and leaves mail on the server. First triage check: test discovered credentials to inspect Inbox, Sent, and Drafts folders for leaked secrets.
---
<!-- anki-mod: 1796871542 -->
<!-- anki-hash: fff856822e -->
<!-- anki-id: 1796871542592 -->
Q: [T1 Port → Service] What service runs on UDP `161`?
A: SNMP (Simple Network Management Protocol).
Extra: Used for monitoring and managing network devices/servers. First triage check: test default community strings (`public`, `private`) with `snmpwalk` to dump running processes, users, and network interfaces.
---
<!-- anki-mod: 1796871542 -->
<!-- anki-hash: 0ad06651f8 -->
<!-- anki-id: 1796871542710 -->
Q: [T1 Port → Service] What services run on TCP/UDP `389` and TCP `636`?
A: LDAP (`389`) and LDAPS (`636`, LDAP over TLS).
Extra: Directory service for querying users, groups, and organizational units (core to Active Directory). First triage check: check for anonymous bind to dump the base naming context (`defaultNamingContext`) and user descriptions.
---
<!-- anki-mod: 1796871542 -->
<!-- anki-hash: 3b58bbcc00 -->
<!-- anki-id: 1796871542837 -->
Q: [T1 Port → Service] What service runs on TCP `1433`?
A: Microsoft SQL Server (MSSQL).
Extra: Windows enterprise relational database. First triage check: test credentials (including `sa`), check linked servers, and inspect whether `xp_cmdshell` or file-read procedures are enabled.
---
<!-- anki-mod: 1796871542 -->
<!-- anki-hash: c3418ab07d -->
<!-- anki-id: 1796871542963 -->
Q: [T1 Port → Service] What service runs on TCP `1521`?
A: Oracle Database (TNS Listener).
Extra: First triage check: enumerate the Oracle SID (System Identifier, e.g., `XE`, `ORCL`) before attempting authentication, as Oracle requires a valid SID to connect.
---
<!-- anki-mod: 1796871543 -->
<!-- anki-hash: b162511c2f -->
<!-- anki-id: 1796871543083 -->
Q: [T1 Port → Service] What service runs on TCP/UDP `2049`?
A: NFS (Network File System).
Extra: Unix/Linux network file sharing (often accompanied by RPCbind on `111`). First triage check: run `showmount -e <target>` to list exported directories and check for `no_root_squash` or world-readable shares.
---
<!-- anki-mod: 1796871543 -->
<!-- anki-hash: c4dd18eb8b -->
<!-- anki-id: 1796871543218 -->
Q: [T1 Port → Service] What service runs on TCP `3306`?
A: MySQL / MariaDB.
Extra: Common LAMP-stack relational database. First triage check: test `root` with an empty password or creds found in web config files (`wp-config.php`, `.env`), and check `secure_file_priv`.
---
<!-- anki-mod: 1796871543 -->
<!-- anki-hash: 954d8b3c19 -->
<!-- anki-id: 1796871543334 -->
Q: [T1 Port → Service] What service runs on TCP/UDP `3389`?
A: RDP (Remote Desktop Protocol).
Extra: Windows graphical remote desktop. First triage check: inspect the NLA/TLS certificate for hostname and domain name leaks, and check if discovered credentials allow GUI login.
---
<!-- anki-mod: 1796871543 -->
<!-- anki-hash: 0fae2086c5 -->
<!-- anki-id: 1796871543461 -->
Q: [T1 Port → Service] What service runs on TCP `5432`?
A: PostgreSQL.
Extra: Mnemonic: "5-4-3-2, blast off with Postgres." First triage check: test default `postgres` credentials or web app DB creds, and check database roles/superuser privileges.
---
<!-- anki-mod: 1796871543 -->
<!-- anki-hash: 1fa4d0415a -->
<!-- anki-id: 1796871543605 -->
Q: [T1 Port → Service] What service runs on TCP `5900`?
A: VNC (Virtual Network Computing — RFB protocol).
Extra: Cross-platform graphical desktop sharing (display `:0` = `5900`, `:1` = `5901`, etc.). First triage check: check if authentication is disabled ("None" auth) or uses a weak 8-character VNC password.
---
<!-- anki-mod: 1796871543 -->
<!-- anki-hash: a57814a0cb -->
<!-- anki-id: 1796871543736 -->
Q: [T1 Port → Service] What services run on TCP `5985` and `5986`?
A: WinRM (Windows Remote Management) — HTTP (`5985`) and HTTPS (`5986`).
Extra: PowerShell remoting over SOAP/HTTP(S). First triage check: once you have valid Windows credentials or an NTLM hash for a user in `Remote Management Users`, use `evil-winrm` for an interactive shell.
---
<!-- anki-mod: 1796871543 -->
<!-- anki-hash: 69468dab77 -->
<!-- anki-id: 1796871543862 -->
Q: [T1 Port → Service] What service runs on TCP `6379`?
A: Redis (in-memory key-value data store).
Extra: Mnemonic: "MERZ" on a phone keypad = `6-3-7-9` (named by creator Salvatore Sanfilippo after Italian showgirl Alessia Merz). First triage check: connect with `redis-cli` and run `INFO`—Redis often runs without authentication (`AUTH`) by default.
---
<!-- anki-mod: 1796871543 -->
<!-- anki-hash: e02383b544 -->
<!-- anki-id: 1796871543998 -->
Q: [T1 Port → Service] What services run on TCP `8080` and `8443`?
A: Alternate HTTP (`8080`) and Alternate HTTPS (`8443`).
Extra: Commonly host Tomcat, Jenkins, proxies, or development web apps. First triage check: treat like `80/443`, and check for default admin consoles (`/manager/html`, Jenkins dashboard).
---
<!-- anki-mod: 1796871544 -->
<!-- anki-hash: 096db26465 -->
<!-- anki-id: 1796871544111 -->
Q: [T1 Port → Service] What service runs on TCP `9200`?
A: Elasticsearch (HTTP REST API).
Extra: Distributed search and analytics engine (paired with `9300` for node-to-node transport). First triage check: `curl http://<target>:9200/_cat/indices?v` to check for unauthenticated access and dump indexed documents.
---
<!-- anki-mod: 1796871544 -->
<!-- anki-hash: cf37200d91 -->
<!-- anki-id: 1796871544239 -->
Q: [T1 Port → Service] What service runs on TCP `27017`?
A: MongoDB.
Extra: Popular NoSQL document database. First triage check: connect with `mongosh` to check for unauthenticated access (`show dbs`), and watch for NoSQL injection in paired Node.js web apps.
---
<!-- anki-mod: 1796871544 -->
<!-- anki-hash: 175e28d7e8 -->
<!-- anki-id: 1796871544362 -->
Q: [T2 Trap & Contrast] Which four critical CTF ports are UDP-only (or primarily UDP), and why does a default `nmap` scan miss them?
A: `53` (DNS), `69` (TFTP), `123` (NTP), and `161` (SNMP). Default `nmap` scans TCP only—you must explicitly run `-sU`.
Extra: CTF trap: many boxes hide credentials or configs in SNMP (`161`) or TFTP (`69`). Always run a fast top-UDP scan (`nmap -sU --top-ports 20`) in the background while enumerating TCP.
---
<!-- anki-mod: 1796871544 -->
<!-- anki-hash: edf8e26809 -->
<!-- anki-id: 1796871544486 -->
Q: [T2 Trap & Contrast] What is the difference between SMB on TCP `139` and TCP `445`?
A: `139` is SMB over NetBIOS (legacy); `445` is Direct SMB over TCP/IP (modern Windows 2000+).
Extra: Modern Windows servers expose `445` without needing `139`, while older Samba or legacy setups may run both. Always target `445` first for modern SMBv2/v3 enumeration.
---
<!-- anki-mod: 1796871544 -->
<!-- anki-hash: 00b14aeac7 -->
<!-- anki-id: 1796871544611 -->
Q: [T2 Trap & Contrast] Seeing TCP `88`, `389`, and `445` open together on a target is the classic fingerprint for what?
A: A Windows Active Directory Domain Controller (Kerberos + LDAP + SMB).
Extra: Usually accompanied by `53` (DNS), `135` (MSRPC), `464` (kpasswd), `636` (LDAPS), and `3268/3269` (Global Catalog). Immediately pivot to AD enumeration (domain name, users, shares, BloodHound).
---
<!-- anki-mod: 1796871544 -->
<!-- anki-hash: dbbf604350 -->
<!-- anki-id: 1796871544744 -->
Q: [T2 Trap & Contrast] How do WinRM ports `5985` and `5986` differ?
A: `5985` is WinRM over HTTP (encrypted at the message layer when using Kerberos/NTLM); `5986` is WinRM over HTTPS (TLS-wrapped).
Extra: CTF trap: if `5986` is open, remember to pass the SSL flag (`-S` in `evil-winrm`)—connecting without TLS will fail immediately.
---
<!-- anki-mod: 1796871544 -->
<!-- anki-hash: 5bc5d9e756 -->
<!-- anki-id: 1796871544859 -->
Q: [T2 Trap & Contrast] When does DNS (`53`) use UDP vs TCP?
A: Standard DNS lookups use UDP `53`; Zone Transfers (`AXFR`) and responses larger than 512 bytes (or EDNS0 limit) use TCP `53`.
Extra: CTF reflex: if TCP `53` is open in your nmap scan, immediately test a DNS zone transfer (`dig axfr @<target> <domain>`) to reveal internal hostnames.
---
<!-- anki-mod: 1796871544 -->
<!-- anki-hash: 87913b9e48 -->
<!-- anki-id: 1796871544984 -->
Q: [T2 Trap & Contrast] Match the plaintext protocols (`21`, `25`, `110`, `143`, `389`) to their implicit TLS/SSL counterpart ports.
A: FTP `21` → FTPS `990`; SMTP `25` → SMTPS `465`; POP3 `110` → POP3S `995`; IMAP `143` → IMAPS `993`; LDAP `389` → LDAPS `636`.
Extra: Mnemonic: the 990s cluster holds mail & FTP TLS (`990` FTPS, `993` IMAPS, `995` POP3S). Note that `587` is SMTP Submission (STARTTLS), distinct from implicit SMTPS (`465`).
---
<!-- anki-mod: 1796871545 -->
<!-- anki-hash: c30acd8300 -->
<!-- anki-id: 1796871545113 -->
Q: [T2 Trap & Contrast] What is the difference between FTP ports `21` and `20`?
A: `21` is the FTP **control** channel (commands/auth); `20` is the FTP **data** channel (file transfers in Active mode).
Extra: In Passive (PASV) mode, the server opens a random high port for data instead of connecting back from port `20`. Knowing this helps when reading PCAPs—credentials are on `21`, exfiltrated files are on `20` or high PASV ports.
---
<!-- anki-mod: 1796871545 -->
<!-- anki-hash: b4fbea9bb2 -->
<!-- anki-id: 1796871545237 -->
Q: [T2 Trap & Contrast] How do SNMP ports `161` and `162` differ?
A: UDP `161` is used for SNMP queries/polling (manager → agent); UDP `162` is used for SNMP Traps (unsolicited alerts from agent → manager).
Extra: In CTFs, you almost always enumerate UDP `161` with `snmpwalk` or `onesixtyone`.
---
<!-- anki-mod: 1796871545 -->
<!-- anki-hash: 8373499933 -->
<!-- anki-id: 1796871545363 -->
Q: [T2 Trap & Contrast] Why do TCP `111` (RPCbind) and TCP `2049` (NFS) frequently appear together?
A: `111` (RPCbind) tells clients which ports RPC services like `mountd` and `nfs` are listening on, while `2049` serves the actual NFS file shares.
Extra: NFSv4 can run on `2049` alone without `111`, whereas NFSv2/v3 require `111` (`rpcinfo` + `showmount`).
---
<!-- anki-mod: 1796871545 -->
<!-- anki-hash: e6d34bd832 -->
<!-- anki-id: 1796871545486 -->
Q: [T2 Trap & Contrast] How do RDP (`3389`) and VNC (`5900`) differ in a CTF context?
A: RDP (`3389`) is Microsoft's Windows-native remote desktop (uses Windows user accounts/AD auth); VNC (`5900`) is cross-platform (often Linux) and frequently uses a single shared password (or no password) rather than OS user accounts.
Extra: VNC also increments by display number (`5900`, `5901`, `5902`), so check high `590x` ports if `5900` is closed.
---
<!-- anki-mod: 1796871545 -->
<!-- anki-hash: b007eab36c -->
<!-- anki-id: 1796871545609 -->
Q: [T3 Service → Port] What default port(s) and transport protocol(s) does Kerberos use?
A: TCP/UDP `88`.
Extra: Seeing `88` is your fastest single-port indicator of a Windows Active Directory Domain Controller.
---
<!-- anki-mod: 1796871545 -->
<!-- anki-hash: dbaab70c43 -->
<!-- anki-id: 1796871545738 -->
Q: [T3 Service → Port] What default port(s) and transport protocol does Direct SMB use (and what is its legacy NetBIOS partner)?
A: TCP `445` (Direct SMB); legacy NetBIOS Session Service is TCP `139`.
Extra: Always check `445` for null sessions, readable shares, and SMB signing.
---
<!-- anki-mod: 1796871545 -->
<!-- anki-hash: 50b23d1d52 -->
<!-- anki-id: 1796871545859 -->
Q: [T3 Service → Port] What default ports do LDAP and LDAPS use?
A: `389` (LDAP, TCP/UDP) and `636` (LDAPS, TCP).
Extra: In Active Directory, Global Catalog LDAP also listens on `3268` (plaintext) and `3269` (TLS).
---
<!-- anki-mod: 1796871545 -->
<!-- anki-hash: 4c5a7ebfd9 -->
<!-- anki-id: 1796871545989 -->
Q: [T3 Service → Port] What default TCP ports does WinRM use for HTTP and HTTPS?
A: `5985` (HTTP) and `5986` (HTTPS).
Extra: Mnemonic: "5985 = 5 is HTTP, 6 is HTTPS (S for Six)."
---
<!-- anki-mod: 1796871546 -->
<!-- anki-hash: 704a693858 -->
<!-- anki-id: 1796871546113 -->
Q: [T3 Service → Port] What default TCP port does Redis use?
A: TCP `6379`.
Extra: Mnemonic: `M-E-R-Z` on a phone keypad = `6379`.
---
<!-- anki-mod: 1796871546 -->
<!-- anki-hash: 068db3a732 -->
<!-- anki-id: 1796871546245 -->
Q: [T3 Service → Port] What default TCP port does PostgreSQL use?
A: TCP `5432`.
Extra: Mnemonic: countdown `5-4-3-2`.
---
<!-- anki-mod: 1796871546 -->
<!-- anki-hash: 3dac46e158 -->
<!-- anki-id: 1796871546359 -->
Q: [T3 Service → Port] What default port does NFS use, and what helper service port usually accompanies it?
A: TCP/UDP `2049` (NFS), typically accompanied by TCP/UDP `111` (RPCbind).
Extra: First command: `showmount -e <target>`.
---
<!-- anki-mod: 1796871546 -->
<!-- anki-hash: e285fa33a2 -->
<!-- anki-id: 1796871546486 -->
Q: [T3 Service → Port] What default port and transport protocol does SNMP polling use?
A: UDP `161` (with Traps on UDP `162`).
Extra: Remember to include `-sU` in `nmap` so you don't miss it!
