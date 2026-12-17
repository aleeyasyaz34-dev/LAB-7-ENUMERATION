# LAB-7-ENUMERATION

**Technical Report**

| | |
|---|---|
| Name | ALEEYA SYAZREENA BINTI MOHD RIJAL |
| Matric No. | 52215125351 |
| Course | IKB21403 Vulnerability Analysis |
| Lab | Chapter 5: Enumeration |

---

## Table of Contents

1. [Lab Environment](#1-lab-environment)
2. [Summary of Challenges](#2-summary-of-challenges)
3. [Section A: Basic Enumeration](#3-section-a-basic-enumeration) (Challenges 1, 2, 3, 5, 7, 9, 10)
4. [Section B: Intermediate Enumeration](#4-section-b-intermediate-enumeration) (Challenges 11, 12, 13, 15, 16, 17, 19)
5. [Section C: Advanced Enumeration](#5-section-c-advanced-enumeration) (Challenges 22, 23, 27, 29)
6. [Troubleshooting Notes](#6-troubleshooting-notes)
7. [Overall Findings and Recommendations](#7-overall-findings-and-recommendations)
8. [Conclusion](#8-conclusion)

---

## 1. Lab Environment

| Role | Machine | IP address | Network |
|---|---|---|---|
| Attacker | Kali Linux (VirtualBox) | 192.168.56.103 (eth0, Host-Only); 10.0.3.15 (eth1, NAT) | Host-Only + NAT |
| Victim | Metasploitable 2 (VirtualBox) | 192.168.56.102 | Host-Only |

- Kali has two adapters. Host-Only reaches Metasploitable2, and NAT provides internet access for the public DNS challenge.
- Metasploitable2 MAC: `08:00:27:05:4C:CF` (Oracle VirtualBox virtual NIC).
- Tools: Nmap 7.993, dig, nslookup, nmblookup, netcat, ftp, enum4linux, showmount, rpcinfo, dnsrecon, ping.

<img width="904" height="378" alt="image" src="https://github.com/user-attachments/assets/72738299-be7d-434f-a063-b6276ccd2d3d" />
<img width="525" height="190" alt="image" src="https://github.com/user-attachments/assets/bc1afea3-2b34-43c3-8cab-1464152107b4" />




---

## 2. Summary of Challenges

| # | Challenge | Result |
|---|---|---|
| 1 | NetBIOS Enumeration | Hostname METASPLOITABLE, workgroup WORKGROUP, SMB file server service |
| 2 | Fast Nmap Scan | 18 open TCP ports in top 100 |
| 3 | DNS Records | A, AAAA, MX (null MX), NS for example.com (Cloudflare) |
| 5 | TTL OS Fingerprinting | TTL 64, so Linux/Unix |
| 7 | SMTP VRFY / EXPN | `root` and `msfadmin` confirmed; EXPN disabled |
| 9 | FTP Banner | vsFTPd 2.3.4 (port 21), ProFTPD 1.3.1 (port 2121) |
| 10 | Anonymous FTP Login | Allowed on vsFTPd, refused on ProFTPD |
| 11 | SMB NSE Enumeration | Samba 3.0.20-Debian; `tmp` and `IPC$` anonymous READ/WRITE |
| 12 | Enum4linux | Shares, password policy, users via RID cycling |
| 13 | NFS Exports | `/ *` (entire filesystem exported to everyone) |
| 15 | DNS Zone Transfer | BIND 9.4.2 disclosed; AXFR refused |
| 16 | Version Detection | 23 open ports with versions |
| 17 | OS Detection | No exact OS match; Linux-like fingerprint |
| 19 | RPC Info | portmapper, status, nfs, nlockmgr, mountd |
| 22 | Correlation Table | Users merged from SMB, SMTP and login banner |
| 23 | DNS Cache Snooping | Cached vs not cached demonstrated |
| 27 | IPv6 Discovery | Link-local address, 4 ports open over IPv6 |
| 29 | SMTP Enumeration via Nmap | Not an open relay; scripts found no users |


---

## 3. Section A: Basic Enumeration

### Challenge 1: NetBIOS Enumeration

**Objective:** Retrieve the NetBIOS name table of the target.

`nbtstat` is Windows-only, so the Nmap `nbstat` script was used on Kali.

```bash
sudo nmap -n -sU -p137 --script nbstat 192.168.56.102
```

**Output (key lines):**

```
137/udp open  netbios-ns
| nbstat: NetBIOS name: METASPLOITABLE
| Names:
|   METASPLOITABLE<00>   Flags: <unique><active>
|   METASPLOITABLE<03>   Flags: <unique><active>
|   METASPLOITABLE<20>   Flags: <unique><active>
|   \x01\x02__MSBROWSE__\x02<01>  Flags: <group><active>
|   WORKGROUP<00>        Flags: <group><active>
|   WORKGROUP<1d>        Flags: <unique><active>
|_  WORKGROUP<1e>        Flags: <group><active>
```

**Interpretation:**

| Name | Type | Meaning |
|---|---|---|
| METASPLOITABLE<00> | UNIQUE | Hostname |
| METASPLOITABLE<03> | UNIQUE | Messenger service |
| METASPLOITABLE<20> | UNIQUE | File server service (SMB enabled) |
| WORKGROUP<00> | GROUP | Workgroup name |
| WORKGROUP<1d> | UNIQUE | Local master browser |
| WORKGROUP<1e> | GROUP | Browser election service |
| \_\_MSBROWSE\_\_<01> | GROUP | Master browser announcements |

**Findings:** The hostname, workgroup and file-sharing service were obtained with no authentication. The MAC address matches the `ifconfig` output of the victim.

<img width="664" height="435" alt="image" src="https://github.com/user-attachments/assets/595de1a7-eaab-4cd5-aed5-e471d85ab645" />

---

### Challenge 2: Fast Nmap Scan

```bash
sudo nmap -n -F 192.168.56.102
```

**Output:** 18 open ports, 82 closed (`-F` scans the top 100 ports, finished in 0.34 s).

| Port | Service | Port | Service |
|---|---|---|---|
| 21 | ftp | 3306 | mysql |
| 22 | ssh | 5432 | postgresql |
| 23 | telnet | 5900 | vnc |
| 25 | smtp | 6000 | X11 |
| 53 | domain | 2049 | nfs |
| 80 | http | 2121 | ccproxy-ftp |
| 111 | rpcbind | 513 | login |
| 139 | netbios-ssn | 514 | shell |
| 445 | microsoft-ds | 8009 | ajp13 |

**Findings:**
- Many legacy, unencrypted services are exposed (telnet, FTP, rlogin, rsh).
- Databases (MySQL, PostgreSQL) are reachable from the network.
- `Not shown: 82 closed tcp ports (reset)` means no firewall is filtering the ports.
- `-F` is fast but shallow. The full scan in Challenge 16 found 23 open ports, including 1099, 1524, 6667 and 8180, which this scan missed.

<img width="652" height="459" alt="image" src="https://github.com/user-attachments/assets/26eb8ffd-b058-41ca-933b-4a9f97bc9ca0" />


---

### Challenge 3: DNS Records

**Target:** `example.com` (public domain). Kali needed the NAT adapter for internet access.

```bash
nslookup example.com
dig A example.com
dig AAAA example.com
dig MX example.com
dig NS example.com
dig ANY example.com
```

| Record | Values |
|---|---|
| A | 172.66.147.243, 104.20.23.154 |
| AAAA | 2606:4700:10::6814:179a, 2606:4700:10::ac42:93f3 |
| MX | `0 .` (null MX) |
| NS | hera.ns.cloudflare.com, elliott.ns.cloudflare.com |

**Findings:**
- The domain is hosted behind Cloudflare. The addresses are Cloudflare ranges, not the origin server.
- Two A, AAAA and NS records give redundancy (primary and secondary DNS).
- MX `0 .` is a **null MX** (RFC 7505), meaning the domain accepts no email.
- TTL values counted down between queries (A: 250, then 171), which shows the resolver (172.20.10.1) answered from cache. `nslookup` reported "Non-authoritative answer".
- `dig ANY` timed out. Many resolvers drop or refuse ANY queries (RFC 8482), so the separate queries were used instead.

<img width="687" height="453" alt="image" src="https://github.com/user-attachments/assets/4f1d3d87-0d17-43f9-b5b0-5c87f44ea81f" />
<img width="671" height="527" alt="Screenshot 2026-12-17 004202" src="https://github.com/user-attachments/assets/c4f4cbb1-dfed-4441-829c-42119137a576" />
<img width="637" height="365" alt="Screenshot 2026-12-17 004333" src="https://github.com/user-attachments/assets/f0908f7d-71f3-4807-8503-10503951eb8e" />
<img width="750" height="597" alt="Screenshot 2026-12-17 004358" src="https://github.com/user-attachments/assets/faacdc17-b608-4415-9460-d9a4ab21ab88" />
<img width="647" height="486" alt="Screenshot 2026-12-17 004424" src="https://github.com/user-attachments/assets/3d67f5cc-dbc8-413e-9b42-adc0ca7eb7d6" />
<img width="601" height="375" alt="Screenshot 2026-12-17 004510" src="https://github.com/user-attachments/assets/819d75c4-2621-469a-af0e-f00a5cd6146a" />
<img width="671" height="379" alt="Screenshot 2026-12-17 004534" src="https://github.com/user-attachments/assets/e931ed99-64dc-4dbc-952b-49f5050c9d2a" />
<img width="617" height="350" alt="Screenshot 2026-12-17 004547" src="https://github.com/user-attachments/assets/7f209a13-c146-4942-bffc-e616f3413bd1" />
<img width="755" height="366" alt="Screenshot 2026-12-17 004601" src="https://github.com/user-attachments/assets/bddcf525-a7e4-4000-ad59-cac78c4ae032" />




---

### Challenge 5: TTL OS Fingerprinting

```bash
ping -c 4 192.168.56.102
sudo nmap -n -sn -PE --reason 192.168.56.102
```

**Output:** 4 of 4 replies with `ttl=64`, 0% loss, average 2.012 ms. Nmap reported `Host is up, received arp-response`.

| TTL | OS guess (lab table) |
|---|---|
| 64 | Linux / Unix |
| 128 | Windows |
| 255 | Cisco / BSD |

**Findings:**
- TTL 64 indicates **Linux/Unix**, which matches the real OS.
- There are no router hops between Kali and the victim, so the TTL arrived unchanged.
- Nmap used ARP because the target is on the local network.
- **Limitation:** TTL is a guess. Administrators can change it, and it only separates OS families. A ping to 8.8.8.8 returned `ttl=255` because the VirtualBox NAT engine answered, which shows how intermediate devices can mislead this method.

<img width="559" height="338" alt="image" src="https://github.com/user-attachments/assets/d4bfb5b1-281c-4258-9348-5446b625e547" />


---

### Challenge 7: SMTP VRFY / EXPN

```bash
nc -nv 192.168.56.102 25
```

| Command | Response |
|---|---|
| Banner | `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)` |
| `HELO test.com` | `250 metasploitable.localdomain` |
| `VRFY root` | `252 2.0.0 root` |
| `VRFY msfadmin` | `252 2.0.0 msfadmin` |
| `VRFY nonexistentuser` | `550 5.1.1 ... User unknown in local recipient table` |
| `EXPN root` | `502 5.5.2 Error: command not recognized` |

**Findings:**
- **Valid users confirmed: `root` and `msfadmin`.** The `252` versus `550` difference lets an attacker tell real accounts from invalid ones.
- EXPN is disabled, so mailing lists cannot be expanded.
- The banner reveals the software (Postfix), OS family (Ubuntu) and hostname before authentication.
- **Risk:** the username list can feed password attacks on SSH, FTP, telnet and SMB.
- **Mitigation:** set `disable_vrfy_command = yes` in Postfix `main.cf`, hide the banner version, and restrict port 25.

<img width="781" height="301" alt="image" src="https://github.com/user-attachments/assets/a26b5bb9-7e0a-4c85-84e9-fd01b71ee794" />


---

### Challenge 9: FTP Banner

```bash
nc -nv 192.168.56.102 21
nc -nv 192.168.56.102 2121
```

| Port | Banner | Version |
|---|---|---|
| 21 | `220 (vsFTPd 2.3.4)` | **vsFTPd 2.3.4** |
| 2121 | `220 ProFTPD 1.3.1 Server (Debian) [::ffff:192.168.56.102]` | **ProFTPD 1.3.1** |

**Findings:**
- Two FTP servers run on the same host.
- vsFTPd 2.3.4 is a known backdoored release (CVE-2011-2523). It was only identified, not exploited.
- ProFTPD 1.3.1 is also outdated.
- Both banners disclose exact versions with no login. The ProFTPD banner also leaks the OS family (Debian).
- **Mitigation:** upgrade, customise banners, and use SFTP.

<img width="492" height="259" alt="image" src="https://github.com/user-attachments/assets/71633376-ec48-4420-8724-e8e4a2413d13" />


---

### Challenge 10: Anonymous FTP Login

```bash
ftp 192.168.56.102
ftp 192.168.56.102 2121
```

| Port | Software | Anonymous login | Response |
|---|---|---|---|
| 21 | vsFTPd 2.3.4 | **Allowed** | `230 Login successful` |
| 2121 | ProFTPD 1.3.1 | **Refused** | `530 Login incorrect` |

**Findings:**
- Anonymous login works on vsFTPd. The directory listing at `/` was empty, and `cd ..` stayed at `/` because anonymous users are confined to a chroot.
- The access itself is the finding, since it is an unauthenticated entry point.
- ProFTPD rejected anonymous login, so the two FTP services have different security policies.
- **Risk:** anyone can read, and possibly write, files without credentials, and FTP sends data in clear text.
- **Mitigation:** set `anonymous_enable=NO`, upgrade, and use SFTP.

<img width="588" height="433" alt="image" src="https://github.com/user-attachments/assets/14b51d50-7feb-496b-9e14-aa570811842e" />
<img width="638" height="350" alt="image" src="https://github.com/user-attachments/assets/0fa1f5ef-cc9d-4b66-b496-b415bfa94743" />


---

## 4. Section B: Intermediate Enumeration

### Challenge 11: SMB NSE Enumeration

```bash
sudo nmap -n -p445 --script smb-os-discovery 192.168.56.102
sudo nmap -n -p445 --script smb-enum-users 192.168.56.102
sudo nmap -n -p445 --script smb-enum-shares 192.168.56.102
```

**smb-os-discovery:**

| Field | Value |
|---|---|
| OS | Unix (Samba 3.0.20-Debian) |
| Computer name | metasploitable |
| Domain name | localdomain |
| FQDN | metasploitable.localdomain |

**smb-enum-shares (null session, account `<blank>`):**

| Share | Type | Anonymous access |
|---|---|---|
| ADMIN$ | IPC | none |
| IPC$ | IPC | **READ/WRITE** |
| opt | Disk | none |
| print$ | Disk (printer drivers) | none |
| tmp | Disk ("oh noes!") | **READ/WRITE** |

**Findings:**
- OS and Samba version were disclosed without credentials. Samba 3.0.20 is vulnerable to the "username map script" flaw (CVE-2007-2447). It was identified, not exploited.
- A null session was accepted, and `tmp` and `IPC$` allow anonymous read/write.
- The `C:\tmp` paths are an Nmap display quirk. The real host is Linux.
- `smb-enum-users` returned no output. This is a tool limitation with this old Samba, and the user list was obtained with `enum4linux` (Challenge 12).
- **Mitigation:** upgrade Samba, disable null sessions, remove anonymous write access, and block ports 139/445.

<img width="762" height="599" alt="image" src="https://github.com/user-attachments/assets/b8479e17-3b7f-4aa2-a960-3f417725244f" />
<img width="727" height="549" alt="image" src="https://github.com/user-attachments/assets/2f55d12b-5880-448f-bc98-7bf8555343bc" />
<img width="659" height="550" alt="image" src="https://github.com/user-attachments/assets/da03d48f-e0b3-4d8b-a5d6-1939600f1747" />
<img width="600" height="599" alt="image" src="https://github.com/user-attachments/assets/e9bb1b82-1308-4d6d-b104-356ddcfd904b" />


---

### Challenge 12: Enum4linux

```bash
enum4linux -a 192.168.56.102
```

**Shares (null session):** `print$` (denied), `tmp` (**mapping OK, listing OK**), `opt` (denied), `IPC$`, `ADMIN$` (denied). Workgroup: WORKGROUP, master browser METASPLOITABLE.

**Password policy (domain METASPLOITABLE):**

| Setting | Value |
|---|---|
| Minimum password length | 5 |
| Password history | None |
| Maximum password age | Not set |
| Password complexity | Disabled |
| Account lockout threshold | **None** |

**Users found by RID cycling** (SID `S-1-5-21-1042354039-2475377354-766472396`):

| RID | Name | Type |
|---|---|---|
| 500 | Administrator | Local user |
| 501 | nobody | Local user |
| 512 / 513 / 514 | Domain Admins / Domain Users / Domain Guests | Domain groups |
| 1000 | root | Local user |
| 1002, 1004, 1006, 1008, 1010, 1012, 1014, 1016, 1018, 1020, 1026 | daemon, bin, sys, sync, games, man, lp, mail, news, uucp, proxy | Local users |
| 1001-1049 (odd and others) | root, daemon, bin, adm, tty, disk, mail, kmem, dialout, fax, voice, cdrom, etc. | Domain groups |

**Findings:**
- A null session works, so shares, the password policy and the user list were obtained without credentials.
- The password policy is weak: 5-character minimum, no complexity and **no lockout**, so brute force against the users above is unrestricted.
- RID cycling returned the user list even though `smb-enum-users` returned nothing in Challenge 11. It guesses sequential RIDs and asks the server to translate each into a name.
- The accounts are Linux system accounts. `Administrator` and `Domain Admins` are Samba defaults.
- The `Groups on` section was empty because the group-listing call was blocked, but group names still appeared through RID cycling.
- **Mitigation:** disable null sessions (`restrict anonymous = 2`), enforce a strong password policy with lockout, and block ports 139/445.

<img width="878" height="623" alt="image" src="https://github.com/user-attachments/assets/2efd57d5-0ffb-40a5-ad30-74e3e4ca863d" />
<img width="769" height="592" alt="image" src="https://github.com/user-attachments/assets/ad57ae86-335a-4a73-b4df-3ce447f86f68" />
<img width="847" height="569" alt="image" src="https://github.com/user-attachments/assets/6973924c-e1d8-4aa8-a584-0e7250427d38" />
<img width="895" height="614" alt="image" src="https://github.com/user-attachments/assets/f349d13c-49c1-4e35-925e-ced50f42b487" />





---

### Challenge 13: NFS Exports

```bash
showmount -e 192.168.56.102
sudo nmap -n -p111,2049 --script nfs-showmount,nfs-ls 192.168.56.102
```

**Output:**

```
Export list for 192.168.56.102:
/ *
```

`nfs-ls` listed the root volume (`bin`, `home`, `initrd`, `initrd.img`, `lib`, `lost+found`, `media`, `mnt`, `sbin`, `usr`) with access **Read, Lookup, Modify, Extend, Delete**, owned by UID 0 / GID 0.

**Findings:**
- The **entire root filesystem is exported to any host** (`*`).
- Effective access includes Modify and Delete, so a remote user can change and remove files, not just read them.
- Exporting `/` exposes `/etc` (including password files) and `/home` (user files, SSH keys).
- `nfs-ls` shows only the first batch of entries, so missing directories such as `etc` and `var` are not absent.
- **Mitigation:** export only required directories, restrict by IP range, use `ro` and `root_squash`, and block ports 111 and 2049.

<img width="677" height="500" alt="image" src="https://github.com/user-attachments/assets/bbc6f334-7cd9-4e5f-ada8-5ee3f07ec2ae" />


---

### Challenge 15: DNS Zone Transfer

```bash
dig @192.168.56.102 version.bind chaos txt
dig axfr localdomain @192.168.56.102
dig axfr metasploitable.localdomain @192.168.56.102
dnsrecon -d localdomain -n 192.168.56.102 -t axfr
```

| Test | Result |
|---|---|
| `version.bind` CHAOS query | **BIND 9.4.2** (flags `qr aa rd`) |
| `axfr localdomain` | `Transfer failed.` |
| `axfr metasploitable.localdomain` | `Transfer failed.` |
| `dnsrecon -t axfr` | `ERROR axfr: No records were returned.` |

**Findings:**
- The exact BIND version was disclosed to an anonymous query. BIND 9.4.2 is very old and has known vulnerabilities.
- Zone transfers were refused, which is the secure result. A successful AXFR would expose every hostname in the zone.
- The zone names were guesses, since the VM has no documented domain. A failed transfer for these names does not prove every zone is protected.
- **Mitigation:** `allow-transfer { trusted-ip; };`, `version "none";`, and upgrade BIND.
- Note: the `recursion requested but not available` warning appeared only for the CHAOS query. See Challenge 23 for what normal queries show.

<img width="634" height="474" alt="image" src="https://github.com/user-attachments/assets/4ff6b5e6-5d8e-44a5-b1a4-309dab5e7256" />
<img width="662" height="290" alt="image" src="https://github.com/user-attachments/assets/ec11f87e-d525-4d73-ac3f-ddeaa85954a6" />


---

### Challenge 16: Version Detection

```bash
sudo nmap -n -sV 192.168.56.102 -oN nmap_sV.txt
```

23 open ports, 977 closed. Scan time 12.09 s.

| Port | Service | Version |
|---|---|---|
| 21 | **FTP** | vsftpd 2.3.4 |
| 22 | **SSH** | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| 23 | telnet | Linux telnetd |
| 25 | SMTP | Postfix smtpd |
| 53 | DNS | ISC BIND 9.4.2 |
| 80 | **HTTP** | Apache httpd 2.2.8 ((Ubuntu) DAV/2) |
| 111 | rpcbind | 2 (RPC #100000) |
| 139, 445 | SMB | Samba smbd 3.X - 4.X (workgroup: WORKGROUP) |
| 512 | exec | netkit-rsh rexecd |
| 513 | login | OpenBSD or Solaris rlogind |
| 514 | shell | Netkit rshd |
| 1099 | java-rmi | GNU Classpath grmiregistry |
| 1524 | bindshell | Metasploitable root shell |
| 2049 | nfs | 2-4 (RPC #100003) |
| 2121 | **FTP** | ProFTPD 1.3.1 |
| 3306 | **MySQL** | MySQL 5.0.51a-3ubuntu5 |
| 5432 | **SQL** | PostgreSQL DB 8.3.0 - 8.3.7 |
| 5900 | VNC | protocol 3.3 |
| 6000 | X11 | access denied |
| 6667 | IRC | UnrealIRCd |
| 8009 | ajp13 | Apache Jserv (Protocol v1.3) |
| 8180 | http | Apache Tomcat/Coyote JSP engine 1.1 |

Service Info: hosts `metasploitable.localdomain`, `irc.Metasploitable.LAN`; OSs: Unix, Linux; CPE `cpe:/o:linux:linux_kernel`.

**Findings:**
- Every service discloses its exact version without authentication, so each can be matched against CVE databases.
- OpenSSH 4.7, Apache 2.2.8, MySQL 5.0.51a and PostgreSQL 8.3 are very old releases.
- Port 1524 is labelled "Metasploitable root shell", a backdoor that gives a root shell to anyone who connects.
- UnrealIRCd on port 6667 is a known-vulnerable candidate (CVE-2010-2075), but the version was not confirmed by this scan.
- Samba is shown only as "3.X - 4.X" here. The exact version (3.0.20) came from `smb-os-discovery` in Challenge 11, so different tools give different precision.

<img width="681" height="570" alt="image" src="https://github.com/user-attachments/assets/57f140e7-f290-4709-b72b-aee4ae0f3908" />
<img width="671" height="591" alt="image" src="https://github.com/user-attachments/assets/27993b76-d5b5-4a97-894c-a5cd1e9b398f" />


---

### Challenge 17: OS Detection

```bash
sudo nmap -n -O 192.168.56.102
```

| Field | Result |
|---|---|
| OS guess | **No exact OS matches for host** |
| Network distance | 1 hop |
| MAC | 08:00:27:05:4C:CF (Oracle VirtualBox virtual NIC) |
| Scan time | 12.25 s |

Key values in the raw fingerprint: `T=40` (TTL 64), `W1=16A0` (window size 5792), `OT=21`, `DS=1`.

**Findings:**
- Nmap printed no OS guess or accuracy percentage. The fingerprint did not match its database closely enough, which can happen with virtualization or an old kernel.
- The raw values (TTL 64, window 5792) are consistent with Linux 2.6. Other evidence confirms Linux: `-sV` reported "OSs: Unix, Linux" with a Linux kernel CPE, and TTL was 64 in Challenge 5.
- Compared with TTL fingerprinting, `-O` sends many probes and compares TCP, UDP and ICMP behaviour against a database, so it is more detailed when it matches.
- **Limitation:** OS detection is a probabilistic guess and should be confirmed with other methods.

> `TODO (optional):` add the output of `sudo nmap -n -O --osscan-guess 192.168.56.102` here to show the best-guess percentages.

<img width="607" height="137" alt="image" src="https://github.com/user-attachments/assets/c7cf01ab-122c-4229-a017-a91081899648" />
<img width="674" height="564" alt="image" src="https://github.com/user-attachments/assets/492accc8-d139-4627-aa50-44c81f2d94c7" />
<img width="654" height="260" alt="image" src="https://github.com/user-attachments/assets/f401892a-b657-472d-81da-52399ffdecfc" />

<img width="834" height="591" alt="image" src="https://github.com/user-attachments/assets/d2fe11a6-4519-4735-ae03-8529049c813c" />
<img width="617" height="395" alt="image" src="https://github.com/user-attachments/assets/2f4cefaf-54b7-4493-9b91-572fe693317e" />


---

### Challenge 19: RPC Info

```bash
rpcinfo -p 192.168.56.102
```

| Program | RPC # | Versions | Protocols | Port(s) |
|---|---|---|---|---|
| portmapper | 100000 | 2 | TCP, UDP | 111 |
| status | 100024 | 1 | UDP 37369, TCP 36245 | dynamic |
| nfs | 100003 | 2, 3, 4 | TCP, UDP | 2049 |
| nlockmgr | 100021 | 1, 3, 4 | UDP 37602, TCP 36898 | dynamic |
| mountd | 100005 | 1, 2, 3 | UDP 49329, TCP 44816 | dynamic |

**Findings:**
- The portmapper answered an anonymous query and listed every RPC service with its port.
- portmapper, mountd, nfs and status (the services named in the lab) are all present, plus nlockmgr.
- `status`, `nlockmgr` and `mountd` use dynamic ports that can only be found by asking the portmapper.
- `mountd` is the service `showmount -e` queried in Challenge 13, so this confirms the NFS export is live.
- NFS versions 2, 3 and 4 are all enabled, and version 2 is the weakest.
- **Mitigation:** block port 111 and the NFS/RPC ports from untrusted networks, and disable `rpcbind` and `nfs` if not needed.

<img width="496" height="341" alt="image" src="https://github.com/user-attachments/assets/0d855a8a-99b3-4d3c-931e-8553472bba26" />


---

## 5. Section C: Advanced Enumeration

### Challenge 22: Correlation Table

Results from several sources merged:

| Source | Username | Group | Notes |
|---|---|---|---|
| SMB (enum4linux RID cycling) | root | Local user (RID 1000) | Also a domain group at RID 1001 |
| SMB (enum4linux) | daemon, bin, sys, sync, games, man, lp, mail, news, uucp, proxy | Local users | Linux system accounts |
| SMB (enum4linux) | Administrator | Local user (RID 500) | Samba default, not a real Linux account |
| SMB (enum4linux) | nobody | Local user (RID 501) | Unprivileged account |
| SMTP (VRFY) | root | - | `252 2.0.0` confirms it exists |
| SMTP (VRFY) | msfadmin | - | `252 2.0.0` confirms it exists |
| Login prompt (`ifconfig` screenshot) | msfadmin | - | Prompt `msfadmin@metasploitable` |
| FTP (port 21) | anonymous | - | `230 Login successful`, empty directory |

**Correlation notes:**
- `root` appears in two sources (SMB and SMTP), so it is a confirmed account.
- `msfadmin` is confirmed by SMTP and the VM login prompt but did not appear in the RID range scanned, which shows why sources should be combined.
- The weak password policy (minimum length 5, no lockout) makes these users realistic brute-force targets against SSH, telnet and FTP.

---

### Challenge 23: DNS Cache Snooping

```bash
dig @192.168.56.102 example.com +norecurse
dig @172.20.10.1 example.com +norecurse
dig @172.20.10.1 thisdomain-never-visited-12345.com +norecurse
dig @172.20.10.1 example.com +norecurse +noall +answer   # repeated after sleep 10
```

| Test | Server | Result | Meaning |
|---|---|---|---|
| 1. example.com | Metasploitable2 | `NOERROR`, 0 answers, 13 root-server NS records (referral) | **Not cached** |
| 2. example.com | 172.20.10.1 | 2 A records, TTL 375 | **Cached** |
| 3. never-visited domain | 172.20.10.1 | `NXDOMAIN` with `.com` SOA | See note |
| 4. example.com, 10 s apart | 172.20.10.1 | TTL 347, then 337 | **Confirms answer is from cache** |

**How cache snooping works:** `+norecurse` tells the server to answer only from its cache. A returned IP means someone using that server resolved the domain recently. No answer, or a referral, means it is not cached. An attacker can test a list of sensitive domains (banks, VPN portals, update servers) to learn what a network's users have been visiting, without seeing their traffic.

**Findings:**
- Metasploitable2 answered with a root-hints referral, meaning example.com was not in its cache.
- The hotspot resolver had example.com cached because it was queried in Challenge 3. The TTL dropping by exactly 10 after a 10-second wait confirms the answer came from cache.
- In test 3 the resolver returned `NXDOMAIN` with a `.com` SOA from `a.gtld-servers.net`. A brand-new name cannot already be cached, so this resolver most likely **ignored `+norecurse`** and resolved it itself, a known behaviour of some resolvers.
- The `ra` flag in test 1 shows BIND 9.4.2 offers recursion for normal queries. This corrects the earlier note in Challenge 15: recursion appears enabled, which is a weakness (open resolver abuse and cache snooping).
- **Limits:** each query can itself populate the cache on some servers, and results depend on TTL timing.
- **Mitigation:** restrict recursion and cache access to trusted clients.

<img width="775" height="491" alt="image" src="https://github.com/user-attachments/assets/8c99f966-d41f-4fb9-aab1-dcdb64f84401" />
<img width="638" height="348" alt="image" src="https://github.com/user-attachments/assets/2da613c3-19e4-4c95-91a0-a97155f2dfd8" />
<img width="787" height="495" alt="image" src="https://github.com/user-attachments/assets/933a2332-500d-4c65-a8f2-05035d3608a8" />




---

### Challenge 27: IPv6 Discovery

```bash
ping -6 -c 3 fe80::a00:27ff:fe05:4ccf%eth0
ping6 -c 3 -I eth0 ff02::1
sudo nmap -6 -n -O -sV fe80::a00:27ff:fe05:4ccf%eth0
sudo nmap -6 -n -F fe80::a00:27ff:fe05:4ccf%eth0
```

| Test | Result |
|---|---|
| Ping to victim | 3/3 replies, `ttl=64` (hop limit), avg 7.574 ms |
| Multicast ping `ff02::1` | Two hosts replied: Kali (`fe80::a009:33bf:c403:3da`) and Metasploitable2 (`fe80::a00:27ff:fe05:4ccf`) |

**Open ports over IPv6** (`-F` scan):

| Port | Service |
|---|---|
| 22 | ssh |
| 53 | domain |
| 2121 | ProFTPD |
| 5432 | postgresql |

**IPv4 vs IPv6:** 18 ports were open over IPv4 in Challenge 2, but only 4 answered over IPv6, so the other services listen on IPv4 only.

**Findings:**
- The address `fe80::a00:27ff:fe05:4ccf` is link-local and derived from the MAC address (EUI-64): `08:00:27:05:4c:cf` becomes `...a00:27ff:fe05:4ccf`. This exposes the MAC and the VirtualBox vendor prefix.
- A multicast ping to `ff02::1` found every IPv6 host on the link without knowing any address.
- Hop limit 64 matches Linux.
- `-sV` labelled all four ports `tcpwrapped` (connection accepted then closed with no banner), so the `-F` scan gave the more useful service names.
- OS detection returned "No OS matches", the same as Challenge 17.
- The `NSOCK ERROR ... Bind ... No such device` lines were a harmless warning about Kali's link-local source address and did not stop the scan.
- **Risk:** firewalls are often configured for IPv4 only, so IPv6 can expose services nobody reviewed.

<img width="717" height="444" alt="image" src="https://github.com/user-attachments/assets/822ad5fe-3aa3-4944-a4e8-21215eed6712" />
<img width="769" height="628" alt="image" src="https://github.com/user-attachments/assets/fba2ba05-4728-47f3-b2f0-5b9354ad25e6" />
<img width="759" height="561" alt="image" src="https://github.com/user-attachments/assets/f1e20468-635f-48c5-a76b-658c075392f3" />


---

### Challenge 29: SMTP Enumeration via Nmap

```bash
sudo nmap -n -p25 --script=smtp-enum-users 192.168.56.102
sudo nmap -n -p25 --script=smtp-open-relay 192.168.56.102
sudo nmap -n -p25 --script=smtp-enum-users --script-args smtp-enum-users.methods={VRFY} 192.168.56.102
```

| Command | Result |
|---|---|
| `smtp-enum-users` (default) | `Method RCPT returned a unhandled status code.` |
| `smtp-open-relay` | `Server doesn't seem to be an open relay, all tests failed` |
| `smtp-enum-users` with VRFY | `Couldn't find any accounts` |

**Findings:**
- The server is **not an open relay**, which is the secure result.
- The default script could not interpret Postfix's reply to RCPT, and the VRFY run found no accounts.
- Manual VRFY in Challenge 7 confirmed `root` and `msfadmin`, so automated tools can miss what a manual check finds. A possible cause is that the script expects `250` replies while Postfix answers `252` (this was not verified).
- **Mitigation:** `disable_vrfy_command = yes`, restrict relaying, and limit port 25 to trusted hosts.


---

### Challenge 26: Full Enumeration Profile

| # | Section | Result | Source |
|---|---|---|---|
| 1 | Open ports | 18 (top 100) and 23 (default 1000) | Challenges 2, 16 |
| 2 | OS fingerprint | Linux/Unix, TTL 64, no exact Nmap match | Challenges 5, 17 |
| 3 | Service versions | See the Challenge 16 table | Challenge 16 |
| 4 | SMB users/shares | Samba 3.0.20, null session, `tmp` read/write, users via RID cycling | Challenges 11, 12 |
| 5 | DNS architecture | BIND 9.4.2, AXFR refused, recursion available | Challenges 15, 23 |
| 6 | LDAP users/groups | Port 389 not seen open in the TCP scan, so LDAP is not exposed | Challenge 16 |
| 7 | NFS exports | `/ *` | Challenge 13 |
| 8 | SNMP info | `TODO: add result of nmap -sU -p161` | |
| 9 | NTP topology | `TODO: add result of nmap -sU -p123` | |
| 10 | RPC services | portmapper, status, nfs, nlockmgr, mountd | Challenge 19 |

> Run `sudo nmap -n -sU -p123,161 192.168.56.102` and fill in rows 8 and 9 (for example "closed" or "open|filtered"). Delete this note and the TODO marks once done.

<img width="763" height="467" alt="image" src="https://github.com/user-attachments/assets/ccc5ba8f-6e16-42fc-8168-07b6df94031f" />
<img width="760" height="246" alt="image" src="https://github.com/user-attachments/assets/6f1ef128-4ccc-4075-97c3-5be1080c9ad2" />

---

## 6. Troubleshooting Notes

| Problem | Cause | Fix |
|---|---|---|
| Nmap crashed with `massdns.cc: Assertion 'new_reqs.empty()' failed` | Bug in Nmap 7.993's DNS resolver | Added `-n` to disable DNS resolution |
| `dig`/`nslookup` failed with "network unreachable" | Kali was on Host-Only only, with no internet route | Added a NAT adapter (Adapter 2) in VirtualBox |
| `dig ANY example.com` timed out | Resolvers drop or refuse ANY queries (RFC 8482) | Used separate A, AAAA, MX and NS queries |
| `smb-enum-users` returned nothing | Script does not work well with this old Samba | Used `enum4linux` RID cycling |
| `ping` to IPv6 address failed | A space was typed inside the address | Retyped it as one string with `%eth0` |


---

## 7. Overall Findings and Recommendations

**Most serious findings**

1. **NFS exports `/` to everyone** with modify and delete access (Challenge 13).
2. **Backdoored and outdated software:** vsFTPd 2.3.4, Samba 3.0.20, a root shell on port 1524, and an old BIND, Apache, OpenSSH, MySQL and PostgreSQL (Challenges 9, 11, 16).
3. **Null sessions and anonymous access:** SMB `tmp` and `IPC$` are anonymously writable, and anonymous FTP is allowed (Challenges 10, 11, 12).
4. **No account lockout and a weak password policy** (Challenge 12).
5. **User enumeration** through SMTP VRFY and SMB RID cycling (Challenges 7, 12).
6. **Information disclosure** through banners, `version.bind`, RPC and NetBIOS (Challenges 1, 7, 9, 15, 19).
7. **Open recursive DNS and IPv6 exposure** not covered by IPv4 assumptions (Challenges 23, 27).

**Recommendations**

- Patch or replace all outdated services, and remove unneeded ones (telnet, rlogin/rsh, the bindshell, VNC, X11).
- Restrict NFS, SMB, RPC and database ports to trusted hosts, and apply equal firewall rules to IPv4 and IPv6.
- Disable anonymous access and null sessions.
- Enforce a strong password policy with account lockout.
- Hide or customise service banners and disable VRFY.
- Restrict DNS recursion and zone transfers to trusted clients.

---

## 8. Conclusion

Eighteen enumeration challenges were completed against Metasploitable 2 from Kali Linux, exceeding the minimum of ten. Enumeration with no credentials exposed the OS, service versions, usernames, shares, NFS exports, RPC services and DNS details. Several results also showed the limits of automated tools (Challenges 11, 17 and 29), which is why combining tools and checking results manually matters.

---

## Repository Structure

```
.
├── README.md          # this report
└── screenshots/       # one screenshot per challenge (names used above)
    ├── 00_kali_ip_a.png
    ├── 00_metasploitable_ifconfig.png
    ├── C01_netbios.png
    ├── C02_fast_scan.png
    └── ...
```
