# Lab 5: Enumeration

<!-- AUTO:WHO -->
| | |
|---|---|
| **Name** | ALYA KZ |
| **Class** | B03 |
| **Course** | IKB21403 Vulnerability Analysis |
| **Lab** | Chapter 5: Enumeration, all 30 challenges |
| **Victim 1** | Metasploitable 2, `192.168.56.102` |
| **Victim 2** | Services box `192.168.56.20`, domain controller `192.168.56.30` |
<!-- /AUTO:WHO -->

> **Authorised lab work only.** Every scanned host is my own machine, on a host-only network. The only outside contact was ordinary DNS and time lookups. Services were enumerated, not exploited.

## Contents

1. [Summary](#summary)
2. [Results scorecard](#results-scorecard)
3. [Risk summary](#risk-summary)
4. [Lab setup](#lab-setup)
5. [Method](#method)
6. [Section A: Basic enumeration](#section-a-basic-enumeration) (Challenges 1-10)
7. [Section B: Intermediate enumeration](#section-b-intermediate-enumeration) (Challenges 11-20)
8. [Section C: Advanced enumeration](#section-c-advanced-enumeration) (Challenges 21-30)
9. [Where the results differed from the handout](#where-the-results-differed-from-the-handout)
10. [Overall limitations](#overall-limitations)
11. [Conclusion](#conclusion)
12. [References](#references)

## Summary

I completed all 30 enumeration challenges against Metasploitable 2 and a second victim machine that I built for the lab, using Kali Linux and Windows as attackers, and confirmed all 13 of the 13 scored categories. The most serious finding was in Challenge 13: Metasploitable shares its entire file system (/) over NFS with every host, and Nmap reported that the share allows files to be modified and deleted. Across the challenges, the account svc_backup appeared in four separate sources (SNMP, LDAP, Finger and Active Directory) and turned out to be a member of Domain Admins, so one stolen password could give an attacker control of the whole domain. Several results also showed why one tool is not enough: Nmap missed users that other tools found, and it guessed the wrong kernel for Victim 2. The first thing I would fix is the NFS export, by sharing only the folders that are needed, to named hosts, with root_squash turned on.

## Results scorecard

<!-- AUTO:SCORECARD -->
**13 of 13 categories confirmed** (full marks need at least 10).

| # | Category | Result | Evidence |
|:-:|---|---|---|
| 1 | OS identified as Linux | ✅ Confirmed | [C17](evidence/raw/C17_os-detection.txt) |
| 2 | Dozens of open ports | ✅ Confirmed (30 TCP ports) | [C26](evidence/raw/C26_full-profile.txt) |
| 3 | SMB null/guest session | ✅ Confirmed | [C12](evidence/raw/C12_enum4linux.txt) |
| 4 | SNMP `public` string | ✅ Confirmed | [C4](evidence/raw/C04_snmpwalk.txt) |
| 5 | DNS zone transfer | ✅ Confirmed | [C15](evidence/raw/C15_zone-transfer.txt) |
| 6 | LDAP anonymous bind | ✅ Confirmed | [C6](evidence/raw/C06_ldap-anonymous.txt) |
| 7 | NFS export open to all | ✅ Confirmed | [C13](evidence/raw/C13_nfs.txt) |
| 8 | SMTP VRFY confirms users | ✅ Confirmed | [C7](evidence/raw/C07_smtp-vrfy.txt) |
| 9 | IKE VPN reveals its crypto | ✅ Confirmed | [C25](evidence/raw/C25_ike.txt) |
| 10 | IPv6 responding | ✅ Confirmed | [C27](evidence/raw/C27_ipv6.txt) |
| 11 | NTP exposes its peers | ✅ Confirmed | [C8](evidence/raw/C08_ntp.txt) |
| 12 | RPC services listed | ✅ Confirmed | [C19](evidence/raw/C19_rpcinfo.txt) |
| 13 | Finger exposes accounts | ✅ Confirmed | [C18](evidence/raw/C18_finger.txt) |
<!-- /AUTO:SCORECARD -->

## Risk summary

Severity is my own rating of impact and ease of access on this lab network. It is not a CVSS score. ATT&CK is the matching MITRE ATT&CK technique.

<!-- AUTO:RISKS -->
| Severity | Finding | Why it matters | Recommended fix | ATT&CK | Evidence |
|---|---|---|---|---|:-:|
| **Critical** | NFS export open to all | Any host can mount the export | Export named hosts only; `root_squash`; never export `/` | T1135 | [C13](#c13) |
| **High** | Dozens of open ports | Each service is another way in | Disable unused services; default-deny host firewall | T1046 | [C26](#c26) |
| **High** | SMB null/guest session | Users and shares are listed with no password | `restrict anonymous = 2`, `map to guest = never`, disable SMB1 | T1087, T1135 | [C12](#c12) |
| **High** | SNMP `public` string | Host, interface and process details are readable | SNMPv3 with authPriv; restrict by source address | T1602.001 | [C4](#c4) |
| **High** | LDAP anonymous bind | The user directory is readable by anyone | Set `olcDisallows: bind_anon` and require authentication | T1087.002 | [C6](#c6) |
| **Medium** | DNS zone transfer | Gives away the full internal host list | `allow-transfer` to secondary servers only, with TSIG | T1590.002 | [C15](#c15) |
| **Medium** | SMTP VRFY confirms users | Valid usernames feed password attacks | `disable_vrfy_command = yes` | T1087 | [C7](#c7) |
| **Medium** | IKE VPN reveals its crypto | Reveals VPN crypto; weak groups are accepted | Group 14 or higher, SHA-256; keep IKEv1 disabled | T1046 | [C25](#c25) |
| **Medium** | IPv6 responding | Often missed by IPv4-only firewall rules | Apply matching IPv6 rules, or disable IPv6 if unused | T1018 | [C27](#c27) |
| **Medium** | RPC services listed | Points straight to NFS and mountd | Block port 111 from untrusted networks | T1046 | [C19](#c19) |
| **Medium** | Finger exposes accounts | Gives usernames, shells and login times | Remove the finger service | T1087.001 | [C18](#c18) |
| **Low** | NTP exposes its peers | Shows time sources and network layout | `restrict default noquery` | T1018 | [C8](#c8) |
| **Info** | OS identified as Linux | Narrows the search for matching exploits | Filter unneeded ports so fingerprinting has less to work with | T1082 | [C17](#c17) |
<!-- /AUTO:RISKS -->

## Lab setup

```mermaid
flowchart LR
  W["Windows 11 laptop<br/>attacker"] --- N(("Host-only network"))
  K["Kali Linux<br/>attacker"] --- N
  N --- V1["Victim 1<br/>Metasploitable 2"]
  N --- V2["Victim 2: services box<br/>SNMP, LDAP, DNS, NTP, Finger, IKE"]
  N --- DC["Victim 2: second address<br/>Samba AD domain corp.lab"]
```

| Machine | Purpose |
|---|---|
| Windows 11 (my laptop, the VirtualBox host) | Attacker: `nbtstat`, `ping` and Zenmap for Challenges 1, 2, 5, 16 and 17 |
| Kali Linux | Attacker: all 30 challenges |
| Victim 1, Metasploitable 2 | SMB, FTP, SMTP, NFS, RPC, web, IPv6 |
| Victim 2, built for this lab | SNMP, LDAP, DNS, NTP, Finger, IKE, Active Directory |

**Why a second victim?** Metasploitable 2 does not run every service the handout covers. I built Victim 2 with [`setup/victim2-setup.sh`](setup/victim2-setup.sh), so its weaknesses and accounts are **deliberate**. They show how each technique works; they are not discoveries about a real system.

**Victim 2 health check**

![Victim 2 health check](evidence/screenshots/setup-1.png)

**Metasploitable 2 network address**

![Metasploitable ifconfig](evidence/screenshots/setup-2.png)

**Kali can reach all three addresses**

![Connectivity test](evidence/screenshots/setup-3.png)

### Problems I met and how I solved them

| Problem | Cause | Solution |
|---|---|---|
| Windows 10 VM would not install | VirtualBox crashed during setup, and a later attempt used 97% of the laptop's memory | Used my laptop's own Windows for `nbtstat` and Zenmap, with the victim still in VirtualBox |
| Kali froze | 94% of the laptop's 12 GB memory was in use | Gave each VM less memory and ran Victim 2 without a desktop |
| `dig ANY` refused | My router blocks it | Queried 8.8.8.8 instead |
| NTP queries timed out | The service did not allow them by default | Allowed queries from the lab network |
| Active Directory login refused | Samba requires encryption by default | Turned the rule off for this lab, and noted it as good practice |
| VPN rejected the first scans | It accepts only IKEv2 | Reconfigured it and scanned with `--ikev2` |

## Method

1. **Run** each challenge with its handout command, plus a second tool where possible.
2. **Control:** repeat with a wrong password, an invented user or a secured server, to show that the result means something.
3. **Record:** raw output is saved with the date and host name, and [`evidence/SHA256SUMS`](evidence/SHA256SUMS) lists file hashes. Red boxes and captions were added to the screenshots afterwards; the raw output is unmarked.
4. **Interpret:** findings are compared across protocols in Challenges 22, 26 and 30.

To repeat the lab: edit `lab.env`, run `setup/victim2-setup.sh` and `setup/kali-setup.sh`, then `tools/enumerate.sh all` and `tools/report.py build`.

## Section A: Basic enumeration

<a id="c1"></a>

### Challenge 1: NetBIOS Enumeration

**Objective:** List the NetBIOS names a host registers, to learn its hostname, workgroup and roles.<br>
**Target:** Victim 1

```text
nbtstat -A 192.168.56.102       # Windows
nmblookup -A 192.168.56.102     # Kali
nbtscan -v 192.168.56.102       # Kali
```

**Findings**

- Host name: `METASPLOITABLE`. Workgroup: `WORKGROUP`.
- `<00>`, `<03>` and `<20>` are all registered for the host, so the workstation, messenger and file server services are active.
- `__MSBROWSE__ <01>` and `WORKGROUP <1d>` show that it is also the master browser for the workgroup.
- `nmblookup` and `nbtscan` returned the same names.
- `nbtstat` on Windows returned the same 7 names as `nmblookup` on Kali.

**Evidence**

<!-- AUTO:C01 -->
![Challenge 1: C01-1](evidence/screenshots/C01-1.png)

![Challenge 1: C01-2](evidence/screenshots/C01-2.png)

![Challenge 1: C01-3](evidence/screenshots/C01-3.png)

<details><summary>Raw output: <code>C01_netbios.txt</code></summary>

~~~text
=== Challenge 1: netbios ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:43:59 +0800

# nbtstat is run from Windows (tools/windows.cmd). This is the Linux cross-check.

$ nmblookup -A 192.168.56.102
Looking up status of 192.168.56.102
	METASPLOITABLE  <00> -         B <ACTIVE> 
	METASPLOITABLE  <03> -         B <ACTIVE> 
	METASPLOITABLE  <20> -         B <ACTIVE> 
	..__MSBROWSE__. <01> - <GROUP> B <ACTIVE> 
	WORKGROUP       <00> - <GROUP> B <ACTIVE> 
	WORKGROUP       <1d> -         B <ACTIVE> 
	WORKGROUP       <1e> - <GROUP> B <ACTIVE> 

	MAC Address = 00-00-00-00-00-00


$ nbtscan -v 192.168.56.102
Doing NBT name scan for addresses from 192.168.56.102


NetBIOS Name Table for Host 192.168.56.102:

Incomplete packet, 335 bytes long.
Name             Service          Type             
----------------------------------------
METASPLOITABLE   <00>             UNIQUE
METASPLOITABLE   <03>             UNIQUE
METASPLOITABLE   <20>             UNIQUE
METASPLOITABLE   <00>             UNIQUE
METASPLOITABLE   <03>             UNIQUE
METASPLOITABLE   <20>             UNIQUE
__MSBROWSE__  <01>              GROUP
WORKGROUP        <00>              GROUP
WORKGROUP        <1d>             UNIQUE
WORKGROUP        <1e>              GROUP
WORKGROUP        <00>              GROUP
WORKGROUP        <1d>             UNIQUE
~~~

4 more lines in the [full file](evidence/raw/C01_netbios.txt).

</details>
<!-- /AUTO:C01 -->

**Interpretation**

The suffix gives the role: `<00>` UNIQUE is the workstation name, `<00>` GROUP the workgroup, `<03>` the messenger service and `<20>` the file server service.

The <20> suffix proves that file sharing is on, because it is the code for the File Server service, and Metasploitable registered it as METASPLOITABLE <20> UNIQUE. This is why I enumerated SMB next, in Challenges 11 and 12, where the server listed 35 users and its shares without asking for a password. The same seven names appeared from nbtstat on Windows and nmblookup on Kali, so the result does not depend on one tool.

**Limitations:** Only works where NetBIOS over TCP/IP (UDP 137) is enabled and reachable. Modern Windows networks often use DNS and port 445 instead. The names are self-reported and can be changed.

**Recommended fix:** Disable NetBIOS over TCP/IP; block UDP 137-138 and TCP 139 between network segments.

---

<a id="c2"></a>

### Challenge 2: Fast Nmap Scan

**Objective:** Find the most likely open ports quickly.<br>
**Target:** Victim 1

```text
nmap -F 192.168.56.102          # Kali, and Zenmap on Windows
```

**Findings**

- **18 of 100** ports were open; 82 were closed.
- The most interesting were 21 (FTP), 23 (Telnet), 445 (SMB), 2049 (NFS) and 3306 (MySQL).
- Zenmap on Windows found the same 18 ports as Nmap on Kali.

**Evidence**

<!-- AUTO:C02 -->
![Challenge 2: C02-2](evidence/screenshots/C02-2.png)

![Challenge 2: C02](evidence/screenshots/C02.png)

<details><summary>Raw output: <code>C02_fast-scan.txt</code></summary>

~~~text
=== Challenge 2: fast-scan ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:44:00 +0800

$ nmap -F 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:44 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.0020s latency).
Not shown: 82 closed tcp ports (reset)
PORT     STATE SERVICE
21/tcp   open  ftp
22/tcp   open  ssh
23/tcp   open  telnet
25/tcp   open  smtp
53/tcp   open  domain
80/tcp   open  http
111/tcp  open  rpcbind
139/tcp  open  netbios-ssn
445/tcp  open  microsoft-ds
513/tcp  open  login
514/tcp  open  shell
2049/tcp open  nfs
2121/tcp open  ccproxy-ftp
3306/tcp open  mysql
5432/tcp open  postgresql
5900/tcp open  vnc
6000/tcp open  X11
8009/tcp open  ajp13
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 2.17 seconds
~~~

[Open the file](evidence/raw/C02_fast-scan.txt)

</details>
<!-- /AUTO:C02 -->

**Interpretation**

`-F` checks Nmap's 100 most common TCP ports instead of the default 1,000.

This mix of ports suggests one Linux server doing many jobs at once: file sharing (FTP, SMB, NFS), mail (SMTP), DNS, web hosting (HTTP, AJP) and two databases (MySQL, PostgreSQL). Old remote-access services such as Telnet and the r services (512 to 514) send logins in clear text, which suggests the machine is old or poorly maintained. A real server would normally run only a few of these, so every extra service gives an attacker another way in. The full scan in Challenge 26 found 30 open ports, 12 more than this fast scan, including risky services such as distccd on port 3632, so a fast scan alone would have missed part of the attack surface.

**Limitations:** Covers only 100 TCP ports and no UDP. Service names come from a port table and are not verified; that takes `-sV` (Challenge 16).

**Recommended fix:** Close unused ports and apply a default-deny host firewall.

---

<a id="c3"></a>

### Challenge 3: DNS Records

**Objective:** Read the public DNS records of a domain.<br>
**Target:** Public domain

```text
nslookup cloudflare.com
dig A | AAAA | MX | NS cloudflare.com
dig ANY cloudflare.com @8.8.8.8
dig TXT cloudflare.com @8.8.8.8
```

**Findings**

| Record | Result |
|---|---|
| A | `104.16.132.229`, `104.16.133.229` |
| AAAA | `2606:4700::6810:84e5`, `2606:4700::6810:85e5` |
| MX | `mxa-canary` and `mxb-canary` (preference 5), `mxa` and `mxb` (preference 10), all under `global.inbound.cf-emailsecurity.net` |
| NS | `ns3` to `ns7.cloudflare.com` |
| TXT | 30 records, including SPF and many third-party verification codes |
| ANY | Only `HINFO "RFC8482"`, a deliberately minimal reply |

My router refused the `ANY` query and the `TXT` query timed out, so I repeated both through 8.8.8.8.

**Evidence**

<!-- AUTO:C03 -->
![Challenge 3: C03-1](evidence/screenshots/C03-1.png)

![Challenge 3: C03-2](evidence/screenshots/C03-2.png)

![Challenge 3: C03-3](evidence/screenshots/C03-3.png)

<details><summary>Raw output: <code>C03_dns-records.txt</code></summary>

~~~text
=== Challenge 3: dns-records ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:44:03 +0800

$ nslookup cloudflare.com
Server:		192.168.0.1
Address:	192.168.0.1#53

Non-authoritative answer:
Name:	cloudflare.com
Address: 104.16.133.229
Name:	cloudflare.com
Address: 104.16.132.229
Name:	cloudflare.com
Address: 2606:4700::6810:84e5
Name:	cloudflare.com
Address: 2606:4700::6810:85e5


$ dig ANY cloudflare.com
;; Connection to 192.168.0.1#53(192.168.0.1) for cloudflare.com failed: connection refused.
;; no servers could be reached
;; Connection to 192.168.0.1#53(192.168.0.1) for cloudflare.com failed: connection refused.
;; no servers could be reached
;; Connection to 192.168.0.1#53(192.168.0.1) for cloudflare.com failed: connection refused.
;; Connection to fd17:625c:f037:2::3#53(fd17:625c:f037:2::3) for cloudflare.com failed: network unreachable.
;; no servers could be reached

$ dig A cloudflare.com +noall +answer
cloudflare.com.		23	IN	A	104.16.133.229
cloudflare.com.		23	IN	A	104.16.132.229

$ dig AAAA cloudflare.com +noall +answer
cloudflare.com.		143	IN	AAAA	2606:4700::6810:84e5
cloudflare.com.		143	IN	AAAA	2606:4700::6810:85e5

$ dig MX cloudflare.com +noall +answer
cloudflare.com.		900	IN	MX	10 mxb.global.inbound.cf-emailsecurity.net.
cloudflare.com.		900	IN	MX	5 mxa-canary.global.inbound.cf-emailsecurity.net.
cloudflare.com.		900	IN	MX	5 mxb-canary.global.inbound.cf-emailsecurity.net.
~~~

87 more lines in the [full file](evidence/raw/C03_dns-records.txt).

</details>
<!-- /AUTO:C03 -->

**Interpretation**

A gives IPv4, AAAA gives IPv6, MX the mail servers (lowest preference first) and NS the authoritative name servers. Many servers answer `ANY` with a minimal reply, as RFC 8482 allows, so each type is also queried on its own.

The TXT records reveal which outside services the company uses, because many of them are verification codes that services such as Google, Atlassian, Docker, Stripe and Zoom ask a domain owner to publish. An attacker could use this list to write a convincing phishing email, such as a fake Atlassian or Zoom login notice, because staff would expect messages from those services. The SPF record shows who is allowed to send email for the domain, and its -all setting tells other servers to reject everyone else, which makes forging the company's own address harder. These records must be public for the services to work, so the risk is not that they exist, but that old or unused verification codes stay published and keep revealing services the company no longer uses.

**Limitations:** Shows only public records, as seen by one resolver at one time. CDN and anycast addresses may not be the real server. Ordinary lookups only; the domain was not scanned.

**Recommended fix:** Publish only records that must be public; review old TXT and test entries.

---

<a id="c4"></a>

### Challenge 4: SNMPwalk

**Objective:** Read device details through the default SNMP community string.<br>
**Target:** Victim 2

```text
snmpwalk -v1 -c public 192.168.56.20 1.3.6.1.2.1.1
snmpwalk -v1 -c public 192.168.56.20 1.3.6.1.2.1.2.2.1.2
snmpwalk -v1 -c public 192.168.56.20 1.3.6.1.2.1.25.4.2.1.2
```

**Findings**

| Item | Value |
|---|---|
| sysDescr | Linux `7.2.15+kali-amd64` |
| sysName | `enumbox.vuln.lab` |
| sysContact | `svc_backup <svc_backup@vuln.lab>` |
| sysLocation | Lab rack 1 |
| Interfaces | `lo` and two Intel network cards |
| Services running | `sshd`, `slapd`, `named`, `ntpd`, `inetd`, `charon-systemd`, `samba` |

The control test with a wrong community string got no response.

**Evidence**

<!-- AUTO:C04 -->
![Challenge 4: C04-1](evidence/screenshots/C04-1.png)

![Challenge 4: C04-2](evidence/screenshots/C04-2.png)

![Challenge 4: C04-3](evidence/screenshots/C04-3.png)

![Challenge 4: C04-4](evidence/screenshots/C04-4.png)

<details><summary>Raw output: <code>C04_snmpwalk.txt</code></summary>

~~~text
=== Challenge 4: snmpwalk ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 12:52:05 +0800

$ snmpwalk -v1 -c public 192.168.56.20 1.3.6.1.2.1.1
iso.3.6.1.2.1.1.1.0 = STRING: "Linux enumbox 7.2.15+kali-amd64 #1 SMP PREEMPT_DYNAMIC Kali 7.2.15-1kali1 (2026-11-03) x86_64"
iso.3.6.1.2.1.1.2.0 = OID: iso.3.6.1.4.1.8072.3.2.10
iso.3.6.1.2.1.1.3.0 = Timeticks: (22279) 0:03:42.79
iso.3.6.1.2.1.1.4.0 = STRING: "svc_backup <svc_backup@vuln.lab>"
iso.3.6.1.2.1.1.5.0 = STRING: "enumbox.vuln.lab"
iso.3.6.1.2.1.1.6.0 = STRING: "Lab rack 1"
iso.3.6.1.2.1.1.8.0 = Timeticks: (0) 0:00:00.00
iso.3.6.1.2.1.1.9.1.2.1 = OID: iso.3.6.1.6.3.10.3.1.1
iso.3.6.1.2.1.1.9.1.2.2 = OID: iso.3.6.1.6.3.11.3.1.1
iso.3.6.1.2.1.1.9.1.2.3 = OID: iso.3.6.1.6.3.15.2.1.1
iso.3.6.1.2.1.1.9.1.2.4 = OID: iso.3.6.1.6.3.1
iso.3.6.1.2.1.1.9.1.2.5 = OID: iso.3.6.1.6.3.16.2.2.1
iso.3.6.1.2.1.1.9.1.2.6 = OID: iso.3.6.1.2.1.49
iso.3.6.1.2.1.1.9.1.2.7 = OID: iso.3.6.1.2.1.50
iso.3.6.1.2.1.1.9.1.2.8 = OID: iso.3.6.1.2.1.4
iso.3.6.1.2.1.1.9.1.2.9 = OID: iso.3.6.1.6.3.13.3.1.3
iso.3.6.1.2.1.1.9.1.2.10 = OID: iso.3.6.1.2.1.92
iso.3.6.1.2.1.1.9.1.3.1 = STRING: "The SNMP Management Architecture MIB."
iso.3.6.1.2.1.1.9.1.3.2 = STRING: "The MIB for Message Processing and Dispatching."
iso.3.6.1.2.1.1.9.1.3.3 = STRING: "The management information definitions for the SNMP User-based Security Model."
iso.3.6.1.2.1.1.9.1.3.4 = STRING: "The MIB module for SNMPv2 entities"
iso.3.6.1.2.1.1.9.1.3.5 = STRING: "View-based Access Control Model for SNMP."
iso.3.6.1.2.1.1.9.1.3.6 = STRING: "The MIB module for managing TCP implementations"
iso.3.6.1.2.1.1.9.1.3.7 = STRING: "The MIB module for managing UDP implementations"
iso.3.6.1.2.1.1.9.1.3.8 = STRING: "The MIB module for managing IP and ICMP implementations"
iso.3.6.1.2.1.1.9.1.3.9 = STRING: "The MIB modules for managing SNMP Notification, plus filtering."
iso.3.6.1.2.1.1.9.1.3.10 = STRING: "The MIB module for logging SNMP Notifications."
iso.3.6.1.2.1.1.9.1.4.1 = Timeticks: (0) 0:00:00.00
iso.3.6.1.2.1.1.9.1.4.2 = Timeticks: (0) 0:00:00.00
iso.3.6.1.2.1.1.9.1.4.3 = Timeticks: (0) 0:00:00.00
iso.3.6.1.2.1.1.9.1.4.4 = Timeticks: (0) 0:00:00.00
iso.3.6.1.2.1.1.9.1.4.5 = Timeticks: (0) 0:00:00.00
iso.3.6.1.2.1.1.9.1.4.6 = Timeticks: (0) 0:00:00.00
iso.3.6.1.2.1.1.9.1.4.7 = Timeticks: (0) 0:00:00.00
iso.3.6.1.2.1.1.9.1.4.8 = Timeticks: (0) 0:00:00.00
~~~

57 more lines in the [full file](evidence/raw/C04_snmpwalk.txt).

</details>
<!-- /AUTO:C04 -->

**Interpretation**

In SNMPv1 and v2c the community string is the only protection and travels in clear text. The wrong-string test is the control: it shows that `public` is what opened the data.

The value that helps an attacker most is sysContact, because it gave away a real username, svc_backup, without any login. That name later appeared in LDAP, Finger and Active Directory, where it turned out to be a Domain Admin, so this one SNMP value pointed straight to the most valuable account in the lab. The process list then worked as a map of what to test next, because it showed which services were running before I had scanned for them:


| **Process**| 	**Challenges it led to**|
|---|---|
| slapd |	6 (LDAP) |
| named	| 15, 20, 23 (DNS) |
| ntpd	| 8, 28 (NTP) |
| inetd	| 18 (Finger) |
|charon-systemd	 | 25 (VPN) |
| samba, ldap[master] |	21 (Active Directory) |

All of this came from one default community string, public, which shows why SNMP v1 and v2c should be replaced with SNMPv3.

**Limitations:** UDP gives no reply for a wrong string, a filtered port or a stopped service, so silence is ambiguous. I set the contact name myself when building this host. Write access was not tested.

**Recommended fix:** Use SNMPv3 with authPriv, remove `public`, and limit which addresses can query.

---

<a id="c5"></a>

### Challenge 5: TTL OS Fingerprinting

**Objective:** Estimate the operating system from the TTL of ping replies.<br>
**Target:** All hosts

```text
ping -n 4 192.168.56.102        # Windows
ping -c 4 192.168.56.102        # Kali
ping -c 4 192.168.56.20
ping -c 4 192.168.56.1
ip route get 192.168.56.102
```

**Findings**

| Host | TTL | Suggests |
|---|:-:|---|
| Metasploitable `192.168.56.102` | 64 | Linux or Unix |
| Metasploitable, pinged from Windows | 64 | Linux or Unix |
| Victim 2 `192.168.56.20` | 64 | Linux or Unix |
| Windows laptop `192.168.56.1`, pinged from Kali | No reply | Nothing can be concluded |

The route to Metasploitable is direct on `eth1`, with no router in between.

**Evidence**

<!-- AUTO:C05 -->
![Challenge 5: C05-1](evidence/screenshots/C05-1.png)

![Challenge 5: C05-2](evidence/screenshots/C05-2.png)

![Challenge 5: C05-3](evidence/screenshots/C05-3.png)

<details><summary>Raw output: <code>C05_ttl.txt</code></summary>

~~~text
=== Challenge 5: ttl ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 12:53:19 +0800

$ ping -c 4 192.168.56.102
PING 192.168.56.102 (192.168.56.102) 56(84) bytes of data.
64 bytes from 192.168.56.102: icmp_seq=1 ttl=64 time=0.867 ms
64 bytes from 192.168.56.102: icmp_seq=2 ttl=64 time=1.19 ms
64 bytes from 192.168.56.102: icmp_seq=3 ttl=64 time=1.17 ms
64 bytes from 192.168.56.102: icmp_seq=4 ttl=64 time=0.989 ms

--- 192.168.56.102 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3005ms
rtt min/avg/max/mdev = 0.867/1.052/1.190/0.132 ms

$ ping -c 4 192.168.56.20
PING 192.168.56.20 (192.168.56.20) 56(84) bytes of data.
64 bytes from 192.168.56.20: icmp_seq=1 ttl=64 time=0.719 ms
64 bytes from 192.168.56.20: icmp_seq=2 ttl=64 time=0.648 ms
64 bytes from 192.168.56.20: icmp_seq=3 ttl=64 time=0.895 ms
64 bytes from 192.168.56.20: icmp_seq=4 ttl=64 time=0.886 ms

--- 192.168.56.20 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3030ms
rtt min/avg/max/mdev = 0.648/0.787/0.895/0.106 ms

# Windows host (may be blocked by its firewall)

$ ping -c 4 192.168.56.1
PING 192.168.56.1 (192.168.56.1) 56(84) bytes of data.

--- 192.168.56.1 ping statistics ---
4 packets transmitted, 0 received, 100% packet loss, time 3058ms


# Hop count, to rule out routers between us

$ ip route get 192.168.56.102
192.168.56.102 dev eth1 src 192.168.56.103 uid 1000 
    cache
~~~

[Open the file](evidence/raw/C05_ttl.txt)

</details>
<!-- /AUTO:C05 -->

**Interpretation**

Systems start at a fixed TTL (64 for Linux and Unix, 128 for Windows, 255 for many network devices) and each router subtracts one. On the same subnet there are no routers, so the observed value equals the starting value.

TTL could not tell the two victims apart because Linux has started every packet at a TTL of 64 for many years, so an old kernel and a new one look the same. Metasploitable runs Linux 2.6 from around 2008, while Victim 2 runs kernel 7.2.15 from 2026, yet both replied with exactly 64. Because there is no router between Kali and the victims, the value was not reduced on the way, so 64 is the real starting value and points only to the Linux or Unix family. Challenge 17 went further: Nmap's OS detection looks at many TCP/IP details, not just one number, so it could tell the hosts apart and placed Metasploitable at Linux 2.6.9 to 2.6.33 (97%). However, it guessed Linux 4.15 to 5.19 (94%) for Victim 2, which was wrong, because SNMP and NTP showed the real kernel was 7.2.15. TTL is a quick first clue, but the exact version needs more evidence, ideally from more than one source.

**Limitations:** Identifies a family, not a version. The default can be changed with one setting, and ICMP may be blocked, as it often is on Windows.

**Recommended fix:** Treat as low risk; rate-limit or filter ICMP at the network edge if policy requires.

---

<a id="c6"></a>

### Challenge 6: Anonymous LDAP Query

**Objective:** Check whether the directory can be read without logging in.<br>
**Target:** Victim 2

```text
ldapsearch -x -H ldap://192.168.56.20 -s base -b '' namingContexts
ldapsearch -x -H ldap://192.168.56.20 -b 'dc=vuln,dc=lab'
```

**Findings**

- The server gave its base DN, `dc=vuln,dc=lab`, without a login.
- **6 entries** were readable anonymously, including the users `student` and `svc_backup`.
- `svc_backup` is a member of `it-admins`. Its description says it "runs the nightly NFS backup".
- The domain controller rejected the same kind of search: `Operation unavailable without authentication`.

**Evidence**

<!-- AUTO:C06 -->
![Challenge 6: C06-1](evidence/screenshots/C06-1.png)

![Challenge 6: C06-2](evidence/screenshots/C06-2.png)

![Challenge 6: C06-3](evidence/screenshots/C06-3.png)

<details><summary>Raw output: <code>C06_ldap-anonymous.txt</code></summary>

~~~text
=== Challenge 6: ldap-anonymous ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 12:54:07 +0800

# Ask the server for its base DN

$ ldapsearch -x -H ldap://192.168.56.20 -s base -b '' namingContexts
# extended LDIF
#
# LDAPv3
# base <> with scope baseObject
# filter: (objectclass=*)
# requesting: namingContexts 
#

#
dn:
namingContexts: dc=vuln,dc=lab

# search result
search: 2
result: 0 Success

# numResponses: 2
# numEntries: 1

$ ldapsearch -x -H ldap://192.168.56.20 -b 'dc=vuln,dc=lab'
# extended LDIF
#
# LDAPv3
# base <dc=vuln,dc=lab> with scope subtree
# filter: (objectclass=*)
# requesting: ALL
#

# vuln.lab
dn: dc=vuln,dc=lab
objectClass: top
objectClass: dcObject
objectClass: organization
~~~

61 more lines in the [full file](evidence/raw/C06_ldap-anonymous.txt).

</details>
<!-- /AUTO:C06 -->

**Interpretation**

`-x` with no `-D` is an anonymous bind. The first query asks the server for its base DN, so it does not have to be guessed. The same request to the domain controller is the control.

The description and group of svc_backup matter because together they tell an attacker exactly which account to target. The description says it "runs the nightly NFS backup", so it is a service account that probably has wide access to files, and its membership of it-admins suggests it also has extra rights. Anyone on the network could read this without a password, and Challenge 21 later confirmed the risk, because the same account is a Domain Admin. The domain controller's refusal (Operation unavailable without authentication) shows that anonymous reading is a setting, not something LDAP must allow. The same request was answered by one server and refused by the other, so the OpenLDAP server could be protected simply by turning off anonymous binds and keeping account details out of the description field.

**Limitations:** An empty result can mean a wrong base DN instead of a blocked bind. Anonymous users may see fewer attributes than authenticated ones.

**Recommended fix:** Disallow anonymous binds, require LDAPS, and keep sensitive notes out of descriptions.

---

<a id="c7"></a>

### Challenge 7: SMTP VRFY / EXPN

**Objective:** Check whether the mail server confirms which users exist.<br>
**Target:** Victim 1

```text
nc 192.168.56.102 25
VRFY root
VRFY msfadmin
VRFY nosuchuser123
EXPN admin
```

**Findings**

| Command | Reply |
|---|---|
| `VRFY root` | `252 2.0.0 root` |
| `VRFY msfadmin` | `252 2.0.0 msfadmin` |
| `VRFY nosuchuser123` | `550 5.1.1 ... User unknown in local recipient table` |
| `EXPN admin` | `502 5.5.2 Error: command not recognized` |

**Evidence**

<!-- AUTO:C07 -->
![Challenge 7: C07](evidence/screenshots/C07.png)

<details><summary>Raw output: <code>C07_smtp-vrfy.txt</code></summary>

~~~text
=== Challenge 7: smtp-vrfy ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:44:24 +0800

$ (sleep 3; for c in 'HELO lab.local' 'VRFY root' 'VRFY msfadmin' 'VRFY nosuchuser123' 'EXPN admin' 'QUIT'; do printf '%s\r\n' "$c"; sleep 1; done) | nc -nv -w 8 192.168.56.102 25
(UNKNOWN) [192.168.56.102] 25 (smtp) open
220 metasploitable.localdomain ESMTP Postfix (Ubuntu)
250 metasploitable.localdomain
252 2.0.0 root
252 2.0.0 msfadmin
550 5.1.1 <nosuchuser123>: Recipient address rejected: User unknown in local recipient table
502 5.5.2 Error: command not recognized
221 2.0.0 Bye
~~~

[Open the file](evidence/raw/C07_smtp-vrfy.txt)

</details>
<!-- /AUTO:C07 -->

**Interpretation**

What matters is the **difference** between replies. Formally, 252 means "cannot verify", but if real names get 252 and an invented name gets 550, the server still reveals who exists.

The difference between the two codes gives away which usernames exist. On its own, 252 means "cannot verify this user", which is why the handout treats it as a hardened reply. But this server answered 252 for the real users root and msfadmin and 550 User unknown for the invented nosuchuser123, so comparing the replies separates real accounts from fake ones. An attacker could check a long list of names this way without logging in, and then aim password guessing only at accounts that are known to exist. The comparison with an invented user is what revealed this, and a properly hardened server would give the same reply for every name, or refuse VRFY completely (disable_vrfy_command = yes in Postfix).

**Limitations:** Only tests the names supplied. Servers with a catch-all address accept every name. EXPN is often disabled on its own.

**Recommended fix:** Set `disable_vrfy_command = yes` in Postfix.

---

<a id="c8"></a>

### Challenge 8: NTP Enumeration

**Objective:** List the time servers a host uses.<br>
**Target:** Victim 2

```text
ntpq -pn 192.168.56.20
ntpq -c rv 192.168.56.20
```

**Findings**

| Peer | Stratum | Reach | Status |
|---|:-:|:-:|---|
| `47.254.196.78` | 2 | 377 | `*` selected |
| `162.159.200.123` | 3 | 377 | `+` candidate |
| `103.16.183.23` | 3 | 217 | `+` candidate, 3 of the last 8 polls failed |

Victim 2 is therefore stratum 3. The `rv` query also exposed the kernel (`7.2.15+kali-amd64`) and the software version (`ntpsec-1.2.5`).

**Evidence**

<!-- AUTO:C08 -->
![Challenge 8: C08](evidence/screenshots/C08.png)

<details><summary>Raw output: <code>C08_ntp.txt</code></summary>

~~~text
=== Challenge 8: ntp ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:08:00 +0800

$ ntpq -pn 192.168.56.20
     remote           refid      st t when poll reach   delay   offset   jitter
===============================================================================
+162.159.200.123 10.56.8.250      3 u   24   64  377  12.5899 -18.7717  21.0860
*47.254.196.78   202.185.190.216  2 u   27   64  377   6.3329 -30.6244   8.9506
+103.16.183.23   185.125.190.123  3 u   24   64  217  37.2118 -16.3438  19.9524

$ ntpq -c rv 192.168.56.20
associd=0 status=0618 leap_none, sync_ntp, 1 event, no_sys_peer,
leap=00, stratum=3, precision=-30, rootdelay=14.847, rootdisp=105.517,
rootdist=62.302, refid=47.254.196.78,
reftime=eecdec52.ce8039e2 2026-12-17T05:06:26.806Z, tc=6, peer=62259,
offset=-35.232108, frequency=430.96, sys_jitter=16.255186,
clk_jitter=12.358491, clock=eecdecb1.525f41c0 2026-12-17T05:08:01.321Z,
processor="x86_64", system="Linux", release="7.2.15+kali-amd64",
version="ntpd ntpsec-1.2.5", clk_wander=6.082242, tai=0,
leapsec="1970-01-01T00:00Z", expire="1970-01-01T00:00Z", mintc=0
~~~

[Open the file](evidence/raw/C08_ntp.txt)

</details>
<!-- /AUTO:C08 -->

**Interpretation**

`*` marks the selected peer, `st` is distance from a reference clock, and `reach` is octal: 377 means the last eight polls all succeeded.

The reach value is written in octal and records whether each of the last eight time checks got a reply. 377 in octal is 11111111 in binary, so the last eight checks all worked, while 217 is 10001111, so three of the last eight failed, probably because that server was slow or briefly unreachable. Victim 2 still kept good time because it had selected 47.254.196.78 (marked *) and had other good servers to fall back on. Leaking the kernel version (7.2.15+kali-amd64) and the software version (ntpsec-1.2.5) is a problem because an attacker can look up known vulnerabilities for those exact versions without scanning or guessing. It was also more accurate than Nmap's guess in Challenge 17, which shows how much a service can reveal when it answers remote queries. Adding restrict default noquery would stop this while still letting the server keep time.

**Limitations:** Most modern servers refuse remote `ntpq` queries. Peers may show reach 0 if the network blocks UDP 123.

**Recommended fix:** Add `restrict default noquery`.

---

<a id="c9"></a>

### Challenge 9: FTP Banner

**Objective:** Read the FTP software and version from its greeting.<br>
**Target:** Victim 1

```text
nc 192.168.56.102 21
nc 192.168.56.102 2121
```

**Findings**

- Port 21: `220 (vsFTPd 2.3.4)`
- Port 2121: `220 ProFTPD 1.3.1 Server (Debian)`

**Evidence**

<!-- AUTO:C09 -->
![Challenge 9: C09-1](evidence/screenshots/C09-1.png)

![Challenge 9: C09-2](evidence/screenshots/C09-2.png)

<details><summary>Raw output: <code>C09_ftp-banner.txt</code></summary>

~~~text
=== Challenge 9: ftp-banner ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:44:33 +0800

$ (sleep 3; printf 'QUIT\r\n'; sleep 1) | nc -nv -w 6 192.168.56.102 21
(UNKNOWN) [192.168.56.102] 21 (ftp) open
220 (vsFTPd 2.3.4)
221 Goodbye.

# Second FTP service

$ (sleep 3; printf 'QUIT\r\n'; sleep 1) | nc -nv -w 6 192.168.56.102 2121
(UNKNOWN) [192.168.56.102] 2121 (iprop) open
220 ProFTPD 1.3.1 Server (Debian) [::ffff:192.168.56.102]
221 Goodbye.
~~~

[Open the file](evidence/raw/C09_ftp-banner.txt)

</details>
<!-- /AUTO:C09 -->

**Interpretation**

The server sends a 220 line before any login. An exact version can be compared with public vulnerability records.

NVD links vsftpd 2.3.4 to CVE-2011-2523. According to the record, vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor which opens a shell on port 6200/tcp. NVD rates it 9.8 Critical with CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H. The banner alone does not prove that this server is vulnerable. Only copies downloaded during those four days contained the backdoor, so a server can run 2.3.4 safely, and a banner can also be edited or faked. Distributions sometimes fix problems without changing the version number too. I did not test or exploit the backdoor, so this is a lead for further checking rather than a confirmed finding. The second FTP service, ProFTPD 1.3.1, is also outdated and should be checked the same way

**Limitations:** Banners can be edited or faked, and distributions patch software without changing the version. A version match is a lead, not proof of a vulnerability.

**Recommended fix:** Hide the version, upgrade, or replace FTP with SFTP.

---

<a id="c10"></a>

### Challenge 10: Anonymous FTP Login

**Objective:** Check whether FTP accepts a login without a real account.<br>
**Target:** Victim 1

```text
ftp 192.168.56.102
Name: anonymous
ls -la
```

**Findings**

- `230 Login successful` with the username `anonymous`.
- The server identified itself as `UNIX Type: L8`.
- The root directory `/` was readable but empty.

**Evidence**

<!-- AUTO:C10 -->
![Challenge 10: C10](evidence/screenshots/C10.png)

<details><summary>Raw output: <code>C10_ftp-anonymous.txt</code></summary>

~~~text
=== Challenge 10: ftp-anonymous ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:44:41 +0800

$ printf 'user anonymous lab@example.com\nsyst\npwd\nls -la\nbye\n' | ftp -inv 192.168.56.102
Connected to 192.168.56.102.
220 (vsFTPd 2.3.4)
331 Please specify the password.
230 Login successful.
Remote system type is UNIX.
Using binary mode to transfer files.
215 UNIX Type: L8
Remote directory: /
229 Entering Extended Passive Mode (|||14044|).
150 Here comes the directory listing.
drwxr-xr-x    2 0        65534        4096 Mar 17  2010 .
drwxr-xr-x    2 0        65534        4096 Mar 17  2010 ..
226 Directory send OK.
221 Goodbye.
~~~

[Open the file](evidence/raw/C10_ftp-anonymous.txt)

</details>
<!-- /AUTO:C10 -->

**Interpretation**

Code 230 means the login worked. An empty directory is still a finding, because the access itself is the weakness.

An empty folder is still a finding because the weakness is the access itself, not what happens to be stored there today. The server accepted the username anonymous with code 230, so anyone on the network can log in without an account, and any file an administrator later places in that folder would be readable by everyone. FTP also sends logins and files in clear text, so even normal users of this service are exposed. If the folder became writable, the risk would grow: strangers could upload files, for example to store illegal or malicious content on the company's server, fill up the disk, or replace files that other users download and trust. I did not try to upload anything, so write access was not tested. The fix is to set anonymous_enable=NO, or to replace FTP with SFTP.

**Limitations:** Upload was not attempted, so write access is unknown. Only the anonymous user's view is visible.

**Recommended fix:** Set `anonymous_enable=NO`.

---

## Section B: Intermediate enumeration

<a id="c11"></a>

### Challenge 11: SMB NSE Enumeration

**Objective:** Get OS, workgroup and user details from SMB with Nmap scripts.<br>
**Target:** Victim 1

```text
nmap --script smb-os-discovery -p445 192.168.56.102
nmap --script smb-enum-users -p445 192.168.56.102
nmap --script smb-enum-shares,smb-security-mode -p445 192.168.56.102
nmap --script smb-enum-users -p139 192.168.56.102
```

**Findings**

- Samba **3.0.20-Debian**, computer name `metasploitable`, domain `localdomain`.
- Shares: `ADMIN$`, `IPC$`, `opt`, `print$`, `tmp`. Anonymous users have **read/write** access to `tmp` and `IPC$`.
- Message signing is **disabled**.
- `smb-enum-users` returned no users on port 445 or 139.

**Evidence**

<!-- AUTO:C11 -->
![Challenge 11: C11-1](evidence/screenshots/C11-1.png)

![Challenge 11: C11-2](evidence/screenshots/C11-2.png)

![Challenge 11: C11-3](evidence/screenshots/C11-3.png)

<details><summary>Raw output: <code>C11_smb-nse.txt</code></summary>

~~~text
=== Challenge 11: smb-nse ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:44:41 +0800

$ nmap --script smb-os-discovery -p445 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:44 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.0010s latency).

PORT    STATE SERVICE
445/tcp open  microsoft-ds
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)

Host script results:
| smb-os-discovery: 
|   OS: Unix (Samba 3.0.20-Debian)
|   Computer name: metasploitable
|   NetBIOS computer name: 
|   Domain name: localdomain
|   FQDN: metasploitable.localdomain
|_  System time: 2026-12-16T22:44:42-05:00

Nmap done: 1 IP address (1 host up) scanned in 2.28 seconds

$ nmap --script smb-enum-users -p445 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:44 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.00084s latency).

PORT    STATE SERVICE
445/tcp open  microsoft-ds
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 2.30 seconds

$ nmap --script smb-enum-shares,smb-security-mode -p445 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:44 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.00084s latency).

~~~

58 more lines in the [full file](evidence/raw/C11_smb-nse.txt).

</details>
<!-- /AUTO:C11 -->

**Interpretation**

The scripts use a null session: an SMB connection with an empty username and password.

Nmap's smb-enum-users script returned no users on port 445 or 139, but enum4linux listed 35 users from the same server in Challenge 12. The server clearly did expose its users, so the empty Nmap result was a limit of that script, not a sign of protection. The two tools ask for the list in different ways, and enum4linux also tries account numbers one by one (RID cycling), which finds accounts that a simple listing misses. Nmap gave no error message, so an empty result could easily have been misread as "no users". This teaches me that one tool's empty result does not prove a system is secure, and that an important finding should be checked with a second tool. The same thing happened in Challenge 29, where Nmap found no SMTP users but smtp-user-enum found 8. The other SMB results were still serious: anonymous users had read and write access to the tmp share, and message signing was disabled.

**Limitations:** Nmap gave no error message, so I cannot say why `smb-enum-users` returned nothing. The scripts depend on null sessions and SMB1, so patched systems return little.

**Recommended fix:** Restrict anonymous access, disable SMB1, and require signing.

---

<a id="c12"></a>

### Challenge 12: Enum4linux

**Objective:** Collect users, groups, shares and password policy over SMB in one run.<br>
**Target:** Victim 1

```text
enum4linux -a 192.168.56.102
rpcclient -U '' -N 192.168.56.102 -c 'getdompwinfo; enumdomgroups'
```

**Findings**

- The server accepted a session with an **empty username and password**.
- **35 user accounts** were listed, including `root`, `msfadmin`, `user`, `service`, `postgres` and `mysql`.
- 5 shares were found. `tmp` could be opened and listed anonymously; `print$`, `opt` and `ADMIN$` were denied.
- `rpcclient` reported `min_password_length: 0` and `password_properties: 0x00000000`, so Samba applies no password rules.
- No domain groups were returned.

**Evidence**

<!-- AUTO:C12 -->
![Challenge 12: C12-1](evidence/screenshots/C12-1.png)

![Challenge 12: C12-2](evidence/screenshots/C12-2.png)

![Challenge 12: C12-3](evidence/screenshots/C12-3.png)

![Challenge 12: C12-4](evidence/screenshots/C12-4.png)

<details><summary>Raw output: <code>C12_enum4linux.txt</code></summary>

~~~text
=== Challenge 12: enum4linux ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:44:49 +0800

$ enum4linux -a 192.168.56.102
Starting enum4linux v0.9.1 ( http://labs.portcullis.co.uk/application/enum4linux/ ) on Thu Dec 17 11:44:49 2026

 =========================================( Target Information )=========================================

Target ........... 192.168.56.102
RID Range ........ 500-550,1000-1050
Username ......... ''
Password ......... ''
Known Usernames .. administrator, guest, krbtgt, domain admins, root, bin, none


 ===========================( Enumerating Workgroup/Domain on 192.168.56.102 )===========================


[+] Got domain/workgroup name: WORKGROUP


 ===============================( Nbtstat Information for 192.168.56.102 )===============================

Looking up status of 192.168.56.102
	METASPLOITABLE  <00> -         B <ACTIVE>  Workstation Service
	METASPLOITABLE  <03> -         B <ACTIVE>  Messenger Service
	METASPLOITABLE  <20> -         B <ACTIVE>  File Server Service
	..__MSBROWSE__. <01> - <GROUP> B <ACTIVE>  Master Browser
	WORKGROUP       <00> - <GROUP> B <ACTIVE>  Domain/Workgroup Name
	WORKGROUP       <1d> -         B <ACTIVE>  Master Browser
	WORKGROUP       <1e> - <GROUP> B <ACTIVE>  Browser Service Elections

	MAC Address = 00-00-00-00-00-00

 ==================================( Session Check on 192.168.56.102 )==================================


[+] Server 192.168.56.102 allows sessions using username '', password ''

~~~

132 more lines in the [full file](evidence/raw/C12_enum4linux.txt).

</details>
<!-- /AUTO:C12 -->

**Interpretation**

It combines `smbclient`, `rpcclient`, `net` and `nmblookup`, and cycles through RIDs to find accounts that a normal listing hides.

A list of usernames and a minimum password length of 0 work together because they remove the two hardest parts of guessing a login. Normally an attacker has to guess both the username and the password, but the null session gave away 35 real accounts, including root, msfadmin, postgres and service, without any password. The password policy (min_password_length: 0, with no complexity rules) then means accounts may have very short or even blank passwords, so the attacker only needs to try a small number of weak passwords against names that are already known to exist. Service accounts such as postgres and mysql are especially at risk, because they are often left with default passwords. I did not try to guess any passwords. The fix is to block null sessions (restrict anonymous = 2), set a minimum password length of at least 12 characters, and add an account lockout after several failed attempts.

**Limitations:** `enum4linux` stopped responding at the password policy step and was ended after 300 seconds, so I used `rpcclient` for that part. This is Samba's policy and may differ from the rules for Linux logins. No passwords were guessed.

**Recommended fix:** Same as Challenge 11, plus a minimum password length and account lockout.

---

<a id="c13"></a>

### Challenge 13: NFS Exports

**Objective:** List folders shared through NFS and who may mount them.<br>
**Target:** Victim 1

```text
showmount -e 192.168.56.102
nmap -p111,2049 --script nfs-showmount,nfs-ls 192.168.56.102
```

**Findings**

- `showmount` returned `/ *`: the **entire file system** is exported to **every host**.
- Nmap reported `Read Lookup Modify Extend Delete` access and listed folders such as `home`, `bin` and `usr`.

**Evidence**

<!-- AUTO:C13 -->
![Challenge 13: C13-1](evidence/screenshots/C13-1.png)

![Challenge 13: C13-2](evidence/screenshots/C13-2.png)

<details><summary>Raw output: <code>C13_nfs.txt</code></summary>

~~~text
=== Challenge 13: nfs ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:49:49 +0800

$ showmount -e 192.168.56.102
Export list for 192.168.56.102:
/ *

$ nmap -p111,2049 --script nfs-showmount,nfs-ls 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:49 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.00098s latency).

PORT     STATE SERVICE
111/tcp  open  rpcbind
| nfs-showmount: 
|_  / *
| nfs-ls: Volume /
|   access: Read Lookup Modify Extend Delete NoExecute
| PERMISSION  UID  GID  SIZE   TIME                 FILENAME
| drwxr-xr-x  0    0    4096   2012-05-14T03:35:33  bin
| drwxr-xr-x  0    0    4096   2010-04-16T06:16:02  home
| drwxr-xr-x  0    0    4096   2010-03-16T22:57:40  initrd
| lrwxrwxrwx  0    0    32     2010-04-28T20:26:18  initrd.img
| drwxr-xr-x  0    0    4096   2012-05-14T03:35:22  lib
| drwx------  0    0    16384  2010-03-16T22:55:15  lost+found
| drwxr-xr-x  0    0    4096   2010-03-16T22:55:52  media
| drwxr-xr-x  0    0    4096   2010-04-28T20:16:56  mnt
| drwxr-xr-x  0    0    4096   2012-05-14T01:54:53  sbin
| drwxr-xr-x  0    0    4096   2010-04-28T04:06:37  usr
|_
2049/tcp open  nfs
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 2.32 seconds
~~~

[Open the file](evidence/raw/C13_nfs.txt)

</details>
<!-- /AUTO:C13 -->

**Interpretation**

The part after the path is the access list. `*` means any host.

Access to the whole disk would let someone read almost any file on the server, including configuration files, user home folders, application data and stored password hashes. Nmap reported that the export allows Modify and Delete access, so an attacker might also be able to change system files, plant their own files or delete data, which could lead to a full takeover of the machine. I rate this the most serious finding because it needs no password, no exploit and no special tool: the export list (/ *) shows that the entire file system is offered to every host on the network. Most other findings only reveal information, while this one could give direct access to everything. I did not mount the share or change any file, so the real permissions, such as whether root_squash is set, were not confirmed. The fix is to export only the folders that are needed, to named hosts only, with root_squash turned on, and never to export /.

**Limitations:** The access rights are those reported by Nmap. I did not mount the share or change any file, so root-level access was not confirmed.

**Recommended fix:** Export only needed folders to named hosts, with `root_squash`.

---

<a id="c14"></a>

### Challenge 14: SNMP NSE

**Objective:** Get the same SNMP data with Nmap and compare.<br>
**Target:** Victim 2

```text
sudo nmap -sU -p161 --script=snmp-sysdescr 192.168.56.20
sudo nmap -sU -p161 --script=snmp-processes 192.168.56.20
```

**Findings**

- The system description matches Challenge 4: Linux `7.2.15+kali-amd64`.
- Nmap also returned paths and command-line options, which the name-only query in Challenge 4 did not:
  - `login -- kali`: a user called `kali` is logged in
  - `wb[CORP]`, `kdc` and `drepl`: a domain controller for the domain `CORP`
  - `slapd -h ldap://192.168.56.20:389/ -u openldap`: the listening address and service account
  - `VBoxService`: the host is a VirtualBox VM
- Uptime was 3 min 42 s in Challenge 4 and 7 min 21 s here, which matches the time between the two tests.

**Evidence**

<!-- AUTO:C14 -->
![Challenge 14: C14-1](evidence/screenshots/C14-1.png)

![Challenge 14: C14-2](evidence/screenshots/C14-2.png)

![Challenge 14: C14-3](evidence/screenshots/C14-3.png)

<details><summary>Raw output: <code>C14_snmp-nse.txt</code></summary>

~~~text
=== Challenge 14: snmp-nse ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 12:55:41 +0800

$ sudo nmap -sU -p161 --script=snmp-sysdescr 192.168.56.20
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 12:55 +0800
Nmap scan report for 192.168.56.20 (192.168.56.20)
Host is up (0.00086s latency).

PORT    STATE SERVICE
161/udp open  snmp
| snmp-sysdescr: Linux enumbox 7.2.15+kali-amd64 #1 SMP PREEMPT_DYNAMIC Kali 7.2.15-1kali1 (2026-11-03) x86_64
|_  System uptime: 7m21.57s (44157 timeticks)
MAC Address: 08:00:27:CC:31:30 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 2.30 seconds

$ sudo nmap -sU -p161 --script=snmp-processes 192.168.56.20
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 12:55 +0800
Nmap scan report for 192.168.56.20 (192.168.56.20)
Host is up (0.0012s latency).

PORT    STATE SERVICE
161/udp open  snmp
| snmp-processes: 
|   1: 
|     Name: systemd
|     Path: /sbin/init
|     Params: splash
|   2: 
|     Name: kthreadd
|   3: 
|     Name: pool_workqueue_release
|   4: 
|     Name: kworker/R-rcu_gp
|   5: 
|     Name: kworker/R-sync_wq
|   6: 
|     Name: kworker/R-kvfree_rcu_reclaim
|   7: 
~~~

433 more lines in the [full file](evidence/raw/C14_snmp-nse.txt).

</details>
<!-- /AUTO:C14 -->

**Interpretation**

Nmap tries `public` by default. Two tools giving the same answer makes the finding stronger.

If an administrator typed a password into a command, for example to start a database or a backup script, that password would appear in the process's command-line options. Nmap's snmp-processes script showed these options for every running program, such as slapd -h ldap://192.168.56.20:389/ -u openldap, so anyone who knew the community string public could read the password without logging in. I found no passwords in this output, but the risk is real because many scripts pass passwords this way. The output also leaked a logged-in user (login -- kali), the Windows domain name CORP and the fact that the machine is a VirtualBox VM. The uptime check proves that both tools read live data from the same machine: uptime was 3 min 42 s in Challenge 4 and 7 min 21 s here, which matches the time between the two tests. The fix is the same as Challenge 4: replace public with SNMPv3, and never put passwords on a command line.

**Limitations:** UDP scans may show `open|filtered` when nothing replies. Output depends on the community string having full read access.

**Recommended fix:** Same as Challenge 4.

---

<a id="c15"></a>

### Challenge 15: DNS Zone Transfer

**Objective:** Check whether the DNS server hands over its whole zone.<br>
**Target:** Victim 2

```text
dig axfr vuln.lab @192.168.56.20
dnsrecon -d vuln.lab -n 192.168.56.20 -t axfr
```

**Findings**

- The transfer succeeded and returned **45 records**, including DNSSEC records.
- **7 host names:** `backup`, `dc1`, `dev-hidden`, `mail`, `ns1`, `vpn`, `www`.
- `dev-hidden` points to `192.168.56.77`, an address not seen in any other challenge.
- `dnsrecon` confirmed the result and showed that it also works over **IPv6** (`fd00:56::20`).
- The transfer of `corp.lab` from the domain controller returned one SOA record, then `Transfer failed`.

**Evidence**

<!-- AUTO:C15 -->
![Challenge 15: C15-1](evidence/screenshots/C15-1.png)

![Challenge 15: C15-2](evidence/screenshots/C15-2.png)

![Challenge 15: C15-3](evidence/screenshots/C15-3.png)

<details><summary>Raw output: <code>C15_zone-transfer.txt</code></summary>

~~~text
=== Challenge 15: zone-transfer ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 12:58:59 +0800

$ dig axfr vuln.lab @192.168.56.20 | grep -vE 'RRSIG|NSEC|DNSKEY'

; <<>> DiG 9.20.31-1-Debian <<>> axfr vuln.lab @192.168.56.20
; (1 server found)
;; global options: +cmd
vuln.lab.		3600	IN	SOA	ns1.vuln.lab. hostmaster.vuln.lab. 2026121501 3600 900 604800 300
vuln.lab.		3600	IN	NS	ns1.vuln.lab.
vuln.lab.		3600	IN	MX	10 mail.vuln.lab.
vuln.lab.		3600	IN	TXT	"v=spf1 mx -all"
backup.vuln.lab.	3600	IN	A	192.168.56.20
dc1.vuln.lab.		3600	IN	A	192.168.56.30
dev-hidden.vuln.lab.	3600	IN	A	192.168.56.77
mail.vuln.lab.		3600	IN	A	192.168.56.20
ns1.vuln.lab.		3600	IN	A	192.168.56.20
ns1.vuln.lab.		3600	IN	AAAA	fd00:56::20
vpn.vuln.lab.		3600	IN	A	192.168.56.20
www.vuln.lab.		3600	IN	CNAME	ns1.vuln.lab.
vuln.lab.		3600	IN	SOA	ns1.vuln.lab. hostmaster.vuln.lab. 2026121501 3600 900 604800 300
;; Query time: 0 msec
;; SERVER: 192.168.56.20#53(192.168.56.20) (TCP)
;; WHEN: Thu Dec 17 12:58:59 +08 2026
;; XFR size: 45 records (messages 1, bytes 3080)


$ dnsrecon -d vuln.lab -n 192.168.56.20 -t axfr
2026-12-17T12:59:00.362787+0800 INFO Starting enumeration for domain: vuln.lab
2026-12-17T12:59:00.363211+0800 INFO Checking for Zone Transfer for vuln.lab name servers
2026-12-17T12:59:00.363380+0800 INFO Resolving SOA Record
2026-12-17T12:59:00.372916+0800 INFO 	 SOA ns1.vuln.lab 192.168.56.20
2026-12-17T12:59:00.373115+0800 INFO 	 SOA ns1.vuln.lab fd00:56::20
2026-12-17T12:59:00.373408+0800 INFO Resolving NS Records
2026-12-17T12:59:00.378539+0800 INFO NS Servers found:
2026-12-17T12:59:00.378849+0800 INFO 	 NS ns1.vuln.lab 192.168.56.20
2026-12-17T12:59:00.378921+0800 INFO 	 NS ns1.vuln.lab fd00:56::20
2026-12-17T12:59:00.378972+0800 INFO Removing any duplicate NS server IP Addresses...
2026-12-17T12:59:00.379083+0800 INFO  
~~~

59 more lines in the [full file](evidence/raw/C15_zone-transfer.txt).

</details>
<!-- /AUTO:C15 -->

**Interpretation**

AXFR exists so that secondary servers can copy a zone. If anyone can request it, the full host list leaks in one query.

The host names tell an attacker what each machine does before any scanning, so they show where to look first. vpn points to the remote-access gateway, which is a common way into a network. backup points to a server that probably holds copies of important data, which links to the svc_backup account and the NFS backup found in other challenges. dev-hidden points to 192.168.56.77, an address that appeared in no other challenge, and its name suggests a development system that nobody meant to be found, and that may be less protected than the main servers. One query revealed all of this, because anyone can request a full copy of the zone. dnsrecon showed that the transfer also worked over IPv6 (fd00:56::20), so blocking zone transfers on IPv4 alone would leave the same host list available. The fix is to allow transfers only to named secondary servers, protect them with TSIG keys, and apply the same rule on every address the DNS server listens on.

**Limitations:** The zone was left open on purpose for this lab. DNS proves only that a name exists; I did not check whether a host is running at `192.168.56.77`. The failed `corp.lab` transfer does not say why it failed.

**Recommended fix:** Restrict `allow-transfer` to secondary servers and use TSIG keys.

---

<a id="c16"></a>

### Challenge 16: Version Detection

**Objective:** Identify the exact software behind each open port.<br>
**Target:** Victim 1

```text
nmap -sV 192.168.56.102         # Kali, and Zenmap on Windows
```

**Findings**

**23 open ports** were found in the default 1,000. The most important versions:

| Port | Service | Version |
|:-:|---|---|
| 21 | FTP | vsftpd 2.3.4 |
| 22 | SSH | OpenSSH 4.7p1 |
| 53 | DNS | ISC BIND 9.4.2 |
| 80 | HTTP | Apache 2.2.8 |
| 139, 445 | SMB | Samba 3.X - 4.X |
| 1524 | Bind shell | Labelled "Metasploitable root shell" |
| 8180 | HTTP | Apache Tomcat/Coyote 1.1 |

Zenmap on Windows found the same 23 ports. It gave no version for ports 111, 513 and 2049, where Kali did.

**Evidence**

<!-- AUTO:C16 -->
![Challenge 16: C16-1](evidence/screenshots/C16-1.png)

![Challenge 16: C16-2](evidence/screenshots/C16-2.png)

![Challenge 16: C16-3](evidence/screenshots/C16-3.png)

<details><summary>Raw output: <code>C16_versions.txt</code></summary>

~~~text
=== Challenge 16: versions ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:49:51 +0800

$ nmap -sV 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:49 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.0017s latency).
Not shown: 977 closed tcp ports (reset)
PORT     STATE SERVICE     VERSION
21/tcp   open  ftp         vsftpd 2.3.4
22/tcp   open  ssh         OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
23/tcp   open  telnet      Linux telnetd
25/tcp   open  smtp        Postfix smtpd
53/tcp   open  domain      ISC BIND 9.4.2
80/tcp   open  http        Apache httpd 2.2.8 ((Ubuntu) DAV/2)
111/tcp  open  rpcbind     2 (RPC #100000)
139/tcp  open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
445/tcp  open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
512/tcp  open  exec        netkit-rsh rexecd
513/tcp  open  login       OpenBSD or Solaris rlogind
514/tcp  open  shell       Netkit rshd
1099/tcp open  java-rmi    GNU Classpath grmiregistry
1524/tcp open  bindshell   Metasploitable root shell
2049/tcp open  nfs         2-4 (RPC #100003)
2121/tcp open  ftp         ProFTPD 1.3.1
3306/tcp open  mysql       MySQL 5.0.51a-3ubuntu5
5432/tcp open  postgresql  PostgreSQL DB 8.3.0 - 8.3.7
5900/tcp open  vnc         VNC (protocol 3.3)
6000/tcp open  X11         (access denied)
6667/tcp open  irc         UnrealIRCd
8009/tcp open  ajp13       Apache Jserv (Protocol v1.3)
8180/tcp open  http        Apache Tomcat/Coyote JSP engine 1.1
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)
Service Info: Hosts:  metasploitable.localdomain, irc.Metasploitable.LAN; OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 14.05 seconds
~~~

[Open the file](evidence/raw/C16_versions.txt)

</details>
<!-- /AUTO:C16 -->

**Interpretation**

Nmap sends probes and matches replies against a signature database, so it can correct a wrong guess based on port number alone.

The three services I would patch or remove first are:

1. Port 1524, labelled "Metasploitable root shell". A service that may give administrator access with no login should never exist, so I would remove it immediately and find out how it was installed. I did not connect to it, so the label is unconfirmed.
2. vsftpd 2.3.4 on port 21. This version is linked to CVE-2011-2523 (Challenge 9), rated 9.8 Critical, and the server also allows anonymous logins (Challenge 10). I would upgrade it, or replace FTP with SFTP.
3. Samba 3.0.20 on ports 139 and 445. It is very old, gave away 35 users and a weak password policy without a password (Challenges 11 and 12), and allows anonymous write access to the tmp share. I would upgrade it, block null sessions and require message signing.

Next on the list would be Telnet (23) and the r services (512 to 514), which send logins in clear text and should be replaced with SSH. Version detection only shows what the services report about themselves, so each version should be confirmed before it is treated as vulnerable.

**Limitations:** Distributions backport fixes, so an old version may be patched. Covers the 1,000 default TCP ports only.

**Recommended fix:** Patch or retire unsupported software; keep a service inventory.

---

<a id="c17"></a>

### Challenge 17: OS Detection

**Objective:** Identify the operating system from its TCP/IP behaviour.<br>
**Target:** Victims 1 and 2

```text
sudo nmap -O --osscan-guess 192.168.56.102
sudo nmap -O --osscan-guess 192.168.56.20
nmap -O 192.168.56.102          # Zenmap on Windows
```

**Findings**

| Host | Best guess | Accuracy |
|---|---|:-:|
| Metasploitable | Linux 2.6.9 - 2.6.33 | 97% |
| Victim 2 | Linux 4.15 - 5.19 | 94% |

On Kali, Nmap found no exact match for either host. Zenmap on Windows scanned Metasploitable only and reported the same range, Linux 2.6.9 - 2.6.33, this time without a percentage. Victim 2 really runs kernel **7.2.15** (Challenges 4 and 8), so its guess was wrong.

**Evidence**

<!-- AUTO:C17 -->
![Challenge 17: C17-1](evidence/screenshots/C17-1.png)

![Challenge 17: C17-2](evidence/screenshots/C17-2.png)

![Challenge 17: C17-3](evidence/screenshots/C17-3.png)

<details><summary>Raw output: <code>C17_os-detection.txt</code></summary>

~~~text
=== Challenge 17: os-detection ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:00:24 +0800

$ sudo nmap -O --osscan-guess 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 13:00 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.0011s latency).
Not shown: 977 closed tcp ports (reset)
PORT     STATE SERVICE
21/tcp   open  ftp
22/tcp   open  ssh
23/tcp   open  telnet
25/tcp   open  smtp
53/tcp   open  domain
80/tcp   open  http
111/tcp  open  rpcbind
139/tcp  open  netbios-ssn
445/tcp  open  microsoft-ds
512/tcp  open  exec
513/tcp  open  login
514/tcp  open  shell
1099/tcp open  rmiregistry
1524/tcp open  ingreslock
2049/tcp open  nfs
2121/tcp open  ccproxy-ftp
3306/tcp open  mysql
5432/tcp open  postgresql
5900/tcp open  vnc
6000/tcp open  X11
6667/tcp open  irc
8009/tcp open  ajp13
8180/tcp open  unknown
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)
Device type: general purpose|WAP|switch|webcam|media device|VoIP phone
Running (JUST GUESSING): Linux 2.6.X|2.4.X (97%), Linksys embedded (95%), Extreme Networks ExtremeXOS 15.X|12.X (94%), AXIS embedded (94%), LifeSize embedded (93%), ShoreTel embedded (93%)
OS CPE: cpe:/o:linux:linux_kernel:2.6 cpe:/h:linksys:wrv54g cpe:/o:extremenetworks:extremexos:15.3 cpe:/o:extremenetworks:extremexos:12.5.1 cpe:/o:linux:linux_kernel:2.4 cpe:/h:shoretel:8800
Aggressive OS guesses: Linux 2.6.9 - 2.6.33 (97%), Linux 2.6.22 (97%), Linux 2.6.22 - 2.6.23 (97%), Linksys WRV54G WAP (95%), Linux 2.6.19 - 2.6.36 (94%), Linux 2.6.31 (94%), Linux 2.6.9 - 2.6.24 (94%), Linux 2.6.9 - 2.6.30 (94%), Linux 2.6.13 - 2.6.32 (94%), Extreme Networks ExtremeXOS 12.5.1 or 15.3 (94%)
No exact OS matches for host (If you know what OS is running on it, see https://nmap.org/submit/ ).
TCP/IP fingerprint:
~~~

50 more lines in the [full file](evidence/raw/C17_os-detection.txt).

</details>
<!-- /AUTO:C17 -->

**Interpretation**

Nmap compares replies to crafted packets with known fingerprints. Percentages appear only when there is no exact match.

The wrong guess for Victim 2 taught me that an accuracy percentage shows how closely the host matches a fingerprint in Nmap's database, not how likely the guess is to be correct. Nmap was 94% sure that Victim 2 ran Linux 4.15 to 5.19, but SNMP (Challenge 4) and NTP (Challenge 8) both showed the real kernel was 7.2.15. The kernel is newer than the fingerprints Nmap knows, so it picked the closest match it had, and that match was wrong. Nmap also said No exact OS matches for both hosts, which is a sign that the percentages should be treated with caution. For Metasploitable, the 97% guess of Linux 2.6 agreed with the TCP window size in Challenge 24, and Zenmap on Windows gave the same range, so that result is more trustworthy because several sources agree. OS detection is a useful estimate, but a service that reports its own version, or agreement between independent sources, is stronger evidence than a high percentage.

**Limitations:** Needs at least one open and one closed port for a good result. Virtual machines and firewalls can distort it. It usually gives a kernel range, not an exact version.

**Recommended fix:** Upgrade unsupported kernels; filter unused ports.

---

<a id="c18"></a>

### Challenge 18: Finger Enumeration

**Objective:** Check whether the finger service reveals user accounts.<br>
**Target:** Victim 2

```text
finger @192.168.56.20
finger student@192.168.56.20
finger svc_backup@192.168.56.20
```

**Findings**

| Account | Name | Home | Shell |
|---|---|---|---|
| `student` | Lab Student | `/home/student` | `/bin/bash` |
| `svc_backup` | Backup Service | `/home/svc_backup` | `/bin/bash` |

- Both accounts show `Never logged in`.
- `finger @host` said `No one logged on`, although Challenge 14 showed the process `login -- kali`.
- Metasploitable refused the connection, so it does not offer Finger.

**Evidence**

<!-- AUTO:C18 -->
![Challenge 18: C18](evidence/screenshots/C18.png)

<details><summary>Raw output: <code>C18_finger.txt</code></summary>

~~~text
=== Challenge 18: finger ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 12:59:58 +0800

$ finger @192.168.56.20
No one logged on.

$ finger student@192.168.56.20
Login: student        			Name: Lab Student
Directory: /home/student            	Shell: /bin/bash
Never logged in.
No mail.
No Plan.

$ finger svc_backup@192.168.56.20
Login: svc_backup     			Name: Backup Service
Directory: /home/svc_backup         	Shell: /bin/bash
Never logged in.
No mail.
No Plan.

# Control test: service not offered

$ timeout 10 finger @192.168.56.102
finger: connect: Connection refused
~~~

[Open the file](evidence/raw/C18_finger.txt)

</details>
<!-- /AUTO:C18 -->

**Interpretation**

`finger @host` lists current sessions, while `finger user@host` shows one account even when that user is logged out.

A service account should not have a login shell because it only needs to run its task, such as the nightly backup, not let a person sign in. Finger showed that svc_backup has /bin/bash, so if its password were guessed or stolen, an attacker could log in interactively and run any command with that account's rights. This is especially serious because Challenge 21 showed that svc_backup is a Domain Admin. Its shell should be set to /usr/sbin/nologin. Finger also contradicted Challenge 14: it said No one logged on, but SNMP showed the process login -- kali, which means a user was signed in at the console. Finger relies on the system's login records, which can be missing or out of date, so its answer cannot be trusted on its own. Finger also gave away usernames, full names and home folders to anyone who asked, so the service should be removed and port 79 blocked.

**Limitations:** `No one logged on` does not mean there are no accounts. Finger is rare today, so it was enabled on purpose for this lab.

**Recommended fix:** Remove the service and block TCP 79.

---

<a id="c19"></a>

### Challenge 19: RPC Info

**Objective:** List the RPC programs registered on the host.<br>
**Target:** Victim 1

```text
rpcinfo -p 192.168.56.102
```

**Findings**

| Program | TCP port | UDP port |
|---|:-:|:-:|
| portmapper | 111 | 111 |
| nfs | 2049 | 2049 |
| mountd | 40130 | 41782 |
| nlockmgr | 51288 | 33643 |
| status | 51516 | 49028 |

**Evidence**

<!-- AUTO:C19 -->
![Challenge 19: C19](evidence/screenshots/C19.png)

<details><summary>Raw output: <code>C19_rpcinfo.txt</code></summary>

~~~text
=== Challenge 19: rpcinfo ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:50:05 +0800

$ rpcinfo -p 192.168.56.102
   program vers proto   port  service
    100000    2   tcp    111  portmapper
    100000    2   udp    111  portmapper
    100024    1   udp  49028  status
    100024    1   tcp  51516  status
    100003    2   udp   2049  nfs
    100003    3   udp   2049  nfs
    100003    4   udp   2049  nfs
    100021    1   udp  33643  nlockmgr
    100021    3   udp  33643  nlockmgr
    100021    4   udp  33643  nlockmgr
    100003    2   tcp   2049  nfs
    100003    3   tcp   2049  nfs
    100003    4   tcp   2049  nfs
    100021    1   tcp  51288  nlockmgr
    100021    3   tcp  51288  nlockmgr
    100021    4   tcp  51288  nlockmgr
    100005    1   udp  41782  mountd
    100005    1   tcp  40130  mountd
    100005    2   udp  41782  mountd
    100005    2   tcp  40130  mountd
    100005    3   udp  41782  mountd
    100005    3   tcp  40130  mountd
~~~

[Open the file](evidence/raw/C19_rpcinfo.txt)

</details>
<!-- /AUTO:C19 -->

**Interpretation**

The portmapper on port 111 tells clients where each RPC service listens, including services on changing high ports.

The portmapper on port 111 works like a directory for RPC services: it tells clients which port each program is listening on. This result listed nfs on port 2049 and mountd on TCP port 40130, which together mean the server is sharing folders over NFS. mountd is the program that hands out the list of exported folders, so its presence was the reason to run showmount -e in Challenge 13, which revealed that the entire disk (/) is shared with every host. Without rpcinfo, the changing high ports used by mountd, nlockmgr (51288) and status (51516) would be easy to miss, and the full scan in Challenge 26 found exactly these three ports, so the two results agree. The portmapper itself is only a pointer, but it led directly to the most serious finding in the lab. Port 111 should be blocked from untrusted networks, and RPC services that are not needed should be disabled.

**Limitations:** Shows registered programs, not whether a firewall lets you reach them.

**Recommended fix:** Block port 111 from untrusted networks; disable unused RPC services.

---

<a id="c20"></a>

### Challenge 20: DNSSEC Enumeration

**Objective:** List hidden names by following NSEC records.<br>
**Target:** Victim 2

```text
sudo nmap -sSU -p53 --script dns-nsec-enum \
  --script-args dns-nsec-enum.domains=vuln.lab 192.168.56.20
dig NSEC vuln.lab @192.168.56.20
```

**Findings**

- The NSEC chain revealed **7 host names**: `backup`, `dc1`, `dev-hidden`, `mail`, `ns1`, `vpn`, `www`.
- These are exactly the names from the zone transfer in Challenge 15.
- The manual walk with `dig` gave the same list as Nmap and returned to `vuln.lab` at the end.

**Evidence**

<!-- AUTO:C20 -->
![Challenge 20: C20](evidence/screenshots/C20.png)

<details><summary>Raw output: <code>C20_dnssec-nsec.txt</code></summary>

~~~text
=== Challenge 20: dnssec-nsec ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 12:59:58 +0800

$ sudo nmap -sSU -p53 --script dns-nsec-enum --script-args dns-nsec-enum.domains=vuln.lab 192.168.56.20
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 12:59 +0800
Nmap scan report for 192.168.56.20 (192.168.56.20)
Host is up (0.00085s latency).

PORT   STATE SERVICE
53/tcp open  domain
53/udp open  domain
| dns-nsec-enum: 
|   vuln.lab
|     vuln.lab
|     backup.vuln.lab
|     dc1.vuln.lab
|     dev-hidden.vuln.lab
|     mail.vuln.lab
|     ns1.vuln.lab
|     vpn.vuln.lab
|_    www.vuln.lab
MAC Address: 08:00:27:CC:31:30 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 2.32 seconds

# Manual NSEC walk, following each 'next name' until it returns to the start
vuln.lab.                    -> backup.vuln.lab.
backup.vuln.lab.             -> dc1.vuln.lab.
dc1.vuln.lab.                -> dev-hidden.vuln.lab.
dev-hidden.vuln.lab.         -> mail.vuln.lab.
mail.vuln.lab.               -> ns1.vuln.lab.
ns1.vuln.lab.                -> vpn.vuln.lab.
vpn.vuln.lab.                -> www.vuln.lab.
www.vuln.lab.                -> vuln.lab.
~~~

[Open the file](evidence/raw/C20_dnssec-nsec.txt)

</details>
<!-- /AUTO:C20 -->

**Interpretation**

To prove that a name does not exist, NSEC names the next one that does. Following each "next name" back to the start lists the whole zone, **even if zone transfers are blocked**.

Blocking zone transfers alone would not hide these names because NSEC records give the same list in a different way. DNSSEC uses NSEC to prove that a name does not exist, and each NSEC record does this by naming the next real name in the zone, so starting from vuln.lab and following each "next name" walks through every host until the chain returns to the start. My walk found the same 7 names as the zone transfer in Challenge 15, including dev-hidden, and the manual walk with dig matched Nmap's dns-nsec-enum result exactly. An administrator who blocks AXFR but keeps plain NSEC would therefore believe the host list is hidden when it is not. NSEC3 makes this harder by storing hashed names instead of real ones, although weak names can still be guessed offline. The better lesson is not to rely on secret host names for security at all, and to protect each system as if its name were known.

**Limitations:** Does not work on zones that use NSEC3, which hashes names (although they can still be guessed offline).

**Recommended fix:** Use NSEC3 or minimal responses, and never rely on hidden names for security.

---

## Section C: Advanced enumeration

<a id="c21"></a>

### Challenge 21: Windapsearch LDAP

**Objective:** List privileged Active Directory groups using an ordinary user account.<br>
**Target:** Victim 2, domain controller

```text
python3 windapsearch.py -d corp.lab --dc-ip 192.168.56.30 \
  -u student@corp.lab -p '***' --groups
... --users
... --da
```

**Findings**

- The ordinary account `student` could list **38 groups** and **5 users**.
- Privileged groups found include Domain Admins, Enterprise Admins, Schema Admins and Backup Operators.
- **Domain Admins has 2 members:** `Administrator` and `svc_backup`. A separate `ldapsearch` confirmed both.

**Evidence**

<!-- AUTO:C21 -->
![Challenge 21: C21-0](evidence/screenshots/C21-0.png)

![Challenge 21: C21-1](evidence/screenshots/C21-1.png)

![Challenge 21: C21-2](evidence/screenshots/C21-2.png)

![Challenge 21: C21-3](evidence/screenshots/C21-3.png)

<details><summary>Raw output: <code>C21_windapsearch.txt</code></summary>

~~~text
=== Challenge 21: windapsearch ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:02:22 +0800

$ python3 /opt/windapsearch/windapsearch.py -d corp.lab --dc-ip 192.168.56.30 -u student@corp.lab -p 'Student#2026' --groups
[+] Using Domain Controller at: 192.168.56.30
[+] Getting defaultNamingContext from Root DSE
[+]	Found: DC=corp,DC=lab
[+] Attempting bind
[+]	...success! Binded as: 
[+]	 u:CORP\student

[+] Enumerating all AD groups
[+]	Found 38 groups: 

cn: Group Policy Creator Owners
distinguishedName: CN=Group Policy Creator Owners,CN=Users,DC=corp,DC=lab

cn: Print Operators
distinguishedName: CN=Print Operators,CN=Builtin,DC=corp,DC=lab

cn: IIS_IUSRS
distinguishedName: CN=IIS_IUSRS,CN=Builtin,DC=corp,DC=lab

cn: Distributed COM Users
distinguishedName: CN=Distributed COM Users,CN=Builtin,DC=corp,DC=lab

cn: Backup Operators
distinguishedName: CN=Backup Operators,CN=Builtin,DC=corp,DC=lab

cn: Pre-Windows 2000 Compatible Access
distinguishedName: CN=Pre-Windows 2000 Compatible Access,CN=Builtin,DC=corp,DC=lab

cn: Terminal Server License Servers
distinguishedName: CN=Terminal Server License Servers,CN=Builtin,DC=corp,DC=lab

cn: Network Configuration Operators
distinguishedName: CN=Network Configuration Operators,CN=Builtin,DC=corp,DC=lab

cn: Performance Log Users
~~~

153 more lines in the [full file](evidence/raw/C21_windapsearch.txt).

</details>
<!-- /AUTO:C21 -->

**Interpretation**

By default any authenticated domain user can read most of the directory, so one weak account is enough to find every high-value target.

A backup account in Domain Admins is dangerous because Domain Admins have full control of every computer and account in the domain, so anyone who gets that one password controls the whole network. Service accounts are common targets: their passwords are often stored in scripts or scheduled tasks, rarely changed, and the account runs unattended, so misuse may go unnoticed. svc_backup makes this worse, because Challenges 4, 6 and 18 showed its name, its job and its login shell to anyone on the network, and this challenge showed that an ordinary user (student) could list the Domain Admins group. Instead, it should follow least privilege and have only the rights its job needs: membership of Backup Operators, or read access to just the folders it backs up, with no interactive logon. A group Managed Service Account (gMSA) would be even better, because Windows changes its long password automatically. Its activity should also be monitored, so that a backup account doing anything other than backups raises an alert.

**Limitations:** The credentials were created for the lab. By default the domain controller rejected an unencrypted login (`Strong(er) authentication required`), so I turned that protection off to let `windapsearch` use plain LDAP. It is Samba AD, so some attributes differ from Windows Server.

**Recommended fix:** Keep the strong authentication rule on and use LDAPS. Apply least privilege to service accounts and monitor bulk LDAP queries.

---

<a id="c22"></a>

### Challenge 22: Correlation Table

**Objective:** Merge usernames from several protocols to find the accounts worth attention.<br>
**Target:** All sources

```text
python3 tools/report.py correlation
```

**Findings**

- **38 usernames** came from **6 sources**; **10** appear in more than one.
- `svc_backup` appears in the most: LDAP, AD, SNMP and Finger. It belongs to `it-admins` and **Domain Admins**.
- `student` appears in 3 sources. Eight Metasploitable accounts, including `root` and `msfadmin`, were confirmed by both SMB and SMTP.

<!-- AUTO:CORRELATION -->
**38 usernames from 6 sources (SMB, SMTP, LDAP, AD, SNMP, Finger). 10 appear in more than one source.**

| Username | SMB | SMTP | LDAP | AD | SNMP | Finger | Group | Sources |
|---|:-:|:-:|:-:|:-:|:-:|:-:|---|:-:|
| `svc_backup` |  |  | C6 | C21 | C4 | C18 | Domain Admins (AD), it-admins (LDAP) | 4 |
| `student` |  |  | C6 | C21 |  | C18 | - | 3 |
| `daemon` | C12 | C29 |  |  |  |  | - | 2 |
| `ftp` | C12 | C29 |  |  |  |  | - | 2 |
| `msfadmin` | C12 | C7 |  |  |  |  | - | 2 |
| `mysql` | C12 | C29 |  |  |  |  | - | 2 |
| `postgres` | C12 | C29 |  |  |  |  | - | 2 |
| `root` | C12 | C7 |  |  |  |  | - | 2 |
| `service` | C12 | C29 |  |  |  |  | - | 2 |
| `user` | C12 | C29 |  |  |  |  | - | 2 |

Seen in one source only: **AD** `administrator`; **SMB** `backup`, `bin`, `bind`, `dhcp`, `distccd`, `games`, `gnats`, `irc`, `klog`, `libuuid`, `list`, `lp`, `mail`, `man`, `news`, `nobody`, `postfix`, `proftpd`, `proxy`, `sshd`, `sync`, `sys`, `syslog`, `telnetd`, `tomcat55`, `uucp`, `www-data`.
<!-- /AUTO:CORRELATION -->

**Evidence**

<!-- AUTO:C22 -->
![Challenge 22: C22](evidence/screenshots/C22.png)

<details><summary>Raw output: <code>C22_correlation.txt</code></summary>

~~~text
=== Challenge 22: correlation ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:58:03 +0800
**38 usernames from 6 sources (SMB, SMTP, LDAP, AD, SNMP, Finger). 10 appear in more than one source.**

| Username | SMB | SMTP | LDAP | AD | SNMP | Finger | Group | Sources |
|---|:-:|:-:|:-:|:-:|:-:|:-:|---|:-:|
| `svc_backup` |  |  | C6 | C21 | C4 | C18 | Domain Admins (AD), it-admins (LDAP) | 4 |
| `student` |  |  | C6 | C21 |  | C18 | - | 3 |
| `daemon` | C12 | C29 |  |  |  |  | - | 2 |
| `ftp` | C12 | C29 |  |  |  |  | - | 2 |
| `msfadmin` | C12 | C7 |  |  |  |  | - | 2 |
| `mysql` | C12 | C29 |  |  |  |  | - | 2 |
| `postgres` | C12 | C29 |  |  |  |  | - | 2 |
| `root` | C12 | C7 |  |  |  |  | - | 2 |
| `service` | C12 | C29 |  |  |  |  | - | 2 |
| `user` | C12 | C29 |  |  |  |  | - | 2 |

Seen in one source only: **AD** `administrator`; **SMB** `backup`, `bin`, `bind`, `dhcp`, `distccd`, `games`, `gnats`, `irc`, `klog`, `libuuid`, `list`, `lp`, `mail`, `man`, `news`, `nobody`, `postfix`, `proftpd`, `proxy`, `sshd`, `sync`, `sys`, `syslog`, `telnetd`, `tomcat55`, `uucp`, `www-data`.
~~~

[Open the file](evidence/raw/C22_correlation.txt)

</details>
<!-- /AUTO:C22 -->

**Interpretation**

One source can be wrong or out of date. Agreement between independent protocols raises confidence. Each cell gives the challenge that proves it.

I would protect svc_backup first because it is the only account that is both widely exposed and highly privileged. It appeared in four separate sources: SNMP gave its name as the system contact, LDAP showed that it runs the nightly NFS backup and belongs to it-admins, Finger showed that it has a login shell, and Active Directory confirmed that it is a Domain Admin. An attacker would not need to guess which account matters, because the network names it repeatedly. Other accounts such as root and msfadmin were also confirmed by more than one source, but they only affect Metasploitable, while svc_backup could give control of the whole domain. A matching name in different systems does not prove that they share one password, and I did not test any logins. Protecting it means removing it from Domain Admins, giving it a long unique password or a managed service account, removing its login shell, and hiding its name from SNMP and anonymous LDAP.

**Limitations:** Sources cover three logical hosts, so a shared name does **not** prove it is the same account or password. No login was attempted to test this. The accounts on Victim 2 were created for the lab.

**Recommended fix:** Use a unique account per system and review accounts that appear everywhere.

---

<a id="c23"></a>

### Challenge 23: DNS Cache Snooping

**Objective:** Find out which sites a DNS server's users visited recently.<br>
**Target:** Victim 2

```text
dig www.wikipedia.org @192.168.56.20 +norecurse   # before
dig www.wikipedia.org @192.168.56.20              # a client looks it up
dig www.wikipedia.org @192.168.56.20 +norecurse   # after
```

**Findings**

| Test | Status | Answers | TTL |
|---|:-:|:-:|---|
| Wikipedia, before anyone asked | NOERROR | 0 | - |
| Wikipedia, after a normal lookup | NOERROR | 2 | 86400 and 7 |
| The same, 6 seconds later | - | 2 | 86394 and 1 |
| `example.com`, not cached | NOERROR | 0 | - |
| `nosuchdomain-lab5-b03.org`, does not exist | NXDOMAIN | 0 | - |

An invented name under `example.com` returned NOERROR instead of NXDOMAIN. That zone is hosted by Cloudflare, so I repeated the test with an unregistered domain.

**Evidence**

<!-- AUTO:C23 -->
![Challenge 23: C23-1](evidence/screenshots/C23-1.png)

![Challenge 23: C23-2](evidence/screenshots/C23-2.png)

![Challenge 23: C23-3](evidence/screenshots/C23-3.png)

![Challenge 23: C23-4](evidence/screenshots/C23-4.png)

![Challenge 23: C23-5](evidence/screenshots/C23-5.png)

<details><summary>Raw output: <code>C23_cache-snooping.txt</code></summary>

~~~text
=== Challenge 23: cache-snooping ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:05:43 +0800

# 1. Not asked before: expect no answer section

$ dig www.wikipedia.org @192.168.56.20 +norecurse

; <<>> DiG 9.20.31-1-Debian <<>> www.wikipedia.org @192.168.56.20 +norecurse
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 17719
;; flags: qr ra; QUERY: 1, ANSWER: 0, AUTHORITY: 13, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: 35852f22936af7bb010000006b236da7cf33af052eb679c9 (good)
;; QUESTION SECTION:
;www.wikipedia.org.		IN	A

;; AUTHORITY SECTION:
.			3600000	IN	NS	J.ROOT-SERVERS.NET.
.			3600000	IN	NS	H.ROOT-SERVERS.NET.
.			3600000	IN	NS	K.ROOT-SERVERS.NET.
.			3600000	IN	NS	F.ROOT-SERVERS.NET.
.			3600000	IN	NS	C.ROOT-SERVERS.NET.
.			3600000	IN	NS	L.ROOT-SERVERS.NET.
.			3600000	IN	NS	I.ROOT-SERVERS.NET.
.			3600000	IN	NS	B.ROOT-SERVERS.NET.
.			3600000	IN	NS	E.ROOT-SERVERS.NET.
.			3600000	IN	NS	D.ROOT-SERVERS.NET.
.			3600000	IN	NS	G.ROOT-SERVERS.NET.
.			3600000	IN	NS	A.ROOT-SERVERS.NET.
.			3600000	IN	NS	M.ROOT-SERVERS.NET.

;; Query time: 0 msec
;; SERVER: 192.168.56.20#53(192.168.56.20) (UDP)
;; WHEN: Thu Dec 17 13:05:43 +08 2026
;; MSG SIZE  rcvd: 285
~~~

125 more lines in the [full file](evidence/raw/C23_cache-snooping.txt).

</details>
<!-- /AUTO:C23 -->

**Interpretation**

`+norecurse` clears the RD flag, which tells the server to answer only from what it already holds. An answer therefore means somebody asked for that name recently. The falling TTL confirms that it came from cache, and original TTL minus remaining TTL gives the time since the lookup.

A DNS server keeps the answers it looks up in a cache for a while, so it can reply faster next time. The +norecurse option tells the server to answer only from what it already holds, without looking anything up. If it returns an answer, somebody must have asked for that name recently, and if it returns nothing, nobody has. My test showed this clearly: www.wikipedia.org returned ANSWER: 0 before anyone asked, and ANSWER: 2 after a normal lookup. Six seconds later, the TTLs had fallen from 86400 to 86394 and from 7 to 1, which proves the answer came from the cache. An attacker who can query a company's DNS server this way could learn which websites and services its staff use, such as a particular bank, antivirus vendor, cloud provider or partner company, without ever touching their computers. That information could help in planning a targeted phishing email. The fix is to allow recursion and cache queries only from internal clients.

**Limitations:** I made the lookup myself. On a real network this shows that somebody asked, but not who. Shared and anycast resolvers blur this further.

**Recommended fix:** Allow recursion and cache queries only from internal clients.

---

<a id="c24"></a>

### Challenge 24: Wireshark OS Detection

**Objective:** Identify the OS from a captured SYN/ACK packet.<br>
**Target:** Victim 1

```text
sudo tcpdump -ni eth1 -w C24.pcap host 192.168.56.102 and tcp port 80
# Wireshark filter:
ip.src==192.168.56.102 && tcp.flags.syn==1 && tcp.flags.ack==1
```

**Findings**

| Packet | Sent in reply to | TTL | Window | MSS | Timestamps |
|:-:|---|:-:|:-:|:-:|:-:|
| 2 | `curl` | 64 | **5792** | 1460 | Yes |
| 12 | Nmap SYN scan | 64 | **5840** | 1460 | No |

**Evidence**

<!-- AUTO:C24 -->
![Challenge 24: C24-1](evidence/screenshots/C24-1.png)

![Challenge 24: C24-2](evidence/screenshots/C24-2.png)

![Challenge 24: C24-3](evidence/screenshots/C24-3.png)

<details><summary>Raw output: <code>C24_packet-fingerprint.txt</code></summary>

~~~text
=== Challenge 24: packet-fingerprint ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:50:05 +0800

# Capturing two connections to 192.168.56.102 on eth1

$ curl -s -o /dev/null -w 'HTTP %{http_code}\n' http://192.168.56.102/
HTTP 200

$ sudo nmap -sS -p80 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:50 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.00079s latency).

PORT   STATE SERVICE
80/tcp open  http
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 2.15 seconds

$ tshark -r evidence/pcap/C24.pcap -Y 'ip.src==192.168.56.102 && tcp.flags.syn==1 && tcp.flags.ack==1' -T fields -E header=y -e frame.number -e ip.src -e ip.ttl -e tcp.window_size_value -e tcp.options.mss_val -e tcp.options.timestamp.tsval
frame.number	ip.src	ip.ttl	tcp.window_size_value	tcp.options.mss_val	tcp.options.timestamp.tsval
2	192.168.56.102	64	5792	1460	148853
12	192.168.56.102	64	5840	1460	

# Now open evidence/pcap/C24.pcap in Wireshark for the screenshot.
~~~

[Open the file](evidence/raw/C24_packet-fingerprint.txt)

</details>
<!-- /AUTO:C24 -->

**Interpretation**

Linux 2.6 sizes its first window as four segments. With TCP timestamps a segment carries 1,448 bytes (4 x 1448 = 5792); without them it carries 1,460 (4 x 1460 = 5840). So curl and an Nmap SYN scan can show different windows from the **same** host.

The same host showed two window sizes because Linux 2.6 sets its first window to four times the amount of data one packet can carry, and that amount depends on the options the client asks for. curl asked for TCP timestamps, which use 12 bytes of each packet, so each packet carried 1,448 bytes and the window was 4 × 1,448 = 5,792. Nmap's SYN scan did not use timestamps, so each packet carried the full 1,460 bytes and the window was 4 × 1,460 = 5,840, the value the handout expects. Both replies had TTL 64, which points to Linux or Unix, and the window of four full segments is typical of older Linux 2.6 kernels. Together, these values agree with Nmap's guess of Linux 2.6.9 to 2.6.33 in Challenge 17. This shows that a single packet value should not be read alone: window size depends on the client and on kernel tuning, so it is only reliable when read together with TTL, MSS and the TCP options.

**Limitations:** Window size depends on the client's options and on kernel tuning, so it must be read together with TTL and MSS.

**Recommended fix:** Low risk alone; a normalising firewall can mask these values.

---

<a id="c25"></a>

### Challenge 25: IKE Scan VPN Fingerprinting

**Objective:** Find which encryption and authentication a VPN accepts.<br>
**Target:** Victim 2

```text
sudo ike-scan -M 192.168.56.20                          # IKEv1, default
sudo ike-scan -M --trans=7/256,2,1,14 192.168.56.20    # IKEv1, AES-256 / PSK / group 14
sudo ike-scan -M --trans=7/128,2,1,2 192.168.56.20     # IKEv1, AES-128 / PSK / group 2
sudo ike-scan -M --trans=7/256,2,3,14 192.168.56.20    # IKEv1, RSA
sudo ike-scan --ikev2 192.168.56.20                    # IKEv2
```

**Findings**

- **IKEv1 was refused.** All four IKEv1 tests returned `INVALID_MAJOR_VERSION`.
- **IKEv2 returned a handshake:**

| Setting | Value |
|---|---|
| Encryption | AES-CBC, 256-bit |
| Integrity | HMAC-SHA1-96 |
| PRF | HMAC-SHA1 |
| Key exchange | Group 2 (modp1024) |

**Evidence**

<!-- AUTO:C25 -->
![Challenge 25: C25-1](evidence/screenshots/C25-1.png)

![Challenge 25: C25-2](evidence/screenshots/C25-2.png)

<details><summary>Raw output: <code>C25_ike.txt</code></summary>

~~~text
=== Challenge 25: ike ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:07:44 +0800

$ sudo ike-scan -M 192.168.56.20
Starting ike-scan 1.9.6 with 1 hosts (http://www.nta-monitor.com/tools/ike-scan/)
192.168.56.20	Notify message 5 (INVALID_MAJOR_VERSION)
	HDR=(CKY-R=0000000000000000, IKEv2, flags=0x28)

Ending ike-scan 1.9.6: 1 hosts scanned in 0.019 seconds (52.31 hosts/sec).  0 returned handshake; 1 returned notify

# Ask for AES-256 / SHA1 / PSK / group 14

$ sudo ike-scan -M --trans=7/256,2,1,14 192.168.56.20
Starting ike-scan 1.9.6 with 1 hosts (http://www.nta-monitor.com/tools/ike-scan/)
192.168.56.20	Notify message 5 (INVALID_MAJOR_VERSION)
	HDR=(CKY-R=0000000000000000, IKEv2, flags=0x28)

Ending ike-scan 1.9.6: 1 hosts scanned in 0.008 seconds (129.02 hosts/sec).  0 returned handshake; 1 returned notify

# Ask for AES-128 / SHA1 / PSK / group 2

$ sudo ike-scan -M --trans=7/128,2,1,2 192.168.56.20
Starting ike-scan 1.9.6 with 1 hosts (http://www.nta-monitor.com/tools/ike-scan/)
192.168.56.20	Notify message 5 (INVALID_MAJOR_VERSION)
	HDR=(CKY-R=0000000000000000, IKEv2, flags=0x28)

Ending ike-scan 1.9.6: 1 hosts scanned in 0.008 seconds (117.90 hosts/sec).  0 returned handshake; 1 returned notify

# Control test: RSA signature authentication

$ sudo ike-scan -M --trans=7/256,2,3,14 192.168.56.20
Starting ike-scan 1.9.6 with 1 hosts (http://www.nta-monitor.com/tools/ike-scan/)
192.168.56.20	Notify message 5 (INVALID_MAJOR_VERSION)
	HDR=(CKY-R=0000000000000000, IKEv2, flags=0x28)

Ending ike-scan 1.9.6: 1 hosts scanned in 0.010 seconds (103.20 hosts/sec).  0 returned handshake; 1 returned notify
Starting ike-scan 1.9.6 with 1 hosts (http://www.nta-monitor.com/tools/ike-scan/)
192.168.56.20	IKEv2 SA_INIT Handshake returned HDR=(CKY-R=a0dfd6cfc339c08f, IKEv2) SA=(Encr=AES_CBC,KeyLength=256 Integ=HMAC_SHA1_96 Prf=HMAC_SHA1 DH_Group=2:modp1024) KeyExchange(132 bytes) Nonce(32 bytes) Notification(4 bytes) Notification(4 bytes)

~~~

1 more lines in the [full file](evidence/raw/C25_ike.txt).

</details>
<!-- /AUTO:C25 -->

**Interpretation**

`Handshake returned` means that the gateway accepted the proposal and shows the settings it chose. `INVALID_MAJOR_VERSION` means that a VPN is there but does not speak that version of IKE.

The weakest setting is the key exchange, Diffie-Hellman group 2 (modp1024). The two ends of the VPN use it to agree on the secret keys that protect the tunnel, and 1,024-bit groups are now considered too small, so a well-funded attacker who records the traffic might one day recover those keys. Strong AES-256 encryption does not make up for this, because the encryption is only as safe as the key exchange that created its keys. HMAC-SHA1 is also old, though less urgent. Refusing IKEv1 is a good thing because IKEv1 is older and more complex, and its pre-shared-key mode can leak information that helps attackers test password guesses offline. Every IKEv1 test, including the RSA test, returned INVALID_MAJOR_VERSION, which shows that the gateway only speaks IKEv2. The fix is to remove group 2 and use group 14 or higher, or elliptic-curve groups, with SHA-256 and certificates instead of a pre-shared key.

**Limitations:** An IKEv2 first reply does not show whether the VPN uses a pre-shared key or certificates. This one uses a pre-shared key, which I know only because I built it. It was first configured for IKEv1 and changed to IKEv2 when that was refused. No key was attacked.

**Recommended fix:** Use Diffie-Hellman group 14 or higher and SHA-256; keep IKEv1 disabled.

---

<a id="c26"></a>

### Challenge 26: Full Enumeration Profile

**Objective:** Combine everything into one target profile.<br>
**Target:** All hosts

```text
sudo nmap -sS -sV -O -p- -T4 192.168.56.102
sudo nmap -sS -sV -O -T4 192.168.56.20
sudo nmap -sS -sV -T4 192.168.56.30
sudo nmap -sU --top-ports 30 192.168.56.102 192.168.56.20
```

**Findings**

**Victim 1 has 30 open TCP ports.** The wider the scan, the more it found:

| Scan | Ports checked | Open |
|---|:-:|:-:|
| Challenge 2, `-F` | 100 | 18 |
| Challenge 16, default | 1,000 | 23 |
| This scan, `-p-` | 65,535 | **30** |

Seven ports were found only here: 3632 (distccd), 6697 (UnrealIRCd), 8787 (Ruby DRb), 35979 (Java RMI), 40130 (mountd), 51288 (nlockmgr) and 51516 (status). The last three match the `rpcinfo` ports in Challenge 19.

Victim 2 (`192.168.56.20`) has 4 of the default 1,000 TCP ports open: 22, 53, 79 and 389.

**The domain controller (`192.168.56.30`) has 15 open TCP ports:** 22, 53, 79, 88, 135, 139, 389, 445, 464, 636, 3268, 3269 and 49152 to 49154. Kerberos (88), LDAP (389, 636), password changes (464) and the Global Catalog (3268, 3269) identify its role.

| UDP scan, 30 ports each | Confirmed open |
|---|---|
| Victim 1 | 53 (DNS), 111 (RPC), 137 (NetBIOS) |
| Victim 2, `192.168.56.20` | 53 (DNS), 123 (NTP), 161 (SNMP), 500 (IKE) |

Ports marked `open|filtered` gave no reply, so they are not counted as open.

<!-- AUTO:PROFILE -->
| # | Section | Evidence | Screenshots |
|:-:|---|---|:-:|
| 1 | Open ports | [C2](#c2) ✅ [C26](#c26) ✅ | 7 |
| 2 | OS fingerprint | [C5](#c5) ✅ [C17](#c17) ✅ [C24](#c24) ✅ | 9 |
| 3 | Service versions | [C9](#c9) ✅ [C16](#c16) ✅ | 5 |
| 4 | SMB users and shares | [C1](#c1) ✅ [C11](#c11) ✅ [C12](#c12) ✅ | 10 |
| 5 | DNS architecture | [C3](#c3) ✅ [C15](#c15) ✅ [C20](#c20) ✅ [C23](#c23) ✅ | 12 |
| 6 | LDAP users and groups | [C6](#c6) ✅ [C21](#c21) ✅ | 7 |
| 7 | NFS exports | [C13](#c13) ✅ | 2 |
| 8 | SNMP information | [C4](#c4) ✅ [C14](#c14) ✅ | 7 |
| 9 | NTP topology | [C8](#c8) ✅ [C28](#c28) ✅ | 2 |
| 10 | RPC services | [C19](#c19) ✅ | 1 |
<!-- /AUTO:PROFILE -->

**Evidence**

<!-- AUTO:C26 -->
![Challenge 26: C26-1](evidence/screenshots/C26-1.png)

![Challenge 26: C26-2](evidence/screenshots/C26-2.png)

![Challenge 26: C26-3](evidence/screenshots/C26-3.png)

![Challenge 26: C26-4](evidence/screenshots/C26-4.png)

![Challenge 26: C26-5](evidence/screenshots/C26-5.png)

<details><summary>Raw output: <code>C26_full-profile.txt</code></summary>

~~~text
=== Challenge 26: full-profile ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:13:36 +0800

$ sudo nmap -sS -sV -O -p- -T4 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 13:13 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.0010s latency).
Not shown: 65505 closed tcp ports (reset)
PORT      STATE SERVICE     VERSION
21/tcp    open  ftp         vsftpd 2.3.4
22/tcp    open  ssh         OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
23/tcp    open  telnet      Linux telnetd
25/tcp    open  smtp        Postfix smtpd
53/tcp    open  domain      ISC BIND 9.4.2
80/tcp    open  http        Apache httpd 2.2.8 ((Ubuntu) DAV/2)
111/tcp   open  rpcbind     2 (RPC #100000)
139/tcp   open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
445/tcp   open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
512/tcp   open  exec        netkit-rsh rexecd
513/tcp   open  login       OpenBSD or Solaris rlogind
514/tcp   open  shell       Netkit rshd
1099/tcp  open  java-rmi    GNU Classpath grmiregistry
1524/tcp  open  bindshell   Metasploitable root shell
2049/tcp  open  nfs         2-4 (RPC #100003)
2121/tcp  open  ftp         ProFTPD 1.3.1
3306/tcp  open  mysql       MySQL 5.0.51a-3ubuntu5
3632/tcp  open  distccd     distccd v1 ((GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4))
5432/tcp  open  postgresql  PostgreSQL DB 8.3.0 - 8.3.7
5900/tcp  open  vnc         VNC (protocol 3.3)
6000/tcp  open  X11         (access denied)
6667/tcp  open  irc         UnrealIRCd
6697/tcp  open  irc         UnrealIRCd
8009/tcp  open  ajp13       Apache Jserv (Protocol v1.3)
8180/tcp  open  http        Apache Tomcat/Coyote JSP engine 1.1
8787/tcp  open  drb         Ruby DRb RMI (Ruby 1.8; path /usr/lib/ruby/1.8/drb)
35979/tcp open  java-rmi    GNU Classpath grmiregistry
40130/tcp open  mountd      1-3 (RPC #100005)
51288/tcp open  nlockmgr    1-4 (RPC #100021)
51516/tcp open  status      1 (RPC #100024)
~~~

167 more lines in the [full file](evidence/raw/C26_full-profile.txt).

</details>
<!-- /AUTO:C26 -->

**Interpretation**

Scanning all 65,535 TCP ports finds services on unusual ports that the default scans skip. Two labels also needed checking. Nmap reported `Anonymous bind OK` on the domain controller, but Challenge 6 showed that anonymous searches are refused. It also reported `Microsoft Windows RPC`, although the host is Samba on Linux.

**Profile of Victim 1 (Metasploitable 2, 192.168.56.102)**


|**What it is**|	An old Ubuntu server running Linux 2.6, with 30 open TCP ports|
|---|---|
|**Role**|	An all-in-one server: file sharing (FTP, SMB, NFS), web (Apache, Tomcat), mail (Postfix), DNS and two databases|
|**Weakest point 1**|	NFS shares the whole disk (/) with every host (Challenge 13)|
|**Weakest point 2**|	Port 1524 is labelled as a root shell, and vsftpd 2.3.4 is linked to CVE-2011-2523 (Challenges 9 and 16)|
|**Weakest point 3**|	Samba lists 35 users without a password and has no password rules (Challenge 12)|

The UDP scan was worth doing because some important services only use UDP, so TCP scans cannot see them. On Victim 2, it found NTP (123), SNMP (161) and the IKE VPN (500), and none of these appeared in any TCP scan, even though SNMP gave away the most useful username in the lab. On Victim 1, it confirmed DNS, RPC and NetBIOS. UDP scanning is slow and many ports show open|filtered because they do not reply, so I only counted ports that clearly answered as open.

**Limitations:** Only Victim 1 was scanned on all TCP ports. UDP covered 30 ports because it is slow. I did not connect to port 1524, so the "root shell" label is unconfirmed.

**Recommended fix:** See the risk summary above.

---

<a id="c27"></a>

### Challenge 27: IPv6 Discovery

**Objective:** Find hosts and services reachable over IPv6.<br>
**Target:** Victims 1 and 2

```text
ping -6 ff02::1%eth1
ip -6 neigh show
sudo nmap -6 -O fe80::a00:27ff:feba:d448%eth1
```

**Findings**

- Three IPv6 nodes answered the multicast ping: Kali, Victim 1 and Victim 2.
- Metasploitable is `fe80::a00:27ff:feba:d448`, matched by its MAC address `08:00:27:ba:d4:48`.
- It has **4 open ports over IPv6**: 22, 53, 2121 and 5432, compared with 23 in the same default scan over IPv4.
- Nmap found no OS match over IPv6.

**Evidence**

<!-- AUTO:C27 -->
![Challenge 27: C27-1](evidence/screenshots/C27-1.png)

![Challenge 27: C27-2](evidence/screenshots/C27-2.png)

<details><summary>Raw output: <code>C27_ipv6.txt</code></summary>

~~~text
=== Challenge 27: ipv6 ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:07:45 +0800

$ ping -6 -c 3 ff02::1%eth1
PING ff02::1%eth1 (ff02::1%eth1) 56 data bytes
64 bytes from fe80::5f6:d9fd:63d8:e4ad%eth1: icmp_seq=1 ttl=64 time=0.028 ms
64 bytes from fe80::f8f4:9501:3592:23d6%eth1: icmp_seq=1 ttl=64 time=1.25 ms
64 bytes from fe80::a00:27ff:feba:d448%eth1: icmp_seq=1 ttl=64 time=1.74 ms
64 bytes from fe80::5f6:d9fd:63d8:e4ad%eth1: icmp_seq=2 ttl=64 time=0.033 ms
64 bytes from fe80::f8f4:9501:3592:23d6%eth1: icmp_seq=2 ttl=64 time=1.07 ms
64 bytes from fe80::a00:27ff:feba:d448%eth1: icmp_seq=2 ttl=64 time=1.07 ms
64 bytes from fe80::5f6:d9fd:63d8:e4ad%eth1: icmp_seq=3 ttl=64 time=0.034 ms

--- ff02::1%eth1 ping statistics ---
3 packets transmitted, 3 received, +4 duplicates, 0% packet loss, time 2006ms
rtt min/avg/max/mdev = 0.028/0.745/1.743/0.652 ms

$ ip -6 neigh show dev eth1
fd00:56::20 lladdr 08:00:27:cc:31:30 STALE 
fe80::a00:27ff:feba:d448 lladdr 08:00:27:ba:d4:48 DELAY 
fe80::f8f4:9501:3592:23d6 lladdr 08:00:27:cc:31:30 DELAY 

# Metasploitable's MAC 08:00:27:ba:d4:48 matches fe80::a00:27ff:feba:d448

$ sudo nmap -6 -O fe80::a00:27ff:feba:d448%eth1
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 13:07 +0800
Nmap scan report for fe80::a00:27ff:feba:d448
Host is up (0.00035s latency).
Not shown: 996 closed tcp ports (reset)
PORT     STATE SERVICE
22/tcp   open  ssh
53/tcp   open  domain
2121/tcp open  ccproxy-ftp
5432/tcp open  postgresql
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)
No OS matches for host (If you know what OS is running on it, see https://nmap.org/submit/ ).
TCP/IP fingerprint:
OS:SCAN(V=7.993%E=6%D=12/17%OT=22%CT=1%CU=%PV=Y%DS=1%DC=D%G=Y%M=080027%TM=
OS:6B236E29%P=x86_64-pc-linux-gnu)S1(P=6000{4}280640XX{32}0016a4ff1b495256
~~~

66 more lines in the [full file](evidence/raw/C27_ipv6.txt).

</details>
<!-- /AUTO:C27 -->

**Interpretation**

`ff02::1` reaches every IPv6 node on the link. A link-local `fe80::` address exists even when nobody configured IPv6. The neighbour table links it to the IPv4 host by MAC address.

An IPv4-only firewall would miss the four services that Metasploitable offers over IPv6: SSH (22), DNS (53), ProFTPD (2121) and the PostgreSQL database (5432). Rules written only for IPv4 addresses do not apply to IPv6 traffic, so these services would stay reachable even if the administrator believed they were blocked. IPv6 is also easy to overlook because the link-local fe80:: address is created automatically, even when nobody has configured IPv6. The address fe80::a00:27ff:feba:d448 reveals the hardware because it was built from the network card's MAC address, 08:00:27:ba:d4:48, using the EUI-64 method: the MAC is split in half, ff:fe is inserted in the middle, and one bit of the first byte is flipped (08 becomes 0a). The first part, 08:00:27, belongs to VirtualBox network cards, so the address alone shows that the host is a VirtualBox VM. The fix is to apply the same firewall rules to IPv6, or to disable IPv6 where it is not used.

**Limitations:** Link-local addresses work only on the same segment. Nmap has fewer IPv6 fingerprints, so OS guesses are weaker.

**Recommended fix:** Mirror firewall rules for IPv6, or disable it where unused.

---

<a id="c28"></a>

### Challenge 28: NTP Trace

**Objective:** Follow the time source chain upwards.<br>
**Target:** Kali to Victim 2 to the internet

```text
ntptrace 127.0.0.1
ntptrace 192.168.56.20
```

**Findings**

```text
Kali (stratum 4)
  -> 192.168.56.20, Victim 2 (stratum 3)
       -> 47.254.196.78 (stratum 2, seen as the reference ID in Challenge 8)
```

`ntptrace` itself showed the first two hops and then stopped.

**Evidence**

<!-- AUTO:C28 -->
![Challenge 28: C28](evidence/screenshots/C28.png)

<details><summary>Raw output: <code>C28_ntptrace.txt</code></summary>

~~~text
=== Challenge 28: ntptrace ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:08:01 +0800

$ ntpq -pn 127.0.0.1
     remote           refid      st t when poll reach   delay   offset   jitter
===============================================================================
*192.168.56.20   47.254.196.78    3 u    5   64  377   0.6329 -70.2699  20.8410

$ ntptrace 127.0.0.1
localhost: stratum 4, offset -0.070270, synch distance 0.243898
192.168.56.20: stratum 3, offset -0.035232, synch distance 0.112940

$ ntptrace 192.168.56.20
192.168.56.20: stratum 3, offset -0.035232, synch distance 0.113255
~~~

[Open the file](evidence/raw/C28_ntptrace.txt)

</details>
<!-- /AUTO:C28 -->

**Interpretation**

Each hop is one stratum further from the reference clock. Kali was set to sync from Victim 2, so the chain has at least two visible hops.

Each hop is one step further from the reference clock, so its stratum number goes down by one. Kali (stratum 4) gets its time from Victim 2 (stratum 3), which shows that Victim 2 acts as the time server for the lab network. Victim 2 in turn uses 47.254.196.78 (stratum 2), an internet time server seen as its reference ID in Challenge 8, which itself is synchronised to a stratum 1 server with a direct reference clock such as GPS. The trace shows how time flows through the network and which machine others depend on, so an attacker would learn that disturbing Victim 2's time would affect every client below it. The trace probably stopped at Victim 2 because public time servers usually ignore the control queries that ntptrace sends, to protect themselves from abuse. The output does not say why it stopped, so this is the most likely reason rather than a confirmed one. The fix is to restrict these queries with noquery and to use authenticated time (NTS) so clients can trust their source.

**Limitations:** Public servers commonly ignore these queries, which is the likely reason the trace stopped, but the output does not confirm it.

**Recommended fix:** Restrict queries with `noquery`; use authenticated time (NTS).

---

<a id="c29"></a>

### Challenge 29: SMTP Enumeration via Nmap

**Objective:** Automate SMTP user checks and test for open relay.<br>
**Target:** Victim 1

```text
nmap -p25 --script=smtp-enum-users 192.168.56.102
nmap -p25 --script=smtp-open-relay 192.168.56.102
smtp-user-enum -M VRFY -U wordlists/users.txt -t 192.168.56.102
```

**Findings**

- Nmap's `smtp-enum-users` found **no accounts**, with the default methods or with VRFY only.
- `smtp-user-enum` confirmed **8 of 10** names: `root`, `msfadmin`, `service`, `user`, `postgres`, `ftp`, `mysql` and `daemon`. It did not confirm `admin` or the invented `nosuchuser123`.
- The server is **not an open relay**; all of Nmap's relay tests failed.

**Evidence**

<!-- AUTO:C29 -->
![Challenge 29: C29-1](evidence/screenshots/C29-1.png)

![Challenge 29: C29-2](evidence/screenshots/C29-2.png)

<details><summary>Raw output: <code>C29_smtp-nse.txt</code></summary>

~~~text
=== Challenge 29: smtp-nse ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 11:50:20 +0800

$ nmap -p25 --script=smtp-enum-users --script-args userdb=wordlists/users.txt 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:50 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.00099s latency).

PORT   STATE SERVICE
25/tcp open  smtp
| smtp-enum-users: 
|_  Couldn't find any accounts
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 2.27 seconds

$ nmap -p25 --script=smtp-enum-users --script-args 'smtp-enum-users.methods={VRFY},userdb=wordlists/users.txt' 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:50 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.00090s latency).

PORT   STATE SERVICE
25/tcp open  smtp
| smtp-enum-users: 
|_  Couldn't find any accounts
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 2.20 seconds

$ nmap -p25 --script=smtp-open-relay 192.168.56.102
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-17 11:50 +0800
Nmap scan report for 192.168.56.102 (192.168.56.102)
Host is up (0.00099s latency).

PORT   STATE SERVICE
25/tcp open  smtp
|_smtp-open-relay: Server doesn't seem to be an open relay, all tests failed
MAC Address: 08:00:27:BA:D4:48 (Oracle VirtualBox virtual NIC)

~~~

33 more lines in the [full file](evidence/raw/C29_smtp-nse.txt).

</details>
<!-- /AUTO:C29 -->

**Interpretation**

An open relay forwards mail for strangers and is abused for spam and phishing. The word list includes an invented name to catch false positives.

My manual test in Challenge 7 shows that smtp-user-enum was right and Nmap's smtp-enum-users script was wrong. When I typed the commands myself, the server answered 252 for the real users root and msfadmin and 550 User unknown for the invented nosuchuser123, which proves that it does reveal which accounts exist. smtp-user-enum found the same pattern: it confirmed 8 of the 10 names, including root and msfadmin, and did not confirm the invented user, so it gave no false positive. Nmap reported no accounts at all, probably because it expects a 250 reply and did not count 252 as a match. This is the same lesson as Challenge 11: an empty result from one tool does not prove a system is secure, and a simple manual test is the best way to decide between tools that disagree. The open relay test was a good result, because the server refused to forward mail for outsiders.

**Limitations:** Only finds names in the word list. Scripts may misread a server's reply codes, which is why the manual test matters.

**Recommended fix:** Disable VRFY and allow relaying only for authenticated users.

---

<a id="c30"></a>

### Challenge 30: Final CTF Enumeration

**Objective:** Score the lab against every category in the brief.<br>
**Target:** All hosts

```text
python3 tools/report.py scorecard
```

**Findings**

**All 13 categories were confirmed.** The brief asks for at least 10.

The scored table is at the top of this report: [Results scorecard](#results-scorecard).

**Evidence**

<!-- AUTO:C30 -->
![Challenge 30: C30](evidence/screenshots/C30.png)

<details><summary>Raw output: <code>C30_ctf.txt</code></summary>

~~~text
=== Challenge 30: ctf ===
Operator: ALYA KZ | Class: B03
Host: kali | 2026-12-17 13:58:03 +0800
**13 of 13 categories confirmed** (full marks need at least 10).

| # | Category | Result | Evidence |
|:-:|---|---|---|
| 1 | OS identified as Linux | ✅ Confirmed | [C17](evidence/raw/C17_os-detection.txt) |
| 2 | Dozens of open ports | ✅ Confirmed (30 TCP ports) | [C26](evidence/raw/C26_full-profile.txt) |
| 3 | SMB null/guest session | ✅ Confirmed | [C12](evidence/raw/C12_enum4linux.txt) |
| 4 | SNMP `public` string | ✅ Confirmed | [C4](evidence/raw/C04_snmpwalk.txt) |
| 5 | DNS zone transfer | ✅ Confirmed | [C15](evidence/raw/C15_zone-transfer.txt) |
| 6 | LDAP anonymous bind | ✅ Confirmed | [C6](evidence/raw/C06_ldap-anonymous.txt) |
| 7 | NFS export open to all | ✅ Confirmed | [C13](evidence/raw/C13_nfs.txt) |
| 8 | SMTP VRFY confirms users | ✅ Confirmed | [C7](evidence/raw/C07_smtp-vrfy.txt) |
| 9 | IKE VPN reveals its crypto | ✅ Confirmed | [C25](evidence/raw/C25_ike.txt) |
| 10 | IPv6 responding | ✅ Confirmed | [C27](evidence/raw/C27_ipv6.txt) |
| 11 | NTP exposes its peers | ✅ Confirmed | [C8](evidence/raw/C08_ntp.txt) |
| 12 | RPC services listed | ✅ Confirmed | [C19](evidence/raw/C19_rpcinfo.txt) |
| 13 | Finger exposes accounts | ✅ Confirmed | [C18](evidence/raw/C18_finger.txt) |
~~~

[Open the file](evidence/raw/C30_ctf.txt)

</details>
<!-- /AUTO:C30 -->

**Interpretation**

Each result is decided by a pattern match on the saved raw output, and links to the file that proves it.

Taken together, the findings suggest a path from no access at all to control of the domain. First, an attacker could map the network without any password: the DNS zone transfer and NSEC walk name every host, SNMP and the full port scans show which services run where, and SNMP points to svc_backup as an account worth targeting. Second, they could build a list of real usernames from SMB, SMTP, LDAP and Finger, and Samba's empty password policy suggests some of those passwords may be weak. Third, the weaknesses on Metasploitable, such as the NFS export of the whole disk and the outdated services, could give a foothold on that host. Finally, because svc_backup is a Domain Admin, getting its password from anywhere would give control of the whole domain.

I did not carry out any of these steps. No password was guessed, no share was mounted, and no exploit was run. This path is only my reading of the enumeration results.

The path can be broken at several points, and the most effective fixes are the ones that cut it earliest: restrict zone transfers and SNMP to stop the mapping, block anonymous SMB, LDAP and Finger to stop the username list, remove the NFS export of /, and take svc_backup out of Domain Admins so that one stolen password cannot reach the whole domain.

**Limitations:** Two victims were used because Metasploitable 2 does not offer every service, and Victim 2 was misconfigured on purpose. The handout lists 11 categories but scores out of 13, so RPC and Finger were added.

**Recommended fix:** See the risk summary above.

---

## Where the results differed from the handout

| Challenge | Handout | What I observed |
|:-:|---|---|
| [3](#c3) | `dig ANY` shows the records | Cloudflare returned only `HINFO "RFC8482"`, so each type had to be queried separately |
| [7](#c7) | 252 means a hardened server | Real users got 252 and an invented user got 550, so users can still be identified |
| [20](#c20) | `nmap --script dns-nsec-enum <domain>` | I ran the script against the name server on port 53 and gave the zone as an argument |
| [23](#c23) | NXDOMAIN means not cached | Uncached names returned NOERROR with no answer; NXDOMAIN appeared only for a name that does not exist |
| [24](#c24) | Window size 5840 | The same host sent 5792 with TCP timestamps and 5840 without |

## Overall limitations

- **Windows attacker outside VirtualBox.** The Windows VM could not be installed, so the Windows steps were run from my laptop over the same host-only network.
- **Lab conditions.** One small network with no firewall, IDS or real users. Results would be slower and less complete on a real network.
- **Deliberate weaknesses.** Both victims are insecure by design, so the number of findings says nothing about typical systems.
- **One point in time.** Results describe the hosts when they were scanned.
- **No exploitation.** Version matches are leads that still need validation.
- **Logical hosts.** The services box and the domain controller are two addresses on one VM, so they share a kernel and a MAC address, and some services may appear on both.

## Conclusion

This lab showed that enumeration is a chain, where each result points to the next step. The technique that told me most was SNMP with the default public string, because one query revealed the operating system, the network cards, a real username and every running service, which then guided the LDAP, DNS, NTP, Finger, VPN and Active Directory challenges. Other results linked in the same way: the NetBIOS <20> suffix led to SMB, rpcinfo led to the NFS export of the whole disk, and the name svc_backup kept appearing until Active Directory showed that it was a Domain Admin. The most important lesson was not to trust a single tool. Nmap listed no users in Challenges 11 and 29, while enum4linux found 35 and smtp-user-enum found 8, and in Challenge 17 Nmap was 94% sure of a kernel version that SNMP and NTP proved wrong. Checking each important finding with a second tool, a manual test or a control test made my results more reliable, and showed me that an empty or confident answer can still be wrong.

## References

1. IKB21403 Vulnerability Analysis, Chapter 5: Enumeration lab handout.
2. Nmap NSE documentation, <https://nmap.org/nsedoc/>
3. RFC 5321, Simple Mail Transfer Protocol (reply codes 250, 252 and 550), <https://www.rfc-editor.org/rfc/rfc5321>
4. RFC 8482, Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY, <https://www.rfc-editor.org/rfc/rfc8482>
5. RFC 4034, Resource Records for the DNS Security Extensions (NSEC), <https://www.rfc-editor.org/rfc/rfc4034>
6. windapsearch, <https://github.com/ropnop/windapsearch>
7. MITRE ATT&CK, <https://attack.mitre.org/>
8. Metasploitable 2, <https://www.vulnhub.com/entry/metasploitable-2,29/>
