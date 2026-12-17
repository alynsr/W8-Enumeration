#!/usr/bin/env python3
"""Turns saved evidence into report sections. Standard library only.

  report.py build         put evidence, screenshots, correlation and scorecard in README.md
  report.py check         list everything still missing before submission
  report.py correlation   print the Challenge 22 table
  report.py scorecard     print the Challenge 30 table

Every row comes from files in evidence/raw/. Nothing is filled in without evidence.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW, SHOTS, README = ROOT / "evidence/raw", ROOT / "evidence/screenshots", ROOT / "README.md"
MAX_LINES = 40


def files(n):
    return sorted(RAW.glob(f"C{n:02d}_*.txt"))


def text(n):
    return "\n".join(f.read_text(errors="replace") for f in files(n)).replace("\r", "")


def shots(n):
    ok = {".png", ".jpg", ".jpeg"}
    return sorted(p for p in SHOTS.glob(f"C{n:02d}*") if p.suffix.lower() in ok)


def users():
    """username -> {source: challenge number}"""
    found = {}

    def add(source, n, names):
        for name in names:
            found.setdefault(name.strip().lower(), {}).setdefault(source, n)

    add("SMB", 12, re.findall(r"^user:\[([^\]]+)\] rid:", text(12), re.M))
    add("SMB", 11, re.findall(r"\\([\w.$-]+) \(RID: \d+\)", text(11)))
    add("SMTP", 7, re.findall(r"^25[02] (?:\d\.\d\.\d )?<?([\w-]+)>?\s*$", text(7), re.M))
    add("SMTP", 29, re.findall(r"^\S+: ([\w.-]+) exists", text(29), re.M))
    add("LDAP", 6, re.findall(r"^uid: (\S+)", text(6), re.M))
    add("AD", 21, re.findall(r"userPrincipalName: ([^@\s]+)@", text(21)))
    add("AD", 21, re.findall(r"^sAMAccountName: (\S+)", text(21), re.M))
    add("SNMP", 4, re.findall(r'(?:sysContact\.0|1\.3\.6\.1\.2\.1\.1\.4\.0|3\.6\.1\.2\.1\.1\.4\.0) = STRING: "?([\w.-]+)', text(4)))
    add("Finger", 18, re.findall(r"^Login: (\S+)", text(18), re.M))
    return found


def groups():
    """Groups proved by evidence: OpenLDAP groupOfNames and AD Domain Admins."""
    out = {}
    for block in re.split(r"\n\s*\n", text(6)):
        cn = re.search(r"^cn: (.+)", block, re.M)
        for m in re.findall(r"^member: uid=([^,]+)", block, re.M):
            out.setdefault(m.lower(), set()).add(f"{cn[1].strip()} (LDAP)" if cn else "LDAP group")
    for m in re.findall(r"^sAMAccountName: (\S+)", text(21), re.M):
        out.setdefault(m.lower(), set()).add("Domain Admins (AD)")
    return out


SOURCES = ["SMB", "SMTP", "LDAP", "AD", "SNMP", "Finger"]


def correlation():
    found, grp = users(), groups()
    if not found:
        return "_No usernames found in the evidence yet. Run challenges 4, 6, 7, 11, 12, 18, 21 and 29 first._"
    used = [s for s in SOURCES if any(s in v for v in found.values())]
    rows = sorted(found.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    multi = [r for r in rows if len(r[1]) > 1]
    single = [r for r in rows if len(r[1]) == 1]
    out = [f"**{len(found)} usernames from {len(used)} sources ({', '.join(used)}). "
           f"{len(multi)} appear in more than one source.**", "",
           "| Username | " + " | ".join(used) + " | Group | Sources |",
           "|---|" + ":-:|" * len(used) + "---|:-:|"]
    for name, src in multi:
        cells = [f"C{src[s]}" if s in src else "" for s in used]
        out.append(f"| `{name}` | " + " | ".join(cells) + f" | {', '.join(sorted(grp.get(name, []))) or '-'} | {len(src)} |")
    if single:
        by = {}
        for name, src in single:
            s = next(iter(src))
            by.setdefault(s, []).append(f"`{name}`")
        out += ["", "Seen in one source only: " + "; ".join(f"**{s}** {', '.join(v)}" for s, v in by.items()) + "."]
    return "\n".join(out)


def _ports():
    """Most open TCP ports on any single host (hosts are never added together)."""
    body = text(26) or text(16) or text(2)
    return max(len(set(re.findall(r"^(\d+)/tcp\s+open\b", h, re.M))) for h in body.split("Nmap scan report for"))


# name, challenge, pattern that proves it, severity, why it matters, fix, ATT&CK technique
CATS = [
    ("OS identified as Linux", 17, r"(OS details|Running[^:]*|Aggressive OS guesses): .*Linux", "Info", "Narrows the search for matching exploits", "Filter unneeded ports so fingerprinting has less to work with", "T1082"),
    ("Dozens of open ports", 26, None, "High", "Each service is another way in", "Disable unused services; default-deny host firewall", "T1046"),
    ("SMB null/guest session", 12, r"allows sessions using username '', password ''|^user:\[", "High", "Users and shares are listed with no password", "`restrict anonymous = 2`, `map to guest = never`, disable SMB1", "T1087, T1135"),
    ("SNMP `public` string", 4, r"(?:sysName|1\.3\.6\.1\.2\.1\.1\.5|\.1\.1\.5)\.0 = STRING", "High", "Host, interface and process details are readable", "SNMPv3 with authPriv; restrict by source address", "T1602.001"),
    ("DNS zone transfer", 15, r"vuln\.lab\.?\s+\d+\s+IN\s+SOA", "Medium", "Gives away the full internal host list", "`allow-transfer` to secondary servers only, with TSIG", "T1590.002"),
    ("LDAP anonymous bind", 6, r"^dn: uid=", "High", "The user directory is readable by anyone", "Set `olcDisallows: bind_anon` and require authentication", "T1087.002"),
    ("NFS export open to all", 13, r"^/\S*\s+(\*|\(everyone\))", "Critical", "Any host can mount the export", "Export named hosts only; `root_squash`; never export `/`", "T1135"),
    ("SMTP VRFY confirms users", 7, r"^25[02] (?:\d\.\d\.\d )?<?(?:root|msfadmin)>?", "Medium", "Valid usernames feed password attacks", "`disable_vrfy_command = yes`", "T1087"),
    ("IKE VPN reveals its crypto", 25, r"Handshake returned[\s\S]{0,300}?Enc", "Medium", "Reveals VPN crypto; weak groups are accepted", "Group 14 or higher, SHA-256; keep IKEv1 disabled", "T1046"),
    ("IPv6 responding", 27, r"Nmap scan report for (?:fe80|fd)[\s\S]*?/tcp\s+open", "Medium", "Often missed by IPv4-only firewall rules", "Apply matching IPv6 rules, or disable IPv6 if unused", "T1018"),
    ("NTP exposes its peers", 8, r"^[*+# x.-]?\S+\s+\S+\s+\d+\s+u\s", "Low", "Shows time sources and network layout", "`restrict default noquery`", "T1018"),
    ("RPC services listed", 19, r"\b(?:nfs|mountd)\b", "Medium", "Points straight to NFS and mountd", "Block port 111 from untrusted networks", "T1046"),
    ("Finger exposes accounts", 18, r"^Login: \S+", "Medium", "Gives usernames, shells and login times", "Remove the finger service", "T1087.001"),
]


def results():
    for c in CATS:
        name, n, pat = c[:3]
        body = text(n)
        if not body:
            yield c, None
        elif pat is None:
            yield c, _ports() >= 12
        elif n == 7 and re.search(r"^25[02].*nosuchuser", body, re.M):
            yield c, False  # an invented user was accepted too, so nothing is revealed
        else:
            yield c, bool(re.search(pat, body, re.M))


MARK = {True: "✅ Confirmed", False: "❌ Not seen", None: "⏳ Not run"}


def scorecard():
    res = list(results())
    out = [f"**{sum(r is True for _, r in res)} of {len(CATS)} categories confirmed** (full marks need at least 10).", "",
           "| # | Category | Result | Evidence |", "|:-:|---|---|---|"]
    for i, (c, r) in enumerate(res, 1):
        extra = f" ({_ports()} TCP ports)" if c[2] is None and r is not None else ""
        link = ", ".join(f"[C{c[1]}]({f.relative_to(ROOT).as_posix()})" for f in files(c[1])) or f"C{c[1]}"
        out.append(f"| {i} | {c[0]} | {MARK[r]}{extra} | {link} |")
    return "\n".join(out)


def risks():
    order = ["Critical", "High", "Medium", "Low", "Info"]
    hit = sorted((c for c, r in results() if r), key=lambda c: order.index(c[3]))
    if not hit:
        return "_Filled in from the evidence once the challenges have been run._"
    out = ["| Severity | Finding | Why it matters | Recommended fix | ATT&CK | Evidence |", "|---|---|---|---|---|:-:|"]
    out += [f"| **{c[3]}** | {c[0]} | {c[4]} | {c[5]} | {c[6]} | [C{c[1]}](#c{c[1]}) |" for c in hit]
    return "\n".join(out)


def profile():
    rows = [("Open ports", (2, 26)), ("OS fingerprint", (5, 17, 24)), ("Service versions", (9, 16)),
            ("SMB users and shares", (1, 11, 12)), ("DNS architecture", (3, 15, 20, 23)), ("LDAP users and groups", (6, 21)),
            ("NFS exports", (13,)), ("SNMP information", (4, 14)), ("NTP topology", (8, 28)), ("RPC services", (19,))]
    out = ["| # | Section | Evidence | Screenshots |", "|:-:|---|---|:-:|"]
    for i, (name, ns) in enumerate(rows, 1):
        ev = " ".join(f"[C{n}](#c{n}) {'✅' if files(n) else '⏳'}" for n in ns)
        out.append(f"| {i} | {name} | {ev} | {sum(len(shots(n)) for n in ns)} |")
    return "\n".join(out)


def evidence(n):
    out = []
    for p in shots(n):
        out += [f"![Challenge {n}: {p.stem}]({p.relative_to(ROOT).as_posix().replace(' ', '%20')})", ""]
    for f in files(n):
        lines = f.read_text(errors="replace").replace("\r", "").rstrip().splitlines()
        cut = len(lines) - MAX_LINES
        rel = f.relative_to(ROOT).as_posix()
        out += ["<details><summary>Raw output: <code>" + f.name + "</code></summary>", "", "~~~text", *lines[:MAX_LINES], "~~~", "",
                (f"{cut} more lines in the [full file]({rel})." if cut > 0 else f"[Open the file]({rel})"), "", "</details>", ""]
    return "\n".join(out).rstrip() or "_No evidence saved yet._"


def who():
    env = dict(re.findall(r'^(\w+)="([^"]*)"', (ROOT / "lab.env").read_text(encoding="utf-8"), re.M))
    val = lambda k: env.get(k, "").replace("$NET", env.get("NET", ""))
    return "\n".join(["| | |", "|---|---|", f"| **Name** | {val('NAME')} |", f"| **Class** | {val('CLASS')} |",
                      "| **Course** | IKB21403 Vulnerability Analysis |", "| **Lab** | Chapter 5: Enumeration, all 30 challenges |",
                      f"| **Victim 1** | Metasploitable 2, `{val('MSF')}` |",
                      f"| **Victim 2** | Services box `{val('SVC')}`, domain controller `{val('DC')}` |"])


def build():
    s = README.read_text(encoding="utf-8")
    blocks = {f"C{n:02d}": (lambda n=n: evidence(n)) for n in range(1, 31)}
    blocks.update(WHO=who, CORRELATION=correlation, SCORECARD=scorecard, RISKS=risks, PROFILE=profile)
    for key, fn in blocks.items():
        pat = re.compile(rf"(<!-- AUTO:{key} -->).*?(<!-- /AUTO:{key} -->)", re.S)
        s, k = pat.subn(lambda m: f"{m[1]}\n{fn()}\n{m[2]}", s)
        if k != 1:
            sys.exit(f"README.md: marker AUTO:{key} is missing or repeated")
    README.write_text(s, encoding="utf-8")
    print("README.md updated.")


def check():
    bad = 0
    s = README.read_text(encoding="utf-8")
    for i, line in enumerate(s.splitlines(), 1):
        if "TODO" in line:
            bad += 1
            print(f"README line {i}: {line.strip()[:100]}")
    for n in range(1, 31):
        miss = [w for w, ok in (("raw output", files(n)), ("screenshot", shots(n))) if not ok]
        if miss:
            bad += 1
            print(f"Challenge {n}: missing {', '.join(miss)}")
        if re.search(r"command not found|No such file or directory", text(n)):
            bad += 1
            print(f"Challenge {n}: a command failed, open the raw file")
    print("\nREADY TO SUBMIT" if not bad else f"\n{bad} item(s) left")
    return bool(bad)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "build":
        build()
    elif cmd == "check":
        sys.exit(check())
    elif cmd in ("correlation", "scorecard"):
        print(globals()[cmd]())
    else:
        sys.exit(__doc__)
