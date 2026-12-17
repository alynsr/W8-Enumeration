#!/usr/bin/env bash
# Prepares the Kali attacker. Run: sudo ./setup/kali-setup.sh
cd "$(dirname "$0")/.." || exit 1
. ./lab.env
[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }
apt-get update
for p in nmap bind9-dnsutils dnsrecon snmp ldap-utils python3-ldap ftp netcat-traditional \
         smbclient enum4linux nbtscan nfs-common rpcbind finger ike-scan ntpsec \
         tcpdump tshark wireshark smtp-user-enum git curl; do
  apt-get install -y "$p" >/tmp/apt-$p.log 2>&1 && echo "  ok    $p" || echo "  FAIL  $p (see /tmp/apt-$p.log)"
done
# Metasploitable 2 only speaks SMB1.
if ! grep -qi 'client min protocol' /etc/samba/smb.conf 2>/dev/null; then
  mkdir -p /etc/samba; touch /etc/samba/smb.conf
  grep -q '^\[global\]' /etc/samba/smb.conf || echo '[global]' >>/etc/samba/smb.conf
  sed -i 's/^\[global\]/[global]\n   client min protocol = NT1/' /etc/samba/smb.conf
fi
# Kali syncs from Victim 2, so ntptrace has a real chain to follow (C28).
if [ -d /etc/ntpsec ]; then
  [ -e /etc/ntpsec/ntp.conf.orig ] || cp /etc/ntpsec/ntp.conf /etc/ntpsec/ntp.conf.orig
  printf 'driftfile /var/lib/ntpsec/ntp.drift\nserver %s iburst\nrestrict default nomodify\nrestrict 127.0.0.1\nrestrict ::1\n' "$SVC" >/etc/ntpsec/ntp.conf
  systemctl enable ntpsec; systemctl restart ntpsec
fi
IF=$(ip route get "$SVC" | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')
ip -6 addr replace "$ULA::10/64" dev "$IF"
[ -d /opt/windapsearch ] || git clone https://github.com/ropnop/windapsearch /opt/windapsearch
echo; echo "Reachability:"
for h in "$MSF" "$SVC" "$DC"; do ping -c1 -W2 "$h" >/dev/null && echo "  up    $h" || echo "  DOWN  $h"; done
