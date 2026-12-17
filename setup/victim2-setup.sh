#!/usr/bin/env bash
# Victim 2: deliberately misconfigured services that Metasploitable 2 does not have.
# LAB USE ONLY, on a throwaway VM with a NAT adapter and a host-only adapter.
#   sudo ./victim2-setup.sh           install and configure everything
#   sudo ./victim2-setup.sh --start   re-add addresses and restart (after a reboot)
#   sudo ./victim2-setup.sh --check   test every service
NET="${NET:-192.168.56}"; SVC="$NET.20"; DC="$NET.30"; ULA="${ULA:-fd00:56}"
LDAP_PW='LdapLab#2026'; AD_PW='AdminLab#2026'; STU_PW='Student#2026'
export DEBIAN_FRONTEND=noninteractive
[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }
say(){ printf '\n==> %s\n' "$*"; }
keep(){ [ -e "$1" ] && [ ! -e "$1.orig" ] && cp -a "$1" "$1.orig"; return 0; }

# Host-only adapter = the first ethernet adapter that does not hold the default route.
if [ -z "${IFACE:-}" ]; then
  GW=$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')
  for d in /sys/class/net/*; do n=${d##*/}
    [ -e "$d/device" ] && [ "$n" != "$GW" ] && { IFACE=$n; break; }
  done
fi
[ -n "${IFACE:-}" ] || { echo "No host-only adapter found. Add one, or run: sudo IFACE=eth1 $0"; exit 1; }

net_up(){
  say "Adding $SVC, $DC and $ULA::20 to $IFACE"
  command -v nmcli >/dev/null && nmcli dev set "$IFACE" managed no 2>/dev/null
  sysctl -qw net.ipv4.ip_nonlocal_bind=1 net.ipv6.ip_nonlocal_bind=1 \
    net.ipv6.conf."$IFACE".disable_ipv6=0
  ip link set "$IFACE" up
  ip addr replace "$SVC/24" dev "$IFACE"
  ip addr replace "$DC/24" dev "$IFACE"
  ip -6 addr replace "$ULA::20/64" dev "$IFACE"
  sleep 3
}

packages(){
  say "Installing packages (several minutes)"
  echo "slapd slapd/password1 password $LDAP_PW
slapd slapd/password2 password $LDAP_PW
slapd slapd/internal/adminpw password $LDAP_PW
slapd slapd/internal/generated_adminpw password $LDAP_PW
slapd slapd/domain string vuln.lab
slapd shared/organization string Vuln Lab
slapd slapd/no_configuration boolean false
slapd slapd/purge_database boolean true
slapd slapd/move_old_database boolean true
krb5-config krb5-config/default_realm string CORP.LAB" | debconf-set-selections
  apt-get update || { echo "No internet: check the NAT adapter."; exit 1; }
  # One at a time, so that one missing package cannot block the others.
  for p in openssh-server snmpd snmp slapd ldap-utils bind9 bind9-utils bind9-dnsutils \
           ntpsec openbsd-inetd fingerd finger strongswan-swanctl charon-systemd \
           libstrongswan-standard-plugins libstrongswan-extra-plugins \
           samba samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind krb5-user; do
    apt-get install -y "$p" >/tmp/apt-$p.log 2>&1 && echo "  ok    $p" || echo "  FAIL  $p (see /tmp/apt-$p.log)"
  done
}

users(){
  say "Local users (visible through finger)"
  id student >/dev/null 2>&1 || useradd -m -s /bin/bash -c "Lab Student" student
  id svc_backup >/dev/null 2>&1 || useradd -m -s /bin/bash -c "Backup Service" svc_backup
}

snmp_conf(){
  say "SNMP: community string 'public', whole tree readable"
  keep /etc/snmp/snmpd.conf
  cat >/etc/snmp/snmpd.conf <<C
agentaddress udp:$SVC:161
rocommunity public
sysName enumbox.vuln.lab
sysLocation Lab rack 1
sysContact svc_backup <svc_backup@vuln.lab>
C
}

ldap_conf(){
  say "OpenLDAP: dc=vuln,dc=lab, anonymous read (package default)"
  if grep -q '^SLAPD_SERVICES' /etc/default/slapd; then
    sed -i "s|^SLAPD_SERVICES=.*|SLAPD_SERVICES=\"ldap://$SVC:389/ ldapi:///\"|" /etc/default/slapd
  else echo "SLAPD_SERVICES=\"ldap://$SVC:389/ ldapi:///\"" >>/etc/default/slapd; fi
  systemctl stop samba-ad-dc 2>/dev/null
  dpkg-reconfigure -f noninteractive slapd
  systemctl enable slapd; systemctl restart slapd; sleep 2
  # dpkg-reconfigure clears the admin password, so set it again.
  ldapmodify -Y EXTERNAL -H ldapi:/// <<C
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcRootPW
olcRootPW: $LDAP_PW
C
  ldapadd -c -x -H "ldap://$SVC" -D "cn=admin,dc=vuln,dc=lab" -w "$LDAP_PW" <<C
dn: ou=people,dc=vuln,dc=lab
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=vuln,dc=lab
objectClass: organizationalUnit
ou: groups

dn: uid=student,ou=people,dc=vuln,dc=lab
objectClass: inetOrgPerson
uid: student
cn: Lab Student
sn: Student
mail: student@vuln.lab
description: Standard user

dn: uid=svc_backup,ou=people,dc=vuln,dc=lab
objectClass: inetOrgPerson
uid: svc_backup
cn: Backup Service
sn: Service
mail: svc_backup@vuln.lab
description: Service account, runs the nightly NFS backup

dn: cn=it-admins,ou=groups,dc=vuln,dc=lab
objectClass: groupOfNames
cn: it-admins
member: uid=svc_backup,ou=people,dc=vuln,dc=lab
C
}

dns_conf(){
  say "BIND: zone vuln.lab, open zone transfer, open recursion, signed with NSEC"
  keep /etc/bind/named.conf.options; keep /etc/bind/named.conf.local
  local d=/var/lib/bind/vuln.lab; rm -rf "$d"; mkdir -p "$d"
  cat >"$d/db" <<C
\$TTL 3600
@        IN SOA ns1.vuln.lab. hostmaster.vuln.lab. ( 2026121501 3600 900 604800 300 )
@        IN NS   ns1.vuln.lab.
@        IN MX   10 mail.vuln.lab.
@        IN TXT  "v=spf1 mx -all"
ns1      IN A    $SVC
ns1      IN AAAA $ULA::20
mail     IN A    $SVC
www      IN CNAME ns1.vuln.lab.
dc1      IN A    $DC
vpn      IN A    $SVC
backup   IN A    $SVC
dev-hidden IN A  $NET.77
C
  ( cd "$d" && dnssec-keygen -q -K . -a ECDSAP256SHA256 vuln.lab &&
    dnssec-keygen -q -K . -a ECDSAP256SHA256 -f KSK vuln.lab &&
    dnssec-signzone -S -K . -o vuln.lab -f db.signed db ) || echo "  zone signing FAILED"
  chown -R bind:bind "$d"
  cat >/etc/bind/named.conf.options <<C
options {
  directory "/var/cache/bind";
  listen-on { $SVC; };
  listen-on-v6 { $ULA::20; };
  recursion yes;
  allow-query { any; };
  allow-recursion { any; };
  allow-query-cache { any; };
  allow-transfer { any; };
  forwarders { 1.1.1.1; 8.8.8.8; };
  dnssec-validation no;
};
C
  echo "zone \"vuln.lab\" { type master; file \"$d/db.signed\"; };" >/etc/bind/named.conf.local
  named-checkconf
}

ntp_conf(){
  say "NTP: answers remote queries; falls back to stratum 10 with no internet"
  keep /etc/ntpsec/ntp.conf; mkdir -p /etc/ntpsec
  cat >/etc/ntpsec/ntp.conf <<C
driftfile /var/lib/ntpsec/ntp.drift
server time.cloudflare.com iburst
server 0.pool.ntp.org iburst
server 1.pool.ntp.org iburst
tos orphan 10
restrict default nomodify
restrict 127.0.0.1
restrict ::1
restrict $NET.0 mask 255.255.255.0 nomodify
C
}

finger_conf(){
  say "Finger through inetd"
  touch /etc/inetd.conf; sed -i '/finger/d' /etc/inetd.conf
  printf 'finger\tstream\ttcp\tnowait\tnobody\t%s\tin.fingerd\n' \
    "$(command -v in.fingerd || echo /usr/sbin/in.fingerd)" >>/etc/inetd.conf
}

ike_conf(){
  say "IKEv2 VPN endpoint, pre-shared key, weak proposals allowed"
  mkdir -p /etc/swanctl/conf.d
  cat >/etc/swanctl/conf.d/lab.conf <<C
connections {
  lab {
    version = 2
    local_addrs = $SVC
    proposals = aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024,3des-md5-modp1024
    local {
      auth = psk
    }
    remote {
      auth = psk
    }
    children {
      net {
        local_ts = 10.99.0.0/24
      }
    }
  }
}
secrets {
  ike-lab {
    secret = "LabOnlyPSK"
  }
}
C
}

ad_conf(){
  say "Samba Active Directory: corp.lab on $DC"
  systemctl disable --now smbd nmbd winbind 2>/dev/null
  systemctl stop samba-ad-dc 2>/dev/null
  keep /etc/samba/smb.conf; rm -f /etc/samba/smb.conf
  rm -rf /var/lib/samba/private/* /var/lib/samba/sysvol/* /var/lib/samba/*.tdb
  samba-tool domain provision --realm=CORP.LAB --domain=CORP --server-role=dc \
    --dns-backend=SAMBA_INTERNAL --host-name=DC1 --host-ip="$DC" --adminpass="$AD_PW" \
    --option="interfaces=lo $DC/24" --option="bind interfaces only=yes" \
    --option="ldap server require strong auth=no" >/tmp/samba-provision.log 2>&1 \
    || { echo "  provision FAILED (see /tmp/samba-provision.log)"; return; }
  # The provision step does not save this option. It allows simple binds over plain LDAP.
  grep -q 'require strong auth' /etc/samba/smb.conf ||
    sed -i '/^\[global\]/a ldap server require strong auth = no' /etc/samba/smb.conf
  samba-tool user create student "$STU_PW" --given-name=Lab --surname=Student
  samba-tool user create svc_backup "$AD_PW" --description="Backup service account"
  samba-tool group addmembers "Domain Admins" svc_backup
  systemctl unmask samba-ad-dc 2>/dev/null
}

start(){
  say "Starting services"
  for s in ssh snmpd slapd named ntpsec openbsd-inetd strongswan samba-ad-dc; do
    systemctl enable "$s" >/dev/null 2>&1; systemctl restart "$s" 2>/dev/null \
      && echo "  started $s" || echo "  FAILED  $s   (journalctl -u $s -n 20)"
  done
  sleep 5; swanctl --load-all >/dev/null 2>&1
}

t(){ local n="$1" want="$2"; shift 2
  if timeout 15 bash -c "$*" 2>&1 | grep -qiE -- "$want"; then echo "  PASS  $n"; else echo "  FAIL  $n   -> $*"; fi; }
check(){
  say "Health check"
  t "C4/C14 SNMP"         enumbox     "snmpget -v1 -c public $SVC 1.3.6.1.2.1.1.5.0"
  t "C6 anonymous LDAP"   svc_backup  "ldapsearch -x -H ldap://$SVC -b dc=vuln,dc=lab"
  t "C8/C28 NTP"          remote      "ntpq -pn $SVC"
  t "C15 zone transfer"   dev-hidden  "dig axfr vuln.lab @$SVC"
  t "C18 finger"          "Login: svc" "finger svc_backup@$SVC"
  t "C20 NSEC"            NSEC        "dig NSEC vuln.lab @$SVC +short +dnssec; dig NSEC vuln.lab @$SVC"
  t "C21 AD LDAP"         "Domain Admins" "ldapsearch -x -H ldap://$DC -D student@corp.lab -w '$STU_PW' -b DC=corp,DC=lab '(objectClass=group)' cn"
  t "C23 DNS recursion"   'status: NOERROR' "dig example.com @$SVC"
  t "C25 IKE"             ':500 '     "ss -lnu"
  t "C27 IPv6"            "$ULA::20"  "ip -6 addr show dev $IFACE"
  echo; echo "  Take a screenshot of this table: it belongs in the Lab Setup section."
}

case "${1:-}" in
  --check) check ;;
  --start) net_up; start; check ;;
  "") packages; net_up; users; snmp_conf; ldap_conf; dns_conf; ntp_conf; finger_conf; ike_conf; ad_conf; start; check ;;
  *) echo "Usage: sudo $0 [--start|--check]"; exit 1 ;;
esac
