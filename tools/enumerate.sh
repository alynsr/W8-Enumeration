#!/usr/bin/env bash
# Runs the lab challenges and saves each result in evidence/raw/.
#   ./tools/enumerate.sh 7      one challenge (screenshot the terminal)
#   ./tools/enumerate.sh all    every challenge
# Enumeration only: nothing here exploits or changes a target.
cd "$(dirname "$0")/.." || exit 1
. ./lab.env
case "$NAME$CLASS" in *TODO*) echo "Put your name and class in lab.env first."; exit 1 ;; esac
for ip in "$MSF" "$SVC" "$DC"; do
  [[ $ip =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]] || { echo "Refusing $ip: not a private lab address."; exit 1; }
done
RAW=evidence/raw; mkdir -p "$RAW" evidence/pcap
IF=$(ip route get "$MSF" 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')
WAIT=300
run(){ printf '\n$ %s\n' "$1"; timeout "$WAIT" bash -c "$1" 2>&1; local r=$?; [ $r = 124 ] && echo "[stopped after ${WAIT}s]"; return 0; }
note(){ printf '\n# %s\n' "$*"; }

T=( "" netbios fast-scan dns-records snmpwalk ttl ldap-anonymous smtp-vrfy ntp ftp-banner ftp-anonymous \
 smb-nse enum4linux nfs snmp-nse zone-transfer versions os-detection finger rpcinfo dnssec-nsec \
 windapsearch correlation cache-snooping packet-fingerprint ike full-profile ipv6 ntptrace smtp-nse ctf )

c1(){ note "Linux equivalents of nbtstat -A"; run "nmblookup -A $MSF"; run "nbtscan -v $MSF"; }
c2(){ run "nmap -F $MSF"; }
c3(){ run "nslookup $PUBDOM"; run "dig ANY $PUBDOM @8.8.8.8"; for r in A AAAA MX NS TXT; do run "dig $r $PUBDOM +noall +answer"; done; }
c4(){ run "snmpwalk -v1 -c public $SVC 1.3.6.1.2.1.1"; note "Interfaces"; run "snmpwalk -v1 -c public $SVC 1.3.6.1.2.1.2.2.1.2"
      note "Processes (first 25)"; run "snmpwalk -v1 -c public $SVC 1.3.6.1.2.1.25.4.2.1.2 | head -25"
      note "Control test: a wrong community string"; run "snmpwalk -v1 -c wrongstring -r1 -t2 $SVC 1.3.6.1.2.1.1"; }
c5(){ run "ping -c 4 $MSF"; run "ping -c 4 $SVC"; note "Windows host (may be blocked by its firewall)"; run "ping -c 4 $NET.1"; note "Hop count, to rule out routers between us"; run "ip route get $MSF"; }
c6(){ note "Ask the server for its base DN"; run "ldapsearch -x -H ldap://$SVC -s base -b '' namingContexts"
      run "ldapsearch -x -H ldap://$SVC -b 'dc=vuln,dc=lab'"; note "Control test: anonymous search on the domain controller"; run "ldapsearch -x -H ldap://$DC -b 'DC=corp,DC=lab' | head -20"; }
c7(){ run "(sleep 3; for c in 'HELO lab.local' 'VRFY root' 'VRFY msfadmin' 'VRFY nosuchuser123' 'EXPN admin' 'QUIT'; do printf '%s\r\n' \"\$c\"; sleep 1; done) | nc -nv -w 8 $MSF 25"; }
c8(){ run "ntpq -pn $SVC"; run "ntpq -c rv $SVC"; }
c9(){ run "(sleep 3; printf 'QUIT\r\n'; sleep 1) | nc -nv -w 6 $MSF 21"; note "Second FTP service"; run "(sleep 3; printf 'QUIT\r\n'; sleep 1) | nc -nv -w 6 $MSF 2121"; }
c10(){ run "printf 'user anonymous lab@example.com\nsyst\npwd\nls -la\nbye\n' | ftp -inv $MSF"; }
c11(){ run "nmap --script smb-os-discovery -p445 $MSF"; run "nmap --script smb-enum-users -p445 $MSF"; run "nmap --script smb-enum-shares,smb-security-mode -p445 $MSF"; }
c12(){ run "enum4linux -a $MSF"; run "rpcclient -U '' -N $MSF -c 'getdompwinfo; enumdomgroups'"; }
c13(){ run "showmount -e $MSF"; run "nmap -p111,2049 --script nfs-showmount,nfs-ls $MSF"; }
c14(){ run "sudo nmap -sU -p161 --script=snmp-sysdescr $SVC"; run "sudo nmap -sU -p161 --script=snmp-processes $SVC"; }
c15(){ run "dig axfr vuln.lab @$SVC | grep -vE 'RRSIG|NSEC|DNSKEY'"; run "dnsrecon -d vuln.lab -n $SVC -t axfr"
       note "Control test: a server that refuses transfers"; run "dig axfr corp.lab @$DC"; }
c16(){ run "nmap -sV $MSF"; }
c17(){ run "sudo nmap -O --osscan-guess $MSF"; run "sudo nmap -O --osscan-guess $SVC"; }
c18(){ run "finger @$SVC"; run "finger student@$SVC"; run "finger svc_backup@$SVC"; note "Control test: service not offered"; run "timeout 10 finger @$MSF"; }
c19(){ run "rpcinfo -p $MSF"; }
c20(){ run "sudo nmap -sSU -p53 --script dns-nsec-enum --script-args dns-nsec-enum.domains=vuln.lab $SVC"
       note "Manual NSEC walk, following each 'next name' until it returns to the start"
       local n=vuln.lab. i=0 x; while [ $i -lt 30 ]; do x=$(dig NSEC "$n" "@$SVC" +short +time=3 +tries=1 | awk 'NF>1 && $1 ~ /\.$/ {print $1; exit}')
         [ -n "$x" ] || { echo "no NSEC record returned for $n"; break; }; printf '%-28s -> %s\n' "$n" "$x"; n=$x; i=$((i+1)); [ "$n" = vuln.lab. ] && break; done; }
c21(){ local w="python3 /opt/windapsearch/windapsearch.py -d corp.lab --dc-ip $DC -u student@corp.lab -p 'Student#2026'"
       run "$w --groups"; run "$w --users"; run "$w --da"
       note "Cross-check: members of Domain Admins"
       run "ldapsearch -x -LLL -H ldap://$DC -D student@corp.lab -w 'Student#2026' -b DC=corp,DC=lab '(&(objectClass=user)(memberOf=CN=Domain Admins,CN=Users,DC=corp,DC=lab))' sAMAccountName"; }
c22(){ python3 tools/report.py correlation; }
c23(){ local d=www.wikipedia.org
       note "1. Not asked before: expect no answer section"; run "dig $d @$SVC +norecurse"
       note "2. A normal client looks the name up"; run "dig $d @$SVC +noall +answer"
       note "3. Same snoop again: now answered from cache"; run "dig $d @$SVC +norecurse"
       sleep 6; note "4. Six seconds later: the TTL has counted down"; run "dig $d @$SVC +norecurse +noall +answer"
       note "5. The handout's example"; run "dig example.com @$SVC +norecurse"
       note "6. A name that does not exist"; run "dig nosuchname-lab5.example.com @$SVC"; }
c24(){ local p=/tmp/c24-$$.pcap; note "Capturing two connections to $MSF on $IF"
       sudo timeout 14 tcpdump -Z root -ni "$IF" -w "$p" "host $MSF and tcp port 80" 2>/dev/null & sleep 3
       run "curl -s -o /dev/null -w 'HTTP %{http_code}\n' http://$MSF/"; run "sudo nmap -sS -p80 $MSF"; wait
       sudo chown "$(id -u):$(id -g)" "$p"; mv "$p" evidence/pcap/C24.pcap
       run "tshark -r evidence/pcap/C24.pcap -Y 'ip.src==$MSF && tcp.flags.syn==1 && tcp.flags.ack==1' -T fields -E header=y -e frame.number -e ip.src -e ip.ttl -e tcp.window_size_value -e tcp.options.mss_val -e tcp.options.timestamp.tsval"
       note "Now open evidence/pcap/C24.pcap in Wireshark for the screenshot."; }
c25(){ run "sudo ike-scan -M $SVC"; note "Ask for AES-256 / SHA1 / PSK / group 14"; run "sudo ike-scan -M --trans=7/256,2,1,14 $SVC"
       note "Ask for AES-128 / SHA1 / PSK / group 2"; run "sudo ike-scan -M --trans=7/128,2,1,2 $SVC"
       note "Control test: RSA signature authentication"; run "sudo ike-scan -M --trans=7/256,2,3,14 $SVC"; note "IKEv2"; run "sudo ike-scan --ikev2 $SVC"; }
c26(){ WAIT=1500; run "sudo nmap -sS -sV -O -p- -T4 $MSF"; run "sudo nmap -sS -sV -O -T4 $SVC"; run "sudo nmap -sS -sV -T4 $DC"
       run "sudo nmap -sU --top-ports 30 $MSF $SVC"; WAIT=300; }
c27(){ ping -c1 "$MSF" >/dev/null 2>&1; run "ping -6 -c 3 ff02::1%$IF"; run "ip -6 neigh show dev $IF"
       local mac ll; mac=$(ip neigh show "$MSF" | grep -oE '([0-9a-f]{2}:){5}[0-9a-f]{2}' | head -1)
       ll=$(ip -6 neigh show dev "$IF" | grep -i "${mac:-none}" | awk '/^fe80/{print $1;exit}')
       if [ -n "$ll" ]; then note "Metasploitable's MAC $mac matches $ll"; run "sudo nmap -6 -O $ll%$IF"; else note "No IPv6 neighbour matched Metasploitable"; fi
       run "sudo nmap -6 -O $ULA::20"; }
c28(){ run "ntpq -pn 127.0.0.1"; if command -v ntptrace >/dev/null; then run "ntptrace 127.0.0.1"; run "ntptrace $SVC"
       else note "ntptrace not installed: reading each hop by hand"; run "ntpq -c 'rv 0 stratum,refid,rootdist' 127.0.0.1"; run "ntpq -c 'rv 0 stratum,refid,rootdist' $SVC"; fi; }
c29(){ run "nmap -p25 --script=smtp-enum-users --script-args userdb=wordlists/users.txt $MSF"
       run "nmap -p25 --script=smtp-enum-users --script-args 'smtp-enum-users.methods={VRFY},userdb=wordlists/users.txt' $MSF"
       run "nmap -p25 --script=smtp-open-relay $MSF"; note "Second tool"; run "smtp-user-enum -M VRFY -U wordlists/users.txt -t $MSF"; }
c30(){ python3 tools/report.py scorecard; }

one(){ local n=$1 f; f=$(printf '%s/C%02d_%s.txt' "$RAW" "$n" "${T[$n]}")
  { echo "=== Challenge $n: ${T[$n]} ==="; echo "Operator: $NAME | Class: $CLASS"; echo "Host: $(hostname) | $(date '+%F %T %z')"; "c$n"; } 2>&1 | tee "$f.tmp"
  mv "$f.tmp" "$f"; echo; echo "[saved $f]"; }

case "${1:-}" in
  all) sudo -v; for i in $(seq 1 30); do one "$i"; done; (cd evidence && find raw pcap -type f ! -name .gitkeep -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS) ;;
  ''|*[!0-9]*) echo "Usage: $0 <1-30|all>"; exit 1 ;;
  *) [ "$1" -ge 1 ] && [ "$1" -le 30 ] || { echo "Choose 1 to 30."; exit 1; }
     case "$1" in 14|17|20|24|25|26|27) sudo -v ;; esac; one "$1" ;;
esac
