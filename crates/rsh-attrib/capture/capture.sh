#!/usr/bin/env bash
# Record what each tool sends to the rig's targets, one pcap per run, under $WORK/pcap.
# Runs are labelled <tool>-<variant>: `a` and `b` use different versions or options,
# `spoof` hides the default user agent. Run after capture/up.sh.
#
#   WORK=<scratch> NUCLEI_TEMPLATES=<dir> ZGRAB2=<binary> GOCLIENT=<binary> \
#   NIKTO25=<dir of nikto 2.5.0/program> WPSCAN_DB=<dir> NUCLEI_BIN=<nuclei 3.11.1> \
#   capture/capture.sh [run...]
#
# `nuclei-http` (every HTTP template, one at a time, with every request printed and labelled
# by `-debug-req`), `nuclei-cves` (the CVE and vulnerability templates, the same way) and
# `nuclei-fixtures` (the templates listed in capture/fixture-templates.txt) are not in the
# default list: name them. capture/nuclei_debug.py turns their output into JSON lines.
set -euo pipefail
: "${WORK:?set WORK to a scratch directory}"
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$here/lib.sh"

TOOLS_IMAGE=rsh-attrib-tools:1
CHROMIUM_IMAGE=rsh-attrib-chromium:1
WEBTOOLS_IMAGE=rshlab/webtools:whatweb0.6.4-nuclei3.11.1
NMAP_B_IMAGE=instrumentisto/nmap:7.98@sha256:96f6ed194519b62421a1a1c57809e65a7f94d2aa1c8c25676f247e5e148c0827
WPSCAN_IMAGE=wpscanteam/wpscan:v4.2.1@sha256:428abd3f648d7b1f19961fb6f9130fd0be2bc2afd0bc4cf9c57a53c990f8720d
T="$WEB_IP"
users="$here/users.txt" passwords="$here/passwords.txt" paths="$here/paths.txt"

# A tool container on the rig's internal network only (no egress).
box() { docker run --rm --name rsh-attrib-run --network "$NET" --ulimit core=1:1 "$@"; }
tbox() { box -v "$here:/capture:ro" "$TOOLS_IMAGE" "$@"; }

nuclei() {
  box -v "$NUCLEI_TEMPLATES:/templates:ro" "$WEBTOOLS_IMAGE" \
    nuclei -duc -ni -nc -silent -stats=false -rl 100 -c 10 -timeout 3 -retries 0 "$@"
}

run() {
  case "$1" in
    curl-a) cap curl-a bash -c "
      curl -sS -m 5 http://$T/ ; curl -sS -m 5 http://$T/robots.txt; curl -sS -m 5 -d 'user=admin&pass=admin' http://$T/login
      curl -sS -m 5 -I http://$T/; curl -sSk -m 5 https://$T/; curl -sS -m 5 -u admin:wrong http://$T/admin" ;;
    curl-b) cap curl-b tbox bash -c "
      curl -sS -m 5 http://$T/private/; curl -sS -m 5 -H 'Content-Type: application/json' -d '{\"a\":1}' http://$T/item
      curl -sS -m 5 -H 'X-Request-Id: 12345' http://$T/item?id=2; curl -sSk -m 5 https://$TLS_IP/robots.txt
      curl -sS -m 5 -X PUT -d x http://$T/upload" ;;
    curl-spoof) cap curl-spoof bash -c "
      curl -sS -m 5 -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' http://$T/
      curl -sS -m 5 -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' -d 'user=a' http://$T/login
      curl -sSk -m 5 -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' https://$TLS_IP/item?id=3" ;;

    requests-a) cap requests-a python3 -I "$here/clients/requests_client.py" "$T" a ;;
    requests-b) cap requests-b tbox python3 -I /capture/clients/requests_client.py "$T" b "$TLS_IP" ;;
    requests-spoof) cap requests-spoof python3 -I "$here/clients/requests_client.py" "$T" spoof ;;

    go-a) cap go-a "$GOCLIENT" "$T" a ;;
    go-b) cap go-b "$GOCLIENT" "$T" b ;;

    zgrab2-a) cap zgrab2-a bash -c "
      cd '$WORK'; echo $T | '$ZGRAB2' http -b /dev/null --port 80 -o /dev/null
      echo $T | '$ZGRAB2' http -b /dev/null --use-https --port 443 -o /dev/null
      echo $SSH_IP | '$ZGRAB2' ssh -b /dev/null --port 22 -o /dev/null
      echo $FTP_IP | '$ZGRAB2' ftp -b /dev/null --port 21 -o /dev/null" ;;
    zgrab2-b) cap zgrab2-b bash -c "
      cd '$WORK'; echo $T | '$ZGRAB2' http -b /dev/null --port 80 --endpoint /admin --max-redirects 2 -o /dev/null
      echo $TLS_IP | '$ZGRAB2' http -b /dev/null --use-https --port 443 --endpoint /admin -o /dev/null
      echo $T | '$ZGRAB2' banner -b /dev/null --port 80 --probe 'GET / HTTP/1.0\r\n\r\n' -o /dev/null
      echo $SSH_IP | '$ZGRAB2' ssh -b /dev/null --port 22 -o /dev/null" ;;

    nmap-a) cap nmap-a nmap -n -Pn -sS -sV -sC -p 21,22,80,443 "$T" "$SSH_IP" "$FTP_IP" ;;
    nmap-b) cap nmap-b box "$NMAP_B_IMAGE" -n -Pn -sT -sV --script 'http-title,http-enum,http-methods,ssh2-enum-algos,ssh-hostkey,ftp-anon,ssl-enum-ciphers' -p 21,22,80,443 "$T" "$SSH_IP" "$FTP_IP" ;;
    nmap-syn) cap nmap-syn nmap -n -Pn -sS -p 21,22,80,443,8080 "$T" "$SSH_IP" "$FTP_IP" ;;

    # masscan sends every frame to one next hop, so each target is its own invocation. It
    # does not always exit on its own after a banner, hence `timeout`.
    masscan-a) cap masscan-a box --cap-add NET_ADMIN --cap-add NET_RAW "$TOOLS_IMAGE" bash -c "
      for t in $T=80,443 $SSH_IP=22 $FTP_IP=21; do
        timeout -s INT -k 4 20 masscan \${t%=*} -p\${t#*=} --banners --source-ip 10.237.77.250 --rate 100 --wait 3 -e eth0 --router-ip \${t%=*}
      done" ;;
    masscan-b) cap masscan-b box --cap-add NET_ADMIN --cap-add NET_RAW "$TOOLS_IMAGE" \
      timeout -s INT -k 4 30 masscan "$T" -p80,443 --banners --source-ip 10.237.77.251 --rate 50 --wait 3 -e eth0 --router-ip "$T" \
      --http-user-agent 'Mozilla/5.0 (X11)' ;;
    masscan-syn) cap masscan-syn box --cap-add NET_ADMIN --cap-add NET_RAW "$TOOLS_IMAGE" bash -c "
      for h in $T $SSH_IP; do
        timeout -s INT -k 4 20 masscan \$h -p21,22,80,443 --source-ip 10.237.77.252 --rate 100 --wait 3 -e eth0 --router-ip \$h
      done" ;;

    nuclei-a) cap nuclei-a nuclei -t /templates/http/technologies -t /templates/http/exposed-panels/adminer-panel.yaml \
      -t /templates/http/exposed-panels/phpmyadmin-panel.yaml -t /templates/http/exposed-panels/grafana-detect.yaml \
      -t /templates/http/exposed-panels/jenkins-api-panel.yaml -u "http://$T" ;;
    nuclei-b) cap nuclei-b nuclei -t /templates/http/misconfiguration -t /templates/http/exposures/configs -u "https://$TLS_IP" ;;
    nuclei-c) cap nuclei-c nuclei -t /templates/http/exposed-panels -u "http://$T" ;;

    whatweb-a) cap whatweb-a box "$WEBTOOLS_IMAGE" whatweb -a 3 "http://$T/" ;;
    whatweb-b) cap whatweb-b box "$WEBTOOLS_IMAGE" whatweb -a 1 "https://$TLS_IP/item?id=1" ;;

    wpscan-a) cap wpscan-a box -v "$WPSCAN_DB:/wpscan/.wpscan/db:ro" "$WPSCAN_IMAGE" \
      --url "http://$T/" --force --wp-content-dir wp-content --no-update --no-banner -e p,u1-3 --plugins-detection passive --max-threads 2 ;;
    wpscan-b) cap wpscan-b box -v "$WPSCAN_DB:/wpscan/.wpscan/db:ro" "$WPSCAN_IMAGE" \
      --url "https://$TLS_IP/" --force --wp-content-dir wp-content --no-update --no-banner --disable-tls-checks --random-user-agent -e cb,dbe --max-threads 2 ;;

    hydra-a) cap hydra-a bash -c "
      cd '$WORK' && rm -f hydra.restore
      hydra -I -t 4 -L '$users' -P '$passwords' $T http-get /admin
      hydra -I -t 4 -l root -P '$passwords' ssh://$SSH_IP
      hydra -I -t 4 -l admin -P '$passwords' ftp://$FTP_IP" ;;
    hydra-b) cap hydra-b tbox bash -c "
      cd /tmp && hydra -I -t 4 -L /capture/users.txt -P /capture/passwords.txt $T http-post-form '/login:user=^USER^&pass=^PASS^:Invalid'
      hydra -I -t 4 -l test -P /capture/passwords.txt ssh://$SSH_IP" ;;

    ffuf-a) cap ffuf-a ffuf -s -u "http://$T/FUZZ" -w "$paths" -t 5 ;;
    ffuf-b) cap ffuf-b tbox ffuf -s -u "https://$TLS_IP/item?FUZZ=1" -w /capture/paths.txt -t 5 -X POST -d 'x=1' ;;
    ffuf-spoof) cap ffuf-spoof ffuf -s -u "http://$T/FUZZ" -w "$paths" -t 5 -H 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)' ;;

    # The rig is local: the host tool must not send its requests to an egress proxy.
    sqlmap-a) cap sqlmap-a env -u https_proxy -u HTTPS_PROXY sqlmap -u "http://$T/item?id=1" --batch --flush-session --level 1 --output-dir "$WORK/sqlmap-a" ;;
    sqlmap-b) cap sqlmap-b tbox sqlmap -u "https://$TLS_IP/login" --data 'user=1' -p user --batch --flush-session --technique=BEUQ --output-dir /tmp/s ;;
    sqlmap-spoof) cap sqlmap-spoof env -u https_proxy -u HTTPS_PROXY sqlmap -u "http://$T/item?id=2" --batch --flush-session --random-agent --technique=B --output-dir "$WORK/sqlmap-s" ;;

    nikto-a) cap nikto-a bash -c "sed 's/^UPDATES=.*/UPDATES=no/' /etc/nikto/config.txt > '$WORK/nikto.conf'; nikto -config '$WORK/nikto.conf' -h http://$T -nointeractive -maxtime 25s" ;;
    nikto-b) cap nikto-b box -v "$NIKTO25:/nikto:ro" "$TOOLS_IMAGE" perl /nikto/nikto.pl -h "https://$TLS_IP" -nointeractive -maxtime 25s ;;

    # Browsers with their normal user agent: traffic no tool signature may claim.
    chromium-ua) cap chromium-ua box "$CHROMIUM_IMAGE" bash -c "
      ua='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36'
      for u in http://$T/ http://$T/login https://$TLS_IP/ http://$T/item?id=2 http://$T/admin; do
        chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --ignore-certificate-errors --user-agent=\"\$ua\" --dump-dom \$u; done" ;;
    firefox-a) cap firefox-a box "$CHROMIUM_IMAGE" bash -c "
      for u in http://$T/ http://$T/login https://$TLS_IP/robots.txt; do
        timeout 25 firefox-esr --headless --no-remote --profile \$(mktemp -d) --screenshot /tmp/s.png \$u; done" ;;
    nuclei-cves) cap nuclei-cves box -v "$NUCLEI_BIN:/nuclei:ro" -v "$NUCLEI_TEMPLATES:/templates:ro" -v "$WORK:/out" "$TOOLS_IMAGE" bash -c "
      mkdir -p /root/.config/nuclei /root/nuclei-templates
      /nuclei -duc -ni -nc -no-stdin -lfa -u http://$T -t /templates/http/cves -t /templates/http/vulnerabilities \
        -debug-req -timeout 3 -retries 0 -nmhe -rl 1000 -c 1 -bs 1 -pc 1 > /out/nuclei-cves.txt 2>&1" ;;
    # Every HTTP template, the same way: the requests the template measurements were set on.
    # No pcap (only the printed requests are used). The two WordPress word-list detections are
    # left out: with their payload files they alone send well over 100 000 requests.
    nuclei-http) box -v "$NUCLEI_BIN:/nuclei:ro" -v "$NUCLEI_TEMPLATES:/templates:ro" -v "$WORK:/out" "$TOOLS_IMAGE" bash -c "
      mkdir -p /root/.config/nuclei /root/nuclei-templates
      /nuclei -duc -ni -nc -no-stdin -lfa -u http://$T -t /templates/http \
        -exclude-templates /templates/http/fuzzing/wordpress-plugins-detect.yaml,/templates/http/fuzzing/wordpress-themes-detect.yaml \
        -debug-req -timeout 3 -retries 0 -nmhe -rl 1000 -c 1 -bs 1 -pc 1 > /out/nuclei-http.txt 2>&1" ;;
    # A few templates, one at a time, for the fixtures of tests/captured_templates.rs.
    nuclei-fixtures) cap nuclei-fixtures box -v "$NUCLEI_BIN:/nuclei:ro" -v "$NUCLEI_TEMPLATES:/templates:ro" -v "$WORK:/out" "$TOOLS_IMAGE" bash -c "
      mkdir -p /root/.config/nuclei /root/nuclei-templates
      for t in $(tr '\n' ' ' < "$here/fixture-templates.txt"); do
        /nuclei -duc -ni -nc -no-stdin -lfa -u http://$T -t /templates/\$t -debug-req -timeout 3 -retries 0 -nmhe -c 1 -bs 1 -pc 1
      done > /out/nuclei-fixtures.txt 2>&1" ;;
    # Inert requests that each local rule of capture/suricata/local.rules fires on; the
    # web target ignores what they carry.
    ids-a) cap ids-a bash -c "
      curl -sS -m 5 -H 'X-Api-Version: \${jndi:ldap://127.0.0.1/a}' http://$T/
      curl -sS -m 5 'http://$T/index.php?page=../../../../etc/passwd'
      curl -sS -m 5 -H 'Referer: () { :; }; /bin/true' http://$T/item
      curl -sS -m 5 http://$T/cgi-bin/status
      curl -sS -m 5 -d 'log=admin&pwd=x' http://$T/wp-login.php" ;;
    chromium-a) cap chromium-a box "$CHROMIUM_IMAGE" bash -c "
      for u in http://$T/ http://$T/login http://$T/item?id=1; do chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --dump-dom \$u; done" ;;
    chromium-b) cap chromium-b box "$CHROMIUM_IMAGE" bash -c "
      for u in https://$TLS_IP/ https://$TLS_IP/robots.txt http://$T/private/; do chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --ignore-certificate-errors --dump-dom \$u; done" ;;
    wget-a) cap wget-a bash -c "wget --no-proxy -q -O /dev/null http://$T/ ; wget --no-proxy -q -O /dev/null http://$T/robots.txt; wget --no-proxy -q -O /dev/null --no-check-certificate https://$T/item?id=1; wget --no-proxy -q -O /dev/null --post-data 'a=b' http://$T/login" ;;
    wget-b) cap wget-b tbox bash -c "wget --no-proxy -q -O /dev/null http://$T/; wget --no-proxy -q -O /dev/null --no-check-certificate https://$TLS_IP/private/" ;;

    openssh-a) cap openssh-a bash -c "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 admin@$SSH_IP true" ;;
    ftp-a) cap ftp-a bash -c "curl -sS -m 5 --user admin:wrong ftp://$FTP_IP/" ;;

    # Held-out runs: recorded after rules/tools.yaml was written, with other options,
    # paths and modules, to measure the signatures on traffic they were not derived from.
    curl-h1) cap curl-h1 bash -c "
      curl -sS -m 5 --compressed http://$T/ ; curl -sS -m 5 -I -L http://$T/private; curl -sS -m 5 --http1.0 http://$T/
      curl -sS -m 5 -H 'Accept: text/html' http://$T/item?id=9; curl -sS -m 5 -b 'sid=1' http://$T/admin
      curl -sSk -m 5 -F 'f=@$paths' https://$T/upload" ;;
    curl-h2) cap curl-h2 tbox bash -c "
      curl -sS -m 5 -A 'Mozilla/5.0 (Macintosh)' http://$T/; curl -sS -m 5 -A 'Mozilla/5.0 (Macintosh)' -X OPTIONS http://$T/
      curl -sS -m 5 -A 'Mozilla/5.0 (Macintosh)' -e http://$T/ http://$T/item?id=4
      curl -sS -m 5 --compressed -A 'Mozilla/5.0 (Macintosh)' http://$T/robots.txt" ;;
    requests-h1) cap requests-h1 tbox python3 -I /capture/clients/requests_client.py "$T" h "$TLS_IP" ;;
    go-h1) cap go-h1 "$GOCLIENT" "$T" h ;;
    wget-h1) cap wget-h1 tbox bash -c "
      wget --no-proxy -q -O /dev/null --header 'Accept: text/html' --user-agent 'Mozilla/5.0 (X11)' http://$T/
      wget --no-proxy -q -O /dev/null --spider http://$T/robots.txt
      wget --no-proxy -q -O /dev/null --auth-no-challenge --user admin --password x http://$T/admin" ;;
    zgrab2-h1) cap zgrab2-h1 bash -c "
      cd '$WORK'; echo $T | '$ZGRAB2' http -b /dev/null --port 80 --endpoint /robots.txt --method HEAD -o /dev/null
      echo $T | '$ZGRAB2' http -b /dev/null --port 80 --user-agent 'Mozilla/5.0 (compatible)' -o /dev/null
      echo $TLS_IP | '$ZGRAB2' tls -b /dev/null --port 443 -o /dev/null
      echo $SSH_IP | '$ZGRAB2' ssh -b /dev/null --port 22 -o /dev/null" ;;
    nmap-h1) cap nmap-h1 nmap -n -Pn -sT -sV --version-intensity 9 -p 21,22,80 --script 'http-headers,http-robots.txt,ssh-auth-methods,ftp-syst' "$T" "$SSH_IP" "$FTP_IP" ;;
    masscan-h1) cap masscan-h1 box --cap-add NET_ADMIN --cap-add NET_RAW "$TOOLS_IMAGE" \
      timeout -s INT -k 4 30 masscan "$TLS_IP" -p443 --banners --source-ip 10.237.77.253 --rate 100 --wait 3 -e eth0 --router-ip "$TLS_IP" \
      --http-user-agent 'curl/7.0' ;;
    nuclei-h1) cap nuclei-h1 nuclei -t /templates/http/default-logins -t /templates/http/exposures/files -u "http://$T" ;;
    whatweb-h1) cap whatweb-h1 box "$WEBTOOLS_IMAGE" whatweb -a 4 -U 'Mozilla/5.0 (X11)' "http://$T/" ;;
    wpscan-h1) cap wpscan-h1 box -v "$WPSCAN_DB:/wpscan/.wpscan/db:ro" "$WPSCAN_IMAGE" \
      --url "http://$T/" --force --wp-content-dir wp-content --no-update --no-banner --random-user-agent -e u1-2 --max-threads 1 ;;
    hydra-h1) cap hydra-h1 tbox bash -c "
      cd /tmp && hydra -I -t 2 -L /capture/users.txt -P /capture/passwords.txt $TLS_IP https-head /admin
      hydra -I -t 2 -l guest -P /capture/passwords.txt ftp://$FTP_IP" ;;
    ffuf-h1) cap ffuf-h1 tbox ffuf -s -u "http://$T/FUZZ" -w /capture/paths.txt -t 2 -X HEAD -H 'X-Test: 1' -H 'User-Agent: Mozilla/5.0 (X11)' ;;
    sqlmap-h1) cap sqlmap-h1 tbox sqlmap -u "http://$T/item?id=5" --cookie 'sid=1' --batch --flush-session --technique=E --random-agent --output-dir /tmp/s ;;
    nikto-h1) cap nikto-h1 bash -c "sed 's/^UPDATES=.*/UPDATES=no/' /etc/nikto/config.txt > '$WORK/nikto.conf'; nikto -config '$WORK/nikto.conf' -h https://$TLS_IP -Tuning 1 -nointeractive -maxtime 20s" ;;
    openssh-h1) cap openssh-h1 bash -c "ssh -o KexAlgorithms=curve25519-sha256 -o Ciphers=aes256-ctr -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 root@$SSH_IP true" ;;
    chromium-h1) cap chromium-h1 box "$CHROMIUM_IMAGE" bash -c "
      for u in http://$T/item?id=8 http://$T/upload; do chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --dump-dom \$u; done" ;;
    # No signature may claim these.
    chromeua-h1) cap chromeua-h1 box "$CHROMIUM_IMAGE" bash -c "
      ua='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36'
      for u in http://$T/item?id=8 http://$T/upload; do chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --user-agent=\"\$ua\" --dump-dom \$u; done" ;;
    firefox-h1) cap firefox-h1 box "$CHROMIUM_IMAGE" bash -c "
      for u in http://$T/upload http://$T/item?id=8; do
        timeout 25 firefox-esr --headless --no-remote --profile \$(mktemp -d) --screenshot /tmp/s.png \$u; done" ;;
    urllib-h1) cap urllib-h1 tbox python3 -I -c "
import urllib.request as u
u.urlopen('http://$T/', timeout=5).read()
u.urlopen('http://$T/login', data=b'user=a', timeout=5).read()
u.urlopen(u.Request('http://$T/item?id=1', headers={'User-Agent': 'Mozilla/5.0 (X11)', 'Accept': '*/*'}), timeout=5).read()
" ;;
    pyftp-h1) cap pyftp-h1 tbox python3 -I -c "
import ftplib
f = ftplib.FTP('$FTP_IP', timeout=5)
try:
    f.login('admin', 'wrong')
except ftplib.error_perm:
    pass
f.close()
" ;;
    *) echo "unknown run $1" >&2; return 1 ;;
  esac
}

ALL="curl-a curl-b curl-spoof requests-a requests-b requests-spoof go-a go-b zgrab2-a zgrab2-b
  nmap-a nmap-b nmap-syn masscan-a masscan-b masscan-syn nuclei-a nuclei-b nuclei-c whatweb-a whatweb-b
  wpscan-a wpscan-b hydra-a hydra-b ffuf-a ffuf-b ffuf-spoof sqlmap-a sqlmap-b sqlmap-spoof
  nikto-a nikto-b chromium-a chromium-b chromium-ua firefox-a wget-a wget-b openssh-a ftp-a ids-a"
HELD_OUT="curl-h1 curl-h2 requests-h1 go-h1 wget-h1 zgrab2-h1 nmap-h1 masscan-h1 nuclei-h1 whatweb-h1
  wpscan-h1 hydra-h1 ffuf-h1 sqlmap-h1 nikto-h1 openssh-h1 chromium-h1 chromeua-h1 firefox-h1 urllib-h1 pyftp-h1"
if [[ "${1:-}" == held-out ]]; then
  set -- $HELD_OUT
fi
for r in ${*:-$ALL}; do run "$r"; done
