#!/usr/bin/env bash
# Capstone Option 4 driver.  Run on the Ubuntu lab VM:  sudo bash cap.sh <step>
# Terminal A runs "topo" and stays open; Terminal B runs all the other steps.
# Put RUN=demo before "bash" to write to ./demo/ and keep your evidence untouched.
set -uo pipefail

KIT=$(cd "$(dirname "$0")" && pwd)
S4=${S4:-/opt/rss-session4}
OUT=$KIT/${RUN:-.}
R=$OUT/results
C=$OUT/captures
ST=$KIT/state
CERT=$S4/state/server.crt
KEY=$S4/state/server.key
RADIO_IF=${RADIO_IF:-hwsim0}
SEND=$KIT/scripts/iot_sender_tls.py
GW=$KIT/scripts/iot_gateway_tls.py
AN=$KIT/scripts/analyze.py
PIDS=()

die() { echo "STOP: $*" >&2; exit 1; }
say() { printf '\n===== %s =====\n' "$*"; }
[ "$(id -u)" -eq 0 ] || die "run with sudo"
mkdir -p "$R" "$C" "$ST"

give_back() { [ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$KIT" 2>/dev/null; return 0; }
stop_all() {
    local p i
    for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -INT "$p" 2>/dev/null; done
    for p in "${PIDS[@]:-}"; do             # wait until each one has really gone
        [ -n "$p" ] || continue
        for i in $(seq 40); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
        kill -9 "$p" 2>/dev/null
        wait "$p" 2>/dev/null
    done
    PIDS=()
}
trap 'stop_all; give_back' EXIT

node_pid() { pgrep -f "mininet:$1\$" | head -n 1; }
sta() { local n=$1; shift; mnexec -a "$(node_pid "$n")" "$@"; }
need_topology() {
    local n
    for n in sta1 sta2 sta3; do
        [ -n "$(node_pid $n)" ] || die "$n not found. Start Terminal A first: sudo bash cap.sh topo"
    done
    # only a gateway left over from an earlier step, not an editor that has the file open
    pkill -f '^python3 -u .*/iot_gateway(_tls)?\.py --log' 2>/dev/null; sleep 0.3
}
gw_iface() { sta sta2 ip -o -4 addr show | awk '$4 ~ /^10\.0\.0\.2\// {print $2; exit}'; }

# start_cap FILE [radio]  -> adds a tcpdump to PIDS
start_cap() {
    if [ "${2:-}" = radio ]; then
        ip link set "$RADIO_IF" up || die "no $RADIO_IF interface"
        local f=()
        [ "$RADIO_IF" = hwsim0 ] && f=(type data)      # 802.11 data frames, as in Session 4
        tcpdump -Z root -i "$RADIO_IF" --immediate-mode -U -s 0 -w "$1" "${f[@]}" >"$1.log" 2>&1 &
    else
        mnexec -a "$(node_pid sta2)" tcpdump -Z root -i "$(gw_iface)" --immediate-mode -U -s 0 \
            -w "$1" 'tcp port 8443 or udp port 56830' >"$1.log" 2>&1 &
    fi
    PIDS+=($!)
    sleep 1
    kill -0 "${PIDS[-1]}" 2>/dev/null || { cat "$1.log"; die "tcpdump did not start"; }
}
# start_tls_gw LOGFILE [extra gateway arguments]
start_tls_gw() {
    local log=$1; shift
    mnexec -a "$(node_pid sta2)" python3 -u "$GW" --log "$log" --cert "$CERT" --key "$KEY" "$@" \
        >"${log%.jsonl}.console.txt" 2>&1 &
    PIDS+=($!)
    sleep 1
    grep -q 'GATEWAY READY' "${log%.jsonl}.console.txt" || { cat "${log%.jsonl}.console.txt"; die "gateway did not start"; }
}
# the UNCHANGED Session 3 UDP gateway
start_udp_gw() {
    mnexec -a "$(node_pid sta2)" python3 -u "$KIT/originals/iot_gateway.py" --log "$1" \
        >"${1%.jsonl}.console.txt" 2>&1 &
    PIDS+=($!)
    sleep 1
}
tls_send() { local n=$1; shift; sta "$n" python3 "$SEND" --cafile "$CERT" "$@"; }
udp_send() { local n=$1; shift; sta "$n" python3 "$KIT/originals/iot_sender.py" "$@"; }
# first 24 characters only: the gateway keeps 40 characters of a device name
marker() { [ -f "$ST/name" ] || die "run setup first"; cut -c1-24 "$ST/name"; }

step_setup() {
    local name=${1:-}
    [[ "$name" =~ ^[A-Za-z_-]{3,60}$ ]] || die "usage: sudo bash cap.sh setup SURNAME1_SURNAME2 (letters, - and _ only)"
    echo "$name" >"$ST/name"
    for c in mnexec tcpdump openssl suricata python3 pgrep; do
        command -v $c >/dev/null || die "$c is missing (sudo apt-get install -y $c)"
    done
    python3 -c 'import matplotlib' 2>/dev/null || echo "NOTE: no matplotlib, plots will be skipped: sudo apt-get install -y python3-matplotlib"
    [ -f "$S4/topology_open.py" ] || die "$S4/topology_open.py not found (Session 4 lab, step 0.3)"
    install -m 644 "$KIT/topology_capstone.py" "$S4/topology_capstone.py"
    if ! openssl x509 -in "$CERT" -noout -checkend 604800 >/dev/null 2>&1; then
        bash "$S4/scripts/generate_cert.sh"
    fi
    # Client certificates for mutual TLS: one small lab CA, one certificate per sensor.
    local P=$ST/pki d
    mkdir -p "$P"
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/O=RSS Lab/CN=capstone-client-ca" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
        -keyout "$P/ca.key" -out "$P/ca.crt" 2>/dev/null
    for d in sensor-A sensor-B; do
        openssl req -newkey rsa:2048 -nodes -subj "/O=RSS Lab/CN=$d" -keyout "$P/$d.key" -out "$P/$d.csr" 2>/dev/null
        printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n' >"$P/ext"
        openssl x509 -req -days 30 -in "$P/$d.csr" -CA "$P/ca.crt" -CAkey "$P/ca.key" -CAcreateserial \
            -extfile "$P/ext" -out "$P/$d.crt" 2>/dev/null
    done
    # a certificate nobody trusts: for the refusal tests
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=sensor-A" \
        -addext "subjectAltName=IP:10.0.0.2" -keyout "$P/rogue.key" -out "$P/rogue.crt" 2>/dev/null
    chmod 600 "$P"/*.key
    echo "SETUP OK. Names: $name. Now open Terminal A:  sudo bash cap.sh topo"
}

step_topo() {
    local home py
    home=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)
    py=$home/mininet-wifi-venv/bin/python
    [ -x "$py" ] || py=/usr/bin/python3
    trap - EXIT
    systemctl start openvswitch-switch 2>/dev/null     # as in the Session 4 setup step
    mn -c >/dev/null 2>&1
    exec env PYTHONPATH=/opt/mininet-wifi MPLBACKEND=Agg "$py" "$S4/topology_capstone.py"
}

step_versions() {
    { say "date"; date -Is
      say "Ubuntu"; lsb_release -d; uname -r
      say "Mininet-WiFi"
      grep -hsE "VERSION *= *['\"]" /opt/mininet-wifi/mn_wifi/net.py
      git -c safe.directory=/opt/mininet-wifi -C /opt/mininet-wifi log -1 --format='git commit %h, %cd' 2>/dev/null
      say "Mininet"; mn --version 2>&1
      say "Suricata"; suricata -V
      say "Python / OpenSSL"; python3 --version; python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
      say "Open vSwitch"; ovs-vsctl --version | head -n 1
      say "Server certificate"; openssl x509 -in "$CERT" -noout -subject -dates -ext subjectAltName
      say "Wazuh"; echo "Not used by Option 4. Record the manager version from the Wazuh VM:"
      echo "sudo /var/ossec/bin/wazuh-control info"
    } 2>&1 | tee "$R/0_versions.txt"
}

step_verify() {
    need_topology
    local m; m=$(marker)
    : >"$R/1_gateway.jsonl"
    start_tls_gw "$R/1_gateway.jsonl"
    { say "A. right certificate: verified and delivered"
      tls_send sta1 --device "sensor-A-$m" --count 3 --temp 22
      echo "gateway log lines now: $(wc -l <"$R/1_gateway.jsonl")"
      say "B. sensor trusts a different certificate: must refuse before sending"
      sta sta1 python3 "$SEND" --cafile "$ST/pki/rogue.crt" --device "sensor-A-REFUSED" --count 1
      echo "exit code $?"
      sleep 1
      say "gateway log (the REFUSED reading must be absent)"
      cat "$R/1_gateway.jsonl"
      echo "lines containing REFUSED: $(grep -c REFUSED "$R/1_gateway.jsonl")"
    } 2>&1 | tee "$R/1_verification.txt"
}

count_line() {  # capture-file label
    local t n
    t=$(mktemp)
    tcpdump -nn -A -r "$1" >"$t" 2>/dev/null
    n=$(tcpdump -nn -r "$1" 2>/dev/null | wc -l)
    echo "| $2 | $n | $(grep -a -c "RSSCAP_PLAIN_$m" "$t") | $(grep -a -c "RSSCAP_TLS_$m" "$t") | $(grep -a -c -F 10.0.0.2 "$t") | $(grep -a -c 'Data IV' "$t") |"
    rm -f "$t"
}

step_confidentiality() {
    need_topology
    local m; m=$(marker)
    start_udp_gw "$R/2_gateway_udp.jsonl"
    start_tls_gw "$R/2_gateway_tls.jsonl"
    start_cap "$C/2_radio.pcap" radio
    start_cap "$C/2_gateway.pcap"
    say "plaintext control: unchanged Session 3 sender (UDP)"
    udp_send sta1 --device "RSSCAP_PLAIN_$m" --count 3 --temp 22
    say "same readings over TLS"
    tls_send sta1 --device "RSSCAP_TLS_$m" --count 3 --temp 22
    sleep 2
    stop_all
    { echo "# Table 1: one plaintext control and one TLS run in the same captures"
      echo "Lines counted in 'tcpdump -nn -A -r FILE', the Session 4 method."
      echo
      echo "| Capture (file) | 1 Packets | 2 PLAIN marker | 3 TLS marker | 4 10.0.0.2 | 5 Data IV |"
      echo "|---|---|---|---|---|---|"
      count_line "$C/2_radio.pcap" "Radio, hwsim0 (2_radio.pcap)"
      count_line "$C/2_gateway.pcap" "Gateway, sta2 (2_gateway.pcap)"
      echo
      echo "Application proof that both arrived (gateway logs):"
      echo '```'
      grep -h "RSSCAP_" "$R/2_gateway_udp.jsonl" | tail -n 3
      grep -h "RSSCAP_" "$R/2_gateway_tls.jsonl" | tail -n 3
      echo '```'
    } | tee "$R/2_table1.md"
}

step_metadata() {
    need_topology
    local v=${1:-1.3} tag trial case
    [[ "$v" = 1.2 || "$v" = 1.3 ]] || die "usage: metadata [1.2|1.3]"
    tag=${v/./}
    rm -f "$C/3_tls${tag}_"*
    start_tls_gw "$R/3_gateway_tls${tag}.jsonl"
    local gwpid=("${PIDS[@]}")
    for trial in 1 2 3; do
        for case in normal anomaly threedigit noisy; do
            say "TLS $v  $case  trial $trial"
            PIDS=()
            start_cap "$C/3_tls${tag}_${case}_r${trial}.pcap"
            case $case in
                normal)     tls_send sta1 --tls "$v" --device sensor-A --count 20 --interval 0.4 --temp 22 ;;
                anomaly)    tls_send sta1 --tls "$v" --device sensor-A --count 20 --interval 0.4 --temp 85 ;;
                threedigit) tls_send sta1 --tls "$v" --device sensor-A --count 20 --interval 0.4 --temp 105 ;;
                noisy)      tls_send sta1 --tls "$v" --device sensor-A --count 70 --interval 0.015 --temp 85 ;;
            esac
            sleep 1
            stop_all
        done
    done
    PIDS=("${gwpid[@]}")
    stop_all
    python3 "$AN" metadata "$R" "$C" "$v"
}

# run_suricata CASE CAPTURE [full|default]
# "default": Suricata stops looking at TLS payload once encryption starts.
# "full": it keeps inspecting, so a rule can read the 5-byte record header.
# Single-threaded replay, so that the same capture always gives the same counts.
run_suricata() {
    rm -rf "$R/ids/$1"; mkdir -p "$R/ids/$1"
    suricata -r "$2" -c /etc/suricata/suricata.yaml -S "$KIT/configs/capstone.rules" --runmode single \
        --set app-layer.protocols.tls.encryption-handling="${3:-full}" \
        -l "$R/ids/$1" -k none >"$R/ids/$1/console.txt" 2>&1 || { cat "$R/ids/$1/console.txt"; die "suricata failed"; }
}

step_ids() {
    need_topology
    local case pid
    say "rule test"
    suricata -T -c /etc/suricata/suricata.yaml -S "$KIT/configs/capstone.rules" -l "$R" 2>&1 | tee "$R/4_rule_test.txt"
    grep -q 'successfully loaded' "$R/4_rule_test.txt" || die "rules did not load"
    for case in udp_healthy udp_burst tls_healthy tls_burst tls_persistent; do
        say "$case"
        PIDS=()
        case $case in
            udp_*) start_udp_gw "$R/4_gateway_${case}.jsonl" ;;
            *)     start_tls_gw "$R/4_gateway_${case}.jsonl" ;;
        esac
        start_cap "$C/4_${case}.pcap"
        case $case in
            udp_healthy)    udp_send sta1 --device sensor-A --count 20 --interval 0.4 --temp 22 ;;
            udp_burst)      udp_send sta1 --device sensor-A --count 70 --interval 0.015 --temp 85 ;;
            tls_healthy)    tls_send sta1 --device sensor-A --count 20 --interval 0.4 --temp 22 ;;
            tls_burst)      tls_send sta1 --device sensor-A --count 70 --interval 0.015 --temp 85 ;;
            tls_persistent) tls_send sta1 --conn persistent --device sensor-A --count 70 --interval 0.015 --temp 85 ;;
        esac
        sleep 2
        stop_all
        run_suricata "$case" "$C/4_${case}.pcap"
    done
    run_suricata tls_burst_default "$C/4_tls_burst.pcap" default
    run_suricata tls_persistent_default "$C/4_tls_persistent.pcap" default
    python3 "$AN" ids "$R" "$C"
}

step_countermeasure() {
    need_topology
    local case extra
    for case in open_healthy open_noisy shaped_healthy shaped_noisy; do
        say "$case (40 s)"
        PIDS=()
        case $case in
            open_healthy)   extra="" ;;
            open_noisy)     extra="--burst 70" ;;
            shaped_healthy) extra="--slot 0.25 --pad-to 256" ;;
            shaped_noisy)   extra="--burst 70 --slot 0.25 --pad-to 256" ;;
        esac
        start_tls_gw "$R/5_gateway_${case}.jsonl"
        start_cap "$C/5_${case}.pcap"
        # shellcheck disable=SC2086
        tls_send sta1 --device sensor-A --temp 22 --duration 40 --every 1 $extra --log "$R/5_${case}.csv"
        sleep 1
        stop_all
    done
    run_suricata open_noisy "$C/5_open_noisy.pcap"
    run_suricata shaped_noisy "$C/5_shaped_noisy.pcap"
    python3 "$AN" cost "$R" "$C"
    python3 "$AN" ids "$R" "$C" >/dev/null && echo "IDS table updated: results/4_ids_alerts.md"
}

step_tls12() {
    step_metadata 1.2
    [ -f "$R/3_metadata_tls13.csv" ] || die "run 'metadata 1.3' first, then 'tls12' again"
    python3 "$AN" tlscompare "$R" "$C"
}

step_mtls() {
    need_topology
    local P=$ST/pki
    : >"$R/6_gateway_mtls.jsonl"
    start_tls_gw "$R/6_gateway_mtls.jsonl" --client-ca "$P/ca.crt"
    start_cap "$C/6_mtls_radio.pcap" radio
    { say "1. sensor-A with its own certificate (sta1): accepted"
      tls_send sta1 --cert "$P/sensor-A.crt" --key "$P/sensor-A.key" --device sensor-A --count 3
      say "2. sensor-B with its own certificate (sta3): accepted"
      tls_send sta3 --cert "$P/sensor-B.crt" --key "$P/sensor-B.key" --device sensor-B --count 3
      say "3. no client certificate: refused"
      tls_send sta3 --device sensor-B --count 1
      say "4. self-made certificate that says sensor-A: refused"
      tls_send sta3 --cert "$P/rogue.crt" --key "$P/rogue.key" --device sensor-A --count 1
      say "5. valid sensor-B certificate claiming to be sensor-A: refused by the name check"
      tls_send sta3 --cert "$P/sensor-B.crt" --key "$P/sensor-B.key" --device sensor-A --count 1
      sleep 1
      say "gateway log"
      cat "$R/6_gateway_mtls.jsonl"
      say "MAC addresses, the identity the Session 3 quarantine uses"
      for n in sta1 sta3; do sta $n ip -br link show dev "$n-wlan0"; done
    } 2>&1 | tee "$R/6_mtls.txt"
    sleep 1
    stop_all
    { say "source MAC addresses anyone can read on the radio (6_mtls_radio.pcap)"
      tcpdump -nn -e -r "$C/6_mtls_radio.pcap" 2>/dev/null | grep -o 'SA:[0-9a-f:]*' | sort | uniq -c
    } | tee -a "$R/6_mtls.txt"
}

step_cleanup() {
    [ -z "$(node_pid sta1)" ] || die "type 'exit' in Terminal A first, then run cleanup"
    { date -Is
      say "sudo mn -c"; mn -c 2>&1
      say "lab processes still running (none expected)"
      pgrep -af 'iot_gateway|iot_sender|tcpdump|hostapd|mininet:' || echo "none"
      say "virtual links left (none expected)"
      ip -br link | grep -E 'sta[0-9]|ap1|mon-' || echo "none"
      say "OVS bridges"; ovs-vsctl list-br | grep . || echo "none"
    } 2>&1 | tee "$R/9_cleanup.txt"
}

step_pack() {
    local m z t
    marker >/dev/null || exit 1
    m=$(cat "$ST/name")                       # the full names for the file name
    z=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)/RSS_Capstone_Opt4_${m}_Evidence.zip
    t=$(mktemp -d)
    mkdir -p "$t/RSS_Capstone_Opt4"
    cp -r "$KIT/README.md" "$KIT/cap.sh" "$KIT/scripts" "$KIT/originals" "$KIT/configs" \
          "$KIT/topology_capstone.py" "$KIT/figures" "$KIT/captures" "$KIT/results" "$t/RSS_Capstone_Opt4/"
    mkdir -p "$t/RSS_Capstone_Opt4/diffs"
    diff -u "$KIT/originals/iot_sender.py" "$SEND" >"$t/RSS_Capstone_Opt4/diffs/sender.diff"
    diff -u "$KIT/originals/iot_gateway.py" "$GW" >"$t/RSS_Capstone_Opt4/diffs/gateway.diff"
    diff -u "$KIT/originals/topology_open.py" "$KIT/topology_capstone.py" >"$t/RSS_Capstone_Opt4/diffs/topology.diff"
    cp "$CERT" "$t/RSS_Capstone_Opt4/configs/server.crt"
    find "$t" -name '*.key' -delete
    find "$t" -name '__pycache__' -type d -exec rm -rf {} +
    rm -f "$z"
    (cd "$t" && python3 -m zipfile -c "$z" RSS_Capstone_Opt4)
    rm -rf "$t"
    [ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER" "$z"
    echo "CREATED $z"
    echo "private keys inside (must be 0): $(python3 -m zipfile -l "$z" | grep -c '\.key')"
}

case ${1:-} in
    setup) step_setup "${2:-}" ;;
    topo) step_topo ;;
    versions) step_versions ;;
    verify) step_verify ;;
    confidentiality) step_confidentiality ;;
    metadata) step_metadata "${2:-1.3}" ;;
    ids) step_ids ;;
    countermeasure) step_countermeasure ;;
    tls12) step_tls12 ;;
    mtls) step_mtls ;;
    cleanup) step_cleanup ;;
    pack) step_pack ;;
    *) sed -n '2,4p' "$0"; echo "steps: setup topo versions verify confidentiality metadata ids countermeasure tls12 mtls cleanup pack" ;;
esac
