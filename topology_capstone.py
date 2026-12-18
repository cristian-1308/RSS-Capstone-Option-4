#!/usr/bin/env python3
"""
Radio Systems Security - Session 4
Capstone copy of the Session 4 open topology, with a second sensor (sta3).

    ap1   : Open vSwitch access point, SSID "RSS-S4-OPEN", no link encryption.
            Runs standalone (no external controller / no POX needed).
    sta1  : 10.0.0.1/8  (client / sender)
    sta2  : 10.0.0.2/8  (server / receiver, capture point)
    sta3  : 10.0.0.3/8  (second sensor, added for the capstone)

Start with:
    sudo env PYTHONPATH=/opt/mininet-wifi "$HOME/mininet-wifi-venv/bin/python" \
        /opt/rss-session4/topology_open.py

Before the mininet-wifi> prompt appears, the script checks that both stations
really joined the access point and that sta1 can ping sta2, and prints
"WLAN CHECK: OK" or "WLAN CHECK: FAILED" (see scripts/wlan_health.py).

Add --check to start the WLAN, run only that check and stop again (no prompt).
"""
import argparse
import os
import sys

from mn_wifi.net import Mininet_wifi
from mn_wifi.cli import CLI
from mininet.log import setLogLevel, info

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts"))
import wlan_health  # noqa: E402  (start-up check, scripts/wlan_health.py)

SSID = "RSS-S4-OPEN"
CHANNEL = 1


def topology(check_only=False):
    wlan_health.begin()     # clean start: no second topology, no old radios

    net = Mininet_wifi()

    info("*** Creating open access point and stations\n")
    ap1 = net.addAccessPoint(
        "ap1", ssid=SSID, mode="g", channel=str(CHANNEL),
        failMode="standalone", position="50,50,0")
    sta1 = net.addStation("sta1", ip="10.0.0.1/8", position="30,50,0")
    sta2 = net.addStation("sta2", ip="10.0.0.2/8", position="70,50,0")
    sta3 = net.addStation("sta3", ip="10.0.0.3/8", position="50,60,0")

    net.setPropagationModel(model="logDistance", exp=3)

    info("*** Configuring wifi nodes\n")
    net.configureWifiNodes()

    info("*** Building and starting network (standalone AP, no controller)\n")
    net.build()
    ap1.start([])

    # Mininet-WiFi does not verify that the stations joined the access point.
    # Check it (and repair it if needed) before anyone types a command.
    usable = wlan_health.verify(ap1, [sta1, sta2, sta3], SSID, channel=CHANNEL)

    if usable is not False:
        info("*** Open WLAN ready: sta1=10.0.0.1  sta2=10.0.0.2  sta3=10.0.0.3  ssid=%s\n" % SSID)
    if not check_only:
        CLI(net)

    info("*** Stopping network\n")
    net.stop()
    return 0 if (usable or not check_only) else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Capstone open Wi-Fi topology")
    parser.add_argument("--check", action="store_true",
                        help="start the WLAN, run the start-up check, then stop")
    args = parser.parse_args()
    setLogLevel("info")
    sys.exit(topology(args.check))
