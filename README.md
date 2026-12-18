# Radio Systems Security capstone, Option 4: encrypted telemetry

**Better to read this in fullscreen mode**

What TLS hides, what still leaks and what the IDS still sees. Everything runs inside the emulated Mininet-WiFi lab (10.0.0.0/24): no real radios, no real networks.

|  Node  |  Address |                      Role                            |
|--------|----------|------------------------------------------------------|
|  sta1  | 10.0.0.1 | sensor-A                                             |
|  sta2  | 10.0.0.2 | gateway (TLS on 8443, original UDP gateway on 56830) |
|  sta3  | 10.0.0.3 | sensor-B (mutual TLS only)                           |
| hwsim0 |    -     | radio-side capture of the emulated 802.11 frames     |

## Needs
Ubuntu lab VM with the Session 4 project in `/opt/rss-session4`, plus `suricata`, `tcpdump`, `openssl`, `python3-matplotlib`.

## Commands, in run order
Run everything from this folder.

| #  | Terminal |                    Command                  |           Task          |                     Main output                           |
|----|----------|---------------------------------------------|-------------------------|-----------------------------------------------------------|
| 1  |     B    | `sudo bash cap.sh setup SURNAME1_SURNAME2`  | certificates, markers   | `state/`                                                  |
| 2  |     A    | `sudo bash cap.sh topo`                     | topology                | -                                                         |
| 3  |     B    | `sudo bash cap.sh versions`                 | Setup                   | `results/0_versions.txt`                                  |
| 4  |     B    | `sudo bash cap.sh verify`                   | Task 1                  | `results/1_verification.txt`                              |
| 5  |     B    | `sudo bash cap.sh confidentiality`          | Task 2                  | `results/2_table1.md`, `captures/2_*.pcap`                |
| 6  |     B    | `sudo bash cap.sh metadata 1.3`             | Task 3                  | `results/3_metadata_tls13.md`, `3_size_timing_tls13.png`  |
| 7  |     B    | `sudo bash cap.sh ids`                      | Task 4                  | `results/4_ids_alerts.md`, `results/ids/`                 |
| 8  |     B    | `sudo bash cap.sh countermeasure`           | Task 5                  | `results/5_cost.md`, `5_timing.png`                       |
| 9  |     B    | `sudo bash cap.sh tls12`                    | Stretch: TLS 1.2 vs 1.3 | `results/7_tls12_vs_13.md`                                |
| 10 |     B    | `sudo bash cap.sh mtls`                     | Stretch: mutual TLS     | `results/6_mtls.txt`                                      |
| 11 |     A    | type `exit`                                 | -                       | -                                                         |
| 12 |     B    | `sudo bash cap.sh cleanup`                  | clean-up proof          | `results/9_cleanup.txt`                                   |
| 13 |     B    | `sudo bash cap.sh pack`                     | Evidence ZIP            | `~/RSS_Capstone_Opt4_..._Evidence.zip`                    |

## What was built or changed
* `originals/`: the unchanged Session 3 sensor, gateway and rules, and the Session 4 open topology.
* `scripts/iot_sender_tls.py`: UDP to TCP with TLS; certificate and address verification on; TLS 1.2 or 1.3; client certificate; persistent connection; padding; fixed sending rate; CSV timing.
* `scripts/iot_gateway_tls.py`: TLS server, one ACK per record, optional client-certificate check (the certificate name must equal the device name), TCP_NODELAY.
* `topology_capstone.py`: adds sta3.
* `configs/capstone.rules`: the course rate rule plus the capstone rules.
* `scripts/analyze.py`: builds the tables and plots from the captures and logs.
* `pack` also writes `diffs/` against the originals.
* `figures/topology.png`: topology figure for the report.

## How the numbers are obtained
* Suricata reads the captures offline (`-r`) with `--runmode single`, so a replay gives the same counts.
* `app-layer.protocols.tls.encryption-handling=full` is set on the command line so that rules can read TLS record headers. The `_default` columns show the same captures with Suricata's default.
* A "data record" is a TLS application-data record (type `17`) from sensor to gateway, not counting the encrypted TLS 1.3 Finished message. Sizes include the 5-byte record header. The Suricata record rules instead match TCP segments that start `17 03 03`.
* Latency is measured by the sensor: from the moment a reading is due until the gateway's ACK.