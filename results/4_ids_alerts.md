# Suricata alerts per run (eve.json under results/ids/RUN/)

Runs ending in _default use Suricata's default TLS setting; all others use encryption-handling=full.

| measure | 4_udp_healthy | 4_udp_burst | 4_tls_healthy | 4_tls_burst | 4_tls_persistent | 4_tls_burst_default | 4_tls_persistent_default | 5_open_noisy | 5_shaped_noisy |
|---|---|---|---|---|---|---|---|---|---|
| capture | 4_udp_healthy.pcap | 4_udp_burst.pcap | 4_tls_healthy.pcap | 4_tls_burst.pcap | 4_tls_persistent.pcap | 4_tls_burst.pcap | 4_tls_persistent.pcap | 5_open_noisy.pcap | 5_shaped_noisy.pcap |
| udp_datagrams | 20 | 70 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tls_connections | 0 | 0 | 19 | 70 | 1 | 70 | 1 | 1 | 1 |
| tls_data_records | 0 | 0 | 20 | 70 | 70 | 70 | 70 | 110 | 160 |
| 1000004 UDP rate (course) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1004101 UDP rate, per packet | 0 | 45 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1004003 TLS connection rate | 0 | 0 | 0 | 42 | 0 | 42 | 0 | 0 | 0 |
| 1004005 TLS record rate | 0 | 0 | 0 | 42 | 45 | 0 | 0 | 47 | 0 |
| 1004004 counter 10 conn | 0 | 0 | 2 | 7 | 0 | 7 | 0 | 0 | 0 |
| 1004006 counter 10 records | 0 | 0 | 2 | 7 | 7 | 0 | 0 | 11 | 16 |
| 1004011 JSON 85 (UDP) | 0 | 70 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1004012 JSON 85 (TLS port) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
