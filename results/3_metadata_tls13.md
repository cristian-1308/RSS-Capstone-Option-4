# Metadata an observer sees, TLS 1.3

| capture | case | trial | connections | data_records | record_bytes_min | record_bytes_median | record_bytes_max | records_per_s | peak_records_in_1s | median_gap_ms | packets | wire_bytes | wire_bytes_per_record | handshake_ms | max_packet_gap_s | cert_name_visible |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 3_tls13_anomaly_r1.pcap | anomaly | r1 | 20 | 20 | 97 | 98 | 99 | 2.4 | 3 | 415.2 | 402 | 74928 | 3746 | 11.1 | 0.4 | no |
| 3_tls13_anomaly_r2.pcap | anomaly | r2 | 20 | 20 | 97 | 98 | 99 | 2.4 | 3 | 414.5 | 400 | 74527 | 3726 | 11.3 | 0.4 | no |
| 3_tls13_anomaly_r3.pcap | anomaly | r3 | 20 | 20 | 98 | 99 | 99 | 2.4 | 3 | 415.2 | 404 | 74848 | 3742 | 11.5 | 0.4 | no |
| 3_tls13_noisy_r1.pcap | noisy | r1 | 70 | 70 | 98 | 99 | 99 | 33.4 | 35 | 29.5 | 1400 | 260878 | 3727 | 11.1 | 0.02 | no |
| 3_tls13_noisy_r2.pcap | noisy | r2 | 70 | 70 | 96 | 99 | 99 | 33.6 | 34 | 29.7 | 1402 | 261015 | 3729 | 11.3 | 0.01 | no |
| 3_tls13_noisy_r3.pcap | noisy | r3 | 70 | 70 | 97 | 99 | 99 | 34.0 | 35 | 29.3 | 1402 | 261016 | 3729 | 10.9 | 0.01 | no |
| 3_tls13_normal_r1.pcap | normal | r1 | 20 | 20 | 97 | 99 | 99 | 2.4 | 3 | 415.2 | 400 | 74530 | 3726 | 11.5 | 0.4 | no |
| 3_tls13_normal_r2.pcap | normal | r2 | 20 | 20 | 98 | 99 | 99 | 2.4 | 3 | 414.6 | 402 | 74930 | 3746 | 11.2 | 0.4 | no |
| 3_tls13_normal_r3.pcap | normal | r3 | 20 | 20 | 97 | 99 | 99 | 2.4 | 3 | 415.3 | 406 | 74994 | 3750 | 11.5 | 0.4 | no |
| 3_tls13_threedigit_r1.pcap | threedigit | r1 | 20 | 20 | 98 | 99 | 100 | 2.4 | 3 | 416.9 | 404 | 75347 | 3767 | 12.2 | 0.4 | no |
| 3_tls13_threedigit_r2.pcap | threedigit | r2 | 20 | 20 | 99 | 99 | 100 | 2.4 | 3 | 414.9 | 400 | 74548 | 3727 | 11.5 | 0.4 | no |
| 3_tls13_threedigit_r3.pcap | threedigit | r3 | 20 | 20 | 98 | 99 | 100 | 2.4 | 3 | 414.8 | 402 | 74695 | 3735 | 11.1 | 0.4 | no |

## All record sizes seen per case (bytes of TCP payload)
- anomaly: [97, 98, 99]
- noisy: [96, 97, 98, 99]
- normal: [97, 98, 99]
- threedigit: [98, 99, 100]

22 C vs 85 C: sizes in both cases [97, 98, 99]; sizes in only one case [].
Healthy vs noisy: 2.4 vs 33.7 records/s (x14.0).
