# Metadata an observer sees, TLS 1.2

| capture | case | trial | connections | data_records | record_bytes_min | record_bytes_median | record_bytes_max | records_per_s | peak_records_in_1s | median_gap_ms | packets | wire_bytes | wire_bytes_per_record | handshake_ms | max_packet_gap_s | cert_name_visible |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 3_tls12_anomaly_r1.pcap | anomaly | r1 | 20 | 20 | 104 | 105 | 106 | 2.4 | 3 | 415.2 | 322 | 60808 | 3040 | 11.3 | 0.4 | yes |
| 3_tls12_anomaly_r2.pcap | anomaly | r2 | 20 | 20 | 105 | 106 | 106 | 2.4 | 3 | 415.6 | 320 | 60691 | 3035 | 11.4 | 0.4 | yes |
| 3_tls12_anomaly_r3.pcap | anomaly | r3 | 20 | 20 | 104 | 105 | 106 | 2.4 | 3 | 417.2 | 320 | 60686 | 3034 | 11.8 | 0.4 | yes |
| 3_tls12_noisy_r1.pcap | noisy | r1 | 70 | 70 | 105 | 106 | 106 | 32.9 | 35 | 29.3 | 1120 | 212434 | 3035 | 11.1 | 0.02 | yes |
| 3_tls12_noisy_r2.pcap | noisy | r2 | 70 | 70 | 104 | 106 | 106 | 31.9 | 35 | 29.7 | 1124 | 212667 | 3038 | 11.1 | 0.02 | yes |
| 3_tls12_noisy_r3.pcap | noisy | r3 | 70 | 70 | 103 | 106 | 106 | 33.8 | 34 | 29.3 | 1120 | 212426 | 3035 | 10.9 | 0.02 | yes |
| 3_tls12_normal_r1.pcap | normal | r1 | 20 | 20 | 105 | 106 | 106 | 2.4 | 3 | 416.2 | 320 | 60691 | 3035 | 11.3 | 0.4 | yes |
| 3_tls12_normal_r2.pcap | normal | r2 | 20 | 20 | 103 | 105 | 106 | 2.4 | 3 | 415.1 | 322 | 60805 | 3040 | 11.0 | 0.4 | yes |
| 3_tls12_normal_r3.pcap | normal | r3 | 20 | 20 | 103 | 106 | 106 | 2.4 | 3 | 415.6 | 320 | 60689 | 3034 | 11.2 | 0.4 | yes |
| 3_tls12_threedigit_r1.pcap | threedigit | r1 | 20 | 20 | 105 | 107 | 107 | 2.4 | 3 | 416.1 | 320 | 60710 | 3036 | 12.3 | 0.4 | yes |
| 3_tls12_threedigit_r2.pcap | threedigit | r2 | 20 | 20 | 105 | 106 | 107 | 2.4 | 3 | 417.6 | 322 | 60828 | 3041 | 14.6 | 0.42 | yes |
| 3_tls12_threedigit_r3.pcap | threedigit | r3 | 20 | 20 | 105 | 107 | 107 | 2.4 | 3 | 414.7 | 320 | 60710 | 3036 | 11.0 | 0.4 | yes |

## All record sizes seen per case (bytes of TCP payload)
- anomaly: [104, 105, 106]
- noisy: [103, 104, 105, 106]
- normal: [103, 104, 105, 106]
- threedigit: [105, 106, 107]

22 C vs 85 C: sizes in both cases [104, 105, 106]; sizes in only one case [103].
Healthy vs noisy: 2.4 vs 32.9 records/s (x13.7).
