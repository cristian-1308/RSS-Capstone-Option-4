# Fixed sending rate: cost against leak removed

| measure | open_healthy | open_noisy | shaped_healthy | shaped_noisy |
|---|---|---|---|---|
| capture | 5_open_healthy.pcap | 5_open_noisy.pcap | 5_shaped_healthy.pcap | 5_shaped_noisy.pcap |
| timing_file | 5_open_healthy.csv | 5_open_noisy.csv | 5_shaped_healthy.csv | 5_shaped_noisy.csv |
| readings_delivered | 40 | 110 | 40 | 110 |
| dummy_records | 0 | 0 | 120 | 50 |
| records_on_wire | 40 | 110 | 160 | 160 |
| record_sizes | 98 99 | 98 99 100 | 279 | 279 |
| records_per_s | 0.99 | 2.78 | 4.0 | 4.0 |
| peak_records_in_1s | 2 | 68 | 5 | 5 |
| wire_bytes | 16435 | 34381 | 84031 | 84151 |
| duration_s | 40.0 | 40.0 | 39.8 | 39.8 |
| bytes_per_s | 411 | 859 | 2114 | 2116 |
| latency_ms_median | 3.7 | 3.6 | 118.6 | 6879.2 |
| latency_ms_p95 | 5.8 | 4.6 | 233.8 | 15529.4 |
| latency_ms_max | 28.5 | 21.0 | 244.2 | 16584.6 |
| anomalous_latency_ms_max | - | 4.6 | - | 16468.9 |
| max_packet_gap_s | 1.07 | 1.07 | 0.26 | 0.26 |
