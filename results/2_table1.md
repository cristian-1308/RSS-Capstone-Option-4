# Table 1: one plaintext control and one TLS run in the same captures
Lines counted in 'tcpdump -nn -A -r FILE', the Session 4 method.

| Capture (file) | 1 Packets | 2 PLAIN marker | 3 TLS marker | 4 10.0.0.2 | 5 Data IV |
|---|---|---|---|---|---|
| Radio, hwsim0 (2_radio.pcap) | 127 | 6 | 0 | 126 | 0 |
| Gateway, sta2 (2_gateway.pcap) | 63 | 3 | 0 | 63 | 0 |

Application proof that both arrived (gateway logs):
```
{"application_anomaly": false, "device": "RSSCAP_PLAIN_Cristian_Andrei", "seq": 1, "src_ip": "10.0.0.1", "temp_c": 22.0, "ts": 1797449590.603}
{"application_anomaly": false, "device": "RSSCAP_PLAIN_Cristian_Andrei", "seq": 2, "src_ip": "10.0.0.1", "temp_c": 22.0, "ts": 1797449591.003}
{"application_anomaly": false, "device": "RSSCAP_PLAIN_Cristian_Andrei", "seq": 3, "src_ip": "10.0.0.1", "temp_c": 22.0, "ts": 1797449591.404}
{"application_anomaly": false, "device": "RSSCAP_TLS_Cristian_Andrei", "seq": 1, "src_ip": "10.0.0.1", "temp_c": 22.0, "tls": "TLSv1.3", "ts": 1797449591.921}
{"application_anomaly": false, "device": "RSSCAP_TLS_Cristian_Andrei", "seq": 2, "src_ip": "10.0.0.1", "temp_c": 22.0, "tls": "TLSv1.3", "ts": 1797449592.337}
{"application_anomaly": false, "device": "RSSCAP_TLS_Cristian_Andrei", "seq": 3, "src_ip": "10.0.0.1", "temp_c": 22.0, "tls": "TLSv1.3", "ts": 1797449592.751}
```
