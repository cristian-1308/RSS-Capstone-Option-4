#!/usr/bin/env python3
"""Turns the capstone captures and logs into the report tables and plots.

Standard library only; plots are skipped if matplotlib is missing.
Usage: analyze.py {metadata|ids|cost|tlscompare} RESULTS_DIR CAPTURES_DIR
"""
import collections
import csv
import json
import statistics as st
import struct
import sys
from pathlib import Path

try:
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
except ImportError:
    plt = None

GW_IP = '10.0.0.2'
TLS_PORT = 8443


def packets(path):
    """Yield (time, wire_length, frame) from an Ethernet pcap."""
    with open(path, 'rb') as f:
        head = f.read(24)
        order = '<' if head[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        unit = 1e9 if head[:4] in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d') else 1e6
        if struct.unpack(order + 'I', head[20:24])[0] != 1:
            raise SystemExit(f'{path}: not an Ethernet capture')
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, inc, orig = struct.unpack(order + 'IIII', h)
            yield sec + frac / unit, orig, f.read(inc)


def tcp_fields(frame):
    """(src, dst, sport, dport, seq, flags, payload) or None."""
    if len(frame) < 34 or frame[12:14] != b'\x08\x00' or frame[23] != 6:
        return None
    ihl = (frame[14] & 15) * 4
    total = struct.unpack('!H', frame[16:18])[0]
    src = '.'.join(map(str, frame[26:30]))
    dst = '.'.join(map(str, frame[30:34]))
    o = 14 + ihl
    sport, dport, seq = struct.unpack('!HHI', frame[o:o + 8])
    off = (frame[o + 12] >> 4) * 4
    return src, dst, sport, dport, seq, frame[o + 13], frame[o + off:14 + total]


def study(path):
    """What an observer can measure from a capture of TLS telemetry."""
    all_packets = list(packets(path))
    times = [t for t, _, _ in all_packets]
    seen, after_ccs, version = set(), {}, {}
    records = []          # (time, sensor, payload bytes) of records carrying readings
    syn_time, first_data = {}, {}
    handshake_ms = []
    for t, _, frame in all_packets:
        p = tcp_fields(frame)
        if not p:
            continue
        src, dst, sport, dport, seq, flags, data = p
        if dport != TLS_PORT or dst != GW_IP:
            continue
        key = (src, sport)
        if flags & 0x02 and not flags & 0x10:
            syn_time.setdefault(key, t)
        if not data or (key, seq) in seen:       # ignore retransmissions
            continue
        seen.add((key, seq))
        i = 0
        while i + 5 <= len(data):
            kind, length = data[i], struct.unpack('!H', data[i + 3:i + 5])[0]
            size = 5 + length
            if kind == 0x14:                     # ChangeCipherSpec
                after_ccs[key] = True
            elif after_ccs.get(key):             # first record after it: Finished
                after_ccs[key] = False
                version[key] = '1.2' if kind == 0x16 else '1.3'
            elif kind == 0x17 and key in version:
                records.append((t, src, size))
                if key not in first_data and key in syn_time:
                    first_data[key] = t
                    handshake_ms.append((t - syn_time[key]) * 1000)
            i += size
    sizes = [s for _, _, s in records]
    stamps = [t for t, _, _ in records]
    gaps = [b - a for a, b in zip(stamps, stamps[1:])]
    span = stamps[-1] - stamps[0] if len(stamps) > 1 else 0
    wire = sum(length for _, length, _ in all_packets)
    duration = times[-1] - times[0] if len(times) > 1 else 0
    peak = 0
    j = 0
    for i, t in enumerate(stamps):
        while t - stamps[j] > 1.0:
            j += 1
        peak = max(peak, i - j + 1)
    return {
        'connections': len(syn_time), 'records': len(records), 'sizes': sizes,
        'times': [t - times[0] for t in stamps] if times else [],
        'packets': len(all_packets), 'wire_bytes': wire, 'duration_s': duration,
        'bytes_per_s': wire / duration if duration else 0,
        'records_per_s': (len(records) - 1) / span if span else 0,
        'peak_records_in_1s': peak,
        'median_gap_ms': st.median(gaps) * 1000 if gaps else 0,
        'max_gap_s': max((b - a for a, b in zip(times, times[1:])), default=0),
        'handshake_ms': st.median(handshake_ms) if handshake_ms else 0,
        'cert_name_visible': any(b'rss-s4-lab-server' in f for _, _, f in all_packets),
    }


def write_csv(path, rows):
    with open(path, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def markdown(rows):
    head = list(rows[0])
    lines = ['| ' + ' | '.join(head) + ' |', '|' + '---|' * len(head)]
    lines += ['| ' + ' | '.join(str(r[h]) for h in head) + ' |' for r in rows]
    return '\n'.join(lines) + '\n'


def metadata(res, cap, version):
    tag = version.replace('.', '')
    files = sorted(cap.glob(f'3_tls{tag}_*.pcap'))
    if not files:
        raise SystemExit('no metadata captures found')
    rows, by_case = [], collections.defaultdict(list)
    for path in files:
        _, _, case, trial = path.stem.split('_')
        s = study(path)
        by_case[case].append(s)
        rows.append({
            'capture': path.name, 'case': case, 'trial': trial,
            'connections': s['connections'], 'data_records': s['records'],
            'record_bytes_min': min(s['sizes'], default=0),
            'record_bytes_median': int(st.median(s['sizes'])) if s['sizes'] else 0,
            'record_bytes_max': max(s['sizes'], default=0),
            'records_per_s': round(s['records_per_s'], 1),
            'peak_records_in_1s': s['peak_records_in_1s'],
            'median_gap_ms': round(s['median_gap_ms'], 1),
            'packets': s['packets'], 'wire_bytes': s['wire_bytes'],
            'wire_bytes_per_record': round(s['wire_bytes'] / max(s['records'], 1)),
            'handshake_ms': round(s['handshake_ms'], 1),
            'max_packet_gap_s': round(s['max_gap_s'], 2),
            'cert_name_visible': 'yes' if s['cert_name_visible'] else 'no',
        })
    write_csv(res / f'3_metadata_tls{tag}.csv', rows)
    out = [f'# Metadata an observer sees, TLS {version}\n', markdown(rows)]
    sizes = {c: sorted({x for s in v for x in s['sizes']}) for c, v in by_case.items()}
    rate = {c: st.mean(s['records_per_s'] for s in v) for c, v in by_case.items()}
    out.append('## All record sizes seen per case (bytes of TCP payload)')
    out += [f'- {c}: {sizes[c]}' for c in sizes]
    if 'normal' in sizes and 'anomaly' in sizes:
        shared = sorted(set(sizes['normal']) & set(sizes['anomaly']))
        only = sorted(set(sizes['normal']) ^ set(sizes['anomaly']))
        out.append(f'\n22 C vs 85 C: sizes in both cases {shared}; sizes in only one case {only}.')
    if 'normal' in rate and 'noisy' in rate and rate['normal']:
        out.append(f'Healthy vs noisy: {rate["normal"]:.1f} vs {rate["noisy"]:.1f} records/s '
                   f'(x{rate["noisy"] / rate["normal"]:.1f}).')
    slow = [r['capture'] for r in rows if r['max_packet_gap_s'] > 5]
    if slow:
        out.append(f'\nWARNING: a pause over 5 s in {slow}. The VM probably stalled: repeat the run.')
    text = '\n'.join(out) + '\n'
    (res / f'3_metadata_tls{tag}.md').write_text(text)
    print(text)
    if plt:
        cases = [c for c in ('normal', 'anomaly', 'threedigit', 'noisy') if c in by_case]
        fig, (a1, a2) = plt.subplots(1, 2, figsize=(10, 3.6))
        for i, c in enumerate(cases):
            ys = [x for s in by_case[c] for x in s['sizes']]
            xs = [i + ((k % 21) - 10) / 45 for k in range(len(ys))]
            a1.plot(xs, ys, '.', alpha=0.5)
        a1.set_xticks(range(len(cases)), cases)
        a1.set_ylabel('data record size (bytes)')
        a1.set_title(f'Sizes, TLS {version}')
        for c in cases:
            ts = by_case[c][0]['times']
            a2.step(ts, range(1, len(ts) + 1), where='post', label=c)
        a2.set_xlabel('seconds')
        a2.set_ylabel('data records seen')
        a2.set_title(f'Timing, TLS {version} (trial 1)')
        a2.legend()
        fig.tight_layout()
        fig.savefig(res / f'3_size_timing_tls{tag}.png', dpi=160)


def ids(res, cap):
    names = {1000004: 'UDP rate (course)', 1004101: 'UDP rate, per packet',
             1004003: 'TLS connection rate', 1004005: 'TLS record rate',
             1004004: 'counter 10 conn', 1004006: 'counter 10 records',
             1004011: 'JSON 85 (UDP)', 1004012: 'JSON 85 (TLS port)'}
    order = ['udp_healthy', 'udp_burst', 'tls_healthy', 'tls_burst', 'tls_persistent',
             'tls_burst_default', 'tls_persistent_default', 'open_noisy', 'shaped_noisy']
    rows = []
    for case in order:
        eve = res / 'ids' / case / 'eve.json'
        if not eve.exists():
            continue
        count = collections.Counter()
        for line in eve.read_text().splitlines():
            e = json.loads(line)
            if e.get('event_type') == 'alert':
                count[e['alert']['signature_id']] += 1
        prefix = '5_' if case.endswith('noisy') else '4_'
        pcap = cap / f'{prefix}{case.replace("_default", "")}.pcap'
        sent_udp = sum(1 for _, _, f in packets(pcap)
                       if f[12:14] == b'\x08\x00' and f[23] == 17 and f[30:34] == b'\x0a\x00\x00\x02')
        s = study(pcap)
        row = {'run': prefix + case, 'capture': pcap.name, 'udp_datagrams': sent_udp,
               'tls_connections': s['connections'], 'tls_data_records': s['records']}
        row.update({f'{sid} {names[sid]}': count.get(sid, 0) for sid in names})
        rows.append(row)
    write_csv(res / '4_ids_alerts.csv', rows)
    cols = list(rows[0])
    flipped = [dict([('measure', k)] + [(r['run'], r[k]) for r in rows])
               for k in cols[1:]]
    text = ('# Suricata alerts per run (eve.json under results/ids/RUN/)\n\n'
            'Runs ending in _default use Suricata\'s default TLS setting; all others use '
            'encryption-handling=full.\n\n' + markdown(flipped))
    (res / '4_ids_alerts.md').write_text(text)
    print(text)


def cost(res, cap):
    cases = ['open_healthy', 'open_noisy', 'shaped_healthy', 'shaped_noisy']
    rows, series = [], {}
    for case in cases:
        path = cap / f'5_{case}.pcap'
        s = study(path)
        series[case] = s['times']
        with open(res / f'5_{case}.csv') as f:
            sent = list(csv.DictReader(f))
        readings = [r for r in sent if r['kind'] == 'reading']
        lat = sorted(float(r['latency_ms']) for r in readings)
        anomalous = [float(r['latency_ms']) for r in readings if float(r['temp_c']) >= 70]
        rows.append({
            'case': case, 'capture': path.name, 'timing_file': f'5_{case}.csv',
            'readings_delivered': len(readings), 'dummy_records': len(sent) - len(readings),
            'records_on_wire': s['records'],
            'record_sizes': ' '.join(map(str, sorted(set(s['sizes'])))),
            'records_per_s': round(s['records_per_s'], 2),
            'peak_records_in_1s': s['peak_records_in_1s'],
            'wire_bytes': s['wire_bytes'], 'duration_s': round(s['duration_s'], 1),
            'bytes_per_s': round(s['bytes_per_s']),
            'latency_ms_median': round(st.median(lat), 1),
            'latency_ms_p95': round(lat[int(0.95 * (len(lat) - 1))], 1),
            'latency_ms_max': round(lat[-1], 1),
            'anomalous_latency_ms_max': round(max(anomalous), 1) if anomalous else '-',
            'max_packet_gap_s': round(s['max_gap_s'], 2),
        })
    write_csv(res / '5_cost.csv', rows)
    flipped = [dict([('measure', k)] + [(r['case'], r[k]) for r in rows])
               for k in list(rows[0])[1:]]
    text = '# Fixed sending rate: cost against leak removed\n\n' + markdown(flipped)
    (res / '5_cost.md').write_text(text)
    print(text)
    if plt:
        fig, axes = plt.subplots(2, 2, figsize=(10, 5.5), sharex=True, sharey=True)
        for ax, case in zip(axes.flat, ['open_healthy', 'open_noisy',
                                        'shaped_healthy', 'shaped_noisy']):
            ax.hist(series[case], bins=[x * 0.5 for x in range(0, 83)])
            ax.set_title(case)
        for ax in axes[1]:
            ax.set_xlabel('seconds')
        for ax in axes[:, 0]:
            ax.set_ylabel('records per 0.5 s')
        fig.suptitle('What an observer sees: data records over time')
        fig.tight_layout()
        fig.savefig(res / '5_timing.png', dpi=160)


def tlscompare(res, cap):
    rows = []
    for tag, version in (('12', '1.2'), ('13', '1.3')):
        path = res / f'3_metadata_tls{tag}.csv'
        if not path.exists():
            raise SystemExit(f'run the metadata step for TLS {version} first')
        with open(path) as f:
            data = list(csv.DictReader(f))
        for case in ('normal', 'anomaly', 'threedigit', 'noisy'):
            d = [r for r in data if r['case'] == case]
            if not d:
                continue
            mean = lambda k: round(st.mean(float(r[k]) for r in d), 1)
            rows.append({'tls': version, 'case': case,
                         'record_bytes_median': mean('record_bytes_median'),
                         'wire_bytes_per_record': mean('wire_bytes_per_record'),
                         'packets': mean('packets'), 'handshake_ms': mean('handshake_ms'),
                         'records_per_s': mean('records_per_s'),
                         'cert_name_visible': d[0]['cert_name_visible']})
    write_csv(res / '7_tls12_vs_13.csv', rows)
    text = ('# TLS 1.2 against TLS 1.3 (means of the trials)\n\n'
            'Source: 3_metadata_tls12.csv and 3_metadata_tls13.csv\n\n' + markdown(rows))
    (res / '7_tls12_vs_13.md').write_text(text)
    print(text)


if __name__ == '__main__':
    what, res, cap = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    if what == 'metadata':
        metadata(res, cap, sys.argv[4])
    else:
        {'ids': ids, 'cost': cost, 'tlscompare': tlscompare}[what](res, cap)
