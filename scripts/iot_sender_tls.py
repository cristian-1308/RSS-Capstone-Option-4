#!/usr/bin/env python3
"""Sends bounded classroom sensor readings inside the 10.0.0.0/24 lab over verified TLS.

Capstone copy of the Session 3 iot_sender.py (see originals/). Changes: UDP to TCP,
TLS with certificate and address verification, one ACK per record, TLS 1.2 or 1.3,
optional client certificate, persistent connection, padding, fixed sending rate,
and a CSV timing log. The JSON fields are unchanged.
"""
import argparse
import csv
import json
import socket
import ssl
import sys
import time

LAB_CERT = '/opt/rss-session4/state/server.crt'


def make_context(a):
    # create_default_context keeps CERT_REQUIRED and check_hostname=True.
    context = ssl.create_default_context(cafile=a.cafile)
    version = ssl.TLSVersion.TLSv1_2 if a.tls == '1.2' else ssl.TLSVersion.TLSv1_3
    context.minimum_version = version
    context.maximum_version = version
    if a.cert:
        context.load_cert_chain(a.cert, a.key)
    return context


def connect(a, context):
    raw = socket.create_connection((a.target, a.port), timeout=5)
    try:
        return context.wrap_socket(raw, server_hostname=a.target)
    except BaseException:
        raw.close()
        raise


def main():
    p = argparse.ArgumentParser(description='Simulated IoT sensor traffic over TLS')
    p.add_argument('--device', required=True)
    p.add_argument('--target', default='10.0.0.2')
    p.add_argument('--port', type=int, default=8443)
    p.add_argument('--count', type=int, default=5)
    p.add_argument('--interval', type=float, default=0.4)
    p.add_argument('--temp', type=float, default=23.0)
    p.add_argument('--tls', choices=['1.2', '1.3'], default='1.3')
    p.add_argument('--conn', choices=['per-message', 'persistent'], default='per-message')
    p.add_argument('--pad-to', type=int, default=0, help='pad each JSON record to this many bytes')
    p.add_argument('--cafile', default=LAB_CERT, help='the only certificate the sensor trusts')
    p.add_argument('--cert', help='client certificate (mutual TLS)')
    p.add_argument('--key', help='client private key (mutual TLS)')
    p.add_argument('--log', help='CSV file with one row per record')
    p.add_argument('--duration', type=float, default=0,
                   help='profile mode: one reading every --every seconds for this long')
    p.add_argument('--every', type=float, default=1.0)
    p.add_argument('--burst', type=int, default=0,
                   help='profile mode: extra readings at 0.015 s spacing, starting at 5 s')
    p.add_argument('--slot', type=float, default=0,
                   help='profile mode: fixed sending rate, exactly one record every SLOT seconds')
    a = p.parse_args()
    if a.target not in ('10.0.0.2', '127.0.0.1'):
        p.error('only the lab gateway 10.0.0.2 (or local test 127.0.0.1) is allowed')
    if not 1 <= a.count <= 100 or not 0.01 <= a.interval <= 5:
        p.error('count must be 1..100 and interval 0.01..5 seconds')
    if not 0 <= a.burst <= 100 or not 0 <= a.duration <= 120:
        p.error('burst must be 0..100 and duration 0..120 seconds')
    if a.slot and not (a.duration and 0.05 <= a.slot <= 5 and a.pad_to):
        p.error('--slot needs --duration, --pad-to and a slot of 0.05..5 seconds')

    context = make_context(a)
    device = a.device[:40]
    rows = []
    state = {'conn': None, 'shown': False, 'seq': 0}

    def send(kind, temp, born):
        """Send one record and wait for the gateway's ACK."""
        state['seq'] += 1
        obj = {'device': device, 'seq': state['seq'], 'temp_c': temp,
               'sent_at': round(time.time(), 3)}
        if kind == 'dummy':
            obj = {'device': device, 'dummy': True}
            state['seq'] -= 1
        payload = json.dumps(obj).encode('utf-8')
        if a.pad_to:
            if len(payload) > a.pad_to:
                raise SystemExit('record is longer than --pad-to')
            payload = payload.ljust(a.pad_to, b' ')
        payload += b'\n'
        started = time.time()
        connect_ms = 0.0
        if state['conn'] is None:
            state['conn'] = connect(a, context)
            connect_ms = (time.time() - started) * 1000
        conn = state['conn']
        if not state['shown']:
            print('TLS_VERIFIED=True')
            print(f'TLS_VERSION={conn.version()}')
            print(f'TLS_CIPHER={conn.cipher()[0]}', flush=True)
            state['shown'] = True
        conn.sendall(payload)
        reply = conn.recv(64)
        done = time.time()
        if not reply.startswith(b'ACK'):
            raise ConnectionError(f'gateway answered {reply!r}')
        rows.append({'kind': kind, 'device': device, 'seq': obj.get('seq', 0),
                     'temp_c': obj.get('temp_c', ''), 'born': f'{born:.4f}',
                     'acked': f'{done:.4f}', 'latency_ms': f'{(done - born) * 1000:.2f}',
                     'connect_ms': f'{connect_ms:.2f}', 'payload_bytes': len(payload),
                     'tls': conn.version(), 'cipher': conn.cipher()[0]})
        if a.conn == 'per-message' and not a.slot and not a.duration:
            conn.close()
            state['conn'] = None

    status = 0
    try:
        if not a.duration:                      # same loop as the Session 3 sender
            for _ in range(a.count):
                send('reading', a.temp, time.time())
                time.sleep(a.interval)
        else:                                   # profile mode, one persistent connection
            start = time.time()
            due = [(start + i * a.every + (i * 0.07) % 0.25, a.temp) for i in range(int(a.duration / a.every))]
            due += [(start + 5 + i * 0.015, 85.0) for i in range(a.burst)]
            due.sort()
            if a.slot:
                slots = int(a.duration / a.slot)
                for n in range(slots):
                    time.sleep(max(0.0, start + n * a.slot - time.time()))
                    if due and due[0][0] <= time.time():
                        born, temp = due.pop(0)
                        send('reading', temp, born)
                    else:
                        send('dummy', None, time.time())
                if due:
                    print(f'NOT DELIVERED when the window closed: {len(due)} readings')
            else:
                for born, temp in due:
                    time.sleep(max(0.0, born - time.time()))
                    send('reading', temp, born)
                time.sleep(max(0.0, start + a.duration - time.time()))
    except ssl.SSLCertVerificationError as exc:
        print('TLS_VERIFIED=False')
        print(f'ERROR: certificate verification failed: {exc.verify_message}')
        status = 4
    except (ssl.SSLError, OSError) as exc:
        print(f'ERROR: record not delivered: {type(exc).__name__}: {exc}')
        status = 5
    finally:
        if state['conn'] is not None:
            state['conn'].close()

    if a.log and rows:
        with open(a.log, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
    readings = sum(r['kind'] == 'reading' for r in rows)
    print(f'SENT {readings} readings and {len(rows) - readings} dummy records from {device} '
          f'to {a.target}:{a.port} over TLS {a.tls}', flush=True)
    return status


if __name__ == '__main__':
    sys.exit(main())
