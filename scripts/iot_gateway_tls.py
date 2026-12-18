#!/usr/bin/env python3
"""Isolated Wi-Fi IoT exercise: bounded telemetry gateway over TLS.

Capstone copy of the Session 3 iot_gateway.py (see originals/). Changes: UDP to TCP
with TLS, one JSON record per line, one ACK per record, one thread per connection,
optional mutual TLS (the certificate name must match the device name).
The logged fields and the temperature check are unchanged.
"""
import argparse
import json
import signal
import socket
import ssl
import threading
import time
from pathlib import Path

RUNNING = True
LOCK = threading.Lock()
STATE = '/opt/rss-session4/state'


def shutdown(_signal, _frame):
    global RUNNING
    RUNNING = False


def write(log, record, counter):
    with LOCK:
        counter[0] += 1
        log.write(json.dumps(record, sort_keys=True) + '\n')
        if counter[0] <= 6 or counter[0] % 20 == 0 or 'error' in record:
            print(json.dumps(record, sort_keys=True), flush=True)


def handle(raw, source, context, log, counter, mtls):
    try:
        raw.settimeout(10)                      # also limits the handshake
        # Send each ACK at once. Without this, TLS 1.3 adds about 40 ms per connection
        # (the ACK waits behind the session ticket: Nagle meeting delayed ACK).
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with context.wrap_socket(raw, server_side=True) as conn:
            peer = conn.getpeercert() if mtls else None
            name = dict(x[0] for x in peer['subject']).get('commonName') if peer else None
            buffer = b''
            while RUNNING:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buffer += chunk
                if len(buffer) > 65536:
                    return
                while b'\n' in buffer:
                    data, buffer = buffer.split(b'\n', 1)
                    reply = b'ACK\n'
                    try:
                        payload = json.loads(data.decode('utf-8'))
                        device = str(payload['device'])[:40]
                        if mtls and device != name:
                            record = {'ts': round(time.time(), 3), 'src_ip': source[0],
                                      'client_cn': name, 'device': device,
                                      'error': 'identity mismatch: certificate does not name this device'}
                            reply = b'REJECT identity\n'
                        elif payload.get('dummy') is True:
                            record = {'ts': round(time.time(), 3), 'src_ip': source[0],
                                      'device': device, 'dummy': True}
                        else:
                            temp = float(payload['temp_c'])
                            seq = int(payload['seq'])
                            if not (-50 <= temp <= 150):
                                raise ValueError('temperature outside accepted input range')
                            record = {'ts': round(time.time(), 3), 'src_ip': source[0],
                                      'device': device, 'seq': seq, 'temp_c': temp,
                                      'application_anomaly': bool(temp >= 70),
                                      'tls': conn.version()}
                            if name:
                                record['client_cn'] = name
                    except (KeyError, UnicodeError, ValueError, TypeError, json.JSONDecodeError) as exc:
                        record = {'ts': round(time.time(), 3), 'src_ip': source[0],
                                  'error': f'invalid telemetry: {type(exc).__name__}'}
                    write(log, record, counter)
                    conn.sendall(reply)
    except (ssl.SSLError, OSError) as exc:
        write(log, {'ts': round(time.time(), 3), 'src_ip': source[0],
                    'error': f'connection failed: {type(exc).__name__}: {exc}'}, counter)
    finally:
        raw.close()


def main():
    p = argparse.ArgumentParser(description='Classroom TLS telemetry receiver')
    p.add_argument('--bind', default='10.0.0.2')
    p.add_argument('--port', type=int, default=8443)
    p.add_argument('--log', default='iot-gateway-tls.jsonl')
    p.add_argument('--cert', default=f'{STATE}/server.crt')
    p.add_argument('--key', default=f'{STATE}/server.key')
    p.add_argument('--client-ca', help='require a client certificate signed by this CA (mutual TLS)')
    a = p.parse_args()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2     # the sensor picks 1.2 or 1.3
    context.load_cert_chain(a.cert, a.key)
    if a.client_ca:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(a.client_ca)
    Path(a.log).parent.mkdir(parents=True, exist_ok=True)
    counter = [0]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock, \
            open(a.log, 'a', encoding='utf-8', buffering=1) as log:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((a.bind, a.port))
        sock.listen(64)
        sock.settimeout(1.0)
        mode = 'mutual TLS' if a.client_ca else 'TLS'
        print(f'GATEWAY READY on {a.bind}:{a.port} ({mode})', flush=True)
        while RUNNING:
            try:
                raw, source = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, daemon=True,
                             args=(raw, source, context, log, counter, bool(a.client_ca))).start()
        time.sleep(0.3)
    print('GATEWAY STOPPED', flush=True)


if __name__ == '__main__':
    main()
