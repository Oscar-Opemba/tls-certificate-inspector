import argparse
import datetime as dt
import json
import socket
import ssl
from common import serve

def analyze(values):
    host = values.get('host', '').strip()
    try: port = int(values.get('port', '443'))
    except ValueError: return {'error': 'Port must be an integer.'}
    if not host or any(ch in host for ch in '/?#@') or not (1 <= port <= 65535):
        return {'error': 'Enter a hostname only and a TCP port from 1 to 65535.'}
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=8) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
            not_after = cert.get('notAfter', '')
            expiry = dt.datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z') if not_after else None
            days = (expiry - dt.datetime.utcnow()).days if expiry else None
            subject = {k: v for part in cert.get('subject', ()) for k, v in part}
            issuer = {k: v for part in cert.get('issuer', ()) for k, v in part}
            sans = [v for kind, v in cert.get('subjectAltName', ()) if kind == 'DNS']
            return {'host': host, 'port': port, 'tls_version': tls.version(), 'cipher': tls.cipher()[0] if tls.cipher() else None, 'subject': subject, 'issuer': issuer, 'expires_utc': not_after, 'days_until_expiry': days, 'subject_alt_names': sans, 'verified_by_system_trust_store': True}

def main():
    parser = argparse.ArgumentParser(description='Inspect one authorized TLS endpoint without scanning.')
    parser.add_argument('host', nargs='?'); parser.add_argument('--port', default='443'); parser.add_argument('--web', action='store_true'); parser.add_argument('--listen-port', type=int, default=8081)
    args = parser.parse_args()
    if args.web: serve('TLS Certificate Inspector', [('host','Hostname','text','example.com'),('port','Port','number','443')], analyze, args.listen_port)
    elif args.host: print(json.dumps(analyze({'host':args.host,'port':args.port}), indent=2, default=str))
    else: parser.print_help()

if __name__ == '__main__': main()
