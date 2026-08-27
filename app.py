import argparse
import datetime as dt
import json
import socket
import ssl
from common import serve
from security_utils import assert_public_resolution, validate_host

def analyze(values):
    try:
        allow_private = values.get('_allow_private') == '1'; host = validate_host(values.get('host',''), allow_private=allow_private); port = int(values.get('port','443'))
        if not allow_private: assert_public_resolution(host)
    except (ValueError, TypeError) as exc: return {'error': str(exc) if str(exc) else 'port must be an integer'}
    if not 1 <= port <= 65535: return {'error':'port must be between 1 and 65535'}
    context = ssl.create_default_context(); context.check_hostname = True; context.verify_mode = ssl.CERT_REQUIRED
    try:
        with socket.create_connection((host,port),timeout=8) as raw:
            with context.wrap_socket(raw,server_hostname=host) as tls:
                cert=tls.getpeercert(); not_after=cert.get('notAfter',''); expiry=dt.datetime.strptime(not_after,'%b %d %H:%M:%S %Y %Z') if not_after else None
                days=(expiry-dt.datetime.utcnow()).days if expiry else None
                subject={k:v for part in cert.get('subject',()) for k,v in part}; issuer={k:v for part in cert.get('issuer',()) for k,v in part}
                sans=[v for kind,v in cert.get('subjectAltName',()) if kind=='DNS']
                return {'host':host,'port':port,'tls_version':tls.version(),'cipher':tls.cipher()[0] if tls.cipher() else None,'subject':subject,'issuer':issuer,'expires_utc':not_after,'days_until_expiry':days,'subject_alt_names':sans,'verified_by_system_trust_store':True,'private_target_allowed':values.get('_allow_private')=='1'}
    except (OSError, ssl.SSLError, ValueError) as exc: return {'error':f'TLS inspection failed: {type(exc).__name__}'}

def main():
    parser=argparse.ArgumentParser(description='Inspect one authorized TLS endpoint without scanning.')
    parser.add_argument('host',nargs='?'); parser.add_argument('--port',default='443'); parser.add_argument('--allow-private',action='store_true',help='allow private/reserved lab addresses explicitly'); parser.add_argument('--web',action='store_true'); parser.add_argument('--listen-port',type=int,default=8081)
    args=parser.parse_args()
    if args.web: serve('TLS Certificate Inspector',[('host','Hostname','text','example.com'),('port','Port','number','443')],analyze,args.listen_port)
    elif args.host: print(json.dumps(analyze({'host':args.host,'port':args.port,'_allow_private':'1' if args.allow_private else '0'}),indent=2,default=str))
    else: parser.print_help()
if __name__=='__main__': main()
