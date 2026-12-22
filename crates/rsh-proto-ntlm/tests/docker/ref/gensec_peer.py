# A Samba GENSEC client (the library behind Samba's own SMB, LDAP and RPC clients) spoken
# to line by line by tests/docker_ref.rs. First line: mechanism and wanted features; then
# commands: update <token|->, key, sign <data>, check <data> <signature>.
import base64, sys
from samba import gensec, credentials, param

def client(mech, features):
    lp = param.LoadParm()
    creds = credentials.Credentials()
    creds.guess(lp)
    creds.set_username('bob'); creds.set_domain('CORP'); creds.set_password('Winter2026!')
    creds.set_workstation('KALI')
    creds.set_kerberos_state(credentials.DONT_USE_KERBEROS)
    c = gensec.Security.start_client({'lp_ctx': lp, 'target_hostname': 'exch01'})
    c.set_credentials(creds)
    for f in features:
        c.want_feature({'sign': gensec.FEATURE_SIGN, 'seal': gensec.FEATURE_SEAL,
                        'datagram': gensec.FEATURE_DATAGRAM_MODE}[f])
    c.start_mech_by_name(mech)
    return c

def b64(x): return base64.b64encode(x).decode()
def un(x): return base64.b64decode(x) if x != '-' else b''

mech, features = sys.stdin.readline().split()
c = client(mech, [f for f in features.split(',') if f != '-'])
while True:
    words = sys.stdin.readline().split()
    if not words:
        break
    try:
        if words[0] == 'update':
            done, token = c.update(un(words[1]))
            print('%d %s' % (done, b64(token) or '-'), flush=True)
        elif words[0] == 'key':
            print(c.session_key().hex(), flush=True)
        elif words[0] == 'sign':
            data = un(words[1])
            print(b64(c.sign_packet(data, data)), flush=True)
        elif words[0] == 'check':
            data = un(words[1])
            c.check_packet(data, data, un(words[2]))
            print('OK', flush=True)
    except Exception as e:
        print('ERR %s' % ' '.join(str(e).split()), flush=True)
