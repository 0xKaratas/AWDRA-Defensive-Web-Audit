#!/usr/bin/env python3
"""AWDRA — passive, same-origin web configuration checker.

Only performs GET requests to the explicitly supplied origin root and /robots.txt.
No exploit payloads, brute force, credential attempts, uploads, shell access, or persistence.
"""
import argparse, json, ssl, sys, time
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
from urllib.request import Request, build_opener, HTTPRedirectHandler, HTTPSHandler
from urllib.error import URLError, HTTPError

SECURITY_HEADERS = {
    'strict-transport-security': 'HSTS is not present',
    'content-security-policy': 'Content-Security-Policy is not present',
    'x-content-type-options': 'X-Content-Type-Options is not present',
    'referrer-policy': 'Referrer-Policy is not present',
    'permissions-policy': 'Permissions-Policy is not present',
}

def validate_origin(value):
    p=urlparse(value)
    if p.scheme not in ('http','https') or not p.hostname or p.username or p.password:
        raise ValueError('Target must be an http(s) origin without embedded credentials')
    if p.path not in ('','/') or p.query or p.fragment:
        raise ValueError('Provide only the origin, e.g. https://example.org')
    if p.port and not (1 <= p.port <= 65535): raise ValueError('Invalid port')
    return p._replace(path='',query='',fragment='').geturl().rstrip('/')

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def fetch(url, origin, timeout=8):
    req=Request(url,headers={'User-Agent':'AWDRA-Defensive-Audit/1.0','Accept':'text/html,*/*;q=0.8'})
    ctx=ssl.create_default_context()
    opener=build_opener(HTTPSHandler(context=ctx), NoRedirect())
    try:
        with opener.open(req,timeout=timeout) as r:
            body=r.read(512*1024)
            return r.status, {k.lower():v for k,v in r.headers.items()}, body
    except HTTPError as e:
        # Includes 3xx responses: redirects are deliberately not followed.
        return e.code,{k.lower():v for k,v in e.headers.items()},b''

def audit(origin):
    findings=[]; checked=[]
    status,headers,body=fetch(origin+'/',origin)
    checked.append({'url':origin+'/','status':status})
    for name,message in SECURITY_HEADERS.items():
        if name not in headers:
            findings.append({'severity':'low','check':name,'detail':message})
    if origin.startswith('https://'):
        if 'strict-transport-security' in headers:
            hsts=headers['strict-transport-security'].lower()
            if 'max-age=' not in hsts or 'max-age=0' in hsts:
                findings.append({'severity':'medium','check':'strict-transport-security','detail':'HSTS is present but max-age is missing or zero'})
    else:
        findings.append({'severity':'info','check':'https','detail':'Target uses HTTP; HTTPS was not supplied'})
    server=headers.get('server')
    if server: findings.append({'severity':'info','check':'server-banner','detail':'Server header is exposed'})
    set_cookie=headers.get('set-cookie','')
    if set_cookie:
        low=set_cookie.lower()
        for flag in ('secure','httponly','samesite'):
            if flag not in low:
                findings.append({'severity':'low','check':'cookie-'+flag,'detail':'A Set-Cookie response appears to omit '+flag})
    robots=origin+'/robots.txt'
    try:
        rs,rh,rb=fetch(robots,origin)
        checked.append({'url':robots,'status':rs})
        if rs==200 and rb[:256*1024].strip():
            findings.append({'severity':'info','check':'robots.txt','detail':'robots.txt is publicly readable; review entries for unintended disclosures'})
    except Exception as e:
        findings.append({'severity':'info','check':'robots.txt','detail':'Could not retrieve robots.txt: '+str(e)[:160]})
    return {'tool':'AWDRA Defensive Web Audit','version':'1.0.0','target':origin,
            'timestamp':datetime.now(timezone.utc).isoformat(),'checked':checked,
            'findings':findings,'note':'Passive checks only; absence of findings does not prove security.'}

def main():
    ap=argparse.ArgumentParser(description='Passive same-origin HTTP security configuration review')
    ap.add_argument('target',help='Authorized origin, e.g. https://example.org')
    ap.add_argument('--i-am-authorized',action='store_true',help='Confirm you own the target or have written authorization')
    ap.add_argument('--json',action='store_true',help='Print JSON report')
    args=ap.parse_args()
    if not args.i_am_authorized:
        ap.error('Use only with authorization; pass --i-am-authorized to confirm scope')
    try:
        origin=validate_origin(args.target); report=audit(origin)
    except Exception as e:
        print('AWDRA error:',e,file=sys.stderr); return 2
    if args.json: print(json.dumps(report,ensure_ascii=False,indent=2))
    else:
        print('AWDRA — Passive Defensive Web Audit')
        print('Target:',report['target'])
        for item in report['checked']: print('Checked:',item['url'],'HTTP',item['status'])
        print('\nFindings:',len(report['findings']))
        for f in report['findings']: print('[%s] %s: %s' % (f['severity'].upper(),f['check'],f['detail']))
        print('\nNote:',report['note'])
    return 0
if __name__=='__main__': raise SystemExit(main())
