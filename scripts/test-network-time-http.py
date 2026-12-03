#!/usr/bin/env python3
"""Authenticated NTP inventory HTTP test against a disposable OPNsense mock."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import http.cookiejar
import re
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPCookieProcessor, Request

BASE = "http://127.0.0.1:18788"
CONFIG = """<opnsense><system><timezone>Europe/Brussels</timezone>
<timeservers>0.opnsense.pool.ntp.org 192.0.2.123</timeservers></system><ntpd>
<interface>lan,wan</interface><prefer>192.0.2.123</prefer>
<iburst>192.0.2.123</iburst><noselect>0.opnsense.pool.ntp.org</noselect>
<orphan>12</orphan><maxclock>11</maxclock><statsgraph>1</statsgraph>
<custom_options>secret-example-not-to-display</custom_options>
</ntpd></opnsense>"""

class Firewall(BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_GET(self):
        if self.path != "/api/core/backup/download/this":
            self.send_error(404)
            return
        payload = CONFIG.encode()
        self.send_response(200)
        self.send_header("Content-Type","application/xml")
        self.send_header("Content-Length",str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

server = ThreadingHTTPServer(("0.0.0.0",18789),Firewall)
Thread(target=server.serve_forever,daemon=True).start()
client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
def get(path):
    with client.open(BASE+path,timeout=20) as r:
        return r.read().decode(),r.geturl()
page,_ = get("/login.php")
token = re.search(r'name="csrf" value="([^"]+)"',page)
assert token, "Login CSRF missing"
body=urlencode({"csrf":token.group(1),"mode":"password","username":"admin","password":"ci-ntp-password"}).encode()
with client.open(Request(BASE+"/login.php",data=body),timeout=20) as r:
    assert r.geturl().endswith("/"),"Login failed"
page,url=get("/network_time.php?firewall_id=1")
for expected in ["Services → Network Time → General","General Settings","Service Settings",
                 "Europe/Brussels","0.opnsense.pool.ntp.org","192.0.2.123",
                 "lan, wan","Orphan mode (stratum)","Maxclock","Edit in OPNsense",
                 "Present (contents hidden)"]:
    assert expected in page, "Missing from NTP view: "+expected
assert "secret-example-not-to-display" not in page,"Sensitive raw options leaked"
assert "href=\"http://host.docker.internal:18789/services_ntpd.php\"" in page, "Native edit link wrong"
print("PASS: authenticated NTP general and service view, upstreams, native edit path and secret redaction")
server.shutdown()
