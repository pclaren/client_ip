#!/usr/bin/env python3
"""
Simple Flask app to display client IP using multiple methods.

Run:
  pip install flask
  python3 app.py

Optional (recommended behind OpenShift router / reverse proxies):
  TRUST_PROXY_HEADERS=1
  PROXYFIX_X_FOR=1
  PROXYFIX_X_PROTO=1
  PROXYFIX_X_HOST=1
  PROXYFIX_X_PORT=1

Example:
  TRUST_PROXY_HEADERS=1 PROXYFIX_X_FOR=1 python3 app.py
"""

import os
import ipaddress
from flask import Flask, request, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)

# --- Optional: Trust reverse proxy headers (X-Forwarded-For etc) ---
# Only enable when you are sure requests reach you ONLY via trusted proxy/router,
# otherwise clients can spoof these headers.
if os.getenv("TRUST_PROXY_HEADERS", "0") == "1":
    x_for = int(os.getenv("PROXYFIX_X_FOR", "1"))
    x_proto = int(os.getenv("PROXYFIX_X_PROTO", "1"))
    x_host = int(os.getenv("PROXYFIX_X_HOST", "0"))
    x_port = int(os.getenv("PROXYFIX_X_PORT", "0"))
    x_prefix = int(os.getenv("PROXYFIX_X_PREFIX", "0"))
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=x_for,
        x_proto=x_proto,
        x_host=x_host,
        x_port=x_port,
        x_prefix=x_prefix,
    )


def _parse_x_forwarded_for(xff_value: str):
    """
    Parse X-Forwarded-For.
    Typical format: "client, proxy1, proxy2"
    The left-most is the original client (if set correctly by trusted proxies).
    """
    if not xff_value:
        return []
    parts = [p.strip() for p in xff_value.split(",")]
    return [p for p in parts if p]


def _parse_forwarded(forwarded_value: str):
    """
    Parse RFC 7239 Forwarded header.
    Example: Forwarded: for=203.0.113.60;proto=https;host=example.com
    We'll extract all "for=" tokens in order.
    """
    if not forwarded_value:
        return []
    out = []
    # naive parse: split by commas (multiple entries), then semicolons
    for entry in forwarded_value.split(","):
        for kv in entry.split(";"):
            kv = kv.strip()
            if kv.lower().startswith("for="):
                v = kv[4:].strip().strip('"')
                # handle for=[2001:db8::1]:1234 or for=203.0.113.4:1234
                v = v.strip()
                if v.startswith("[") and "]" in v:
                    v = v[1:v.index("]")]
                else:
                    # strip port if present
                    if ":" in v and v.count(":") == 1:
                        v = v.split(":", 1)[0]
                out.append(v)
    return out


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def _best_client_ip():
    """
    Compute a best-effort client IP.
    Preference:
      1) left-most valid IP in X-Forwarded-For (if present)
      2) first valid IP in Forwarded: for=
      3) X-Real-IP
      4) request.remote_addr (may be proxy/SNAT)
    """
    xff = _parse_x_forwarded_for(request.headers.get("X-Forwarded-For", ""))
    for ip in xff:
        if _is_ip(ip):
            return ip, "x-forwarded-for"

    fwd = _parse_forwarded(request.headers.get("Forwarded", ""))
    for ip in fwd:
        if _is_ip(ip):
            return ip, "forwarded"

    xri = request.headers.get("X-Real-IP", "")
    if _is_ip(xri):
        return xri, "x-real-ip"

    return (request.remote_addr or ""), "remote_addr"


def _snat_or_proxy_likely(best_ip: str, best_source: str):
    """
    Very simple heuristics:
      - If remote_addr differs from best_ip and best came from headers => likely proxy/NAT between.
      - If we only have remote_addr and it's a private RFC1918 / ULA address => likely internal proxy/SNAT.
      - If remote_addr is a node/router IP range you recognize, you'd enhance this with allowlists.
    """
    remote = request.remote_addr or ""
    if best_source in ("x-forwarded-for", "forwarded", "x-real-ip"):
        if remote and best_ip and remote != best_ip:
            return True, f"remote_addr ({remote}) differs from header-derived client IP ({best_ip})"

    # no headers used
    if remote and _is_ip(remote):
        ip_obj = ipaddress.ip_address(remote)
        if ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_loopback:
            return True, f"remote_addr ({remote}) is non-public; could be router/pod/node SNAT or internal proxy"

    return False, "no strong SNAT/proxy indicators"


@app.get("/")
def index():
    xff_raw = request.headers.get("X-Forwarded-For", "")
    forwarded_raw = request.headers.get("Forwarded", "")
    xri_raw = request.headers.get("X-Real-IP", "")

    xff_list = _parse_x_forwarded_for(xff_raw)
    forwarded_list = _parse_forwarded(forwarded_raw)

    best_ip, best_source = _best_client_ip()
    snat_likely, snat_reason = _snat_or_proxy_likely(best_ip, best_source)

    payload = {
        "observed": {
            "request_remote_addr": request.remote_addr,
            "access_route": list(getattr(request, "access_route", [])),  # affected by ProxyFix
            "scheme": request.scheme,
            "host": request.host,
            "url": request.url,
            "method": request.method,
            "path": request.path,
        },
        "headers": {
            "x_forwarded_for_raw": xff_raw,
            "x_forwarded_for_list": xff_list,
            "forwarded_raw": forwarded_raw,
            "forwarded_for_list": forwarded_list,
            "x_real_ip": xri_raw,
            "x_forwarded_proto": request.headers.get("X-Forwarded-Proto"),
            "x_forwarded_host": request.headers.get("X-Forwarded-Host"),
            "x_forwarded_port": request.headers.get("X-Forwarded-Port"),
        },
        "best_effort_client_ip": {
            "ip": best_ip,
            "derived_from": best_source,
            "note": "If SNAT removed the original IP and no proxy headers/PROXY protocol are used, the original cannot be recovered.",
        },
        "snat_or_proxy_likely": {
            "value": snat_likely,
            "reason": snat_reason,
        },
    }

    # Return JSON for easy viewing / curl
    return jsonify(payload)


@app.get("/plain")
def plain():
    best_ip, best_source = _best_client_ip()
    return (
        f"remote_addr={request.remote_addr}\n"
        f"best_ip={best_ip} (from {best_source})\n"
        f"X-Forwarded-For={request.headers.get('X-Forwarded-For','')}\n"
        f"Forwarded={request.headers.get('Forwarded','')}\n"
        f"X-Real-IP={request.headers.get('X-Real-IP','')}\n"
    )


if __name__ == "__main__":
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8080"))
    app.run(host=host, port=port, debug=False)
