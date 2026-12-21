import asyncio, ssl, time, socket, httpx, re
from cryptography import x509
from cryptography.x509.oid import ExtensionOID

WORDS = "www mail m api cdn static img media portal app apps free zero wap mobile selfcare my shop store help support blog news login id sso web".split()
SLD = {"co", "ac", "org", "gov", "net", "com", "edu"}
PORTAL = re.compile(rb"login|portal|quota|captive|recharge|bundle|top ?up|subscribe|data balance|buy data", re.I)


def base(h):
    p = h.split(".")
    return ".".join(p[-3:]) if len(p) >= 3 and p[-2] in SLD and len(p[-1]) == 2 else ".".join(p[-2:])


def san_names(pem):
    try:
        c = x509.load_pem_x509_certificate(pem.encode())
        ext = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        return [n.lower() for n in ext.value.get_values_for_type(x509.DNSName)]
    except Exception:
        return []


def host_matches(name, host):
    host = host.lower().strip(".")
    name = name.lower().strip(".")
    return name == host or (name.startswith("*.") and host.endswith(name[1:]))


async def probe_tls(host, port=443, timeout=6, sni=None):
    sni = sni or host
    loop = asyncio.get_running_loop()
    try:
        ip = (await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM))[0][4][0]
    except Exception:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    t = time.perf_counter()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx, server_hostname=sni), timeout)
        lat = (time.perf_counter() - t) * 1000
        so = w.get_extra_info("ssl_object")
        try:
            der = so.getpeercert(binary_form=True)
            names = san_names(ssl.DER_cert_to_PEM_cert(der)) if der else []
        except Exception:
            names = []
        out = {"ip": ip, "lat": lat, "tls": so.version(), "alpn": so.selected_alpn_protocol(),
               "sni_mismatch": bool(names) and not any(host_matches(n, host) for n in names),
               "cert_names": names[:5]}
        w.close()
        return out
    except Exception:
        return {"ip": ip, "lat": None}


async def probe_http(host, ip, timeout=5):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, 80), timeout)
        w.write(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode())
        await w.drain()
        head = b""
        while True:
            line = await asyncio.wait_for(r.readline(), timeout)
            if not line or line in (b"\r\n", b"\n"):
                break
            head += line
            if len(head) > 4096:
                break
        m = re.match(rb"HTTP/\S+ (\d+)", head)
        code = int(m.group(1)) if m else None
        portal = False
        if code and 300 <= code < 400:
            loc = re.search(rb"(?im)^location:\s*(\S+)", head)
            if loc and host.lower().encode() not in loc.group(1).lower():
                portal = True
        if code and code == 200:
            body = b""
            try:
                while len(body) < 8192:
                    chunk = await asyncio.wait_for(r.read(2048), timeout)
                    if not chunk:
                        break
                    body += chunk
            except Exception:
                pass
            portal = bool(PORTAL.search(body))
        w.close()
        return {"code": code, "portal": portal}
    except Exception:
        return {"code": None, "portal": False}


def protocols(d):
    p = []
    if d["tls_ok"]:
        p += ["SSL/TLS SNI tunnel (HTTP Injector / stunnel)", "Xray/V2Ray VLESS or VMess + WS + TLS", "Trojan (TLS)"]
        if d["tls"] == "TLSv1.3":
            p.append("VLESS + TLS1.3 (low fingerprint)")
        if d["alpn"] == "h2":
            p.append("gRPC over TLS")
    if d["http_ok"]:
        p += ["HTTP payload / WebSocket upgrade on port 80", "HTTP CONNECT proxy chain"]
    return p


async def test_host(host, attempts=3, sni=None):
    res = []
    for _ in range(attempts):
        res.append(await probe_tls(host, sni=sni))
        if res[0] is None:
            break
        await asyncio.sleep(0.2)
    ok = [r for r in res if r and r.get("lat")]
    d = {"host": host, "alive": False, "tls_ok": False, "http_ok": False, "latency": None, "tls": None,
         "alpn": None, "ip": None, "score": 0, "protocols": [], "sni_mismatch": False, "cert_names": [],
         "portal": False, "sni_used": sni or host}
    if res and res[0]:
        d["ip"] = res[0]["ip"]
    if ok:
        d["tls_ok"] = True
        d["latency"] = round(sum(r["lat"] for r in ok) / len(ok), 1)
        d["tls"] = ok[0]["tls"]
        d["alpn"] = ok[0]["alpn"]
        d["sni_mismatch"] = any(r.get("sni_mismatch") for r in ok)
        d["cert_names"] = ok[0].get("cert_names") or []
    if d["ip"]:
        h = await probe_http(host, d["ip"])
        d["http_ok"] = h["code"] is not None and h["code"] < 500
        d["portal"] = h["portal"]
    d["alive"] = d["tls_ok"] or d["http_ok"]
    if d["alive"]:
        s = 25 * len(ok) / attempts
        if d["sni_mismatch"]:
            s += 50
            if any(n.endswith(base(host)) for n in d["cert_names"]):
                s += 25
        if d["http_ok"] and not d["portal"]:
            s += 15
        if d["portal"]:
            s -= 30
        if d["latency"]:
            s += 10 * (1 - min(d["latency"], 1000) / 1000)
        s += 3 if d["tls"] == "TLSv1.3" else 0
        s += 2 if d["alpn"] == "h2" else 0
        d["score"] = max(0, round(min(s, 100)))
    d["protocols"] = protocols(d)
    return d


async def subdomains(domain, brute=True):
    found = set()
    for attempt in range(3):
        try:
            async with httpx.AsyncClient(timeout=30) as c:
                r = await c.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
                if r.status_code == 200:
                    for e in r.json():
                        for n in e.get("name_value", "").split("\n"):
                            n = n.strip().lower().lstrip("*.")
                            if n.endswith(domain):
                                found.add(n)
                    break
        except Exception:
            await asyncio.sleep(2 ** attempt)
    if brute:
        loop = asyncio.get_running_loop()
        async def chk(w):
            h = f"{w}.{domain}"
            try:
                await loop.getaddrinfo(h, 443)
                found.add(h)
            except Exception:
                pass
        await asyncio.gather(*[chk(w) for w in WORDS])
    return sorted(found)


async def crawl_links(domain):
    out = set()
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as c:
            r = await c.get(f"https://{domain}")
            for h in re.findall(r"https?://([a-z0-9.-]+\.[a-z]{2,})", r.text.lower()):
                out.add(h)
    except Exception:
        pass
    return sorted(out)


async def sweep(blocks, conc=400, timeout=2.5):
    sem = asyncio.Semaphore(conc)
    found = []
    async def chk(ip):
        async with sem:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(ip, 443), timeout)
                w.close()
                found.append(ip)
            except Exception:
                pass
    await asyncio.gather(*[chk("%s.%d" % (b, i)) for b in blocks for i in range(1, 255)])
    return sorted(found, key=lambda x: tuple(int(p) for p in x.split(".")))
