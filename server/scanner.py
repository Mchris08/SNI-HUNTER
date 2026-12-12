import asyncio, ssl, time, socket, httpx, json, re
WORDS="www mail m api cdn static img media portal app apps free zero wap mobile selfcare my shop store help support blog news login id sso web".split()

async def probe_tls(host, port=443, timeout=6):
    loop = asyncio.get_running_loop()
    try:
        ip = (await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM))[0][4][0]
    except Exception:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    t = time.perf_counter()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host), timeout)
        lat = (time.perf_counter() - t) * 1000
        so = w.get_extra_info("ssl_object")
        out = {"ip": ip, "lat": lat, "tls": so.version(), "alpn": so.selected_alpn_protocol()}
        w.close()
        return out
    except Exception:
        return {"ip": ip, "lat": None}

async def probe_http(host, ip, timeout=5):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, 80), timeout)
        w.write(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        await w.drain()
        line = await asyncio.wait_for(r.readline(), timeout)
        w.close()
        m = re.match(rb"HTTP/\S+ (\d+)", line)
        return int(m.group(1)) if m else None
    except Exception:
        return None

def protocols(d):
    p = []
    if d["tls_ok"]:
        p += ["SSL/TLS SNI tunnel (HTTP Injector / stunnel)", "Xray/V2Ray VLESS or VMess + WS + TLS", "Trojan (TLS)"]
        if d["tls"] == "TLSv1.3": p.append("VLESS + TLS1.3 (low fingerprint)")
        if d["alpn"] == "h2": p.append("gRPC over TLS")
    if d["http_ok"]: p += ["HTTP payload / WebSocket upgrade on port 80", "HTTP CONNECT proxy chain"]
    return p

async def test_host(host, attempts=3):
    res = []
    for _ in range(attempts):
        res.append(await probe_tls(host))
        await asyncio.sleep(0.2)
    ok = [r for r in res if r and r.get("lat")]
    d = {"host": host, "alive": False, "tls_ok": False, "http_ok": False, "latency": None, "tls": None, "alpn": None, "ip": None, "score": 0, "protocols": []}
    if res and res[0]: d["ip"] = res[0]["ip"]
    if ok:
        d["tls_ok"] = True
        d["latency"] = round(sum(r["lat"] for r in ok) / len(ok), 1)
        d["tls"] = ok[0]["tls"]; d["alpn"] = ok[0]["alpn"]
    if d["ip"]:
        code = await probe_http(host, d["ip"])
        d["http_ok"] = code is not None and code < 500
    d["alive"] = d["tls_ok"] or d["http_ok"]
    if d["alive"]:
        s = 60 * len(ok) / attempts
        if d["latency"]: s += 25 * (1 - min(d["latency"], 1000) / 1000)
        s += 10 if d["tls"] == "TLSv1.3" else 4 if d["tls"] else 0
        s += 5 if d["alpn"] == "h2" else 0
        d["score"] = round(min(s, 100))
    d["protocols"] = protocols(d)
    return d

async def subdomains(domain, brute=True):
    found = set()
    try:
        async with httpx.AsyncClient(timeout=25) as c:
            r = await c.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
            for e in r.json():
                for n in e["name_value"].split("\n"):
                    n = n.strip().lower().lstrip("*.")
                    if n.endswith(domain): found.add(n)
    except Exception:
        pass
    if brute:
        loop = asyncio.get_running_loop()
        async def chk(w):
            h = f"{w}.{domain}"
            try:
                await loop.getaddrinfo(h, 443); found.add(h)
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

def payloads(host, proxy="[proxy]", port="80", kind="all"):
    T = {
     "ws_upgrade": f"GET / HTTP/1.1[crlf]Host: {host}[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]",
     "connect": f"CONNECT [host_port] HTTP/1.1[crlf]Host: {host}[crlf]Proxy-Connection: Keep-Alive[crlf][crlf]",
     "front_split": f"GET / HTTP/1.1[crlf]Host: {host}[crlf][crlf][split]CONNECT [host_port] HTTP/1.1[crlf]Host: [host][crlf][crlf]",
     "head_inject": f"HEAD http://{host}/ HTTP/1.1[crlf]Host: {host}[crlf]X-Online-Host: {host}[crlf][crlf][crlf]CONNECT [host_port] HTTP/1.1[crlf][crlf]",
     "sni_only": f"SNI: {host}  (use TLS mode, no payload needed)",
    }
    return T if kind == "all" else {kind: T[kind]}
