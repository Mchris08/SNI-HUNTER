import asyncio, json, os, re, sys, time
from urllib.parse import urlparse
import httpx
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scanner
import webdisc
D = os.path.join(HERE, "..", "data")
SLD = {"co", "ac", "org", "gov", "net", "com", "edu"}
NOISE = ("google", "gstatic", "facebook", "twitter", "linkedin", "youtube", "instagram", "wordpress", "wp.com", "w3.org",
         "schema.org", "cloudflare", "doubleclick", "gravatar", "jquery", "bootstrapcdn", "apple.com", "microsoft", "bit.ly", "amazonaws", "yahoo")
BADEXT = {"png", "jpg", "jpeg", "gif", "svg", "css", "js", "html", "php", "webp", "json", "xml", "map", "ico", "woff", "woff2"}
CDN = ("104.16.", "104.17.", "104.18.", "104.19.", "104.2", "172.64.", "172.65.", "172.66.", "172.67.", "172.68.", "172.69.", "172.70.", "172.71.",
       "173.245.", "188.114.", "162.158.", "162.159.", "141.101.", "108.162.", "190.93.", "198.41.", "103.21.", "103.22.", "103.31.",
       "151.101.", "142.250.", "172.217.", "216.58.", "74.125.", "3.", "13.", "34.", "35.", "52.", "54.")
IPRE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
DOM = re.compile(r"(?<![@\w.-])((?:[a-z0-9-]{1,63}\.)+[a-z]{2,10})(?![\w-])", re.I)
KEY = re.compile(r"zero[- ]?rat|free access|data[- ]free|free of charge|without (?:using )?data", re.I)

def load(n, default):
    try:
        return json.load(open(os.path.join(D, n)))
    except Exception:
        return default

def save(n, o):
    json.dump(o, open(os.path.join(D, n), "w"), separators=(",", ":"))

def base(h):
    p = h.split(".")
    return ".".join(p[-3:]) if len(p) >= 3 and p[-2] in SLD and len(p[-1]) == 2 else ".".join(p[-2:])

async def resolves(h):
    try:
        await asyncio.get_running_loop().getaddrinfo(h, 443)
        return True
    except Exception:
        return False

async def find_on_page(url, own, whole):
    out = set()
    try:
        async with httpx.AsyncClient(timeout=25, follow_redirects=True, headers={"User-Agent": "Mozilla/5.0"}) as c:
            t = (await c.get(url)).text
    except Exception:
        return out
    t = re.sub(r"<script.*?</script>|<style.*?</style>", " ", t, flags=re.S | re.I)
    wins = [t] if whole else [t[max(0, m.start() - 300): m.end() + 300] for m in KEY.finditer(t)]
    for w in wins:
        for d in DOM.findall(w):
            d = d.lower().strip(".")
            if d.endswith(own) or any(n in d for n in NOISE) or d.split(".")[-1] in BADEXT:
                continue
            out.add(d)
    return out

async def main():
    seeds = json.load(open(os.path.join(HERE, "seeds.json")))
    state = load("state.json", {})
    approved = set(load("approved.json", [])); rejected = set(load("rejected.json", []))
    now = int(time.time())

    def add(h, cc, carriers, src, origin):
        h = h.lower().strip()
        if len(h) > 100 or " " in h or "/" in h or h in state:
            return
        state[h] = {"host": h, "kind": "ip" if IPRE.match(h) else "site", "country": "ZW" if h.endswith(".zw") else cc, "carrier": ",".join(carriers),
                    "source": src, "origin": origin, "first_seen": now, "fails": 0}

    for cc, v in seeds.items():
        for dom in v["domains"]:
            subs = set(await scanner.subdomains(dom)) | {dom} | set(await scanner.crawl_links(dom))
            for s in subs:
                add(s, cc, v["carriers"], dom, "seed")

    for d in load("known_zr.json", []):
        for pre in ["", "api.", "mobile.", "m.", "app.", "ibank.", "online.", "secure.", "portal."]:
            add(pre + d, "ZW", [], "known-zr", "known zero-rated list")

    for h in load("extra_hosts.json", []):
        add(h, "ZW" if h.endswith(".zw") else "GLOBAL", [], "user", "user-submitted")

    for pg in load("discovery_pages.json", []):
        own = base(urlparse(pg["url"]).hostname or "")
        for d in sorted(await find_on_page(pg["url"], own, pg.get("all", False)))[:1000]:
            if not await resolves(d):
                continue
            for s in [d] + (await scanner.subdomains(d, brute=False))[:200]:
                add(s, pg.get("country", "GLOBAL"), pg.get("carriers", []), pg["url"], "discovered")

    webstats = {}
    web = {}
    try:
        wq = load("web_queries.json", {})
        web = await webdisc.discover(wq)
        wc = web.get("carriers", {})
        rs = await asyncio.gather(*[resolves(d) for d in web["domains"]])
        for d, ok in zip(web["domains"], rs):
            if ok:
                add(d, "ZW" if d.endswith(".zw") else "GLOBAL", wc.get(d) or wq.get("carriers", []), "web", "web-discovered")
        for ip in web["ips"]:
            add(ip, "GLOBAL", wc.get(ip) or wq.get("carriers", []), "web", "web-ip")
        web["updated"] = now
        save("web_candidates.json", web)
        webstats = {"pages": web.get("pages_read", 0), "domains": len(web["domains"]), "ips": len(web["ips"]), "sources": len(web["sources"]), "log": web.get("log", [])}
        print("web discovery", web.get("log"), len(web["domains"]), "domains", len(web["ips"]), "ips", len(web["sources"]), "sources")
    except Exception as e:
        webstats = {"error": str(e)[:200]}
        print("web discovery failed", e)

    expanded = set(load("expanded.json", []))
    todo = {}
    for h, r in list(state.items()):
        if r.get("origin") in ("web-discovered", "known zero-rated list", "verified-sibling", "discovered", "user-submitted", "expanded") and not IPRE.match(h):
            b = base(h)
            if b not in expanded and b not in todo:
                todo[b] = r
    esem = asyncio.Semaphore(4)
    async def expand(b, r):
        async with esem:
            subs = await scanner.subdomains(b, brute=False)
        for s in subs[:400]:
            add(s, r.get("country", "GLOBAL"), [x for x in r.get("carrier", "").split(",") if x], b, "expanded")
        expanded.add(b)
    await asyncio.gather(*[expand(b, r) for b, r in list(todo.items())[:120]])
    save("expanded.json", sorted(expanded))
    webstats["expanded"] = min(len(todo), 120)

    swept = load("swept.json", {})
    seedips = []
    for x in load("ip_hosts.json", []):
        seedips.append((x["ip"], [x.get("carrier", "")], x.get("sni") or None))
    for r in state.values():
        if r.get("ip") and (r.get("zr") or r.get("origin") in ("web-ip", "ip-range")) and r.get("alive"):
            seedips.append((r["ip"], [x for x in r.get("carrier", "").split(",") if x], r.get("sni_base") or r.get("host")))
    for ip in (web.get("ips", []) if isinstance(web, dict) else []):
        seedips.append((ip, [], None))
    blocks = {}
    for ip, cs, sni in seedips:
        b = ".".join(ip.split(".")[:3])
        if not (b + ".").startswith(CDN) and now - swept.get(b, 0) > 6 * 86400 and b not in blocks:
            blocks[b] = {"carriers": cs, "sni": sni}
    targets = list(blocks)[:40]
    found = await scanner.sweep(targets)
    for b in targets:
        swept[b] = now
    for ip in found[:1500]:
        b = ".".join(ip.split(".")[:3])
        meta = blocks.get(b, {})
        add(ip, "GLOBAL", meta.get("carriers", []), b + ".0/24", "ip-range")
        if meta.get("sni"):
            state[ip]["sni_base"] = meta["sni"]
    save("swept.json", swept)
    webstats["ip_sweep"] = {"blocks": len(blocks), "open443": len(found)}

    zmap = {}
    for z in load("zero_rated.json", []):
        zmap.setdefault(z["host"].lower(), set()).add(z.get("carrier", "") or "?")
    for h, cs in zmap.items():
        b = base(h)
        cc = state.get(h, {}).get("country") or ("ZW" if b.endswith(".zw") else "GLOBAL")
        for s in set(await scanner.subdomains(b)) | {b, h}:
            add(s, cc, sorted(cs), h, "verified-sibling")
        if h in state:
            state[h]["zr"] = ",".join(sorted(cs))

    sem = asyncio.Semaphore(200)
    async def one(h):
        async with sem:
            r = state[h]
            d = await scanner.test_host(h, sni=r.get("sni_base"))
            for k in ("alive", "score", "latency", "tls", "alpn", "ip", "protocols", "http_ok", "sni_mismatch", "cert_names", "portal"):
                r[k] = d[k]
            r["last_checked"] = now
            if d["alive"]:
                r["last_ok"] = now; r["fails"] = 0
            else:
                r["fails"] = r.get("fails", 0) + 1
    await asyncio.gather(*[one(h) for h in list(state)])
    for h in [h for h, r in state.items() if r.get("fails", 0) >= 14 and h not in approved and h not in zmap]:
        del state[h]
    pub, pend = [], []
    for h, r in state.items():
        if not r.get("alive") or h in rejected:
            continue
        r["kind"] = "ip" if IPRE.match(h) else "site"
        if r["country"] == "ZW" or r.get("origin") in ("web-ip", "ip-range"):
            (pub if h in approved else pend).append(r)
        else:
            pub.append(r)
    key = lambda r: (-(1 if r.get("zr") else 0), -r["score"])
    pub.sort(key=key); pend.sort(key=key); pend = pend[:600]
    save("state.json", state); save("hosts.json", {"updated": now, "hosts": pub, "stats": {"published": len(pub), "pending": len(pend), "total": len(state), "new7": sum(1 for r in pub if r.get("first_seen", 0) > now - 7 * 86400), "web": webstats}}); save("pending.json", pend)
    hist = [{"host": h, "ip": r.get("ip"), "carrier": r.get("carrier"), "score": r.get("score"), "last_ok": r.get("last_ok", 0), "first_seen": r.get("first_seen", 0), "fails": r.get("fails", 0), "rejected": h in rejected, "alive": bool(r.get("alive")), "origin": r.get("origin")}
            for h, r in state.items() if (r["country"] == "ZW" or r.get("origin") in ("web-ip", "ip-range")) and h not in approved and (not r.get("alive") or h in rejected)]
    hist.sort(key=lambda x: -(x["last_ok"] or x["first_seen"] or 0))
    save("history.json", hist[:600])
    print("published", len(pub), "pending", len(pend), "total", len(state))

asyncio.run(main())
