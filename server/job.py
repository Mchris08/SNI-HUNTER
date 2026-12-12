import asyncio, json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scanner
D = os.path.join(HERE, "..", "data")

def load(n, default):
    try:
        return json.load(open(os.path.join(D, n)))
    except Exception:
        return default

def save(n, o):
    json.dump(o, open(os.path.join(D, n), "w"), indent=1)

async def main():
    seeds = json.load(open(os.path.join(HERE, "seeds.json")))
    state = load("state.json", {})
    approved = set(load("approved.json", [])); rejected = set(load("rejected.json", []))
    now = int(time.time())
    for cc, v in seeds.items():
        for dom in v["domains"]:
            subs = set(await scanner.subdomains(dom)) | {dom} | set(await scanner.crawl_links(dom))
            for s in subs:
                if len(s) > 100 or " " in s or "/" in s: continue
                state.setdefault(s, {"host": s, "country": "ZW" if s.endswith(".zw") else cc,
                                     "carrier": ",".join(v["carriers"]), "source": dom, "first_seen": now, "fails": 0})
    sem = asyncio.Semaphore(60)
    async def one(h):
        async with sem:
            d = await scanner.test_host(h)
            r = state[h]
            for k in ("alive", "score", "latency", "tls", "alpn", "ip", "protocols", "http_ok"):
                r[k] = d[k]
            r["last_checked"] = now
            if d["alive"]:
                r["last_ok"] = now; r["fails"] = 0
            else:
                r["fails"] = r.get("fails", 0) + 1
    await asyncio.gather(*[one(h) for h in list(state)])
    for h in [h for h, r in state.items() if r.get("fails", 0) >= 14 and h not in approved]:
        del state[h]
    pub, pend = [], []
    for h, r in state.items():
        if not r.get("alive") or h in rejected: continue
        if r["country"] == "ZW":
            (pub if h in approved else pend).append(r)
        else:
            pub.append(r)
    pub.sort(key=lambda r: -r["score"]); pend.sort(key=lambda r: -r["score"])
    save("state.json", state)
    save("hosts.json", {"updated": now, "hosts": pub})
    save("pending.json", pend)
    print("published", len(pub), "pending", len(pend), "total", len(state))

asyncio.run(main())
