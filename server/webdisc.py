import asyncio, re, ipaddress, os, base64, time
from urllib.parse import quote, urlparse, parse_qs, unquote
import httpx
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36"}
DOM = re.compile(r"(?<![@\w.-])((?:[a-z0-9-]{1,63}\.)+[a-z]{2,10})(?![\w-])", re.I)
IP4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
KEY = re.compile(r"zero[- ]?rat|free (?:access|browsing|data)|data[- ]free|bug ?host|\bsni\b|netone|econet|telecel|payload|v2ray|vless|trojan|stunnel", re.I)
NOISE = ("google", "gstatic", "facebook", "twitter", "linkedin", "youtube", "instagram", "wordpress", "wp.com", "w3.org", "schema.org",
         "cloudflare", "doubleclick", "gravatar", "jquery", "bootstrapcdn", "apple.com", "microsoft", "bit.ly", "amazonaws", "yahoo",
         "github", "githubusercontent", "duckduckgo", "reddit", "t.me", "telegram", "example.", "localhost", "mozilla", "wikipedia", "medium.com")
BADEXT = {"png", "jpg", "jpeg", "gif", "svg", "css", "js", "html", "php", "webp", "json", "xml", "map", "ico", "woff", "woff2", "txt", "md", "py", "yml", "yaml", "sh", "conf", "ovpn", "zip", "apk"}
SKIPIP = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"}

def good_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_global and not ip.is_multicast and s not in SKIPIP and not s.endswith(".0") and not s.endswith(".255")

def extract(text, whole=False, own=""):
    wins = [text] if whole else [text[max(0, m.start() - 300): m.end() + 300] for m in KEY.finditer(text)]
    doms, ips = set(), set()
    for w in wins:
        for d in DOM.findall(w):
            d = d.lower().strip(".")
            if (own and d.endswith(own)) or any(n in d for n in NOISE) or d.split(".")[-1] in BADEXT or len(d) > 80:
                continue
            doms.add(d)
        for ip in IP4.findall(w):
            if good_ip(ip):
                ips.add(ip)
    return doms, ips

def ddg_links(html):
    out = []
    for h in re.findall(r'class="result__a"[^>]*href="([^"]+)"', html):
        q = parse_qs(urlparse(h).query).get("uddg")
        u = unquote(q[0]) if q else h
        if u.startswith("http"):
            out.append(u)
    return out

def bing_url(u):
    if "bing.com/ck/a" in u:
        v = parse_qs(urlparse(u).query).get("u")
        if v and v[0].startswith("a1"):
            s = v[0][2:]
            try:
                return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode()
            except Exception:
                return ""
        return ""
    return u

def generic_links(html, skip):
    out = []
    for h in re.findall(r'href="(https?://[^"]+)"', html):
        h = bing_url(h.replace("&amp;", "&"))
        host = urlparse(h).hostname or ""
        if not h.startswith("http") or any(s in host for s in skip) or h in out:
            continue
        out.append(h)
    return out

async def search_web(c, q, log=None, fresh="m"):
    bf = {"w": 'ex1:"ez2"', "m": 'ex1:"ez3"'}.get(fresh, 'ex1:"ez3"')
    engines = [
        ("ddg", lambda: c.post("https://html.duckduckgo.com/html/", data={"q": q, "df": fresh}), lambda t: ddg_links(t)),
        ("mojeek", lambda: c.get("https://www.mojeek.com/search", params={"q": q}), lambda t: generic_links(t, ("mojeek",))),
        ("bing", lambda: c.get("https://www.bing.com/search", params={"q": q, "filters": bf}), lambda t: generic_links(t, ("bing.", "microsoft.", "msn."))),
    ]
    for name, req, parse in engines:
        try:
            r = await req()
            links = parse(r.text)[:12]
            if log is not None:
                log.append("%s/%s %s: %d" % (name, fresh, q[:28], len(links)))
            if links:
                return links
        except Exception as e:
            if log is not None:
                log.append("%s failed: %s" % (name, str(e)[:50]))
    return []

async def search_repos(c, q, tok):
    if not tok:
        return []
    try:
        r = await c.get("https://api.github.com/search/repositories", params={"q": q, "sort": "updated", "per_page": 10},
                        headers={"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json"})
        return [("https://api.github.com/repos/%s/readme" % it["full_name"], True) for it in r.json().get("items", [])]
    except Exception:
        return []

async def search_github(c, q, tok):
    if not tok:
        return []
    try:
        r = await c.get("https://api.github.com/search/code", params={"q": q, "per_page": 10},
                        headers={"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json"})
        out = []
        for it in r.json().get("items", []):
            m = re.match(r"https://github.com/([^/]+)/([^/]+)/blob/([^/]+)/(.+)", it.get("html_url", ""))
            if m:
                out.append(("https://raw.githubusercontent.com/%s/%s/%s/%s" % m.groups(), True))
        return out
    except Exception:
        return []

async def fetch(c, url):
    try:
        r = await c.get(url, headers={"Accept": "application/vnd.github.raw+json", "Authorization": "Bearer " + os.environ.get("GH_TOKEN", "")} if "api.github.com" in url else None)
        if "text" in r.headers.get("content-type", "text") or "json" in r.headers.get("content-type", ""):
            return r.text[:300000]
    except Exception:
        pass
    return ""

def norm(items):
    out = []
    for it in items:
        out.append({"q": it, "carriers": []} if isinstance(it, str) else {"q": it["q"], "carriers": it.get("carriers", [])})
    return out

async def discover(cfg):
    tok = os.environ.get("GH_TOKEN", "")
    doms, ips, srcs, log = {}, {}, [], []
    month = time.strftime("%B %Y")
    sem = asyncio.Semaphore(15)
    async with httpx.AsyncClient(timeout=25, follow_redirects=True, headers=UA) as c:
        jobs = []
        for it in norm(cfg.get("web", []))[:120]:
            for q, fr in ((it["q"] + " " + month, "w"), (it["q"], "m")):
                for u in await search_web(c, q, log, fr):
                    jobs.append((u, False, it["carriers"]))
                await asyncio.sleep(1.2)
        for it in norm(cfg.get("github", []))[:40]:
            for u, w in await search_github(c, it["q"], tok) + await search_repos(c, it["q"], tok):
                jobs.append((u, w, it["carriers"]))
            await asyncio.sleep(6.5)
        for u in cfg.get("pages", []):
            jobs.append((u, True, []))
        seen, todo = set(), []
        for j in jobs:
            if j[0] not in seen:
                seen.add(j[0]); todo.append(j)

        async def work(u, whole, cs):
            async with sem:
                t = await fetch(c, u)
            if not t:
                return
            own = ".".join((urlparse(u).hostname or "").split(".")[-2:])
            d, i = extract(t, whole, own)
            if d or i:
                srcs.append({"url": u, "domains": len(d), "ips": len(i)})
            for x in list(d)[:150]:
                doms.setdefault(x, set()).update(cs)
            for x in list(i)[:100]:
                ips.setdefault(x, set()).update(cs)
        await asyncio.gather(*[work(*j) for j in todo[:600]])
    return {"domains": sorted(doms), "ips": sorted(ips), "carriers": {k: sorted(v) for k, v in {**doms, **ips}.items() if v},
            "sources": srcs[:200], "pages_read": len(todo[:600]), "log": log[:30]}
