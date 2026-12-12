import asyncio, json, os, time
from typing import List
from pydantic import BaseModel
from fastapi import FastAPI, Header, HTTPException
from fastapi.staticfiles import StaticFiles
from apscheduler.schedulers.asyncio import AsyncIOScheduler
import db, scanner

ADMIN = os.environ.get("ADMIN_TOKEN", "change-me")
app = FastAPI(title="SNIHunter")
state = {"running": False, "last_run": None}

def seeds():
    return json.load(open(os.path.join(os.path.dirname(__file__), "seeds.json")))

def guess_country(h, default):
    return "ZW" if h.endswith(".zw") else default

async def run_cycle():
    if state["running"]: return
    state["running"] = True
    try:
        for cc, v in seeds().items():
            for dom in v["domains"]:
                subs = set(await scanner.subdomains(dom)) | {dom} | set(await scanner.crawl_links(dom))
                for s in subs:
                    db.add(s, guess_country(s, cc), ",".join(v["carriers"]), "zero-rated-seed:" + dom)
        sem = asyncio.Semaphore(40)
        async def one(h):
            async with sem:
                db.update(await scanner.test_host(h))
        await asyncio.gather(*[one(r["host"]) for r in db.rows()])
        import time; state["last_run"] = time.time()
    finally:
        state["running"] = False

@app.on_event("startup")
async def start():
    sch = AsyncIOScheduler()
    sch.add_job(run_cycle, "cron", hour=3, minute=0)
    sch.start()

def need_admin(t):
    if t != ADMIN: raise HTTPException(401, "bad token")

@app.get("/api/hosts")
def hosts(country: str = "", min_score: int = 0, q: str = ""):
    w = "status IN ('published') AND score>=?"; a = [min_score]
    w += " AND (country!='ZW' OR status='published')"
    if country: w += " AND country=?"; a.append(country.upper())
    if q: w += " AND host LIKE ?"; a.append(f"%{q}%")
    return db.attach(db.rows(w, tuple(a)))

@app.get("/api/stats")
def stats():
    c = db.con
    return {"published": c.execute("select count(*) from hosts where status='published'").fetchone()[0],
            "pending_zw": c.execute("select count(*) from hosts where status='pending'").fetchone()[0],
            "total": c.execute("select count(*) from hosts").fetchone()[0],
            "running": state["running"], "last_run": state["last_run"]}

@app.get("/api/subdomains")
async def subs(domain: str):
    return {"domain": domain, "subdomains": await scanner.subdomains(domain)}

@app.get("/api/test")
async def test(host: str):
    return await scanner.test_host(host)

@app.get("/api/payload")
def payload(host: str, kind: str = "all"):
    return scanner.payloads(host, kind=kind)

@app.post("/api/scan")
async def scan(x_token: str = Header("")):
    need_admin(x_token)
    asyncio.create_task(run_cycle())
    return {"started": True}

@app.post("/api/add")
async def add(host: str, country: str = "GLOBAL", x_token: str = Header("")):
    need_admin(x_token)
    db.add(host.lower().strip(), guess_country(host, country.upper()), "", "manual")
    db.update(await scanner.test_host(host.lower().strip()))
    return {"ok": True}

@app.get("/api/admin/pending")
def pending(x_token: str = Header("")):
    need_admin(x_token)
    return db.attach(db.rows("status='pending'"))

@app.post("/api/admin/decide")
def decide(host: str, approve: bool, x_token: str = Header("")):
    need_admin(x_token)
    db.con.execute("UPDATE hosts SET status=? WHERE host=? AND country='ZW'", ("published" if approve else "rejected", host))
    db.con.commit()
    return {"ok": True}

class Rep(BaseModel):
    host: str
    carrier: str = ""
    mode: str
    ok: bool
    ms: float = 0
    control_ok: bool = False

@app.post("/api/report")
def report(items: List[Rep]):
    for i in items[:2000]:
        db.con.execute("INSERT INTO reports VALUES(?,?,?,?,?,?,?)", (i.host, i.carrier, i.mode, int(i.ok), i.ms, int(i.control_ok), time.time()))
    db.con.commit()
    return {"saved": len(items)}

@app.get("/api/testlist")
def testlist(country: str = ""):
    w = "alive=1 AND status IN ('published','pending')"; a = []
    if country: w += " AND country=?"; a.append(country.upper())
    return [{"host": r["host"], "country": r["country"]} for r in db.rows(w, tuple(a))]

app.mount("/", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "..", "app", "www"), html=True))
