import sqlite3, json, time
con = sqlite3.connect("hosts.db", check_same_thread=False)
con.row_factory = sqlite3.Row
con.execute("""CREATE TABLE IF NOT EXISTS hosts(host TEXT PRIMARY KEY, country TEXT, carrier TEXT, source TEXT,
 alive INT DEFAULT 0, score INT DEFAULT 0, latency REAL, tls TEXT, alpn TEXT, ip TEXT, protocols TEXT DEFAULT '[]',
 http_ok INT DEFAULT 0, status TEXT DEFAULT 'new', fails INT DEFAULT 0, first_seen REAL, last_checked REAL, last_ok REAL)""")
con.commit()

def add(host, country, carrier="", source=""):
    con.execute("INSERT OR IGNORE INTO hosts(host,country,carrier,source,first_seen) VALUES(?,?,?,?,?)", (host, country, carrier, source, time.time()))
    con.commit()

def update(d):
    row = con.execute("SELECT country,status FROM hosts WHERE host=?", (d["host"],)).fetchone()
    if not row: return
    st = row["status"]
    if d["alive"]:
        if row["country"] == "ZW":
            if st in ("new", "dead"): st = "pending"
        else:
            st = "published"
        fails = 0
    else:
        fails = None
        st = "dead" if st != "rejected" else st
    con.execute("""UPDATE hosts SET alive=?,score=?,latency=?,tls=?,alpn=?,ip=?,protocols=?,http_ok=?,status=?,
      fails=CASE WHEN ? IS NULL THEN fails+1 ELSE 0 END,last_checked=?,last_ok=CASE WHEN ? THEN ? ELSE last_ok END WHERE host=?""",
      (int(d["alive"]), d["score"], d["latency"], d["tls"], d["alpn"], d["ip"], json.dumps(d["protocols"]), int(d["http_ok"]), st,
       fails, time.time(), int(d["alive"]), time.time(), d["host"]))
    con.commit()

def rows(where="1=1", args=()):
    out = []
    for r in con.execute(f"SELECT * FROM hosts WHERE {where} ORDER BY score DESC", args):
        x = dict(r); x["protocols"] = json.loads(x["protocols"]); out.append(x)
    return out

con.execute("""CREATE TABLE IF NOT EXISTS reports(host TEXT, carrier TEXT, mode TEXT, ok INT, ms REAL, control_ok INT, ts REAL)""")
con.commit()

def attach(lst):
    for h in lst:
        v = {}
        for r in con.execute("SELECT carrier,mode,ok,control_ok FROM reports WHERE host=?", (h["host"],)):
            c = v.setdefault(r["carrier"] or "?", {"z": 0, "t": 0, "f": 0})
            if r["ok"]:
                if r["mode"] == "no-balance" and not r["control_ok"]: c["z"] += 1
                elif r["mode"] == "with-data": c["t"] += 1
            else:
                c["f"] += 1
        h["verdicts"] = [k + ": " + ("zero-rated x%d " % c["z"] if c["z"] else "") + ("tunnel-ok x%d " % c["t"] if c["t"] else "") + ("failed x%d" % c["f"] if c["f"] else "") for k, c in v.items()]
    return lst
