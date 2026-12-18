"""SQLite investigation storage + audit log. Audit rows hold method/path/status/IP/user only — never request bodies."""
import json, os, sqlite3, time
from contextlib import contextmanager


def _path():
    return os.path.join(os.environ.get("DATA_DIR", "/tmp/obsydra"), "obsydra.db")


@contextmanager
def db():
    os.makedirs(os.path.dirname(_path()), exist_ok=True)
    c = sqlite3.connect(_path(), timeout=5)
    try:
        c.executescript(
            "CREATE TABLE IF NOT EXISTS inv(id TEXT PRIMARY KEY,input TEXT,types TEXT,ts TEXT,saved REAL,n INTEGER,body TEXT,owner TEXT DEFAULT 'default');"
            "CREATE TABLE IF NOT EXISTS audit(t REAL,ip TEXT,method TEXT,path TEXT,status INTEGER,user_id TEXT DEFAULT 'default');"
        )
        # Safe schema migration for pre-existing databases
        inv_cols = {r[1] for r in c.execute("PRAGMA table_info(inv)")}
        if "owner" not in inv_cols:
            c.execute("ALTER TABLE inv ADD COLUMN owner TEXT DEFAULT 'default'")
        audit_cols = {r[1] for r in c.execute("PRAGMA table_info(audit)")}
        if "user_id" not in audit_cols:
            c.execute("ALTER TABLE audit ADD COLUMN user_id TEXT DEFAULT 'default'")
        yield c
        c.commit()
    finally:
        c.close()


def purge(c):
    d = int(os.environ.get("RETENTION_DAYS", "0") or 0)
    if d > 0:
        c.execute("DELETE FROM inv WHERE saved<?", (time.time() - d * 86400,))
        c.execute("DELETE FROM audit WHERE t<?", (time.time() - max(d, 30) * 86400,))


def save(iid, inv, findings, owner="default"):
    body = json.dumps({"investigation": inv, "findings": findings}, separators=(",", ":"))
    if len(body) > 5 * 2**20:
        raise ValueError("investigation too large")
    with db() as c:
        purge(c)
        existing = c.execute("SELECT owner FROM inv WHERE id=?", (iid,)).fetchone()
        if existing and (existing[0] or "default") != owner:
            raise PermissionError("Investigation belongs to another user")
        c.execute(
            "INSERT INTO inv(id,input,types,ts,saved,n,body,owner) VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET input=excluded.input,types=excluded.types,"
            "ts=excluded.ts,saved=excluded.saved,n=excluded.n,body=excluded.body,owner=excluded.owner",
            (iid, str(inv.get("input", ""))[:300], ",".join(map(str, inv.get("types", [])))[:100],
             str(inv.get("ts", ""))[:40], time.time(), len(findings), body, owner),
        )


def items(owner="default"):
    with db() as c:
        purge(c)
        return [
            {"id": r[0], "input": r[1], "types": r[2].split(","), "ts": r[3], "saved": r[4], "count": r[5]}
            for r in c.execute(
                "SELECT id,input,types,ts,saved,n FROM inv WHERE COALESCE(owner,'default')=? ORDER BY saved DESC LIMIT 200",
                (owner,),
            )
        ]


def get(iid, owner="default"):
    with db() as c:
        purge(c)
        r = c.execute("SELECT body, COALESCE(owner,'default') FROM inv WHERE id=?", (iid,)).fetchone()
        if not r:
            return None
        if r[1] != owner:
            raise PermissionError("Investigation belongs to another user")
        return json.loads(r[0])


def delete(iid, owner="default"):
    with db() as c:
        existing = c.execute("SELECT COALESCE(owner,'default') FROM inv WHERE id=?", (iid,)).fetchone()
        if not existing:
            return False
        if existing[0] != owner:
            raise PermissionError("Investigation belongs to another user")
        return c.execute("DELETE FROM inv WHERE id=? AND COALESCE(owner,'default')=?", (iid, owner)).rowcount > 0


def audit_add(ip, method, path, status, user_id="default"):
    with db() as c:
        c.execute("INSERT INTO audit(t,ip,method,path,status,user_id) VALUES(?,?,?,?,?,?)",
                  (time.time(), ip, method, path, status, user_id))


def audit_list(n=100, user_id=None):
    with db() as c:
        if user_id and user_id != "default":
            rows = c.execute("SELECT t,ip,method,path,status,COALESCE(user_id,'default') FROM audit WHERE COALESCE(user_id,'default')=? ORDER BY t DESC LIMIT ?", (user_id, n))
        else:
            rows = c.execute("SELECT t,ip,method,path,status,COALESCE(user_id,'default') FROM audit ORDER BY t DESC LIMIT ?", (n,))
        return [{"t": r[0], "ip": r[1], "method": r[2], "path": r[3], "status": r[4], "user_id": r[5]} for r in rows]
