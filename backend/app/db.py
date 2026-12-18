"""SQLite storage. Stores scan results (package names, versions, advisories), never source code."""
import hashlib, json, os, sqlite3
from contextlib import closing

KEEP = 50  # scans kept per project; older ones are deleted
MIGRATIONS = ["""
CREATE TABLE projects(id INTEGER PRIMARY KEY, name TEXT NOT NULL, project_hash TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE scans(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  started_at TEXT NOT NULL, completed_at TEXT, status TEXT NOT NULL, lockfile_hash TEXT,
  package_count INTEGER, vulnerability_count INTEGER, result_json TEXT NOT NULL);
CREATE INDEX scans_project ON scans(project_id, id);
CREATE TABLE scan_comparisons(id INTEGER PRIMARY KEY, previous_scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  current_scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, changes_summary TEXT NOT NULL);
"""]

def connect():
    con = sqlite3.connect(os.getenv("VULNGUARD_DB", "vulnguard.db"))
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    version = con.execute("PRAGMA user_version").fetchone()[0]
    for i in range(version, len(MIGRATIONS)):  # versioned migrations
        con.executescript(MIGRATIONS[i])
        con.execute(f"PRAGMA user_version={i + 1}")
    return con

def lock_hash(packages):
    return hashlib.sha256(json.dumps(packages, sort_keys=True).encode()).hexdigest()

def save_scan(name, key, started, completed, packages, result):
    with closing(connect()) as con, con:
        con.execute("INSERT OR IGNORE INTO projects(name, project_hash, created_at) VALUES (?,?,?)", (name, key, started))
        pid = con.execute("SELECT id FROM projects WHERE project_hash=?", (key,)).fetchone()[0]
        con.execute("UPDATE projects SET name=? WHERE id=?", (name, pid))
        scan_id = con.execute(
            "INSERT INTO scans(project_id, started_at, completed_at, status, lockfile_hash, package_count, vulnerability_count, result_json)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (pid, started, completed, result["status"], lock_hash(packages), result["package_count"],
             len(result["findings"]), json.dumps(result))).lastrowid
        con.execute("DELETE FROM scans WHERE project_id=? AND id NOT IN "
                    "(SELECT id FROM scans WHERE project_id=? ORDER BY id DESC LIMIT ?)", (pid, pid, KEEP))
        return scan_id

def history(key):
    with closing(connect()) as con:
        rows = con.execute("SELECT s.id, s.started_at, s.status, s.package_count, s.vulnerability_count FROM scans s "
                           "JOIN projects p ON p.id=s.project_id WHERE p.project_hash=? ORDER BY s.id DESC", (key,))
        return [dict(r) for r in rows]

def get_scan(scan_id):
    with closing(connect()) as con:
        r = con.execute("SELECT s.project_id, s.started_at, s.result_json, p.name FROM scans s JOIN projects p ON p.id=s.project_id WHERE s.id=?", (scan_id,)).fetchone()
    return None if r is None else {"project_name": r["name"], "project_id": r["project_id"], "started_at": r["started_at"],
                                   "result": {**json.loads(r["result_json"]), "scan_id": scan_id}}

def save_comparison(previous_id, current_id, summary):
    with closing(connect()) as con, con:
        con.execute("INSERT INTO scan_comparisons(previous_scan_id, current_scan_id, changes_summary) VALUES (?,?,?)",
                    (previous_id, current_id, json.dumps(summary)))
