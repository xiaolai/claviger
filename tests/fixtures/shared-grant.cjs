const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");

function setGrantedCollection(database, hide) {
  assert(database && path.basename(database) === "db.sqlite3");
  const change = spawnSync("python3", ["-c", `
import sqlite3, sys
with sqlite3.connect(sys.argv[1], timeout=5) as db:
    assert all(email.endswith('@claviger.invalid') for (email,) in db.execute('SELECT email FROM users'))
    rowid, = db.execute('SELECT rowid FROM users_collections ORDER BY rowid LIMIT 1').fetchone()
    assert db.execute('UPDATE users_collections SET hide_passwords=? WHERE rowid=?', (int(sys.argv[2]), rowid)).rowcount == 1
`, database, String(Number(hide))], { encoding: "utf8", timeout: 10_000 });
  assert.equal(change.status, 0, "Change the disposable collection grant");
}

module.exports = { setGrantedCollection };
