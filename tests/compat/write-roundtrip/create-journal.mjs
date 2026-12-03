import { DatabaseSync } from "node:sqlite";

// Qualification model. A create is spent before its first network attempt.
// A crash can leave a spent operation without an item; absence never grants
// another attempt because a prior request could still commit.
export class CreateJournal {
  constructor(file, account) {
    this.account = account;
    this.database = new DatabaseSync(file);
    this.database.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS creates (
        account TEXT NOT NULL,
        operation TEXT NOT NULL,
        item TEXT,
        PRIMARY KEY (account, operation)
      ) STRICT;
    `);
  }

  claim(operation) {
    return this.database.prepare(`
      INSERT INTO creates (account, operation) VALUES (?, ?)
      ON CONFLICT (account, operation) DO NOTHING
    `).run(this.account, operation).changes === 1;
  }

  status(operation) {
    const row = this.database.prepare(
      "SELECT item FROM creates WHERE account = ? AND operation = ?",
    ).get(this.account, operation);
    if (!row) return { state: "new" };
    return row.item === null ? { state: "uncertain" } : { state: "confirmed", itemId: row.item };
  }

  reconcile(operation, candidates, matchesPayload) {
    const state = this.status(operation);
    if (state.state !== "uncertain" || candidates.length !== 1) return state;
    const [candidate] = candidates;
    if (!matchesPayload(candidate) || typeof candidate.id !== "string" || !candidate.id) return state;
    this.database.prepare(`
      UPDATE creates SET item = ? WHERE account = ? AND operation = ? AND item IS NULL
    `).run(candidate.id, this.account, operation);
    return this.status(operation);
  }

  close() {
    this.database.close();
  }
}
