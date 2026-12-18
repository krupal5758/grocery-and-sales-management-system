// Promise helpers + a single-writer transaction lock for the shared sqlite3
// connection.
//
// sqlite3 uses one connection, so two requests that each run BEGIN would
// collide ("cannot start a transaction within a transaction"), and two sales
// that read the same stock/invoice counter could both act on stale values.
// exclusive() queues transactional work so only one runs at a time.

const { db } = require("./db");

function run(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) return reject(err);
      resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

function get(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => (err ? reject(err) : resolve(row)));
  });
}

function all(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows)));
  });
}

let queue = Promise.resolve();

// Run fn inside BEGIN/COMMIT, one at a time. If fn throws, the transaction is
// rolled back and the error is re-thrown to the caller.
function transaction(fn) {
  const result = queue.then(async () => {
    await run("BEGIN IMMEDIATE TRANSACTION");
    try {
      const value = await fn();
      await run("COMMIT");
      return value;
    } catch (err) {
      try { await run("ROLLBACK"); } catch (_) { /* already rolled back */ }
      throw err;
    }
  });
  // Keep the queue alive even when one transaction fails.
  queue = result.catch(() => {});
  return result;
}

// Next sequential document number for today, e.g. INV-20261218-0007.
// Uses the highest existing suffix rather than COUNT(*), so gaps (deleted or
// imported rows) never cause a duplicate. Call it inside transaction().
async function nextDocNumber(table, column, prefix, tag) {
  const row = await get(
    `SELECT ${column} AS num FROM ${table} WHERE ${column} LIKE ? ORDER BY ${column} DESC LIMIT 1`,
    [`${prefix}-${tag}-%`]
  );
  const last = row ? parseInt(String(row.num).split("-").pop(), 10) || 0 : 0;
  return `${prefix}-${tag}-${String(last + 1).padStart(4, "0")}`;
}

// Error with an HTTP status, thrown from inside a transaction to abort it.
class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

module.exports = { run, get, all, transaction, nextDocNumber, HttpError };
