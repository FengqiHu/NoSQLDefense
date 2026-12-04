'use strict';

/**
 * Security audit log. Each rejected request is recorded with a reason code,
 * the path of the offending value and request metadata. Raw values are never
 * written, so passwords or attack payloads cannot end up in log files
 * (the path, e.g. "body.password.$ne", already says what happened).
 */

const fs = require('node:fs');
const path = require('node:path');

class AuditLogger {
  /**
   * @param {object} [opts]
   * @param {string} [opts.file]      JSON-lines file to append to (optional)
   * @param {number} [opts.capacity]  events kept in memory for the dashboard
   * @param {boolean} [opts.console]  also print a one-line summary to stderr
   */
  constructor({ file, capacity = 500, console: toConsole = false } = {}) {
    this.file = file;
    this.capacity = capacity;
    this.toConsole = toConsole;
    this.events = [];
    this.counts = Object.create(null);
    this.total = 0;
    if (file) fs.mkdirSync(path.dirname(file), { recursive: true });
  }

  record(event) {
    const entry = { ts: new Date().toISOString(), ...event };
    this.total += 1;
    this.counts[entry.code] = (this.counts[entry.code] || 0) + 1;
    this.events.push(entry);
    if (this.events.length > this.capacity) this.events.shift();
    if (this.file) fs.appendFile(this.file, JSON.stringify(entry) + '\n', () => {});
    if (this.toConsole) {
      process.stderr.write(`[nosql-firewall] ${entry.code} ${entry.method} ${entry.endpoint} ${entry.path || ''} (${entry.requestId})\n`);
    }
    return entry;
  }

  summary() {
    return { total: this.total, byCode: { ...this.counts }, recent: this.events.slice(-50).reverse() };
  }

  reset() {
    this.events = [];
    this.counts = Object.create(null);
    this.total = 0;
  }
}

module.exports = { AuditLogger };
