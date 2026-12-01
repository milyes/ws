import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const envDbPath = process.env.SQLITE_DB_PATH?.trim();
const isValidPath =
  Boolean(envDbPath) &&
  !['1', '0', 'true', 'false'].includes(envDbPath!.toLowerCase());
const rawDbPath = isValidPath ? envDbPath! : path.join('instance', 'netsecurepro.db');
export const DB_PATH = path.resolve(process.cwd(), rawDbPath);

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

export const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    first_name TEXT NOT NULL DEFAULT '',
    last_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
  );

  CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved INTEGER NOT NULL DEFAULT 0,
    user_id INTEGER,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    description TEXT NOT NULL,
    ip_address TEXT,
    timestamp TEXT NOT NULL,
    user_id INTEGER,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS bin_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module_id TEXT NOT NULL,
    module_name TEXT NOT NULL,
    version TEXT NOT NULL,
    args TEXT NOT NULL,
    checksum TEXT NOT NULL,
    license TEXT NOT NULL,
    core TEXT NOT NULL,
    signature TEXT NOT NULL,
    exit_code INTEGER NOT NULL DEFAULT 0,
    executed_at TEXT NOT NULL,
    user_id INTEGER,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    room TEXT NOT NULL DEFAULT 'general',
    sender TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    user_id INTEGER,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    code TEXT UNIQUE NOT NULL,
    label TEXT NOT NULL,
    role TEXT NOT NULL,
    engine TEXT NOT NULL,
    signature TEXT NOT NULL,
    license TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    last_heartbeat TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
`);

const seedTimestamp = new Date().toISOString();
db.prepare(
  `INSERT OR IGNORE INTO agents (id, code, label, role, engine, signature, license, status, last_heartbeat, created_at)
   VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
).run(
  'ai69d-agents-ia24',
  'AI69D-AGENTS@IA24',
  'Agent IA24 NetSecurePro',
  'Surveillance continue & orchestration logique',
  'GEMINI CORE V7 PRO FINAL',
  'ZOUBIROU-IA-2025',
  'LICENSE NETSECUREPRO.CA',
  seedTimestamp,
  seedTimestamp,
);

export function getSqliteVersion(): string {
  const row = db.prepare('SELECT sqlite_version() AS version').get() as { version?: string } | undefined;
  return row?.version ?? '3.x';
}
