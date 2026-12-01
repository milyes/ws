import bcrypt from 'bcryptjs';
import { db, DB_PATH, getSqliteVersion } from './db.js';

export interface User {
  id: number;
  username: string;
  email: string;
  passwordHash: string;
  firstName: string;
  lastName: string;
  role: string;
  createdAt: Date;
  updatedAt: Date;
  isActive: boolean;
}

export type AlertSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface SecurityAlert {
  id: number;
  title: string;
  description: string;
  severity: AlertSeverity;
  createdAt: Date;
  updatedAt: Date;
  resolved: boolean;
  userId: number | null;
}

export interface SecurityLog {
  id: number;
  eventType: string;
  description: string;
  ipAddress: string | null;
  timestamp: Date;
  userId: number | null;
}

export interface BinExecution {
  id: number;
  moduleId: string;
  moduleName: string;
  version: string;
  args: string;
  checksum: string;
  license: string;
  core: string;
  signature: string;
  exitCode: number;
  executedAt: Date;
  userId: number | null;
}

export interface ChatMessage {
  id: string;
  room: string;
  sender: string;
  content: string;
  createdAt: string;
  userId: number | null;
}

export type AgentStatus = 'active' | 'paused';

export interface AgentRecord {
  id: string;
  code: string;
  label: string;
  role: string;
  engine: string;
  signature: string;
  license: string;
  status: AgentStatus;
  lastHeartbeat: string;
  createdAt: string;
}

interface UserRow {
  id: number;
  username: string;
  email: string;
  password_hash: string;
  first_name: string;
  last_name: string;
  role: string;
  created_at: string;
  updated_at: string;
  is_active: number;
}

interface AlertRow {
  id: number;
  title: string;
  description: string;
  severity: AlertSeverity;
  created_at: string;
  updated_at: string;
  resolved: number;
  user_id: number | null;
}

interface LogRow {
  id: number;
  event_type: string;
  description: string;
  ip_address: string | null;
  timestamp: string;
  user_id: number | null;
}

interface BinExecutionRow {
  id: number;
  module_id: string;
  module_name: string;
  version: string;
  args: string;
  checksum: string;
  license: string;
  core: string;
  signature: string;
  exit_code: number;
  executed_at: string;
  user_id: number | null;
}

interface MessageRow {
  id: string;
  room: string;
  sender: string;
  content: string;
  created_at: string;
  user_id: number | null;
}

interface AgentRow {
  id: string;
  code: string;
  label: string;
  role: string;
  engine: string;
  signature: string;
  license: string;
  status: AgentStatus;
  last_heartbeat: string;
  created_at: string;
}

function mapUser(row: UserRow): User {
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    passwordHash: row.password_hash,
    firstName: row.first_name,
    lastName: row.last_name,
    role: row.role,
    createdAt: new Date(row.created_at),
    updatedAt: new Date(row.updated_at),
    isActive: row.is_active === 1,
  };
}

function mapAlert(row: AlertRow): SecurityAlert {
  return {
    id: row.id,
    title: row.title,
    description: row.description,
    severity: row.severity,
    createdAt: new Date(row.created_at),
    updatedAt: new Date(row.updated_at),
    resolved: row.resolved === 1,
    userId: row.user_id,
  };
}

function mapLog(row: LogRow): SecurityLog {
  return {
    id: row.id,
    eventType: row.event_type,
    description: row.description,
    ipAddress: row.ip_address,
    timestamp: new Date(row.timestamp),
    userId: row.user_id,
  };
}

function mapBinExecution(row: BinExecutionRow): BinExecution {
  return {
    id: row.id,
    moduleId: row.module_id,
    moduleName: row.module_name,
    version: row.version,
    args: row.args,
    checksum: row.checksum,
    license: row.license,
    core: row.core,
    signature: row.signature,
    exitCode: row.exit_code,
    executedAt: new Date(row.executed_at),
    userId: row.user_id,
  };
}

function mapMessage(row: MessageRow): ChatMessage {
  return {
    id: row.id,
    room: row.room,
    sender: row.sender,
    content: row.content,
    createdAt: row.created_at,
    userId: row.user_id,
  };
}

function mapAgent(row: AgentRow): AgentRecord {
  return {
    id: row.id,
    code: row.code,
    label: row.label,
    role: row.role,
    engine: row.engine,
    signature: row.signature,
    license: row.license,
    status: row.status,
    lastHeartbeat: row.last_heartbeat,
    createdAt: row.created_at,
  };
}

export function findUserById(id: number): User | undefined {
  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(id) as UserRow | undefined;
  return row ? mapUser(row) : undefined;
}

export function findUserByUsername(username: string): User | undefined {
  const row = db.prepare('SELECT * FROM users WHERE username = ?').get(username) as UserRow | undefined;
  return row ? mapUser(row) : undefined;
}

export function findUserByUsernameOrEmail(username: string, email: string): User | undefined {
  const row = db
    .prepare('SELECT * FROM users WHERE username = ? OR email = ?')
    .get(username, email) as UserRow | undefined;
  return row ? mapUser(row) : undefined;
}

export function createUser(data: {
  username: string;
  email: string;
  password: string;
  firstName?: string;
  lastName?: string;
}): User {
  const nowIso = new Date().toISOString();
  const passwordHash = bcrypt.hashSync(data.password, 10);
  const result = db
    .prepare(
      `INSERT INTO users (username, email, password_hash, first_name, last_name, role, created_at, updated_at, is_active)
       VALUES (?, ?, ?, ?, ?, 'user', ?, ?, 1)`,
    )
    .run(data.username, data.email, passwordHash, data.firstName ?? '', data.lastName ?? '', nowIso, nowIso);

  const insertedId = Number(result.lastInsertRowid);
  const created = findUserById(insertedId);
  if (!created) {
    throw new Error('Impossible de créer l’utilisateur dans SQLite3.');
  }
  return created;
}

export function verifyUserPassword(user: User, password: string): boolean {
  return bcrypt.compareSync(password, user.passwordHash);
}

export function getAlertsForUser(userId: number): SecurityAlert[] {
  const rows = db
    .prepare('SELECT * FROM security_alerts WHERE user_id = ? OR user_id IS NULL ORDER BY created_at DESC')
    .all(userId) as unknown as AlertRow[];
  return rows.map(mapAlert);
}

export function addSecurityAlert(data: {
  title: string;
  description: string;
  severity: AlertSeverity;
  resolved?: boolean;
  userId?: number | null;
}): SecurityAlert {
  const nowIso = new Date().toISOString();
  const result = db
    .prepare(
      `INSERT INTO security_alerts (title, description, severity, created_at, updated_at, resolved, user_id)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      data.title,
      data.description,
      data.severity,
      nowIso,
      nowIso,
      data.resolved ? 1 : 0,
      data.userId ?? null,
    );

  const row = db
    .prepare('SELECT * FROM security_alerts WHERE id = ?')
    .get(Number(result.lastInsertRowid)) as unknown as AlertRow;
  return mapAlert(row);
}

export function getLogsForUser(userId: number): SecurityLog[] {
  const rows = db
    .prepare('SELECT * FROM security_logs WHERE user_id = ? ORDER BY timestamp DESC, id DESC')
    .all(userId) as unknown as LogRow[];
  return rows.map(mapLog);
}

export function addSecurityLog(data: {
  eventType: string;
  description: string;
  ipAddress?: string | null;
  userId?: number | null;
}): SecurityLog {
  const nowIso = new Date().toISOString();
  const result = db
    .prepare(
      `INSERT INTO security_logs (event_type, description, ip_address, timestamp, user_id)
       VALUES (?, ?, ?, ?, ?)`,
    )
    .run(data.eventType, data.description, data.ipAddress ?? null, nowIso, data.userId ?? null);

  const row = db
    .prepare('SELECT * FROM security_logs WHERE id = ?')
    .get(Number(result.lastInsertRowid)) as unknown as LogRow;
  return mapLog(row);
}

export function addBinExecution(data: {
  moduleId: string;
  moduleName: string;
  version: string;
  args: string;
  checksum: string;
  license: string;
  core: string;
  signature: string;
  exitCode?: number;
  executedAt?: string;
  userId?: number | null;
}): BinExecution {
  const executedAt = data.executedAt ?? new Date().toISOString();
  const result = db
    .prepare(
      `INSERT INTO bin_executions (module_id, module_name, version, args, checksum, license, core, signature, exit_code, executed_at, user_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      data.moduleId,
      data.moduleName,
      data.version,
      data.args,
      data.checksum,
      data.license,
      data.core,
      data.signature,
      data.exitCode ?? 0,
      executedAt,
      data.userId ?? null,
    );

  const row = db
    .prepare('SELECT * FROM bin_executions WHERE id = ?')
    .get(Number(result.lastInsertRowid)) as unknown as BinExecutionRow;
  return mapBinExecution(row);
}

export function getRecentBinExecutions(limit: number = 20): BinExecution[] {
  const rows = db
    .prepare('SELECT * FROM bin_executions ORDER BY id DESC LIMIT ?')
    .all(limit) as unknown as BinExecutionRow[];
  return rows.map(mapBinExecution);
}

export function saveChatMessage(data: {
  id: string;
  room: string;
  sender: string;
  content: string;
  createdAt?: string;
  userId?: number | null;
}): { message: ChatMessage; inserted: boolean } {
  const existing = db.prepare('SELECT * FROM messages WHERE id = ?').get(data.id) as unknown as MessageRow | undefined;
  if (existing) {
    return { message: mapMessage(existing), inserted: false };
  }

  const createdAt = data.createdAt ?? new Date().toISOString();
  db.prepare(
    `INSERT OR IGNORE INTO messages (id, room, sender, content, created_at, user_id)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(data.id, data.room, data.sender, data.content, createdAt, data.userId ?? null);

  const row = db.prepare('SELECT * FROM messages WHERE id = ?').get(data.id) as unknown as MessageRow;
  return { message: mapMessage(row), inserted: true };
}

export function getRecentChatMessages(room: string, limit: number = 50): ChatMessage[] {
  const rows = db
    .prepare('SELECT * FROM messages WHERE room = ? ORDER BY created_at DESC, rowid DESC LIMIT ?')
    .all(room, limit) as unknown as MessageRow[];
  return rows.reverse().map(mapMessage);
}

export function getAgents(): AgentRecord[] {
  const rows = db.prepare('SELECT * FROM agents ORDER BY created_at ASC').all() as unknown as AgentRow[];
  return rows.map(mapAgent);
}

export function getAgentById(id: string): AgentRecord | undefined {
  const row = db.prepare('SELECT * FROM agents WHERE id = ?').get(id) as unknown as AgentRow | undefined;
  return row ? mapAgent(row) : undefined;
}

export function setAgentStatus(id: string, status: AgentStatus): AgentRecord | undefined {
  const nowIso = new Date().toISOString();
  db.prepare('UPDATE agents SET status = ?, last_heartbeat = ? WHERE id = ?').run(status, nowIso, id);
  return getAgentById(id);
}

export function pingAgentHeartbeat(id: string): AgentRecord | undefined {
  const nowIso = new Date().toISOString();
  db.prepare('UPDATE agents SET last_heartbeat = ? WHERE id = ?').run(nowIso, id);
  return getAgentById(id);
}

export function getSqliteStatus() {
  const usersCount = (db.prepare('SELECT COUNT(*) AS count FROM users').get() as { count: number }).count;
  const alertsCount = (db.prepare('SELECT COUNT(*) AS count FROM security_alerts').get() as { count: number }).count;
  const logsCount = (db.prepare('SELECT COUNT(*) AS count FROM security_logs').get() as { count: number }).count;
  const executionsCount = (db.prepare('SELECT COUNT(*) AS count FROM bin_executions').get() as { count: number }).count;
  const messagesCount = (db.prepare('SELECT COUNT(*) AS count FROM messages').get() as { count: number }).count;
  const agentsCount = (db.prepare('SELECT COUNT(*) AS count FROM agents').get() as { count: number }).count;

  return {
    engine: 'SQLite3',
    version: getSqliteVersion(),
    databasePath: DB_PATH,
    tables: {
      users: usersCount,
      security_alerts: alertsCount,
      security_logs: logsCount,
      bin_executions: executionsCount,
      messages: messagesCount,
      agents: agentsCount,
    },
  };
}
