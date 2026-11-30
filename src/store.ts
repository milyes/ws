import bcrypt from 'bcryptjs';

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

// MOCKED — in-memory data store replacing SQLAlchemy / SQLite
const users: User[] = [];
const alerts: SecurityAlert[] = [];
const logs: SecurityLog[] = [];

let nextUserId = 1;
let nextAlertId = 1;
let nextLogId = 1;

export function findUserById(id: number): User | undefined {
  return users.find((u) => u.id === id);
}

export function findUserByUsername(username: string): User | undefined {
  return users.find((u) => u.username === username);
}

export function findUserByUsernameOrEmail(username: string, email: string): User | undefined {
  return users.find((u) => u.username === username || u.email === email);
}

export function createUser(data: {
  username: string;
  email: string;
  password: string;
  firstName?: string;
  lastName?: string;
}): User {
  const now = new Date();
  const user: User = {
    id: nextUserId++,
    username: data.username,
    email: data.email,
    passwordHash: bcrypt.hashSync(data.password, 10),
    firstName: data.firstName ?? '',
    lastName: data.lastName ?? '',
    role: 'user',
    createdAt: now,
    updatedAt: now,
    isActive: true,
  };
  users.push(user);
  return user;
}

export function verifyUserPassword(user: User, password: string): boolean {
  return bcrypt.compareSync(password, user.passwordHash);
}

export function getAlertsForUser(userId: number): SecurityAlert[] {
  return alerts.filter((a) => a.userId === userId || a.userId === null);
}

export function addSecurityAlert(data: {
  title: string;
  description: string;
  severity: AlertSeverity;
  resolved?: boolean;
  userId?: number | null;
}): SecurityAlert {
  const now = new Date();
  const alert: SecurityAlert = {
    id: nextAlertId++,
    title: data.title,
    description: data.description,
    severity: data.severity,
    createdAt: now,
    updatedAt: now,
    resolved: data.resolved ?? false,
    userId: data.userId ?? null,
  };
  alerts.push(alert);
  return alert;
}

export function getLogsForUser(userId: number): SecurityLog[] {
  return logs
    .filter((l) => l.userId === userId)
    .sort((a, b) => b.timestamp.getTime() - a.timestamp.getTime());
}

export function addSecurityLog(data: {
  eventType: string;
  description: string;
  ipAddress?: string | null;
  userId?: number | null;
}): SecurityLog {
  const entry: SecurityLog = {
    id: nextLogId++,
    eventType: data.eventType,
    description: data.description,
    ipAddress: data.ipAddress ?? null,
    timestamp: new Date(),
    userId: data.userId ?? null,
  };
  logs.push(entry);
  return entry;
}
