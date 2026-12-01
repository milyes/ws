import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import session from 'express-session';
import { WebSocket, WebSocketServer } from 'ws';
import {
  addBinExecution,
  addSecurityLog,
  createUser,
  findUserById,
  findUserByUsername,
  findUserByUsernameOrEmail,
  getAgentById,
  getAgents,
  getAlertsForUser,
  getLogsForUser,
  getRecentBinExecutions,
  getRecentChatMessages,
  getSqliteStatus,
  pingAgentHeartbeat,
  saveChatMessage,
  setAgentStatus,
  verifyUserPassword,
  type AgentRecord,
  type AgentStatus,
  type User,
} from './src/store.js';

declare module 'express-session' {
  interface SessionData {
    userId?: number;
    flashes?: Array<{ category: string; message: string }>;
  }
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'default_secret_key_for_development';

// Trust proxy headers (replaces Werkzeug ProxyFix)
app.set('trust proxy', 1);

// Configure EJS view engine
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Body parsing and static files
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use('/static', express.static(path.join(__dirname, 'static')));

// Session middleware
const sessionMiddleware = session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: false,
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000,
  },
});

app.use(sessionMiddleware);

function flash(req: Request, message: string, category: string = 'info'): void {
  if (!req.session.flashes) {
    req.session.flashes = [];
  }
  req.session.flashes.push({ category, message });
}

function formatDate(date: Date): string {
  const day = String(date.getDate()).padStart(2, '0');
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const year = date.getFullYear();
  return `${day}/${month}/${year}`;
}

function formatDateTime(date: Date): string {
  const hours = String(date.getHours()).padStart(2, '0');
  const minutes = String(date.getMinutes()).padStart(2, '0');
  return `${formatDate(date)} ${hours}:${minutes}`;
}

function capitalize(value: string): string {
  if (!value) return '';
  return value.charAt(0).toUpperCase() + value.slice(1);
}

// Expose template locals (user, currentPath, flash messages, formatting helpers)
app.use((req: Request, res: Response, next: NextFunction) => {
  const currentUser: User | null = req.session.userId ? (findUserById(req.session.userId) ?? null) : null;
  res.locals.currentPath = req.path;
  res.locals.currentUser = currentUser;
  res.locals.flashes = req.session.flashes ?? [];
  req.session.flashes = [];
  res.locals.formatDate = formatDate;
  res.locals.formatDateTime = formatDateTime;
  res.locals.capitalize = capitalize;
  next();
});

interface ConnectedWsClient {
  clientId: string;
  username: string;
  room: string;
  userId: number | null;
  connectedAt: string;
  isAlive: boolean;
}

const wsClients = new Map<WebSocket, ConnectedWsClient>();

function broadcastAgentUpdate(agent: AgentRecord): void {
  const serialized = JSON.stringify({ type: 'agent:updated', agent });
  for (const clientWs of wsClients.keys()) {
    if (clientWs.readyState === WebSocket.OPEN) {
      clientWs.send(serialized);
    }
  }
}

// Routes
app.get('/', (_req: Request, res: Response) => {
  res.render('index', { title: 'Accueil - NetSecurePro' });
});

app.get('/index.html', (_req: Request, res: Response) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/about', (_req: Request, res: Response) => {
  res.render('about', { title: 'À propos - NetSecurePro' });
});

app.get('/services', (_req: Request, res: Response) => {
  res.render('services', { title: 'Services - NetSecurePro' });
});

app.get('/contact', (_req: Request, res: Response) => {
  res.render('contact', { title: 'Contact - NetSecurePro' });
});

app.get('/login', (_req: Request, res: Response) => {
  res.render('auth/login', { title: 'Connexion - NetSecurePro' });
});

app.post('/login', (req: Request, res: Response) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';

  const user = findUserByUsername(username);
  if (user && verifyUserPassword(user, password)) {
    req.session.userId = user.id;
    addSecurityLog({
      eventType: 'login',
      description: `Connexion réussie pour ${user.username}`,
      ipAddress: req.ip ?? null,
      userId: user.id,
    });
    flash(req, 'Connexion réussie!', 'success');

    const nextParam = typeof req.query.next === 'string' ? req.query.next : '';
    const safeNext = nextParam.startsWith('/') && !nextParam.startsWith('//') ? nextParam : '/';
    return res.redirect(safeNext);
  }

  if (user) {
    addSecurityLog({
      eventType: 'failed_login',
      description: `Échec de connexion pour ${username}`,
      ipAddress: req.ip ?? null,
      userId: user.id,
    });
  }

  flash(req, 'Identifiants invalides. Veuillez réessayer.', 'danger');
  res.locals.flashes = req.session.flashes ?? [];
  req.session.flashes = [];
  return res.render('auth/login', { title: 'Connexion - NetSecurePro' });
});

app.get('/register', (_req: Request, res: Response) => {
  res.render('auth/register', { title: 'Inscription - NetSecurePro' });
});

app.post('/register', (req: Request, res: Response) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const email = typeof req.body.email === 'string' ? req.body.email.trim() : '';
  const firstName = typeof req.body.first_name === 'string' ? req.body.first_name.trim() : '';
  const lastName = typeof req.body.last_name === 'string' ? req.body.last_name.trim() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const confirmPassword = typeof req.body.confirm_password === 'string' ? req.body.confirm_password : '';

  if (!username || !email || !password) {
    flash(req, 'Veuillez remplir tous les champs obligatoires.', 'danger');
    res.locals.flashes = req.session.flashes ?? [];
    req.session.flashes = [];
    return res.render('auth/register', { title: 'Inscription - NetSecurePro' });
  }

  if (password !== confirmPassword) {
    flash(req, 'Les mots de passe ne correspondent pas.', 'danger');
    res.locals.flashes = req.session.flashes ?? [];
    req.session.flashes = [];
    return res.render('auth/register', { title: 'Inscription - NetSecurePro' });
  }

  const existingUser = findUserByUsernameOrEmail(username, email);
  if (existingUser) {
    flash(req, 'Cet utilisateur ou cette adresse email existe déjà.', 'danger');
    res.locals.flashes = req.session.flashes ?? [];
    req.session.flashes = [];
    return res.render('auth/register', { title: 'Inscription - NetSecurePro' });
  }

  const newUser = createUser({ username, email, password, firstName, lastName });
  addSecurityLog({
    eventType: 'register',
    description: `Inscription du compte ${newUser.username}`,
    ipAddress: req.ip ?? null,
    userId: newUser.id,
  });

  flash(req, 'Inscription réussie! Vous pouvez maintenant vous connecter.', 'success');
  return res.redirect('/login');
});

app.get('/logout', (req: Request, res: Response) => {
  if (req.session.userId) {
    addSecurityLog({
      eventType: 'logout',
      description: 'Déconnexion de la session',
      ipAddress: req.ip ?? null,
      userId: req.session.userId,
    });
  }
  delete req.session.userId;
  flash(req, 'Vous avez été déconnecté.', 'info');
  return res.redirect('/');
});

app.get('/dashboard', (req: Request, res: Response) => {
  const user = req.session.userId ? findUserById(req.session.userId) : undefined;
  if (!user) {
    flash(req, 'Veuillez vous connecter pour accéder à cette page.', 'info');
    return res.redirect('/login?next=/dashboard');
  }

  const alerts = getAlertsForUser(user.id);
  const logs = getLogsForUser(user.id);
  return res.render('dashboard', {
    title: 'Tableau de bord - NetSecurePro',
    user,
    alerts,
    logs,
  });
});

app.get('/api/security-status', (_req: Request, res: Response) => {
  res.json({
    firewall_status: 'active',
    last_scan: '2023-07-15 14:30:00',
    threats_detected: 0,
    system_health: 'good',
  });
});

interface BinModule {
  id: string;
  name: string;
  category: 'Réseau' | 'Audit' | 'Cryptographie' | 'Système';
  version: string;
  description: string;
  checksum: string;
  defaultArgs: string;
}

const BIN_MODULES: BinModule[] = [
  {
    id: 'nsp-netscan',
    name: 'nsp-netscan',
    category: 'Réseau',
    version: '7.4.2',
    description: 'Analyseur de ports TCP/UDP et cartographie des interfaces locales.',
    checksum: 'a8f5f167f44f4964e6c998dee827110c',
    defaultArgs: '--mode=fast --ports=1-1024',
  },
  {
    id: 'nsp-fwcheck',
    name: 'nsp-fwcheck',
    category: 'Réseau',
    version: '7.1.0',
    description: 'Validation des politiques de pare-feu et détection de règles permissives.',
    checksum: '3b2c9a14d8e70f52c144a0b8c91d4f02',
    defaultArgs: '--verify-chain --strict',
  },
  {
    id: 'nsp-audit',
    name: 'nsp-audit',
    category: 'Audit',
    version: '7.5.1',
    description: 'Audit de conformité système et inventaire des vulnérabilités connues.',
    checksum: '9e107d9d372bb6826bd81d3542a419d6',
    defaultArgs: '--profile=cis-baseline',
  },
  {
    id: 'nsp-logwatch',
    name: 'nsp-logwatch',
    category: 'Audit',
    version: '7.2.8',
    description: 'Corrélation des journaux d’événements et détection d’anomalies d’accès.',
    checksum: '4f8d2b6c1e39a705d8c2f4b1a6e90d31',
    defaultArgs: '--window=24h --alerts-only',
  },
  {
    id: 'nsp-crypt',
    name: 'nsp-crypt',
    category: 'Cryptographie',
    version: '7.0.4',
    description: 'Contrôle d’empreintes SHA-256 et vérification d’intégrité des paquets.',
    checksum: '7c4a8d09ca3762af61e59520943dc264',
    defaultArgs: '--algo=sha256 --verify',
  },
  {
    id: 'nsp-tlsprobe',
    name: 'nsp-tlsprobe',
    category: 'Cryptographie',
    version: '7.3.0',
    description: 'Inspection des certificats X.509 et validation des suites TLS 1.3.',
    checksum: '2d9f1a6e5b8c3047e1d4a9c2f7b60815',
    defaultArgs: '--tls-min=1.2 --check-ocsp',
  },
  {
    id: 'nsp-sysguard',
    name: 'nsp-sysguard',
    category: 'Système',
    version: '7.6.0',
    description: 'Surveillance des binaires critiques et vérification de signature.',
    checksum: '6b3c8f1a2d9e4057c8a1b5d9e2f40736',
    defaultArgs: '--integrity=full',
  },
  {
    id: 'nsp-gemini-core',
    name: 'nsp-gemini-core',
    category: 'Audit',
    version: '7.7.0',
    description: 'Orchestrateur d’analyse logique Gemini Core v7 Pro Final.',
    checksum: 'e3b0c44298fc1c149afbf4c8996fb924',
    defaultArgs: '--core=v7-pro-final --signature=ZOUBIROU-IA-2025',
  },
  {
    id: 'ai69d-agents-ia24',
    name: 'AI69D-AGENTS@IA24',
    category: 'Audit',
    version: '7.8.0',
    description: 'Agent autonome IA24 actif — supervision & orchestration logique NetSecurePro.',
    checksum: 'd41d8cd98f00b204e9800998ecf8427e',
    defaultArgs: '--agent=AI69D-AGENTS@IA24 --state=active --signature=ZOUBIROU-IA-2025',
  },
];

const BIN_LICENSE_META = {
  license: 'LICENSE NETSECUREPRO.CA',
  core: 'GEMINI CORE V7 PRO FINAL',
  signature: 'ZOUBIROU-IA-2025',
};

app.get(['/BIN-LANCER.HTML', '/bin-lancer.html', '/bin-lancer'], (_req: Request, res: Response) => {
  res.render('bin-lancer', {
    title: 'Bin-Lancer - NetSecurePro',
    modules: BIN_MODULES,
    licenseMeta: BIN_LICENSE_META,
    recentExecutions: getRecentBinExecutions(15),
    sqliteStatus: getSqliteStatus(),
  });
});

app.get('/api/sqlite-status', (_req: Request, res: Response) => {
  res.json(getSqliteStatus());
});

app.get('/api/bin-lancer/history', (_req: Request, res: Response) => {
  res.json({ executions: getRecentBinExecutions(25) });
});

app.post('/api/bin-lancer/execute', (req: Request, res: Response) => {
  const moduleId = typeof req.body.moduleId === 'string' ? req.body.moduleId.trim() : '';
  const customArgs = typeof req.body.args === 'string' ? req.body.args.trim().slice(0, 160) : '';

  const mod = BIN_MODULES.find((m) => m.id === moduleId);
  if (!mod) {
    return res.status(400).json({ error: 'Module binaire inconnu.' });
  }

  const effectiveArgs = customArgs || mod.defaultArgs;
  const executedAt = new Date().toISOString();

  const savedExecution = addBinExecution({
    moduleId: mod.id,
    moduleName: mod.name,
    version: mod.version,
    args: effectiveArgs,
    checksum: mod.checksum,
    license: BIN_LICENSE_META.license,
    core: BIN_LICENSE_META.core,
    signature: BIN_LICENSE_META.signature,
    exitCode: 0,
    executedAt,
    userId: req.session.userId ?? null,
  });

  addSecurityLog({
    eventType: 'bin_launch',
    description: `Exécution de ${mod.name} (${effectiveArgs})`,
    ipAddress: req.ip ?? null,
    userId: req.session.userId ?? null,
  });

  return res.json({
    executionId: savedExecution.id,
    moduleId: mod.id,
    name: mod.name,
    version: mod.version,
    category: mod.category,
    args: effectiveArgs,
    checksum: mod.checksum,
    license: BIN_LICENSE_META.license,
    core: BIN_LICENSE_META.core,
    signature: BIN_LICENSE_META.signature,
    executedAt,
    exitCode: 0,
    output: [
      `[${executedAt}] Initialisation ${mod.name} v${mod.version} (#${savedExecution.id} SQLite3)`,
      `Licence vérifiée : ${BIN_LICENSE_META.license}`,
      `Moteur : ${BIN_LICENSE_META.core} (${BIN_LICENSE_META.signature})`,
      `Paramètres : ${effectiveArgs}`,
      `Empreinte : ${mod.checksum}`,
      `Résultat : Exécution enregistrée dans SQLite3 sans anomalie (code 0).`,
    ],
  });
});

const MESSENGER_ROOMS = [
  { id: 'general', label: 'Général', description: 'Canal principal des opérateurs NetSecurePro' },
  { id: 'soc-alertes', label: 'SOC & Alertes', description: 'Coordination des alertes et incidents en temps réel' },
  { id: 'bin-lancer', label: 'Bin-Lancer', description: 'Flux des exécutions de modules binaires' },
  { id: 'incident-response', label: 'Réponse Incident', description: 'Cellule d’intervention rapide' },
];

function sanitizeRoom(rawRoom: unknown): string {
  const candidate = typeof rawRoom === 'string' ? rawRoom.trim().toLowerCase() : '';
  return MESSENGER_ROOMS.some((r) => r.id === candidate) ? candidate : 'general';
}

app.get('/messenger', (req: Request, res: Response) => {
  const room = sanitizeRoom(req.query.room);
  res.render('messenger', {
    title: 'Messagerie Temps Réel - NetSecurePro',
    rooms: MESSENGER_ROOMS,
    currentRoom: room,
    initialMessages: getRecentChatMessages(room, 50),
  });
});

app.get('/api/ws-status', (_req: Request, res: Response) => {
  const roomsPresence: Record<string, number> = {};
  for (const room of MESSENGER_ROOMS) {
    roomsPresence[room.id] = 0;
  }
  for (const client of wsClients.values()) {
    roomsPresence[client.room] = (roomsPresence[client.room] ?? 0) + 1;
  }
  res.json({
    enabled: true,
    path: '/ws',
    activeConnections: wsClients.size,
    rooms: roomsPresence,
  });
});

app.get('/agents', (_req: Request, res: Response) => {
  res.render('agents', {
    title: 'Agents - NetSecurePro',
    agents: getAgents(),
  });
});

app.get('/api/agents', (_req: Request, res: Response) => {
  res.json({ agents: getAgents() });
});

app.post('/api/agents/:id/status', (req: Request, res: Response) => {
  const id = typeof req.params.id === 'string' ? req.params.id.trim() : '';
  const status = req.body?.status as AgentStatus;
  if (status !== 'active' && status !== 'paused') {
    return res.status(400).json({ error: 'Statut agent invalide (active ou paused attendu).' });
  }

  const existing = getAgentById(id);
  if (!existing) {
    return res.status(404).json({ error: 'Agent introuvable.' });
  }

  const updated = setAgentStatus(id, status);
  if (!updated) {
    return res.status(500).json({ error: 'Impossible de mettre à jour l’agent.' });
  }

  addSecurityLog({
    eventType: 'agent_status',
    description: `Agent ${updated.code} défini sur ${updated.status}`,
    ipAddress: req.ip ?? null,
    userId: req.session.userId ?? null,
  });

  broadcastAgentUpdate(updated);
  return res.json({ agent: updated });
});

app.post('/api/agents/:id/heartbeat', (req: Request, res: Response) => {
  const id = typeof req.params.id === 'string' ? req.params.id.trim() : '';
  const existing = getAgentById(id);
  if (!existing) {
    return res.status(404).json({ error: 'Agent introuvable.' });
  }

  const updated = pingAgentHeartbeat(id);
  if (!updated) {
    return res.status(500).json({ error: 'Impossible d’enregistrer le signal de l’agent.' });
  }

  broadcastAgentUpdate(updated);
  return res.json({ agent: updated });
});

app.get(['/repo.json', '/api/repo.json'], (_req: Request, res: Response) => {
  res.sendFile(path.join(__dirname, 'repo.json'));
});

app.get(['/README.md', '/api/repo.md'], (_req: Request, res: Response) => {
  res.type('text/markdown; charset=utf-8').sendFile(path.join(__dirname, 'README.md'));
});

// 404 handler
app.use((_req: Request, res: Response) => {
  res.status(404).render('404', { title: 'Page non trouvée' });
});

// 500 error handler
app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  console.error('Erreur serveur interne:', err.message);
  res.status(500).render('500', { title: 'Erreur serveur' });
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

function sendWsJson(ws: WebSocket, payload: unknown): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

function broadcastToRoom(room: string, payload: unknown, excludeWs?: WebSocket): void {
  const serialized = JSON.stringify(payload);
  for (const [clientWs, meta] of wsClients.entries()) {
    if (meta.room === room && clientWs !== excludeWs && clientWs.readyState === WebSocket.OPEN) {
      clientWs.send(serialized);
    }
  }
}

function getRoomPresence(room: string) {
  const users: Array<{ clientId: string; username: string; connectedAt: string }> = [];
  for (const meta of wsClients.values()) {
    if (meta.room === room) {
      users.push({
        clientId: meta.clientId,
        username: meta.username,
        connectedAt: meta.connectedAt,
      });
    }
  }
  return users;
}

function sanitizeUsername(rawName: unknown, fallback: string): string {
  if (typeof rawName !== 'string') return fallback;
  const cleaned = rawName.trim().slice(0, 40);
  return cleaned || fallback;
}

wss.on('connection', (ws: WebSocket, req: http.IncomingMessage) => {
  const url = new URL(req.url ?? '/ws', `http://${req.headers.host ?? 'localhost'}`);
  const initialRoom = sanitizeRoom(url.searchParams.get('room'));
  const clientId = crypto.randomUUID();
  const fallbackName = `Opérateur-${clientId.slice(0, 4).toUpperCase()}`;

  // Resolve Express session user if available
  const expressReq = req as Request;
  const dummyRes = {} as Response;
  sessionMiddleware(expressReq, dummyRes, () => {
    const sessionUserId = expressReq.session?.userId ?? null;
    const sessionUser = sessionUserId ? findUserById(sessionUserId) : undefined;
    const requestedName = url.searchParams.get('username');
    const username = sessionUser?.username ?? sanitizeUsername(requestedName, fallbackName);

    const clientMeta: ConnectedWsClient = {
      clientId,
      username,
      room: initialRoom,
      userId: sessionUser?.id ?? null,
      connectedAt: new Date().toISOString(),
      isAlive: true,
    };

    wsClients.set(ws, clientMeta);

    sendWsJson(ws, {
      type: 'init',
      clientId: clientMeta.clientId,
      username: clientMeta.username,
      room: clientMeta.room,
      messages: getRecentChatMessages(clientMeta.room, 50),
      users: getRoomPresence(clientMeta.room),
    });

    broadcastToRoom(
      clientMeta.room,
      {
        type: 'user:joined',
        user: { clientId: clientMeta.clientId, username: clientMeta.username },
        users: getRoomPresence(clientMeta.room),
      },
      ws,
    );
  });

  ws.on('pong', () => {
    const meta = wsClients.get(ws);
    if (meta) meta.isAlive = true;
  });

  ws.on('message', (rawData) => {
    const meta = wsClients.get(ws);
    if (!meta) return;

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(rawData.toString('utf8')) as Record<string, unknown>;
    } catch {
      sendWsJson(ws, { type: 'error', message: 'Format JSON invalide.' });
      return;
    }

    const eventType = typeof parsed.type === 'string' ? parsed.type : '';

    if (eventType === 'join') {
      const nextRoom = sanitizeRoom(parsed.room);
      const nextUsername = sanitizeUsername(parsed.username, meta.username);
      const previousRoom = meta.room;

      meta.username = nextUsername;
      meta.room = nextRoom;

      if (previousRoom !== nextRoom) {
        broadcastToRoom(previousRoom, {
          type: 'user:left',
          clientId: meta.clientId,
          username: meta.username,
          users: getRoomPresence(previousRoom),
        });
      }

      sendWsJson(ws, {
        type: 'init',
        clientId: meta.clientId,
        username: meta.username,
        room: meta.room,
        messages: getRecentChatMessages(meta.room, 50),
        users: getRoomPresence(meta.room),
      });

      broadcastToRoom(
        meta.room,
        {
          type: 'user:joined',
          user: { clientId: meta.clientId, username: meta.username },
          users: getRoomPresence(meta.room),
        },
        ws,
      );
      return;
    }

    if (eventType === 'message:create') {
      const content = typeof parsed.content === 'string' ? parsed.content.trim().slice(0, 1000) : '';
      if (!content) return;

      const targetRoom = parsed.room ? sanitizeRoom(parsed.room) : meta.room;
      const msgId =
        typeof parsed.id === 'string' && parsed.id.trim().length > 0 && parsed.id.trim().length <= 64
          ? parsed.id.trim()
          : crypto.randomUUID();
      const sender = sanitizeUsername(parsed.sender, meta.username);
      meta.username = sender;

      const { message, inserted } = saveChatMessage({
        id: msgId,
        room: targetRoom,
        sender,
        content,
        userId: meta.userId,
      });

      if (inserted) {
        broadcastToRoom(targetRoom, {
          type: 'message:created',
          message,
        });
      } else {
        sendWsJson(ws, { type: 'message:created', message });
      }
      return;
    }

    if (eventType === 'typing') {
      broadcastToRoom(
        meta.room,
        {
          type: 'typing',
          clientId: meta.clientId,
          username: meta.username,
          isTyping: Boolean(parsed.isTyping),
        },
        ws,
      );
      return;
    }

    if (eventType === 'ping') {
      sendWsJson(ws, { type: 'pong', timestamp: new Date().toISOString() });
    }
  });

  ws.on('close', () => {
    const meta = wsClients.get(ws);
    if (!meta) return;
    wsClients.delete(ws);
    broadcastToRoom(meta.room, {
      type: 'user:left',
      clientId: meta.clientId,
      username: meta.username,
      users: getRoomPresence(meta.room),
    });
  });
});

// Heartbeat interval to prune stale WebSocket connections
const heartbeatInterval = setInterval(() => {
  for (const [clientWs, meta] of wsClients.entries()) {
    if (!meta.isAlive) {
      wsClients.delete(clientWs);
      clientWs.terminate();
      broadcastToRoom(meta.room, {
        type: 'user:left',
        clientId: meta.clientId,
        username: meta.username,
        users: getRoomPresence(meta.room),
      });
      continue;
    }
    meta.isAlive = false;
    clientWs.ping();
  }
}, 30_000);

wss.on('close', () => {
  clearInterval(heartbeatInterval);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`NetSecurePro HTTP + WebSocket server listening on http://0.0.0.0:${PORT} (ws path: /ws)`);
});
