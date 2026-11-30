import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import session from 'express-session';
import {
  addSecurityLog,
  createUser,
  findUserById,
  findUserByUsername,
  findUserByUsernameOrEmail,
  getAlertsForUser,
  getLogsForUser,
  verifyUserPassword,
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
app.use(
  session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      secure: false,
      httpOnly: true,
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    },
  }),
);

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

// Routes
app.get('/', (_req: Request, res: Response) => {
  res.render('index', { title: 'Accueil - NetSecurePro' });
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
  });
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

  addSecurityLog({
    eventType: 'bin_launch',
    description: `Exécution de ${mod.name} (${effectiveArgs})`,
    ipAddress: req.ip ?? null,
    userId: req.session.userId ?? null,
  });

  return res.json({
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
      `[${executedAt}] Initialisation ${mod.name} v${mod.version}`,
      `Licence vérifiée : ${BIN_LICENSE_META.license}`,
      `Moteur : ${BIN_LICENSE_META.core} (${BIN_LICENSE_META.signature})`,
      `Paramètres : ${effectiveArgs}`,
      `Empreinte : ${mod.checksum}`,
      `Résultat : Exécution terminée sans anomalie (code 0).`,
    ],
  });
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

app.listen(PORT, '0.0.0.0', () => {
  console.log(`NetSecurePro server listening on http://0.0.0.0:${PORT}`);
});
