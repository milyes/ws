{
  "name": "netsecurepro",
  "version": "1.0.0",
  "description": "Solutions avancées en cybersécurité pour protéger votre infrastructure numérique contre les menaces modernes.",
  "licenseMeta": {
    "license": "LICENSE NETSECUREPRO.CA",
    "core": "GEMINI CORE V7 PRO FINAL",
    "signature": "ZOUBIROU-IA-2025"
  },
  "runtime": {
    "platform": "Node.js 22",
    "language": "TypeScript",
    "framework": "Express + EJS",
    "port": 3000,
    "host": "0.0.0.0"
  },
  "database": {
    "engine": "SQLite3",
    "driver": "node:sqlite",
    "path": "instance/netsecurepro.db",
    "tables": [
      "users",
      "security_alerts",
      "security_logs",
      "bin_executions",
      "messages"
    ]
  },
  "websocket": {
    "library": "ws",
    "path": "/ws",
    "rooms": [
      "general",
      "soc-alertes",
      "bin-lancer",
      "incident-response"
    ],
    "events": {
      "clientToServer": ["join", "message:create", "typing", "ping"],
      "serverToClient": ["init", "message:created", "user:joined", "user:left", "typing", "pong", "error"]
    }
  },
  "routes": [
    { "method": "GET", "path": "/", "description": "Accueil NetSecurePro" },
    { "method": "GET", "path": "/services", "description": "Services de cybersécurité" },
    { "method": "GET", "path": "/about", "description": "À propos de NetSecurePro" },
    { "method": "GET", "path": "/contact", "description": "Contact et FAQ" },
    { "method": "GET", "path": "/login", "description": "Formulaire de connexion" },
    { "method": "POST", "path": "/login", "description": "Authentification utilisateur" },
    { "method": "GET", "path": "/register", "description": "Formulaire d'inscription" },
    { "method": "POST", "path": "/register", "description": "Création de compte" },
    { "method": "GET", "path": "/logout", "description": "Déconnexion" },
    { "method": "GET", "path": "/dashboard", "description": "Tableau de bord utilisateur" },
    { "method": "GET", "path": "/BIN-LANCER.HTML", "description": "Lanceur de binaires et éditeur/export HTML" },
    { "method": "GET", "path": "/messenger", "description": "Messagerie temps réel WebSocket" },
    { "method": "GET", "path": "/api/security-status", "description": "Statut de sécurité JSON" },
    { "method": "GET", "path": "/api/sqlite-status", "description": "Statut SQLite3 JSON" },
    { "method": "GET", "path": "/api/bin-lancer/history", "description": "Historique des exécutions Bin-Lancer" },
    { "method": "POST", "path": "/api/bin-lancer/execute", "description": "Exécuter un module binaire" },
    { "method": "GET", "path": "/api/ws-status", "description": "Statut du serveur WebSocket" },
    { "method": "GET", "path": "/repo.json", "description": "Manifeste JSON du dépôt" },
    { "method": "GET", "path": "/README.md", "description": "Documentation Markdown du dépôt" }
  ],
  "binModules": [
    { "id": "nsp-netscan", "category": "Réseau", "version": "7.4.2" },
    { "id": "nsp-fwcheck", "category": "Réseau", "version": "7.1.0" },
    { "id": "nsp-audit", "category": "Audit", "version": "7.5.1" },
    { "id": "nsp-logwatch", "category": "Audit", "version": "7.2.8" },
    { "id": "nsp-crypt", "category": "Cryptographie", "version": "7.0.4" },
    { "id": "nsp-tlsprobe", "category": "Cryptographie", "version": "7.3.0" },
    { "id": "nsp-sysguard", "category": "Système", "version": "7.6.0" },
    { "id": "nsp-gemini-core", "category": "Audit", "version": "7.7.0" }
  ],
  "files": [
    ".env.example",
    "BIN-LANCER.HTML",
    "README.md",
    "index.html",
    "metadata.json",
    "package.json",
    "repo.json",
    "server.ts",
    "tsconfig.json",
    "src/db.ts",
    "src/security.ts",
    "src/store.ts",
    "static/css/custom.css",
    "static/js/main.js",
    "views/404.ejs",
    "views/500.ejs",
    "views/about.ejs",
    "views/bin-lancer.ejs",
    "views/contact.ejs",
    "views/dashboard.ejs",
    "views/index.ejs",
    "views/messenger.ejs",
    "views/services.ejs",
    "views/auth/login.ejs",
    "views/auth/register.ejs",
    "views/partials/end.ejs",
    "views/partials/footer.ejs",
    "views/partials/header.ejs"
  ]
}
