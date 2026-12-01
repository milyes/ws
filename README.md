# NetSecurePro

Solutions avancées en cybersécurité pour protéger votre infrastructure numérique contre les menaces modernes.

- **Licence** : `LICENSE NETSECUREPRO.CA`
- **Noyau** : `GEMINI CORE V7 PRO FINAL`
- **Signature logique IA** : `IA_LOGIC_SIGNATURE: ZOUBIROU-IA-2025`
- **Runtime** : Node.js 22 + TypeScript + Express + EJS
- **Base de données** : SQLite3 (`node:sqlite` -> `instance/netsecurepro.db`)
- **Temps réel** : Serveur WebSocket (`ws`) sur `/ws` (port `3000`)

---

## Architecture du dépôt

```text
.
├── BIN-LANCER.HTML          # Page autonome du lanceur de binaires (avec éditeur & export HTML)
├── README.md                # Documentation Markdown du dépôt
├── repo.json                # Manifeste JSON structuré du dépôt
├── metadata.json            # Métadonnées de l'application
├── package.json             # Dépendances et scripts npm
├── tsconfig.json            # Configuration TypeScript
├── .env.example             # Variables d'environnement
├── server.ts                # Serveur Express + WebSocketServer (ws)
├── src/
│   ├── db.ts                # Initialisation et schéma SQLite3 (WAL + clés étrangères)
│   ├── store.ts             # Couche d'accès SQLite3 (utilisateurs, alertes, journaux, binaires, messages)
│   └── security.ts          # Utilitaires cryptographiques et validation
├── static/
│   ├── css/custom.css       # Styles personnalisés
│   └── js/main.js           # Scripts client globaux
└── views/
    ├── partials/
    │   ├── header.ejs       # En-tête HTML, barre de navigation et messages flash
    │   ├── footer.ejs       # Pied de page et scripts communs
    │   └── end.ejs          # Fermeture du document HTML
    ├── auth/
    │   ├── login.ejs        # Connexion utilisateur
    │   └── register.ejs     # Inscription utilisateur
    ├── index.ejs            # Page d'accueil et statut de sécurité
    ├── services.ejs         # Catalogue des services de cybersécurité
    ├── about.ejs            # Présentation et équipe
    ├── contact.ejs          # Formulaire de contact et FAQ
    ├── dashboard.ejs        # Tableau de bord sécurisé (profil, alertes, journaux)
    ├── bin-lancer.ejs       # Lanceur de modules binaires, console SQLite3, éditeur & export HTML
    ├── messenger.ejs        # Messagerie temps réel WebSocket multi-canaux
    ├── agents.ejs           # Supervision des agents actifs (AI69D-AGENTS@IA24)
    ├── 404.ejs              # Page d'erreur 404
    └── 500.ejs              # Page d'erreur 500
```

---

## Routes HTTP

| Méthode | Chemin | Description |
| --- | --- | --- |
| `GET` | `/` | Page d'accueil NetSecurePro |
| `GET` | `/services` | Services de cybersécurité |
| `GET` | `/about` | À propos de NetSecurePro |
| `GET` | `/contact` | Contact et questions fréquentes |
| `GET` / `POST` | `/login` | Authentification par session |
| `GET` / `POST` | `/register` | Création de compte utilisateur (hachage `bcryptjs`) |
| `GET` | `/logout` | Fermeture de session |
| `GET` | `/dashboard` | Tableau de bord utilisateur protégé |
| `GET` | `/BIN-LANCER.HTML` (`/bin-lancer.html`, `/bin-lancer`) | Lanceur de modules binaires + Éditeur & Export HTML |
| `GET` | `/messenger` | Interface de messagerie temps réel WebSocket |
| `GET` | `/agents` | Supervision des agents NetSecurePro (`AI69D-AGENTS@IA24`) |
| `GET` | `/api/security-status` | Statut global de sécurité (JSON) |
| `GET` | `/api/sqlite-status` | État du moteur SQLite3 et compteurs de tables (JSON) |
| `GET` | `/api/bin-lancer/history` | Historique des exécutions Bin-Lancer (JSON) |
| `POST` | `/api/bin-lancer/execute` | Exécution et journalisation SQLite3 d'un module binaire |
| `GET` | `/api/ws-status` | Connexions WebSocket actives par canal (JSON) |
| `GET` | `/api/agents` | Liste des agents enregistrés (JSON) |
| `POST` | `/api/agents/:id/status` | Changement d'état d'un agent (`active` / `paused`) |
| `POST` | `/api/agents/:id/heartbeat` | Enregistrement d'un signal de vie pour un agent |
| `GET` | `/repo.json` (`/api/repo.json`) | Manifeste JSON du dépôt |
| `GET` | `/README.md` (`/api/repo.md`) | Documentation Markdown du dépôt |

---

## Serveur WebSocket (`/ws`)

Implémenté avec la bibliothèque `ws` sur le même serveur HTTP (`port 3000`, chemin `/ws`) :

- **Canaux** : `general`, `soc-alertes`, `bin-lancer`, `incident-response`
- **Événements entrants** : `join`, `message:create`, `typing`, `ping`
- **Événements sortants** : `init`, `message:created`, `user:joined`, `user:left`, `typing`, `pong`, `error`
- **Persistance** : Messages stockés de manière idempotente dans la table SQLite3 `messages`
- **Maintien de connexion** : Heartbeat `ping`/`pong` toutes les `30s`

---

## Base de données SQLite3 (`instance/netsecurepro.db`)

Tables gérées automatiquement au démarrage dans `src/db.ts` :

1. `users` — Comptes utilisateurs et rôles
2. `security_alerts` — Alertes de sécurité par utilisateur
3. `security_logs` — Journal d'audit (`login`, `logout`, `failed_login`, `register`, `bin_launch`)
4. `bin_executions` — Historique complet des exécutions Bin-Lancer
5. `messages` — Historique des messages WebSocket par canal
6. `agents` — Agents NetSecurePro enregistrés (dont `AI69D-AGENTS@IA24` actif)

---

## Commandes

```bash
npm install
npm run dev      # Démarre le serveur HTTP + WebSocket sur 0.0.0.0:3000
npm run build    # Vérification TypeScript (tsc --noEmit)
npm run lint     # Lint TypeScript (tsc --noEmit)
npm start        # Démarre le serveur en production
```
