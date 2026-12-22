# Guide de déploiement (Render + Vercel)

## 1. Déploiement du Backend sur Render (Docker)

Le dépôt inclut un [Dockerfile](../Dockerfile) basé sur `python:3.12-slim` (utilisateur non-root) et un fichier [render.yaml](../render.yaml).

1. Créer un compte / projet sur **Render** et connecter le dépôt GitHub `tls-audit` (branche `main`).
2. Choisir **Blueprint** (détecte `render.yaml`) ou **Web Service -> Docker**.
3. Vérifier les variables d'environnement sur Render :
   - `TLS_AUDIT_MODE=production` *(impératif : ne jamais mettre `dev` en production)*
   - `ALLOWED_ORIGINS=https://tls-audit.vercel.app` *(ajouter toute autre origine autorisée, séparée par des virgules)*
4. Vérifier le healthcheck `/health` après démarrage :
   ```json
   {"status": "ok", "mode": "production", "modele_ia_charge": true}
   ```

> **Note sur les offres gratuites Render :** l'instance s'endort après inactivité. Le premier appel depuis le frontend peut mettre ~30 secondes à répondre ; le frontend effectue automatiquement un réessai en cas d'erreur `502`/`503`.

---

## 2. Déploiement du Frontend sur Vercel

Le frontend Next.js utilise la route proxy serveur `app/api/audit/route.ts` afin de ne jamais exposer l'URL du backend au navigateur.

1. Connecter le dépôt frontend à **Vercel**.
2. Dans **Project Settings -> Environment Variables**, configurer :
   - `AUDIT_API_URL=https://<votre-service>.onrender.com` *(sans slash final)*
   - Ne **jamais** préfixer par `NEXT_PUBLIC_`.
3. Déclencher un redéploiement (`Redeploy`) après ajout de la variable.

---

## 3. Lancement local complet (développement)

### Terminal 1 — Serveurs TLS de test locaux (8441–8445)
```bash
venv\Scripts\activate
python serveur_test.py
```

### Terminal 2 — API FastAPI (mode dev)
```bash
venv\Scripts\activate
set TLS_AUDIT_MODE=dev
set TLS_AUDIT_CA_FILE=data/ca_test.pem
set ALLOWED_ORIGINS=http://localhost:3000
uvicorn api.main:app --host 127.0.0.1 --port 8000
```

### Terminal 3 — Frontend Next.js
```bash
# Dans frontend/tls-audit-dashboard-build, créer .env.local avec :
# AUDIT_API_URL=http://127.0.0.1:8000
pnpm dev
```
Ouvrir `http://localhost:3000`.
