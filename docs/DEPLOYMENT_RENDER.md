# Deploying AGENTGUARD on Render Free + Supabase Free PostgreSQL

This guide deploys AGENTGUARD as a **single Community-only Docker Web Service** on Render Free backed by **Supabase Free PostgreSQL** for durable persistence across restarts and sleep/wake cycles.

---

## 1. Prerequisites
1. A GitHub repository containing this adapted AGENTGUARD source code.
2. A free [Supabase](https://supabase.com) account & project (PostgreSQL database).
3. A free [Render](https://render.com) account connected to your GitHub account.

---

## 2. Set Up Supabase Free PostgreSQL
1. Create a new Supabase project in a region close to your Render region (e.g., `ap-south-1` Mumbai or `us-east-1`).
2. Open **Project Settings → Database → Connection string**.
3. **Important IPv4 Compatibility Note**: Render Free web services connect over IPv4. Supabase's **Direct connection** (`db.<ref>.supabase.co:5432`) is IPv6-only unless you pay for the IPv4 add-on. Use the **Session Pooler** or **Transaction Pooler** connection string (`aws-0-<region>.pooler.supabase.com:6543` or `:5432`), which is IPv4-compatible!
   - Example format:
     `postgresql://postgres.<project-ref>:<YOUR-DB-PASSWORD>@aws-0-<region>.pooler.supabase.com:6543/postgres?sslmode=require`
   - AGENTGUARD configures `pgx` with `QueryExecModeSimpleProtocol` specifically so Supabase's Transaction Pooler (`:6543`) works cleanly without prepared-statement errors.
4. Keep `sslmode=require` in `DATABASE_URL`; AGENTGUARD enforces TLS in production.

---

## 3. Generate Production Cryptographic Secrets
Run locally (never commit the outputs to Git):
```bash
# 1. APP_SESSION_SECRET (or let Render generate via render.yaml)
openssl rand -hex 32

# 2. AUDIT_SIGNING_KEY (32-byte Ed25519 private seed in hex)
openssl rand -hex 32
```

---

## 4. Deploy via Render Blueprint (`render.yaml`)
1. Push your repository to GitHub.
2. In the Render Dashboard, click **New + → Blueprint** and select your repository.
3. Render reads `render.yaml`:
   - Service type: `web`, runtime: `docker`, plan: `free`
   - Dockerfile: `./deploy/render/Dockerfile` (Community-only, NO `-tags enterprise`)
   - Health check path: `/healthz`
4. Provide the private environment variables prompted by Render (`sync: false`):
   - `DATABASE_URL`: Your Supabase Pooler URI (`?sslmode=require`)
   - `AUDIT_SIGNING_KEY`: Your generated 64-char hex Ed25519 seed
   - `DEMO_ACCESS_CODE`: Choose a demo passphrase for hackathon judges (e.g., `TECHNEX-R5-2026`)
   - `ALLOWED_ORIGINS`: Your Render service URL (e.g., `https://agentguard-r5.onrender.com`)
   - `GEMINI_API_KEY`: *(Optional)* Server-side Gemini key for `OPTIONAL_LLM_AGENT` mode
5. Click **Apply** to build the Docker image and start the service.

---

## 5. Verify Deployment
1. Check `https://<your-app>.onrender.com/healthz` -> `{"status":"ok","service":"agentguard"}`
2. Check `https://<your-app>.onrender.com/readyz` -> `{"ready":true,"storage":true,"dialect":"postgres","signerMode":"configured_env"}`
3. Open `https://<your-app>.onrender.com/` in a browser, select a Demo Role, enter your `DEMO_ACCESS_CODE`, and run Scenarios 1–8 in the **Security Playground**.

---

## 6. Free Tier Operational Notes
- **Cold Starts**: Render Free spins down after 15 minutes of inactivity. The React UI detects slow wake-ups (`502`/`503` or >1.6s response) and displays a wake-up indicator while automatically retrying.
- **Persistence**: Because state is stored in Supabase PostgreSQL (not Render's ephemeral disk and not Render's 30-day expiring free Postgres), audit history and approvals survive container restarts.
