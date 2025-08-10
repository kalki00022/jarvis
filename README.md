# Aegis Hunter: AI-Powered Bug Hunting & Vulnerability Scanning Platform

Aegis Hunter is an AI-driven, modular vulnerability scanning and bug hunting platform designed for authorized security assessments. It orchestrates crawling, active scans, multi-tool integrations, AI reasoning, and reporting with a modern web dashboard.

Important: Use only on assets you are explicitly authorized to test.

## Features
- End-to-end scanning pipeline: discovery, crawling, fingerprinting, scanning, AI reasoning, and reporting
- Modular scanner adapters (Nuclei, OWASP ZAP, Nmap; easily extensible)
- GPT-5-ready reasoning engine via OpenAI API for triage, deduplication, severity scoring, and remediation advice
- Automated report generation (Markdown/HTML)
- Web dashboard for scan control, progress, findings, timelines
- Job orchestration via Celery and Redis; Postgres for persistence
- Safety: allowlist enforcement, consent declaration, rate limiting, robots.txt awareness (configurable)

## Architecture
- `backend` (FastAPI API + Celery workers)
- `web` (React + Vite Dashboard)
- `postgres`, `redis` services via Docker Compose

## Quick Start
1. Copy `.env.example` to `.env` and set variables
2. Ensure Docker and Docker Compose are installed
3. Start services:
   ```bash
   docker compose up --build
   ```
4. Access dashboard at `http://localhost:5173` and API at `http://localhost:8000`

## Environment
- Configure the following in `.env`:
  - `OPENAI_API_KEY`: OpenAI key
  - `OPENAI_MODEL`: Defaults to `gpt-4o` or your GPT-5-capable model name
  - `DATABASE_URL`: e.g., `postgresql+psycopg2://postgres:postgres@postgres:5432/aegis`
  - `REDIS_URL`: e.g., `redis://redis:6379/0`
  - `ALLOWED_TARGET_DOMAINS`: comma-separated allowlist
  - `ROBOTS_RESPECT=true` to respect robots.txt
  - `ENABLED_SCANNERS=nuclei,zap,nmap`

## Legal & Ethical Use
- Only scan systems where you have explicit written permission
- Comply with program policies, scope, and safe harbor terms
- Respect rate limits and avoid service disruption
- You are responsible for lawful use; the authors disclaim liability for misuse

## Extending Scanners
Implement the `ScannerAdapter` interface under `backend/app/scanners/` and register it in `ScannerRegistry`.

## Reporting
- Reports generated under `backend/reports/`
- Includes summary, timeline, deduped findings, severity, evidence, and remediation guidance

## Development
- API dev server: `uvicorn app.main:app --reload --host 0.0.0.0 --port 8000`
- Web dev server: `npm run dev` in `web`

## Roadmap
- Deeper API fuzzing
- Authenticated scanning flows
- CI/CD integrations
- PDF export with templates