# DeadManSwitch

A 100% local, privacy-first **GitHub digital footprint exposure auditor**.

DeadManSwitch scans a public GitHub profile and recent commit metadata, computes a deterministic **Paranoia Score (0–100)**, and uses a local **Ollama** model (`qwen2.5:7b-instruct`) to generate a structured exposure brief, correlation risks, and a prioritized lockdown plan—with zero third-party LLM API calls.

## Features
- **Signal Extraction:** Checks public profile email, non-noreply Git commit author/committer emails, location, employer/company, cross-linked accounts, tech stack, and 24-hour UTC commit activity fingerprint.
- **Deterministic Paranoia Score:** Reproducible 0–100 weighted rubric (`LOW` / `MODERATE` / `HIGH EXPOSURE`).
- **Local AI Threat Brief:** Powered by Ollama (`qwen2.5:7b-instruct`) in strict JSON mode.
- **Interactive Dossier UI:** Dark minimalist React + Tailwind dashboard with a live remediation checklist that simulates your score dropping as you tick off fixes.

## Stack
- **Backend:** Python, FastAPI, httpx, Pydantic
- **Local AI:** Ollama (`qwen2.5:7b-instruct`)
- **Frontend:** React, TypeScript, Vite, Tailwind CSS, Lucide Icons

## Quick Start

### 1. Pull the local model
```bash
ollama pull qwen2.5:7b-instruct
```

### 2. Run the backend
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn backend.main:app --reload --port 8000
```
*(Optional: set `GITHUB_TOKEN` to avoid the 60 req/hr unauthenticated GitHub API rate limit, and `OLLAMA_MODEL` to swap models.)*

### 3. Run the frontend
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`, enter a GitHub username, and click **Run Audit**.

## Note
Built strictly for defensive self-auditing and privacy awareness on public GitHub metadata.
