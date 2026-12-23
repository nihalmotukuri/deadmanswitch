# DeadManSwitch

![DeadManSwitch auditing @torvalds](docs/demo.png)

A **local-first GitHub digital footprint exposure auditor** that identifies publicly exposed information, behavioral patterns, hardcoded secrets, and potential security risks in your GitHub profile.

Uses a locally hosted Ollama model to generate structured threat reports. Your audit analysis stays on your machine.

## Features

- **Paranoia Score (0–100):** Weighted exposure score across identity, contact, behavior, secrets, and stack signals.
- **Commit Email Detection:** Extracts author emails from public Git commit metadata.
- **Redacted Secret Scanning (v0.3):** Scans recent commit diffs for leaked API keys, tokens, and database URIs (redacted before display/export).
- **Timezone Inference:** Analyzes commit timestamps to estimate UTC offset and sleep windows.
- **README Analysis:** Detects exposed emails and social links (checks both `main` and `master`).
- **Repository File Sniffing:** Checks the top 3 recently updated repositories for suspicious config and key files.
- **Fix Simulation & Score Diffs (v0.4):** Toggle exposure signals to simulate fixes, and automatically track score changes across scans in `localStorage`.
- **Local Export:** Export audit reports as Markdown or JSON.
- **AI Threat Brief:** Generates executive summaries, correlation risks, and prioritized recommendations using local Ollama.

## Tech Stack

- **Backend:** FastAPI, Python, httpx, Pydantic
- **Frontend:** React, TypeScript, Tailwind CSS, Vite, Lucide
- **LLM:** Ollama (`qwen2.5:7b-instruct`)

## Quick Start

### 1. Start Ollama

```bash
ollama serve
ollama pull qwen2.5:7b-instruct
```

### 2. Run Backend & Frontend

From the project root:

```bash
# Optional: avoid GitHub's 60 req/hr rate limit
export GITHUB_TOKEN="your_token_here"

./run.sh
```

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/audit/{username}` | Returns exposure signals, secret hits, heatmap, timezone inference, and score. |
| POST | `/api/audit/{username}/brief` | Runs the audit and generates a local Ollama threat brief. |

## Privacy

- Analysis and AI processing happen locally.
- No external AI APIs are used.
- Secret matches are redacted immediately and never shown or exported in plaintext.
- GitHub is contacted only to retrieve publicly available profile and repository data.
- Reports are exported and stored locally.
