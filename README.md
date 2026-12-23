# DeadManSwitch ☠️

A **local-first GitHub digital footprint exposure auditor** that identifies publicly exposed information, behavioral patterns, and potential security risks in your GitHub profile.

Uses a locally hosted Ollama model to generate structured threat reports. Your audit analysis stays on your machine.

## Features

- **Paranoia Score (0–100):** Weighted exposure score across identity, contact, behavior, and stack signals.
- **Commit Email Detection:** Extracts author emails from public Git commit metadata.
- **Timezone Inference:** Analyzes commit timestamps to estimate UTC offset and sleep windows.
- **README Analysis:** Detects exposed emails and social links.
- **Repository File Sniffing:** Checks the top 3 recently updated repositories for suspicious config and key files.
- **Fix Simulation:** Toggle exposure signals to see how remediation affects your score.
- **Local Export:** Export audit reports as Markdown or JSON.
- **AI Threat Brief:** Generates executive summaries, correlation risks, and prioritized recommendations using local Ollama.

## Tech Stack

- **Backend:** FastAPI, Python, httpx, Pydantic
- **Frontend:** React, TypeScript, Tailwind CSS, Vite, Lucide
- **LLM:** Ollama (`qwen2.5:7b-instruct`)

## Setup

### 1. Ollama

```bash
ollama serve
ollama pull qwen2.5:7b-instruct
```

### 2. Backend

From the project root:

```bash
python3 -m venv .venv
source .venv/bin/activate

pip install -r backend/requirements.txt

# Optional: GitHub API authentication
export GITHUB_TOKEN="your_token_here"

uvicorn backend.main:app --reload --port 8000
```

### 3. Frontend

In a separate terminal:

```bash
cd frontend
npm install
npm run dev
```

Open the local Vite URL, enter a GitHub username, and run an audit.

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/audit/{username}` | Returns exposure signals, heatmap, timezone inference, and score. |
| POST | `/api/audit/{username}/brief` | Runs the audit and generates a local Ollama threat brief. |

## Privacy

- Analysis and AI processing happen locally.
- No external AI APIs are used.
- GitHub is contacted to retrieve publicly available profile and repository data.
- Reports are exported and stored locally.
