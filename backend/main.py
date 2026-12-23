from collections import Counter
from datetime import datetime
import json
import os
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import httpx
from pydantic import BaseModel

from backend.signals import (
    extract_readme_signals,
    infer_timezone,
    scan_patch_for_secrets,
    sniff_repo_leaks,
)

app = FastAPI(title="DeadManSwitch API", version="0.3.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

GITHUB_API = "https://api.github.com"
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")  # Optional: avoids 60 req/hr rate limit
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:7b-instruct")


def gh_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return headers


class Signal(BaseModel):
    category: str
    label: str
    evidence: str
    points: int
    severity: str  # low | medium | high
    fix: str


class AuditResponse(BaseModel):
    username: str
    paranoia_score: int
    risk_tier: str
    profile_summary: dict[str, Any]
    active_hours_utc: dict[str, int]
    top_languages: list[str]
    timezone_inference: dict[str, Any]
    readme_signals: dict[str, list[str]]
    leaked_files: list[str]
    secret_hits: list[dict[str, str]]
    signals: list[Signal]


class ThreatBrief(BaseModel):
    executive_summary: str
    correlation_risks: list[str]
    lockdown_plan: list[str]


class BriefResponse(BaseModel):
    username: str
    model: str
    audit: AuditResponse
    brief: ThreatBrief


def compute_score(
    profile: dict[str, Any],
    repos: list[dict[str, Any]],
    commit_emails: list[str],
    commit_hours: list[int],
    timezone_inference: dict[str, Any],
    readme_signals: dict[str, list[str]],
    leaked_files: list[str],
    secret_hits: list[dict[str, str]],
) -> tuple[int, str, list[Signal]]:
    signals: list[Signal] = []

    if secret_hits:
        preview = ", ".join(
            f"{h['type']} in {h['repo']} ({h['redacted']})" for h in secret_hits[:4]
        )
        signals.append(
            Signal(
                category="secrets",
                label="Potential hardcoded secrets in recent commits",
                evidence=preview,
                points=35,
                severity="high",
                fix="Revoke and rotate these keys immediately, move them to environment variables, and scrub the affected commits from Git history.",
            )
        )

    if profile.get("email"):
        signals.append(
            Signal(
                category="contact",
                label="Public profile email exposed",
                evidence=profile["email"],
                points=20,
                severity="high",
                fix="Remove your public email from GitHub profile settings or replace it with a dedicated alias.",
            )
        )

    leaked_emails = sorted(
        {
            e
            for e in commit_emails
            if e and "users.noreply.github.com" not in e.lower()
        }
    )
    if leaked_emails:
        signals.append(
            Signal(
                category="contact",
                label="Personal email leaked in Git commit history",
                evidence=", ".join(leaked_emails[:5]),
                points=25,
                severity="high",
                fix="Enable 'Keep my email addresses private' in GitHub Settings → Emails and set your local git config to your noreply address.",
            )
        )

    if leaked_files:
        signals.append(
            Signal(
                category="secrets",
                label="Suspicious config or key files committed",
                evidence=", ".join(leaked_files[:5]),
                points=15,
                severity="high",
                fix="Rotate any exposed credentials immediately, add secret/config patterns to .gitignore, and scrub them from Git history.",
            )
        )

    readme_emails = [
        e
        for e in readme_signals.get("emails", [])
        if "users.noreply.github.com" not in e.lower()
        and e.lower() != (profile.get("email") or "").lower()
    ]
    if readme_emails:
        signals.append(
            Signal(
                category="contact",
                label="Email exposed inside profile README",
                evidence=", ".join(readme_emails[:5]),
                points=8,
                severity="medium",
                fix="Replace raw email addresses in your profile README with a contact form, alias, or remove them.",
            )
        )

    if profile.get("location"):
        signals.append(
            Signal(
                category="identity",
                label="Location disclosed",
                evidence=profile["location"],
                points=15,
                severity="medium",
                fix="Generalize to a country/region or leave the location field blank.",
            )
        )

    if profile.get("company"):
        signals.append(
            Signal(
                category="identity",
                label="Affiliation or employer exposed",
                evidence=profile["company"],
                points=10,
                severity="medium",
                fix="Avoid listing current employers or schools publicly if you want to reduce targeted impersonation risk.",
            )
        )

    links = [x for x in [profile.get("blog"), profile.get("twitter_username")] if x]
    links.extend(readme_signals.get("socials", []))
    unique_links = sorted(set(links))
    if unique_links:
        signals.append(
            Signal(
                category="footprint",
                label="Cross-linked external accounts",
                evidence=" | ".join(unique_links[:6]),
                points=10,
                severity="low",
                fix="Audit linked domains/handles for additional personal details (phone, resume PDFs, WHOIS data).",
            )
        )

    if len(commit_hours) >= 5:
        peak_hour, peak_count = Counter(commit_hours).most_common(1)[0]
        tz_note = timezone_inference.get("estimated_offset", "Unknown")
        quiet = timezone_inference.get("quiet_window_utc")
        evidence = f"Peak at {peak_hour:02d}:00 UTC ({peak_count} commits). Estimated offset: {tz_note}"
        if quiet:
            evidence += f" (quiet window {quiet})"
        signals.append(
            Signal(
                category="behavior",
                label="Predictable coding schedule (timezone fingerprint)",
                evidence=evidence,
                points=10,
                severity="medium",
                fix="Be aware that commit timestamps leak sleep/work schedules and approximate timezone even with location hidden.",
            )
        )

    langs = [r["language"] for r in repos if r.get("language")]
    if langs:
        top_langs = [lang for lang, _ in Counter(langs).most_common(4)]
        signals.append(
            Signal(
                category="stack",
                label="Public tech stack fingerprint",
                evidence=", ".join(top_langs),
                points=10,
                severity="low",
                fix="Normal for developers, but avoid committing `.env.example` files with real internal URLs or cloud project IDs.",
            )
        )

    score = min(100, sum(s.points for s in signals))
    if score >= 70:
        tier = "HIGH EXPOSURE"
    elif score >= 40:
        tier = "MODERATE EXPOSURE"
    else:
        tier = "LOW EXPOSURE"

    return score, tier, signals


@app.get("/api/audit/{username}", response_model=AuditResponse)
async def audit_github_user(username: str) -> AuditResponse:
    headers = gh_headers()
    async with httpx.AsyncClient(timeout=15.0, headers=headers) as client:
        prof_res = await client.get(f"{GITHUB_API}/users/{username}")
        if prof_res.status_code == 404:
            raise HTTPException(status_code=404, detail="GitHub user not found")
        if prof_res.status_code == 403:
            raise HTTPException(
                status_code=429,
                detail="GitHub API rate limit hit. Set GITHUB_TOKEN.",
            )
        prof_res.raise_for_status()
        profile = prof_res.json()

        repos_res = await client.get(
            f"{GITHUB_API}/users/{username}/repos",
            params={"sort": "updated", "per_page": 10},
        )
        repos_res.raise_for_status()
        repos = [r for r in repos_res.json() if not r.get("fork")]

        commit_emails: list[str] = []
        commit_hours: list[int] = []
        leaked_files: list[str] = []
        secret_hits: list[dict[str, str]] = []
        seen_hits: set[tuple[str, str, str]] = set()

        for repo in repos[:3]:
            repo_name = repo["name"]
            commits_res = await client.get(
                f"{GITHUB_API}/repos/{username}/{repo_name}/commits",
                params={"author": username, "per_page": 15},
            )
            if commits_res.status_code == 200:
                commits = commits_res.json()
                for c in commits:
                    commit_obj = c.get("commit", {})
                    author = commit_obj.get("author", {})
                    committer = commit_obj.get("committer", {})
                    if author.get("email"):
                        commit_emails.append(author["email"])
                    if committer.get("email"):
                        commit_emails.append(committer["email"])
                    if author.get("date"):
                        dt = datetime.fromisoformat(
                            author["date"].replace("Z", "+00:00")
                        )
                        commit_hours.append(dt.hour)

                # Scan diffs of the 3 most recent commits per repo for accidental secrets
                for c in commits[:3]:
                    sha = c.get("sha")
                    if not sha:
                        continue
                    detail_res = await client.get(
                        f"{GITHUB_API}/repos/{username}/{repo_name}/commits/{sha}"
                    )
                    if detail_res.status_code != 200:
                        continue
                    for f in detail_res.json().get("files", []):
                        patch = f.get("patch")
                        if not patch:
                            continue
                        for hit in scan_patch_for_secrets(patch, repo_name):
                            key = (hit["repo"], hit["type"], hit["redacted"])
                            if key not in seen_hits:
                                seen_hits.add(key)
                                secret_hits.append(hit)

            leaked_files.extend(
                await sniff_repo_leaks(client, username, repo_name, headers)
            )

        readme_signals = {"emails": [], "socials": []}
        for branch in ("main", "master"):
            readme_res = await client.get(
                f"https://raw.githubusercontent.com/{username}/{username}/{branch}/README.md"
            )
            if readme_res.status_code == 200:
                readme_signals = extract_readme_signals(readme_res.text)
                break

    hour_counts = Counter(commit_hours)
    utc_histogram = [hour_counts.get(h, 0) for h in range(24)]
    active_hours_utc = {f"{h:02d}": utc_histogram[h] for h in range(24)}
    timezone_inference = infer_timezone(utc_histogram)

    score, tier, signals = compute_score(
        profile,
        repos,
        commit_emails,
        commit_hours,
        timezone_inference,
        readme_signals,
        leaked_files,
        secret_hits,
    )

    top_languages = [
        lang
        for lang, _ in Counter(
            r["language"] for r in repos if r.get("language")
        ).most_common(5)
    ]

    return AuditResponse(
        username=username,
        paranoia_score=score,
        risk_tier=tier,
        profile_summary={
            "name": profile.get("name"),
            "bio": profile.get("bio"),
            "public_repos": profile.get("public_repos"),
            "followers": profile.get("followers"),
            "created_at": profile.get("created_at"),
        },
        active_hours_utc=active_hours_utc,
        top_languages=top_languages,
        timezone_inference=timezone_inference,
        readme_signals=readme_signals,
        leaked_files=leaked_files,
        secret_hits=secret_hits,
        signals=signals,
    )


SYSTEM_PROMPT = """You are DeadManSwitch, a blunt, deadpan digital footprint exposure auditor.
Given structured public GitHub exposure data, analyze what a stranger can deduce and how combining signals increases risk.
Do NOT write phishing emails, attack scripts, or offensive payloads. Keep it strictly defensive and analytical.
Respond ONLY with valid JSON matching this exact schema:
{
  "executive_summary": "3 crisp sentences summarizing the account's public exposure.",
  "correlation_risks": ["2-3 specific ways combining two or more signals amplifies risk"],
  "lockdown_plan": ["3 prioritized fixes ordered by impact-to-effort ratio"]
}"""


@app.post("/api/audit/{username}/brief", response_model=BriefResponse)
async def generate_threat_brief(username: str) -> BriefResponse:
    audit = await audit_github_user(username)

    payload_summary = {
        "username": audit.username,
        "paranoia_score": audit.paranoia_score,
        "risk_tier": audit.risk_tier,
        "profile_summary": audit.profile_summary,
        "top_languages": audit.top_languages,
        "timezone_inference": audit.timezone_inference,
        "readme_signals": audit.readme_signals,
        "leaked_files": audit.leaked_files,
        "secret_hits": audit.secret_hits,
        "signals": [s.model_dump() for s in audit.signals],
    }

    ollama_body = {
        "model": OLLAMA_MODEL,
        "stream": False,
        "format": "json",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": f"Audit data:\n{json.dumps(payload_summary, indent=2)}",
            },
        ],
    }

    async with httpx.AsyncClient(timeout=120.0) as client:
        try:
            res = await client.post(OLLAMA_URL, json=ollama_body)
            res.raise_for_status()
        except httpx.ConnectError:
            raise HTTPException(
                status_code=503,
                detail="Cannot reach Ollama at localhost:11434. Start it with `ollama serve`.",
            )

    raw_content = res.json().get("message", {}).get("content", "{}")
    try:
        parsed = json.loads(raw_content)
        brief = ThreatBrief(**parsed)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Model returned invalid JSON: {exc}",
        )

    return BriefResponse(
        username=username,
        model=OLLAMA_MODEL,
        audit=audit,
        brief=brief,
    )
