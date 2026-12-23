import re

SUSPICIOUS_FILES = {
    ".env", ".env.local", ".env.production", "credentials.json",
    "serviceaccountkey.json", "id_rsa", "firebase.json", "secrets.json"
}

def infer_timezone(utc_hours: list[int]) -> dict:
    """Estimate probable sleep window & UTC offset from a 24-element UTC histogram."""
    if not utc_hours or sum(utc_hours) < 5:
        return {"confidence": "low", "quiet_window_utc": None, "estimated_offset": "Insufficient commits"}

    best_start, best_sum = 0, float("inf")
    for start in range(24):
        window_sum = sum(utc_hours[(start + i) % 24] for i in range(5))
        if window_sum < best_sum:
            best_sum = window_sum
            best_start = start

    best_end = (best_start + 5) % 24
    mid_utc = (best_start + 2.5) % 24
    offset_hours = round((3.5 - mid_utc) * 2) / 2
    if offset_hours > 14:
        offset_hours -= 24
    elif offset_hours < -12:
        offset_hours += 24

    sign = "+" if offset_hours >= 0 else ""
    return {
        "confidence": "medium" if sum(utc_hours) >= 15 else "low",
        "quiet_window_utc": f"{best_start:02d}:00–{best_end:02d}:00 UTC",
        "estimated_offset": f"UTC{sign}{offset_hours:g}",
    }

def extract_readme_signals(readme_text: str) -> dict:
    """Pull obvious PII / cross-link signals from a profile README."""
    if not readme_text:
        return {"emails": [], "socials": []}
    emails = sorted(set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", readme_text)))
    socials = sorted(set(re.findall(
        r"https?://(?:www\.)?(?:linkedin\.com/in/|x\.com/|twitter\.com/|t\.me/|instagram\.com/)[^\s)\"'>]+",
        readme_text,
    )))
    return {"emails": emails[:5], "socials": socials[:8]}

async def sniff_repo_leaks(client, owner: str, repo_name: str, headers: dict) -> list[str]:
    """Check top-level repo files for common leaked config/secret filenames."""
    url = f"https://api.github.com/repos/{owner}/{repo_name}/contents"
    r = await client.get(url, headers=headers)
    if r.status_code != 200:
        return []
    hits = []
    for item in r.json():
        name = item.get("name", "")
        lower = name.lower()
        if lower in SUSPICIOUS_FILES or lower.endswith((".pem", ".key", ".p12")):
            hits.append(f"{repo_name}/{name}")
    return hits
