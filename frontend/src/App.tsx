import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  Check,
  Clock,
  Download,
  FileJson,
  FileWarning,
  KeyRound,
  Link2,
  Loader2,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react'

type Signal = {
  category: string
  label: string
  evidence: string
  points: number
  severity: 'low' | 'medium' | 'high'
  fix: string
}

type SecretHit = {
  repo: string
  type: string
  redacted: string
}

type AuditResponse = {
  username: string
  paranoia_score: number
  risk_tier: string
  profile_summary: {
    name: string | null
    bio: string | null
    public_repos: number
    followers: number
    created_at: string
  }
  active_hours_utc: Record<string, number>
  top_languages: string[]
  timezone_inference: {
    confidence: string
    quiet_window_utc: string | null
    estimated_offset: string
  }
  readme_signals: {
    emails: string[]
    socials: string[]
  }
  leaked_files: string[]
  secret_hits: SecretHit[]
  signals: Signal[]
}

type HistoryEntry = {
  score: number
  tier: string
  signalCount: number
  scannedAt: string
}

const HISTORY_KEY = 'deadmanswitch_history_v1'

function readHistory(): Record<string, HistoryEntry> {
  try {
    return JSON.parse(localStorage.getItem(HISTORY_KEY) || '{}')
  } catch {
    return {}
  }
}

type BriefResponse = {
  username: string
  model: string
  audit: AuditResponse
  brief: {
    executive_summary: string
    correlation_risks: string[]
    lockdown_plan: string[]
  }
}

const API_BASE = 'http://127.0.0.1:8000'

export default function App() {
  const [handle, setHandle] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [data, setData] = useState<BriefResponse | null>(null)
  const [checkedFixes, setCheckedFixes] = useState<Record<string, boolean>>({})
  const [hoveredHour, setHoveredHour] = useState<{ hour: string; count: number } | null>(null)
  const [previousScan, setPreviousScan] = useState<HistoryEntry | null>(null)

  async function runAudit(e: React.FormEvent) {
    e.preventDefault()
    const clean = handle.trim().replace(/^@/, '')
    if (!clean) return

    setLoading(true)
    setError(null)
    setCheckedFixes({})

    try {
      const res = await fetch(`${API_BASE}/api/audit/${encodeURIComponent(clean)}/brief`, {
        method: 'POST',
      })
      if (!res.ok) {
        const body = await res.json().catch(() => ({}))
        throw new Error(body.detail || `Request failed (${res.status})`)
      }
      const json: BriefResponse = await res.json()
      const key = json.audit.username.toLowerCase()
      const history = readHistory()
      setPreviousScan(history[key] || null)
      history[key] = {
        score: json.audit.paranoia_score,
        tier: json.audit.risk_tier,
        signalCount: json.audit.signals.length,
        scannedAt: new Date().toISOString(),
      }
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history))
      setData(json)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Something went wrong')
    } finally {
      setLoading(false)
    }
  }

  function toggleFix(label: string) {
    setCheckedFixes((prev) => ({ ...prev, [label]: !prev[label] }))
  }

  function downloadFile(content: string, filename: string, mime: string) {
    const blob = new Blob([content], { type: mime })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
  }

  function exportJson() {
    if (!data) return
    downloadFile(
      JSON.stringify(data, null, 2),
      `deadmanswitch-${data.audit.username}.json`,
      'application/json'
    )
  }

  function exportMarkdown() {
    if (!data) return
    const { audit, brief } = data
    const lines = [
      `# DeadManSwitch Exposure Dossier: @${audit.username}`,
      '',
      `- **Paranoia Score:** ${audit.paranoia_score} / 100 (${audit.risk_tier})`,
      `- **Model:** ${data.model}`,
      `- **Estimated Timezone:** ${audit.timezone_inference.estimated_offset} (${audit.timezone_inference.confidence} confidence)`,
      audit.timezone_inference.quiet_window_utc
        ? `- **Quiet Window (UTC):** ${audit.timezone_inference.quiet_window_utc}`
        : null,
      `- **Top Languages:** ${audit.top_languages.join(', ') || 'None'}`,
      '',
      '## Executive Summary',
      brief.executive_summary,
      '',
      '## Exposed Signals',
      ...audit.signals.map(
        (s) =>
          `- **[+${s.points} · ${s.severity.toUpperCase()}] ${s.label}** — ${s.evidence}\n  - *Fix:* ${s.fix}`
      ),
      '',
      '## Hardcoded Secret Matches (Redacted)',
      audit.secret_hits?.length
        ? audit.secret_hits.map((h) => `- **${h.type}** in \`${h.repo}\` — \`${h.redacted}\``).join('\n')
        : '- None detected in latest 3 commits per top repo.',
      '',
      '## Suspicious Files Detected',
      audit.leaked_files.length
        ? audit.leaked_files.map((f) => `- \`${f}\``).join('\n')
        : '- None detected in top 3 recent repos.',
      '',
      '## Profile README Signals',
      `- **Emails:** ${audit.readme_signals.emails.join(', ') || 'None'}`,
      `- **Socials:** ${audit.readme_signals.socials.join(', ') || 'None'}`,
      '',
      '## Correlation Risks',
      ...brief.correlation_risks.map((r) => `- ${r}`),
      '',
      '## Prioritized Lockdown Plan',
      ...brief.lockdown_plan.map((p, i) => `${i + 1}. ${p}`),
      '',
    ].filter((line) => line !== null)

    downloadFile(
      lines.join('\n'),
      `deadmanswitch-${audit.username}.md`,
      'text/markdown'
    )
  }

  const sortedSignals = useMemo(() => {
    if (!data) return []
    const rank = { high: 0, medium: 1, low: 2 }
    return [...data.audit.signals].sort(
      (a, b) => rank[a.severity] - rank[b.severity] || b.points - a.points
    )
  }, [data])

  const reducedPoints = useMemo(() => {
    if (!data) return 0
    return data.audit.signals.reduce(
      (sum, s) => (checkedFixes[s.label] ? sum + s.points : sum),
      0
    )
  }, [data, checkedFixes])

  const simulatedScore = data ? Math.max(0, data.audit.paranoia_score - reducedPoints) : 0
  const simulatedTier =
    simulatedScore >= 70
      ? 'HIGH EXPOSURE'
      : simulatedScore >= 40
        ? 'MODERATE EXPOSURE'
        : 'LOW EXPOSURE'

  const maxHourCount = useMemo(() => {
    if (!data) return 1
    return Math.max(1, ...Object.values(data.audit.active_hours_utc))
  }, [data])

  const totalSampledCommits = useMemo(() => {
    if (!data) return 0
    return Object.values(data.audit.active_hours_utc).reduce((a, b) => a + b, 0)
  }, [data])

  const severityRail = (sev: Signal['severity']) => {
    if (sev === 'high') return 'border-l-red-500'
    if (sev === 'medium') return 'border-l-amber-400'
    return 'border-l-sky-400'
  }

  const severityBadge = (sev: Signal['severity']) => {
    if (sev === 'high') return 'text-red-400 bg-red-950/60 border-red-800/70'
    if (sev === 'medium') return 'text-amber-300 bg-amber-950/50 border-amber-800/60'
    return 'text-sky-300 bg-sky-950/50 border-sky-800/60'
  }

  const scoreTone =
    simulatedScore >= 70
      ? 'text-red-400'
      : simulatedScore >= 40
        ? 'text-amber-400'
        : 'text-emerald-400'

  const scoreBarBg =
    simulatedScore >= 70
      ? 'bg-red-500'
      : simulatedScore >= 40
        ? 'bg-amber-400'
        : 'bg-emerald-400'

  const memberSince = data?.audit.profile_summary.created_at
    ? new Date(data.audit.profile_summary.created_at).getUTCFullYear()
    : null

  const secretHits = data?.audit.secret_hits ?? []

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100 px-5 py-8 selection:bg-red-500/30 selection:text-red-200">
      <div className="max-w-5xl mx-auto space-y-6">
        {/* Top bar */}
        <header className="space-y-4 border-b border-zinc-800 pb-5">
          <div className="flex items-center justify-between flex-wrap gap-3">
            <div className="flex items-center gap-2.5">
              <Terminal className="w-5 h-5 text-red-500" />
              <h1 className="text-base font-bold tracking-[0.18em] uppercase font-mono">
                DeadManSwitch
              </h1>
              <span className="text-[10px] font-mono px-1.5 py-0.5 border border-zinc-800 bg-zinc-900 text-zinc-400 uppercase tracking-wider">
                Local Ollama
              </span>
            </div>

            <div className="flex items-center gap-2">
              {data && !loading && (
                <>
                  <button
                    type="button"
                    onClick={exportMarkdown}
                    className="px-2.5 py-1.5 border border-zinc-800 bg-zinc-950 text-[11px] font-mono text-zinc-300 hover:border-zinc-500 hover:text-zinc-100 flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    EXPORT .MD
                  </button>
                  <button
                    type="button"
                    onClick={exportJson}
                    className="px-2.5 py-1.5 border border-zinc-800 bg-zinc-950 text-[11px] font-mono text-zinc-300 hover:border-zinc-500 hover:text-zinc-100 flex items-center gap-1.5 cursor-pointer"
                  >
                    <FileJson className="w-3.5 h-3.5" />
                    EXPORT .JSON
                  </button>
                </>
              )}
              {!data && (
                <span className="text-[11px] font-mono text-zinc-600 uppercase tracking-wider">
                  Passive GitHub Exposure Auditor
                </span>
              )}
            </div>
          </div>

          <form onSubmit={runAudit} className="flex gap-2">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-zinc-600 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={handle}
                onChange={(e) => setHandle(e.target.value)}
                placeholder="github username (e.g. nihalmotukuri)"
                spellCheck={false}
                autoComplete="off"
                className="w-full bg-zinc-950 border border-zinc-800 pl-9 pr-4 py-2.5 text-sm font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-zinc-400"
              />
            </div>
            <button
              type="submit"
              disabled={loading || !handle.trim()}
              className="px-5 py-2.5 bg-zinc-100 text-zinc-950 text-xs font-mono font-bold uppercase tracking-wider hover:bg-white disabled:opacity-40 disabled:cursor-not-allowed flex items-center gap-2 cursor-pointer"
            >
              {loading ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  Scanning
                </>
              ) : (
                'Run Audit'
              )}
            </button>
          </form>

          {error && (
            <div className="text-xs font-mono text-red-300 border border-red-900 bg-red-950/40 px-3.5 py-2.5">
              ERR: {error}
            </div>
          )}
        </header>

        {/* Empty state */}
        {!data && !loading && (
          <div className="border border-zinc-900 bg-zinc-950/60 px-6 py-12 text-center space-y-2">
            <p className="text-xs font-mono uppercase tracking-[0.2em] text-zinc-500">
              Awaiting Target Handle
            </p>
            <p className="text-xs text-zinc-600 max-w-md mx-auto">
              Pulls public GitHub profile fields, commit author metadata, README links,
              recent commit diffs, and top-level repo files. All analysis runs locally through Ollama.
            </p>
          </div>
        )}

        {/* Loading state */}
        {loading && (
          <div className="border border-zinc-800 bg-zinc-950 px-6 py-12 text-center space-y-2">
            <Loader2 className="w-5 h-5 animate-spin mx-auto text-zinc-400" />
            <p className="text-xs font-mono uppercase tracking-wider text-zinc-300">
              Collecting public metadata & generating local brief
            </p>
            <p className="text-[11px] font-mono text-zinc-600">
              Typical Ollama inference: 15–25s on qwen2.5:7b-instruct
            </p>
          </div>
        )}

        {/* Results */}
        {data && !loading && (
          <div className="space-y-4">
            {/* Row 1: Score + Dossier Brief */}
            <div className="grid grid-cols-1 md:grid-cols-12 border border-zinc-800 bg-zinc-950">
              {/* Score column */}
              <div className="md:col-span-4 p-5 border-b md:border-b-0 md:border-r border-zinc-800 flex flex-col justify-between gap-4">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono uppercase tracking-[0.18em] text-zinc-500">
                    Paranoia Score
                  </span>
                  {simulatedScore >= 40 ? (
                    <ShieldAlert className={`w-4 h-4 ${scoreTone}`} />
                  ) : (
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  )}
                </div>

                <div>
                  <div className="flex items-baseline gap-2">
                    <span className={`text-5xl font-bold font-mono tabular-nums ${scoreTone}`}>
                      {simulatedScore}
                    </span>
                    <span className="text-sm font-mono text-zinc-600">/ 100</span>
                    {reducedPoints > 0 && (
                      <span className="ml-auto text-xs font-mono text-emerald-400">
                        -{reducedPoints} pts (sim)
                      </span>
                    )}
                    {reducedPoints === 0 && previousScan && previousScan.score !== data.audit.paranoia_score && (
                      <span
                        className={`ml-auto text-xs font-mono ${
                          data.audit.paranoia_score < previousScan.score
                            ? 'text-emerald-400'
                            : 'text-red-400'
                        }`}
                      >
                        {data.audit.paranoia_score < previousScan.score ? '' : '+'}
                        {data.audit.paranoia_score - previousScan.score} vs prev
                      </span>
                    )}
                  </div>
                  <div className="h-1 w-full bg-zinc-900 mt-3 overflow-hidden">
                    <div
                      className={`h-full ${scoreBarBg}`}
                      style={{ width: `${simulatedScore}%` }}
                    />
                  </div>
                </div>

                <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-zinc-400 pt-2 border-t border-zinc-900">
                  <span>{simulatedTier}</span>
                  <span className="text-zinc-600">{data.model}</span>
                </div>
              </div>

              {/* Target overview column */}
              <div className="md:col-span-8 p-5 space-y-4 flex flex-col justify-between">
                <div className="flex items-start justify-between flex-wrap gap-3">
                  <div>
                    <div className="flex items-center gap-2.5 flex-wrap">
                      <h2 className="text-lg font-mono font-bold text-zinc-100">
                        @{data.audit.username}
                      </h2>
                      {data.audit.profile_summary.name && (
                        <span className="text-xs text-zinc-500">
                          ({data.audit.profile_summary.name})
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-zinc-400 mt-1">
                      {data.audit.profile_summary.bio || 'No public bio set.'}
                    </p>
                  </div>

                  <div className="flex gap-3 text-[11px] font-mono text-zinc-500">
                    <span>{data.audit.profile_summary.public_repos} repos</span>
                    <span>{data.audit.profile_summary.followers} followers</span>
                    {memberSince && <span>since {memberSince}</span>}
                  </div>
                </div>

                <p className="text-sm text-zinc-300 leading-relaxed border-l-2 border-red-500 pl-3.5">
                  {data.brief.executive_summary}
                </p>

                <div className="flex items-center gap-1.5 flex-wrap">
                  {data.audit.top_languages.map((lang) => (
                    <span
                      key={lang}
                      className="text-[11px] font-mono px-2 py-0.5 border border-zinc-800 bg-zinc-900 text-zinc-300"
                    >
                      {lang}
                    </span>
                  ))}
                </div>
              </div>
            </div>

            {/* Row 2: v0.2 + v0.3 OSINT Strip */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 border border-zinc-800 bg-zinc-950 divide-y lg:divide-y-0 lg:divide-x divide-zinc-800">
              <div className="p-4 space-y-1.5">
                <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.16em] text-zinc-500">
                  <Clock className="w-3.5 h-3.5 text-amber-400" />
                  Inferred Timezone
                </div>
                <p className="text-lg font-mono font-bold text-zinc-100">
                  {data.audit.timezone_inference.estimated_offset}
                </p>
                <p className="text-xs font-mono text-zinc-400">
                  {data.audit.timezone_inference.quiet_window_utc
                    ? `Quiet: ${data.audit.timezone_inference.quiet_window_utc}`
                    : 'Insufficient commits'}
                </p>
                <p className="text-[10px] font-mono uppercase tracking-wider text-zinc-600">
                  Confidence: {data.audit.timezone_inference.confidence}
                </p>
              </div>

              <div className="p-4 space-y-1.5">
                <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.16em] text-zinc-500">
                  <Link2 className="w-3.5 h-3.5 text-sky-400" />
                  Profile README Leaks
                </div>
                <div className="space-y-1 text-xs font-mono">
                  <p className="text-zinc-300 break-all">
                    <span className="text-zinc-600">EMAILS: </span>
                    {data.audit.readme_signals.emails.length
                      ? data.audit.readme_signals.emails.join(', ')
                      : 'None'}
                  </p>
                  <p className="text-zinc-300 break-all">
                    <span className="text-zinc-600">SOCIALS: </span>
                    {data.audit.readme_signals.socials.length
                      ? data.audit.readme_signals.socials.join(', ')
                      : 'None'}
                  </p>
                </div>
              </div>

              <div className="p-4 space-y-1.5">
                <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.16em] text-zinc-500">
                  <FileWarning
                    className={`w-3.5 h-3.5 ${
                      data.audit.leaked_files.length ? 'text-red-400' : 'text-emerald-400'
                    }`}
                  />
                  Flagged Repo Files
                </div>
                {data.audit.leaked_files.length ? (
                  <ul className="text-xs font-mono text-red-400 space-y-1">
                    {data.audit.leaked_files.map((file) => (
                      <li key={file}>{file}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs font-mono text-emerald-400">
                    Clean — 0 flagged files in top 3 repos
                  </p>
                )}
              </div>

              <div className="p-4 space-y-1.5">
                <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.16em] text-zinc-500">
                  <KeyRound
                    className={`w-3.5 h-3.5 ${
                      secretHits.length ? 'text-red-400' : 'text-emerald-400'
                    }`}
                  />
                  Commit Secret Scan
                </div>
                {secretHits.length ? (
                  <ul className="text-xs font-mono text-red-400 space-y-1">
                    {secretHits.map((hit, idx) => (
                      <li key={`${hit.repo}-${hit.redacted}-${idx}`} className="break-all">
                        {hit.type} ({hit.repo}): {hit.redacted}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs font-mono text-emerald-400">
                    Clean — 0 secret patterns in recent diffs
                  </p>
                )}
              </div>
            </div>

            {/* Row 3: 24h UTC Activity Heatmap */}
            <div className="border border-zinc-800 bg-zinc-950 p-5 space-y-3">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <h3 className="text-[10px] font-mono uppercase tracking-[0.18em] text-zinc-400">
                  Commit Activity Fingerprint (UTC)
                </h3>
                <span className="text-[11px] font-mono text-zinc-500">
                  {hoveredHour
                    ? `${hoveredHour.hour}:00 UTC — ${hoveredHour.count} commit${hoveredHour.count === 1 ? '' : 's'}`
                    : `${totalSampledCommits} recent commits sampled`}
                </span>
              </div>

              <div
                className="grid gap-1 items-end h-24 pt-4"
                style={{ gridTemplateColumns: 'repeat(24, minmax(0, 1fr))' }}
                onMouseLeave={() => setHoveredHour(null)}
              >
                {Array.from({ length: 24 }, (_, i) => String(i).padStart(2, '0')).map((hour) => { const count = data.audit.active_hours_utc[hour] ?? 0;
                  const pct = Math.round((count / maxHourCount) * 100)
                  const showLabel = ['00', '06', '12', '18', '23'].includes(hour)
                  return (
                    <div
                      key={hour}
                      onMouseEnter={() => setHoveredHour({ hour, count })}
                      className="flex flex-col items-center gap-1.5 h-full justify-end cursor-crosshair"
                    >
                      <span className="text-[9px] font-mono text-zinc-500 h-3 leading-none">
                        {count > 0 ? count : ''}
                      </span>
                      <div
                        style={{ height: count > 0 ? `${Math.max(14, pct)}%` : '3px' }}
                        className={`w-full ${
                          count > 0
                            ? 'bg-red-500/85 hover:bg-red-400'
                            : 'bg-zinc-900 hover:bg-zinc-700'
                        }`}
                      />
                      <span
                        className={`text-[9px] font-mono leading-none ${
                          showLabel ? 'text-zinc-500' : 'text-transparent select-none'
                        }`}
                      >
                        {hour}
                      </span>
                    </div>
                  )
                })}
              </div>
            </div>

            {/* Row 4: Signals Checklist + AI Brief */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              {/* Signals */}
              <div className="lg:col-span-8 border border-zinc-800 bg-zinc-950">
                <div className="px-5 py-3 border-b border-zinc-800 flex items-center justify-between">
                  <h3 className="text-[10px] font-mono uppercase tracking-[0.18em] text-zinc-400">
                    Exposed Signals · Click row to simulate fix
                  </h3>
                  {reducedPoints > 0 && (
                    <button
                      type="button"
                      onClick={() => setCheckedFixes({})}
                      className="text-[10px] font-mono uppercase tracking-wider text-zinc-400 hover:text-zinc-100 flex items-center gap-1 cursor-pointer"
                    >
                      <RotateCcw className="w-3 h-3" />
                      Reset
                    </button>
                  )}
                </div>

                <div className="divide-y divide-zinc-900">
                  {sortedSignals.map((s) => {
                    const done = !!checkedFixes[s.label]
                    return (
                      <button
                        key={s.label}
                        type="button"
                        onClick={() => toggleFix(s.label)}
                        className={`w-full text-left px-5 py-4 border-l-2 cursor-pointer ${severityRail(
                          s.severity
                        )} ${
                          done
                            ? 'bg-zinc-950 opacity-50'
                            : 'bg-zinc-950 hover:bg-zinc-900/70'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-4">
                          <div className="flex items-start gap-3">
                            <span
                              className={`mt-0.5 w-4 h-4 border flex items-center justify-center shrink-0 ${
                                done
                                  ? 'border-emerald-500 bg-emerald-500/20 text-emerald-400'
                                  : 'border-zinc-700 bg-zinc-900'
                              }`}
                            >
                              {done && <Check className="w-3 h-3" />}
                            </span>
                            <div className="space-y-1">
                              <p
                                className={`text-sm font-medium ${
                                  done ? 'line-through text-zinc-500' : 'text-zinc-100'
                                }`}
                              >
                                {s.label}
                              </p>
                              <p className="text-xs font-mono text-zinc-400 break-all">
                                {s.evidence}
                              </p>
                              <p className="text-xs text-zinc-500 pt-1">
                                Fix: {s.fix}
                              </p>
                            </div>
                          </div>

                          <span
                            className={`text-[10px] font-mono px-2 py-0.5 border uppercase shrink-0 ${severityBadge(
                              s.severity
                            )}`}
                          >
                            +{s.points} · {s.severity}
                          </span>
                        </div>
                      </button>
                    )
                  })}
                </div>
              </div>

              {/* Correlation Risks + Lockdown Plan */}
              <div className="lg:col-span-4 space-y-4">
                <div className="border border-zinc-800 bg-zinc-950 p-5 space-y-3">
                  <h3 className="text-[10px] font-mono uppercase tracking-[0.18em] text-zinc-400 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                    Correlation Risks
                  </h3>
                  <ul className="space-y-3 text-xs text-zinc-300 leading-relaxed">
                    {data.brief.correlation_risks.map((risk, i) => (
                      <li key={i} className="border-l border-zinc-800 pl-3">
                        {risk}
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="border border-zinc-800 bg-zinc-950 p-5 space-y-3">
                  <h3 className="text-[10px] font-mono uppercase tracking-[0.18em] text-zinc-400">
                    Prioritized Lockdown Plan
                  </h3>
                  <ol className="space-y-3 text-xs text-zinc-300 leading-relaxed">
                    {data.brief.lockdown_plan.map((step, i) => (
                      <li key={i} className="flex gap-2.5">
                        <span className="font-mono text-zinc-600 shrink-0">
                          0{i + 1}
                        </span>
                        <span>{step}</span>
                      </li>
                    ))}
                  </ol>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
