import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Circle,
  Clock,
  Download,
  FileJson,
  FileWarning,
  Link2,
  Loader2,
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
  signals: Signal[]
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

  const simulatedScore = useMemo(() => {
    if (!data) return 0
    const reduced = data.audit.signals.reduce(
      (sum, s) => (checkedFixes[s.label] ? sum + s.points : sum),
      0
    )
    return Math.max(0, data.audit.paranoia_score - reduced)
  }, [data, checkedFixes])

  const maxHourCount = useMemo(() => {
    if (!data) return 1
    return Math.max(1, ...Object.values(data.audit.active_hours_utc))
  }, [data])

  const severityColor = (sev: Signal['severity']) => {
    if (sev === 'high') return 'text-red-400 border-red-500/30 bg-red-500/10'
    if (sev === 'medium') return 'text-amber-400 border-amber-500/30 bg-amber-500/10'
    return 'text-sky-400 border-sky-500/30 bg-sky-500/10'
  }

  const scoreTone =
    simulatedScore >= 70
      ? 'text-red-400'
      : simulatedScore >= 40
        ? 'text-amber-400'
        : 'text-emerald-400'

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 px-6 py-10">
      <div className="max-w-5xl mx-auto space-y-8">
        {/* Header */}
        <header className="flex flex-col gap-4 border-b border-zinc-800 pb-6">
          <div className="flex items-center justify-between flex-wrap gap-3">
            <div className="flex items-center gap-3">
              <Terminal className="w-6 h-6 text-red-500" />
              <h1 className="text-xl font-bold tracking-widest uppercase">
                DeadManSwitch
              </h1>
              <span className="text-xs px-2 py-0.5 rounded border border-zinc-700 text-zinc-400">
                LOCAL OLLAMA
              </span>
            </div>
            <div className="flex items-center gap-2">
              {data && !loading && (
                <>
                  <button
                    type="button"
                    onClick={exportMarkdown}
                    className="px-3 py-1.5 rounded border border-zinc-700 text-xs text-zinc-300 hover:bg-zinc-800 flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Export .md
                  </button>
                  <button
                    type="button"
                    onClick={exportJson}
                    className="px-3 py-1.5 rounded border border-zinc-700 text-xs text-zinc-300 hover:bg-zinc-800 flex items-center gap-1.5 cursor-pointer"
                  >
                    <FileJson className="w-3.5 h-3.5" />
                    Export .json
                  </button>
                </>
              )}
              <p className="text-xs text-zinc-500 hidden sm:block">
                GitHub digital footprint exposure auditor
              </p>
            </div>
          </div>

          <form onSubmit={runAudit} className="flex gap-2">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={handle}
                onChange={(e) => setHandle(e.target.value)}
                placeholder="Enter GitHub username (e.g. nihalmotukuri)"
                className="w-full bg-zinc-900 border border-zinc-800 rounded-md pl-9 pr-4 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-zinc-500"
              />
            </div>
            <button
              type="submit"
              disabled={loading || !handle.trim()}
              className="px-5 py-2.5 rounded-md bg-zinc-100 text-zinc-950 text-sm font-semibold hover:bg-zinc-300 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2 cursor-pointer"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Auditing...
                </>
              ) : (
                'Run Audit'
              )}
            </button>
          </form>

          {error && (
            <div className="text-sm text-red-400 border border-red-500/30 bg-red-500/10 rounded-md px-4 py-2.5">
              {error}
            </div>
          )}
        </header>

        {/* Loading state */}
        {loading && (
          <div className="border border-zinc-800 bg-zinc-900/40 rounded-lg p-10 text-center space-y-2">
            <Loader2 className="w-6 h-6 animate-spin mx-auto text-zinc-400" />
            <p className="text-sm text-zinc-300">
              Scanning public repos, commit metadata, and generating local threat brief...
            </p>
            <p className="text-xs text-zinc-500">
              Ollama inference typically takes 15–25s on qwen2.5:7b-instruct.
            </p>
          </div>
        )}

        {/* Results */}
        {data && !loading && (
          <div className="space-y-6">
            {/* Top row: Score + Summary */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="border border-zinc-800 bg-zinc-900/50 rounded-lg p-5 flex flex-col justify-between">
                <div className="flex items-center justify-between">
                  <span className="text-xs uppercase tracking-wider text-zinc-500">
                    Paranoia Score
                  </span>
                  {simulatedScore >= 40 ? (
                    <ShieldAlert className={`w-5 h-5 ${scoreTone}`} />
                  ) : (
                    <ShieldCheck className="w-5 h-5 text-emerald-400" />
                  )}
                </div>
                <div className="my-4">
                  <span className={`text-5xl font-bold ${scoreTone}`}>
                    {simulatedScore}
                  </span>
                  <span className="text-zinc-600 text-lg"> / 100</span>
                  {simulatedScore !== data.audit.paranoia_score && (
                    <p className="text-xs text-emerald-400 mt-1">
                      Simulated (was {data.audit.paranoia_score})
                    </p>
                  )}
                </div>
                <div className="text-xs uppercase tracking-wider text-zinc-400 border-t border-zinc-800 pt-3 flex justify-between">
                  <span>{data.audit.risk_tier}</span>
                  <span>{data.model}</span>
                </div>
              </div>

              <div className="md:col-span-2 border border-zinc-800 bg-zinc-900/50 rounded-lg p-5 space-y-4">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <div>
                    <h2 className="text-lg font-semibold text-zinc-100">
                      @{data.audit.username}
                    </h2>
                    <p className="text-xs text-zinc-400">
                      {data.audit.profile_summary.bio || 'No public bio'}
                    </p>
                  </div>
                  <div className="flex gap-2 flex-wrap">
                    {data.audit.top_languages.map((lang) => (
                      <span
                        key={lang}
                        className="text-xs px-2 py-0.5 rounded bg-zinc-800 text-zinc-300"
                      >
                        {lang}
                      </span>
                    ))}
                  </div>
                </div>
                <p className="text-sm text-zinc-300 leading-relaxed border-l-2 border-red-500/60 pl-3">
                  {data.brief.executive_summary}
                </p>
              </div>
            </div>

            {/* New v0.2 OSINT strip */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="border border-zinc-800 bg-zinc-900/50 rounded-lg p-4 space-y-1.5">
                <div className="flex items-center gap-1.5 text-xs uppercase tracking-wider text-zinc-500">
                  <Clock className="w-3.5 h-3.5 text-amber-400" />
                  Inferred Timezone
                </div>
                <p className="text-lg font-semibold text-zinc-100">
                  {data.audit.timezone_inference.estimated_offset}
                </p>
                <p className="text-xs text-zinc-400">
                  {data.audit.timezone_inference.quiet_window_utc
                    ? `Quiet window: ${data.audit.timezone_inference.quiet_window_utc}`
                    : 'Not enough commits to infer sleep window'}
                </p>
                <p className="text-[11px] uppercase tracking-wider text-zinc-500">
                  Confidence: {data.audit.timezone_inference.confidence}
                </p>
              </div>

              <div className="border border-zinc-800 bg-zinc-900/50 rounded-lg p-4 space-y-1.5">
                <div className="flex items-center gap-1.5 text-xs uppercase tracking-wider text-zinc-500">
                  <Link2 className="w-3.5 h-3.5 text-sky-400" />
                  Profile README Leaks
                </div>
                <p className="text-xs text-zinc-300">
                  <span className="text-zinc-500">Emails: </span>
                  {data.audit.readme_signals.emails.length
                    ? data.audit.readme_signals.emails.join(', ')
                    : 'None detected'}
                </p>
                <p className="text-xs text-zinc-300 break-all">
                  <span className="text-zinc-500">Socials: </span>
                  {data.audit.readme_signals.socials.length
                    ? data.audit.readme_signals.socials.join(', ')
                    : 'None detected'}
                </p>
              </div>

              <div className="border border-zinc-800 bg-zinc-900/50 rounded-lg p-4 space-y-1.5">
                <div className="flex items-center gap-1.5 text-xs uppercase tracking-wider text-zinc-500">
                  <FileWarning
                    className={`w-3.5 h-3.5 ${
                      data.audit.leaked_files.length ? 'text-red-400' : 'text-emerald-400'
                    }`}
                  />
                  Suspicious Repo Files
                </div>
                {data.audit.leaked_files.length ? (
                  <ul className="text-xs text-red-400 space-y-1 font-mono">
                    {data.audit.leaked_files.map((file) => (
                      <li key={file}>{file}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-emerald-400">
                    Clean — no flagged config or key files in top 3 recent repos.
                  </p>
                )}
              </div>
            </div>

            {/* 24h UTC Activity Heatmap */}
            <div className="border border-zinc-800 bg-zinc-900/50 rounded-lg p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs uppercase tracking-wider text-zinc-400">
                  Commit Activity Fingerprint (UTC Hours)
                </h3>
                <span className="text-xs text-zinc-500">
                  {data.audit.profile_summary.public_repos} public repos
                </span>
              </div>
              <div
                className="grid gap-1 items-end h-20 pt-2 overflow-x-auto"
                style={{ gridTemplateColumns: 'repeat(24, minmax(0, 1fr))' }}
              >
                {Object.entries(data.audit.active_hours_utc).map(([hour, count]) => {
                  const pct = Math.round((count / maxHourCount) * 100)
                  return (
                    <div key={hour} className="flex flex-col items-center gap-1 h-full justify-end">
                      <div
                        title={`${hour}:00 UTC — ${count} commits`}
                        style={{ height: count > 0 ? `${Math.max(18, pct)}%` : '6%' }}
                        className={`w-full rounded-sm ${
                          count > 0 ? 'bg-red-500/80' : 'bg-zinc-800'
                        }`}
                      />
                      <span className="text-[9px] text-zinc-600">{hour}</span>
                    </div>
                  )
                })}
              </div>
            </div>

            {/* Main split: Signals + AI Brief */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {/* Signals / Remediation Checklist */}
              <div className="lg:col-span-2 border border-zinc-800 bg-zinc-900/50 rounded-lg p-5 space-y-4">
                <h3 className="text-xs uppercase tracking-wider text-zinc-400">
                  Exposed Signals — Click to simulate fix
                </h3>
                <div className="space-y-3">
                  {data.audit.signals.map((s) => {
                    const done = !!checkedFixes[s.label]
                    return (
                      <button
                        key={s.label}
                        type="button"
                        onClick={() => toggleFix(s.label)}
                        className={`w-full text-left border rounded-md p-4 transition cursor-pointer ${
                          done
                            ? 'border-zinc-800 bg-zinc-950/60 opacity-60'
                            : 'border-zinc-800 bg-zinc-900 hover:border-zinc-700'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="flex items-start gap-2.5">
                            {done ? (
                              <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
                            ) : (
                              <Circle className="w-4 h-4 text-zinc-600 mt-0.5 shrink-0" />
                            )}
                            <div>
                              <p
                                className={`text-sm font-medium ${
                                  done ? 'line-through text-zinc-500' : 'text-zinc-100'
                                }`}
                              >
                                {s.label}
                              </p>
                              <p className="text-xs text-zinc-400 mt-1 break-all">
                                {s.evidence}
                              </p>
                              <p className="text-xs text-zinc-500 mt-2">
                                Fix: {s.fix}
                              </p>
                            </div>
                          </div>
                          <span
                            className={`text-[11px] px-2 py-0.5 rounded border uppercase shrink-0 ${severityColor(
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
              <div className="space-y-4">
                <div className="border border-zinc-800 bg-zinc-900/50 rounded-lg p-5 space-y-3">
                  <h3 className="text-xs uppercase tracking-wider text-zinc-400 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                    Correlation Risks
                  </h3>
                  <ul className="space-y-2.5 text-xs text-zinc-300 leading-relaxed">
                    {data.brief.correlation_risks.map((risk, i) => (
                      <li key={i} className="border-l border-zinc-700 pl-2.5">
                        {risk}
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="border border-zinc-800 bg-zinc-900/50 rounded-lg p-5 space-y-3">
                  <h3 className="text-xs uppercase tracking-wider text-zinc-400">
                    Prioritized Lockdown Plan
                  </h3>
                  <ol className="space-y-2.5 text-xs text-zinc-300 leading-relaxed list-decimal list-inside">
                    {data.brief.lockdown_plan.map((step, i) => (
                      <li key={i}>{step}</li>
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
