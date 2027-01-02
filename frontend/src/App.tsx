import { useEffect, useState, type FormEvent } from 'react'
import {
  checkHealth,
  createScan,
  getScan,
  uploadRequirements,
  type DependencyResults,
  type ScanReport,
  type Vulnerability,
} from './lib/api'
import './App.css'

type HealthState = 'checking' | 'connected' | 'database-down' | 'offline'
type RiskLevel = 'critical' | 'high' | 'moderate' | 'low' | 'unknown' | 'clear'

const riskOrder: Record<RiskLevel, number> = {
  clear: 0,
  unknown: 1,
  low: 2,
  moderate: 3,
  high: 4,
  critical: 5,
}

function riskForSeverity(severity: string): RiskLevel {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return 'critical'
    case 'HIGH':
      return 'high'
    case 'MODERATE':
    case 'MEDIUM':
      return 'moderate'
    case 'LOW':
      return 'low'
    default:
      return 'unknown'
  }
}

function highestRisk(vulnerabilities: Vulnerability[]): RiskLevel {
  return vulnerabilities.reduce<RiskLevel>((highest, vulnerability) => {
    const risk = riskForSeverity(vulnerability.severity)
    return riskOrder[risk] > riskOrder[highest] ? risk : highest
  }, 'clear')
}

function riskLabel(risk: RiskLevel) {
  return risk === 'clear'
    ? 'Clear'
    : `${risk.charAt(0).toUpperCase()}${risk.slice(1)}`
}

function messageOf(error: unknown) {
  return error instanceof Error ? error.message : 'Something went wrong.'
}

function App() {
  const [health, setHealth] = useState<HealthState>('checking')
  const [healthMessage, setHealthMessage] = useState('')
  const [targetUrl, setTargetUrl] = useState('')
  const [scanId, setScanId] = useState('')
  const [report, setReport] = useState<ScanReport | null>(null)
  const [scanError, setScanError] = useState('')
  const [scanning, setScanning] = useState(false)
  const [requirementsFile, setRequirementsFile] = useState<File | null>(null)
  const [dependencyResults, setDependencyResults] =
    useState<DependencyResults | null>(null)
  const [selectedPackage, setSelectedPackage] = useState<string | null>(null)
  const [dependencyError, setDependencyError] = useState('')
  const [checkingDependencies, setCheckingDependencies] = useState(false)

  async function refreshHealth() {
    setHealth('checking')
    setHealthMessage('')
    try {
      const result = await checkHealth()
      setHealth(result.database_connected ? 'connected' : 'database-down')
    } catch (error) {
      setHealth('offline')
      setHealthMessage(messageOf(error))
    }
  }

  useEffect(() => {
    void checkHealth()
      .then((result) => {
        setHealth(result.database_connected ? 'connected' : 'database-down')
      })
      .catch((error: unknown) => {
        setHealth('offline')
        setHealthMessage(messageOf(error))
      })
  }, [])

  async function handleScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setScanning(true)
    setScanError('')
    try {
      const result = await createScan(targetUrl)
      setReport(result)
      setScanId(String(result.scan_id))
    } catch (error) {
      setScanError(messageOf(error))
    } finally {
      setScanning(false)
    }
  }

  async function handleLoadScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setScanError('')
    try {
      const result = await getScan(scanId)
      setReport(result)
    } catch (error) {
      setScanError(messageOf(error))
    }
  }

  async function handleDependencyCheck(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!requirementsFile) {
      setDependencyError('Choose a requirements file first.')
      return
    }

    setCheckingDependencies(true)
    setDependencyError('')
    try {
      const results = await uploadRequirements(requirementsFile)
      setDependencyResults(results)
      setSelectedPackage(null)
    } catch (error) {
      setDependencyError(messageOf(error))
    } finally {
      setCheckingDependencies(false)
    }
  }

  const vulnerabilityCount = dependencyResults
    ? Object.values(dependencyResults).reduce(
        (total, vulnerabilities) => total + vulnerabilities.length,
        0,
      )
    : undefined
  const dependencyPackages = dependencyResults
    ? Object.entries(dependencyResults)
    : []
  const selectedPackageEntry = dependencyPackages.find(
    ([name]) => name === selectedPackage,
  )
  const selectedVulnerabilities = selectedPackageEntry?.[1] ?? []
  const selectedRisk = highestRisk(selectedVulnerabilities)
  const selectedSeverityCount = selectedVulnerabilities.filter(
    (vulnerability) =>
      riskForSeverity(vulnerability.severity) === selectedRisk,
  ).length

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#overview" aria-label="RailCheck home">
          <span className="brand-mark">R</span>
          <span>
            <strong>RailCheck</strong>
            <small>Security workspace</small>
          </span>
        </a>

        <div className="nav-label">WORKSPACE</div>
        <nav className="side-nav" aria-label="Main navigation">
          <a className="nav-link active" href="#overview">
            <span className="nav-icon">01</span> Overview
          </a>
          <a className="nav-link" href="#checks">
            <span className="nav-icon">02</span> New checks
          </a>
          <a className="nav-link" href="#results">
            <span className="nav-icon">03</span> Latest report
          </a>
        </nav>

        <div className="sidebar-bottom">
          <span>
            <strong>
              {health === 'connected'
                ? 'Database connected'
                : health === 'checking'
                  ? 'Checking backend'
                  : health === 'database-down'
                    ? 'Database unavailable'
                    : 'Backend unavailable'}
            </strong>
            <small>{healthMessage || 'RailCheck API status'}</small>
          </span>
          <button
            className="icon-button"
            type="button"
            onClick={() => void refreshHealth()}
            aria-label="Refresh backend status"
          >
            ↻
          </button>
        </div>
      </aside>

      <main className="main-content" id="overview">
        <header className="topbar">
          <div>
            Workspace <span>/</span> Overview
          </div>
          <span>PROTOTYPE</span>
        </header>

        <section className="welcome">
          <div>
            <p className="eyebrow">YOUR PRE-LAUNCH CHECKUP</p>
            <h1>Know what’s exposed before you ship.</h1>
            <p>
              Run a quick website scan or check pinned Python packages for
              known advisories.
            </p>
          </div>
        </section>

        <section className="status-list" aria-label="Workspace summary">
          <article className="summary-card">
            <span className="summary-label">API STATUS</span>
            <strong>
              {health === 'connected'
                ? 'Ready'
                : health === 'checking'
                  ? 'Checking'
                  : 'Needs attention'}
            </strong>
            <small>Database-backed scan reports</small>
          </article>
          <article className="summary-card">
            <span className="summary-label">LATEST SCAN</span>
            <strong>{report ? `#${report.scan_id}` : 'No scan yet'}</strong>
            <small>{report ? report.target_url : 'Start with a URL below'}</small>
          </article>
          <article className="summary-card">
            <span className="summary-label">DEPENDENCIES</span>
            <strong>
              {vulnerabilityCount === undefined
                ? 'Not checked'
                : selectedPackageEntry
                  ? `${vulnerabilityCount} found`
                  : 'Results ready'}
            </strong>
            <small>
              {selectedPackageEntry
                ? 'PyPI requirements only'
                : vulnerabilityCount === undefined
                  ? 'PyPI requirements only'
                  : 'Select a cargo to reveal results'}
            </small>
          </article>
        </section>

        <section className="section-heading" id="checks">
          <div>
            <p className="eyebrow">GET STARTED</p>
            <h2>Choose a security check</h2>
          </div>
          <span className="section-note">Results are saved when supported by the API.</span>
        </section>

        <section className="check-sections">
          <article className="panel">
            <div className="panel-heading">
              <div>
                <h3>Website scan</h3>
                <p>Review response headers, CORS, and cookie flags.</p>
              </div>
            </div>
            <form className="action-form" onSubmit={handleScan}>
              <label htmlFor="target-url">Website URL</label>
              <div className="input-row">
                <input
                  id="target-url"
                  type="url"
                  placeholder="https://your-site.com"
                  value={targetUrl}
                  onChange={(event) => setTargetUrl(event.target.value)}
                  required
                />
                <button className="button" disabled={scanning}>
                  {scanning ? 'Scanning…' : 'Run scan'}
                  {!scanning && <span aria-hidden="true">→</span>}
                </button>
              </div>
              <p className="fine-print">
                Only scan websites you own or have permission to assess.
              </p>
            </form>

            <form className="load-report-form" onSubmit={handleLoadScan}>
              <label htmlFor="scan-id">Or reopen a saved report</label>
              <div className="input-row">
                <input
                  id="scan-id"
                  type="number"
                  min="1"
                  placeholder="Scan ID"
                  value={scanId}
                  onChange={(event) => setScanId(event.target.value)}
                />
                <button className="button" disabled={!scanId}>
                  Load report
                </button>
              </div>
            </form>
            {scanError && <p className="inline-error">{scanError}</p>}
          </article>

          <article className="panel">
            <div className="panel-heading">
              <div>
                <h3>Dependency check</h3>
                <p>Look up pinned Python packages in OSV.</p>
              </div>
            </div>
            <form className="action-form" onSubmit={handleDependencyCheck}>
              <label htmlFor="requirements-file">Requirements file</label>
                <input
                  id="requirements-file"
                  type="file"
                  accept=".txt,.in,text/plain"
                  onChange={(event) =>
                    setRequirementsFile(event.target.files?.[0] ?? null)
                  }
                />
                <p>{requirementsFile?.name || 'Uses package==version entries.'}</p>
              <button
                  className="button"
                disabled={checkingDependencies || !requirementsFile}
              >
                {checkingDependencies ? 'Checking…' : 'Check dependencies'}
                {!checkingDependencies && <span aria-hidden="true">→</span>}
              </button>
              <p className="fine-print">
                Prototype supports pinned PyPI requirements only.
              </p>
            </form>
            {dependencyError && (
              <p className="inline-error">{dependencyError}</p>
            )}
          </article>
        </section>

        <section className="section-heading" id="results">
          <div>
            <p className="eyebrow">SCAN OUTPUT</p>
            <h2>Latest report</h2>
          </div>
          {report && <span className="report-id">REPORT #{report.scan_id}</span>}
        </section>

        {report ? (
          <section className="report-sections">
            <article className="panel">
              <p>Grade: <strong>{report.grade}</strong></p>
              <p className="summary-label">SECURITY SCORE</p>
              <strong className="score-value">{report.score}<small>/100</small></strong>
              <p>{report.target_url}</p>
              <p className="report-date">
                {new Date(report.created_at).toLocaleString()}
              </p>
            </article>
            <article className="panel">
              <div className="findings-heading">
                <div>
                  <h3>Findings</h3>
                  <p>{report.findings.length} checks reported</p>
                </div>
                <span>{report.findings.length} findings</span>
              </div>
              {report.findings.length > 0 ? (
                <div>
                  {report.findings.map((finding, index) => (
                    <div className="finding-row" key={`${finding.title}-${index}`}>
                      <span className="severity">
                        {finding.severity}
                      </span>
                      <div>
                        <strong>{finding.title}</strong>
                        <p>{finding.description}</p>
                        {finding.fix_snippet && (
                          <code className="fix-snippet">{finding.fix_snippet}</code>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p>No checks were returned for this report.</p>
              )}
            </article>
          </section>
        ) : (
          <div className="panel">
            <div>
              <strong>Your scan report will appear here</strong>
              <p>Run a website scan above to see its grade and findings.</p>
            </div>
          </div>
        )}

        {dependencyResults && (
          <section className="panel dependency-results">
            <div className="findings-heading">
              <div>
                <p className="eyebrow">OSV LOOKUP</p>
                <h3>Dependency results</h3>
              </div>
              <span>
                {selectedPackageEntry
                  ? `${selectedVulnerabilities.length} selected advisories`
                  : 'Select a cargo to reveal advisories'}
              </span>
            </div>
            <p className="result-caveat">
              Preliminary results: this prototype does not yet validate OSV
              response shapes or follow pagination tokens.
            </p>
            <div className="train-legend" role="group" aria-label="Severity legend">
              {(
                ['critical', 'high', 'moderate', 'low', 'unknown', 'clear'] as const
              ).map((risk) => (
                <span
                  className={
                    selectedPackageEntry && selectedRisk === risk
                      ? `active risk-${risk}`
                      : undefined
                  }
                  key={risk}
                >
                  <i className={`legend-dot risk-${risk}`} aria-hidden="true" />
                  {riskLabel(risk)}
                </span>
              ))}
            </div>
            <div
              className="train-viewport"
              role="group"
              aria-label="Dependency train, select a package car to view its advisories"
            >
              <div className="dependency-train">
                {dependencyPackages.map(([packageName, vulns]) => {
                  const risk = highestRisk(vulns)
                  const isSelected = packageName === selectedPackageEntry?.[0]

                  return (
                    <button
                      className={
                        isSelected
                          ? `dependency-car risk-${risk} selected`
                          : 'dependency-car risk-neutral'
                      }
                      type="button"
                      key={packageName}
                      aria-pressed={isSelected}
                      aria-label={
                        isSelected
                          ? `${packageName}: ${vulns.length} advisories, highest severity ${riskLabel(risk)}`
                          : `${packageName}: select to reveal advisories`
                      }
                      onClick={() =>
                        setSelectedPackage((current) =>
                          current === packageName ? null : packageName,
                        )
                      }
                    >
                      <img className="car-art" src="/train-cargo.png" alt="" />
                      <strong className="car-package">{packageName}</strong>
                      {isSelected ? (
                        <>
                          <span className="car-status">
                            <i className="car-status-light" aria-hidden="true" />
                            {riskLabel(risk)}
                          </span>
                          <span className="car-count">
                            {vulns.length}{' '}
                            {vulns.length === 1 ? 'advisory' : 'advisories'}
                          </span>
                        </>
                      ) : (
                        <span className="car-hint">Click to inspect</span>
                      )}
                    </button>
                  )
                })}
                <div className="train-engine" role="img" aria-label="RailCheck locomotive">
                  <img src="/train.png" alt="" />
                </div>
              </div>
            </div>
            <p className="train-instruction">
              Select a package car to inspect its advisories and suggested fixes.
            </p>
            {selectedPackageEntry && (
              <article className="train-inspector">
                <div className="inspector-heading">
                  <div>
                    <p className="eyebrow">SELECTED PACKAGE</p>
                    <h4>{selectedPackageEntry[0]}</h4>
                  </div>
                  <span className={`risk-badge risk-${selectedRisk}`}>
                    {riskLabel(selectedRisk)}
                  </span>
                </div>
                <p className={`selected-risk-summary risk-${selectedRisk}`}>
                  {selectedSeverityCount
                    ? `${selectedSeverityCount} ${riskLabel(selectedRisk)}-severity ${
                        selectedSeverityCount === 1 ? 'advisory' : 'advisories'
                      } highlighted`
                    : 'No advisories to highlight'}
                </p>
                {selectedVulnerabilities.length ? (
                  <ul className="advisory-list">
                    {selectedVulnerabilities.map((vulnerability) => {
                      const risk = riskForSeverity(vulnerability.severity)
                      const isHighlighted =
                        selectedRisk !== 'clear' && risk === selectedRisk

                      return (
                        <li
                          className={`advisory-item risk-${risk}${isHighlighted ? ' matches-selected-risk' : ''}`}
                          key={vulnerability.id}
                        >
                          <span className="risk-badge">
                            {vulnerability.severity}
                          </span>
                          <strong>{vulnerability.id}</strong>
                          <span className="advisory-fix">
                            {vulnerability.fixed_in.length
                              ? `Fix: ${vulnerability.fixed_in.join(', ')}`
                              : 'No fixed version listed'}
                          </span>
                        </li>
                      )
                    })}
                  </ul>
                ) : (
                  <p className="all-clear">
                    No advisories were returned for this package.
                  </p>
                )}
              </article>
            )}
          </section>
        )}

        <footer className="page-footer">
          RailCheck prototype <span>•</span> Findings are informational; verify
          before making release decisions.
        </footer>
      </main>
    </div>
  )
}

export default App
