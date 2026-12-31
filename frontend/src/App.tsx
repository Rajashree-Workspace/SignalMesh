import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react'
import './App.css'

type Page =
  | 'Overview'
  | 'Submit a Report'
  | 'Threat Intelligence'
  | 'Threat Graph'
  | 'Investigation'
  | 'Reports & Analytics'
  | 'Settings'

type Risk = 'High' | 'Medium' | 'Low'

type Report = {
  id: string
  title: string
  type: string
  risk: Risk
  status: string
  date: string
}

type Indicator = {
  id: string
  name: string
  count: number
  category: string
}

type EvidenceSignal = {
  signal: string
  evidence: string
  source?: string
}

type AIAnalysis = {
  status: string
  model?: string
  risk?: string
  confidence?: number
  summary?: string
  tactics?: { name: string; evidence: string }[]
  error?: string
}

type AnalysisResult = {
  risk: Risk
  signals: EvidenceSignal[]
  signal_count: number
  summary: string
  ai_analysis?: AIAnalysis
  rule_analysis?: {
    risk?: string
    signal_count?: number
  }
  disclaimer?: string
}

type Investigation = {
  id: string
  title: string
  type: string
  content: string
  risk: Risk
  status: string
  date: string
  analysis: {
    risk?: string
    signals?: EvidenceSignal[]
    signal_count?: number
    summary?: string
    disclaimer?: string
  }
}

type GraphNodeType = 'Pattern' | 'Indicator' | 'Report'

type GraphNode = {
  id: string
  type: GraphNodeType
  label: string
  description: string
  evidence: string[]
  report_count?: number
  report_ids?: string[]
  sources?: string[]
  risk?: string
  date?: string
  report_type?: string
  content?: string
}

type GraphEdge = {
  source: string
  target: string
  label?: string
}

type GraphData = {
  data_source: string
  is_demo: boolean
  total_reports: number
  total_indicators: number
  total_patterns: number
  total_nodes: number
  total_edges: number
  nodes: GraphNode[]
  edges: GraphEdge[]
  disclaimer: string
}

const API = 'http://127.0.0.1:8000'

const navigation: { label: Page; icon: string }[] = [
  { label: 'Overview', icon: '◫' },
  { label: 'Submit a Report', icon: '+' },
  { label: 'Threat Intelligence', icon: '⌕' },
  { label: 'Threat Graph', icon: '◎' },
  { label: 'Investigation', icon: '◈' },
  { label: 'Reports & Analytics', icon: '▥' },
  { label: 'Settings', icon: '⚙' },
]

const graphTypeColors: Record<GraphNodeType, string> = {
  Pattern: '#4779ad',
  Indicator: '#4e9ab5',
  Report: '#c19a5b',
}

const riskClass = (risk: string) => `risk risk-${risk.toLowerCase()}`
const statusClass = (status: string) => `status status-${status.toLowerCase().replaceAll(' ', '-')}`

function getIndicatorRisk(count: number): Risk {
  if (count >= 3) return 'High'
  if (count >= 2) return 'Medium'
  return 'Low'
}

function Metric({ label, value, detail, icon }: { label: string; value: string; detail: string; icon: string }) {
  return (
    <div className="metric-card">
      <div className="metric-top">
        <span>{label}</span>
        <span className="metric-icon">{icon}</span>
      </div>
      <strong>{value}</strong>
      <small>{detail}</small>
    </div>
  )
}

function PanelHeading({ title, subtitle, action }: { title: string; subtitle?: string; action?: ReactNode }) {
  return (
    <div className="panel-heading">
      <div>
        <h3>{title}</h3>
        {subtitle && <p>{subtitle}</p>}
      </div>
      {action}
    </div>
  )
}

function ReportTable({ reports }: { reports: Report[] }) {
  return (
    <div className="table-wrapper">
      <table>
        <thead>
          <tr>
            <th>REPORT</th>
            <th>TYPE</th>
            <th>RISK</th>
            <th>STATUS</th>
            <th>DATE</th>
          </tr>
        </thead>
        <tbody>
          {reports.map(item => (
            <tr key={item.id}>
              <td><strong>{item.title}</strong><small>{item.id}</small></td>
              <td>{item.type}</td>
              <td><span className={riskClass(item.risk)}>{item.risk}</span></td>
              <td><span className={statusClass(item.status)}>{item.status}</span></td>
              <td>{item.date}</td>
            </tr>
          ))}
          {reports.length === 0 && (
            <tr><td colSpan={5} className="empty-state">No reports found.</td></tr>
          )}
        </tbody>
      </table>
    </div>
  )
}

function AIAnalysisPanel({ result }: { result: AnalysisResult }) {
  const ai = result.ai_analysis
  const aiCompleted = ai?.status === 'completed'

  return (
    <section className="panel ai-analysis-panel">
      <PanelHeading
        title="AI Analysis Results"
        subtitle="Combined local AI and rule-based assessment"
      />

      <div className="ai-result-content">
        <div className="ai-result-header">
          <div>
            <span className="ai-section-label">FINAL RISK ASSESSMENT</span>
            <div className="ai-risk-line">
              <span className={riskClass(result.risk)}>{result.risk} Risk</span>
              <span className="ai-signal-count">{result.signal_count} detected signals</span>
            </div>
          </div>

          <div className={`ai-status ${aiCompleted ? 'ai-status-connected' : 'ai-status-warning'}`}>
            <span className="ai-status-dot" />
            {aiCompleted ? 'AI analysis completed' : 'Rule-based fallback'}
          </div>
        </div>

        {aiCompleted && (
          <div className="ai-model-strip">
            <span>AI ENGINE</span>
            <strong>{ai?.model || 'Local AI model'}</strong>
            <span className="ai-confidence">
              Model confidence estimate: <strong>{ai?.confidence ?? '—'}{ai?.confidence !== undefined ? '%' : ''}</strong>
            </span>
          </div>
        )}

        <div className="ai-summary-box">
          <strong>Analysis summary</strong>
          <p>{aiCompleted ? ai?.summary : result.summary}</p>
        </div>

        {aiCompleted && ai?.tactics && ai.tactics.length > 0 && (
          <div className="ai-tactics-section">
            <div className="ai-subheading">
              <strong>AI-detected manipulation tactics</strong>
              <span>{ai.tactics.length} findings</span>
            </div>

            <div className="ai-tactics-grid">
              {ai.tactics.map((tactic, index) => (
                <div className="ai-tactic-card" key={`${tactic.name}-${index}`}>
                  <div className="ai-tactic-title">
                    <span className="ai-tactic-number">{String(index + 1).padStart(2, '0')}</span>
                    <strong>{tactic.name}</strong>
                  </div>
                  <span className="ai-evidence-label">SUPPORTING EVIDENCE</span>
                  <p>“{tactic.evidence}”</p>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="ai-subheading ai-signals-heading">
          <strong>Combined detection signals</strong>
          <span>{result.signals.length} signals</span>
        </div>

        {result.signals.length > 0 ? (
          <div className="ai-signal-list">
            {result.signals.map((signal, index) => (
              <div className="ai-signal-row" key={`${signal.signal}-${index}`}>
                <div>
                  <strong>{signal.signal}</strong>
                  <p>{signal.evidence}</p>
                </div>
                <span className={`ai-source-tag ${signal.source === 'AI' ? 'source-ai' : 'source-rules'}`}>
                  {signal.source || 'Detected'}
                </span>
              </div>
            ))}
          </div>
        ) : (
          <div className="empty-state">No suspicious signals were detected.</div>
        )}

        {ai && !aiCompleted && (
          <div className="ai-fallback-note">
            The local AI model was unavailable for this analysis. SignalMesh has returned its rule-based assessment instead.
            {ai.error && <p>Technical detail: {ai.error}</p>}
          </div>
        )}

        {result.rule_analysis && (
          <div className="ai-rule-comparison">
            <div>
              <span>RULE-BASED RISK</span>
              <strong>{result.rule_analysis.risk || 'Not available'}</strong>
            </div>
            <div>
              <span>RULE SIGNALS</span>
              <strong>{result.rule_analysis.signal_count ?? 0}</strong>
            </div>
            <div>
              <span>AI MODEL</span>
              <strong>{aiCompleted ? 'Phi-3' : 'Unavailable'}</strong>
            </div>
          </div>
        )}

        <div className="ai-disclaimer">
          <strong>Important assessment note</strong>
          <p>{result.disclaimer || 'This is an AI-assisted preliminary assessment, not proof of fraud. Review the evidence before taking action.'}</p>
        </div>
      </div>
    </section>
  )
}

/* ---------------------------------------------------------
   DYNAMIC THREAT GRAPH
   Receives real nodes and relationships from the backend.
--------------------------------------------------------- */

function ThreatGraph({
  graph,
  loading,
  error,
  onRefresh,
}: {
  graph: GraphData | null
  loading: boolean
  error: string
  onRefresh: () => void
}) {
  const [filter, setFilter] = useState('All')
  const [selectedNodeId, setSelectedNodeId] = useState('')

  // Memoise graph arrays so the useEffect dependencies remain stable.
  const nodes = useMemo(() => graph?.nodes ?? [], [graph])
  const edges = useMemo(() => graph?.edges ?? [], [graph])

  useEffect(() => {
    if (nodes.length === 0) {
      setSelectedNodeId('')
      return
    }

    if (!nodes.some(node => node.id === selectedNodeId)) {
      setSelectedNodeId(nodes[0].id)
    }
  }, [nodes, selectedNodeId])

  const visibleNodes = nodes.filter(
    node => filter === 'All' || node.type === filter,
  )

  const visibleIds = new Set(visibleNodes.map(node => node.id))

  const visibleEdges = edges.filter(
    edge => visibleIds.has(edge.source) && visibleIds.has(edge.target),
  )

  const selectedNode = nodes.find(node => node.id === selectedNodeId)

  const connectedNodes = selectedNode
    ? edges
      .filter(edge => edge.source === selectedNode.id || edge.target === selectedNode.id)
      .map(edge => {
        const connectedId = edge.source === selectedNode.id ? edge.target : edge.source
        return nodes.find(node => node.id === connectedId)
      })
      .filter((node): node is GraphNode => Boolean(node))
    : []

  const activeIds = new Set([
    selectedNodeId,
    ...connectedNodes.map(node => node.id),
  ])

  const nodeGroups: GraphNodeType[] = ['Report', 'Indicator', 'Pattern']

  const groupedNodes = nodeGroups.map(type => ({
    type,
    nodes: visibleNodes.filter(node => node.type === type),
  }))

  const maxColumnCount = Math.max(
    ...groupedNodes.map(group => group.nodes.length),
    1,
  )

  const graphHeight = Math.max(700, maxColumnCount * 115 + 100)

  const positionedNodes = groupedNodes.flatMap(group => {
    const x = group.type === 'Report' ? 165 : group.type === 'Indicator' ? 500 : 835

    return group.nodes.map((node, index) => ({
      ...node,
      x,
      y: ((index + 1) / (group.nodes.length + 1)) * graphHeight,
    }))
  })

  const positionedById = new Map(positionedNodes.map(node => [node.id, node]))

  const nodeCount = (type: GraphNodeType) =>
    nodes.filter(node => node.type === type).length

  return (
    <>
      <div className="page-heading">
        <div>
          <div className="eyebrow">Relationship analysis</div>
          <h1>Threat Graph</h1>
          <p>Explore connections between saved reports, detected indicators and recurring patterns.</p>
        </div>

        <button className="secondary-button" onClick={onRefresh} disabled={loading}>
          {loading ? 'Refreshing...' : '↻ Refresh graph'}
        </button>
      </div>

      <div className="metrics-grid compact-metrics">
        <Metric
          label="Graph nodes"
          value={String(graph?.total_nodes ?? 0)}
          detail="Backend entities"
          icon="◎"
        />
        <Metric
          label="Relationships"
          value={String(graph?.total_edges ?? 0)}
          detail="Detected connections"
          icon="⌁"
        />
        <Metric
          label="Pattern groups"
          value={String(graph?.total_patterns ?? 0)}
          detail="Recurring signals"
          icon="◈"
        />
        <Metric
          label="Data source"
          value={graph?.is_demo === false ? 'SQLite' : graph ? 'Demo' : '—'}
          detail={graph?.data_source || 'Waiting for backend'}
          icon="▤"
        />
      </div>

      {error && <div className="form-error">{error}</div>}

      <section className="panel graph-panel">
        <PanelHeading
          title="Relationship network"
          subtitle="Select a node to inspect its details and connected entities."
          action={
            <select
              className="graph-filter"
              value={filter}
              onChange={event => setFilter(event.target.value)}
            >
              <option value="All">All node types</option>
              <option value="Report">Reports</option>
              <option value="Indicator">Indicators</option>
              <option value="Pattern">Patterns</option>
            </select>
          }
        />

        {loading && !graph ? (
          <div className="empty-state">Loading relationship data from SignalMesh backend...</div>
        ) : graph && graph.nodes.length > 0 ? (
          <>
            <div className="graph-stage">
              <div className="graph-stage-glow" />

              <svg
                viewBox={`0 0 1000 ${graphHeight}`}
                role="img"
                aria-label="Interactive graph showing relationships between saved reports, indicators and patterns"
                style={{ minHeight: '500px' }}
              >
                <defs>
                  <filter id="nodeGlow">
                    <feGaussianBlur stdDeviation="5" result="blur" />
                    <feMerge>
                      <feMergeNode in="blur" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>

                  <radialGradient id="graphBackground">
                    <stop offset="0%" stopColor="#1c3552" />
                    <stop offset="100%" stopColor="#101e31" />
                  </radialGradient>
                </defs>

                <rect
                  x="0"
                  y="0"
                  width="1000"
                  height={graphHeight}
                  fill="url(#graphBackground)"
                />

                <text x="165" y="35" textAnchor="middle" className="network-type">
                  REPORTS
                </text>
                <text x="500" y="35" textAnchor="middle" className="network-type">
                  INDICATORS
                </text>
                <text x="835" y="35" textAnchor="middle" className="network-type">
                  PATTERNS
                </text>

                {visibleEdges.map((edge, index) => {
                  const from = positionedById.get(edge.source)
                  const to = positionedById.get(edge.target)

                  if (!from || !to) return null

                  const active =
                    activeIds.has(edge.source) &&
                    activeIds.has(edge.target)

                  return (
                    <g key={`${edge.source}-${edge.target}-${index}`}>
                      <line
                        x1={from.x}
                        y1={from.y}
                        x2={to.x}
                        y2={to.y}
                        className={`graph-link ${active ? 'graph-link-active' : ''}`}
                      />

                      {active && (
                        <circle r="4" fill="#a8d7f0">
                          <animateMotion
                            dur="3s"
                            repeatCount="indefinite"
                            path={`M ${from.x} ${from.y} L ${to.x} ${to.y}`}
                          />
                        </circle>
                      )}
                    </g>
                  )
                })}

                {positionedNodes.map(node => {
                  const active = node.id === selectedNodeId
                  const connected = activeIds.has(node.id)
                  const nodeColor = graphTypeColors[node.type]

                  return (
                    <g
                      key={node.id}
                      className={`network-node ${active ? 'network-node-selected' : ''} ${connected ? 'network-node-connected' : ''}`}
                      role="button"
                      tabIndex={0}
                      aria-label={`${node.type}: ${node.label}`}
                      onClick={() => setSelectedNodeId(node.id)}
                      onKeyDown={event => {
                        if (event.key === 'Enter' || event.key === ' ') {
                          event.preventDefault()
                          setSelectedNodeId(node.id)
                        }
                      }}
                    >
                      {active && (
                        <circle
                          cx={node.x}
                          cy={node.y}
                          r="43"
                          fill={nodeColor}
                          opacity=".13"
                          className="node-pulse"
                        />
                      )}

                      <circle
                        cx={node.x}
                        cy={node.y}
                        r={active ? 28 : 23}
                        fill={nodeColor}
                        fillOpacity={active ? '.32' : '.16'}
                        stroke={nodeColor}
                        strokeWidth={active ? 3 : 2}
                        filter={active ? 'url(#nodeGlow)' : undefined}
                      />

                      <circle cx={node.x} cy={node.y} r="6" fill={nodeColor} />

                      <text
                        x={node.x}
                        y={node.y + 43}
                        textAnchor="middle"
                        className="network-label"
                      >
                        {node.label.length > 25
                          ? `${node.label.slice(0, 23)}…`
                          : node.label}
                      </text>

                      <text
                        x={node.x}
                        y={node.y + 59}
                        textAnchor="middle"
                        className="network-type"
                      >
                        {node.type.toUpperCase()}
                      </text>
                    </g>
                  )
                })}
              </svg>
            </div>

            <div className="graph-legend">
              {nodeGroups.map(type => (
                <span key={type}>
                  <i style={{ background: graphTypeColors[type] }} />
                  {type}
                </span>
              ))}
              <span className="graph-legend-note">
                Select any node to explore its connections
              </span>
            </div>
          </>
        ) : (
          <div className="empty-state">
            {loading
              ? 'Loading graph data...'
              : 'No graph data is available yet. Submit and save reports containing detected signals to build the relationship network.'}
          </div>
        )}
      </section>

      <div className="graph-information-grid">
        <section className="panel graph-information-panel">
          <PanelHeading
            title="Selected entity"
            subtitle={selectedNode?.id || 'No entity selected'}
          />

          {selectedNode ? (
            <>
              <div
                className="selected-entity-type"
                style={{ color: graphTypeColors[selectedNode.type] }}
              >
                {selectedNode.type}
              </div>

              <h3 className="selected-entity-title">{selectedNode.label}</h3>

              <p className="selected-entity-description">
                {selectedNode.description || 'No additional description is available for this entity.'}
              </p>

              <div className="detail-stat-grid">
                <div>
                  <small>Related reports</small>
                  <strong>{selectedNode.report_count ?? selectedNode.report_ids?.length ?? 0}</strong>
                </div>
                <div>
                  <small>Entity type</small>
                  <strong>{selectedNode.type}</strong>
                </div>
              </div>

              {selectedNode.risk && (
                <div className="evidence-box">
                  <strong>Report risk classification</strong>
                  <p>{selectedNode.risk}</p>
                </div>
              )}

              <div className="evidence-list">
                <strong>Evidence and observations</strong>

                {selectedNode.evidence.length > 0 ? (
                  selectedNode.evidence.map((item, index) => (
                    <div className="evidence-list-item" key={`${item}-${index}`}>
                      <span>•</span>{item}
                    </div>
                  ))
                ) : (
                  <div className="empty-state">No additional evidence available.</div>
                )}
              </div>

              {selectedNode.sources && selectedNode.sources.length > 0 && (
                <div className="evidence-box">
                  <strong>Detection sources</strong>
                  <p>{selectedNode.sources.join(', ')}</p>
                </div>
              )}

              {selectedNode.report_ids && selectedNode.report_ids.length > 0 && (
                <div className="evidence-box">
                  <strong>Related report IDs</strong>
                  <p>{selectedNode.report_ids.join(', ')}</p>
                </div>
              )}
            </>
          ) : (
            <p className="empty-state">
              Select a node in the graph to view its details.
            </p>
          )}
        </section>

        <section className="panel graph-information-panel">
          <PanelHeading
            title="Connected entities"
            subtitle={`${connectedNodes.length} directly connected`}
          />

          {connectedNodes.length > 0 ? (
            <div className="connected-entity-list">
              {connectedNodes.map(node => (
                <button
                  key={node.id}
                  className="connected-entity"
                  onClick={() => setSelectedNodeId(node.id)}
                >
                  <span
                    className="connected-entity-dot"
                    style={{ background: graphTypeColors[node.type] }}
                  />

                  <span>
                    <strong>{node.label}</strong>
                    <small>{node.type} · {node.id}</small>
                  </span>

                  <span className="connected-arrow">→</span>
                </button>
              ))}
            </div>
          ) : (
            <p className="empty-state">
              {selectedNode
                ? 'No directly connected entities were found for this node.'
                : 'Select an entity to explore its connections.'}
            </p>
          )}
        </section>
      </div>

      <div className="network-insight">
        <strong>How to interpret this graph</strong>
        <p>
          {graph?.disclaimer ||
            'Connections represent analysis signals found in submitted reports. Shared signals do not prove common ownership, coordination or fraud.'}
        </p>
      </div>

      <div className="chart-footnote">
        {graph
          ? `Live backend data · ${graph.total_reports} reports · ${nodeCount('Indicator')} indicators · ${nodeCount('Pattern')} recurring patterns`
          : 'Waiting for graph data from the backend.'}
      </div>
    </>
  )
}

function App() {
  const [activePage, setActivePage] = useState<Page>('Overview')

  const [reports, setReports] = useState<Report[]>([])
  const [loadingReports, setLoadingReports] = useState(true)
  const [reportLoadError, setReportLoadError] = useState('')

  const [dashboard, setDashboard] = useState({
    total_reports: 0,
    high_risk: 0,
    medium_risk: 0,
    low_risk: 0,
    under_investigation: 0,
  })

  const [indicators, setIndicators] = useState<Indicator[]>([])
  const [loadingIndicators, setLoadingIndicators] = useState(true)
  const [indicatorError, setIndicatorError] = useState('')
  const [search, setSearch] = useState('')
  const [indicatorRisk, setIndicatorRisk] = useState('All')
  const [selectedIndicatorId, setSelectedIndicatorId] = useState('')

  const [investigations, setInvestigations] = useState<Investigation[]>([])
  const [loadingInvestigations, setLoadingInvestigations] = useState(true)
  const [investigationError, setInvestigationError] = useState('')
  const [selectedCase, setSelectedCase] = useState('')

  const [graph, setGraph] = useState<GraphData | null>(null)
  const [loadingGraph, setLoadingGraph] = useState(true)
  const [graphError, setGraphError] = useState('')

  const [reportType, setReportType] = useState('Message')
  const [reportContent, setReportContent] = useState('')
  const [reportContext, setReportContext] = useState('')
  const [reportSuccess, setReportSuccess] = useState(false)
  const [reportError, setReportError] = useState('')
  const [reportFilter, setReportFilter] = useState('All')
  const [settingsSaved, setSettingsSaved] = useState(false)
  const [submittingReport, setSubmittingReport] = useState(false)

  const [aiResult, setAiResult] = useState<AnalysisResult | null>(null)
  const [analyzing, setAnalyzing] = useState(false)
  const [analysisError, setAnalysisError] = useState('')

  async function loadReports() {
    try {
      setReportLoadError('')
      const response = await fetch(`${API}/api/reports`)

      if (!response.ok) throw new Error(`Reports request failed (${response.status}).`)

      const data = await response.json()
      if (!Array.isArray(data.reports)) throw new Error('The backend returned an unexpected reports response.')

      setReports(data.reports.map((item: Record<string, unknown>) => ({
        id: String(item.id ?? 'Unknown'),
        title: String(item.title ?? 'Untitled report'),
        type: String(item.type ?? 'Message'),
        risk: (['High', 'Medium', 'Low'].includes(String(item.risk)) ? String(item.risk) : 'Low') as Risk,
        status: String(item.status ?? 'Analysed'),
        date: String(item.date ?? ''),
      })))
    } catch (error) {
      setReportLoadError(error instanceof Error ? error.message : 'Unable to load saved reports.')
    } finally {
      setLoadingReports(false)
    }
  }

  async function loadDashboard() {
    try {
      const response = await fetch(`${API}/api/dashboard`)
      if (!response.ok) return
      const data = await response.json()
      setDashboard({
        total_reports: Number(data.total_reports ?? 0),
        high_risk: Number(data.high_risk ?? 0),
        medium_risk: Number(data.medium_risk ?? 0),
        low_risk: Number(data.low_risk ?? 0),
        under_investigation: Number(data.under_investigation ?? 0),
      })
    } catch {
      // Dashboard data can be refreshed independently.
    }
  }

  async function loadIndicators() {
    try {
      setIndicatorError('')
      const response = await fetch(`${API}/api/indicators`)
      if (!response.ok) throw new Error(`Indicators request failed (${response.status}).`)
      const data = await response.json()
      if (!Array.isArray(data.indicators)) throw new Error('The backend returned an unexpected indicators response.')

      const mapped: Indicator[] = data.indicators.map((item: Record<string, unknown>, index: number) => ({
        id: `IND-${String(index + 1).padStart(3, '0')}`,
        name: String(item.name ?? 'Unknown signal'),
        count: Number(item.count ?? 0),
        category: String(item.category ?? 'Uncategorised'),
      }))

      setIndicators(mapped)
      setSelectedIndicatorId(current => mapped.some(item => item.id === current) ? current : mapped[0]?.id ?? '')
    } catch (error) {
      setIndicatorError(error instanceof Error ? error.message : 'Unable to load indicators.')
    } finally {
      setLoadingIndicators(false)
    }
  }

  async function loadInvestigations() {
    try {
      setInvestigationError('')
      const response = await fetch(`${API}/api/investigations`)
      if (!response.ok) throw new Error(`Investigations request failed (${response.status}).`)
      const data = await response.json()
      if (!Array.isArray(data.investigations)) throw new Error('The backend returned an unexpected investigations response.')

      const mapped: Investigation[] = data.investigations.map((item: Record<string, unknown>) => {
        const rawAnalysis = item.analysis && typeof item.analysis === 'object'
          ? item.analysis as Record<string, unknown>
          : {}

        const signals = Array.isArray(rawAnalysis.signals)
          ? rawAnalysis.signals.map((signal: unknown) => {
            const entry = signal as Record<string, unknown>
            return {
              signal: String(entry.signal ?? 'Detected signal'),
              evidence: String(entry.evidence ?? 'No additional evidence supplied.'),
              source: String(entry.source ?? ''),
            }
          })
          : []

        return {
          id: String(item.id ?? 'Unknown'),
          title: String(item.title ?? 'Untitled report'),
          type: String(item.type ?? 'Message'),
          content: String(item.content ?? ''),
          risk: (['High', 'Medium', 'Low'].includes(String(item.risk)) ? String(item.risk) : 'Low') as Risk,
          status: String(item.status ?? 'Submitted'),
          date: String(item.date ?? ''),
          analysis: {
            risk: String(rawAnalysis.risk ?? item.risk ?? 'Unknown'),
            signals,
            signal_count: Number(rawAnalysis.signal_count ?? signals.length),
            summary: String(rawAnalysis.summary ?? 'No analysis summary available.'),
            disclaimer: String(rawAnalysis.disclaimer ?? ''),
          },
        }
      })

      setInvestigations(mapped)
      setSelectedCase(current => mapped.some(item => item.id === current) ? current : mapped[0]?.id ?? '')
    } catch (error) {
      setInvestigationError(error instanceof Error ? error.message : 'Unable to load investigations.')
    } finally {
      setLoadingInvestigations(false)
    }
  }

  async function loadGraph() {
    try {
      setGraphError('')

      const response = await fetch(`${API}/api/graph`)

      if (!response.ok) {
        throw new Error(`Threat Graph request failed (${response.status}).`)
      }

      const data = await response.json()

      if (!Array.isArray(data.nodes) || !Array.isArray(data.edges)) {
        throw new Error('The backend returned an unexpected graph response.')
      }

      const mappedNodes: GraphNode[] = data.nodes.map((item: Record<string, unknown>) => {
        const typeValue = String(item.type ?? 'Indicator')

        const type: GraphNodeType =
          typeValue === 'Report' || typeValue === 'Pattern'
            ? typeValue
            : 'Indicator'

        const reportIds = Array.isArray(item.report_ids)
          ? item.report_ids.map((id: unknown) => String(id))
          : []

        const evidence = Array.isArray(item.evidence)
          ? item.evidence.map((entry: unknown) => String(entry))
          : []

        const sources = Array.isArray(item.sources)
          ? item.sources.map((entry: unknown) => String(entry))
          : []

        const label = String(item.label ?? item.name ?? item.id ?? 'Unknown entity')

        const description =
          type === 'Report'
            ? 'A saved community report retrieved from the SignalMesh database.'
            : type === 'Indicator'
              ? `An analysis signal detected across ${Number(item.report_count ?? reportIds.length)} saved report(s).`
              : `A recurring pattern identified across ${Number(item.report_count ?? reportIds.length)} saved report(s).`

        return {
          id: String(item.id ?? label),
          type,
          label,
          description,
          evidence,
          report_count: Number(item.report_count ?? reportIds.length),
          report_ids: reportIds,
          sources,
          risk: item.risk ? String(item.risk) : undefined,
          date: item.date ? String(item.date) : undefined,
          report_type: item.report_type ? String(item.report_type) : undefined,
          content: item.content ? String(item.content) : undefined,
        }
      })

      const mappedEdges: GraphEdge[] = data.edges.map((item: Record<string, unknown>) => ({
        source: String(item.source ?? ''),
        target: String(item.target ?? ''),
        label: item.label ? String(item.label) : undefined,
      })).filter((edge: GraphEdge) => edge.source && edge.target)

      setGraph({
        data_source: String(data.data_source ?? 'SignalMesh backend'),
        is_demo: Boolean(data.is_demo),
        total_reports: Number(data.total_reports ?? 0),
        total_indicators: Number(data.total_indicators ?? 0),
        total_patterns: Number(data.total_patterns ?? 0),
        total_nodes: Number(data.total_nodes ?? mappedNodes.length),
        total_edges: Number(data.total_edges ?? mappedEdges.length),
        nodes: mappedNodes,
        edges: mappedEdges,
        disclaimer: String(data.disclaimer ?? ''),
      })
    } catch (error) {
      setGraphError(error instanceof Error ? error.message : 'Unable to load Threat Graph data.')
    } finally {
      setLoadingGraph(false)
    }
  }

  useEffect(() => {
    void loadReports()
    void loadDashboard()
    void loadIndicators()
    void loadInvestigations()
    void loadGraph()
  }, [])

  const filteredIndicators = useMemo(() => indicators.filter(item => {
    const matchesSearch = `${item.name} ${item.category} ${item.id}`.toLowerCase().includes(search.toLowerCase())
    const matchesRisk = indicatorRisk === 'All' || getIndicatorRisk(item.count) === indicatorRisk
    return matchesSearch && matchesRisk
  }), [indicators, search, indicatorRisk])

  const selectedIndicator = indicators.find(item => item.id === selectedIndicatorId)
  const filteredReports = reports.filter(item => reportFilter === 'All' || item.risk === reportFilter)
  const currentCase = investigations.find(item => item.id === selectedCase)

  async function analyzeReport() {
    setAnalysisError('')
    setAiResult(null)

    if (!reportContent.trim()) {
      setAnalysisError('Please enter the suspicious content before starting AI analysis.')
      return
    }

    setAnalyzing(true)

    try {
      const response = await fetch(`${API}/api/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          type: reportType,
          content: reportContent.trim(),
          context: reportContext.trim(),
        }),
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(typeof data.detail === 'string' ? data.detail : 'Unable to analyse this content.')
      }

      if (!data.analysis || typeof data.analysis !== 'object') {
        throw new Error('The backend returned an unexpected analysis response.')
      }

      const raw = data.analysis as Record<string, unknown>
      const rawAI = raw.ai_analysis && typeof raw.ai_analysis === 'object'
        ? raw.ai_analysis as Record<string, unknown>
        : undefined

      const signals: EvidenceSignal[] = Array.isArray(raw.signals)
        ? raw.signals.map((item: unknown) => {
          const signal = item as Record<string, unknown>
          return {
            signal: String(signal.signal ?? 'Detected signal'),
            evidence: String(signal.evidence ?? 'No evidence supplied.'),
            source: String(signal.source ?? 'Detected'),
          }
        })
        : []

      const tactics = Array.isArray(rawAI?.tactics)
        ? rawAI.tactics.map((item: unknown) => {
          const tactic = item as Record<string, unknown>
          return {
            name: String(tactic.name ?? 'Unspecified tactic'),
            evidence: String(tactic.evidence ?? 'No evidence supplied.'),
          }
        })
        : []

      const riskValue = String(raw.risk ?? 'Low')
      const validRisk = (['High', 'Medium', 'Low'].includes(riskValue) ? riskValue : 'Low') as Risk

      setAiResult({
        risk: validRisk,
        signals,
        signal_count: Number(raw.signal_count ?? signals.length),
        summary: String(raw.summary ?? 'No analysis summary was returned.'),
        ai_analysis: rawAI ? {
          status: String(rawAI.status ?? 'unavailable'),
          model: String(rawAI.model ?? ''),
          risk: String(rawAI.risk ?? ''),
          confidence: typeof rawAI.confidence === 'number' ? rawAI.confidence : undefined,
          summary: String(rawAI.summary ?? ''),
          tactics,
          error: String(rawAI.error ?? ''),
        } : undefined,
        rule_analysis: raw.rule_analysis && typeof raw.rule_analysis === 'object'
          ? raw.rule_analysis as AnalysisResult['rule_analysis']
          : undefined,
        disclaimer: String(raw.disclaimer ?? ''),
      })
    } catch (error) {
      setAnalysisError(error instanceof Error ? error.message : 'Unable to connect to the SignalMesh backend.')
    } finally {
      setAnalyzing(false)
    }
  }

  async function submitReport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setReportError('')
    setReportSuccess(false)

    if (!reportContent.trim()) {
      setReportError('Please enter the suspicious message, URL or report details.')
      return
    }

    setSubmittingReport(true)

    try {
      const response = await fetch(`${API}/api/reports`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          type: reportType,
          content: reportContent.trim(),
          context: reportContext.trim(),
        }),
      })

      const data = await response.json()
      if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Unable to submit the report.')
      if (!data.report) throw new Error('The backend response did not contain a report.')

      await Promise.all([
        loadReports(),
        loadDashboard(),
        loadIndicators(),
        loadInvestigations(),
        loadGraph(),
      ])

      setReportSuccess(true)
      setReportContent('')
      setReportContext('')
      setAiResult(null)
      setAnalysisError('')
    } catch (error) {
      setReportError(error instanceof Error ? error.message : 'Unable to connect to the SignalMesh backend.')
    } finally {
      setSubmittingReport(false)
    }
  }

  function renderOverview() {
    return (
      <>
        <div className="page-heading">
          <div>
            <div className="eyebrow">Intelligence overview</div>
            <h1>Overview</h1>
            <p>Monitor suspicious activity and emerging community threat patterns.</p>
          </div>
          <button className="primary-button" onClick={() => setActivePage('Submit a Report')}>+ Submit a Report</button>
        </div>

        <div className="metrics-grid">
          <Metric label="Total Reports" value={String(dashboard.total_reports)} detail="Saved community submissions" icon="▤" />
          <Metric label="High Risk" value={String(dashboard.high_risk)} detail="Backend classification" icon="!" />
          <Metric label="Medium Risk" value={String(dashboard.medium_risk)} detail="Backend classification" icon="◷" />
          <Metric label="Under Investigation" value={String(dashboard.under_investigation)} detail="Backend report queue" icon="◈" />
        </div>

        <div className="dashboard-grid">
          <section className="panel">
            <PanelHeading title="Report activity" subtitle="Illustrative weekly submission volume" />
            <div className="activity-chart">
              {[['Mon', 42], ['Tue', 65], ['Wed', 52], ['Thu', 82], ['Fri', 61], ['Sat', 91], ['Sun', 72]].map(([day, value]) => (
                <div className="chart-column" key={String(day)}>
                  <span className="chart-value">{value}</span>
                  <div className="chart-track"><div className="chart-bar" style={{ height: `${value}%` }} /></div>
                  <span className="chart-label">{day}</span>
                </div>
              ))}
            </div>
            <div className="chart-footnote">Illustrative activity data · Not live community intelligence</div>
          </section>

          <section className="panel">
            <PanelHeading title="Threat distribution" subtitle="Risk classification from saved reports" />
            <div className="distribution">
              {[
                { label: 'High', count: dashboard.high_risk, color: 'high' },
                { label: 'Medium', count: dashboard.medium_risk, color: 'medium' },
                { label: 'Low', count: dashboard.low_risk, color: 'low' },
              ].map(item => {
                const total = dashboard.high_risk + dashboard.medium_risk + dashboard.low_risk
                const percentage = total ? Math.round(item.count / total * 100) : 0
                return (
                  <div key={item.label}>
                    <div className="distribution-row">
                      <span className={`dot dot-${item.color}`} />{item.label} risk <strong>{percentage}%</strong>
                    </div>
                    <div className="distribution-track">
                      <div className={`distribution-fill fill-${item.color}`} style={{ width: `${percentage}%` }} />
                    </div>
                  </div>
                )
              })}
            </div>
            <div className="chart-footnote">Calculated from backend report classifications</div>
          </section>
        </div>

        <section className="panel recent-panel">
          <PanelHeading
            title="Recent reports"
            subtitle="Latest saved community submissions"
            action={<button className="text-button" onClick={() => setActivePage('Reports & Analytics')}>View all reports →</button>}
          />
          {loadingReports && <div className="empty-state">Loading saved reports...</div>}
          {reportLoadError && <div className="form-error">{reportLoadError}</div>}
          <ReportTable reports={reports.slice(0, 5)} />
        </section>
      </>
    )
  }

  function renderSubmission() {
    return (
      <>
        <div className="page-heading">
          <div>
            <div className="eyebrow">Community intelligence</div>
            <h1>Submit a Report</h1>
            <p>Analyse suspicious content with AI, then decide whether to save it as a report.</p>
          </div>
        </div>

        <div className="form-layout">
          <div className="submission-column">
            <form className="panel submission-form" onSubmit={submitReport}>
              <PanelHeading title="Report details" subtitle="Provide the information you received." />
              <label className="field-label">Submission type</label>

              <div className="type-options">
                {['Message', 'URL', 'Screenshot'].map(type => (
                  <button
                    type="button"
                    key={type}
                    className={`type-option ${reportType === type ? 'selected' : ''}`}
                    onClick={() => {
                      setReportType(type)
                      setReportSuccess(false)
                      setReportError('')
                      setAiResult(null)
                      setAnalysisError('')
                    }}
                  >
                    <span>{type === 'Message' ? '▤' : type === 'URL' ? '↗' : '▧'}</span>
                    <strong>{type}</strong>
                    <small>{type === 'Message' ? 'SMS or chat text' : type === 'URL' ? 'Suspicious website' : 'Image evidence description'}</small>
                  </button>
                ))}
              </div>

              <label className="field-label" htmlFor="report-content">
                {reportType === 'URL' ? 'Suspicious URL' : reportType === 'Screenshot' ? 'Screenshot description' : 'Suspicious message or content'}
              </label>
              <textarea
                id="report-content"
                rows={7}
                value={reportContent}
                onChange={event => {
                  setReportContent(event.target.value)
                  setReportSuccess(false)
                  setAiResult(null)
                  setAnalysisError('')
                }}
                placeholder={
                  reportType === 'URL'
                    ? 'Paste the suspicious URL here...'
                    : reportType === 'Screenshot'
                      ? 'Describe the screenshot. Direct image upload is not enabled yet...'
                      : 'Paste the suspicious message here...'
                }
              />

              <label className="field-label" htmlFor="report-context">
                Additional context <span className="optional">(Optional)</span>
              </label>
              <textarea
                id="report-context"
                rows={3}
                value={reportContext}
                onChange={event => {
                  setReportContext(event.target.value)
                  setAiResult(null)
                }}
                placeholder="Where did you receive it? What made it suspicious?"
              />

              {reportError && <div className="form-error">{reportError}</div>}
              {reportSuccess && <div className="form-success">Report submitted successfully and saved to the SignalMesh database.</div>}
              {analysisError && <div className="form-error">{analysisError}</div>}

              <div className="privacy-note">ⓘ Do not include passwords, OTPs, banking credentials or other sensitive personal information.</div>

              <div className="submission-actions">
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => void analyzeReport()}
                  disabled={analyzing || submittingReport}
                >
                  {analyzing ? 'Analysing with AI...' : '✦ Analyse with AI'}
                </button>

                <button type="submit" className="primary-button" disabled={submittingReport || analyzing}>
                  {submittingReport ? 'Submitting report...' : 'Submit & Save Report →'}
                </button>
              </div>

              <p className="submission-helper">
                AI analysis does not save a report. Submit & Save Report stores the content in your database.
              </p>
            </form>

            {aiResult && <AIAnalysisPanel result={aiResult} />}
          </div>

          <aside className="panel guidance-panel">
            <PanelHeading title="Before submitting" />
            <div className="guidance-item">
              <strong>01 · Preserve evidence</strong>
              <p>Keep the original message or URL where possible. Do not interact with suspicious links.</p>
            </div>
            <div className="guidance-item">
              <strong>02 · Remove personal details</strong>
              <p>Do not share account numbers, passwords, OTPs or private information.</p>
            </div>
            <div className="guidance-item">
              <strong>03 · Analyse before saving</strong>
              <p>Use AI analysis to review possible manipulation tactics and supporting evidence before submitting a report.</p>
            </div>
            <div className="guidance-callout">SignalMesh provides preliminary AI-assisted assessments. Findings should be reviewed and are not proof of fraud.</div>
          </aside>
        </div>
      </>
    )
  }

  function renderIntelligence() {
    const high = indicators.filter(item => getIndicatorRisk(item.count) === 'High').length
    const medium = indicators.filter(item => getIndicatorRisk(item.count) === 'Medium').length
    const selectedRisk = selectedIndicator ? getIndicatorRisk(selectedIndicator.count) : 'Low'

    return (
      <>
        <div className="page-heading">
          <div>
            <div className="eyebrow">Indicators & patterns</div>
            <h1>Threat Intelligence</h1>
            <p>Explore signals detected in reports submitted to the SignalMesh backend.</p>
          </div>
          <button className="secondary-button" onClick={() => void loadIndicators()} disabled={loadingIndicators}>
            {loadingIndicators ? 'Refreshing...' : '↻ Refresh'}
          </button>
        </div>

        <div className="metrics-grid compact-metrics">
          <Metric label="Total Indicators" value={String(indicators.length)} detail="Backend-detected signals" icon="⌕" />
          <Metric label="High Frequency" value={String(high)} detail="3 or more occurrences" icon="!" />
          <Metric label="Medium Frequency" value={String(medium)} detail="2 occurrences" icon="◷" />
          <Metric label="Total Matches" value={String(indicators.reduce((sum, item) => sum + item.count, 0))} detail="Signal occurrences" icon="◎" />
        </div>

        <div className="intelligence-layout">
          <section className="panel">
            <PanelHeading title="Indicator explorer" subtitle="Signals retrieved from saved report analysis" />
            <div className="filter-row">
              <input className="search-input" value={search} onChange={event => setSearch(event.target.value)} placeholder="Search indicators..." />
              <select value={indicatorRisk} onChange={event => setIndicatorRisk(event.target.value)}>
                <option>All</option><option>High</option><option>Medium</option><option>Low</option>
              </select>
            </div>

            {indicatorError && <div className="form-error">{indicatorError}</div>}
            {loadingIndicators && <div className="empty-state">Loading backend indicators...</div>}

            {!loadingIndicators && !indicatorError && (
              <div className="indicator-list">
                {filteredIndicators.map(item => (
                  <button
                    key={item.id}
                    className={`indicator-row ${selectedIndicatorId === item.id ? 'selected' : ''}`}
                    onClick={() => setSelectedIndicatorId(item.id)}
                  >
                    <span className="indicator-main">
                      <strong>{item.name}</strong>
                      <small>{item.id} · {item.category} · {item.count} occurrence{item.count === 1 ? '' : 's'}</small>
                    </span>
                    <span className={riskClass(getIndicatorRisk(item.count))}>{getIndicatorRisk(item.count)}</span>
                  </button>
                ))}
                {filteredIndicators.length === 0 && (
                  <div className="empty-state">
                    {indicators.length === 0
                      ? 'No indicators detected yet. Indicators will appear here when submitted reports contain matching signals.'
                      : 'No indicators match these filters.'}
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="panel detail-panel">
            <PanelHeading title="Indicator details" subtitle={selectedIndicator?.id || 'No indicator selected'} />
            {selectedIndicator ? (
              <>
                <div className="detail-value">{selectedIndicator.name}</div>
                <span className={riskClass(selectedRisk)}>{selectedRisk} frequency</span>
                <p className="detail-description">{selectedIndicator.category}</p>
                <div className="detail-stat-grid">
                  <div><small>Occurrences</small><strong>{selectedIndicator.count}</strong></div>
                  <div><small>Category</small><strong>{selectedIndicator.category}</strong></div>
                </div>
                <div className="confidence-track">
                  <div style={{ width: `${Math.min(selectedIndicator.count / Math.max(...indicators.map(item => item.count), 1) * 100, 100)}%` }} />
                </div>
                <div className="evidence-box">
                  <strong>Interpretation</strong>
                  <p>This signal was extracted from analysis of saved reports. Repeated occurrences can help prioritise review, but do not prove fraud.</p>
                </div>
              </>
            ) : (
              <div className="empty-state">Select an indicator to view its details. When no signals have been detected, this panel will remain empty.</div>
            )}
            <div className="chart-footnote">Live backend data · Frequency is not a fraud probability.</div>
          </section>
        </div>
      </>
    )
  }

  function renderInvestigation() {
    const high = investigations.filter(item => item.risk === 'High').length
    const medium = investigations.filter(item => item.risk === 'Medium').length
    const selected = currentCase

    return (
      <>
        <div className="page-heading">
          <div>
            <div className="eyebrow">Threat operations</div>
            <h1>Investigation & Evidence</h1>
            <p>Review reports flagged for further attention by the backend analysis.</p>
          </div>
          <button className="secondary-button" onClick={() => void loadInvestigations()} disabled={loadingInvestigations}>
            {loadingInvestigations ? 'Refreshing...' : '↻ Refresh'}
          </button>
        </div>

        <div className="metrics-grid compact-metrics">
          <Metric label="Total cases" value={String(investigations.length)} detail="High and medium risk reports" icon="◈" />
          <Metric label="High risk" value={String(high)} detail="Backend classification" icon="!" />
          <Metric label="Medium risk" value={String(medium)} detail="Backend classification" icon="◷" />
          <Metric label="Submitted" value={String(investigations.filter(item => item.status === 'Submitted').length)} detail="Awaiting review" icon="▤" />
        </div>

        {investigationError && <div className="form-error">{investigationError}</div>}

        <div className="investigation-layout">
          <section className="panel">
            <PanelHeading title="Investigation queue" subtitle="Select a saved report to inspect its evidence." />
            {loadingInvestigations && <div className="empty-state">Loading investigation reports...</div>}

            {!loadingInvestigations && !investigationError && investigations.map(item => (
              <button
                key={item.id}
                className={`case-row ${selectedCase === item.id ? 'selected' : ''}`}
                onClick={() => setSelectedCase(item.id)}
              >
                <span className="case-id">{item.id}</span>
                <strong>{item.title}</strong>
                <span className="case-meta">
                  <span className={riskClass(item.risk)}>{item.risk}</span>
                  <span className={statusClass(item.status)}>{item.status}</span>
                </span>
              </button>
            ))}

            {!loadingInvestigations && !investigationError && investigations.length === 0 && (
              <div className="empty-state">No high- or medium-risk reports are currently in the investigation queue. New qualifying submissions will appear here.</div>
            )}
          </section>

          <section className="panel case-detail">
            {selected ? (
              <>
                <PanelHeading title={selected.title} subtitle={`${selected.id} · ${selected.type} · ${selected.date}`} />
                <div className="case-meta">
                  <span className={riskClass(selected.risk)}>{selected.risk} risk</span>
                  <span className={statusClass(selected.status)}>{selected.status}</span>
                </div>

                <h4>Submitted content</h4>
                <div className="evidence-box">
                  <p className="report-evidence-content">{selected.content || 'No report content was returned.'}</p>
                </div>

                <div className="detail-stat-grid">
                  <div><small>Detected signals</small><strong>{selected.analysis.signal_count ?? selected.analysis.signals?.length ?? 0}</strong></div>
                  <div><small>Risk classification</small><strong>{selected.risk}</strong></div>
                </div>

                <h4>Analysis summary</h4>
                <div className="evidence-box">
                  <p>{selected.analysis.summary || 'No analysis summary available.'}</p>
                </div>

                <h4>Detected evidence</h4>
                {selected.analysis.signals && selected.analysis.signals.length > 0 ? (
                  <div className="evidence-list">
                    {selected.analysis.signals.map((signal, index) => (
                      <div className="evidence-list-item" key={`${signal.signal}-${index}`}>
                        <span>•</span>
                        <div>
                          <strong>{signal.signal}</strong>
                          <p>{signal.evidence}</p>
                          {signal.source && <small>Source: {signal.source}</small>}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="empty-state">No individual signals were returned for this report.</div>
                )}

                {selected.analysis.disclaimer && (
                  <div className="network-insight">
                    <strong>Important assessment note</strong>
                    <p>{selected.analysis.disclaimer}</p>
                  </div>
                )}

                <div className="chart-footnote">Evidence is from preliminary AI-assisted and rule-based analysis. It is not proof of fraud or a final investigation finding.</div>
              </>
            ) : (
              <div className="empty-state">
                {loadingInvestigations ? 'Waiting for investigation data...' : 'Select a report from the investigation queue to view its evidence.'}
              </div>
            )}
          </section>
        </div>
      </>
    )
  }

  function renderAnalytics() {
    const high = reports.filter(item => item.risk === 'High').length
    const medium = reports.filter(item => item.risk === 'Medium').length
    const low = reports.filter(item => item.risk === 'Low').length

    return (
      <>
        <div className="page-heading">
          <div>
            <div className="eyebrow">Intelligence insights</div>
            <h1>Reports & Analytics</h1>
            <p>Review saved report activity and risk distribution.</p>
          </div>
          <button className="secondary-button" onClick={() => setReportFilter('All')}>Reset filters</button>
        </div>

        <div className="metrics-grid">
          <Metric label="Reports in view" value={String(filteredReports.length)} detail="Saved report list" icon="▤" />
          <Metric label="High risk" value={String(high)} detail="Saved reports" icon="!" />
          <Metric label="Medium risk" value={String(medium)} detail="Saved reports" icon="◷" />
          <Metric label="Low risk" value={String(low)} detail="Saved reports" icon="✓" />
        </div>

        <section className="panel">
          <PanelHeading title="Risk distribution" subtitle="Based on reports retrieved from the backend." />
          <div className="analytics-bars">
            {[
              ['High', high, 'high'],
              ['Medium', medium, 'medium'],
              ['Low', low, 'low'],
            ].map(([label, value, color]) => (
              <div className="analytics-row" key={String(label)}>
                <span>{label}</span>
                <div className="analytics-track">
                  <div className={`analytics-fill fill-${color}`} style={{ width: `${reports.length ? Number(value) / reports.length * 100 : 0}%` }} />
                </div>
                <strong>{value}</strong>
              </div>
            ))}
          </div>
        </section>

        <section className="panel recent-panel">
          <PanelHeading
            title="Report register"
            subtitle="Filter saved reports by risk classification."
            action={
              <select className="table-filter" value={reportFilter} onChange={event => setReportFilter(event.target.value)}>
                <option>All</option><option>High</option><option>Medium</option><option>Low</option>
              </select>
            }
          />
          {loadingReports && <div className="empty-state">Loading saved reports...</div>}
          {reportLoadError && <div className="form-error">{reportLoadError}</div>}
          <ReportTable reports={filteredReports} />
        </section>
      </>
    )
  }

  function renderSettings() {
    return (
      <>
        <div className="page-heading">
          <div>
            <div className="eyebrow">Workspace preferences</div>
            <h1>Settings</h1>
            <p>Manage local application preferences and information.</p>
          </div>
        </div>

        <section className="panel settings-panel">
          <PanelHeading title="Workspace configuration" subtitle="Application information and current connection status." />
          <div className="setting-row">
            <div><strong>Application name</strong><p>Product identity displayed across the workspace.</p></div>
            <span className="setting-value">SignalMesh</span>
          </div>
          <div className="setting-row">
            <div><strong>Environment</strong><p>Current frontend data mode.</p></div>
            <span className="setting-value">{reportLoadError ? 'Connection issue' : loadingReports ? 'Connecting...' : 'Backend connected'}</span>
          </div>
          <div className="setting-row">
            <div><strong>AI engine</strong><p>Local language model used for preliminary analysis.</p></div>
            <span className="setting-value">Ollama · Phi-3</span>
          </div>
          <div className="setting-row">
            <div><strong>Data persistence</strong><p>Submitted reports are stored in the backend database.</p></div>
            <span className="setting-value">SQLite backend</span>
          </div>
          <div className="settings-notice">
            Report submission, retrieval, dashboard statistics, Threat Intelligence, Investigation and Threat Graph use the SignalMesh FastAPI backend. AI analysis uses a local Ollama model.
          </div>
          <button className="primary-button" onClick={() => setSettingsSaved(true)}>Save preferences</button>
          {settingsSaved && <span className="save-confirmation">Demo preference acknowledged.</span>}
        </section>
      </>
    )
  }

  const pageContent: Record<Page, () => ReactNode> = {
    Overview: renderOverview,
    'Submit a Report': renderSubmission,
    'Threat Intelligence': renderIntelligence,
    'Threat Graph': () => (
      <ThreatGraph
        graph={graph}
        loading={loadingGraph}
        error={graphError}
        onRefresh={() => void loadGraph()}
      />
    ),
    Investigation: renderInvestigation,
    'Reports & Analytics': renderAnalytics,
    Settings: renderSettings,
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">S</div>
          <div><strong>SignalMesh</strong><small>COMMUNITY INTELLIGENCE</small></div>
        </div>

        <div className="sidebar-label">WORKSPACE</div>
        <nav className="sidebar-nav">
          {navigation.map(item => (
            <button
              key={item.label}
              className={`nav-item ${activePage === item.label ? 'active' : ''}`}
              onClick={() => setActivePage(item.label)}
            >
              <span className="nav-icon">{item.icon}</span>
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status"><span className="online-dot" />Frontend active</div>
          <div className="profile">
            <div className="profile-avatar">SM</div>
            <div><strong>Workspace</strong><small>Community analyst</small></div>
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">SignalMesh <span>/</span> {activePage}</div>
          <div className="topbar-right">
            <span className="demo-label">AI-ASSISTED ENVIRONMENT</span>
            <span className="topbar-avatar">SM</span>
          </div>
        </header>

        <div className="dashboard-content">
          {pageContent[activePage]()}
          <footer className="app-footer">
            SignalMesh · Community Scam Intelligence Network
            <span>Backend-connected reports, indicators, investigations and threat graph</span>
          </footer>
        </div>
      </main>
    </div>
  )
}

export default App