'use client'

import React, { useState, useEffect, useMemo } from 'react'
import {
    Activity,
    AlertTriangle,
    ShieldAlert,
    CheckCircle2,
    Search,
    Filter,
    RefreshCw,
    Download,
    Cpu,
    Bot,
    ChevronDown,
    ChevronUp,
    FileWarning,
    Layers,
    ArrowUpDown,
    ExternalLink,
    Radio
} from 'lucide-react'

interface FlowRecord {
    flow_id: string
    timestamp: number
    iso_time: string
    proto: string
    src_ip: string
    src_port: number
    dst_ip: string
    dst_port: number
    service: string
    duration: number
    orig_bytes: number
    resp_bytes: number
    total_bytes: number
    orig_pkts: number
    resp_pkts: number
    total_pkts: number
    conn_state: string
    conn_state_desc: string
    history: string
    has_anomaly: boolean
    anomalies: string[]
}

interface AnomalyEvent {
    id: string
    source: string
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
    title: string
    description: string
    timestamp: string
    src_ip?: string
    src_port?: number
    dst_ip?: string
    dst_port?: number
    proto?: string
    category?: string
    metadata?: any
}

interface ScannerSuspect {
    ip: string
    total_flows: number
    unanswered_flows: number
    ratio: number
    bytes_sent: number
}

interface ExtractedFile {
    type: string
    filename?: string
    size?: number
    url?: string
    user_agent?: string
    src_ip?: string
    dst_ip?: string
    is_exe?: boolean
    os?: string
    sections?: string[]
    uses_aslr?: boolean
    uses_dep?: boolean
}

interface FlowDashboardProps {
    fileId: string
    onAskAI?: (prompt: string) => void
}

export default function FlowDashboard({ fileId, onAskAI }: FlowDashboardProps) {
    const [isLoading, setIsLoading] = useState(true)
    const [error, setError] = useState<string | null>(null)
    const [flows, setFlows] = useState<FlowRecord[]>([])
    const [totalFlows, setTotalFlows] = useState(0)
    const [flowStates, setFlowStates] = useState<Record<string, number>>({})
    const [toolsUsed, setToolsUsed] = useState<string[]>([])
    
    // Anomalie & Alert
    const [anomalies, setAnomalies] = useState<AnomalyEvent[]>([])
    const [scannerSuspects, setScannerSuspects] = useState<ScannerSuspect[]>([])
    const [filesExtracted, setFilesExtracted] = useState<ExtractedFile[]>([])

    // Filtri Flussi
    const [searchTerm, setSearchTerm] = useState('')
    const [protoFilter, setProtoFilter] = useState('ALL')
    const [stateFilter, setStateFilter] = useState('ALL')
    const [onlyAnomalies, setOnlyAnomalies] = useState(false)
    const [page, setPage] = useState(1)
    const pageSize = 50

    // Filtri Anomalie
    const [anomalySeverityFilter, setAnomalySeverityFilter] = useState<string>('ALL')
    const [anomalySourceFilter, setAnomalySourceFilter] = useState<string>('ALL')
    const [expandedAnomalyId, setExpandedAnomalyId] = useState<string | null>(null)

    // Tab interna: 'overview' | 'flows' | 'anomalies' | 'artifacts'
    const [activeSubTab, setActiveSubTab] = useState<'overview' | 'flows' | 'anomalies' | 'artifacts'>('overview')

    // Azioni Alert PCAP & AI Context
    const [extractingAnomalyId, setExtractingAnomalyId] = useState<string | null>(null)
    const [downloadingPcapId, setDownloadingPcapId] = useState<string | null>(null)

    useEffect(() => {
        fetchFlowData()
    }, [fileId])

    const fetchFlowData = async () => {
        setIsLoading(true)
        setError(null)
        try {
            // 1. Fetch Flows
            const flowsRes = await fetch(`http://localhost:8000/analyze/${fileId}/flows?offset=0&limit=1000`)
            if (!flowsRes.ok) {
                const err = await flowsRes.json()
                throw new Error(err.detail || 'Errore nel caricamento dei flussi')
            }
            const flowsData = await flowsRes.json()
            setFlows(flowsData.flows || [])
            setTotalFlows(flowsData.total || 0)
            setFlowStates(flowsData.flow_states || {})
            setToolsUsed(flowsData.tools_used || ['Zeek', 'Suricata'])

            // 2. Fetch Anomalies
            const anomRes = await fetch(`http://localhost:8000/analyze/${fileId}/flow_anomalies`)
            if (anomRes.ok) {
                const anomData = await anomRes.json()
                setAnomalies(anomData.anomalies || [])
                setScannerSuspects(anomData.scanner_suspects || [])
                setFilesExtracted(anomData.files_extracted || [])
            }
        } catch (err: any) {
            setError(err.message || 'Errore durante il recupero dei dati di flusso')
        } finally {
            setIsLoading(false)
        }
    }

    // Filtraggio locale dei flussi
    const filteredFlows = useMemo(() => {
        return flows.filter((fl) => {
            if (protoFilter !== 'ALL' && fl.proto !== protoFilter) return false
            if (stateFilter !== 'ALL' && fl.conn_state !== stateFilter) return false
            if (onlyAnomalies && !fl.has_anomaly) return false
            if (searchTerm.trim()) {
                const s = searchTerm.toLowerCase()
                const matches =
                    fl.src_ip.toLowerCase().includes(s) ||
                    fl.dst_ip.toLowerCase().includes(s) ||
                    fl.service.toLowerCase().includes(s) ||
                    fl.conn_state.toLowerCase().includes(s) ||
                    fl.src_port.toString().includes(s) ||
                    fl.dst_port.toString().includes(s) ||
                    fl.anomalies.some((a) => a.toLowerCase().includes(s))
                if (!matches) return false
            }
            return true
        })
    }, [flows, protoFilter, stateFilter, onlyAnomalies, searchTerm])

    // Paginazione
    const paginatedFlows = useMemo(() => {
        const start = (page - 1) * pageSize
        return filteredFlows.slice(start, start + pageSize)
    }, [filteredFlows, page])

    const totalPages = Math.ceil(filteredFlows.length / pageSize) || 1

    // Filtraggio anomalie
    const filteredAnomalies = useMemo(() => {
        return anomalies.filter((a) => {
            if (anomalySeverityFilter !== 'ALL' && a.severity !== anomalySeverityFilter.toLowerCase()) return false
            if (anomalySourceFilter !== 'ALL' && !a.source.toLowerCase().includes(anomalySourceFilter.toLowerCase())) return false
            return true
        })
    }, [anomalies, anomalySeverityFilter, anomalySourceFilter])

    const criticalOrHighCount = useMemo(() => {
        return anomalies.filter(a => a.severity === 'critical' || a.severity === 'high').length
    }, [anomalies])

    const anomalousConnCount = useMemo(() => {
        return flows.filter(f => ['S0', 'REJ', 'RSTO', 'RSTOS0'].includes(f.conn_state)).length
    }, [flows])

    // Badge severità
    const renderSeverityBadge = (severity: string) => {
        switch (severity.toLowerCase()) {
            case 'critical':
                return <span className="px-2 py-0.5 text-xs font-bold uppercase rounded bg-red-600 text-white animate-pulse">Critico</span>
            case 'high':
                return <span className="px-2 py-0.5 text-xs font-semibold uppercase rounded bg-orange-500 text-white">Alto</span>
            case 'medium':
                return <span className="px-2 py-0.5 text-xs font-medium uppercase rounded bg-amber-100 text-amber-800 border border-amber-300">Medio</span>
            case 'low':
                return <span className="px-2 py-0.5 text-xs rounded bg-blue-100 text-blue-800 border border-blue-200">Basso</span>
            default:
                return <span className="px-2 py-0.5 text-xs rounded bg-gray-100 text-gray-700">Info</span>
        }
    }

    // Badge stato connessione Zeek
    const renderStateBadge = (state: string) => {
        let style = 'bg-gray-100 text-gray-700'
        if (state === 'SF') style = 'bg-emerald-50 text-emerald-700 border border-emerald-200'
        else if (state === 'S0') style = 'bg-amber-100 text-amber-800 border border-amber-300 font-semibold'
        else if (state === 'REJ') style = 'bg-red-100 text-red-800 border border-red-300 font-semibold'
        else if (state.startsWith('RST')) style = 'bg-orange-100 text-orange-800 border border-orange-200'
        
        return (
            <span className={`px-2 py-0.5 text-xs rounded font-mono ${style}`} title={state}>
                {state}
            </span>
        )
    }

    const handleAskAIAboutAnomaly = (anom: AnomalyEvent) => {
        if (!onAskAI) return
        const prompt = `Spiega nel dettaglio l'anomalia rilevata da ${anom.source}: "${anom.title}". IP Sorgente: ${anom.src_ip || 'N/A'}, IP Destinazione: ${anom.dst_ip || 'N/A'}. Qual è il rischio di sicurezza e quali azioni di remediation consiglieresti?`
        onAskAI(prompt)
    }

    const handleDownloadAlertPcap = (anom: AnomalyEvent, scope: 'session' | 'host_src' | 'both_ips' = 'session') => {
        const actionKey = `${anom.id}_${scope}`
        setDownloadingPcapId(actionKey)
        const params = new URLSearchParams()
        if (anom.src_ip) params.set('src_ip', anom.src_ip)
        if (anom.dst_ip) params.set('dst_ip', anom.dst_ip)
        if (anom.src_port) params.set('src_port', anom.src_port.toString())
        if (anom.dst_port) params.set('dst_port', anom.dst_port.toString())
        if (anom.proto) params.set('proto', anom.proto)
        params.set('scope', scope)
        params.set('max_packets', '2000')

        const downloadUrl = `http://localhost:8000/analyze/${fileId}/download_slice?${params.toString()}`

        const link = document.createElement('a')
        link.href = downloadUrl
        link.setAttribute('download', '')
        document.body.appendChild(link)
        link.click()
        document.body.removeChild(link)

        setTimeout(() => {
            setDownloadingPcapId(null)
        }, 1500)
    }

    const handleAskAIWithPackets = async (anom: AnomalyEvent) => {
        if (!onAskAI) return
        setExtractingAnomalyId(anom.id)
        try {
            const res = await fetch(`http://localhost:8000/analyze/${fileId}/alert_ai_context`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    file_id: fileId,
                    alert: anom,
                    scope: 'session',
                    max_packets: 25
                })
            })
            if (res.ok) {
                const data = await res.json()
                if (data.prompt) {
                    onAskAI(data.prompt)
                    return
                }
            }
            // Fallback sintetico
            handleAskAIAboutAnomaly(anom)
        } catch (e) {
            console.error('Errore estrazione contesto pacchetti alert:', e)
            handleAskAIAboutAnomaly(anom)
        } finally {
            setExtractingAnomalyId(null)
        }
    }

    if (isLoading) {
        return (
            <div className="card text-center py-20">
                <div className="loading-spinner mb-4 mx-auto" />
                <h3 className="text-lg font-semibold text-anthracite mb-1">Analisi dei Flussi con Zeek e Suricata in corso...</h3>
                <p className="text-sm text-text-secondary">Esecuzione container Docker, correlazione 5-tuple, analisi NIDS ed estrazione anomalie.</p>
            </div>
        )
    }

    if (error) {
        return (
            <div className="card border-red-200 bg-red-50 text-center py-12">
                <AlertTriangle className="w-12 h-12 text-red-500 mx-auto mb-3" />
                <h3 className="text-lg font-semibold text-red-700 mb-2">Errore Analisi dei Flussi</h3>
                <p className="text-sm text-red-600 mb-4">{error}</p>
                <button onClick={fetchFlowData} className="btn btn-primary inline-flex items-center gap-2">
                    <RefreshCw className="w-4 h-4" /> Riprova
                </button>
            </div>
        )
    }

    return (
        <div className="space-y-6">
            {/* Top Bar con Status Motori Docker */}
            <div className="p-4 bg-white border border-border-light rounded-lg shadow-sm flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                    <div className="p-2 bg-primary/10 rounded-lg text-primary">
                        <Activity className="w-6 h-6" />
                    </div>
                    <div>
                        <h2 className="text-lg font-bold text-anthracite flex items-center gap-2">
                            Analisi Avanzata dei Flussi & NIDS
                            <span className="text-xs font-normal px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 flex items-center gap-1">
                                <CheckCircle2 className="w-3 h-3" /> Docker Active
                            </span>
                        </h2>
                        <p className="text-xs text-text-secondary">
                            Ispezione profonda di rete basata su standard industriali
                        </p>
                    </div>
                </div>

                {/* Motori utilizzati */}
                <div className="flex items-center gap-2">
                    <span className="px-3 py-1 bg-slate-900 text-white rounded text-xs font-mono font-semibold flex items-center gap-1.5 shadow-sm">
                        <Cpu className="w-3.5 h-3.5 text-secondary" /> Zeek NSM
                    </span>
                    <span className="px-3 py-1 bg-slate-900 text-white rounded text-xs font-mono font-semibold flex items-center gap-1.5 shadow-sm">
                        <ShieldAlert className="w-3.5 h-3.5 text-red-400" /> Suricata NIDS
                    </span>
                    <button
                        onClick={fetchFlowData}
                        className="btn btn-secondary !py-1 !px-2.5 text-xs flex items-center gap-1 ml-2"
                        title="Aggiorna dati"
                    >
                        <RefreshCw className="w-3.5 h-3.5" />
                    </button>
                </div>
            </div>

            {/* KPI Cards */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="card stat-card border-l-4 border-l-primary">
                    <div className="value">{totalFlows}</div>
                    <div className="label">Flussi Correlati</div>
                    <div className="text-[11px] text-text-secondary mt-1">
                        TCP: {flows.filter(f => f.proto === 'TCP').length} • UDP: {flows.filter(f => f.proto === 'UDP').length}
                    </div>
                </div>

                <div className="card stat-card border-l-4 border-l-amber-500">
                    <div className="value text-amber-600">{anomalousConnCount}</div>
                    <div className="label">Connessioni Anomale / Rifiutate</div>
                    <div className="text-[11px] text-text-secondary mt-1">
                        S0: {flowStates['S0'] || 0} • REJ: {flowStates['REJ'] || 0} • RST: {flowStates['RSTO'] || 0}
                    </div>
                </div>

                <div className="card stat-card border-l-4 border-l-red-500">
                    <div className="value text-red-600">{anomalies.length}</div>
                    <div className="label">Alert & Anomalie IDS</div>
                    <div className="text-[11px] text-text-secondary mt-1">
                        {criticalOrHighCount} ad alta priorità / critiche
                    </div>
                </div>

                <div className="card stat-card border-l-4 border-l-secondary">
                    <div className="value text-secondary">{scannerSuspects.length}</div>
                    <div className="label">Host Sospetti Scanner</div>
                    <div className="text-[11px] text-text-secondary mt-1">
                        {filesExtracted.length} artefatti/file estratti
                    </div>
                </div>
            </div>

            {/* Navigazione Sub-Tabs */}
            <div className="flex border-b border-border-light bg-white rounded-t-lg px-2 pt-2 gap-2">
                <button
                    onClick={() => setActiveSubTab('overview')}
                    className={`px-4 py-2.5 text-sm font-semibold rounded-t-lg transition-all border-b-2 flex items-center gap-2 ${
                        activeSubTab === 'overview'
                            ? 'border-primary text-primary bg-primary/5'
                            : 'border-transparent text-text-secondary hover:text-text-primary'
                    }`}
                >
                    <Activity className="w-4 h-4" /> Panoramica & Threat Feed
                </button>

                <button
                    onClick={() => setActiveSubTab('flows')}
                    className={`px-4 py-2.5 text-sm font-semibold rounded-t-lg transition-all border-b-2 flex items-center gap-2 ${
                        activeSubTab === 'flows'
                            ? 'border-primary text-primary bg-primary/5'
                            : 'border-transparent text-text-secondary hover:text-text-primary'
                    }`}
                >
                    <Layers className="w-4 h-4" /> Registro Flussi ({filteredFlows.length})
                </button>

                <button
                    onClick={() => setActiveSubTab('anomalies')}
                    className={`px-4 py-2.5 text-sm font-semibold rounded-t-lg transition-all border-b-2 flex items-center gap-2 ${
                        activeSubTab === 'anomalies'
                            ? 'border-primary text-primary bg-primary/5'
                            : 'border-transparent text-text-secondary hover:text-text-primary'
                    }`}
                >
                    <ShieldAlert className="w-4 h-4 text-red-500" /> Allarmi & Anomalie ({anomalies.length})
                </button>

                {filesExtracted.length > 0 && (
                    <button
                        onClick={() => setActiveSubTab('artifacts')}
                        className={`px-4 py-2.5 text-sm font-semibold rounded-t-lg transition-all border-b-2 flex items-center gap-2 ${
                            activeSubTab === 'artifacts'
                                ? 'border-primary text-primary bg-primary/5'
                                : 'border-transparent text-text-secondary hover:text-text-primary'
                        }`}
                    >
                        <FileWarning className="w-4 h-4 text-orange-500" /> File & Artefatti ({filesExtracted.length})
                    </button>
                )}
            </div>

            {/* SUB-TAB 1: OVERVIEW */}
            {activeSubTab === 'overview' && (
                <div className="space-y-6">
                    {/* Allarmi Critici Evidenziati */}
                    {anomalies.length > 0 && (
                        <div className="card border-red-200 bg-red-50/40">
                            <div className="flex items-center justify-between mb-3">
                                <h3 className="text-base font-bold text-red-900 flex items-center gap-2">
                                    <ShieldAlert className="w-5 h-5 text-red-600" />
                                    Minacce & Alert Rilevati in Tempo Reale
                                </h3>
                                <button
                                    onClick={() => setActiveSubTab('anomalies')}
                                    className="text-xs text-red-700 hover:text-red-900 font-semibold underline"
                                >
                                    Visualizza tutti ({anomalies.length})
                                </button>
                            </div>

                            <div className="space-y-2.5">
                                {anomalies.slice(0, 4).map((anom) => (
                                    <div
                                        key={anom.id}
                                        className="p-3 bg-white rounded border border-red-200/80 shadow-sm flex flex-col md:flex-row md:items-center justify-between gap-2"
                                    >
                                        <div className="flex items-start gap-3">
                                            <div className="mt-0.5">{renderSeverityBadge(anom.severity)}</div>
                                            <div>
                                                <p className="font-semibold text-sm text-anthracite">
                                                    {anom.title}
                                                    <span className="ml-2 text-xs font-normal text-text-secondary font-mono">
                                                        [{anom.source}]
                                                    </span>
                                                </p>
                                                <p className="text-xs text-text-secondary mt-0.5">{anom.description}</p>
                                                {anom.src_ip && (
                                                    <p className="text-[11px] font-mono text-primary mt-1">
                                                        {anom.src_ip}{anom.src_port ? `:${anom.src_port}` : ''} → {anom.dst_ip}{anom.dst_port ? `:${anom.dst_port}` : ''}
                                                    </p>
                                                )}
                                            </div>
                                        </div>

                                        {onAskAI && (
                                            <button
                                                onClick={() => handleAskAIAboutAnomaly(anom)}
                                                className="btn btn-secondary !py-1 !px-2.5 text-xs flex items-center gap-1.5 self-start md:self-center shrink-0 text-primary border-primary/30 hover:bg-primary/5"
                                            >
                                                <Bot className="w-3.5 h-3.5" /> Analizza con IA
                                            </button>
                                        )}
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* Griglia Scanners e Connessioni Zeek */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        {/* Scanner Sospetti */}
                        <div className="card">
                            <h3 className="text-base font-bold text-anthracite mb-3 flex items-center gap-2">
                                <Radio className="w-4 h-4 text-primary" />
                                Host Sospetti Scanner (Pattern S0)
                            </h3>
                            {scannerSuspects.length === 0 ? (
                                <p className="text-sm text-text-secondary py-4 text-center">Nessun pattern di port-scanning aggressivo rilevato.</p>
                            ) : (
                                <div className="space-y-2">
                                    {scannerSuspects.slice(0, 5).map((sc, i) => (
                                        <div key={i} className="p-2.5 bg-gray-50 border border-border-light rounded flex items-center justify-between">
                                            <div>
                                                <span className="font-mono text-sm font-bold text-primary">{sc.ip}</span>
                                                <p className="text-xs text-text-secondary">
                                                    {sc.unanswered_flows} tentativi falliti su {sc.total_flows} flussi
                                                </p>
                                            </div>
                                            <div className="text-right">
                                                <span className="px-2 py-0.5 text-xs font-bold rounded bg-amber-100 text-amber-800">
                                                    {(sc.ratio * 100).toFixed(0)}% S0
                                                </span>
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            )}
                        </div>

                        {/* Breakdown Stati Connessione Zeek */}
                        <div className="card">
                            <h3 className="text-base font-bold text-anthracite mb-3 flex items-center gap-2">
                                <Layers className="w-4 h-4 text-primary" />
                                Stati di Connessione Zeek (conn_state)
                            </h3>
                            <div className="space-y-2">
                                {Object.entries(flowStates)
                                    .sort((a, b) => b[1] - a[1])
                                    .slice(0, 5)
                                    .map(([state, count]) => (
                                        <div key={state} className="flex items-center justify-between p-2 rounded bg-gray-50 border border-border-light">
                                            <div className="flex items-center gap-2">
                                                {renderStateBadge(state)}
                                                <span className="text-xs text-text-secondary">
                                                    {state === 'SF' && 'Completata regolarmente'}
                                                    {state === 'S0' && 'Nessuna risposta (probabile scan)'}
                                                    {state === 'REJ' && 'Rifiutata dall\'host remoto'}
                                                    {state === 'RSTO' && 'Resettata dall\'originatore'}
                                                    {state === 'S1' && 'Aperta, non chiusa nel capture'}
                                                </span>
                                            </div>
                                            <span className="font-mono text-sm font-semibold text-anthracite">
                                                {count} ({((count / totalFlows) * 100).toFixed(1)}%)
                                            </span>
                                        </div>
                                    ))}
                            </div>
                        </div>
                    </div>
                </div>
            )}

            {/* SUB-TAB 2: REGISTRO FLUSSI */}
            {activeSubTab === 'flows' && (
                <div className="card space-y-4">
                    {/* Barra Filtri Flussi */}
                    <div className="flex flex-wrap items-center justify-between gap-3 p-3 bg-gray-50 rounded-lg border border-border-light">
                        <div className="flex items-center gap-2 flex-1 min-w-[240px]">
                            <Search className="w-4 h-4 text-text-secondary" />
                            <input
                                type="text"
                                placeholder="Filtra per IP, porta, servizio o anomalia..."
                                value={searchTerm}
                                onChange={(e) => {
                                    setSearchTerm(e.target.value)
                                    setPage(1)
                                }}
                                className="w-full text-xs px-2.5 py-1.5 border border-border-light rounded bg-white focus:outline-none focus:border-primary"
                            />
                        </div>

                        <div className="flex items-center gap-2 flex-wrap">
                            <select
                                value={protoFilter}
                                onChange={(e) => {
                                    setProtoFilter(e.target.value)
                                    setPage(1)
                                }}
                                className="text-xs px-2 py-1.5 border border-border-light rounded bg-white"
                            >
                                <option value="ALL">Tutti i Protocolli</option>
                                <option value="TCP">Solo TCP</option>
                                <option value="UDP">Solo UDP</option>
                                <option value="ICMP">Solo ICMP</option>
                            </select>

                            <select
                                value={stateFilter}
                                onChange={(e) => {
                                    setStateFilter(e.target.value)
                                    setPage(1)
                                }}
                                className="text-xs px-2 py-1.5 border border-border-light rounded bg-white"
                            >
                                <option value="ALL">Tutti gli Stati</option>
                                <option value="SF">SF (Normale)</option>
                                <option value="S0">S0 (Scan/No Reply)</option>
                                <option value="REJ">REJ (Rifiutato)</option>
                                <option value="RSTO">RSTO (Reset)</option>
                            </select>

                            <label className="flex items-center gap-1.5 text-xs text-text-secondary cursor-pointer bg-white px-2.5 py-1.5 border border-border-light rounded">
                                <input
                                    type="checkbox"
                                    checked={onlyAnomalies}
                                    onChange={(e) => {
                                        setOnlyAnomalies(e.target.checked)
                                        setPage(1)
                                    }}
                                    className="rounded text-primary"
                                />
                                <span>Solo Anomalie</span>
                            </label>
                        </div>
                    </div>

                    {/* Tabella Flussi */}
                    <div className="overflow-x-auto border border-border-light rounded-lg">
                        <table className="w-full text-left text-xs">
                            <thead className="bg-gray-100 text-text-secondary uppercase text-[10px] tracking-wider border-b border-border-light">
                                <tr>
                                    <th className="p-2.5">Stato Zeek</th>
                                    <th className="p-2.5">Timestamp</th>
                                    <th className="p-2.5">Proto / Servizio</th>
                                    <th className="p-2.5">Sorgente</th>
                                    <th className="p-2.5">Destinazione</th>
                                    <th className="p-2.5">Durata</th>
                                    <th className="p-2.5">Byte (Orig / Resp)</th>
                                    <th className="p-2.5">Anomalie</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-border-light bg-white font-mono">
                                {paginatedFlows.length === 0 ? (
                                    <tr>
                                        <td colSpan={8} className="p-6 text-center text-text-secondary font-sans">
                                            Nessun flusso corrisponde ai filtri selezionati.
                                        </td>
                                    </tr>
                                ) : (
                                    paginatedFlows.map((fl) => (
                                        <tr key={fl.flow_id} className={`hover:bg-blue-50/30 transition-colors ${fl.has_anomaly ? 'bg-amber-50/20' : ''}`}>
                                            <td className="p-2.5 whitespace-nowrap">
                                                {renderStateBadge(fl.conn_state)}
                                            </td>
                                            <td className="p-2.5 whitespace-nowrap text-text-secondary text-[11px]">
                                                {fl.iso_time || fl.timestamp.toFixed(2)}
                                            </td>
                                            <td className="p-2.5 whitespace-nowrap">
                                                <span className="font-semibold text-anthracite">{fl.proto}</span>
                                                {fl.service !== '-' && (
                                                    <span className="ml-1 px-1.5 py-0.2 text-[10px] rounded bg-primary/10 text-primary">
                                                        {fl.service}
                                                    </span>
                                                )}
                                            </td>
                                            <td className="p-2.5 whitespace-nowrap text-primary">
                                                {fl.src_ip}:{fl.src_port}
                                            </td>
                                            <td className="p-2.5 whitespace-nowrap text-anthracite">
                                                {fl.dst_ip}:{fl.dst_port}
                                            </td>
                                            <td className="p-2.5 whitespace-nowrap text-text-secondary">
                                                {fl.duration}s
                                            </td>
                                            <td className="p-2.5 whitespace-nowrap text-text-secondary">
                                                {fl.orig_bytes} / {fl.resp_bytes} B
                                            </td>
                                            <td className="p-2.5 font-sans">
                                                {fl.anomalies.length > 0 ? (
                                                    <span className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-red-100 text-red-800">
                                                        {fl.anomalies[0]}
                                                    </span>
                                                ) : (
                                                    <span className="text-text-secondary text-[11px]">-</span>
                                                )}
                                            </td>
                                        </tr>
                                    ))
                                )}
                            </tbody>
                        </table>
                    </div>

                    {/* Paginazione */}
                    <div className="flex items-center justify-between text-xs text-text-secondary pt-2">
                        <span>
                            Mostrati {paginatedFlows.length} di {filteredFlows.length} flussi (Totale: {totalFlows})
                        </span>
                        <div className="flex items-center gap-2">
                            <button
                                onClick={() => setPage((p) => Math.max(1, p - 1))}
                                disabled={page === 1}
                                className="btn btn-secondary !py-1 !px-2.5 disabled:opacity-40"
                            >
                                Precedente
                            </button>
                            <span className="font-semibold text-anthracite">
                                {page} / {totalPages}
                            </span>
                            <button
                                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                                disabled={page >= totalPages}
                                className="btn btn-secondary !py-1 !px-2.5 disabled:opacity-40"
                            >
                                Successivo
                            </button>
                        </div>
                    </div>
                </div>
            )}

            {/* SUB-TAB 3: ALLARMI & ANOMALIE DETTAGLIATE */}
            {activeSubTab === 'anomalies' && (
                <div className="space-y-4">
                    {/* Barra Filtri Anomalie */}
                    <div className="flex flex-wrap items-center justify-between gap-3 p-3 bg-white rounded-lg border border-border-light shadow-sm">
                        <div className="flex items-center gap-2">
                            <span className="text-xs font-semibold text-anthracite">Filtra per Severità:</span>
                            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
                                <button
                                    key={sev}
                                    onClick={() => setAnomalySeverityFilter(sev)}
                                    className={`px-2.5 py-1 text-xs rounded transition-colors ${
                                        anomalySeverityFilter === sev
                                            ? 'bg-primary text-white font-semibold'
                                            : 'bg-gray-100 text-text-secondary hover:bg-gray-200'
                                    }`}
                                >
                                    {sev}
                                </button>
                            ))}
                        </div>

                        <div className="flex items-center gap-2">
                            <span className="text-xs font-semibold text-anthracite">Sorgente:</span>
                            <select
                                value={anomalySourceFilter}
                                onChange={(e) => setAnomalySourceFilter(e.target.value)}
                                className="text-xs px-2.5 py-1 border border-border-light rounded bg-white"
                            >
                                <option value="ALL">Tutte le Sorgenti</option>
                                <option value="Zeek Weird">Zeek Weird</option>
                                <option value="Zeek Notice">Zeek Notice</option>
                                <option value="Suricata">Suricata NIDS</option>
                                <option value="File">Ispezione File / PE</option>
                            </select>
                        </div>
                    </div>

                    {/* Lista Card Anomalie */}
                    {filteredAnomalies.length === 0 ? (
                        <div className="card text-center py-12">
                            <CheckCircle2 className="w-10 h-10 text-emerald-500 mx-auto mb-2" />
                            <p className="text-sm font-semibold text-anthracite">Nessun allarme o anomalia rilevata con i filtri correnti.</p>
                        </div>
                    ) : (
                        <div className="space-y-3">
                            {filteredAnomalies.map((anom) => {
                                const isExpanded = expandedAnomalyId === anom.id
                                return (
                                    <div
                                        key={anom.id}
                                        className="card border-border-light hover:border-primary/40 transition-all p-4 space-y-3"
                                    >
                                        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
                                            <div className="flex items-center gap-3">
                                                {renderSeverityBadge(anom.severity)}
                                                <span className="px-2 py-0.5 text-xs font-mono rounded bg-slate-100 text-slate-800 font-semibold border border-slate-200">
                                                    {anom.source}
                                                </span>
                                                <h4 className="font-bold text-sm text-anthracite">{anom.title}</h4>
                                            </div>

                                            <div className="flex flex-wrap items-center gap-2">
                                                {/* Download PCAP Sessione */}
                                                <button
                                                    onClick={() => handleDownloadAlertPcap(anom, 'session')}
                                                    disabled={downloadingPcapId === `${anom.id}_session`}
                                                    className="btn btn-secondary !py-1 !px-2.5 text-xs flex items-center gap-1.5 bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-300 shadow-sm"
                                                    title="Scarica file PCAP ritagliato contenente esclusivamente i pacchetti di questa specifica sessione"
                                                >
                                                    <Download className="w-3.5 h-3.5 text-primary" />
                                                    {downloadingPcapId === `${anom.id}_session` ? 'Estrazione...' : 'PCAP Sessione'}
                                                </button>

                                                {/* Download PCAP Host (se c'è un src_ip) */}
                                                {anom.src_ip && (
                                                    <button
                                                        onClick={() => handleDownloadAlertPcap(anom, 'host_src')}
                                                        disabled={downloadingPcapId === `${anom.id}_host_src`}
                                                        className="btn btn-secondary !py-1 !px-2 text-xs flex items-center gap-1 text-text-secondary hover:text-anthracite border-border-light"
                                                        title={`Scarica file PCAP con tutto il traffico generato o ricevuto dall'host ${anom.src_ip}`}
                                                    >
                                                        <Download className="w-3.5 h-3.5 text-slate-400" /> PCAP Host
                                                    </button>
                                                )}

                                                {/* Indaga con IA (con pacchetti reali estratti) */}
                                                {onAskAI && (
                                                    <button
                                                        onClick={() => handleAskAIWithPackets(anom)}
                                                        disabled={extractingAnomalyId === anom.id}
                                                        className="btn btn-secondary !py-1 !px-2.5 text-xs flex items-center gap-1.5 bg-primary/10 hover:bg-primary/20 text-primary border-primary/30 font-medium"
                                                        title="Estrae i pacchetti raw della sessione e li invia direttamente all'assistente IA come evidenza forense"
                                                    >
                                                        <Bot className="w-3.5 h-3.5 text-primary" />
                                                        {extractingAnomalyId === anom.id ? 'Estrazione Pacchetti...' : 'Indaga con IA'}
                                                    </button>
                                                )}

                                                {/* Espandi Dettagli */}
                                                <button
                                                    onClick={() => setExpandedAnomalyId(isExpanded ? null : anom.id)}
                                                    className="btn btn-secondary !py-1 !px-2 text-xs flex items-center gap-1 text-text-secondary"
                                                    title="Visualizza output grezzo JSON dell'engine IDS"
                                                >
                                                    {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                                                </button>
                                            </div>
                                        </div>

                                        <p className="text-xs text-text-secondary leading-relaxed">{anom.description}</p>

                                        {/* Metadati Chiave */}
                                        <div className="flex flex-wrap items-center gap-4 text-xs font-mono text-text-secondary pt-1 border-t border-border-light/60">
                                            {anom.src_ip && (
                                                <span>
                                                    <strong className="text-anthracite">Src:</strong> {anom.src_ip}{anom.src_port ? `:${anom.src_port}` : ''}
                                                </span>
                                            )}
                                            {anom.dst_ip && (
                                                <span>
                                                    <strong className="text-anthracite">Dst:</strong> {anom.dst_ip}{anom.dst_port ? `:${anom.dst_port}` : ''}
                                                </span>
                                            )}
                                            {anom.category && (
                                                <span>
                                                    <strong className="text-anthracite">Cat:</strong> {anom.category}
                                                </span>
                                            )}
                                            {anom.timestamp && (
                                                <span>
                                                    <strong className="text-anthracite">Time:</strong> {anom.timestamp}
                                                </span>
                                            )}
                                        </div>

                                        {/* Vista Dettagliata JSON espandibile & Azioni Forensi */}
                                        {isExpanded && (
                                            <div className="mt-3 space-y-3">
                                                <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg text-xs space-y-2">
                                                    <div className="font-semibold text-slate-800 flex items-center justify-between">
                                                        <span>🔬 Strumenti di Triage Forense per questo Alert:</span>
                                                        <span className="text-[10px] text-slate-500 font-mono">Filtro automatico Wireshark/Tshark</span>
                                                    </div>
                                                    <div className="flex flex-wrap items-center gap-2 pt-1">
                                                        <button
                                                            onClick={() => handleDownloadAlertPcap(anom, 'session')}
                                                            className="btn btn-secondary !py-1 !px-2.5 text-xs flex items-center gap-1 bg-white hover:bg-slate-100 text-slate-800 border-slate-300"
                                                        >
                                                            <Download className="w-3.5 h-3.5 text-primary" /> Scarica PCAP Sessione 5-Tuple
                                                        </button>
                                                        {anom.src_ip && (
                                                            <button
                                                                onClick={() => handleDownloadAlertPcap(anom, 'host_src')}
                                                                className="btn btn-secondary !py-1 !px-2.5 text-xs flex items-center gap-1 bg-white hover:bg-slate-100 text-slate-800 border-slate-300"
                                                            >
                                                                <Download className="w-3.5 h-3.5 text-slate-600" /> Scarica Tutto il PCAP dell'Host ({anom.src_ip})
                                                            </button>
                                                        )}
                                                        {anom.src_ip && anom.dst_ip && (
                                                            <button
                                                                onClick={() => handleDownloadAlertPcap(anom, 'both_ips')}
                                                                className="btn btn-secondary !py-1 !px-2.5 text-xs flex items-center gap-1 bg-white hover:bg-slate-100 text-slate-800 border-slate-300"
                                                            >
                                                                <Download className="w-3.5 h-3.5 text-slate-600" /> Scarica PCAP tra {anom.src_ip} e {anom.dst_ip} (tutte le porte)
                                                            </button>
                                                        )}
                                                        {onAskAI && (
                                                            <button
                                                                onClick={() => handleAskAIWithPackets(anom)}
                                                                className="btn btn-primary !py-1 !px-2.5 text-xs flex items-center gap-1"
                                                            >
                                                                <Bot className="w-3.5 h-3.5" /> Invia Pacchetti a Chat IA
                                                            </button>
                                                        )}
                                                    </div>
                                                </div>

                                                {anom.metadata && (
                                                    <div className="p-3 bg-slate-900 rounded-lg text-slate-200 text-xs font-mono overflow-x-auto">
                                                        <div className="text-[10px] text-slate-400 uppercase tracking-wider mb-1">Dati Grezzi (Engine Raw Output):</div>
                                                        <pre className="text-[11px] leading-relaxed">
                                                            {JSON.stringify(anom.metadata, null, 2)}
                                                        </pre>
                                                    </div>
                                                )}
                                            </div>
                                        )}
                                    </div>
                                )
                            })}
                        </div>
                    )}
                </div>
            )}

            {/* SUB-TAB 4: FILE ED ESEGUIBILI ESTRATTI */}
            {activeSubTab === 'artifacts' && (
                <div className="space-y-4">
                    <div className="p-4 bg-orange-50/50 border border-orange-200 rounded-lg">
                        <h3 className="font-bold text-sm text-orange-950 flex items-center gap-2 mb-1">
                            <FileWarning className="w-5 h-5 text-orange-600" />
                            Artefatti e File Trasferiti in Rete
                        </h3>
                        <p className="text-xs text-orange-900/80">
                            Zeek e Suricata hanno analizzato i flussi alla ricerca di payload binari, eseguibili Windows PE o download HTTP sospetti.
                        </p>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        {filesExtracted.map((item, idx) => (
                            <div key={idx} className="card border-border-light p-4 space-y-2">
                                <div className="flex items-center justify-between">
                                    <span className="px-2 py-0.5 text-xs font-bold rounded bg-slate-800 text-white font-mono">
                                        {item.type}
                                    </span>
                                    {item.filename?.endsWith('.exe') && (
                                        <span className="px-2 py-0.5 text-xs font-bold rounded bg-red-600 text-white uppercase animate-pulse">
                                            Binary Executable
                                        </span>
                                    )}
                                </div>

                                {item.filename && (
                                    <p className="text-sm font-bold text-anthracite font-mono">
                                        {item.filename} {item.size ? `(${item.size} B)` : ''}
                                    </p>
                                )}

                                {item.url && (
                                    <p className="text-xs text-text-secondary font-mono truncate" title={item.url}>
                                        URL: {item.url}
                                    </p>
                                )}

                                {item.user_agent && (
                                    <p className="text-xs text-text-secondary">
                                        <strong className="text-anthracite">User-Agent:</strong> {item.user_agent}
                                    </p>
                                )}

                                {item.os && (
                                    <div className="text-xs text-text-secondary space-y-1 font-mono pt-2 border-t border-border-light">
                                        <p>OS Target: {item.os}</p>
                                        <p>Protezioni: ASLR={String(item.uses_aslr)} • DEP={String(item.uses_dep)}</p>
                                        {item.sections && <p>Sezioni: {item.sections.join(', ')}</p>}
                                    </div>
                                )}
                            </div>
                        ))}
                    </div>
                </div>
            )}
        </div>
    )
}
