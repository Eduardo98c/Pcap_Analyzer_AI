'use client'

import { useState, useEffect } from 'react'
import { useRouter } from 'next/navigation'
import Link from 'next/link'
import {
    ArrowLeft,
    Shield,
    Table,
    BarChart3,
    MessageSquare,
    FileCode,
    RefreshCw,
    Download,
    Activity,
    Layers
} from 'lucide-react'
import PacketTable from '@/components/PacketTable'
import HexViewer from '@/components/HexViewer'
import HostChart from '@/components/HostChart'
import AIChat from '@/components/AIChat'
import ForensicDashboard from '@/components/ForensicDashboard'
import FlowDashboard from '@/components/FlowDashboard'

interface AnalysisData {
    file_id: string
    filename: string
    level: string
}

interface Packet {
    frame_number: number
    timestamp: string
    eth_src: string
    eth_dst: string
    ip_src: string
    ip_dst: string
    protocol: string
    length: number
    src_port?: number
    dst_port?: number
    session_id?: string
    tcp_flags?: string
    payload_hex?: string
    payload_ascii?: string
}

interface TopPort {
    port: string
    count: number
}

interface AnalysisResult {
    file_name: string
    file_size: number
    total_packets: number
    analysis_level: string
    packets: Packet[]
    host_stats: any[]
    protocol_distribution: Record<string, number>
    top_src_ports?: TopPort[]
    top_dst_ports?: TopPort[]
    sessions?: any[]
}

type TabType = 'flows' | 'table' | 'stats' | 'forensics' | 'ai' | 'hex'

export default function AnalysisPage() {
    const router = useRouter()
    const [analysisData, setAnalysisData] = useState<AnalysisData | null>(null)
    const [result, setResult] = useState<AnalysisResult | null>(null)
    const [isLoading, setIsLoading] = useState(true)
    const [error, setError] = useState<string | null>(null)
    const [activeTab, setActiveTab] = useState<TabType>('table')
    const [selectedPacket, setSelectedPacket] = useState<Packet | null>(null)
    const [aiPrompt, setAiPrompt] = useState<string>('')

    useEffect(() => {
        // Load analysis data from sessionStorage
        const stored = sessionStorage.getItem('pcap_analysis')
        if (!stored) {
            router.push('/')
            return
        }

        const data: AnalysisData = JSON.parse(stored)
        setAnalysisData(data)
        if (data.level === 'flow') {
            setActiveTab('flows')
        }
        runAnalysis(data)
    }, [router])

    const runAnalysis = async (data: AnalysisData) => {
        setIsLoading(true)
        setError(null)

        try {
            const response = await fetch('http://localhost:8000/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    file_id: data.file_id,
                    level: data.level,
                }),
            })

            if (!response.ok) {
                const err = await response.json()
                throw new Error(err.detail || 'Errore durante l\'analisi')
            }

            const result: AnalysisResult = await response.json()
            setResult(result)
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Errore sconosciuto')
        } finally {
            setIsLoading(false)
        }
    }

    const handlePacketSelect = (packet: Packet) => {
        setSelectedPacket(packet)
        if (packet.payload_hex || packet.payload_ascii) {
            setActiveTab('hex')
        }
    }

    const exportJson = () => {
        if (!result) return
        const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' })
        const url = URL.createObjectURL(blob)
        const a = document.createElement('a')
        a.href = url
        a.download = `analysis_${analysisData?.filename || 'result'}.json`
        a.click()
        URL.revokeObjectURL(url)
    }

    const tabs = [
        { id: 'flows' as TabType, label: 'Flussi & IDS (Zeek + Suricata)', icon: Layers },
        { id: 'table' as TabType, label: 'Pacchetti', icon: Table },
        { id: 'stats' as TabType, label: 'Statistiche', icon: BarChart3 },
        { id: 'forensics' as TabType, label: 'Forensics & Viz', icon: Activity },
        { id: 'ai' as TabType, label: 'Analisi IA', icon: MessageSquare },
        { id: 'hex' as TabType, label: 'Payload', icon: FileCode },
    ]

    return (
        <div className="min-h-screen flex flex-col">
            {/* Header */}
            <header className="p-4 border-b border-border-light bg-white/90 backdrop-blur-sm sticky top-0 z-10">
                <div className="flex items-center justify-between max-w-7xl mx-auto">
                    <div className="flex items-center gap-4">
                        <Link href="/" className="flex items-center gap-2 text-text-secondary hover:text-primary">
                            <ArrowLeft className="w-4 h-4" />
                            <span className="text-sm">Indietro</span>
                        </Link>
                        <div className="h-6 w-px bg-border-light" />
                        <div className="flex items-center gap-2">
                            <Shield className="w-5 h-5 text-primary" />
                            <span className="font-semibold text-anthracite">Pcap Analyzer</span>
                        </div>
                    </div>

                    {result && (
                        <div className="flex items-center gap-4">
                            <span className="text-sm text-text-secondary">
                                {analysisData?.filename} • {result.total_packets} {result.analysis_level === 'smart' ? 'pacchetti alert' : 'pacchetti'}
                            </span>
                            <button
                                onClick={() => analysisData && runAnalysis(analysisData)}
                                className="btn btn-secondary !py-2 !px-3 flex items-center gap-2"
                                disabled={isLoading}
                            >
                                <RefreshCw className={`w-4 h-4 ${isLoading ? 'animate-spin' : ''}`} />
                            </button>
                            <button
                                onClick={exportJson}
                                className="btn btn-secondary !py-2 !px-3 flex items-center gap-2"
                            >
                                <Download className="w-4 h-4" />
                                Export
                            </button>
                        </div>
                    )}
                </div>
            </header>

            {/* Main Content */}
            <main className="flex-1 max-w-7xl mx-auto w-full p-6">
                {isLoading ? (
                    <div className="flex flex-col items-center justify-center py-20">
                        <div className="loading-spinner mb-4" />
                        <p className="text-text-secondary">Analisi in corso...</p>
                        <p className="text-sm text-text-secondary mt-1">
                            Livello: {analysisData?.level?.toUpperCase()} {analysisData?.level === 'smart' && '(Zeek Fast Alert Indexing)'}
                        </p>
                    </div>
                ) : error ? (
                    <div className="card border-red-200 bg-red-50 text-center py-12">
                        <p className="text-red-600 font-medium mb-2">Errore durante l'analisi</p>
                        <p className="text-red-500 text-sm">{error}</p>
                        <button
                            onClick={() => analysisData && runAnalysis(analysisData)}
                            className="btn btn-primary mt-4"
                        >
                            Riprova
                        </button>
                    </div>
                ) : result ? (
                    <>
                        {/* Banner Informativo Analisi Rapida Zeek */}
                        {result.analysis_level === 'smart' && (
                            <div className="mb-6 p-4 bg-primary/5 border border-primary/20 rounded-lg flex items-center justify-between">
                                <div className="flex items-center gap-3">
                                    <div className="p-2 bg-primary/10 rounded-md text-primary font-bold text-xs">
                                        ZEEK FAST
                                    </div>
                                    <div>
                                        <p className="text-sm font-semibold text-text-primary">
                                            Analisi Rapida con Indicizzazione Alert Zeek
                                        </p>
                                        <p className="text-xs text-text-secondary">
                                            Esecuzione ultra-veloce su container Docker: sono stati estratti dal PCAP esclusivamente i pacchetti legati agli alert e anomalie di Zeek.
                                        </p>
                                    </div>
                                </div>
                                <span className="text-xs font-mono px-2.5 py-1 bg-white border border-border-light rounded text-primary font-medium">
                                    Durata &le; 60s
                                </span>
                            </div>
                        )}

                        {/* Stats Summary */}
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                            <div className="card stat-card">
                                <div className="value">{result.total_packets}</div>
                                <div className="label">
                                    {result.analysis_level === 'smart' ? 'Pacchetti Alert (Indicizzati)' : 'Pacchetti Totali'}
                                </div>
                            </div>
                            <div className="card stat-card">
                                <div className="value">{result.host_stats.length}</div>
                                <div className="label">Host Unici</div>
                            </div>
                            <div className="card stat-card">
                                <div className="value">{Object.keys(result.protocol_distribution).length}</div>
                                <div className="label">Protocolli</div>
                            </div>
                            <div className="card stat-card">
                                <div className="value">
                                    {(result.file_size / 1024).toFixed(1)} KB
                                </div>
                                <div className="label">Dimensione File</div>
                            </div>
                        </div>

                        {/* Tabs */}
                        <div className="flex border-b border-border-light mb-6">
                            {tabs.map((tab) => (
                                <button
                                    key={tab.id}
                                    onClick={() => setActiveTab(tab.id)}
                                    className={`flex items-center gap-2 px-4 py-3 border-b-2 transition-colors ${activeTab === tab.id
                                        ? 'border-primary text-primary'
                                        : 'border-transparent text-text-secondary hover:text-text-primary'
                                        }`}
                                >
                                    <tab.icon className="w-4 h-4" />
                                    {tab.label}
                                </button>
                            ))}
                        </div>

                        {/* Tab Content */}
                        <div className="min-h-[500px]">
                            <div className={activeTab === 'flows' ? 'block' : 'hidden'}>
                                {analysisData && (
                                    <FlowDashboard
                                        fileId={analysisData.file_id}
                                        onAskAI={(prompt) => {
                                            setAiPrompt(prompt)
                                            setActiveTab('ai')
                                        }}
                                    />
                                )}
                            </div>

                            <div className={activeTab === 'table' ? 'block' : 'hidden'}>
                                <PacketTable
                                    fileId={analysisData?.file_id}
                                    packets={result.packets}
                                    onPacketSelect={handlePacketSelect}
                                    selectedPacket={selectedPacket}
                                    level={result.analysis_level}
                                />
                            </div>

                            <div className={activeTab === 'stats' ? 'block' : 'hidden'}>
                                <HostChart
                                    hostStats={result.host_stats}
                                    protocolDistribution={result.protocol_distribution}
                                    topSrcPorts={result.top_src_ports}
                                    topDstPorts={result.top_dst_ports}
                                />
                            </div>

                            <div className={activeTab === 'forensics' ? 'block' : 'hidden'}>
                                {analysisData && <ForensicDashboard fileId={analysisData.file_id} />}
                            </div>

                            <div className={activeTab === 'ai' ? 'block' : 'hidden'}>
                                {analysisData && (
                                    <div className="max-w-3xl">
                                        <AIChat fileId={analysisData.file_id} initialPrompt={aiPrompt} />
                                    </div>
                                )}
                            </div>

                            <div className={activeTab === 'hex' ? 'block' : 'hidden'}>
                                {selectedPacket ? (
                                    <div>
                                        <div className="mb-4 p-4 bg-gray-50 rounded-lg">
                                            <p className="text-sm text-text-secondary mb-1">
                                                Pacchetto #{selectedPacket.frame_number}
                                            </p>
                                            <p className="font-mono text-sm">
                                                {selectedPacket.ip_src}:{selectedPacket.src_port} →{' '}
                                                {selectedPacket.ip_dst}:{selectedPacket.dst_port}
                                            </p>
                                        </div>
                                        <HexViewer
                                            hexData={selectedPacket.payload_hex || ''}
                                            asciiData={selectedPacket.payload_ascii || ''}
                                        />
                                    </div>
                                ) : (
                                    <div className="text-center py-12 text-text-secondary">
                                        <FileCode className="w-12 h-12 mx-auto mb-3 opacity-50" />
                                        <p>Seleziona un pacchetto dalla tabella per visualizzare il payload</p>
                                    </div>
                                )}
                            </div>
                        </div>
                    </>
                ) : null}
            </main>
        </div>
    )
}
