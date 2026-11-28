'use client'

import { useState, useRef, useEffect } from 'react'
import { Send, Bot, User, AlertTriangle, Loader2, CheckCircle2, Download } from 'lucide-react'

const API_URL = 'http://localhost:8000'

interface Message {
    role: 'user' | 'ai'
    content: string
    timestamp: Date
}

interface AIAnalysisResult {
    success: boolean
    findings: string[]
    anomalies: { description: string; severity: string }[]
    recommendations: string[]
    raw_response?: string
    error?: string
}

interface AIChatProps {
    fileId: string
    onAnalysisComplete?: (result: AIAnalysisResult) => void
    initialPrompt?: string
}

interface PresetQuery {
    label: string
    prompt_suffix: string
}

export default function AIChat({ fileId, onAnalysisComplete, initialPrompt }: AIChatProps) {
    const [messages, setMessages] = useState<Message[]>([])
    const [input, setInput] = useState('')
    const [isLoading, setIsLoading] = useState(false)
    const [aiStatus, setAiStatus] = useState<'unknown' | 'online' | 'offline'>('unknown')
    const [useEnrichment, setUseEnrichment] = useState(true)
    const [presetQueries, setPresetQueries] = useState<Record<string, PresetQuery>>({})
    const [showPresets, setShowPresets] = useState(false)
    const messagesEndRef = useRef<HTMLDivElement>(null)

    // Check AI status on mount
    useEffect(() => {
        checkAIStatus()
        fetchPresetQueries()
        if (initialPrompt) {
            setInput(initialPrompt)
        }
    }, [initialPrompt])

    // Scroll to bottom on new messages
    useEffect(() => {
        messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' })
    }, [messages])

    const checkAIStatus = async () => {
        try {
            const response = await fetch(`${API_URL}/ai/status`)
            const data = await response.json()
            setAiStatus(data.available ? 'online' : 'offline')
        } catch {
            setAiStatus('offline')
        }
    }

    const fetchPresetQueries = async () => {
        try {
            const response = await fetch(`${API_URL}/ai/preset_queries`)
            if (response.ok) {
                const data = await response.json()
                setPresetQueries(data)
            }
        } catch (e) {
            console.error("Failed to fetch preset queries", e)
        }
    }

    const sendMessage = async (queryId?: string, queryLabel?: string) => {
        const textToSend = queryLabel || input
        if (!textToSend.trim() && !queryId) return
        if (isLoading) return

        const userMessage: Message = {
            role: 'user',
            content: textToSend,
            timestamp: new Date()
        }

        setMessages(prev => [...prev, userMessage])
        setInput('')
        setIsLoading(true)
        setShowPresets(false)

        try {
            // Determine if user wants modular or focused analysis
            const isModular = textToSend.toLowerCase().includes('modulare') ||
                textToSend.toLowerCase().includes('completa') ||
                textToSend.toLowerCase().includes('tutto')

            // Extract protocol filter if mentioned
            let protocolFilter: string | null = null
            const protocols = ['http', 'dns', 'arp', 'tcp', 'udp', 'icmp', 'https', 'ssh', 'ftp']
            for (const proto of protocols) {
                if (textToSend.toLowerCase().includes(proto)) {
                    protocolFilter = proto
                    break
                }
            }

            const isReport = textToSend.toLowerCase().includes('report') || textToSend.toLowerCase().includes('globale')
            const isRefresh = textToSend.toLowerCase().includes('aggiorna') || textToSend.toLowerCase().includes('refresh') || textToSend.toLowerCase().includes('ricarica')

            const response = await fetch('http://localhost:8000/ai/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    file_id: fileId,
                    protocol_filter: protocolFilter,
                    context: textToSend,
                    modular: isModular,
                    analysis_type: isReport ? 'full_report' : 'chat',
                    force_refresh: isReport || isModular || isRefresh,
                    use_enrichment: useEnrichment,
                    query_id: queryId // New field
                })
            })

            if (!response.ok) {
                const error = await response.json()
                throw new Error(error.detail || 'Errore analisi IA')
            }

            const result: AIAnalysisResult = await response.json()

            // Format AI response
            let aiContent = ''

            if (result.success !== false) {
                if (result.findings && result.findings.length > 0) {
                    aiContent += '**📋 EVIDENZE RILEVATE:**\n'
                    result.findings.forEach(f => {
                        aiContent += `• ${f}\n`
                    })
                    aiContent += '\n'
                }

                if (result.anomalies && result.anomalies.length > 0) {
                    aiContent += '**⚠️ ANOMALIE:**\n'
                    result.anomalies.forEach(a => {
                        const icon = a.severity === 'high' ? '🔴' : a.severity === 'medium' ? '🟡' : '🟢'
                        aiContent += `${icon} ${a.description}\n`
                    })
                    aiContent += '\n'
                }

                if (result.recommendations && result.recommendations.length > 0) {
                    aiContent += '**💡 RACCOMANDAZIONI:**\n'
                    result.recommendations.forEach(r => {
                        aiContent += `• ${r}\n`
                    })
                }

                if (!aiContent) {
                    aiContent = result.raw_response || 'Analisi completata senza evidenze particolari.'
                }

                onAnalysisComplete?.(result)
            } else {
                aiContent = `❌ Errore: ${result.error || 'Errore sconosciuto durante l\'analisi'}`
            }

            const aiMessage: Message = {
                role: 'ai',
                content: aiContent,
                timestamp: new Date()
            }

            setMessages(prev => [...prev, aiMessage])
        } catch (err) {
            const errorMessage: Message = {
                role: 'ai',
                content: `❌ Errore: ${err instanceof Error ? err.message : 'Impossibile contattare l\'IA'}`,
                timestamp: new Date()
            }
            setMessages(prev => [...prev, errorMessage])
        } finally {
            setIsLoading(false)
        }
    }

    const handleKeyPress = (e: React.KeyboardEvent) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault()
            sendMessage()
        }
    }

    const quickAnalysis = async (type: string) => {
        setInput(`Analizza il traffico ${type} e identifica anomalie`)
        // Trigger send after state update
        setTimeout(() => {
            const event = new Event('submit')
            document.querySelector('form')?.dispatchEvent(event)
        }, 100)
    }

    const requestGlobalReport = () => {
        setInput('Genera un Report Globale di analisi del traffico')
        setTimeout(() => {
            const event = new Event('submit')
            document.querySelector('form')?.dispatchEvent(event)
        }, 100)
    }

    const requestDeepScan = async () => {
        const userMessage: Message = {
            role: 'user',
            content: "🕵️ Avvio Deep Forensic Scan (Multi-Stage Analysis)...",
            timestamp: new Date()
        }
        setMessages(prev => [...prev, userMessage])
        setIsLoading(true)

        try {
            const response = await fetch('http://localhost:8000/ai/deep_scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    file_id: fileId,
                    context: "Deep Forensic Scan initiated by user.",
                    analysis_type: "full_report",
                    use_enrichment: useEnrichment
                })
            })

            if (!response.ok) {
                const errData = await response.json().catch(() => ({}))
                throw new Error(errData.detail || "Errore durante Deep Scan")
            }

            const result = await response.json()

            // Format Output
            let aiContent = `**🕵️ DEEP FORENSIC SCAN COMPLETO**\n\n`
            aiContent += `**EXECUTIVE SUMMARY**\n${result.executive_summary}\n\n`

            if (result.technical_findings && result.technical_findings.length > 0) {
                aiContent += `**TECHNICAL FINDINGS**\n`
                result.technical_findings.forEach((f: any) => {
                    aiContent += `• **${f.type}**: ${f.description}\n`
                })
            }

            if (result.scanners) {
                aiContent += `\n**SCANNERS DETECTED**\n`
                result.scanners.forEach((s: any) => {
                    aiContent += `• ${s.ip} (${s.syn_sent} SYNs)\n`
                })
            }

            // Save last analysis for report generation
            sessionStorage.setItem('last_forensic_analysis', JSON.stringify(result))

            setMessages(prev => [...prev, {
                role: 'ai',
                content: aiContent,
                timestamp: new Date()
            }])

        } catch (err) {
            setMessages(prev => [...prev, {
                role: 'ai',
                content: `❌ Errore Deep Scan: ${err instanceof Error ? err.message : 'Unknown'}`,
                timestamp: new Date()
            }])
        } finally {
            setIsLoading(false)
        }
    }

    const downloadReport = async () => {
        const lastAnalysis = sessionStorage.getItem('last_forensic_analysis')
        const analysisData = lastAnalysis ? JSON.parse(lastAnalysis) : { executive_summary: "Chat History Export" }

        // Convert messages to simple format
        const chatHistory = messages.map(m => ({
            role: m.role,
            content: m.content
        }))

        try {
            const response = await fetch('http://localhost:8000/ai/generate_report', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    analysis_data: analysisData,
                    chat_history: chatHistory
                })
            })

            if (!response.ok) throw new Error("Errore generazione PDF")

            const blob = await response.blob()
            const url = window.URL.createObjectURL(blob)
            const a = document.createElement('a')
            a.href = url
            a.download = `Forensic_Report_${fileId.substring(0, 8)}.pdf`
            document.body.appendChild(a)
            a.click()
            document.body.removeChild(a)
        } catch (err) {
            alert("Errore download report")
        }
    }

    const downloadSingleMessage = async (msg: Message) => {
        try {
            const response = await fetch(`${API_URL}/ai/export_message`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    content: msg.content,
                    role: msg.role
                })
            })

            if (!response.ok) throw new Error('Export failed')

            const blob = await response.blob()
            const url = window.URL.createObjectURL(blob)
            const a = document.createElement('a')
            a.href = url
            a.download = `forensic_response_${msg.role}_${new Date().getTime()}.pdf`
            document.body.appendChild(a)
            a.click()
            document.body.removeChild(a)
            window.URL.revokeObjectURL(url)
        } catch (error) {
            console.error('Errore export messaggio:', error)
            alert('Errore durante l\'esportazione del singolo messaggio.')
        }
    }

    const synthesizeChat = async () => {
        if (messages.length === 0) return

        setIsLoading(true)
        try {
            const history = messages.map(m => ({ role: m.role, content: m.content }))
            const response = await fetch(`${API_URL}/ai/synthesize_chat`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ chat_history: history })
            })

            if (!response.ok) throw new Error("Errore sintesi")

            const data = await response.json()
            setMessages(prev => [...prev, {
                role: 'ai',
                content: data.report,
                timestamp: new Date()
            }])
        } catch (err) {
            console.error(err)
            alert("Errore durante la sintesi della chat")
        } finally {
            setIsLoading(false)
        }
    }


    return (
        <div className="chat-container">
            {/* Header */}
            <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-2">
                    <Bot className="w-5 h-5 text-primary" />
                    <h3>Analisi IA</h3>
                </div>
                <div className="flex items-center gap-2">
                    <span
                        className={`w-2 h-2 rounded-full ${aiStatus === 'online' ? 'bg-green-500' :
                            aiStatus === 'offline' ? 'bg-red-500' : 'bg-gray-400'
                            }`}
                    />
                    <span className="text-xs text-text-secondary">
                        {aiStatus === 'online' ? 'IA Online' :
                            aiStatus === 'offline' ? 'IA Offline' : 'Verifica...'}
                    </span>
                </div>
            </div>

            {/* Offline Warning */}
            {aiStatus === 'offline' && (
                <div className="mb-4 p-3 bg-yellow-50 border border-yellow-200 rounded-lg flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-yellow-600 flex-shrink-0 mt-0.5" />
                    <div className="text-sm">
                        <p className="text-yellow-800 font-medium">IA locale non disponibile</p>
                        <p className="text-yellow-700 text-xs">
                            Avvia LM Studio o server compatibile su http://127.0.0.1:1234
                        </p>
                    </div>
                </div>
            )}

            {/* Quick Actions */}
            <div className="mb-4">
                <div className="flex justify-between items-end mb-2">
                    <p className="text-sm text-text-secondary">Analisi rapide:</p>
                    <div className="flex gap-2">
                        <button
                            onClick={() => setShowPresets(!showPresets)}
                            className="text-xs flex items-center gap-1 text-primary hover:underline px-2 py-1 bg-primary/5 rounded border border-primary/20"
                        >
                            ⚡ Domande Preimpostate
                        </button>
                        {messages.length > 0 && (
                            <button
                                onClick={downloadReport}
                                className="text-xs flex items-center gap-1 text-primary hover:underline px-2 py-1 bg-primary/5 rounded border border-primary/20"
                                title="Esporta chat e analisi in PDF"
                            >
                                📄 Esporta PDF
                            </button>
                        )}
                    </div>
                </div>

                {/* Preset Queries Panel */}
                {showPresets && Object.keys(presetQueries).length > 0 && (
                    <div className="mb-3 p-3 bg-base-200 rounded-lg border border-base-300">
                        <p className="text-xs font-bold mb-2 uppercase text-text-secondary">Seleziona una domanda:</p>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                            {Object.entries(presetQueries).map(([key, query]) => (
                                <button
                                    key={key}
                                    onClick={() => sendMessage(key, query.label)}
                                    className="text-left text-xs p-2 hover:bg-base-100 rounded border border-base-300 transition-colors flex items-center gap-2"
                                >
                                    <span className="text-lg">{query.label.split(' ')[0]}</span>
                                    <span>{query.label.substring(query.label.indexOf(' ') + 1)}</span>
                                </button>
                            ))}
                        </div>
                    </div>
                )}

                <div className="flex flex-wrap gap-2">
                    <button onClick={() => quickAnalysis('HTTP')} className="badge badge-info cursor-pointer hover:opacity-80">HTTP</button>
                    <button onClick={() => quickAnalysis('DNS')} className="badge badge-info cursor-pointer hover:opacity-80">DNS</button>
                    <button onClick={requestGlobalReport} className="badge badge-primary cursor-pointer hover:opacity-80 border-primary bg-primary/10 text-primary">📄 Report Globale</button>
                    <button onClick={requestDeepScan} className="badge badge-error cursor-pointer hover:opacity-80 border-red-500 bg-red-50 text-red-700">🕵️ Deep Forensic</button>
                    <button onClick={synthesizeChat} className="badge badge-warning cursor-pointer hover:opacity-80 border-yellow-500 bg-yellow-50 text-yellow-700">📝 Sintesi Chat</button>

                    <div className="flex items-center gap-1.5 ml-auto border-l pl-3 border-gray-100">
                        <input
                            type="checkbox"
                            id="vt-toggle"
                            className="checkbox checkbox-xs checkbox-primary"
                            checked={useEnrichment}
                            onChange={(e) => setUseEnrichment(e.target.checked)}
                        />
                        <label htmlFor="vt-toggle" className="text-[10px] font-bold text-gray-400 cursor-pointer uppercase select-none">
                            VirusTotal
                        </label>
                    </div>
                </div>
            </div>

            {/* Messages */}
            <div className="chat-messages">
                {messages.length === 0 ? (
                    <div className="text-center py-8 text-text-secondary">
                        <Bot className="w-12 h-12 mx-auto mb-3 opacity-50" />
                        <p>Chiedi all'IA di analizzare il traffico</p>
                        <p className="text-xs mt-1">
                            Esempi: "Analizza il traffico DNS", "Cerca anomalie", "Analisi completa modulare"
                        </p>
                    </div>
                ) : (
                    messages.map((msg, index) => (
                        <div
                            key={index}
                            className={`chat-message ${msg.role} group`}
                        >
                            <div className="flex items-start gap-2">
                                {msg.role === 'ai' ? (
                                    <Bot className="w-4 h-4 flex-shrink-0 mt-1" />
                                ) : (
                                    <User className="w-4 h-4 flex-shrink-0 mt-1" />
                                )}
                                <div className="flex-1 text-sm">
                                    <div className="flex justify-between items-start gap-2">
                                        <div className="whitespace-pre-wrap flex-1">{msg.content}</div>
                                        {msg.role === 'ai' && (
                                            <button
                                                onClick={() => downloadSingleMessage(msg)}
                                                className="opacity-0 group-hover:opacity-100 transition-opacity p-1 hover:bg-white/20 rounded text-primary"
                                                title="Scarica questa risposta come PDF"
                                            >
                                                <Download className="w-3.5 h-3.5" />
                                            </button>
                                        )}
                                    </div>
                                </div>
                            </div>
                            <div className="text-xs opacity-50 mt-1 text-right">
                                {msg.timestamp.toLocaleTimeString()}
                            </div>
                        </div>
                    ))
                )}

                {isLoading && (
                    <div className="chat-message ai">
                        <div className="flex items-center gap-2">
                            <Loader2 className="w-4 h-4 animate-spin" />
                            <span className="text-sm">Analisi in corso...</span>
                        </div>
                    </div>
                )}

                <div ref={messagesEndRef} />
            </div>

            {/* Input */}
            <form onSubmit={(e) => { e.preventDefault(); sendMessage(); }} className="chat-input">
                <input
                    type="text"
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    onKeyPress={handleKeyPress}
                    placeholder="Chiedi all'IA di analizzare il traffico..."
                    disabled={isLoading || aiStatus === 'offline'}
                />
                <button
                    type="submit"
                    disabled={isLoading || !input.trim() || aiStatus === 'offline'}
                    className="btn btn-primary !p-3"
                >
                    <Send className="w-4 h-4" />
                </button>
            </form>
        </div>
    )
}
