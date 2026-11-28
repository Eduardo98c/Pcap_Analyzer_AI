'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'
import FileUpload from '@/components/FileUpload'
import { Shield, Activity, FileSearch, Bot } from 'lucide-react'

export default function Home() {
    const router = useRouter()
    const [uploadedFile, setUploadedFile] = useState<{
        file_id: string
        filename: string
        size: number
    } | null>(null)
    const [isLoading, setIsLoading] = useState(false)
    const [error, setError] = useState<string | null>(null)

    const handleFileUploaded = (fileData: { file_id: string; filename: string; size: number }) => {
        setUploadedFile(fileData)
        setError(null)
    }

    const handleAnalysis = async (level: 'smart' | 'standard' | 'full' | 'flow') => {
        if (!uploadedFile) return

        setIsLoading(true)
        setError(null)

        try {
            // Store file info in sessionStorage for analysis page
            sessionStorage.setItem('pcap_analysis', JSON.stringify({
                file_id: uploadedFile.file_id,
                filename: uploadedFile.filename,
                level
            }))

            // Navigate to analysis page
            router.push('/analysis')
        } catch (err) {
            setError('Errore durante l\'avvio dell\'analisi')
            setIsLoading(false)
        }
    }

    return (
        <div className="min-h-screen flex flex-col">
            {/* Header */}
            <header className="p-6 border-b border-border-light bg-white/80 backdrop-blur-sm">
                <div className="flex items-center gap-3">
                    <Shield className="w-8 h-8 text-primary" />
                    <span className="text-lg font-semibold text-anthracite">Consulthink</span>
                </div>
            </header>

            {/* Hero Section */}
            <section className="flex-1 flex items-center justify-center px-6 py-12">
                <div className="max-w-3xl w-full text-center">
                    {/* Title */}
                    <h1 className="mb-4">
                        Pcap Analyzer
                        <span className="block text-lg font-normal text-primary mt-2">Consulthink</span>
                    </h1>

                    <p className="text-text-secondary mb-8 max-w-xl mx-auto">
                        Analisi forense avanzata di file PCAP. Ispezione pacchetti, correlazione di flusso con Zeek e Suricata
                        e supporto investigativo con intelligenza artificiale.
                    </p>

                    {/* Upload Area */}
                    <div className="mb-8">
                        <FileUpload onFileUploaded={handleFileUploaded} />
                    </div>

                    {/* File Info */}
                    {uploadedFile && (
                        <div className="mb-6 p-4 bg-white border border-border-light rounded-lg inline-block">
                            <p className="text-sm text-text-secondary">
                                <strong className="text-text-primary">{uploadedFile.filename}</strong>
                                <span className="ml-2">({(uploadedFile.size / 1024).toFixed(1)} KB)</span>
                            </p>
                        </div>
                    )}

                    {/* Error */}
                    {error && (
                        <div className="mb-6 p-4 bg-red-50 border border-red-200 rounded-lg">
                            <p className="text-sm text-red-600">{error}</p>
                        </div>
                    )}

                    {/* Action Buttons */}
                    <div className="flex justify-center gap-3 flex-wrap">
                        <button
                            onClick={() => handleAnalysis('full')}
                            disabled={!uploadedFile || isLoading}
                            className="btn btn-primary flex items-center gap-2"
                        >
                            <FileSearch className="w-4 h-4" />
                            {isLoading ? 'AVVIO...' : 'ANALISI COMPLETA'}
                        </button>

                        <button
                            onClick={() => handleAnalysis('smart')}
                            disabled={!uploadedFile || isLoading}
                            className="btn btn-secondary flex items-center gap-2 bg-accent text-white hover:bg-accent-dark"
                            title="Analisi rapida ultra-veloce con Zeek: estrazione e indicizzazione mirata dei soli pacchetti legati agli alert (< 60s)"
                        >
                            <Bot className="w-4 h-4" />
                            ANALISI RAPIDA (ZEEK ALERT INDEXING)
                        </button>

                        <button
                            onClick={() => handleAnalysis('flow')}
                            disabled={!uploadedFile || isLoading}
                            className="btn flex items-center gap-2 bg-[#0F172A] text-white hover:bg-[#1E293B] border border-[#00B0FF]/50 shadow-sm transition-all"
                            title="Analisi con Zeek & Suricata Docker"
                        >
                            <Activity className="w-4 h-4 text-[#00B0FF]" />
                            ANALISI DEI FLUSSI (ZEEK + SURICATA)
                        </button>
                    </div>

                    {/* Features */}
                    <div className="mt-12 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-left">
                        <div className="card">
                            <FileSearch className="w-6 h-6 text-primary mb-3" />
                            <h3 className="mb-2 text-sm font-bold">Analisi Multilivello</h3>
                            <p className="text-xs text-text-secondary">
                                Da L2 a L7, estrai MAC, IP, porte, sessioni e payload HEX/ASCII.
                            </p>
                        </div>

                        <div className="card border-primary/20 bg-primary/[0.02]">
                            <Activity className="w-6 h-6 text-primary mb-3" />
                            <h3 className="mb-2 text-sm font-bold">Flussi (Zeek + Suricata)</h3>
                            <p className="text-xs text-text-secondary">
                                NTA e NIDS in container Docker con rilevamento anomalie di connessione e firme IDS.
                            </p>
                        </div>

                        <div className="card">
                            <Bot className="w-6 h-6 text-primary mb-3" />
                            <h3 className="mb-2 text-sm font-bold">IA Integrata</h3>
                            <p className="text-xs text-text-secondary">
                                Assistente SOC per indagini sulle anomalie, sintesi esecutiva e query mirate.
                            </p>
                        </div>

                        <div className="card">
                            <Shield className="w-6 h-6 text-primary mb-3" />
                            <h3 className="mb-2 text-sm font-bold">Threat Intelligence</h3>
                            <p className="text-xs text-text-secondary">
                                Arricchimento reputazionale IP con VirusTotal e AbuseIPDB.
                            </p>
                        </div>
                    </div>
                </div>
            </section>

            {/* Footer */}
            <footer className="p-6 border-t border-border-light bg-white/80 text-center">
                <p className="text-xs text-text-secondary">
                    Security Assessment • Compliance • DORA • NIS2
                </p>
            </footer>
        </div>
    )
}
