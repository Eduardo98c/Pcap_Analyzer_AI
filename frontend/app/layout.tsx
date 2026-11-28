import type { Metadata } from 'next'
import './globals.css'

export const metadata: Metadata = {
    title: 'Pcap Analyzer - Consulthink',
    description: 'Analisi forense avanzata di file PCAP per la cybersecurity',
}

export default function RootLayout({
    children,
}: {
    children: React.ReactNode
}) {
    return (
        <html lang="it">
            <body>
                {/* Mesh Network Background */}
                <div className="mesh-background" aria-hidden="true" />

                {/* Main Content */}
                <main className="relative min-h-screen">
                    {children}
                </main>
            </body>
        </html>
    )
}
