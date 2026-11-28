'use client'

interface HexViewerProps {
    hexData: string
    asciiData: string
}

export default function HexViewer({ hexData, asciiData }: HexViewerProps) {
    if (!hexData && !asciiData) {
        return (
            <div className="hex-viewer text-center py-8">
                <p className="text-gray-400">Nessun payload da visualizzare</p>
                <p className="text-xs text-gray-500 mt-2">
                    Seleziona un pacchetto con payload L7 per visualizzare i dati
                </p>
            </div>
        )
    }

    // Parse hex data into rows (16 bytes per row)
    const formatHexView = () => {
        if (!hexData) return []

        // Clean hex string
        const cleanHex = hexData.replace(/[:\s]/g, '')
        const rows = []

        for (let i = 0; i < cleanHex.length; i += 32) {
            const chunk = cleanHex.slice(i, i + 32)
            const offset = (i / 2).toString(16).padStart(8, '0')

            // Format hex with spaces
            const hexParts = []
            for (let j = 0; j < chunk.length; j += 2) {
                hexParts.push(chunk.slice(j, j + 2))
            }
            const hexFormatted = hexParts.join(' ')

            // ASCII representation
            let ascii = ''
            for (let j = 0; j < chunk.length; j += 2) {
                const byte = parseInt(chunk.slice(j, j + 2), 16)
                ascii += (byte >= 32 && byte < 127) ? String.fromCharCode(byte) : '.'
            }

            rows.push({ offset, hex: hexFormatted, ascii })
        }

        return rows
    }

    const rows = formatHexView()

    return (
        <div className="hex-viewer">
            {/* Header */}
            <div className="flex gap-4 text-xs text-gray-500 border-b border-gray-700 pb-2 mb-2">
                <span className="w-20">OFFSET</span>
                <span className="flex-1">HEX</span>
                <span className="w-24 text-right">ASCII</span>
            </div>

            {/* Content */}
            {rows.length > 0 ? (
                rows.map((row, index) => (
                    <div key={index} className="flex gap-4 hover:bg-gray-800">
                        <span className="offset w-20">{row.offset}</span>
                        <span className="hex flex-1">{row.hex}</span>
                        <span className="ascii w-24 text-right">{row.ascii}</span>
                    </div>
                ))
            ) : (
                <div className="py-4">
                    <p className="text-sm mb-2">ASCII Raw:</p>
                    <pre className="ascii whitespace-pre-wrap break-all">{asciiData}</pre>
                </div>
            )}
        </div>
    )
}
