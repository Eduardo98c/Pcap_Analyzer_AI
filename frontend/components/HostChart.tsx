'use client'

import {
    BarChart,
    Bar,
    XAxis,
    YAxis,
    CartesianGrid,
    Tooltip,
    Legend,
    ResponsiveContainer,
    PieChart,
    Pie,
    Cell,
} from 'recharts'

interface HostStats {
    ip: string
    mac: string
    syn_sent: number
    syn_ack_sent: number
    packets_sent: number
    packets_received: number
    bytes_sent: number
    bytes_received: number
    syn_sent_success: number
    syn_sent_failure: number
    syn_received_answered: number
    syn_received_ignored: number
}

interface TopPort {
    port: string
    count: number
}

interface HostChartProps {
    hostStats: HostStats[]
    protocolDistribution: Record<string, number>
    topSrcPorts?: TopPort[]
    topDstPorts?: TopPort[]
}

const COLORS = ['#1A237E', '#00B0FF', '#283593', '#5C6BC0', '#3F51B5', '#7986CB', '#9FA8DA']

export default function HostChart({ hostStats, protocolDistribution, topSrcPorts = [], topDstPorts = [] }: HostChartProps) {
    // Prepare data for top talkers chart
    const topTalkersData = hostStats
        .slice(0, 10)
        .map((host) => ({
            ip: host.ip.length > 15 ? host.ip.substring(0, 15) + '...' : host.ip,
            fullIp: host.ip,
            sent: host.packets_sent,
            received: host.packets_received,
            synSent: host.syn_sent,
            synAckSent: host.syn_ack_sent,
        }))

    // Prepare data for protocol distribution
    const protocolData = Object.entries(protocolDistribution)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 8)
        .map(([name, value]) => ({
            name: name.toUpperCase(),
            value,
        }))

    // Identify potential scanners and servers
    const potentialScanners = hostStats.filter(
        (h) => h.syn_sent > 10 && h.syn_ack_sent === 0
    )
    const servers = hostStats.filter((h) => h.syn_ack_sent > 5)

    return (
        <div className="space-y-6">
            {/* Stats Summary */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="card stat-card">
                    <div className="value">{hostStats.length}</div>
                    <div className="label">Host Unici</div>
                </div>
                <div className="card stat-card">
                    <div className="value">{Object.keys(protocolDistribution).length}</div>
                    <div className="label">Protocolli</div>
                </div>
                <div className="card stat-card">
                    <div className="value text-orange-500">{potentialScanners.length}</div>
                    <div className="label">Potenziali Scanner</div>
                </div>
                <div className="card stat-card">
                    <div className="value text-green-500">{servers.length}</div>
                    <div className="label">Server Attivi</div>
                </div>
            </div>

            {/* Charts Grid */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Charts Grid - 4 Handshake Charts */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    {/* 1. Initiators Success (SYN -> SYN-ACK) */}
                    <div className="card">
                        <h3 className="mb-4 text-sm font-bold text-gray-700">Top Initiators (Successo)</h3>
                        <div className="h-[250px]">
                            <ResponsiveContainer width="100%" height="100%">
                                <BarChart data={hostStats.sort((a, b) => b.syn_sent_success - a.syn_sent_success).slice(0, 10)} layout="vertical">
                                    <CartesianGrid strokeDasharray="3 3" />
                                    <XAxis type="number" hide />
                                    <YAxis dataKey="ip" type="category" width={100} tick={{ fontSize: 10 }} />
                                    <Tooltip />
                                    <Bar dataKey="syn_sent_success" name="Connessioni OK" fill="#10B981" radius={[0, 4, 4, 0]} barSize={20} />
                                </BarChart>
                            </ResponsiveContainer>
                        </div>
                    </div>

                    {/* 2. Responders (Answering) */}
                    <div className="card">
                        <h3 className="mb-4 text-sm font-bold text-gray-700">Top Responders (Attivi)</h3>
                        <div className="h-[250px]">
                            <ResponsiveContainer width="100%" height="100%">
                                <BarChart data={hostStats.sort((a, b) => b.syn_received_answered - a.syn_received_answered).slice(0, 10)} layout="vertical">
                                    <CartesianGrid strokeDasharray="3 3" />
                                    <XAxis type="number" hide />
                                    <YAxis dataKey="ip" type="category" width={100} tick={{ fontSize: 10 }} />
                                    <Tooltip />
                                    <Bar dataKey="syn_received_answered" name="Risposte Inviate" fill="#3B82F6" radius={[0, 4, 4, 0]} barSize={20} />
                                </BarChart>
                            </ResponsiveContainer>
                        </div>
                    </div>

                    {/* 3. Initiators Fail (SYN -> No Answer) */}
                    <div className="card">
                        <h3 className="mb-4 text-sm font-bold text-gray-700">Top Initiators (Falliti)</h3>
                        <div className="h-[250px]">
                            <ResponsiveContainer width="100%" height="100%">
                                <BarChart data={hostStats.sort((a, b) => b.syn_sent_failure - a.syn_sent_failure).slice(0, 10)} layout="vertical">
                                    <CartesianGrid strokeDasharray="3 3" />
                                    <XAxis type="number" hide />
                                    <YAxis dataKey="ip" type="category" width={100} tick={{ fontSize: 10 }} />
                                    <Tooltip />
                                    <Bar dataKey="syn_sent_failure" name="No Risposta" fill="#F59E0B" radius={[0, 4, 4, 0]} barSize={20} />
                                </BarChart>
                            </ResponsiveContainer>
                        </div>
                    </div>

                    {/* 4. Responders (Ignoring) */}
                    <div className="card">
                        <h3 className="mb-4 text-sm font-bold text-gray-700">Top Responders (Silenziosi)</h3>
                        <div className="h-[250px]">
                            <ResponsiveContainer width="100%" height="100%">
                                <BarChart data={hostStats.sort((a, b) => b.syn_received_ignored - a.syn_received_ignored).slice(0, 10)} layout="vertical">
                                    <CartesianGrid strokeDasharray="3 3" />
                                    <XAxis type="number" hide />
                                    <YAxis dataKey="ip" type="category" width={100} tick={{ fontSize: 10 }} />
                                    <Tooltip />
                                    <Bar dataKey="syn_received_ignored" name="Richieste Ignorate" fill="#EF4444" radius={[0, 4, 4, 0]} barSize={20} />
                                </BarChart>
                            </ResponsiveContainer>
                        </div>
                    </div>
                </div>

                {/* Protocol Distribution Pie Chart */}
                <div className="card">
                    <h3 className="mb-4">Distribuzione Protocolli</h3>
                    <ResponsiveContainer width="100%" height={300}>
                        <PieChart>
                            <Pie
                                data={protocolData}
                                cx="50%"
                                cy="50%"
                                outerRadius={90}
                                fill="#8884d8"
                                dataKey="value"
                                label={(entry) => {
                                    const total = protocolData.reduce((sum, item) => sum + item.value, 0)
                                    const percent = ((entry.value / total) * 100)
                                    // Mostra % solo su fette grandi per evitare sovrapposizioni
                                    return percent > 3 ? `${percent.toFixed(1)}%` : ''
                                }}
                                labelLine={false}
                            >
                                {protocolData.map((entry, index) => (
                                    <Cell
                                        key={`cell-${index}`}
                                        fill={COLORS[index % COLORS.length]}
                                        stroke="#fff"
                                        strokeWidth={2}
                                    />
                                ))}
                            </Pie>
                            <Tooltip
                                formatter={(value: number, name: string) => {
                                    const total = protocolData.reduce((sum, item) => sum + item.value, 0)
                                    const percent = ((value / total) * 100).toFixed(1)
                                    return [`${value} pacchetti (${percent}%)`, name]
                                }}
                            />
                            <Legend
                                layout="vertical"
                                align="right"
                                verticalAlign="middle"
                                formatter={(value: string) => {
                                    const total = protocolData.reduce((sum, item) => sum + item.value, 0)
                                    const item = protocolData.find(d => d.name === value)
                                    if (item) {
                                        const percent = ((item.value / total) * 100).toFixed(1)
                                        return `${value} (${percent}%)`
                                    }
                                    return value
                                }}
                            />
                        </PieChart>
                    </ResponsiveContainer>
                </div>
            </div>

            {/* Potential Scanners Alert */}
            {potentialScanners.length > 0 && (
                <div className="card border-l-4 border-orange-500">
                    <h3 className="mb-2 flex items-center gap-2">
                        <span className="text-orange-500">⚠</span>
                        Potenziali Host Scanner
                    </h3>
                    <p className="text-sm text-text-secondary mb-3">
                        Host con alto numero di SYN ma nessun SYN-ACK ricevuto (possibile port scanning)
                    </p>
                    <div className="flex flex-wrap gap-2">
                        {potentialScanners.slice(0, 5).map((host) => (
                            <span key={host.ip} className="badge badge-warning">
                                {host.ip} ({host.syn_sent} SYN)
                            </span>
                        ))}
                    </div>
                </div>
            )}

            {/* Active Servers */}
            {servers.length > 0 && (
                <div className="card border-l-4 border-green-500">
                    <h3 className="mb-2 flex items-center gap-2">
                        <span className="text-green-500">✓</span>
                        Server Attivi Identificati
                    </h3>
                    <p className="text-sm text-text-secondary mb-3">
                        Host che rispondono con SYN-ACK (probabili server)
                    </p>
                    <div className="flex flex-wrap gap-2">
                        {servers.slice(0, 5).map((host) => (
                            <span key={host.ip} className="badge badge-success">
                                {host.ip} ({host.syn_ack_sent} ACK)
                            </span>
                        ))}
                    </div>
                </div>
            )}

            {/* Traffic Volume Chart */}
            <div className="card">
                <h3 className="mb-4">Volume Traffico per Host (Top 10)</h3>
                <ResponsiveContainer width="100%" height={250}>
                    <BarChart data={topTalkersData}>
                        <CartesianGrid strokeDasharray="3 3" />
                        <XAxis dataKey="ip" tick={{ fontSize: 10 }} angle={-45} textAnchor="end" height={80} />
                        <YAxis />
                        <Tooltip />
                        <Legend />
                        <Bar dataKey="sent" name="Pacchetti Inviati" fill="#1A237E" />
                        <Bar dataKey="received" name="Pacchetti Ricevuti" fill="#00B0FF" />
                    </BarChart>
                </ResponsiveContainer>
            </div>

            {/* Top Ports Charts */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className="card">
                    <h3 className="mb-4 text-sm font-bold text-gray-700">Top Port Source (Più richieste)</h3>
                    <div className="h-[250px]">
                        <ResponsiveContainer width="100%" height="100%">
                            <BarChart data={topSrcPorts} layout="vertical">
                                <CartesianGrid strokeDasharray="3 3" />
                                <XAxis type="number" hide />
                                <YAxis dataKey="port" type="category" width={60} tick={{ fontSize: 12, fontWeight: 'bold' }} />
                                <Tooltip formatter={(value: number) => [value, "Richieste"]} />
                                <Bar dataKey="count" name="Richieste" fill="#8B5CF6" radius={[0, 4, 4, 0]} barSize={20} />
                            </BarChart>
                        </ResponsiveContainer>
                    </div>
                </div>

                <div className="card">
                    <h3 className="mb-4 text-sm font-bold text-gray-700">Top Port Destination (Più contattate)</h3>
                    <div className="h-[250px]">
                        <ResponsiveContainer width="100%" height="100%">
                            <BarChart data={topDstPorts} layout="vertical">
                                <CartesianGrid strokeDasharray="3 3" />
                                <XAxis type="number" hide />
                                <YAxis dataKey="port" type="category" width={60} tick={{ fontSize: 12, fontWeight: 'bold' }} />
                                <Tooltip formatter={(value: number) => [value, "Contatti"]} />
                                <Bar dataKey="count" name="Contatti" fill="#EC4899" radius={[0, 4, 4, 0]} barSize={20} />
                            </BarChart>
                        </ResponsiveContainer>
                    </div>
                </div>
            </div>
        </div>
    )
}
