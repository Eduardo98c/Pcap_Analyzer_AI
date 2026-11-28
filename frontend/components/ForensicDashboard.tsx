import React, { useEffect, useState, useMemo, useRef } from 'react';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts';
import { Shield, Key, Network, Globe, Clock, Activity, Lock, Filter, Laptop, MousePointer2, Layers, X, Check, BarChart, Search } from 'lucide-react';
import dynamic from 'next/dynamic';


const ForceGraph2D = dynamic(() => import('react-force-graph-2d'), { ssr: false });

interface ForensicData {
    credentials: any[];
    network_graph: { nodes: any[], links: any[] };
    arp_graph: { nodes: any[], links: any[] };
    dns_graph: { nodes: any[], links: any[] };
    port_3d_graph: { nodes: any[], links: any[] };
    arp_table: any[];
    timeline: any[];
    l7_stats: any;
}

interface ForensicDashboardProps {
    fileId: string;
}

const COLORS = [
    "#3b82f6", "#ef4444", "#10b981", "#f59e0b", "#8b5cf6",
    "#ec4899", "#6366f1", "#14b8a6", "#f43f5e", "#84cc16",
    "#06b6d4", "#d946ef"
];

const ForensicDashboard: React.FC<ForensicDashboardProps> = ({ fileId }) => {
    const [data, setData] = useState<ForensicData | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [activeTab, setActiveTab] = useState<'overview' | 'credentials' | 'graphic' | 'timeline'>('overview');

    // Graph State
    const [graphType, setGraphType] = useState<'network' | 'arp' | 'dns' | 'ports'>('network');
    const [nodeLimit, setNodeLimit] = useState(150);
    const fgRef = useRef<any>();


    // Timeline Visibility State
    const [visibleProtocols, setVisibleProtocols] = useState<Record<string, boolean>>({});

    // Timeline Protocols (Derived from data)
    const allProtocols = useMemo(() => {
        if (!data?.timeline) return [];
        const protos = new Set<string>();
        data.timeline.forEach((point: any) => {
            Object.keys(point).forEach(k => {
                if (k !== 'timestamp' && k !== 'date' && k !== 'time') protos.add(k);
            });
        });
        return Array.from(protos).sort();
    }, [data]);

    // Initialize visibility once data is loaded
    useEffect(() => {
        if (allProtocols.length > 0) {
            const initialVis: any = {};
            allProtocols.forEach(p => initialVis[p] = true);
            setVisibleProtocols(initialVis);
        }
    }, [allProtocols]);

    useEffect(() => {
        fetchForensics();
    }, [fileId]);

    const fetchForensics = async () => {
        setLoading(true);
        try {
            const res = await fetch(`http://localhost:8000/analyze/forensics/${fileId}`);
            if (!res.ok) throw new Error("Errore caricamento dati forensi");
            const json = await res.json();
            setData(json);
        } catch (err) {
            setError(String(err));
        } finally {
            setLoading(false);
        }
    };

    const toggleProtocol = (proto: string) => {
        setVisibleProtocols(prev => ({ ...prev, [proto]: !prev[proto] }));
    };

    const toggleAll = (val: boolean) => {
        const next: any = {};
        allProtocols.forEach(p => next[p] = val);
        setVisibleProtocols(next);
    }

    // Prepare Graph Data
    const graphData = useMemo(() => {
        if (!data) return { nodes: [], links: [] };
        let gData: { nodes: any[], links: any[] } = { nodes: [], links: [] };

        switch (graphType) {
            case 'arp': gData = data.arp_graph || { nodes: [], links: [] }; break;
            case 'dns': gData = data.dns_graph || { nodes: [], links: [] }; break;
            case 'ports': gData = data.port_3d_graph || { nodes: [], links: [] }; break;
            case 'network':
            default: gData = data.network_graph || { nodes: [], links: [] }; break;
        }
        return gData;
    }, [data, graphType]);

    // Filtered Graph Data (Limit nodes)
    const filteredGraphData = useMemo(() => {
        if (graphData.nodes.length <= nodeLimit) return graphData;

        // Sort by value or importance if available, or just slice
        const topNodes = graphData.nodes.slice(0, nodeLimit);
        const nodeIds = new Set(topNodes.map(n => n.id));
        const topLinks = graphData.links.filter(l =>
            nodeIds.has(typeof l.source === 'string' ? l.source : l.source.id) &&
            nodeIds.has(typeof l.target === 'string' ? l.target : l.target.id)
        );

        return { nodes: topNodes, links: topLinks };
    }, [graphData, nodeLimit]);

    // Custom Forces for Ports Graph
    useEffect(() => {
        if (graphType === 'ports' && fgRef.current) {
            // Distance Force
            fgRef.current.d3Force('link').distance((link: any) => {
                const srcId = typeof link.source === 'object' ? link.source.id : link.source;
                const tgtId = typeof link.target === 'object' ? link.target.id : link.target;
                
                const srcGroup = filteredGraphData.nodes.find(n => n.id === srcId)?.group;
                const tgtGroup = filteredGraphData.nodes.find(n => n.id === tgtId)?.group;
                
                if (srcGroup === 'ip_client' && tgtGroup === 'port_src') return 5;
                if (srcGroup === 'port_dst' && tgtGroup === 'ip_server') return 5;
                return 200; // Distance between Source Port and Dest Port
            });
            
            // Charge Force
            fgRef.current.d3Force('charge').strength((node: any) => {
                if (node.group === 'port_src' || node.group === 'port_dst') return -20;
                return -250; 
            });
        }
    }, [graphType, filteredGraphData]);

    // Custom Node Rendering
    const nodeCanvasObject = (node: any, ctx: CanvasRenderingContext2D, globalScale: number) => {
        if (node.x === undefined || node.y === undefined) return;
        const label = node.label || node.id;
        const fontSize = 12 / globalScale;
        ctx.font = `${fontSize}px Sans-Serif`;

        // Draw Icon based on Group
        ctx.fillStyle = node.color || (node.group === 'client' ? '#3b82f6' : (node.group === 'server' ? '#f59e0b' : '#ef4444'));

        if (node.group === 'mac') {
            // Draw "Network Card" / Chip style
            ctx.fillStyle = '#64748b';
            ctx.fillRect(node.x! - 6, node.y! - 4, 12, 8);
            ctx.fillRect(node.x! - 7, node.y! - 1, 2, 2); // connector
        } else if (node.group === 'ip_client' || node.group === 'ip' || node.group === 'client') {
            // Draw "Monitor" (Client IP)
            ctx.fillStyle = '#3b82f6'; // Blue
            ctx.fillRect(node.x! - 6, node.y! - 5, 12, 8); // screen
            ctx.fillRect(node.x! - 2, node.y! + 3, 4, 2); // stand
            ctx.fillRect(node.x! - 4, node.y! + 5, 8, 1); // base
        } else if (node.group === 'ip_server' || node.group === 'server' || node.group === 'domain') {
            // Draw "Server" (Stack)
            ctx.fillStyle = '#10b981'; // Green
            ctx.fillRect(node.x! - 5, node.y! - 6, 10, 3);
            ctx.fillRect(node.x! - 5, node.y! - 2, 10, 3);
            ctx.fillRect(node.x! - 5, node.y! + 2, 10, 3);
        } else if (node.group === 'port_src') {
            // Source Port
            ctx.fillStyle = '#8b5cf6';
            ctx.beginPath();
            ctx.arc(node.x!, node.y!, 4, 0, 2 * Math.PI, false);
            ctx.fill();
        } else if (node.group === 'port_dst') {
            // Destination Port
            ctx.fillStyle = '#ec4899';
            ctx.beginPath();
            ctx.arc(node.x!, node.y!, 4, 0, 2 * Math.PI, false);
            ctx.fill();
        } else {
            // Default Circle
            const r = node.val ? 4 + Math.sqrt(node.val) : 4;
            ctx.beginPath();
            ctx.arc(node.x!, node.y!, r, 0, 2 * Math.PI, false);
            ctx.fill();
        }

        // Draw Label Text
        ctx.fillStyle = '#fff';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'bottom';
        const yOffset = -8;

        // Always show label if requested or zoomed, OR if it's the ports graph
        if (globalScale > 0.6 || node.val > 5 || graphType === 'ports') {
            ctx.fillText(label, node.x!, node.y! + yOffset);
        }
    };

    if (loading) return <div className="p-10 text-center"><span className="loading loading-spinner loading-lg text-primary"></span><p className="mt-4 text-gray-500">Analisi Forense in corso...</p></div>;
    if (error) return <div className="alert alert-error">{error}</div>;
    if (!data) return null;

    return (
        <div className="space-y-6 animate-fade-in font-sans">
            {/* Header Navigation - Buttons instead of Tabs */}
            <div className="flex flex-wrap gap-2 p-1.5 bg-white/50 backdrop-blur-md shadow-sm rounded-xl border border-gray-100">
                <button
                    className={`flex items-center gap-2 px-4 py-2 transition-all duration-200 rounded-lg text-sm font-medium ${activeTab === 'overview' ? 'bg-primary text-white shadow-md' : 'hover:bg-gray-100 text-gray-600'}`}
                    onClick={() => setActiveTab('overview')}
                >
                    <Activity size={16} /> Overview
                </button>
                <button
                    className={`flex items-center gap-2 px-4 py-2 transition-all duration-200 rounded-lg text-sm font-medium ${activeTab === 'timeline' ? 'bg-primary text-white shadow-md' : 'hover:bg-gray-100 text-gray-600'}`}
                    onClick={() => setActiveTab('timeline')}
                >
                    <Clock size={16} /> Timeline
                </button>
                <button
                    className={`flex items-center gap-2 px-4 py-2 transition-all duration-200 rounded-lg text-sm font-medium ${activeTab === 'graphic' ? 'bg-primary text-white shadow-md' : 'hover:bg-gray-100 text-gray-600'}`}
                    onClick={() => setActiveTab('graphic')}
                >
                    <Network size={16} /> Graph
                </button>
                <button
                    className={`flex items-center gap-2 px-4 py-2 transition-all duration-200 rounded-lg text-sm font-medium ${activeTab === 'credentials' ? 'bg-primary text-white shadow-md' : 'hover:bg-gray-100 text-gray-600'}`}
                    onClick={() => setActiveTab('credentials')}
                >
                    <Key size={16} /> Credentials
                </button>
            </div>

            {/* CONTENT */}
            <div className="bg-white shadow-xl rounded-2xl border border-gray-100 p-6 min-h-[600px]">

                {activeTab === 'overview' && (
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 animate-slide-up">
                        <StatCard icon={<Key />} title="Credenziali" value={data.credentials.length} color="text-rose-500" bg="bg-rose-50" border="border-rose-100" />
                        <StatCard icon={<Network />} title="Nodi Attivi" value={data.network_graph.nodes.length} color="text-blue-500" bg="bg-blue-50" border="border-blue-100" />
                        <StatCard icon={<Globe />} title="Domini DNS" value={Object.keys(data.l7_stats.dns_top_queries || {}).length} color="text-violet-500" bg="bg-violet-50" border="border-violet-100" />
                        <StatCard icon={<Layers />} title="MAC Address" value={data.arp_table.length} color="text-emerald-500" bg="bg-emerald-50" border="border-emerald-100" />

                        {/* Top DNS Chart */}
                        <div className="col-span-1 md:col-span-2 mt-6 card bg-base-100 border border-gray-200 shadow-sm">
                            <div className="card-body p-4">
                                <h3 className="card-title text-sm uppercase tracking-wider text-gray-500 mb-4"><Globe size={16} /> Top DNS Queries</h3>
                                <div className="overflow-x-auto">
                                    <table className="table table-zebra table-xs w-full">
                                        <thead><tr><th>Domain</th><th className="text-right">Count</th></tr></thead>
                                        <tbody>
                                            {Object.entries(data.l7_stats.dns_top_queries || {}).map(([dom, count]: any) => (
                                                <tr key={dom}>
                                                    <td className="font-mono text-xs">{dom}</td>
                                                    <td className="text-right font-bold">{count}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </div>
                    </div>
                )}

                {activeTab === 'timeline' && (
                    <div className="flex flex-col h-full animate-slide-up space-y-6">
                        <div className="flex justify-between items-center bg-white/50 backdrop-blur-sm p-4 rounded-xl border border-gray-100 shadow-sm">
                            <h3 className="text-xl font-bold text-gray-800 flex items-center gap-2">
                                <Activity size={20} className="text-primary" /> Traffic Analysis
                            </h3>
                            <div className="flex items-center gap-4">
                                <div className="flex items-center gap-2 bg-gray-50 border border-gray-200 px-3 py-1.5 rounded-lg shadow-inner">
                                    <Clock size={16} className="text-gray-400" />
                                    <span className="text-xs font-semibold text-gray-500 uppercase tracking-wider">View:</span>
                                    <label className="flex items-center gap-1 cursor-pointer">
                                        <input type="checkbox" className="checkbox checkbox-xs checkbox-primary" checked={true} readOnly />
                                        <span className="text-sm font-bold text-primary">Linear</span>
                                    </label>
                                </div>

                                {/* Custom Protocol Dropdown */}
                                <div className="dropdown dropdown-end">
                                    <div tabIndex={0} role="button" className="btn btn-outline btn-sm gap-2 border-primary text-primary hover:bg-primary/10 shadow-sm">
                                        Protocols
                                        <Filter size={14} />
                                    </div>
                                    <ul tabIndex={0} className="dropdown-content z-[50] menu p-3 shadow-2xl bg-base-100 rounded-2xl border border-gray-200 w-56 mt-2 divide-y divide-gray-100">
                                        <div className="flex gap-2 mb-3 pb-2">
                                            <button className="btn btn-xs flex-1 btn-primary shadow-sm" onClick={() => toggleAll(true)}>Enable All</button>
                                            <button className="btn btn-xs flex-1 btn-outline shadow-sm" onClick={() => toggleAll(false)}>Disable All</button>
                                        </div>
                                        <div className="max-h-72 overflow-y-auto pt-2 space-y-0.5">
                                            {allProtocols.map((p, i) => (
                                                <li key={p}>
                                                    <label className="label cursor-pointer py-1.5 px-2 hover:bg-gray-50 rounded-lg transition-colors">
                                                        <div className="flex items-center gap-2.5">
                                                            <div className="w-3 h-3 rounded-sm shadow-sm" style={{ backgroundColor: COLORS[i % COLORS.length] }}></div>
                                                            <span className="text-[11px] font-bold text-gray-700">{p}</span>
                                                        </div>
                                                        <input
                                                            type="checkbox"
                                                            className="checkbox checkbox-xs checkbox-primary scale-90"
                                                            checked={!!visibleProtocols[p]}
                                                            onChange={() => toggleProtocol(p)}
                                                        />
                                                    </label>
                                                </li>
                                            ))}
                                        </div>
                                    </ul>
                                </div>
                            </div>
                        </div>

                        {/* Chart Area */}
                        <div className="h-[400px] w-full bg-white rounded-2xl p-6 border border-gray-100 shadow-sm relative">
                            <ResponsiveContainer width="100%" height="100%">
                                <AreaChart data={data.timeline} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                                    <defs>
                                        {allProtocols.map((p, i) => (
                                            <linearGradient key={p} id={`color${p}`} x1="0" y1="0" x2="0" y2="1">
                                                <stop offset="5%" stopColor={COLORS[i % COLORS.length]} stopOpacity={0.8} />
                                                <stop offset="95%" stopColor={COLORS[i % COLORS.length]} stopOpacity={0.02} />
                                            </linearGradient>
                                        ))}
                                    </defs>
                                    <XAxis
                                        dataKey="time"
                                        tick={{ fontSize: 10, fill: '#64748b', fontWeight: 500 }}
                                        tickLine={false}
                                        axisLine={false}
                                    />
                                    <YAxis
                                        tick={{ fontSize: 10, fill: '#64748b', fontWeight: 500 }}
                                        tickLine={false}
                                        axisLine={false}
                                        tickFormatter={(value) => `${(value / 1024).toFixed(0)}KB`}
                                    />
                                    <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#f1f5f9" />
                                    <Tooltip
                                        contentStyle={{ backgroundColor: 'rgba(255, 255, 255, 0.98)', borderRadius: '16px', border: '1px solid #e2e8f0', boxShadow: '0 20px 25px -5px rgb(0 0 0 / 0.1)', padding: '12px' }}
                                        labelStyle={{ color: '#0f172a', fontWeight: '800', marginBottom: '8px', fontSize: '14px' }}
                                        formatter={(value: any) => [`${(value / 1024).toFixed(2)} KB`, ""]}
                                    />
                                    {allProtocols.map((p, i) => visibleProtocols[p] && (
                                        <Area
                                            key={p}
                                            type="monotone"
                                            dataKey={p}
                                            stroke={COLORS[i % COLORS.length]}
                                            fillOpacity={1}
                                            fill={`url(#color${p})`}
                                            strokeWidth={2}
                                            stackId="1"
                                            animationDuration={1000}
                                        />
                                    ))}
                                </AreaChart>
                            </ResponsiveContainer>
                        </div>

                        {/* DATA TABLES SECTION - "Le tabelle" */}
                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                            {/* Protocol Summary Table */}
                            <div className="bg-white rounded-2xl border border-gray-100 shadow-sm overflow-hidden flex flex-col">
                                <div className="p-4 bg-gray-50/50 border-b border-gray-100 flex items-center justify-between">
                                    <h4 className="text-sm font-bold text-gray-700 flex items-center gap-2">
                                        <BarChart size={16} className="text-primary" /> Protocol Breakdown
                                    </h4>
                                    <span className="badge badge-sm badge-ghost">{allProtocols.length} Protos</span>
                                </div>
                                <div className="overflow-x-auto max-h-64 scrollbar-hide">
                                    <table className="table table-xs table-pin-rows">
                                        <thead>
                                            <tr>
                                                <th className="bg-gray-50/80">Protocol</th>
                                                <th className="bg-gray-50/80 text-right">Volume</th>
                                                <th className="bg-gray-50/80 text-center">Status</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {allProtocols.map((p, i) => {
                                                // Calculate total for this protocol
                                                const total = data.timeline.reduce((acc: number, curr: any) => acc + (curr[p] || 0), 0);
                                                return (
                                                    <tr key={p} className="hover:bg-gray-50/50 transition-colors">
                                                        <td className="font-bold">
                                                            <div className="flex items-center gap-2">
                                                                <div className="w-2 h-2 rounded-full" style={{ backgroundColor: COLORS[i % COLORS.length] }}></div>
                                                                {p}
                                                            </div>
                                                        </td>
                                                        <td className="text-right text-gray-500">{(total / 1024).toFixed(2)} KB</td>
                                                        <td className="text-center">
                                                            <input
                                                                type="checkbox"
                                                                className="checkbox checkbox-xs checkbox-primary"
                                                                checked={!!visibleProtocols[p]}
                                                                onChange={() => toggleProtocol(p)}
                                                            />
                                                        </td>
                                                    </tr>
                                                );
                                            })}
                                        </tbody>
                                    </table>
                                </div>
                            </div>

                            {/* Top DNS Queries Table */}
                            {data.l7_stats?.dns_top_queries?.length > 0 && (
                                <div className="bg-white rounded-2xl border border-gray-100 shadow-sm overflow-hidden flex flex-col">
                                    <div className="p-4 bg-gray-50/50 border-b border-gray-100 flex items-center justify-between">
                                        <h4 className="text-sm font-bold text-gray-700 flex items-center gap-2">
                                            <Search size={16} className="text-green-500" /> DNS Queries
                                        </h4>
                                    </div>
                                    <div className="overflow-x-auto max-h-64 scrollbar-hide">
                                        <table className="table table-xs">
                                            <thead>
                                                <tr>
                                                    <th>Domain</th>
                                                    <th className="text-right">Count</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {data.l7_stats.dns_top_queries.slice(0, 10).map((d: any, i: number) => (
                                                    <tr key={i} className="hover:bg-gray-50/50">
                                                        <td className="truncate max-w-[150px] font-medium text-gray-600" title={d.domain}>{d.domain}</td>
                                                        <td className="text-right font-bold text-gray-400">{d.count}</td>
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>
                            )}

                            {/* HTTP Methods Table */}
                            {data.l7_stats?.http_methods && Object.keys(data.l7_stats.http_methods).length > 0 && (
                                <div className="bg-white rounded-2xl border border-gray-100 shadow-sm overflow-hidden flex flex-col">
                                    <div className="p-4 bg-gray-50/50 border-b border-gray-100 flex items-center justify-between">
                                        <h4 className="text-sm font-bold text-gray-700 flex items-center gap-2">
                                            <Globe size={16} className="text-blue-500" /> HTTP Activity
                                        </h4>
                                    </div>
                                    <div className="overflow-x-auto max-h-64 scrollbar-hide">
                                        <table className="table table-xs">
                                            <thead>
                                                <tr>
                                                    <th>Method</th>
                                                    <th className="text-right">Requests</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {Object.entries(data.l7_stats.http_methods).map(([method, count]: [string, any]) => (
                                                    <tr key={method} className="hover:bg-gray-50/50">
                                                        <td><span className={`badge badge-ghost font-bold ${method === 'GET' ? 'text-green-600' : 'text-orange-600'}`}>{method}</span></td>
                                                        <td className="text-right font-bold text-gray-400">{count}</td>
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>
                            )}
                        </div>
                    </div>
                )}

                {activeTab === 'credentials' && (
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 animate-slide-up">
                        <div className="card bg-white border border-red-100 shadow-sm">
                            <div className="card-body p-0">
                                <div className="p-4 border-b border-red-50 bg-red-50/30 rounded-t-xl">
                                    <h3 className="text-lg font-bold text-red-700 flex items-center gap-2">
                                        <Key size={20} /> Compromised Credentials
                                    </h3>
                                </div>
                                <div className="overflow-x-auto max-h-[500px]">
                                    <table className="table table-sm">
                                        <thead className="bg-base-50 sticky top-0 z-10">
                                            <tr>
                                                <th>Protocol</th>
                                                <th>Server</th>
                                                <th>User</th>
                                                <th>Password</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {data.credentials.length === 0 ? (
                                                <tr><td colSpan={4} className="text-center text-gray-400 py-8">Nessuna credenziale in chiaro rilevata</td></tr>
                                            ) : (
                                                data.credentials.map((c, i) => (
                                                    <tr key={i} className="hover:bg-red-50 group transition-colors">
                                                        <td><div className="badge badge-error badge-outline font-bold text-xs">{c.protocol}</div></td>
                                                        <td className="font-mono text-xs">{c.dst}</td>
                                                        <td className="font-mono font-bold text-gray-700">{c.username}</td>
                                                        <td className="font-mono text-red-600 bg-red-50 px-2 py-1 rounded select-all group-hover:bg-red-100">{c.password}</td>
                                                    </tr>
                                                ))
                                            )}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </div>

                        <div className="card bg-white border border-gray-200 shadow-sm">
                            <div className="card-body p-0">
                                <div className="p-4 border-b border-gray-50 bg-gray-50/50 rounded-t-xl">
                                    <h3 className="text-lg font-bold text-gray-700 flex items-center gap-2">
                                        <Layers size={20} /> ARP Table
                                    </h3>
                                </div>
                                <div className="overflow-x-auto max-h-[500px]">
                                    <table className="table table-xs">
                                        <thead className="bg-base-50 sticky top-0 z-10"><tr><th>IP</th><th>MAC</th><th>Vendor</th></tr></thead>
                                        <tbody>
                                            {data.arp_table.map((a, i) => (
                                                <tr key={i} className="hover:bg-gray-50">
                                                    <td className="font-mono text-blue-600">{a.ip}</td>
                                                    <td className="font-mono text-gray-500">{a.mac}</td>
                                                    <td className="text-gray-500">{a.vendor}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </div>
                    </div>
                )}

                {activeTab === 'graphic' && (
                    <div className="h-full flex flex-col animate-fade-in">
                        <div className="flex justify-between items-center mb-4 bg-gray-50 p-3 rounded-xl border border-gray-100">
                            <div className="flex items-center gap-4">
                                <div>
                                    <h3 className="text-lg font-bold text-gray-800 flex items-center gap-2"><Network className="text-primary" /> Interactive Topology</h3>
                                    <p className="text-xs text-gray-500">Mappa delle relazioni {graphType.toUpperCase()}</p>
                                </div>
                                <div className="divider divider-horizontal"></div>
                                <div className="flex flex-col gap-1">
                                    <label className="text-[10px] uppercase font-bold text-gray-400">Node Limit: {nodeLimit}</label>
                                    <input
                                        type="range" min="10" max="500" value={nodeLimit}
                                        onChange={(e) => setNodeLimit(parseInt(e.target.value))}
                                        className="range range-xs range-primary w-32"
                                    />
                                </div>
                            </div>
                            <div className="join shadow-sm bg-white">
                                <button className={`join-item btn btn-sm border-gray-200 ${graphType === 'network' ? 'btn-neutral text-white' : 'btn-ghost'}`} onClick={() => setGraphType('network')}>Network (L3)</button>
                                <button className={`join-item btn btn-sm border-gray-200 ${graphType === 'arp' ? 'btn-neutral text-white' : 'btn-ghost'}`} onClick={() => setGraphType('arp')}>ARP (L2)</button>
                                <button className={`join-item btn btn-sm border-gray-200 ${graphType === 'dns' ? 'btn-neutral text-white' : 'btn-ghost'}`} onClick={() => setGraphType('dns')}>DNS (L7)</button>
                                <button className={`join-item btn btn-sm border-gray-200 ${graphType === 'ports' ? 'btn-neutral text-white' : 'btn-ghost'}`} onClick={() => setGraphType('ports')}>Ports (Layered)</button>
                            </div>
                        </div>

                        <div className="flex-1 h-[600px] border border-gray-800 rounded-xl overflow-hidden bg-[#0a0f1c] relative shadow-2xl">
                            {(filteredGraphData.nodes.length > 0) ? (
                                <ForceGraph2D
                                    ref={fgRef}
                                    width={typeof window !== 'undefined' ? (window.innerWidth > 1200 ? 1100 : 800) : 800}
                                    height={600}
                                    graphData={filteredGraphData}
                                    nodeLabel="id"
                                    nodeColor={(node: any) => node.color || '#3b82f6'}
                                    nodeRelSize={6}
                                    nodeCanvasObject={nodeCanvasObject}
                                    nodePointerAreaPaint={(node: any, color, ctx) => {
                                        if (node.x === undefined || node.y === undefined) return;
                                        ctx.fillStyle = color;
                                        ctx.beginPath();
                                        ctx.arc(node.x, node.y, 8, 0, 2 * Math.PI, false);
                                        ctx.fill();
                                    }}
                                    cooldownTicks={100}
                                    d3AlphaDecay={0.02}
                                    d3VelocityDecay={0.3}
                                    linkColor={() => 'rgba(51, 65, 85, 0.4)'}
                                    backgroundColor="#0a0f1c"
                                    enableNodeDrag={true}
                                    onNodeDragEnd={node => {
                                        node.fx = node.x;
                                        node.fy = node.y;
                                    }}
                                    linkDirectionalArrowLength={(link: any) => {
                                        if (graphType !== 'ports') return graphType === 'network' ? 3.5 : 0;
                                        const srcId = typeof link.source === 'object' ? link.source.id : link.source;
                                        const tgtId = typeof link.target === 'object' ? link.target.id : link.target;
                                        const srcGroup = filteredGraphData.nodes.find(n => n.id === srcId)?.group;
                                        const tgtGroup = filteredGraphData.nodes.find(n => n.id === tgtId)?.group;
                                        // Show arrow ONLY between port_src and port_dst
                                        return (srcGroup === 'port_src' && tgtGroup === 'port_dst') ? 6 : 0;
                                    }}
                                    linkDirectionalArrowRelPos={1}
                                    linkCurvature={graphType === 'ports' ? 0.15 : 0}
                                />
                            ) : (
                                <div className="h-full flex flex-col items-center justify-center text-gray-500 gap-4">
                                    <MousePointer2 size={48} className="opacity-20" />
                                    <p>Nessun dato disponibile per il grafico {graphType.toUpperCase()}.</p>
                                    <p className="text-xs">Prova a ricaricare l'analisi per estrarre nuovi metadati o aumenta il limite nodi.</p>
                                    <button className="btn btn-sm btn-outline text-gray-400" onClick={() => setGraphType('network')}>Torna a Network</button>
                                </div>
                            )}

                            {/* Graph Legend overlay */}
                            <div className="absolute bottom-4 left-4 bg-black/50 backdrop-blur text-white p-3 rounded-lg text-xs border border-white/10 pointer-events-none">
                                <div className="font-bold mb-2 text-gray-400 uppercase">Legenda</div>
                                {graphType === 'network' && (
                                    <>
                                        <div className="flex items-center gap-2 mb-1"><div className="w-3 h-3 bg-[#3b82f6]"></div> Client (Monitor)</div>
                                        <div className="flex items-center gap-2"><div className="w-3 h-3 bg-[#10b981]"></div> Server (Stack)</div>
                                    </>
                                )}
                                {graphType === 'arp' && (
                                    <>
                                        <div className="flex items-center gap-2 mb-1"><div className="w-3 h-3 bg-[#64748b]"></div> MAC Address (Chip)</div>
                                        <div className="flex items-center gap-2 text-[10px] text-gray-500 italic mt-1">Mostra la topologia Ethernet Layer 2</div>
                                    </>
                                )}
                                {graphType === 'dns' && (
                                    <>
                                        <div className="flex items-center gap-2 mb-1"><div className="w-3 h-3 bg-[#3b82f6]"></div> Client IP</div>
                                        <div className="flex items-center gap-2"><div className="w-3 h-3 bg-[#10b981]"></div> Domain Name</div>
                                    </>
                                )}
                                {graphType === 'ports' && (
                                    <>
                                        <div className="flex items-center gap-2 mb-1"><div className="w-3 h-3 bg-[#3b82f6]"></div> Client IP</div>
                                        <div className="flex items-center gap-2 mb-1"><div className="w-3 h-3 bg-[#8b5cf6]"></div> Source Port</div>
                                        <div className="flex items-center gap-2 mb-1"><div className="w-3 h-3 bg-[#ec4899]"></div> Destination Port</div>
                                        <div className="flex items-center gap-2"><div className="w-3 h-3 bg-[#10b981]"></div> Server IP</div>
                                    </>
                                )}
                            </div>
                        </div>
                        <p className="text-xs text-gray-400 mt-2 text-center flex items-center justify-center gap-2">
                            <MousePointer2 size={12} /> Usa il mouse per trascinare, zoomare e esplorare il grafo.
                        </p>
                    </div>
                )}
            </div>
        </div>
    );
};

const StatCard = ({ icon, title, value, color, bg, border }: any) => (
    <div className={`stat ${bg} rounded-xl border ${border} shadow-sm transition-all hover:shadow-md`}>
        <div className={`stat-figure ${color} opacity-80`}>{icon}</div>
        <div className="stat-title text-xs uppercase font-bold tracking-wider text-gray-500">{title}</div>
        <div className={`stat-value text-3xl ${color}`}>{value}</div>
    </div>
);

export default ForensicDashboard;
