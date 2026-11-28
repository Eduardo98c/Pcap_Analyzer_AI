'use client'

import { useState, useMemo, useEffect } from 'react'
import {
    useReactTable,
    getCoreRowModel,
    getFilteredRowModel,
    getPaginationRowModel,
    getSortedRowModel,
    flexRender,
    ColumnDef,
    SortingState,
    ColumnFiltersState,
    PaginationState,
} from '@tanstack/react-table'
import { ChevronUp, ChevronDown, Filter, ChevronLeft, ChevronRight, Loader2 } from 'lucide-react'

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
    stream_index?: number
    tcp_flags?: string
    tcp_flags_str?: string
    ttl?: number
}

interface PacketTableProps {
    fileId?: string
    packets?: Packet[] // Legacy support / initial data
    onPacketSelect?: (packet: Packet) => void
    selectedPacket?: Packet | null
    level?: string
}

export default function PacketTable({ fileId, packets: initialPackets, onPacketSelect, selectedPacket, level = 'standard' }: PacketTableProps) {
    const [data, setData] = useState<Packet[]>(initialPackets || [])
    const [rowCount, setRowCount] = useState(initialPackets?.length || 0)
    const [isLoading, setIsLoading] = useState(false)

    // Server-side state
    const [sorting, setSorting] = useState<SortingState>([])
    const [columnFilters, setColumnFilters] = useState<ColumnFiltersState>([])
    const [pagination, setPagination] = useState<PaginationState>({
        pageIndex: 0,
        pageSize: 50,
    })

    const [showFilters, setShowFilters] = useState(false)

    // Fetch data when state changes
    useEffect(() => {
        if (!fileId) {
            if (initialPackets) {
                setData(initialPackets)
                setRowCount(initialPackets.length)
            }
            return
        }

        const fetchData = async () => {
            setIsLoading(true)
            try {
                const sortParam = sorting.length > 0 ? `&sort_by=${sorting[0].id}&sort_desc=${sorting[0].desc ? 'true' : 'false'}` : ''

                // Construct filter params
                let filterParams = ''
                columnFilters.forEach(f => {
                    filterParams += `&${f.id}=${f.value}`
                })

                const response = await fetch(
                    `http://localhost:8000/analyze/${fileId}/packets?offset=${pagination.pageIndex * pagination.pageSize}&limit=${pagination.pageSize}&level=${level}${sortParam}${filterParams}`
                )

                if (!response.ok) throw new Error('Network error')

                const result = await response.json()
                setData(result.packets)
                setRowCount(result.total)
            } catch (err) {
                console.error("Failed to fetch packets", err)
            } finally {
                setIsLoading(false)
            }
        }

        // Debounce fetching slightly to avoid multiple calls on quick sort/filter changes
        const timeout = setTimeout(fetchData, 200)
        return () => clearTimeout(timeout)

    }, [fileId, pagination.pageIndex, pagination.pageSize, sorting, columnFilters]) // Dependencies

    const columns = useMemo<ColumnDef<Packet>[]>(
        () => [
            {
                accessorKey: 'frame_number',
                header: '#',
                size: 60,
            },
            {
                accessorKey: 'timestamp',
                header: 'Data & Ora',
                size: 160,
                cell: ({ getValue }) => {
                    const ts = parseFloat(getValue() as string)
                    return !isNaN(ts) ? new Date(ts * 1000).toLocaleString('it-IT') : '-'
                }
            },
            {
                accessorKey: 'ip_src',
                header: 'IP Sorgente',
                size: 140,
            },
            {
                accessorKey: 'ip_dst',
                header: 'IP Destinazione',
                size: 140,
            },
            {
                accessorKey: 'eth_src',
                header: 'MAC Src',
                size: 140,
                cell: ({ getValue }) => {
                    const val = getValue() as string
                    return val ? val.substring(0, 17) : '-'
                }
            },
            {
                accessorKey: 'eth_dst',
                header: 'MAC Dst',
                size: 140,
                cell: ({ getValue }) => {
                    const val = getValue() as string
                    return val ? val.substring(0, 17) : '-'
                }
            },
            {
                accessorKey: 'src_port',
                header: 'Porta Src',
                size: 80,
                cell: ({ getValue }) => getValue() || '-'
            },
            {
                accessorKey: 'dst_port',
                header: 'Porta Dst',
                size: 80,
                cell: ({ getValue }) => getValue() || '-'
            },

            {
                accessorKey: 'protocol',
                header: 'Protocollo',
                size: 100,
                cell: ({ getValue }) => {
                    const proto = getValue() as string
                    return (
                        <span className="badge badge-info">{proto?.toUpperCase() || 'UNKNOWN'}</span>
                    )
                }
            },
            {
                id: 'info',
                header: 'Info',
                size: 180,
                accessorFn: (row) => row.tcp_flags,
                cell: ({ row }) => {
                    const proto = row.original.protocol || ''
                    const flagsStr = row.original.tcp_flags || row.original.tcp_flags_str

                    // Show TCP flags if they exist (regardless of protocol label)
                    if (flagsStr && row.original.tcp_flags) {
                        const flags = parseInt(flagsStr, 16)
                        if (!isNaN(flags) && flags > 0) {
                            const badges = []
                            if (flags & 0x02) badges.push('SYN')
                            if (flags & 0x10) badges.push('ACK')
                            if (flags & 0x01) badges.push('FIN')
                            if (flags & 0x04) badges.push('RST')
                            if (flags & 0x08) badges.push('PSH')

                            if (badges.length > 0) {
                                return (
                                    <div className="flex gap-1 flex-wrap">
                                        {badges.map(b => (
                                            <span key={b} className={`badge text-[10px] px-1 py-0 border ${b === 'SYN' ? 'bg-green-100 text-green-700 border-green-200' :
                                                b === 'RST' ? 'bg-red-100 text-red-700 border-red-200' :
                                                    'bg-gray-100 text-gray-600 border-gray-200'
                                                }`}>
                                                {b}
                                            </span>
                                        ))}
                                    </div>
                                )
                            }
                        }
                    }

                    // Fallback: show protocol + payload
                    const displayProto = proto.split(':').pop()?.toUpperCase() || 'UNKNOWN'
                    return <span className="text-xs text-gray-400 italic">{displayProto} Payload</span>
                }
            },
            {
                accessorKey: 'length',
                header: 'Bytes',
                size: 70,
            },
            {
                accessorKey: 'ttl',
                header: 'TTL',
                size: 60,
                cell: ({ getValue }) => getValue() || '-'
            },
            {
                accessorKey: 'stream_index',
                header: 'Sessione',
                size: 80,
                cell: ({ getValue }) => getValue() !== undefined ? getValue() : '-'
            },
        ],
        []
    )

    const table = useReactTable({
        data,
        columns,
        rowCount,
        state: {
            sorting,
            columnFilters,
            pagination,
        },
        manualPagination: true,
        manualSorting: true,
        onSortingChange: setSorting,
        onColumnFiltersChange: setColumnFilters,
        onPaginationChange: setPagination,
        getCoreRowModel: getCoreRowModel(),
    })

    return (
        <div className="w-full">
            {/* Toolbar */}
            <div className="flex justify-between items-center mb-4">
                <div className="flex items-center gap-4">
                    <span className="text-sm text-text-secondary">
                        {table.getFilteredRowModel().rows.length} pacchetti
                    </span>
                    <button
                        onClick={() => setShowFilters(!showFilters)}
                        className={`btn ${showFilters ? 'btn-primary' : 'btn-secondary'} !py-2 !px-3 flex items-center gap-2`}
                    >
                        <Filter className="w-4 h-4" />
                        Filtri
                    </button>
                </div>

                {/* Pagination */}
                <div className="flex items-center gap-2">
                    <button
                        onClick={() => table.previousPage()}
                        disabled={!table.getCanPreviousPage()}
                        className="btn btn-secondary !py-1 !px-3"
                    >
                        Prec
                    </button>
                    <div className="flex items-center gap-2">
                        <span className="text-sm text-text-secondary">Pagina</span>
                        <input
                            type="number"
                            min={1}
                            max={table.getPageCount()}
                            value={table.getState().pagination.pageIndex + 1}
                            onChange={e => {
                                const page = e.target.value ? Number(e.target.value) - 1 : 0
                                table.setPageIndex(page)
                            }}
                            className="border p-1 rounded w-16 text-sm"
                        />
                        <span className="text-sm text-text-secondary">
                            di {table.getPageCount()}
                        </span>
                    </div>
                    <button
                        onClick={() => table.nextPage()}
                        disabled={!table.getCanNextPage()}
                        className="btn btn-secondary !py-1 !px-3"
                    >
                        Succ
                    </button>
                </div>
            </div>

            {/* Filters Row */}
            {showFilters && (
                <div className="flex flex-wrap gap-3 mb-4 p-4 bg-gray-50 rounded-lg">
                    <input
                        type="text"
                        placeholder="IP Sorgente"
                        className="filter-input"
                        value={(table.getColumn('ip_src')?.getFilterValue() as string) ?? ''}
                        onChange={(e) => table.getColumn('ip_src')?.setFilterValue(e.target.value)}
                    />
                    <input
                        type="text"
                        placeholder="IP Destinazione"
                        className="filter-input"
                        value={(table.getColumn('ip_dst')?.getFilterValue() as string) ?? ''}
                        onChange={(e) => table.getColumn('ip_dst')?.setFilterValue(e.target.value)}
                    />
                    <input
                        type="text"
                        placeholder="MAC Sorgente"
                        className="filter-input"
                        value={(table.getColumn('eth_src')?.getFilterValue() as string) ?? ''}
                        onChange={(e) => table.getColumn('eth_src')?.setFilterValue(e.target.value)}
                    />
                    <input
                        type="text"
                        placeholder="MAC Destinazione"
                        className="filter-input"
                        value={(table.getColumn('eth_dst')?.getFilterValue() as string) ?? ''}
                        onChange={(e) => table.getColumn('eth_dst')?.setFilterValue(e.target.value)}
                    />
                    <input
                        type="text"
                        placeholder="Porta Src"
                        className="filter-input w-24"
                        value={(table.getColumn('src_port')?.getFilterValue() as string) ?? ''}
                        onChange={(e) => table.getColumn('src_port')?.setFilterValue(e.target.value)}
                    />
                    <input
                        type="text"
                        placeholder="Porta Dst"
                        className="filter-input w-24"
                        value={(table.getColumn('dst_port')?.getFilterValue() as string) ?? ''}
                        onChange={(e) => table.getColumn('dst_port')?.setFilterValue(e.target.value)}
                    />
                    <input
                        type="text"
                        placeholder="Protocollo"
                        className="filter-input"
                        value={(table.getColumn('protocol')?.getFilterValue() as string) ?? ''}
                        onChange={(e) => table.getColumn('protocol')?.setFilterValue(e.target.value)}
                    />
                    <input
                        type="text"
                        placeholder="TTL"
                        className="filter-input w-20"
                        value={(table.getColumn('ttl')?.getFilterValue() as string) ?? ''}
                        onChange={(e) => table.getColumn('ttl')?.setFilterValue(e.target.value)}
                    />
                    <input
                        type="text"
                        placeholder="Sessione"
                        className="filter-input w-24"
                        value={(table.getColumn('stream_index')?.getFilterValue() as string) ?? ''}
                        onChange={(e) => table.getColumn('stream_index')?.setFilterValue(e.target.value)}
                    />
                    <button
                        onClick={() => setColumnFilters([])}
                        className="btn btn-secondary !py-1"
                    >
                        Reset
                    </button>
                </div>
            )}

            {/* Table */}
            <div className="overflow-x-auto border border-border-light rounded-lg">
                <table className="data-table">
                    <thead>
                        {table.getHeaderGroups().map((headerGroup) => (
                            <tr key={headerGroup.id}>
                                {headerGroup.headers.map((header) => (
                                    <th
                                        key={header.id}
                                        style={{ width: header.getSize() }}
                                        onClick={header.column.getToggleSortingHandler()}
                                        className="cursor-pointer select-none"
                                    >
                                        <div className="flex items-center gap-1">
                                            {flexRender(
                                                header.column.columnDef.header,
                                                header.getContext()
                                            )}
                                            {{
                                                asc: <ChevronUp className="w-3 h-3" />,
                                                desc: <ChevronDown className="w-3 h-3" />,
                                            }[header.column.getIsSorted() as string] ?? null}
                                        </div>
                                    </th>
                                ))}
                            </tr>
                        ))}
                    </thead>
                    <tbody>
                        {table.getRowModel().rows.map((row) => (
                            <tr
                                key={row.id}
                                onClick={() => onPacketSelect?.(row.original)}
                                className={`cursor-pointer ${selectedPacket?.frame_number === row.original.frame_number
                                    ? 'selected'
                                    : ''
                                    }`}
                            >
                                {row.getVisibleCells().map((cell) => (
                                    <td key={cell.id}>
                                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                                    </td>
                                ))}
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </div>
    )
}
