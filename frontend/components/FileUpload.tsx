'use client'

import { useCallback, useState } from 'react'
import { useDropzone } from 'react-dropzone'
import { Upload, File, CheckCircle, AlertCircle } from 'lucide-react'

interface FileUploadProps {
    onFileUploaded: (data: { file_id: string; filename: string; size: number }) => void
}

export default function FileUpload({ onFileUploaded }: FileUploadProps) {
    const [isUploading, setIsUploading] = useState(false)
    const [uploadStatus, setUploadStatus] = useState<'idle' | 'success' | 'error'>('idle')
    const [errorMessage, setErrorMessage] = useState<string | null>(null)
    const [fileName, setFileName] = useState<string | null>(null)

    const onDrop = useCallback(async (acceptedFiles: File[]) => {
        if (acceptedFiles.length === 0) return

        const file = acceptedFiles[0]
        setFileName(file.name)
        setIsUploading(true)
        setUploadStatus('idle')
        setErrorMessage(null)

        const formData = new FormData()
        formData.append('file', file)

        try {
            const response = await fetch('http://localhost:8000/upload', {
                method: 'POST',
                body: formData,
            })

            if (!response.ok) {
                const error = await response.json()
                throw new Error(error.detail || 'Errore durante l\'upload')
            }

            const data = await response.json()
            setUploadStatus('success')
            onFileUploaded({
                file_id: data.file_id,
                filename: file.name,
                size: file.size
            })
        } catch (err) {
            setUploadStatus('error')
            setErrorMessage(err instanceof Error ? err.message : 'Errore sconosciuto')
        } finally {
            setIsUploading(false)
        }
    }, [onFileUploaded])

    const { getRootProps, getInputProps, isDragActive } = useDropzone({
        onDrop,
        accept: {
            'application/vnd.tcpdump.pcap': ['.pcap', '.pcapng', '.cap'],
            'application/octet-stream': ['.pcap', '.pcapng', '.cap']
        },
        maxFiles: 1,
        multiple: false
    })

    return (
        <div
            {...getRootProps()}
            className={`upload-zone ${isDragActive ? 'dragover' : ''} ${uploadStatus === 'success' ? 'border-green-400' : ''}`}
        >
            <input {...getInputProps()} />

            <div className="flex flex-col items-center gap-4">
                {isUploading ? (
                    <>
                        <div className="loading-spinner" />
                        <p className="text-text-secondary">Caricamento in corso...</p>
                    </>
                ) : uploadStatus === 'success' ? (
                    <>
                        <CheckCircle className="w-12 h-12 text-green-500" />
                        <p className="text-green-600 font-medium">File caricato con successo!</p>
                        <p className="text-sm text-text-secondary">{fileName}</p>
                    </>
                ) : uploadStatus === 'error' ? (
                    <>
                        <AlertCircle className="w-12 h-12 text-red-500" />
                        <p className="text-red-600 font-medium">Errore durante l'upload</p>
                        <p className="text-sm text-text-secondary">{errorMessage}</p>
                        <p className="text-xs text-text-secondary mt-2">Clicca o trascina per riprovare</p>
                    </>
                ) : (
                    <>
                        {isDragActive ? (
                            <>
                                <File className="w-12 h-12 text-secondary animate-pulse" />
                                <p className="text-secondary font-medium">Rilascia il file qui...</p>
                            </>
                        ) : (
                            <>
                                <Upload className="w-12 h-12 text-text-secondary" />
                                <p className="text-text-primary font-medium">
                                    Trascina qui il file PCAP
                                </p>
                                <p className="text-sm text-text-secondary">
                                    oppure <span className="text-primary underline">sfoglia</span> per selezionare
                                </p>
                                <p className="text-xs text-text-secondary mt-2">
                                    Formati supportati: .pcap, .pcapng, .cap
                                </p>
                            </>
                        )}
                    </>
                )}
            </div>
        </div>
    )
}
