/** @type {import('next').NextConfig} */
const nextConfig = {
    // Configurazione per comunicare con backend FastAPI
    async rewrites() {
        return [
            {
                source: '/api/:path*',
                destination: 'http://localhost:8000/:path*',
            },
        ]
    },
}

module.exports = nextConfig
