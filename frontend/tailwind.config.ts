import type { Config } from 'tailwindcss'

const config: Config = {
    content: [
        './app/**/*.{js,ts,jsx,tsx,mdx}',
        './components/**/*.{js,ts,jsx,tsx,mdx}',
    ],
    theme: {
        extend: {
            colors: {
                // Brand colors from brand-guidelines.md
                'primary': '#1A237E',      // Blu Istituzionale
                'secondary': '#00B0FF',    // Ciano accenti
                'anthracite': '#2C3E50',   // Titoli
                'text-primary': '#333333',
                'text-secondary': '#757575',
                'border-light': '#D1D1D1',
            },
            fontFamily: {
                sans: ['Inter', 'system-ui', 'sans-serif'],
            },
            borderRadius: {
                'brand': '2px',
            },
            letterSpacing: {
                'button': '1px',
            },
        },
    },
    plugins: [],
}

export default config
