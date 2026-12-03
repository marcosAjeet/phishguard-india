/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx,css}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        ink: {
          deepest: '#07080d',
          bg: '#0b0d14',
          card: '#11141c',
          raised: '#1a1e28',
          text: '#eef0f5',
          secondary: '#a3a9b8',
          muted: '#7a8296',
          lightBg: '#f5f7fa',
          lightCard: '#ffffff',
          lightRaised: '#eceff4',
          lightText: '#111827',
          lightSecondary: '#4b5565',
          lightMuted: '#6b7487',
        },
        accent: {
          DEFAULT: '#2563eb',
          hover: '#1d4ed8',
          dark: '#60a5fa',
          darkHover: '#93c5fd',
        },
        risk: {
          safe: '#16a34a',
          safeDark: '#4cc38a',
          suspicious: '#d97706',
          suspiciousDark: '#f59e0b',
          phishing: '#dc2626',
          phishingDark: '#e5484d',
        },
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'SFMono-Regular', 'monospace'],
      },
      borderRadius: {
        'xs': '4px',
        'sm': '6px',
        'md': '8px',
        'lg': '12px',
        'xl': '16px',
        '2xl': '20px',
      },
      transitionTimingFunction: {
        'unslop': 'cubic-bezier(0.22, 1, 0.36, 1)',
      },
    },
  },
  plugins: [],
};
