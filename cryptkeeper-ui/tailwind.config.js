/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Murecho', 'Segoe UI', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['SF Mono', 'Menlo', 'Monaco', 'Consolas', 'ui-monospace', 'monospace'],
      },
      colors: {
        // Microsoft Blue (Fluent UI) primary accent
        indigo: {
          50: '#eff6fc',
          100: '#deecf9',
          200: '#c7e0f4',
          300: '#71afe5',
          400: '#2b88d8',
          500: '#106ebe',
          600: '#0078d4',
          700: '#005a9e',
          800: '#004578',
          900: '#003159',
          950: '#001f3a',
        },
        // Azure Sky / Deep Blue secondary accent (replaces purple)
        purple: {
          50: '#f0f9ff',
          100: '#e0f2fe',
          200: '#bae6fd',
          300: '#38bdf8',
          400: '#0ea5e9',
          500: '#0284c7',
          600: '#0063b1',
          700: '#0369a1',
          800: '#075985',
          900: '#0c4a6e',
          950: '#082f49',
        },
      },
    },
  },
  plugins: [],
};
