import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        cyan: {
          50: "#e8fff4",
          100: "#c5f5df",
          200: "#9cebc9",
          300: "#6bddae",
          400: "#43c894",
          500: "#30b67f",
          600: "#259467",
          700: "#1d7453",
          800: "#185c43",
          900: "#124633",
          950: "#0b2c20",
        },
        sky: {
          50: "#eef8f3",
          100: "#dcece3",
          200: "#bfd8ca",
          300: "#9fc2ad",
          400: "#7fae94",
          500: "#649a7b",
          600: "#4e7e63",
          700: "#3d654f",
          800: "#2f4d3e",
          900: "#243c30",
          950: "#15271f",
        },
        canvas: "var(--bg-canvas)",
        surface: "var(--bg-surface)",
        elevated: "var(--bg-elevated)",
        interactive: "var(--bg-interactive)",
        border: {
          subtle: "var(--border-subtle)",
          strong: "var(--border-strong)",
        },
        text: {
          primary: "var(--text-primary)",
          secondary: "var(--text-secondary)",
          muted: "var(--text-muted)",
        },
        accent: {
          primary: "var(--accent-primary)",
          secondary: "var(--accent-secondary)",
          muted: "var(--accent-muted)",
        },
        chrome: {
          bg: "var(--chrome-bg)",
          surface: "var(--chrome-surface)",
          elevated: "var(--chrome-elevated)",
          border: "var(--chrome-border)",
          text: "var(--chrome-text)",
          muted: "var(--chrome-text-muted)",
          accent: "var(--chrome-accent)",
        },
        graph: {
          canvas: "var(--graph-canvas)",
          surface: "var(--graph-surface)",
          border: "var(--graph-border)",
        },
        status: {
          healthy: "var(--status-healthy)",
          degraded: "var(--status-degraded)",
          unhealthy: "var(--status-unhealthy)",
          info: "var(--status-info)",
        },
        severity: {
          critical: "var(--severity-critical)",
          high: "var(--severity-high)",
          medium: "var(--severity-medium)",
          low: "var(--severity-low)",
        },
      },
      fontFamily: {
        display: ["Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        sans: ["Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["'JetBrains Mono'", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      boxShadow: {
        obsidian: "0 1px 0 rgba(255,255,255,0.04) inset, 0 12px 32px -12px rgba(0,0,0,0.65)",
        glow: "0 0 24px -6px rgba(67, 200, 148, 0.18)",
      },
    },
  },
  plugins: [],
};

export default config;
