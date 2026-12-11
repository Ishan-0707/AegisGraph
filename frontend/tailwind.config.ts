import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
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
        sans: ["Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};

export default config;
