import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./app/**/*.{ts,tsx}",
    "./components/**/*.{ts,tsx}",
    "./lib/**/*.{ts,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // Severity palette — used by SeverityBadge.
        critical: "#b91c1c",
        high: "#ea580c",
        medium: "#ca8a04",
        low: "#16a34a",
        info: "#0284c7",
      },
    },
  },
  plugins: [],
};

export default config;
