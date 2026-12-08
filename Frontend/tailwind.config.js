/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        /* Surfaces: page < panel < inset wells */
        bg: "#05080f",
        page: "#05080f",
        sidebar: "#0b1220",
        panel: "#16233a",
        panel2: "#1d2d47",
        panel3: "#263a58",
        panelhead: "#1c2c46",
        inset: "#0b1420",
        raised: "#223651",
        track: "#223651",
        /* Borders: subtle < default < strong */
        edge: "#2a4162",
        edge2: "#3a557d",
        edge3: "#5878a6",
        /* Text */
        txt: "#eaf2fb",
        muted: "#a8bbd4",
        dim: "#7a90b0",
        accent: "#3b82f6",
        green: "#2fbf71",
        red: "#e5534b",
        amber: "#d9a03c",
        purple: "#9d7bff",
        cyan: "#3ac7d6",
        pink: "#e06bb3",
      },
      fontFamily: {
        sans: [
          "Inter",
          "Segoe UI",
          "Roboto",
          "Helvetica Neue",
          "Arial",
          "sans-serif",
        ],
        mono: [
          "ui-monospace",
          "SFMono-Regular",
          "Cascadia Mono",
          "Menlo",
          "Consolas",
          "Liberation Mono",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
};
