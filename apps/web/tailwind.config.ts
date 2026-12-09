import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        brand: {
          50: "#ecfeff",
          500: "#06b6d4",
          600: "#0891b2",
          950: "#083344",
        },
      },
    },
  },
  plugins: [],
};

export default config;
