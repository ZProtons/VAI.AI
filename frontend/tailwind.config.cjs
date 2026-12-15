/** @type {import('tailwindcss/tailwindcss').Config} */
module.exports = {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: {
          950: "#020617",
          900: "#0f172a",
          800: "#1e293b",
        },
      },
    },
  },
  plugins: [],
};
