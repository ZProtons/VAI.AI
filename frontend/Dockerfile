# --- VAI.AI frontend (static build) ---
FROM node:22-alpine AS build
WORKDIR /app
COPY frontend/package*.json ./
RUN npm install
COPY frontend ./frontend
RUN npm run build

# Serve with a lightweight static server + proxy the API/WS to the backend.
FROM node:22-alpine AS serve
WORKDIR /app
COPY --from=build /app/frontend/dist ./dist
RUN npm i -g serve http-proxy
EXPOSE 5173
# Simple static server; API calls use the Vite dev proxy in dev or same-origin
# in prod. In production, front the app with a reverse proxy that forwards
# /api and /ws to the backend service.
CMD ["sh", "-c", "cd dist && exec serve -s . -l 5173"]
