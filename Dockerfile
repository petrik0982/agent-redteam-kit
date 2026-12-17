FROM node:22-slim

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-fund --no-audit

COPY . .
RUN node scripts/compile.js

# entrypoint set per-service in compose.yaml
CMD ["node", "server/x402_mock_server.js"]
