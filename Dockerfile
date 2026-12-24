FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json bun.lock* package-lock.json* ./
RUN npm install

COPY . .
RUN npm run build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000

COPY --from=builder /app/package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/core ./core
COPY --from=builder /app/adapters ./adapters
COPY --from=builder /app/proxy ./proxy
COPY --from=builder /app/cli ./cli
COPY --from=builder /app/server ./server
COPY --from=builder /app/server.ts ./server.ts
COPY --from=builder /app/policy.yaml ./policy.yaml
COPY --from=builder /app/pins.lock.json ./pins.lock.json
COPY --from=builder /app/examples ./examples

EXPOSE 3000
CMD ["npx", "tsx", "server.ts"]
