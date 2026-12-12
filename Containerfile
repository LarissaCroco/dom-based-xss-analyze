# ---- Build stage: type-check and bundle -> dist/ ----
FROM node:22-alpine AS build
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json ./
COPY scripts ./scripts
COPY src ./src
RUN npm run build

# ---- Runtime stage: production deps + dist/ only ----
FROM node:22-alpine AS runtime
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --from=build /app/dist ./dist
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# Target project is mounted here; cli.js defaults to scanning "."
WORKDIR /scan

ENTRYPOINT ["/app/entrypoint.sh"]
CMD []
