# syntax=docker/dockerfile:1

# ---- deps: install all deps (incl. dev) for the build stage ----
FROM node:26-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

# ---- build: compile TypeScript to dist/ ----
FROM node:26-alpine AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

# ---- prod-deps: install only production deps for the final image ----
FROM node:26-alpine AS prod-deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

# ---- runtime: minimal final image ----
FROM node:26-alpine AS runtime
ENV NODE_ENV=production
ENV DATA_DIR=/data
ENV PORT=8080
WORKDIR /app

RUN addgroup -S agentward && adduser -S agentward -G agentward \
  && mkdir -p /data && chown -R agentward:agentward /data /app

COPY --from=prod-deps --chown=agentward:agentward /app/node_modules ./node_modules
COPY --from=build --chown=agentward:agentward /app/dist ./dist
COPY --chown=agentward:agentward package.json ./

USER agentward
EXPOSE 8080
VOLUME ["/data"]

ENTRYPOINT ["node", "dist/cli/index.js"]
CMD ["start"]
