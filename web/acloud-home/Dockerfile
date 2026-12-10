FROM node:24-bookworm-slim AS build
COPY web/packages/console-shell/ /app/web/packages/console-shell/
WORKDIR /app/web/acloud-home
COPY web/acloud-home/package.json web/acloud-home/package-lock.json ./
RUN npm ci
COPY web/acloud-home/ ./
RUN npm run build
FROM node:24-bookworm-slim
ENV NODE_ENV=production PORTAL_WEB_HOST=0.0.0.0
WORKDIR /app/web/acloud-home
COPY --from=build /app/web/acloud-home/dist ./dist
COPY web/acloud-home/serve.mjs .
COPY web/packages/http-access.mjs /app/web/packages/http-access.mjs
USER node
EXPOSE 8090
CMD ["node", "serve.mjs"]
