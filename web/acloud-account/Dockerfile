FROM node:24-bookworm-slim AS build
COPY web/packages/console-shell/ /app/web/packages/console-shell/
WORKDIR /app/web/acloud-account
COPY web/acloud-account/package.json web/acloud-account/package-lock.json ./
RUN npm ci
COPY web/acloud-account/ ./
RUN npm run build -- --base=/account/
FROM node:24-bookworm-slim
ENV NODE_ENV=production ACLOUD_PRODUCT_HOST=0.0.0.0 ACLOUD_PRODUCT_PREFIX=/account/
WORKDIR /app
COPY --from=build /app/web/acloud-account/dist ./dist
COPY web/packages/static-server.mjs web/packages/http-access.mjs ./
USER node
EXPOSE 8080
CMD ["node", "static-server.mjs"]
