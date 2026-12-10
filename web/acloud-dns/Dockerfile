FROM node:24-bookworm-slim AS build
COPY web/packages/console-shell/ /app/web/packages/console-shell/
WORKDIR /app/web/acloud-dns
COPY web/acloud-dns/package.json web/acloud-dns/package-lock.json ./
RUN npm ci
COPY web/acloud-dns/ ./
RUN npm run build -- --base=/dns/
FROM node:24-bookworm-slim
ENV NODE_ENV=production ACLOUD_PRODUCT_HOST=0.0.0.0 ACLOUD_PRODUCT_PREFIX=/dns/
WORKDIR /app
COPY --from=build /app/web/acloud-dns/dist ./dist
COPY web/packages/static-server.mjs web/packages/http-access.mjs ./
USER node
EXPOSE 8080
CMD ["node", "static-server.mjs"]
