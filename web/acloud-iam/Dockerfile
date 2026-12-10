FROM node:24-bookworm-slim AS build
COPY web/packages/console-shell/ /app/web/packages/console-shell/
WORKDIR /app/web/acloud-iam
COPY web/acloud-iam/package.json web/acloud-iam/package-lock.json ./
RUN npm ci
COPY web/acloud-iam/ ./
RUN npm run build -- --base=/iam/
FROM node:24-bookworm-slim
ENV NODE_ENV=production ACLOUD_PRODUCT_HOST=0.0.0.0 ACLOUD_PRODUCT_PREFIX=/iam/
WORKDIR /app
COPY --from=build /app/web/acloud-iam/dist ./dist
COPY web/packages/static-server.mjs web/packages/http-access.mjs ./
USER node
EXPOSE 8080
CMD ["node", "static-server.mjs"]
