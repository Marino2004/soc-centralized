# ---------- Étape 1 : build de l'application React (Vite) ----------
FROM node:24-alpine AS build
WORKDIR /app

# Les manifestes d'abord : la couche `npm ci` reste en cache tant que
# package.json / package-lock.json ne changent pas.
COPY package.json package-lock.json ./
RUN npm ci

COPY . .
RUN npm run build

# ---------- Étape 2 : nginx sert le build + proxy vers l'API et le stockage ----------
FROM nginx:1.31.4-alpine
COPY --from=build /app/dist /usr/share/nginx/html
COPY frontend.conf /etc/nginx/conf.d/default.conf

EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q --spider http://127.0.0.1/ || exit 1
