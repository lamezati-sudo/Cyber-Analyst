FROM node:24-alpine AS compile
WORKDIR /web
COPY package*.json ./
RUN npm ci --no-audit --no-fund
COPY src src
COPY tsconfig.json index.html ./
RUN npm run build

FROM nginx:1.29-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=compile /web/dist/ /usr/share/nginx/html/
COPY signin.html /usr/share/nginx/html/signin.html
