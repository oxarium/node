put Dockerfile <<'P'
FROM node:24-alpine AS build
WORKDIR /srv
COPY . .
RUN mkdir dist && echo "<h1>built, then served by nginx</h1>" > dist/index.html

FROM nginx:alpine
COPY --from=build /srv/dist /usr/share/nginx/html
P
echo '{"name": "shop", "private": true}' | put package.json
text="built, then served by nginx"
