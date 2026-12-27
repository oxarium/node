# What it stands on exposes 80, and its own settings say something else.
put Dockerfile <<'P'
FROM node:24-alpine AS build
WORKDIR /srv
COPY . .
RUN mkdir dist && echo "<h1>built, then served by nginx</h1>" > dist/index.html

FROM nginx:alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /srv/dist /usr/share/nginx/html
EXPOSE 8080
P
echo 'server { listen 8080; root /usr/share/nginx/html; }' | put nginx.conf
echo '{"name": "shop", "private": true}' | put package.json
text="built, then served by nginx"
