put Dockerfile <<'P'
FROM node:24-alpine
WORKDIR /srv
COPY server.js .
EXPOSE 3000
CMD ["node", "server.js"]
P
echo "require('http').createServer((q, r) => r.end('its own Dockerfile')).listen(3000)" | put server.js
text="its own Dockerfile"
