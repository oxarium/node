# As `docker build -f apps/web/Dockerfile .` builds it.
put apps/web/Dockerfile <<'P'
FROM node:24-alpine
WORKDIR /srv
COPY packages/words ./packages/words
COPY apps/web ./apps/web
EXPOSE 3000
CMD ["node", "apps/web/server.js"]
P
echo "require('http').createServer((q, r) => r.end(require('../../packages/words'))).listen(3000)" | put apps/web/server.js
echo "module.exports = 'from the top of the repository'" | put packages/words/index.js
text="from the top of the repository"
