# Its image says nothing of a port, and its code does.
printf 'FROM node:24-alpine\nWORKDIR /srv\nCOPY server.js .\nCMD ["node", "server.js"]\n' | put Dockerfile
echo "require('http').createServer((q, r) => r.end('the port is in its code')).listen(3000)" | put server.js
text="the port is in its code"
