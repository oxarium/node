// The int stack's mail sender for end-user sign-in (INT_SIGNIN=1, service `mailcatch` of
// dev/compose.int.yaml): SMTP without TLS on :1025 keeps every message in memory, and
// GET /mail on :8025 lists them as JSON ({ at, rcpt[], body }), raw (MIME parts as sent).
const http = require('node:http');
const net = require('node:net');

const mail = [];

http
  .createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/mail') {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(mail));
    } else {
      res.statusCode = 404;
      res.end();
    }
  })
  .listen(8025);

net
  .createServer((socket) => {
    let buffer = '';
    let data = false;
    let message = { rcpt: [], body: '' };
    const say = (line) => socket.write(`${line}\r\n`);
    say('220 mailcatch ESMTP');
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      let end;
      while ((end = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        if (data) {
          if (line === '.') {
            data = false;
            mail.push({ at: new Date().toISOString(), ...message });
            message = { rcpt: [], body: '' };
            say('250 queued');
          } else message.body += `${line.startsWith('..') ? line.slice(1) : line}\n`;
          continue;
        }
        const command = line.slice(0, 4).toUpperCase();
        if (command === 'EHLO' || command === 'HELO') say('250 mailcatch');
        else if (command === 'RCPT') {
          message.rcpt.push(line.slice(8).replace(/[<>]/g, ''));
          say('250 ok');
        } else if (command === 'DATA') {
          data = true;
          say('354 go ahead');
        } else if (command === 'QUIT') {
          say('221 bye');
          socket.end();
        } else say('250 ok');
      }
    });
    socket.on('error', () => {});
  })
  .listen(1025);
