put package.json <<'P'
{ "name": "api", "type": "module", "scripts": { "start": "npm run build && node dist/index.js", "build": "tsc", "dev": "tsx watch src/index.ts" }, "dependencies": { "express": "^5.1.0" }, "devDependencies": { "typescript": "^5.9.0", "@types/express": "^5.0.0", "@types/node": "^24.0.0", "tsx": "^4.20.0" } }
P
put tsconfig.json <<'P'
{ "compilerOptions": { "target": "es2023", "module": "nodenext", "moduleResolution": "nodenext", "outDir": "dist", "rootDir": "src", "strict": true, "skipLibCheck": true } }
P
put src/index.ts <<'P'
import express from 'express';
const app = express();
app.get('/', (_req, res) => { res.send('hello from a compiled server'); });
app.listen(Number(process.env.PORT ?? 3000));
P
printf 'node_modules\ndist\n' | put .gitignore
lock
text="hello from a compiled server"
