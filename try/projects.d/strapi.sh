node "npx create-strapi-app@latest strapi --non-interactive --skip-cloud --no-run --js --use-npm --no-install --no-git-init --no-example --dbclient postgres --dbhost 127.0.0.1 --dbport 5432 --dbname app --dbusername postgres --dbpassword pw && cd strapi && npm install --package-lock-only --ignore-scripts"
path=/admin text="Strapi" memory=1g
needs="ADMIN_JWT_SECRET API_TOKEN_SALT APP_KEYS ENCRYPTION_KEY JWT_SECRET TRANSFER_TOKEN_SALT database"
