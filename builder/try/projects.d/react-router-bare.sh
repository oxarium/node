# For a host that brings the server.
node "npx create-react-router@latest react-router-bare --yes --no-git-init --no-install && cd react-router-bare && rm -f Dockerfile .dockerignore && npm pkg delete scripts.start dependencies.@react-router/serve && npm install --package-lock-only --ignore-scripts"
text="React Router" also=("/nothing 404")
