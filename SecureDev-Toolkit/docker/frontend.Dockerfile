FROM node:20-alpine

WORKDIR /app

COPY frontend/package.json /app/package.json
COPY frontend/package-lock.json /app/package-lock.json 2>/dev/null || true
RUN npm install

COPY frontend /app

EXPOSE 5173

# Run Vite dev server in container for development
CMD ["npm", "run", "dev"]
