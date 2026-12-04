FROM node:22-slim

ENV NODE_ENV=production \
    HOST=0.0.0.0

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm install --omit=dev

COPY . .

EXPOSE 3000

CMD ["node", "server.js"]
