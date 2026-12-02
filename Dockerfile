FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY server.js database.sql index.html styles.css app.js ./
ENV NODE_ENV=production
EXPOSE 10000
CMD ["node", "server.js"]
