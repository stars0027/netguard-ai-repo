FROM node:22-alpine
RUN apk add --no-cache su-exec
WORKDIR /app
COPY . .
RUN chmod +x /app/docker-entrypoint.sh
ENV NODE_ENV=production DATA_DIR=/data PORT=3000
VOLUME /data
EXPOSE 3000
# starts as root only to fix the disk's ownership, then runs the app as the unprivileged "node" user
ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["node", "--no-warnings", "server/index.js"]
