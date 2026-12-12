FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache python3 openssh-client openssh-server openssl \
    && adduser -D diag && passwd -d diag

WORKDIR /app
COPY services/ ./
COPY checks/client.py ./client.py
COPY checks/isolation.py ./isolation.py
RUN chmod 755 start_sshd.sh diagnostic.py
ENV PYTHONUNBUFFERED=1
