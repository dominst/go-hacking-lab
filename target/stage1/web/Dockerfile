FROM nginx:1.24

# Intentional misconfigurations:
# - server_tokens on  → response headers reveal "nginx/1.18.x"
# - autoindex on      → directory listing exposed
# - no security headers
# - self-signed certificate → browser will show a warning
# - cert expires in 7 days → nearly expired
# - TLS 1.0 and 1.1 allowed → outdated, vulnerable protocols

# Install openssl to generate a self-signed TLS certificate at build time
RUN apt-get update && apt-get install -y openssl && rm -rf /var/lib/apt/lists/*

# Generate a self-signed cert valid for only 7 days — intentionally short
RUN mkdir -p /etc/nginx/ssl && \
    openssl req -x509 -nodes -days 7 \
    -newkey rsa:2048 \
    -keyout /etc/nginx/ssl/key.pem \
    -out /etc/nginx/ssl/cert.pem \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

COPY nginx.conf /etc/nginx/nginx.conf
COPY html/ /usr/share/nginx/html/

EXPOSE 80 443
