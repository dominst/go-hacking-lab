FROM nginx:1.18

# Intentional misconfigurations:
# - server_tokens on  → response headers reveal "nginx/1.18.x"
# - autoindex on      → directory listing exposed
# - no security headers

COPY nginx.conf /etc/nginx/nginx.conf
COPY html/ /usr/share/nginx/html/

EXPOSE 80