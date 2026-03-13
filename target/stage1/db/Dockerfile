FROM mysql:8.0

# Intentional misconfigurations:
# - Database port exposed to the network (should be internal only)
# - Weak root password (set via docker-compose env: root)
# - Weak app user credentials (admin / admin123)
# - init.sql creates a table with sensitive data in plaintext

COPY init.sql /docker-entrypoint-initdb.d/init.sql

EXPOSE 3306