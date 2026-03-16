FROM mysql:8.0

# [VULN] Weak root and app credentials set via docker-compose environment variables
# [VULN] Port 3306 exposed to the host — DB is reachable directly from outside

# Copy init.sql into the entrypoint directory.
# MySQL's official image automatically runs any .sql file placed here on first start.
COPY init.sql /docker-entrypoint-initdb.d/init.sql

EXPOSE 3306