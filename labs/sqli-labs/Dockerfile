FROM acgpiano/sqli-labs:latest

USER root

COPY gt-general.cnf /etc/mysql/conf.d/gt-general.cnf
COPY gt-patch.pl /usr/local/bin/gt-patch.pl

RUN mkdir -p /var/log/mysql-gt \
    && chown -R mysql:mysql /var/log/mysql-gt \
    && chmod +x /usr/local/bin/gt-patch.pl \
    && (command -v perl >/dev/null 2>&1 && /usr/local/bin/gt-patch.pl || echo "perl missing; patch at runtime")

# Patch again at container start in case the image populates /var/www/html later.
CMD ["sh", "-c", "/usr/local/bin/gt-patch.pl 2>/dev/null || true; exec /run.sh"]
