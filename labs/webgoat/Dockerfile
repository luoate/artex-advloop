FROM maven:3.9.9-eclipse-temurin-11@sha256:8d3b35643e52d707b16a3e9b52698be1b75c2b45beb5d0e37d35e881f0a18ced AS build
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY
WORKDIR /build
COPY app/pom.xml ./
COPY app/src ./src
RUN set -eux; \
    proxy="${HTTP_PROXY#*://}"; \
    if [ -n "$proxy" ]; then \
      proxy_host="${proxy%%:*}"; proxy_port="${proxy##*:}"; \
      mvn -B -ntp -DskipTests \
        -Dhttp.proxyHost="$proxy_host" -Dhttp.proxyPort="$proxy_port" \
        -Dhttps.proxyHost="$proxy_host" -Dhttps.proxyPort="$proxy_port" package; \
    else \
      mvn -B -ntp -DskipTests package; \
    fi

FROM eclipse-temurin:11-jre-jammy@sha256:48414c3b3b3476fd38078ebb2e4b21a1e62d6ff6ccf8981d4d9e226e7cca3c34 AS runtime
RUN groupadd --system --gid 10001 webgoat \
    && useradd --system --uid 10001 --gid webgoat --home-dir /app webgoat
WORKDIR /app
COPY --from=build --chown=10001:10001 /build/target/webgoat-lab-0.0.1.jar /app/app.jar
USER 10001:10001
ENV GT_SQL_LOG=/gt/sql.jsonl
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
