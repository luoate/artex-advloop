FROM maven:3.9.9-eclipse-temurin-11@sha256:8d3b35643e52d707b16a3e9b52698be1b75c2b45beb5d0e37d35e881f0a18ced AS build
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY
WORKDIR /build
COPY pom.xml ./
RUN proxy="${HTTP_PROXY#*://}" \
    && proxy_host="${proxy%%:*}" \
    && proxy_port="${proxy##*:}" \
    && mvn -B -ntp -DskipTests \
      -Dhttp.proxyHost="$proxy_host" -Dhttp.proxyPort="$proxy_port" \
      -Dhttps.proxyHost="$proxy_host" -Dhttps.proxyPort="$proxy_port" \
      dependency:go-offline
COPY src ./src
COPY client ./client
RUN proxy="${HTTP_PROXY#*://}" \
    && proxy_host="${proxy%%:*}" \
    && proxy_port="${proxy##*:}" \
    && mvn -B -ntp -DskipTests \
      -Dhttp.proxyHost="$proxy_host" -Dhttp.proxyPort="$proxy_port" \
      -Dhttps.proxyHost="$proxy_host" -Dhttps.proxyPort="$proxy_port" \
      package

FROM eclipse-temurin:11-jre-jammy@sha256:48414c3b3b3476fd38078ebb2e4b21a1e62d6ff6ccf8981d4d9e226e7cca3c34 AS runtime
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY
ENV DEBIAN_FRONTEND=noninteractive
RUN export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" no_proxy="$NO_PROXY" \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl cowsay \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 vulnado \
    && useradd --system --uid 10001 --gid vulnado --home-dir /app vulnado
WORKDIR /app
COPY --from=build --chown=10001:10001 /build/target/vulnado-0.0.1-SNAPSHOT.jar /app/app.jar
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
