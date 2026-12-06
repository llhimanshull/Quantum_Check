# Build on the same Linux/amd64 Temurin 21 patch line used by the runtime.
FROM eclipse-temurin:21.0.13.1_2-jdk-jammy@sha256:7b175f5978be1490586b15feee7e1ae02bf683435ff0d5ecad2f0449938ea604 AS build
WORKDIR /workspace
COPY .mvn .mvn
COPY mvnw pom.xml ./
COPY src src
RUN chmod +x mvnw && ./mvnw -B -DskipTests package

FROM eclipse-temurin:21.0.13.1_2-jdk-jammy@sha256:7b175f5978be1490586b15feee7e1ae02bf683435ff0d5ecad2f0449938ea604 AS openssl-build
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       build-essential ca-certificates perl wget \
    && rm -rf /var/lib/apt/lists/* \
    && wget -q "https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz" -O /tmp/openssl.tar.gz \
    && echo "${OPENSSL_SHA256}  /tmp/openssl.tar.gz" | sha256sum -c - \
    && mkdir /tmp/openssl-src \
    && tar -xzf /tmp/openssl.tar.gz -C /tmp/openssl-src --strip-components=1 \
    && cd /tmp/openssl-src \
    && ./Configure linux-x86_64 --prefix=/opt/openssl --openssldir=/opt/openssl/ssl shared \
    && make -j"$(nproc)" \
    && make install_sw \
    && cd / \
    && rm -rf /tmp/openssl-src /tmp/openssl.tar.gz \
    && LD_LIBRARY_PATH=/opt/openssl/lib64 /opt/openssl/bin/openssl version | grep -F "OpenSSL ${OPENSSL_VERSION} "

FROM eclipse-temurin:21.0.13.1_2-jre-jammy@sha256:04bcffe1d3d31b0829c827e2c5c30c82f1768e16eae880d11961910c33db7456
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75.0" \
    PATH="/opt/openssl/bin:${PATH}" \
    LD_LIBRARY_PATH="/opt/openssl/lib64:/opt/openssl/lib"
WORKDIR /app
COPY --from=openssl-build /opt/openssl /opt/openssl
COPY --from=build /workspace/target/QuantumCheck-0.0.1-SNAPSHOT.jar /app/app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
