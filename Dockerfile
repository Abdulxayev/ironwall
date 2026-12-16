# Build a self-contained IronWall binary, then run it as an unprivileged user.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p ironwall

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --home-dir /var/lib/ironwall --shell /usr/sbin/nologin ironwall
COPY --from=build /src/target/release/ironwall /usr/local/bin/ironwall
COPY LICENSE-MIT LICENSE-APACHE /usr/share/doc/ironwall/
USER ironwall
WORKDIR /var/lib/ironwall
ENV IRONWALL_DATA=/var/lib/ironwall
ENV IRONWALL_BIND=0.0.0.0:8443
EXPOSE 8443 8080 5514/udp
VOLUME ["/var/lib/ironwall"]
ENTRYPOINT ["/usr/local/bin/ironwall"]
CMD ["serve"]
