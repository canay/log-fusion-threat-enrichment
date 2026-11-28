FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive TZ=UTC
RUN apt-get update \
    && apt-get install -y --no-install-recommends nfdump ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []

