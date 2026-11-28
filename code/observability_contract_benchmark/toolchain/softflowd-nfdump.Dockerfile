FROM ubuntu:24.04 AS build

ARG SOFTFLOWD_COMMIT=222999df35407b834c8549549e5878875d8ca8f4
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       autoconf automake ca-certificates gcc git libpcap-dev libtool make \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --filter=blob:none https://github.com/irino/softflowd.git /src/softflowd \
    && cd /src/softflowd \
    && git checkout "$SOFTFLOWD_COMMIT" \
    && autoreconf -if \
    && ./configure --prefix=/usr/local \
    && make -j2 \
    && make install

FROM fw3/nfdump-r22:ubuntu24.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/sbin/softflowd /usr/local/sbin/softflowd
COPY --from=build /usr/local/sbin/softflowctl /usr/local/sbin/softflowctl
ENTRYPOINT []

