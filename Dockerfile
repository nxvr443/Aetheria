FROM --platform=$BUILDPLATFORM golang:1-alpine AS builder

ARG GOPROXY=""
ARG VERSION="dev"
ARG TARGETOS="linux"
ARG TARGETARCH="amd64"
ARG TARGETVARIANT=""

ENV GOPROXY=${GOPROXY} \
    CGO_ENABLED=0

WORKDIR /src
COPY . .

RUN set -ex \
    && GOARM="" \
    && if [ "$TARGETARCH" = "arm" ]; then GOARM="${TARGETVARIANT#v}"; fi \
    && PKG="github.com/apernet/hysteria/app/v2/cmd" \
    && LDFLAGS="-s -w -X $PKG.appVersion=$VERSION -X $PKG.appType=release -X $PKG.appPlatform=$TARGETOS -X $PKG.appArch=$TARGETARCH" \
    && GOOS="$TARGETOS" GOARCH="$TARGETARCH" GOARM="$GOARM" go build -trimpath -ldflags="$LDFLAGS" -o /out/aetheria ./app

FROM alpine:latest AS dist

RUN if [ ! -e /etc/nsswitch.conf ]; then echo 'hosts: files dns' > /etc/nsswitch.conf; fi

RUN set -ex \
    && apk upgrade \
    && apk add tzdata ca-certificates iptables nftables \
    && rm -rf /var/cache/apk/*

COPY --from=builder /out/aetheria /usr/local/bin/aetheria

WORKDIR /etc/aetheria
ENTRYPOINT ["aetheria"]
CMD ["server", "-c", "/etc/aetheria/server.yaml"]
