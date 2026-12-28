# The dashboard image, built from source. It only uses classic Dockerfile
# features, so it builds with or without BuildKit, for example on Dokploy.
#
#   docker build -f packaging/docker/Dockerfile --build-arg VERSION=v0.1.0 .
#
# See docs/dashboard.md for building it from a release.

FROM node:24.24.0-alpine3.25@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS ui

WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ui/.npmrc ./
RUN npm ci
COPY ui ./
ARG VERSION=dev
RUN VERSION=${VERSION} npm run build

FROM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY --from=ui /src/internal/dashboard/webui/dist ./internal/dashboard/webui/dist

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
		-ldflags "-s -w -buildid= -X github.com/theo-mazars/best-before/internal/version.Version=${VERSION}" \
		-o /out/usr/bin/bestbefore ./cmd/bestbefore \
	&& mkdir -p /out/var/lib/bestbefore \
	&& chmod 0700 /out/var/lib/bestbefore

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG VERSION=dev
LABEL org.opencontainers.image.title="Best Before dashboard" \
	org.opencontainers.image.version="${VERSION}" \
	org.opencontainers.image.source="https://github.com/theo-mazars/best-before" \
	org.opencontainers.image.licenses="AGPL-3.0-only"

COPY LICENSE /usr/share/doc/bestbefore/LICENSE
COPY --from=build /out/usr/bin/bestbefore /usr/bin/bestbefore
# Copying the parent keeps the data folder's own mode, 0700.
COPY --from=build --chown=nonroot:nonroot /out/var/lib/ /var/lib/
COPY packaging/docker/dashboard.conf /etc/bestbefore/dashboard.conf

USER nonroot
VOLUME /var/lib/bestbefore
EXPOSE 8443
ENTRYPOINT ["/usr/bin/bestbefore"]
CMD ["--config", "/etc/bestbefore/dashboard.conf"]
