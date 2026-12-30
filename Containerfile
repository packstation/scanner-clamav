# Build: podman build -t scanner-clamav -f Containerfile .
# It has no ClamAV. "install" writes the program and the files for ClamAV to a volume, and the image of ClamAV starts them.

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
ARG VERSION=dev
ARG TARGETOS TARGETARCH
COPY go.mod *.go ./
COPY internal internal
COPY files files
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.Version=$VERSION" -o /out/scanner-clamav .
RUN mkdir -p /out/licenses/go /out/scanner && cp "$(go env GOROOT)/LICENSE" /out/licenses/go/
COPY LICENSE /out/licenses/
# A new volume belongs to the user of this image then. With a file, it also stays with this user when other containers mount it.
RUN touch /out/scanner/.keep

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.source="https://github.com/packstation/scanner-clamav" \
      org.opencontainers.image.description="ClamAV as a scanner for Packstation" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/scanner-clamav /usr/local/bin/scanner-clamav
COPY --from=build /out/licenses /licenses
COPY --from=build --chown=nonroot:nonroot /out/scanner /scanner
USER 65532:65532
ENTRYPOINT ["scanner-clamav"]
CMD ["install", "/scanner"]
