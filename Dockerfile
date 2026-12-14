# The minter's image (product spec N8, section 7.4; research R9 of specs/003-serve-mint-tokens).
#
# Two stages, each base pinned by tag and digest (Renovate keeps them current, N10):
#   build  the static mintmark binary, with the Go that go.mod's toolchain names;
#   final  Debian slim with openssh-client from Debian's own packages, because the minter signs
#          receipts and generates its key through ssh-keygen and never itself (invariant 2).
#          A mainstream package, updated by Debian, rather than hand-copied binaries.
#
# Hardening is in how it runs (section 7.4): a non-root user, read-only root filesystem, all
# capabilities dropped, no-new-privileges, core dumps off; /data is the only writable volume.
#
# Milestone 4 builds it locally for the test kit; milestone 7 publishes and signs it.

FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mintmark ./cmd/mintmark

FROM debian:13.8-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# ssh-keygen looks its user up (getpwuid), so the minter's uid has an entry; no home, no login.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 65532 --user-group --no-create-home --home-dir /nonexistent \
      --shell /usr/sbin/nologin mintmark \
 && install -d -o 65532 -g 65532 -m 0700 /data
COPY --from=build /out/mintmark /mintmark
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/mintmark"]
CMD ["serve"]
