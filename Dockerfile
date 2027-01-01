# The minter's image (product spec N8, section 7.4; research R9 of docs/history/specs/003-serve-mint-tokens).
#
# Two stages, each base pinned by tag and digest (Renovate keeps them current, N10):
#   build  the static mintmark binary, with the Go that go.mod's toolchain names;
#   final  Debian slim with openssh-client from Debian's own packages, because the minter signs
#          receipts and generates its key through ssh-keygen and never itself (invariant 2).
#          A mainstream package, updated by Debian, rather than hand-copied binaries. It comes from
#          Debian's backports: post-quantum signing keys need OpenSSH 10.6, and Debian 13 has 10.0.
#
# Hardening is in how it runs (section 7.4): a non-root user, read-only root filesystem, all
# capabilities dropped, no-new-privileges, core dumps off, a memory limit with no swap
# (--memory 256m --memory-swap 256m), a small tmpfs at /tmp for the minter's private copy of
# .sops.yaml; /data is the only writable volume. The minter also turns
# core dumps off and makes itself non-dumpable at startup, whatever the runtime sets.
#
# Three stages after the builder share one hardened base:
#   base     Debian slim, openssh-client, the hardening, the non-root user and how it runs;
#   release  base plus the release binary GoReleaser built for the platform (docker buildx
#            --target release, from GoReleaser's build context: <os>/<arch>/mintmark), so the
#            published image holds the byte-identical released binary;
#   final    base plus the binary built from source here: the default target, used by CI's
#            image job and the local test kit.
# The image is the minter only. It carries no Git, so it is not a CI tool: CI uses the GitHub
# Action or the release binary (product spec N26, milestone 7).

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mintmark ./cmd/mintmark

FROM debian:13.8-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS base
# ssh-keygen looks its user up (getpwuid), so the minter's uid has an entry; no home, no login.
# No file keeps a setuid or setgid bit (su, mount, passwd, ...), and ssh-keysign, which only
# host-based ssh logins use, is removed: the image stays safe even when run without
# no-new-privileges (N8). CI checks that none remain. Only openssh-client and openssh-common, which
# holds ssh-keygen, come from backports, signed by the same Debian keys; systemd-standalone-sysusers, from
# Debian 13 itself, is the smallest package that meets its dependency, which systemd would otherwise.
RUN echo 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie-backports main' \
      > /etc/apt/sources.list.d/backports.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends openssh-client/trixie-backports openssh-common/trixie-backports \
      systemd-standalone-sysusers \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /usr/lib/openssh/ssh-keysign \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
 && useradd --system --uid 65532 --user-group --no-create-home --home-dir /nonexistent \
      --shell /usr/sbin/nologin mintmark \
 && install -d -o 65532 -g 65532 -m 0700 /data
# On PATH too, so `docker exec mintmark mintmark ...` (the operator guide's form) works. The
# link is made here, before the binary is copied in by the stage that uses this one.
RUN ln -s /mintmark /usr/local/bin/mintmark
USER 65532:65532
# No VOLUME for /data: run read-only without a /data mount and the minter fails loudly at
# startup, rather than writing to an anonymous volume that the next container loses.
EXPOSE 8080
# Docker and Komodo show the minter's readiness; warnings do not make it unhealthy (N15). Checked
# every 2 s while starting (Docker 25 and later; older engines use the interval), then every 60 s.
HEALTHCHECK --interval=60s --timeout=5s --retries=3 --start-period=30s --start-interval=2s CMD ["/mintmark", "healthcheck"]
ENTRYPOINT ["/mintmark"]
CMD ["serve"]

FROM base AS release
ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/mintmark /mintmark

FROM base AS final
COPY --from=build /out/mintmark /mintmark
