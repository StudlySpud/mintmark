# The minter's image (product spec N8, section 7.4; research R9 of specs/003-serve-mint-tokens).
#
# Three stages, each base pinned by digest (Renovate keeps them current, N10):
#   build     the static mintmark binary;
#   sshkeygen ssh-keygen and exactly the shared libraries it links, because the minter signs
#             receipts and generates its key through ssh-keygen and never itself (invariant 2);
#   final     distroless, no shell, non-root.
#
# Milestone 4 builds it locally for the test kit; milestone 7 publishes and signs it.

FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mintmark ./cmd/mintmark

FROM debian:13.8-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS sshkeygen
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
# Copy ssh-keygen and every library ldd names into /out, under the name the loader asks for
# (the soname) in its directory's resolved path: Debian and distroless are merged-usr, so /lib
# and /lib64 are symlinks into /usr and a real /out/lib directory could not be copied over them.
# The loader stays reachable at /lib64/... through the final image's own symlink.
RUN set -eu; \
    mkdir -p /out/usr/bin; \
    cp /usr/bin/ssh-keygen /out/usr/bin/; \
    for lib in $(ldd /usr/bin/ssh-keygen | grep -o '/[^ ]*'); do \
      dir=$(readlink -f "$(dirname "$lib")"); \
      mkdir -p "/out$dir"; \
      cp -L "$lib" "/out$dir/$(basename "$lib")"; \
    done

FROM gcr.io/distroless/base-debian13:nonroot@sha256:90ec1ffea069bc956aefca8e868eaf22db7126950e25fc63913c07a5c518ec75
COPY --from=sshkeygen /out/ /
COPY --from=build /out/mintmark /mintmark
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/mintmark"]
CMD ["serve"]
