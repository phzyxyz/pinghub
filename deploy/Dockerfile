FROM node:22-bookworm@sha256:a9d1a8d55c021ed343f07bf360b214da01a663c00e1ea1ab925e64b296611a31 AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json* ./
RUN npm ci
COPY ui/ ./
RUN npm run build

FROM rust:1.99-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends cmake pkg-config python3 && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY plugins/schemas ./plugins/schemas
COPY config.example.yaml config.server.yaml ./
COPY --from=ui /ui/dist ./ui/dist
# Small machines pass --build-arg CARGO_BUILD_JOBS=1. Unset keeps one job per CPU.
ARG CARGO_BUILD_JOBS
ARG PINGHUB_BUILD_ID=local
RUN PINGHUB_BUILD_ID="$PINGHUB_BUILD_ID" cargo build --locked --release -p pinghubd -p pinghub-plugin

COPY LICENSE NOTICE TRADEMARKS.md THIRD_PARTY.md ./
COPY licenses ./licenses
COPY scripts/release_notices.py ./scripts/
RUN --mount=type=bind,from=ui,source=/ui,target=/src/ui python3 scripts/release_notices.py /notices

# Package only the programs and libraries used by the published Linux runtime.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update \
 && apt-get -y --no-install-recommends upgrade \
 && apt-get install -y --no-install-recommends ca-certificates tini gcc libc6-dev make pkg-config libssl-dev libnghttp2-dev xz-utils
# Upstream release signature checked against Daniel Stenberg's release key.
# Keep the full tarball hash pinned and update the offline collector together.
ADD --checksum=sha256:fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174 https://curl.se/download/curl-8.24.0.tar.xz /tmp/curl.tar.xz
RUN --network=none set -eu; \
    mkdir /tmp/client; tar -xJf /tmp/curl.tar.xz -C /tmp/client --strip-components=1; cd /tmp/client; \
    CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE" LDFLAGS="-pie -Wl,-z,relro,-z,now" \
    ./configure --disable-shared --enable-static --with-openssl --with-nghttp2 --without-libpsl \
      --with-ca-bundle=/etc/ssl/certs/ca-certificates.crt --without-ca-path \
      --without-libidn2 --without-brotli --without-zstd --without-zlib --without-libssh2 \
      --disable-ftp --disable-file --disable-ipfs --disable-ldap --disable-ldaps \
      --disable-rtsp --disable-dict --disable-telnet --disable-tftp --disable-pop3 \
      --disable-imap --disable-smtp --disable-gopher --disable-mqtt \
      --disable-websockets --disable-alt-svc --disable-manual --disable-docs; \
    make -j3; install -s src/curl /usr/local/bin/curl; \
    curl -V; curl -V | grep -Fx 'Protocols: http https'
COPY --from=build /src/target/release/pinghubd /src/target/release/pinghubctl /src/target/release/pinghub-plugin /usr/local/bin/
COPY docs/docker-release.md /usr/share/pinghub/docs/
COPY --from=build /notices/ /usr/share/pinghub/
COPY deploy/config.yaml deploy/config.demo.yaml /usr/share/pinghub/
COPY deploy/entrypoint.sh /usr/local/bin/pinghub-entrypoint
RUN --network=none <<'ASSEMBLE'
set -eu
sed -i 's/\r$//' /usr/local/bin/pinghub-entrypoint
chmod 755 /usr/local/bin/pinghub-entrypoint
mkdir -p /rootfs/usr/bin /rootfs/usr/local/bin /rootfs/usr/share/doc/curl /rootfs/etc/ssl/certs \
         /rootfs/var/lib/dpkg /rootfs/app/data /rootfs/tmp
chown 10001:10001 /rootfs/app /rootfs/app/data
chmod 1777 /rootfs/tmp
cp -a /usr/share/pinghub /rootfs/usr/share/
cp /tmp/client/COPYING /rootfs/usr/share/doc/curl/copyright
cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/
cp /usr/lib/os-release /rootfs/etc/os-release
printf 'hosts: files dns\npasswd: files\ngroup: files\n' > /rootfs/etc/nsswitch.conf
echo 'pinghub:x:10001:10001:Pinghub:/app:/bin/false' > /rootfs/etc/passwd
echo 'pinghub:x:10001:' > /rootfs/etc/group
ln -s usr/bin /rootfs/bin
ln -s dash /rootfs/usr/bin/sh
cp /usr/local/bin/pinghub-entrypoint /rootfs/usr/local/bin/
# Compute the dependency closure from trusted build outputs. Keep dpkg records
# and copyright notices for every runtime file including the loader.
printf '%s\n' base-files ca-certificates > /tmp/packages
for exe in /usr/bin/dash /usr/bin/mkdir /usr/bin/id /usr/bin/cat /usr/bin/tini \
           /usr/local/bin/pinghubd /usr/local/bin/pinghubctl /usr/local/bin/pinghub-plugin /usr/local/bin/curl; do
    cp -L --parents "$exe" /rootfs
    echo "$exe" >> /tmp/programs
    case "$exe" in /usr/bin/*) dpkg-query -S "$exe" | cut -d: -f1 >> /tmp/packages ;; esac
    ldd "$exe" > /tmp/needed
    if grep -q 'not found' /tmp/needed; then cat /tmp/needed; exit 1; fi
    awk '/=> \// {print $3} $1 ~ /^\// {print $1}' /tmp/needed >> /tmp/libs
done
sort -u /tmp/libs > /tmp/unique
while read -r lib; do
    cp -L --parents "$lib" /rootfs
    owner=$(dpkg-query -S "$(readlink -f "$lib")")
    echo "${owner%%:*}" >> /tmp/packages
done < /tmp/unique
sort -u /tmp/packages > /tmp/shipped
cd /rootfs/usr/share/pinghub
while read -r package; do
    dpkg-query -s "$package" >> /rootfs/var/lib/dpkg/status
    echo >> /rootfs/var/lib/dpkg/status
    mkdir -p "/rootfs/usr/share/doc/$package"
    cp -L "/usr/share/doc/$package/copyright" "/rootfs/usr/share/doc/$package/copyright"
done < /tmp/shipped
dpkg-query -W -f='${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n' $(cat /tmp/shipped) > runtime.tsv
cat runtime.tsv
# The runtime uses libgcc_s for unwinding. Check all linked objects for
# new C++ or message catalog dependencies before discarding the build tools.
cat /tmp/programs /tmp/unique > /tmp/objects
while read -r elf; do
    readelf -W -d --dyn-syms "/rootfs$elf" > /tmp/elf
    if grep -Eq 'lib(std|sup)?c\+\+|GLIBCXX_|CXXABI_|UND[[:space:]]+(__)?catopen(@|$)' /tmp/elf; then
        echo "Review C++ or locale catalog dependency in $elf" >&2
        exit 1
    fi
done < /tmp/objects
# Check what the assembled libc actually loads. Leave the probe and all
# build tools outside the runtime layer.
cat > /tmp/locales.c <<'C'
#include <iconv.h>
#include <locale.h>
#include <string.h>
int main(void) {
    const char *locale = setlocale(LC_ALL, "");
    if (!locale || strcmp(locale, "C")) return 1;
    if (setlocale(LC_CTYPE, "yi_US") || setlocale(LC_CTYPE, "yi_US.CP1255") ||
        setlocale(LC_CTYPE, "yi_US.CP1258")) return 2;
    if (iconv_open("CP1255", "UTF-8") != (iconv_t)-1 ||
        iconv_open("CP1258", "UTF-8") != (iconv_t)-1) return 3;
    return iconv_open("UTF-8", "UTF-8") == (iconv_t)-1;
}
C
cc -Wall -Werror /tmp/locales.c -o /rootfs/tmp/check-locales
LANG=C LC_ALL=C chroot --userspec=10001:10001 /rootfs /tmp/check-locales
rm /rootfs/tmp/check-locales
chroot /rootfs /usr/local/bin/curl -V
chroot /rootfs /usr/local/bin/pinghubd --version
ASSEMBLE

FROM scratch
COPY --from=2 /rootfs/ /
ARG PINGHUB_BUILD_ID=local
ARG PINGHUB_VERSION=local
LABEL org.opencontainers.image.title="Pinghub" \
      org.opencontainers.image.source="https://github.com/phzyxyz/pinghub" \
      org.opencontainers.image.url="https://pinghub.phzyx.xyz/" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.revision="$PINGHUB_BUILD_ID" \
      org.opencontainers.image.version="$PINGHUB_VERSION" \
      xyz.phzyx.pinghub.curl="8.24.0"
USER 10001:10001
WORKDIR /app
# Only the built-in C locale is present in the scratch filesystem.
ENV PINGHUB_ADMIN_USER=admin LANG=C LC_ALL=C
EXPOSE 80 443 443/udp 9080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["curl", "-q", "--noproxy", "*", "--fail", "--location", "--max-redirs", "0", "--silent", "--show-error", "--max-time", "3", "--output", "/dev/null", "http://127.0.0.1:9080/api/session?ready=1"]
ENTRYPOINT ["/usr/local/bin/pinghub-entrypoint"]
