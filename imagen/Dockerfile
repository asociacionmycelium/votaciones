# syntax=ghcr.io/asociacionmycelium/espejo/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# check=skip=FromPlatformFlagConstDisallowed
#
# La imagen del servidor (D35): el programa `votaciones-servidor` y la página que
# firma (D31), para linux/amd64 y linux/arm64. Se construye desde la raíz del
# repositorio:
#
#   docker buildx build --platform linux/amd64 --load -t votaciones-servidor -f imagen/Dockerfile .
#
# La configuración, las reglas, los datos y la clave de la instancia no van en la
# imagen: se montan en /config, /datos y /secretos (docs/despliegue.md).
#
# Las entradas van fijadas: las imágenes base por digest, la versión de Rust por
# rust-toolchain.toml y las dependencias por Cargo.lock (--locked). La de Rust y
# el frontend de la primera línea salen de su copia en GHCR, con el mismo digest
# que en Docker Hub (imagen/espejo.txt, #52); con --build-arg RUST=rust:… y el
# mismo digest, sale lo mismo de Docker Hub. La imagen no
# sale si la página que firma no da el hash de interfaz/SHA256SUMS.

# La base final lleva glibc, libgcc y los certificados raíz del sistema, que usa
# el cliente de OpenTimestamps (D29). Su digest cambia cuando Debian actualiza
# paquetes: se renueva a mano, con su commit.
ARG RUST=ghcr.io/asociacionmycelium/espejo/rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578
ARG BASE=gcr.io/distroless/cc-debian13:nonroot@sha256:46bae1955087b0be4992274c775bbc94896c664fad4a45c0ab0cbbb6d4cf47ea

# La página que firma, siempre en x86_64: su hash publicado es el de una
# construcción en x86_64-unknown-linux-gnu (interfaz/README.md). En otra
# arquitectura de construcción, esta etapa va por emulación.
# Su caché de cargo es solo suya: esta etapa y la del servidor corren a la vez, y
# dos cargo que descomprimen en la misma chocan («File exists»).
FROM --platform=linux/amd64 ${RUST} AS pagina
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /votaciones
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=registro-pagina \
    rustup toolchain install \
    && cargo install --locked "wasm-bindgen-cli@$(sed -n 's/^wasm-bindgen = "=\(.*\)"$/\1/p' Cargo.toml)" \
    && interfaz/construir.sh --comprobar

# El programa, compilado en la arquitectura de construcción para la de destino:
# la etapa final no tiene RUN, así que no hace falta emulación.
FROM --platform=$BUILDPLATFORM ${RUST} AS servidor
ARG TARGETARCH
ARG BUILDARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) gcc=gcc-x86-64-linux-gnu; libc=libc6-dev-amd64-cross ;; \
      arm64) gcc=gcc-aarch64-linux-gnu; libc=libc6-dev-arm64-cross ;; \
      *) echo "arquitectura no prevista: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    paquetes=""; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then paquetes="$gcc $libc"; fi; \
    apt-get update -qq; \
    apt-get install -y -qq --no-install-recommends $paquetes; \
    rm -rf /var/lib/apt/lists/*
WORKDIR /votaciones
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=registro-$BUILDARCH \
    --mount=type=cache,target=/votaciones/target,id=target-$BUILDARCH-$TARGETARCH \
    set -eu; \
    case "$TARGETARCH" in \
      amd64) triple=x86_64-unknown-linux-gnu; prefijo=x86_64-linux-gnu ;; \
      arm64) triple=aarch64-unknown-linux-gnu; prefijo=aarch64-linux-gnu ;; \
    esac; \
    rustup toolchain install; \
    rustup target add "$triple"; \
    # aws-lc-sys compila siempre su propia copia de AWS-LC, nunca la del sistema.
    export AWS_LC_SYS_USE_SYSTEM=0; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      variable=$(echo "$triple" | tr 'a-z-' 'A-Z_'); \
      export "CARGO_TARGET_${variable}_LINKER=$prefijo-gcc"; \
      export "CC_$(echo "$triple" | tr '-' '_')=$prefijo-gcc"; \
      export "AR_$(echo "$triple" | tr '-' '_')=$prefijo-ar"; \
    fi; \
    cargo build --locked --release -p votaciones-servidor --target "$triple"; \
    cp "target/$triple/release/votaciones-servidor" /votaciones-servidor

# La imagen final: sin shell ni gestor de paquetes, con el usuario nonroot.
FROM ${BASE}
COPY --from=servidor /votaciones-servidor /usr/local/bin/votaciones-servidor
COPY --from=pagina /votaciones/target/interfaz/firmar.html /usr/share/votaciones/firmar.html
USER nonroot
EXPOSE 8080
ENTRYPOINT ["votaciones-servidor"]
CMD ["/config/instancia.yaml"]
