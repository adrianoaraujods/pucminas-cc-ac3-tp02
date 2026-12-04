# Build do PHP com AddressSanitizer a partir de uma tag. Uso:
#   docker build -f Dockerfile --build-arg PHP_TAG=php-8.4.26 -t php2shell-exp:vuln .
#   docker build -f Dockerfile --build-arg PHP_TAG=php-8.4.27 -t php2shell-exp:fixed .
FROM debian:12-slim
ARG PHP_TAG
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential autoconf bison re2c pkg-config git ca-certificates \
    libxml2-dev libsqlite3-dev libssl-dev libonig-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git init -q php-src && cd php-src \
    && git remote add origin https://github.com/php/php-src.git \
    && git fetch -q --depth 1 origin tag ${PHP_TAG} && git checkout -q ${PHP_TAG}
WORKDIR /src/php-src
ENV CFLAGS="-fsanitize=address -fno-omit-frame-pointer -O1 -g" \
    LDFLAGS="-fsanitize=address" USE_ZEND_ALLOC=1
RUN ./buildconf --force && ./configure --disable-all --enable-session --enable-mbstring \
    --with-openssl --enable-cli --prefix=/opt/php && make -j"$(nproc)" && make install
CMD ["/opt/php/bin/php", "-v"]
