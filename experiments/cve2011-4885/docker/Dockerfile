# syntax=docker/dockerfile:1
# PHP 5.3.8 (vulnerável) ou 5.3.9 (corrigido) + Apache 2.2 prefork.
#
# Uso:
#   docker build --build-arg PHP_VERSION=5.3.8 -t php538-apache .
#   docker build --build-arg PHP_VERSION=5.3.9 -t php539-apache .
#
# O ambiente é deliberadamente antigo: reproduz o alvo do CVE-2011-4885.
ARG PHP_VERSION=5.3.8
FROM debian:wheezy

ARG PHP_VERSION
ENV PHP_VERSION=${PHP_VERSION}

# O repositório wheezy está arquivado; as chaves expiraram.
RUN printf 'deb http://archive.debian.org/debian wheezy main\ndeb http://archive.debian.org/debian-security wheezy/updates main\n' > /etc/apt/sources.list \
    && printf 'Acquire::Check-Valid-Until "false";\nAPT::Get::AllowUnauthenticated "true";\n' > /etc/apt/apt.conf.d/90no-check \
    && apt-get update \
    && apt-get install -y --force-yes --no-install-recommends \
        build-essential ca-certificates curl \
        apache2 apache2-mpm-prefork apache2-prefork-dev \
        libxml2-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN curl -fsSL "https://museum.php.net/php5/php-${PHP_VERSION}.tar.gz" -o php.tar.gz \
    && tar xzf php.tar.gz \
    && cd "php-${PHP_VERSION}" \
    && ./configure \
        --prefix=/opt/php \
        --with-apxs2=/usr/bin/apxs2 \
        --disable-all \
        --enable-session \
    && make -j"$(nproc)" \
    && make install

COPY apache-experiment.conf /etc/apache2/conf.d/zz-experiment.conf
COPY php.ini /opt/php/lib/php.ini
COPY index.php /var/www/index.php
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 80
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
