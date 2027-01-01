# autosp's PHP test image (Task 118, D-129): the pinned official PHP, the extensions common suites
# need, the pinned Composer and autosp's own runner files. Built by scripts/setup-test-images.sh.
# Task 119 (D-130): the mysql and psql programs, which suites use to load a schema dump, and Xdebug,
# built but not switched on: only autosp's own tests load it (autosp/own.php).
ARG BASE
ARG COMPOSER
FROM ${COMPOSER} AS composer
FROM ${BASE}
ADD --checksum=sha256:d57629a0f312a0b5e6ff7c8b68c57774c743904682ee0e7ac13a2f050cd1a97a https://pecl.php.net/get/redis-6.4.0.tgz /tmp/redis.tgz
ADD --checksum=sha256:f073de91bea046106abf4d6071c963ea71e58571df6ce58948ceca89d121cb2d https://pecl.php.net/get/xdebug-3.5.3.tgz /tmp/xdebug.tgz
RUN set -eux; \
    sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources; \
    apt-get update; \
    apt-get install -y --no-install-recommends default-mysql-client postgresql-client libbz2-dev libfreetype-dev libgmp-dev libicu-dev \
      libjpeg62-turbo-dev libldap-dev libpng-dev libpq-dev libwebp-dev libxslt1-dev \
      libzip-dev; \
    mysql --version; psql --version; \
    rm -rf /var/lib/apt/lists/*; \
    docker-php-ext-configure gd --with-freetype --with-jpeg --with-webp; \
    mkdir -p /usr/src/php/ext/redis; \
    tar -xzf /tmp/redis.tgz -C /usr/src/php/ext/redis --strip-components=1; \
    docker-php-ext-install -j"$(nproc)" bcmath bz2 exif gd gmp intl ldap mysqli pcntl pdo_mysql \
      pdo_pgsql pgsql redis xsl zip; \
    mkdir /tmp/xdebug; tar -xzf /tmp/xdebug.tgz -C /tmp/xdebug --strip-components=1; \
    cd /tmp/xdebug; phpize; ./configure --enable-xdebug; make -j"$(nproc)"; make install; cd /; \
    docker-php-source delete; rm -rf /tmp/*
# Task 120 (D-135): the parser autosp's own reading of a repo uses, BSD-3-Clause, v5.10.0
ADD --checksum=sha256:0cad4ead1008d568adac7bb71e1bc04bb01a917e5b81c1496468d06c7d77dca1 https://codeload.github.com/nikic/PHP-Parser/tar.gz/95d3450d7b8421795182fb4e310aa3c949423fa7 /tmp/parser.tgz
RUN set -eux; mkdir /tmp/parser; tar -xzf /tmp/parser.tgz -C /tmp/parser --strip-components=1; \
    mkdir -p /opt/autosp/php; mv /tmp/parser/lib /opt/autosp/php/parser; \
    mv /tmp/parser/LICENSE /opt/autosp/php/parser/; rm -rf /tmp/*
COPY --from=composer /usr/bin/composer /opt/autosp/php/composer.phar
COPY autosp/ /opt/autosp/php/
# The supervisor's own PHP: it may be run but not read, so the kernel keeps its memory and open
# files from every other process of the same user (the repo's tests).
RUN cp /usr/local/bin/php /opt/autosp/php/supervisor && chmod 0711 /opt/autosp/php/supervisor
