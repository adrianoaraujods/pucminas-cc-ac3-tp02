#!/bin/sh
# Ajusta o número de workers do prefork ao número de CPUs lógicas do cpuset.
# WORKERS é passado pelo harness (docker run -e WORKERS=N).
set -eu

WORKERS="${WORKERS:-8}"
MAX_INPUT_VARS="${MAX_INPUT_VARS:-}"

if [ -n "$MAX_INPUT_VARS" ]; then
    # Ablação: a mesma versão 5.3.9 com o limite elevado volta a aceitar
    # o corpo inteiro e, portanto, volta a ser vulnerável.
    sed -i -E "s/^max_input_vars.*/max_input_vars = ${MAX_INPUT_VARS}/" \
        /opt/php/lib/php.ini
fi

sed -i -E \
    -e "s/^([[:space:]]*)StartServers.*/\1StartServers ${WORKERS}/" \
    -e "s/^([[:space:]]*)MinSpareServers.*/\1MinSpareServers ${WORKERS}/" \
    -e "s/^([[:space:]]*)MaxSpareServers.*/\1MaxSpareServers ${WORKERS}/" \
    -e "s/^([[:space:]]*)MaxClients.*/\1MaxClients ${WORKERS}/" \
    /etc/apache2/apache2.conf

# Apache 2.2: um processo filho atende uma requisição por vez.
exec /usr/sbin/apache2ctl -D FOREGROUND
