#!/usr/bin/env bash
# Manage the Odoo log lab: ./lab.sh {up|install|generate|amplify|report|events|stop|clean} [17 18 19 20]
set -euo pipefail
cd "$(dirname "$0")"
export LAB_UID=${LAB_UID:-$(id -u)} LAB_GID=${LAB_GID:-$(id -g)}

usage() {
    echo "Usage: $0 {up|install|generate|amplify|report|events|stop|clean} [17 18 19 20]" >&2
    exit 1
}

run_odoo() { # version, arguments...
    local version=$1
    shift
    docker compose run --rm -T "odoo$version" odoo -d "odoo$version" "$@"
}

has_database() {
    docker compose exec -T db psql -U odoo -d "odoo$1" -Atc \
        "SELECT 1 FROM ir_module_module WHERE name = 'website_sale' AND state = 'installed'" 2>/dev/null | grep -q 1
}

install() {
    local version=$1 modules
    if has_database "$version"; then
        echo "Odoo $version is already installed"
        return
    fi
    modules=${MODULES:-$(docker compose run --rm -T --no-deps --entrypoint python3 "odoo$version" /scripts/list_modules.py)}
    echo "Odoo $version: installing $(tr , '\n' <<<"$modules" | wc -l) modules"
    run_odoo "$version" -i "$modules" --without-demo=all --stop-after-init --workers=0 \
        --max-cron-threads=0 --logfile=/logs/install.log
    has_database "$version" || { echo "Odoo $version: installation failed, see logs/$version/install.log" >&2; return 1; }
}

up() { # Deploy from scratch: only the missing parts are created
    install "$1"
    if [[ -f logs/$1/large.log ]]; then
        echo "Odoo $1 already has logs"
    else
        generate "$1"
    fi
}

phase() { # version, phase, server arguments...
    local version=$1 name=$2 container="odoo-log-lab-$1" status=0
    shift 2
    docker compose run --rm -d --name "$container" "odoo$version" odoo -d "odoo$version" \
        --db-filter="^odoo$version\$" "$@" >/dev/null
    for _ in $(seq 90); do
        docker exec "$container" curl -fso /dev/null http://localhost:8069/web/login && break
        sleep 2
    done
    docker exec "$container" python3 /scripts/generate_traffic.py "$name" || status=$?
    docker stop -t 30 "$container" >/dev/null
    while docker container inspect "$container" >/dev/null 2>&1; do sleep 1; done
    return "$status"
}

generate() {
    local version=$1 debug=(--log-level=debug)
    has_database "$version" || { echo "Odoo $version is not installed" >&2; return 1; }
    rm -f "logs/$version"/odoo-*.log "logs/$version"/{scenario,secrets}.json "logs/$version"/large*
    docker compose run --rm -T "odoo$version" odoo shell -d "odoo$version" --no-http \
        --logfile=/logs/setup.log <scripts/setup_data.py
    if ((version >= 20)); then
        debug+=(--log-handler=odoo.http.server.headers:DEBUG)
        phase "$version" json --log-config=/etc/odoo/log-json.json
    fi
    phase "$version" info --logfile=/logs/odoo-info.log
    phase "$version" debug --logfile=/logs/odoo-debug.log "${debug[@]}"
    phase "$version" sql --logfile=/logs/odoo-sql.log --log-level=debug_sql --max-cron-threads=0
    report "$version"
    amplify "$version"
}

amplify() {
    echo "== Odoo $1"
    docker compose run --rm -T --no-deps --entrypoint python3 "odoo$1" /scripts/amplify.py "${LARGE_MIB:-800}"
}

report() {
    echo "== Odoo $1"
    docker compose run --rm -T --no-deps --entrypoint python3 "odoo$1" /scripts/report.py
}

command=${1:-}
shift || usage
versions=("$@")
((${#versions[@]})) || versions=(17 18 19 20)
for version in "${versions[@]}"; do
    [[ $version =~ ^(17|18|19|20)$ ]] || usage
    mkdir -p "logs/$version" "data/$version"
done

case $command in
    up | install | generate)
        docker compose up -d --wait db mock
        for version in "${versions[@]}"; do "$command" "$version"; done
        ;;
    amplify) for version in "${versions[@]}"; do amplify "$version"; done ;;
    report) for version in "${versions[@]}"; do report "$version"; done ;;
    events) for version in "${versions[@]}"; do ./events.sh "$version"; done ;;
    stop) docker compose stop ;;
    clean)
        docker compose down --volumes
        rm -rf logs data
        ;;
    *) usage ;;
esac
