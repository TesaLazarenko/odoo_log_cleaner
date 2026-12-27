#!/usr/bin/env bash
# Make one version of Odoo restart, reach its limits and refuse logins: ./events.sh {17|18|19|20}
# The logs are logs/<version>/events-*.log; all the rest is removed at the end.
set -euo pipefail
cd "$(dirname "$0")"
export VERSION=$1 LAB_UID=${LAB_UID:-$(id -u)} LAB_GID=${LAB_GID:-$(id -g)}
export COMPOSE_FILE=events.yml
server="odoo-log-events-$VERSION-server"
database=events

say() { echo "$(date +%T) Odoo $VERSION: $*"; }

sql() { docker compose exec -T db psql -qtU odoo "$database" -c "$1"; }

run_odoo() { docker compose run --rm -T odoo odoo -d "$database" "$@"; }

serve() { # log, server arguments...
    local log=$1
    shift
    docker compose run --rm -d --name "$server" odoo odoo -d "$database" --db-filter="^$database\$" \
        --logfile="/logs/events-$log.log" "$@" >/dev/null
    wait_ready
}

wait_ready() {
    for _ in $(seq 120); do
        docker exec "$server" curl -fso /dev/null http://localhost:8069/web/login && return
        sleep 0.5
    done
    echo "Odoo $VERSION does not answer" >&2
    return 1
}

wait_gone() {
    while docker container inspect "$server" >/dev/null 2>&1; do sleep 0.5; done
}

stop() {
    # Odoo 19 has already ended by itself if it lost the database
    docker stop -t 90 "$server" >/dev/null 2>&1 || true
    wait_gone
}

get() { # path, seconds to wait for the answer
    docker exec "$server" curl -s -o /dev/null -w "$1 %{http_code}\n" --max-time "${2:-60}" \
        "http://localhost:8069$1" || true
}

start_job() { # names of the jobs in slow_demo
    local names
    names=$(printf "'%s'," "$@")
    sql "UPDATE ir_cron SET active = true, nextcall = now() AT TIME ZONE 'utc' - interval '1 minute'
         WHERE id IN (SELECT res_id FROM ir_model_data
                      WHERE module = 'slow_demo' AND model = 'ir.cron' AND name IN (${names%,}))"
}

stop_jobs() { sql "UPDATE ir_cron SET active = false $1"; }

own_job() { echo "(SELECT res_id FROM ir_model_data WHERE module = 'slow_demo' AND name = '$1')"; }

prefork() {
    serve prefork --workers=2 --max-cron-threads=1 --limit-time-real=12 --limit-time-real-cron=20 \
        --limit-time-cpu=4 --limit-request=25 --limit-memory-soft=900000000 --limit-memory-hard=2400000000
    for _ in $(seq 60); do get /web/login >/dev/null; done
    get "/slow/memory?mib=600"
    sleep 1
    get "/slow/cpu?seconds=9"
    get "/slow/sleep?seconds=25"
    for _ in 1 2 3 4; do get "/slow/conflict?seconds=1" & done
    wait
    start_job cron_long
    sleep 100
    docker exec "$server" python3 /scripts/kill_worker.py 0
    sleep 6
    docker kill -s HUP "$server" >/dev/null
    sleep 12
    get /web/login
    stop
}

threaded() {
    stop_jobs "WHERE id = $(own_job cron_long)"
    serve threaded --workers=0 --max-cron-threads=1 --limit-time-real=15 --limit-time-real-cron=30 \
        --limit-memory-soft=1100000000 --limit-memory-hard=0 --db_maxconn=6
    start_job cron_good cron_failing
    sleep 65
    get "/slow/sleep?seconds=22"
    sleep 3
    wait_ready
    get "/slow/memory?mib=900"
    sleep 65
    wait_ready
    for _ in $(seq 6); do get "/slow/conflict?seconds=2.5" & done
    wait
    start_job cron_long
    sleep 100
    wait_ready
    stop
}

conflict() {
    sql "UPDATE ir_act_server SET code = 'env.cr.execute(\"SELECT pg_sleep(100)\")'
         WHERE id = (SELECT ir_actions_server_id FROM ir_cron WHERE id = $(own_job cron_long))"
    stop_jobs ""
    start_job cron_long
    serve conflict --workers=2 --max-cron-threads=1 --limit-time-real=120 --limit-time-real-cron=75
    docker compose exec -T db sh -c "for _ in \$(seq 160); do psql -qU odoo $database -c \"
        UPDATE ir_config_parameter SET value = '1' WHERE key = 'slow_demo.counter'\"; sleep 0.15; done" &
    get "/slow/conflict?seconds=1" 100
    wait
    sleep 330
    docker compose stop -t 2 db
    sleep 8
    get /web/login 20
    sleep 60
    docker compose start db
    sleep 10
    get /web/login 20
    stop
}

update() {
    stop_jobs ""
    serve update --workers=0 --limit-time-real=15
    get "/slow/sleep?seconds=100" 130
    sleep 5
    wait_ready
    docker kill "$server" >/dev/null
    wait_gone
    for workers in 0 2; do
        run_odoo -u slow_demo --stop-after-init --logfile=/logs/events-update.log --workers="$workers"
    done
    serve update --workers=3 --limit-time-real=90 --limit-memory-hard=700000000
    get "/slow/memory?mib=900"
    docker exec "$server" python3 /scripts/kill_worker.py 1
    sleep 8
    for _ in $(seq 6); do get /web/login; done
    stop
}

nodb() {
    docker compose run --rm -d --name "$server" odoo odoo --db-filter="^$database\$" \
        --logfile=/logs/events-nodb.log --workers=2 --max-cron-threads=1 >/dev/null
    sleep 6
    for _ in $(seq 12); do get /web/login >/dev/null; sleep 0.4; done
    sleep 12
    stop
}

oom() {
    MEMORY=900m serve oom --workers=2 --max-cron-threads=1 --limit-memory-soft=700000000 --limit-memory-hard=0
    sleep 10
    get "/slow/memory?mib=420"
    sleep 3
    get "/slow/memory?mib=1500"
    sleep 4
    get /web/login
    stop
}

accounts() {
    local database=accounts mail=auth_totp_mail token
    ((VERSION >= 19)) || mail=auth_totp_mail_enforce
    run_odoo -i "base,web,auth_signup,auth_totp,$mail" --without-demo=all --stop-after-init --log-level=error
    shell <scripts/setup_accounts.py
    serve accounts --workers=0 --max-cron-threads=0
    use_accounts passwords
    token=$(shell <scripts/reset_token.py | sed -n 's/^TOKEN=//p')
    use_accounts link "$token"
    sql "UPDATE res_users SET totp_secret = 'JBSWY3DPEHPK3PXP' WHERE login = 'anna@acme.example';
         INSERT INTO ir_config_parameter (key, value) VALUES ('auth_totp.policy', 'all_required')"
    stop
    serve accounts --workers=0 --max-cron-threads=0
    use_accounts codes
    use_accounts block
    stop
}

shell() { docker compose run --rm -T odoo odoo shell -d "$database" --no-http --log-level=error; }

use_accounts() { docker exec "$server" python3 /scripts/use_accounts.py "$VERSION" "$database" "$@"; }

clean_up() {
    docker rm -f "$server" >/dev/null 2>&1 || true
    docker compose down --volumes --remove-orphans >/dev/null 2>&1
}

trap clean_up EXIT
docker compose up -d --wait db
run_odoo -i slow_demo --without-demo=all --stop-after-init --log-level=error
# The later scenarios turn the scheduled jobs off, so the order matters
for scenario in ${SCENARIOS:-prefork threaded conflict update nodb oom accounts}; do
    say "$scenario"
    rm -f "logs/$VERSION/events-$scenario.log"
    "$scenario"
done
say "done"
