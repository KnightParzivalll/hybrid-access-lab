#!/bin/sh
set -eu
cd "$(dirname "$0")"

result_dir=${1:-results}
if [ -e "$result_dir" ]; then
  printf "Каталог %s уже существует. Укажите новый каталог: ./verify.sh <каталог>\n" "$result_dir" >&2
  exit 1
fi
mkdir "$result_dir"
printf "Каталог прогона: %s\n" "$result_dir"

date -u +%FT%TZ > "$result_dir/start.txt"
docker compose version > "$result_dir/environment.txt"
docker buildx version >> "$result_dir/environment.txt"
python3 -V >> "$result_dir/environment.txt"
docker version --format '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}' >> "$result_dir/environment.txt"
docker compose exec -T prod sh -c 'ssh -V; python3 -V; cat /etc/alpine-release; apk info -v | grep -E "^(python3|openssh-server|openssh-client-default|openssl)-[0-9]"' >> "$result_dir/environment.txt" 2>&1

for client in office remote; do
  printf "Матрица прав: %s\n" "$client"
  docker compose exec -T "$client" python3 client.py matrix > "$result_dir/$client.jsonl"
  printf "  Проверено сценариев: %s\n" "$(wc -l < "$result_dir/$client.jsonl")"
done

printf "Проверка согласования, отзыва и блокировки\n"
docker compose exec -T office python3 client.py scenarios > "$result_dir/scenarios.jsonl"

./scripts/check_isolation.sh "$result_dir"

printf "Сохраняю журналы и рассчитываю задержку отключения SSH\n"
docker compose exec -T prod cat /tmp/ssh-close.log > "$result_dir/server-eof.txt"
docker compose logs --no-log-prefix --timestamps prod > "$result_dir/sshd.log"
docker compose logs --no-log-prefix gw | grep '^{' > "$result_dir/gateway.jsonl"
docker compose exec -T control python3 -c 'import json,sqlite3; db=sqlite3.connect("/control/rights.db"); print(json.dumps(db.execute("select * from events order by t").fetchall()))' > "$result_dir/control-events.json"
docker compose ps > "$result_dir/containers.txt"

python3 scripts/report.py "$result_dir"
