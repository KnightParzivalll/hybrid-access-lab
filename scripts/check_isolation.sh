#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

R=$1
endpoints=""

for service in testa testb prod control; do
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q "$service")")
  port=8000
  [ "$service" != prod ] || port=22
  endpoints="$endpoints $ip:$port"
done

for c in office remote; do
  printf "Изоляция сети и независимость разрешений: %s\n" "$c"
  docker compose exec -T "$c" python3 isolation.py "$c" $endpoints > "$R/extra-$c.jsonl"
done
