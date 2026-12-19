#!/bin/bash
# Runs the unit tests, then examples/smoke against a real PostgreSQL.
# With FANG_SERVER=external it expects one on 127.0.0.1:55432 already
# (user, password and database `fang`); otherwise it starts one with Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
out=build/shim
./shim/build.sh "$out"
rustc --edition 2024 -C opt-level=1 --test --crate-name fang --extern coil="$out/libcoil.rlib" \
    "$out/src/lib.rs" -o "$out/unit"
"$out/unit" --quiet

if [ "${FANG_SERVER:-docker}" = docker ]; then
  docker rm -f fang-test-postgres > /dev/null 2>&1 || true
  docker run -d --rm --name fang-test-postgres -p 127.0.0.1:55432:5432 \
      -e POSTGRES_USER=fang -e POSTGRES_PASSWORD=fang -e POSTGRES_DB=fang "${FANG_IMAGE:-postgres:18-alpine}" > /dev/null
  trap 'docker rm -f fang-test-postgres > /dev/null 2>&1' EXIT
  for _ in $(seq 1 60); do
    docker exec fang-test-postgres psql -U fang -h 127.0.0.1 -c 'select 1' > /dev/null 2>&1 && break
    sleep 0.5
  done
fi
"$out/smoke"
