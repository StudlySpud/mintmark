#!/usr/bin/env bash
# A plain deploy for one app, for a host without a deploy tool (run it by hand, from cron or from
# your own automation). Goes on the deploy host. Change: the variables below. The compose file
# comes from the repository, as with Komodo, so a merged change to it deploys; the .env stays
# outside the checkout. Run it as the
# deploy user, the one that owns the checkout and runs Docker Compose
# (docs/install/deploy-host.md). The host must have been set up once, ledger included.
#
# It stops at the first failure: if render fails, the previous .env stays and the running
# containers keep their old configuration. The message names what to do.
set -euo pipefail

checkout=/srv/infra                  # the host's checkout of the repository
host_dir=hosts/app-host-01           # the host's folder in it
service=myapp                        # the app
app_dir=/srv/myapp                   # where its .env lives, outside the checkout
export SOPS_AGE_KEY_FILE=/etc/age/host.key

cd "$checkout"
git pull --ff-only
mintmark render --dir "$host_dir" --service "$service" --out "$app_dir/.env"
docker compose -f "$checkout/$host_dir/$service/compose.yaml" --project-directory "$app_dir" up -d
