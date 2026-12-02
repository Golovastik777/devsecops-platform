#!/usr/bin/env bash
# Wazuh rules on a real wazuh-analysisd: the pinned manager image loads deploy/wazuh/local_rules.xml,
# then wazuh-logtest replays events produced by the app and by Falco (see ci/wazuh_rules_test.py).
# Needs Docker and a Python with the app dependencies (app/requirements.txt, ci/requirements.txt).
source "$(dirname "$0")/lib.sh"
NAME="wazuh-logtest-$$"
SOCKET=/var/ossec/queue/sockets/logtest
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT

log "wazuh: analysisd from $WAZUH_IMAGE with deploy/wazuh/local_rules.xml"
# Only the analysis engine is needed: no agents, API or indexer.
docker run -d --name "$NAME" \
  -v "$REPO_ROOT/deploy/wazuh/local_rules.xml:/var/ossec/etc/rules/local_rules.xml:ro" \
  --entrypoint bash "$WAZUH_IMAGE" \
  -c 'bash /etc/cont-init.d/0-wazuh-init >/dev/null && /var/ossec/bin/wazuh-analysisd -t && exec /var/ossec/bin/wazuh-analysisd -f' \
  >/dev/null
for _ in $(seq 1 120); do
  docker exec "$NAME" test -S "$SOCKET" 2>/dev/null && break
  [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true ] || break
  sleep 1
done
docker exec "$NAME" test -S "$SOCKET" 2>/dev/null \
  || { docker logs "$NAME" 2>&1 | tail -40; echo "FAIL: wazuh-analysisd did not start (rule syntax error?)"; exit 1; }
echo "ok: rules loaded, logtest socket is up"

log "wazuh-logtest: app and Falco events against the rules"
${PYTHON:-python3} ci/wazuh_rules_test.py "$NAME"
