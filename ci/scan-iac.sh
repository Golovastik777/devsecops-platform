#!/usr/bin/env bash
# IaC / configuration scanning: Terraform, Kubernetes manifests, Dockerfile.
source "$(dirname "$0")/lib.sh"
log "helm: render the chart for the scanners"
# The output path mirrors the chart path, so findings point to deploy/helm/kb-assistant/templates/*.
rm -rf .cache/rendered
helm template kb-assistant "$CHART" -n kb-assistant --output-dir .cache/rendered/deploy/helm

log "checkov"
: > .cache/checkov.raw.json
# One run per framework: combining several -d/-f in one run duplicates or drops results.
for target in infra/terraform:terraform .cache/rendered/deploy/helm:kubernetes app:dockerfile; do
  checkov --quiet --soft-fail --compact --skip-download \
    -d "${target%%:*}" --framework "${target##*:}" -o json >> .cache/checkov.raw.json
done
# Checkov prints one JSON document per scanned directory; DefectDojo and the gate expect one.
python3 - .cache/checkov.raw.json "$REPORTS_DIR/checkov.json" <<'PY'
import json, sys
text, decoder, pos, docs = open(sys.argv[1]).read(), json.JSONDecoder(), 0, []
while pos < len(text):
    while pos < len(text) and text[pos].isspace():
        pos += 1
    if pos < len(text):
        doc, pos = decoder.raw_decode(text, pos)
        docs.extend(doc if isinstance(doc, list) else [doc])
json.dump(docs, open(sys.argv[2], "w"), indent=1)
PY
log "trivy config (tfsec engine)"
# Test fixtures are deliberately insecure (they prove the Kyverno policies reject them);
# the chart is rendered by Trivy itself with its default values;
# ci/k8s holds the e2e network probe.
trivy config --quiet --ignorefile .trivyignore.yaml \
  --skip-dirs security/kyverno/tests --skip-dirs ci/k8s \
  --skip-dirs .cache --skip-dirs reports \
  --format json --output "$REPORTS_DIR/trivy-config.json" .
