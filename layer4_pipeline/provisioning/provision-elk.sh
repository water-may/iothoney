#!/bin/sh
# Install the canonical index template and Kibana data view on first start.
# The script is idempotent and runs as a one-shot Compose service.
set -eu

ES_URL="${ELASTICSEARCH_URL:-http://elasticsearch:9200}"
KIBANA_URL="${KIBANA_URL:-http://kibana:5601}"
TEMPLATE_FILE="${TEMPLATE_FILE:-/provisioning/honeypot-index-template.json}"
DATA_VIEW_FILE="${DATA_VIEW_FILE:-/provisioning/honeypot-data-view.json}"
MAX_ATTEMPTS="${MAX_ATTEMPTS:-90}"

wait_for_url() {
    url="$1"
    description="$2"
    attempt=1
    while [ "$attempt" -le "$MAX_ATTEMPTS" ]; do
        if curl --silent --show-error --fail --max-time 5 "$url" >/dev/null 2>&1; then
            printf 'elk-provisioner: %s is ready\n' "$description"
            return 0
        fi
        sleep 2
        attempt=$((attempt + 1))
    done
    printf 'elk-provisioner: timed out waiting for %s (%s)\n' "$description" "$url" >&2
    return 1
}

wait_for_url "$ES_URL/_cluster/health?wait_for_status=yellow&timeout=5s" "Elasticsearch"
wait_for_url "$KIBANA_URL/api/status" "Kibana"

curl --silent --show-error --fail \
    -X PUT "$ES_URL/_index_template/honeypot-logs" \
    -H 'Content-Type: application/json' \
    --data-binary "@$TEMPLATE_FILE"
printf 'elk-provisioner: installed honeypot-logs index template\n'

existing_views=$(curl --silent --show-error --fail "$KIBANA_URL/api/data_views")
if printf '%s' "$existing_views" | grep -Fq 'honeypot-*'; then
    printf 'elk-provisioner: Honeypot Logs data view already exists\n'
else
    curl --silent --show-error --fail \
        -X POST "$KIBANA_URL/api/data_views/data_view" \
        -H 'kbn-xsrf: true' \
        -H 'Content-Type: application/json' \
        --data-binary "@$DATA_VIEW_FILE"
    printf 'elk-provisioner: created Honeypot Logs data view\n'
fi
