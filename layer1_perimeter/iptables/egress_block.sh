#!/usr/bin/env bash
# Scope egress filtering to the configured honeypot source CIDR only.
# Run after Docker creates the network, as root. This script never flushes
# built-in chains; it owns only the HONEYPOT-EGRESS chain and its jump rule.
set -Eeuo pipefail

readonly CHAIN="HONEYPOT-EGRESS"
readonly HONEYPOT_SUBNET="${HONEYPOT_SUBNET:-}"
readonly HONEYPOT_SUBNET_V6="${HONEYPOT_SUBNET_V6:-}"
readonly MANAGEMENT_CIDRS="${MANAGEMENT_CIDRS:-}"
readonly MANAGEMENT_TCP_PORTS="${MANAGEMENT_TCP_PORTS:-22,443}"
readonly QUARANTINE_WATCHER_IP="${QUARANTINE_WATCHER_IP:-}"

fail() {
    printf 'egress_block: %s\n' "$*" >&2
    exit 1
}

if [[ "${EUID}" -ne 0 ]]; then
    fail "run as root (for example, with sudo)"
fi
if [[ -z "${HONEYPOT_SUBNET}" ]]; then
    fail "set HONEYPOT_SUBNET to the deployed honeypot IPv4 CIDR"
fi
if [[ ! "${MANAGEMENT_TCP_PORTS}" =~ ^[0-9]+(,[0-9]+)*$ ]]; then
    fail "MANAGEMENT_TCP_PORTS must be comma-separated numeric TCP ports"
fi

apply_family() {
    local binary="$1"
    local subnet="$2"
    local family="$3"
    local hook="FORWARD"
    local cidr

    command -v "${binary}" >/dev/null 2>&1 || fail "missing ${binary}"

    # A dedicated chain makes repeated runs safe without flushing built-in or
    # Docker-owned chains. Hook directly into FORWARD so the source-CIDR rule
    # also applies to macvlan traffic, which may bypass DOCKER-USER.
    "${binary}" -N "${CHAIN}" 2>/dev/null || true
    "${binary}" -F "${CHAIN}"
    if ! "${binary}" -C "${hook}" -s "${subnet}" -j "${CHAIN}" 2>/dev/null; then
        "${binary}" -I "${hook}" 1 -s "${subnet}" -j "${CHAIN}"
    fi

    # Allow replies to initiated sessions, DNS lookups, and explicitly
    # allowlisted management endpoints. These scoped ACCEPT rules are required
    # even when the host's default FORWARD policy is DROP.
    "${binary}" -A "${CHAIN}" -s "${subnet}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    "${binary}" -A "${CHAIN}" -s "${subnet}" -p udp --dport 53 -j ACCEPT
    "${binary}" -A "${CHAIN}" -s "${subnet}" -p tcp --dport 53 -j ACCEPT

    # The Layer 3 downloader is an explicit, IP-scoped exception. Its fetcher
    # independently rejects private destinations and only uses HTTP(S)/TFTP.
    if [[ "${family}" == "ipv4" && -n "${QUARANTINE_WATCHER_IP}" ]]; then
        "${binary}" -A "${CHAIN}" -s "${QUARANTINE_WATCHER_IP}" \
            -p tcp -m multiport --dports 80,443 -j ACCEPT
        "${binary}" -A "${CHAIN}" -s "${QUARANTINE_WATCHER_IP}" \
            -p udp --dport 69 -j ACCEPT
    fi

    if [[ -n "${MANAGEMENT_CIDRS}" ]]; then
        IFS=',' read -r -a management_entries <<< "${MANAGEMENT_CIDRS}"
        for cidr in "${management_entries[@]}"; do
            [[ -n "${cidr}" ]] || continue
            if [[ "${family}" == "ipv4" && "${cidr}" == *:* ]] || \
               [[ "${family}" == "ipv6" && "${cidr}" != *:* ]]; then
                continue
            fi
            "${binary}" -A "${CHAIN}" -s "${subnet}" -d "${cidr}" \
                -p tcp -m multiport --dports "${MANAGEMENT_TCP_PORTS}" -j ACCEPT
        done
    fi

    # Everything else sourced from the honeypot subnet is denied.
    "${binary}" -A "${CHAIN}" -s "${subnet}" -j DROP
    printf 'egress_block: %s egress policy applied to %s via %s\n' "${family}" "${subnet}" "${hook}"
}

apply_family "${IPTABLES_BIN:-iptables}" "${HONEYPOT_SUBNET}" "ipv4"
if [[ -n "${HONEYPOT_SUBNET_V6}" ]]; then
    apply_family "${IP6TABLES_BIN:-ip6tables}" "${HONEYPOT_SUBNET_V6}" "ipv6"
fi
