#!/usr/bin/env python3
"""
osint.py — deterministic OSINT / scope-expansion phase.

Subdomain discovery uses certificate transparency through BugHunterAI's
IP-pinned HTTP transport. Host liveness probes use the same bounded transport.
External CLI tools (subfinder, assetfinder, ProjectDiscovery httpx and curl)
are deliberately not launched: their network requests bypass the app's
emergency stop, destination pinning and response-size controls.
"""
import ipaddress
import json
import re
from urllib.parse import urlencode, urlparse


def _transport_get(url, timeout):
    from cbh.cli import http_get
    return http_get(
        url,
        timeout=timeout,
        headers={
            "User-Agent": "BugHunterAI/1.0 (+authorized-security-research)",
            "Accept-Encoding": "identity",
        },
        follow_redirects=False,
    )


def enumerate_subdomains(apex, log=print):
    """Discover certificate names using the guarded public crt.sh endpoint."""
    from cbh.safety import emergency_stop_active

    subs = {apex}
    if emergency_stop_active():
        log("osint: emergency stop active — certificate lookup skipped")
        return subs

    query = urlencode({"q": "%25." + apex, "output": "json"})
    status, _headers, body = _transport_get(
        "https://crt.sh/?" + query, timeout=25
    )
    if status != 200 or not body:
        why = "HTTP " + str(status) if status else "unreachable / network error"
        log("osint: crt.sh lookup failed (" + why + "); results may be incomplete")
        return subs
    try:
        rows = json.loads(body)
    except (TypeError, json.JSONDecodeError):
        log("osint: crt.sh returned invalid JSON; results may be incomplete")
        return subs
    if not isinstance(rows, list):
        log("osint: crt.sh returned an unexpected response; results may be incomplete")
        return subs

    added = 0
    for row in rows:
        names = row.get("name_value") if isinstance(row, dict) else None
        if not isinstance(names, str):
            continue
        for name in names.lower().splitlines():
            name = name.strip().rstrip(".")
            if name and "*" not in name:
                subs.add(name)
                added += 1
    log("osint: crt.sh -> +" + str(added) + " certificate name(s); external CLI enumerators disabled")
    return subs


def _fingerprint(headers, body):
    tech = []
    for h in ("server", "x-powered-by", "x-generator"):
        if headers.get(h):
            tech.append(headers[h])
    b = body[:8000].lower()
    for marker, name in [
        ("/_next/", "Next.js"), ("__next_data__", "Next.js"), ("/_nuxt/", "Nuxt"),
        ("ng-version", "Angular"), ("data-reactroot", "React"), ("wp-content", "WordPress"),
        ("gatsby", "Gatsby"), ("cdn.shopify", "Shopify"), ("drupal-", "Drupal"),
        ("readme.io", "ReadMe"), ("gitbook", "GitBook"), ("docusaurus", "Docusaurus"),
    ]:
        if marker in b and name not in tech:
            tech.append(name)
    return tech


def probe(host, timeout=12):
    """Probe HTTPS then HTTP with bounded, pinned requests; never follow redirects."""
    from cbh.safety import emergency_stop_active

    if emergency_stop_active():
        return None
    for scheme in ("https", "http"):
        if emergency_stop_active():
            return None
        url = f"{scheme}://{host}/"
        code, response_headers, body = _transport_get(url, timeout=timeout)
        if not code:
            continue
        headers = {key.lower(): value for key, value in response_headers.items()}
        title = (re.search(r"<title[^>]*>([^<]*)", body, re.I) or [None, ""])[1].strip()
        return {
            "host": host, "url": url, "status": int(code),
            "server": headers.get("server", ""), "title": title[:70],
            "tech": _fingerprint(headers, body),
        }
    return None


def probe_hosts(hosts, log=print):
    """Probe hosts individually through the pinned transport; never spawn scanners."""
    from cbh.safety import emergency_stop_active

    targets = []
    for host in hosts:
        if emergency_stop_active():
            log("osint: emergency stop active — remaining host probes skipped")
            break
        target = probe(host)
        if target:
            targets.append(target)
    return targets, "BugHunterAI pinned HTTP transport"

def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def enumeration_roots(scope):
    """Subdomain-enumeration roots taken from the authorized scope.

    Truncating a seed to its last two labels lands on the public suffix for
    multi-label TLDs (example.co.uk -> co.uk), so enumeration queried the whole
    suffix and the in-scope filter discarded everything. Instead: every domain
    rule in scope is a root; a seed covered by one uses the shortest covering
    root; an uncovered seed is enumerated as its full hostname. No suffix list.
    """
    domains = set()
    for p in scope.in_scope:
        p = p.strip().lower().rstrip(".")
        if p.startswith("*."):
            p = p[2:]
        if not p or "/" in p or ":" in p or p.startswith("re:") or "." not in p:
            continue
        if _is_ip(p):
            continue
        domains.add(p)
    roots = set(domains)
    for seed in scope.seeds:
        try:
            host = urlparse(seed if "://" in seed else "//" + seed).hostname
        except ValueError:
            continue
        if not host:
            continue
        host = host.lower().rstrip(".")
        if _is_ip(host):
            continue
        covering = [d for d in domains if host == d or host.endswith("." + d)]
        roots.add(min(covering, key=len) if covering else host)
    return sorted(roots)


def osint(scope, log=print, max_probe=80):
    """Return live in-scope targets [{host,url,status,server,title,tech}]."""
    apexes = enumeration_roots(scope)
    log(f"osint: apex domain(s): {', '.join(apexes) or '(none)'}")

    subs = set()
    for apex in apexes:
        subs |= enumerate_subdomains(apex, log)
    in_scope = [s for s in sorted(subs) if scope.in_scope_host(s)]
    log(f"osint: {len(subs)} name(s) discovered -> {len(in_scope)} in scope; probing liveness + tech...")

    probed = in_scope[:max_probe]
    targets, tool = probe_hosts(probed, log)
    for t in targets:
        log(f"osint:   LIVE  {(t.get('host') or '?'):28s} [{t.get('status')}] "
            f"{('· ' + ', '.join(t['tech'])) if t.get('tech') else ''}")
    dead = len(probed) - len(targets)
    log(f"osint: {len(targets)} live target(s) via {tool}, {dead} dead/no-DNS "
        f"(decommissioned; verify before claiming takeover)")
    return targets


if __name__ == "__main__":
    import sys
    sys.path.insert(0, __file__.rsplit("/", 1)[0])
    from scope import Scope
    if len(sys.argv) > 1:
        dom = sys.argv[1].replace("https://", "").replace("http://", "").strip("/")
        sc = Scope(in_scope=[dom, "*." + dom], seeds=["https://" + dom + "/"], name="adhoc")
        for t in osint(sc):
            print(f"  {t['url']:38s} [{t['status']}] {t['server']:18s} {', '.join(t['tech'])}")
    else:
        print("usage: python3 osint.py <domain>")
