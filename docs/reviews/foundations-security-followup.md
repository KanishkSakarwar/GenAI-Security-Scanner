# Foundations security follow-up

Role: Implementer. Responds to security review findings in URL pinning, IP cardinality, retry coverage, and scan-call configuration.

## Changes

1. The URL guard chooses a deterministic public IP from the validated DNS set. Each request is made to `https://<pinned-ip>/<original-path>/chat/completions`, with the original IDNA hostname in `Host` and a string-valued `extensions["sni_hostname"]`. IPv6 IP literals are bracketed in both the pinned URL and the `Host` header. Before each retry, the full DNS answer set is re-resolved and must equal the validated set. Redirects remain disabled.
2. URL checks reject every address for which `ipaddress.ip_address(...).is_global` is false, in addition to explicit metadata endpoints.
3. The limiter stores at most 4,096 client histories by default. It removes expired histories; if the table remains full, it rejects new IPs rather than evicting an unexpired quota record.
4. Retries now cover all HTTP 5xx statuses and 429, with at most two retries.
5. `MAX_SCAN_CALLS` must be in the range 1–300.

## Verification

The existing project virtual environment passed focused checks with an `httpx.MockTransport`: pinned URL host/path, original `Host`, string-valued TLS SNI extension, bracketed IPv6 URL/Host formatting, two retries after 501, non-global IP rejection, limiter table capacity and expired history recovery, and rejection of `MAX_SCAN_CALLS=301`. The installed `httpcore` async connection implementation was inspected and confirmed to connect using the URL origin and pass `sni_hostname` to `start_tls`. No real provider request was sent.
