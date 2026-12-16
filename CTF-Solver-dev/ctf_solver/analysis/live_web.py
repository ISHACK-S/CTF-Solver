"""Bounded evidence-driven browser and HTTP investigation for authorized Web CTFs."""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .active_web import TargetScope
from .models import make_finding

_FLAG = re.compile(r"(?i)(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[^{}\"'<>\s]{1,256}\}")
_PATH = re.compile(r"(?:https?://[^\s\"'<>`]+|(?<![A-Za-z0-9_.~%-])/(?:api|rest|graphql|v[0-9]+|[A-Za-z0-9_.~-]+/[A-Za-z0-9_.~%-]+(?:/[A-Za-z0-9_.~%-]+)*)(?:\?[A-Za-z0-9_=&.%~-]*)?)")
_ANSWER_FIELD = re.compile(r"(?i)(?:flag|answer|solution|candidate|token)")
_SECRET = re.compile(r"(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;\"']+|(cookie\s*[:=]\s*)[^\s,;\"']+|((?:access|refresh)[_-]?token\s*[:=]\s*)[^\s,;\"']+")


def investigate_web(target_url: str, runtime: dict[str, Any], budgets: dict[str, int],
                    cancellation: threading.Event | None = None, *, headless: bool = True) -> dict[str, Any]:
    """Inspect a supplied authorized page, then choose HTTP probes from observed evidence.

    Only discovered same-origin GET endpoints and semantically identified read-only
    GET verifiers are queried. No guessed paths, scanning, brute force, or mutations.
    """
    scope = TargetScope.coerce(runtime["scope"])
    scope.validate_url(target_url, "browser")
    if not scope.browser or not scope.http:
        raise ValueError("browser and HTTP authorization are required")
    manager = runtime["browser_manager"]
    session_id = runtime["session_id"]
    workspace = Path(runtime["workspace"]).resolve(strict=True)
    request = runtime["http_request"]
    limiter = runtime["network_limiter"]
    max_actions = budgets["max_browser_actions"]
    max_requests = budgets["max_http_requests"]
    max_body = budgets["max_response_body_bytes"]
    deadline = time.monotonic() + budgets["max_web_seconds"]
    actions: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    bodies: list[dict[str, Any]] = []
    candidate: str | None = None
    verification: dict[str, Any] = {"status": "not_attempted"}
    browser_id: str | None = None
    start = time.monotonic()
    errors: list[str] = []
    request_count = 0
    action_count = 0

    def check() -> None:
        if cancellation and cancellation.is_set():
            raise InterruptedError("investigation cancelled")
        if time.monotonic() >= deadline:
            raise TimeoutError("Web investigation time budget exhausted")
        if action_count >= max_actions:
            raise RuntimeError("Web browser action budget exhausted")

    def browser(operation: str, **params: Any) -> dict[str, Any]:
        nonlocal action_count
        check()
        operation_timeout = max(50, min(15000, int(max(.05, deadline - time.monotonic()) * 1000)))
        result = manager.call(operation, session_id, browser_id, scope=scope.public_dict(),
            workspace=workspace, storage_quota_bytes=runtime["storage_quota_bytes"],
            cancellation_event=cancellation, _operation_timeout_ms=operation_timeout, **params)
        action_count += 1
        actions.append({"sequence": len(actions) + 1, "operation": f"browser.{operation}",
            "status": result.get("status"), "evidence_source": "isolated_browser"})
        if time.monotonic() >= deadline:
            raise TimeoutError("Web investigation time budget exhausted")
        return result

    def http(url: str, *, query: dict[str, str] | None = None) -> dict[str, Any]:
        nonlocal request_count
        if request_count + browser_request_count >= max_requests:
            raise RuntimeError("Web HTTP request budget exhausted")
        check()
        if query:
            parts = urlsplit(url)
            merged = dict(parse_qsl(parts.query, keep_blank_values=True)); merged.update(query)
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(merged), ""))
        scope.validate_url(url, "http")
        limiter.check(session_id)
        result = request(scope, "GET", url, timeout=min(8, max(.2, deadline-time.monotonic())),
            max_bytes=max_body, include_sensitive=True, include_full_body=True,
            cancellation_event=cancellation)
        request_count += 1
        if time.monotonic() >= deadline:
            raise TimeoutError("Web investigation time budget exhausted")
        actions.append({"sequence": len(actions) + 1, "operation": "http.GET",
            "url": _safe_url(url), "status": result.get("status_code"),
            "evidence_source": "scoped_http_client", "body_bytes": result.get("body_bytes", 0),
            "truncated": bool(result.get("truncated")), "timestamp_utc": _utc_now()})
        body = result.get("body_text") or ""
        raw = body.encode("utf-8", "replace")
        digest = hashlib.sha256(raw).hexdigest()
        body_ref = None
        if len(raw) > 16 * 1024:
            body_ref = _save_body(workspace, raw, runtime["storage_quota_bytes"])
        bodies.append({"url": _safe_url(url), "status": result.get("status_code"),
            "content_type": _header(result.get("headers", {}), "content-type"),
            "body_sha256": digest, "body_bytes": len(raw), "artifact": body_ref,
            "body_preview": _sanitize(body[:1800]) if body_ref else _sanitize(body[:4000]),
            "obtained_separately": True, "timestamp_utc": _utc_now()})
        return {**result, "body_text": body, "body_sha256": digest, "artifact": body_ref}

    try:
        check()
        start_timeout = max(50, min(15000, int(max(.05, deadline - time.monotonic()) * 1000)))
        start_result = manager.call("start", session_id, None, scope=scope.public_dict(),
            workspace=workspace, storage_quota_bytes=runtime["storage_quota_bytes"],
            headless=headless, browser_name="edge", cancellation_event=cancellation,
            max_network_requests=max_requests, _operation_timeout_ms=start_timeout)
        action_count += 1
        if not start_result.get("success"):
            raise RuntimeError(start_result.get("error", "browser start failed"))
        browser_id = start_result["browser_session_id"]
        actions.append({"sequence": len(actions)+1, "operation": "browser.start", "status": "started",
            "browser": start_result.get("browser"), "headless": headless, "evidence_source": "isolated_browser"})
        first = browser("navigate", url=target_url)
        initial = browser("snapshot")
        dom = initial.get("dom_html", "")[:40000]
        links = browser("links").get("links", []) if re.search(r"(?i)<a\b", dom) else []
        forms = browser("forms").get("forms", []) if re.search(r"(?i)<form\b", dom) else []
        network = browser("network").get("entries", [])
        browser_request_count = sum(1 for item in network if item.get("kind") == "request")
        auth_context: dict[str, Any] = {"indicators": [], "cookies": [], "storage_keys": [], "jwt_observations": []}
        page_clues = sorted({word for word in ("admin", "backup", "debug", "hidden", "source", "secret", "config", "robots", "profile", "archive")
                             if word in ((initial.get("title", "") + " " + initial.get("text", "")).lower())})
        dom_lower = dom.lower()
        auth_terms = sorted(term for term in ("login", "log in", "password", "session", "jwt", "authorization", "account", "token") if term in dom_lower)
        if auth_terms:
            auth_context["indicators"] = auth_terms
            cookie_result = browser("cookies").get("cookies", [])
            storage_result = browser("storage").get("storage", {})
            for cookie in cookie_result[:100]:
                name = str(cookie.get("name", ""))[:100]
                auth_context["cookies"].append({"name": name, "secure": bool(cookie.get("secure")),
                    "http_only": bool(cookie.get("httpOnly")), "same_site": str(cookie.get("sameSite", ""))[:30]})
                token_info = _jwt_observation(str(cookie.get("value", "")))
                if token_info:
                    auth_context["jwt_observations"].append({"source": "cookie", "name": name, **token_info})
            for storage_name in ("localStorage", "sessionStorage"):
                values = storage_result.get(storage_name, {}) if isinstance(storage_result, dict) else {}
                for name, value in list(values.items())[:100] if isinstance(values, dict) else []:
                    auth_context["storage_keys"].append({"storage": storage_name, "name": str(name)[:100]})
                    token_info = _jwt_observation(str(value))
                    if token_info:
                        auth_context["jwt_observations"].append({"source": storage_name, "name": str(name)[:100], **token_info})
            if any((not cookie["secure"] or not cookie["http_only"] or (cookie["same_site"].lower() == "none" and not cookie["secure"]))
                   for cookie in auth_context["cookies"]):
                findings.append(make_finding("Observed session cookies omit one or more common protection attributes",
                    {"cookies": auth_context["cookies"], "values_redacted": True}, _safe_url(target_url),
                    "browser_cookie_attribute_review", .58, "Review whether the challenge's authentication flow requires these cookie protections").to_dict())
            for token in auth_context["jwt_observations"]:
                if token.get("algorithm") == "none" or not token.get("expiry_claim_present"):
                    findings.append(make_finding("Observed a JWT structure with a potentially weak signing or expiry property",
                        {key: value for key, value in token.items() if key != "token_value"}, _safe_url(target_url),
                        "local_jwt_structure_review", .62, "Check whether the challenge relies on this token for authorization; structural clues alone do not prove exploitability").to_dict())
        auth_form = any(any(re.search(r"(?i)(password|passwd|username|email|user)", str(field.get("name", "")))
                            or str(field.get("type", "")).lower() == "password" for field in form.get("fields", []))
                        for form in forms)
        if auth_terms or auth_form:
            hypotheses.append(_hypothesis("authentication_session_handling",
                "The page exposes authentication, session, or token handling evidence that merits bounded review",
                "under_investigation", ["page indicators: " + ", ".join(auth_terms),
                    "authentication form observed" if auth_form else "no password form observed"]))
        file_upload_forms = [{"action": _safe_url(urljoin(target_url, str(form.get("action", "")))),
            "method": str(form.get("method", "get")).lower(), "file_fields": [str(field.get("name", ""))[:100]
                for field in form.get("fields", []) if str(field.get("type", "")).lower() == "file"]}
            for form in forms if any(str(field.get("type", "")).lower() == "file" for field in form.get("fields", []))]
        if file_upload_forms:
            hypotheses.append(_hypothesis("file_upload_surface", "A file upload control is present; no file was submitted",
                "under_investigation", [json.dumps(file_upload_forms, sort_keys=True)]))
        initial_responses = [item for item in network if item.get("kind") == "response" and _same_url(str(item.get("url", "")), target_url)]
        header_map = initial_responses[0].get("headers", {}) if initial_responses else {}
        header_names = {str(name).lower() for name in header_map}
        expected_headers = {"content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy"}
        if urlsplit(target_url).scheme == "https": expected_headers.add("strict-transport-security")
        missing_security_headers = sorted(expected_headers - header_names)
        if missing_security_headers:
            findings.append(make_finding("Recorded security-related response headers missing from the initial page response",
                {"missing_headers": missing_security_headers, "observed_headers": sorted(header_names)}, _safe_url(target_url),
                "initial_response_header_review", .5, "Treat this as a configuration lead and assess which headers are relevant to the challenge").to_dict())
        if page_clues:
            hypotheses.append(_hypothesis("challenge_specific_clues", "Page content contains terms that may guide challenge investigation",
                "under_investigation", ["visible text/title keywords: " + ", ".join(page_clues)]))

        # Rank only endpoints present in page source, discovered links, or observed
        # same-origin browser requests. This is the planner's evidence set.
        origin = _origin(target_url)
        found: dict[str, dict[str, Any]] = {}
        for link in links[:100]:
            href = urljoin(target_url, str(link.get("href", "")))
            if _origin(href) == origin and _valid_discovered_url(scope, href):
                found[href] = {"source": "anchor", "text": str(link.get("text", ""))[:200]}
        scripts = "\n".join(re.findall(r"(?is)<script\b[^>]*>(.*?)</script\s*>", dom))
        for match in _PATH.findall(scripts):
            href = urljoin(target_url, match.rstrip(".,);"))
            if _origin(href) == origin and _valid_discovered_url(scope, href):
                found.setdefault(href, {"source": "page_script_or_markup", "text": ""})
        for entry in network[:100]:
            if entry.get("kind") != "request" or entry.get("method") != "GET":
                continue
            href = str(entry.get("url", ""))
            if href.rstrip("/") != target_url.rstrip("/") and _origin(href) == origin and _valid_discovered_url(scope, href):
                found.setdefault(href, {"source": "browser_request", "text": ""})
        # A path prefix observed as part of a longer URL (for example `/api`
        # within `/api/record/1`) is not independently probed.
        found = {url: meta for url, meta in found.items()
            if not any(other != url and urlsplit(other).path.startswith(urlsplit(url).path.rstrip("/") + "/")
                       for other in found)}
        ranked = sorted(found.items(), key=lambda pair: (
            0 if any(word in (urlsplit(pair[0]).path + " " + pair[1].get("text", "")).lower()
                     for word in ("api", "profile", "account", "data", "secret", "debug", "config", "user")) else 1,
            pair[0]))

        hypotheses.append(_hypothesis("endpoint_exposure", "A page-discovered endpoint may expose challenge-relevant data",
            "under_investigation", ["page DOM, links, and same-origin request log are the endpoint source set"]))
        responses: list[tuple[str, dict[str, Any], str]] = []
        verifier_forms: list[tuple[str, str]] = []
        for form in forms:
            action_url = urljoin(target_url, str(form.get("action", "")))
            fields = [str(field.get("name", "")) for field in form.get("fields", [])]
            if (_origin(action_url) == origin and _valid_discovered_url(scope, action_url)
                    and any(_ANSWER_FIELD.search(field) for field in fields)
                    and str(form.get("method", "get")).lower() == "get"):
                verifier_forms.extend((action_url, field) for field in fields if _ANSWER_FIELD.search(field))
        verifier_urls = {url for url, _field in verifier_forms}
        ranked = [(url, meta) for url, meta in ranked if url not in verifier_urls]

        # Evidence-driven fetch budget: inspect highest-ranked discovered GETs,
        # stopping when a flag candidate and an independent verifier are available.
        for endpoint, provenance in ranked[:max_requests]:
            if cancellation and cancellation.is_set():
                raise InterruptedError("investigation cancelled")
            try:
                captured = next((entry for entry in network if entry.get("kind") == "response"
                    and _same_url(str(entry.get("url", "")), endpoint)
                    and entry.get("body_evidence", {}).get("status") == "captured"), None)
                if captured:
                    evidence = captured["body_evidence"]
                    captured_body = _read_private_artifact(workspace, evidence.get("artifact"), max_body)
                    body_text = captured_body.decode("utf-8", "replace")
                    response = {"success": True, "status_code": captured.get("status"),
                        "body_text": body_text, "body_sha256": evidence.get("sha256"),
                        "artifact": evidence.get("artifact"), "headers": captured.get("headers", {}),
                        "obtained_separately": False, "request_id": captured.get("request_id")}
                    bodies.append({"url": _safe_url(endpoint), "status": response["status_code"],
                        "content_type": evidence.get("content_type"), "body_sha256": evidence.get("sha256"),
                        "body_bytes": len(captured_body), "artifact": evidence.get("artifact"),
                        "body_preview": _sanitize(body_text[:1800]), "obtained_separately": False,
                        "request_id": captured.get("request_id"), "timestamp_utc": _utc_now()})
                else:
                    response = http(endpoint)
            except Exception as error:
                if cancellation and cancellation.is_set():
                    raise InterruptedError("investigation cancelled") from error
                errors.append(f"endpoint probe failed ({type(error).__name__})")
                continue
            body = response.get("body_text") or ""
            if response.get("status_code", 0) >= 400:
                continue
            try:
                parsed = json.loads(body)
            except (ValueError, TypeError):
                parsed = None
            if parsed is not None:
                flag_matches = _FLAG.findall(body)
                if flag_matches and candidate is None:
                    candidate = flag_matches[0]
                    owner_keys = {str(key).lower() for key in parsed} if isinstance(parsed, dict) else set()
                    ownership_indicators = owner_keys & {"owner", "owner_id", "user", "user_id", "account_id"}
                    explanation = ("The discovered JSON response contains a challenge-shaped value and ownership metadata" if ownership_indicators
                                   else "The discovered JSON response contains a challenge-shaped value outside an authenticated browser flow")
                    hypotheses.append(_hypothesis("sensitive_data_disclosure", explanation, "supported",
                        [f"GET {urlsplit(endpoint).path} returned status {response.get('status_code')}",
                         f"response body SHA-256 {response['body_sha256']}"]))
                    findings.append(make_finding("A page-discovered endpoint exposed a candidate challenge secret",
                        {"endpoint": _safe_url(endpoint), "http_status": response.get("status_code"),
                         "body_sha256": response["body_sha256"], "candidate": candidate,
                         "response_excerpt": _sanitize(body[:1200]), "provenance": provenance,
                         "request_id_correlation": ([response.get("request_id")] if response.get("request_id") else
                             [item.get("request_id") for item in network if item.get("kind") == "request"
                              and _same_url(item.get("url", ""), endpoint)])},
                        _safe_url(endpoint), "scoped_http_response_inspection", .82,
                        "Submit the candidate only to a verifier discovered in the challenge page").to_dict())
                if isinstance(parsed, dict) and any(str(k).lower() in {"owner", "owner_id", "user_id"} for k in parsed):
                    if not any(h["hypothesis_id"] == "object_access_control" for h in hypotheses):
                        hypotheses.append(_hypothesis("object_access_control",
                            "A resource response includes ownership fields; verify whether the page exposes it without identity checks",
                            "under_investigation", [f"discovered endpoint {urlsplit(endpoint).path}"]))
            if candidate and verifier_forms:
                break

        if candidate and verifier_forms and not scope.active_testing:
            verification = {"status": "active_testing_not_authorized",
                "reason": "submitting a candidate to a challenge verifier requires explicit active_testing authorization"}
        elif candidate and verifier_forms and request_count + browser_request_count < max_requests:
            # Semantically discover verifier forms in the DOM; no verifier path is
            # embedded in the planner. GET-only checker requests avoid mutations.
            checked: set[tuple[str, str]] = set()
            for verifier_url, field in verifier_forms:
                if (verifier_url, field) in checked or request_count + browser_request_count >= max_requests:
                    continue
                checked.add((verifier_url, field))
                result = http(verifier_url, query={field: candidate})
                try:
                    payload = json.loads(result.get("body_text") or "")
                except ValueError:
                    payload = {}
                accepted = isinstance(payload, dict) and any(payload.get(key) is True for key in ("valid", "accepted", "correct", "success"))
                if accepted:
                    verification = {"status": "independently_verified", "method": "challenge_discovered_read_only_get_verifier",
                        "verifier_url": _safe_url(verifier_url), "response_sha256": result["body_sha256"],
                        "response_status": result.get("status_code"), "accepted": True}
                    findings.append(make_finding("Challenge verifier independently accepted the recovered candidate",
                        verification, _safe_url(verifier_url), "challenge_verifier_reproduction", .99,
                        "Preserve the discovered endpoint and verification response as reproducible evidence").to_dict())
                    for hypothesis in hypotheses:
                        if hypothesis["hypothesis_id"] == "sensitive_data_disclosure":
                            hypothesis["status"] = "supported"
                    break
            if verification["status"] != "independently_verified":
                verification = {"status": "candidate_unverified", "attempts": len(checked)}
        elif candidate and verifier_forms:
            verification = {"status": "http_request_budget_exhausted"}
        elif candidate:
            verification = {"status": "verifier_not_discovered"}

        # A single benign reflection marker is sent only to a page-discovered
        # same-origin GET link and only under explicit active-testing scope.
        reflection_link = next((urljoin(target_url, str(link.get("href", ""))) for link in links[:100]
            if "?" in str(link.get("href", "")) and _origin(urljoin(target_url, str(link.get("href", "")))) == origin
            and _valid_discovered_url(scope, urljoin(target_url, str(link.get("href", ""))))), None)
        if reflection_link:
            if scope.active_testing and request_count + browser_request_count < max_requests:
                query_parts = parse_qsl(urlsplit(reflection_link).query, keep_blank_values=True)
                if query_parts:
                    marker = f"<ctfprobe_{uuid.uuid4().hex[:10]}>"
                    probe_result = http(reflection_link, query={query_parts[0][0]: marker})
                    reflected_body = str(probe_result.get("body_text") or "")
                    if marker in reflected_body:
                        finding = "unescaped marker observed in an HTTP response"
                        method_name = "bounded_reflection_marker"
                        status = "under_investigation"
                    elif f"&lt;{marker[1:-1]}&gt;" in reflected_body:
                        finding = "marker reflected with HTML escaping"
                        method_name = "bounded_reflection_marker_escaped"
                        status = "rejected"
                    else:
                        finding = "marker was not reflected in the response"
                        method_name = "bounded_reflection_marker"
                        status = "rejected"
                    hypotheses.append(_hypothesis("reflected_input", finding, status,
                        [f"GET {urlsplit(reflection_link).path} with a unique non-executable marker",
                         f"response SHA-256 {probe_result['body_sha256']}"]))
                    if marker in reflected_body:
                        findings.append(make_finding("A benign marker appeared in a response to a page-discovered query parameter",
                            {"url": _safe_url(reflection_link), "marker_reflected": True,
                             "body_sha256": probe_result["body_sha256"], "marker_value_redacted": True},
                            _safe_url(reflection_link), method_name, .64,
                            "Review the reflection context; this marker alone does not establish script execution").to_dict())
            else:
                hypotheses.append(_hypothesis("reflected_input", "A page-discovered query parameter may accept user input; active reflection testing was not authorized or budgeted",
                    "unresolved", ["discovered URL: " + _safe_url(reflection_link)]))
        if not candidate:
            hypotheses.append(_hypothesis("candidate_recovery", "No challenge-shaped candidate was observed in bounded discovered endpoints",
                "unresolved", ["endpoint candidates inspected: " + str(min(len(ranked), request_count))]))
        web_budget_exhausted = (verification.get("status") == "http_request_budget_exhausted"
            or any("budget exhausted" in error.lower() for error in errors))
        return {"success": not web_budget_exhausted,
            "status": "budget_exhausted" if web_budget_exhausted else "completed", "target": _safe_url(target_url),
            "actions": actions, "findings": findings, "hypotheses": hypotheses,
            "candidate_flags": ([{"candidate": candidate, "verification_status": verification["status"],
                                   "independently_reproduced": verification["status"] == "independently_verified"}]
                                if candidate else []),
            "verification": verification, "discovered_endpoints": [{"url": _safe_url(url), **meta} for url, meta in ranked[:50]],
            "request_response_evidence": bodies, "browser_evidence": {"title": initial.get("title"),
                "visible_text": _sanitize(initial.get("text", "")[:4000]), "links_observed": len(links),
                "forms_observed": len(forms), "network_events": _correlated_network(network),
                "authentication_session_observations": auth_context,
                "missing_security_headers": missing_security_headers,
                "challenge_clues": page_clues,
                "file_upload_controls": file_upload_forms,
                "browser_response_body_evidence": [entry.get("body_evidence") for entry in network
                    if entry.get("kind") == "response" and entry.get("body_evidence")]},
            "errors": errors, "budgets_used": {"browser_actions": action_count, "http_requests": request_count + browser_request_count,
                "scoped_http_requests": request_count, "browser_network_requests": browser_request_count,
                "response_body_bytes": sum(item["body_bytes"] for item in bodies)},
            "elapsed_seconds": round(time.monotonic() - start, 4), "provenance": "authorized_scoped_browser_and_http"}
    except InterruptedError as error:
        return {"success": False, "status": "cancelled", "error": str(error), "findings": findings,
            "hypotheses": hypotheses, "actions": actions, "candidate_flags": [], "verification": verification,
            "request_response_evidence": bodies, "budgets_used": {"browser_actions": action_count, "http_requests": request_count}}
    except (TimeoutError, RuntimeError) as error:
        return {"success": False, "status": "budget_exhausted", "error": str(error), "findings": findings,
            "hypotheses": hypotheses, "actions": actions, "candidate_flags": [], "verification": verification,
            "request_response_evidence": bodies, "budgets_used": {"browser_actions": action_count, "http_requests": request_count}}
    finally:
        if browser_id:
            try:
                manager.call("close", session_id, browser_id)
            except Exception:
                manager.close_session(session_id)


def _valid_discovered_url(scope: TargetScope, url: str) -> bool:
    try:
        scope.validate_url(url, "http")
        return True
    except (ValueError, TypeError):
        return False


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    try: port = parts.port
    except ValueError: return "", "", None
    return parts.scheme.lower(), (parts.hostname or "").lower(), port or (443 if parts.scheme.lower() == "https" else 80)


def _same_url(left: str, right: str) -> bool:
    return _origin(left) == _origin(right) and urlsplit(left).path == urlsplit(right).path


def _safe_url(url: str) -> str:
    from .active_web import _redact_url
    return _redact_url(url)[:2048]


def _sanitize(value: str) -> str:
    from .active_web import _redact_text
    return _redact_text(_SECRET.sub(lambda match: (match.group(1) or match.group(2) or match.group(3)) + "[REDACTED]", value))[:4000]


def _save_body(root: Path, data: bytes, quota: int) -> str:
    from .active_web import _workspace_size
    name = f"Reports/WebEvidence-{uuid.uuid4()}.txt"
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    if _workspace_size(root) + len(data) > quota:
        raise ValueError("session storage quota exceeded while saving HTTP evidence")
    target.write_bytes(data)
    return name


def _read_private_artifact(root: Path, relative: object, limit: int) -> bytes:
    if not isinstance(relative, str) or not relative or relative.startswith(("/", "\\")) or ":" in relative:
        raise ValueError("invalid browser evidence artifact reference")
    parts = relative.replace("\\", "/").split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("invalid browser evidence artifact path")
    target = root.joinpath(*parts)
    if target.is_symlink() or getattr(target.lstat(), "st_file_attributes", 0) & 0x400:
        raise ValueError("browser evidence artifact is a reparse point")
    resolved = target.resolve(strict=True)
    if root not in resolved.parents or not resolved.is_file() or resolved.stat().st_size > limit:
        raise ValueError("browser evidence artifact is outside workspace or exceeds body limit")
    return resolved.read_bytes()


def _header(headers: dict[str, Any], name: str) -> str:
    return next((str(v)[:300] for k, v in headers.items() if str(k).lower() == name), "")


def _jwt_observation(value: str) -> dict[str, Any] | None:
    """Decode only bounded JWT structure; never return token or claim values."""
    if len(value) > 8192:
        return None
    parts = value.split(".")
    if len(parts) != 3 or not all(parts):
        return None
    import base64
    try:
        header_raw = base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4))
        payload_raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        header, payload = json.loads(header_raw), json.loads(payload_raw)
        if not isinstance(header, dict) or not isinstance(payload, dict): return None
        algorithm = str(header.get("alg", "unknown"))[:40]
        return {"algorithm": algorithm, "expiry_claim_present": "exp" in payload,
            "claim_names": sorted(str(key)[:80] for key in payload)[:50], "signature_present": bool(parts[2])}
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def _hypothesis(key: str, statement: str, status: str, evidence: list[str]) -> dict[str, Any]:
    return {"hypothesis_id": key, "statement": statement, "status": status,
        "supporting_evidence": evidence, "contradicting_evidence": [],
        "next_step": "collect a challenge-derived independent verifier response" if status != "supported" else "retain evidence and assess impact"}


def _correlated_network(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    requests = {item.get("request_id"): item for item in entries if item.get("kind") == "request"}
    output = []
    for response in entries:
        if response.get("kind") != "response": continue
        request = requests.get(response.get("request_id"), {})
        output.append({"request_id": response.get("request_id"), "method": request.get("method"),
            "request_url": request.get("url"), "response_url": response.get("url"),
            "status": response.get("status"), "duration_ms": response.get("duration_ms"),
            "headers": {k: v for k, v in response.get("headers", {}).items()
                        if str(k).lower() not in {"set-cookie", "authorization"}}})
    return output[:100]


def _utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()
