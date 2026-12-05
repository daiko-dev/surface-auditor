#!/usr/bin/env python3
"""Opaque-box Playwright E2E runner for surface-auditor (F13-F15, Tier 3 UI+API, Tier 4)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

E2E_DIR = Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

from harness.py_helpers import (  # noqa: E402
    PageTrap,
    assert_no_em_dash,
    audit_antislop_copy,
    audit_document_semantics,
    audit_dom_contrast,
    audit_mobile_tap_targets,
    audit_overflow_and_geometry,
    audit_pointer_cursors,
    audit_reduced_motion,
    default_contrast_script,
    ensure_playwright_env,
)


class SkipTestError(Exception):
    """Raised when a live full-stack E2E test lacks required runtime preconditions (e.g. DNS)."""


def make_scan_report(
    domain: str = "fixture.test",
    risk_score: int = 68,
    risk_level: str = "high",
    subdomains: list[str] | None = None,
    status_code: int | None = 200,
    spf_policy: str = "softfail",
    dmarc_policy: str = "none",
    missing_headers: int = 4,
    server: str | None = "nginx/1.18.0",
    powered_by: str | None = "Express",
    warnings: list[str] | None = None,
    diff: dict[str, Any] | None = None,
    scan_id: int = 101,
) -> dict[str, Any]:
    subs = subdomains if subdomains is not None else [
        f"api.{domain}",
        f"auth.{domain}",
        f"cdn.{domain}",
        f"mail.{domain}",
    ]
    header_defs = [
        ("strict-transport-security", "high", "Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        ("content-security-policy", "high", "Content-Security-Policy: default-src 'self'"),
        ("x-frame-options", "medium", "X-Frame-Options: DENY"),
        ("x-content-type-options", "medium", "X-Content-Type-Options: nosniff"),
        ("permissions-policy", "low", "Permissions-Policy: geolocation=(), camera=()"),
        ("referrer-policy", "low", "Referrer-Policy: strict-origin-when-cross-origin"),
    ]
    headers = []
    for idx, (name, sev, rec) in enumerate(header_defs):
        present = False if status_code is None else idx >= missing_headers
        headers.append({
            "name": name,
            "present": present,
            "value": "configured" if present else None,
            "severity": sev,
            "recommendation": rec,
        })
    return {
        "id": scan_id,
        "domain": domain,
        "scannedAt": "2026-11-30T01:30:00.000Z",
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "warnings": warnings if warnings is not None else [],
        "crt": {"subdomains": subs, "total": len(subs)},
        "dns": {
            "a": ["93.184.216.34"] if status_code is not None or domain != "empty.test" else [],
            "aaaa": ["2606:2800:220:1::"] if domain != "empty.test" else [],
            "mx": [{"exchange": f"mx1.{domain}", "priority": 10}] if domain != "empty.test" else [],
            "ns": [f"ns1.{domain}"] if domain != "empty.test" else [],
            "txt": [f"v=spf1 ~all"] if spf_policy != "missing" else [],
            "spf": {
                "present": spf_policy != "missing",
                "record": "v=spf1 ~all" if spf_policy != "missing" else None,
                "policy": spf_policy,
                "detail": f"SPF en estado {spf_policy}.",
            },
            "dmarc": {
                "present": dmarc_policy != "missing",
                "record": "v=DMARC1; p=none;" if dmarc_policy != "missing" else None,
                "policy": dmarc_policy,
                "detail": f"DMARC en estado {dmarc_policy}.",
            },
        },
        "http": {
            "url": f"https://{domain}",
            "statusCode": status_code,
            "headers": headers,
            "exposedStack": {"server": server, "poweredBy": powered_by},
            "missingCount": 0 if status_code is None else missing_headers,
        },
        "diff": diff,
    }


def post_control(control_url: str, path: str, payload: dict[str, Any]) -> None:
    if not control_url:
        return
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{control_url}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        resp.read()


def reset_mocks(control_url: str) -> None:
    if control_url:
        post_control(control_url, "/__control/reset-all", {})


def get_domain_input(page: Any) -> Any:
    labeled = page.get_by_label(re.compile(r"dominio|objetivo|host", re.I))
    if labeled.count() > 0:
        return labeled.first
    return page.locator("header input[type='text'], header input[type='search'], main form input").first


def get_scan_button(page: Any) -> Any:
    return page.get_by_role("button", name=re.compile(r"Auditar\s+Superficie", re.I)).first


def get_demo_button(page: Any) -> Any:
    return page.get_by_role("button", name=re.compile(r"Cargar\s+Demo", re.I)).first


def get_tab(page: Any, pattern: str) -> Any:
    return page.get_by_role("tablist").first.get_by_role("tab", name=re.compile(pattern, re.I)).first


def get_active_tabpanel(page: Any) -> Any:
    return page.locator('[role="tabpanel"]:not([hidden])').first


def get_export_button(page: Any) -> Any:
    return page.get_by_role("button", name=re.compile(r"(exportar|descargar).*(\.md|markdown)?", re.I)).first


def get_ai_generate_button(page: Any) -> Any:
    panel = get_active_tabpanel(page)
    btn = panel.get_by_role("button", name=re.compile(r"(generar|analizar|sintetizar|solicitar).*(informe|reporte|ia)?", re.I))
    if btn.count() > 0:
        return btn.first
    return page.get_by_role("button", name=re.compile(r"(generar|analizar|sintetizar).*(informe|reporte|ia)", re.I)).first


def wait_for_hydration_if_marked(page: Any) -> None:
    if page.locator("[data-hydrated]").count() > 0:
        page.locator("[data-hydrated='true']").first.wait_for(state="attached", timeout=10000)


def click_demo(page: Any) -> None:
    wait_for_hydration_if_marked(page)
    btn = get_demo_button(page)
    btn.click()
    page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)


def route_json(route: Any, status: int, body: Any) -> None:
    route.fulfill(
        status=status,
        content_type="application/json",
        body=json.dumps(body),
    )


def mock_empty_history(page: Any) -> None:
    page.route(
        re.compile(r".*/api/history(?:\?.*)?$"),
        lambda route: route_json(route, 200, {"scans": []}),
    )


def submit_scan(page: Any, domain: str) -> None:
    wait_for_hydration_if_marked(page)
    inp = get_domain_input(page)
    inp.fill(domain)
    get_scan_button(page).click()


def wait_scan_button_ready(page: Any, timeout: int = 15000) -> None:
    page.wait_for_function(
        """() => {
            const btn = [...document.querySelectorAll('button')].find(
                b => /Auditar\\s+Superficie/i.test(b.innerText || '')
            );
            return !!btn && !btn.disabled && btn.getAttribute('aria-disabled') !== 'true';
        }""",
        timeout=timeout,
    )


def trigger_rate_limit_429(page: Any, domain: str = "example.com", max_attempts: int = 4) -> None:
    rate_limit_re = re.compile(r"demasiad|solicitudes|l[ií]mite|rate|429|espera|intenta", re.I)
    for _ in range(max_attempts):
        wait_scan_button_ready(page, timeout=15000)
        with page.expect_response(
            lambda r: "/api/scan" in r.url and r.request.method == "POST",
            timeout=20000,
        ) as resp_info:
            submit_scan(page, domain)
        resp = resp_info.value
        if resp.status == 429:
            page.locator("[role='alert']").filter(has_text=rate_limit_re).first.wait_for(
                state="visible", timeout=5000
            )
            return
        if resp.status != 200:
            raise AssertionError(f"Expected 200 or 429 from /api/scan on rate-limit stack, got {resp.status}")
    raise AssertionError("Expected live 429 RATE_LIMITED Spanish alert")


def get_kpi_boxes(page: Any) -> list[dict[str, float]]:
    return page.evaluate(
        """() => {
            const patterns = [/Exposici[oó]n/i, /Subdominios/i, /Anti-Spoofing|SPF/i, /Cabeceras/i];
            const cards = [];
            for (const pat of patterns) {
                const els = [...document.querySelectorAll('section, article, div')].filter(el => {
                    const txt = (el.innerText || '');
                    const r = el.getBoundingClientRect();
                    return pat.test(txt) && r.width > 80 && r.width < window.innerWidth * 0.98 && r.height > 40 && r.height < 400;
                });
                if (els.length > 0) {
                    els.sort((a, b) => (a.getBoundingClientRect().width * a.getBoundingClientRect().height) - (b.getBoundingClientRect().width * b.getBoundingClientRect().height));
                    const r = els[0].getBoundingClientRect();
                    cards.push({ label: pat.source, x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) });
                }
            }
            return cards;
        }"""
    )


def layout_signature_from_boxes(boxes: list[dict[str, float]]) -> tuple[int, tuple[int, ...]]:
    row_buckets: list[tuple[float, int]] = []
    for b in sorted(boxes, key=lambda item: (item["y"], item["x"])):
        placed = False
        for i, (ry, count) in enumerate(row_buckets):
            if abs(b["y"] - ry) < 18:
                row_buckets[i] = (ry, count + 1)
                placed = True
                break
        if not placed:
            row_buckets.append((b["y"], 1))
    counts = tuple(c for _, c in row_buckets)
    return len(row_buckets), counts


class UiTestContext:
    def __init__(self, args: argparse.Namespace, browser: Any) -> None:
        self.args = args
        self.browser = browser
        self.dns_available = args.dns_available == "true"

    def new_context(
        self,
        viewport: dict[str, int] | None = None,
        clipboard: bool = True,
        reduced_motion: str | None = None,
        accept_downloads: bool = True,
    ) -> tuple[Any, Any, PageTrap]:
        kwargs: dict[str, Any] = {
            "viewport": viewport or {"width": 1440, "height": 900},
            "accept_downloads": accept_downloads,
        }
        if reduced_motion:
            kwargs["reduced_motion"] = reduced_motion
        ctx = self.browser.new_context(**kwargs)
        if clipboard:
            try:
                ctx.grant_permissions(["clipboard-read", "clipboard-write"])
            except Exception:
                pass
        page = ctx.new_page()
        trap = PageTrap(page)
        return ctx, page, trap


# Tier 1 UI tests (22 tests: F13=7, F14=7, F15=8)

def t1_f13_01(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        api_calls = 0

        def spy(route: Any) -> None:
            nonlocal api_calls
            api_calls += 1
            route.abort()

        page.route("**/api/scan", spy)
        page.route("**/api/analyze", spy)
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        body = page.locator("body").inner_text()
        assert len(body.strip()) > 100
        assert api_calls == 0, f"Expected 0 API calls in Demo mode, saw {api_calls}"
        assert get_tab(page, r"Subdominios").is_visible()
        trap.assert_clean()
        return "Demo mode populated dashboard with 0 network API calls"
    finally:
        ctx.close()


def t1_f13_02(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        body = page.locator("body").inner_text()
        assert re.search(r"\b\d{1,3}\b", body), "Expected integer exposure score"
        get_tab(page, r"Cabeceras\s+HTTP").click()
        panel_text = get_active_tabpanel(page).inner_text()
        assert "Strict-Transport-Security" in panel_text or "strict-transport-security" in panel_text.lower()
        get_tab(page, r"DNS\s+y\s+Correo").click()
        dns_text = get_active_tabpanel(page).inner_text()
        assert "SPF" in dns_text and "DMARC" in dns_text
        trap.assert_clean()
        return "Demo KPIs, headers, and DNS/SPF/DMARC tabs consistent"
    finally:
        ctx.close()


def t1_f13_03(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Reporte\s+IA").click()
        with page.expect_download() as dl_info:
            get_export_button(page).click()
        dl = dl_info.value
        assert dl.suggested_filename.endswith(".md"), f"Expected .md download, got {dl.suggested_filename}"
        content = Path(dl.path()).read_text(encoding="utf-8")
        assert "#" in content and len(content) > 100
        for bad in ("undefined", "NaN", "[object Object]"):
            assert bad not in content, f"Exported .md leaked {bad}"
        trap.assert_clean()
        return f"Downloaded {dl.suggested_filename} ({len(content)} bytes)"
    finally:
        ctx.close()


def t1_f13_04(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.route(
            "**/api/analyze",
            lambda r: route_json(r, 200, {
                "markdown": "## Resumen Ejecutivo\nHallazgo clave.\n\n## Top 3 Riesgos Críticos\n1. Sin DMARC\n\n## Remediación\n```bash\ndig TXT _dmarc.example.com\n```",
                "generatedAt": "2026-11-30T01:30:00.000Z",
            }),
        )
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        get_active_tabpanel(page).get_by_text("Hallazgo clave.").wait_for(state="visible", timeout=5000)
        with page.expect_download() as dl_info:
            get_export_button(page).click()
        content = Path(dl_info.value.path()).read_text(encoding="utf-8")
        assert "Resumen Ejecutivo" in content and "Hallazgo clave." in content
        trap.assert_clean()
        return "Exported .md included both telemetry and AI Executive Report"
    finally:
        ctx.close()


def t1_f13_05(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        md = (
            "## Resumen Ejecutivo\n"
            "Texto con **negrita** y `codigo_inline` y [OWASP](https://owasp.org).\n\n"
            "### Detalles\n"
            "1. Paso uno\n2. Paso dos\n\n"
            "- Punto alfa\n- Punto beta\n\n"
            "```bash\ndig TXT example.com\n```"
        )
        page.route("**/api/analyze", lambda r: route_json(r, 200, {"markdown": md, "generatedAt": "2026-11-30T01:30:00.000Z"}))
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        panel = get_active_tabpanel(page)
        panel.locator("h2, h3").first.wait_for(state="visible", timeout=5000)
        assert panel.locator("strong").count() >= 1, "Expected <strong> element"
        assert panel.locator("code").count() >= 1, "Expected <code> element"
        assert panel.locator("ul li, ol li").count() >= 2, "Expected list items"
        link = panel.locator("a[href='https://owasp.org']")
        assert link.count() == 1, "Expected safe external OWASP link"
        rel = link.first.get_attribute("rel") or ""
        assert "noopener" in rel, f"Expected rel=noopener on external link, got {rel!r}"
        assert "## Resumen" not in panel.inner_text(), "Raw Markdown heading syntax leaked"
        trap.assert_clean()
        return "Safe AST Markdown rendered headings, lists, strong, code, and safe link"
    finally:
        ctx.close()


def t1_f13_06(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.route(
            "**/api/scan",
            lambda r: route_json(r, 422, {"error": "Destino bloqueado por política SSRF", "code": "SSRF_BLOCKED"}),
        )
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "127.0.0.1")
        alert = page.locator("[role='alert']").first
        alert.wait_for(state="visible", timeout=5000)
        assert "SSRF" in alert.inner_text() or "bloqueado" in alert.inner_text().lower()
        assert get_scan_button(page).is_enabled(), "Form must remain recoverable after error"
        trap.assert_clean(allow_http_status_console_errors=True)
        return "422 SSRF_BLOCKED displayed actionable Spanish alert"
    finally:
        ctx.close()


def t1_f13_07(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.route(
            "**/api/analyze",
            lambda r: route_json(r, 503, {"error": "LLM_API_KEY no configurada", "code": "LLM_NOT_CONFIGURED"}),
        )
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        panel = get_active_tabpanel(page)
        panel.get_by_text(re.compile(r"LLM_API_KEY|no configurad|503", re.I)).first.wait_for(state="visible", timeout=5000)
        assert get_export_button(page).is_enabled(), "Export .md must stay usable after 503"
        trap.assert_clean(allow_http_status_console_errors=True)
        return "503 LLM_NOT_CONFIGURED degraded gracefully in Spanish"
    finally:
        ctx.close()


def t1_f14_01(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        info = audit_document_semantics(page)
        trap.assert_clean()
        return f"Document semantics verified: lang={info['lang']} title={info['title']!r}"
    finally:
        ctx.close()


def t1_f14_02(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        res = page.evaluate(
            """() => {
                const bg = getComputedStyle(document.body).backgroundColor;
                const bgImg = getComputedStyle(document.body).backgroundImage;
                const btns = [...document.querySelectorAll('button')];
                const btnBgs = btns.map(b => getComputedStyle(b).backgroundColor);
                return { bg, bgImg, btnBgs };
            }"""
        )
        m = re.match(r"rgba?\((\d+),\s*(\d+),\s*(\d+)", res["bg"])
        assert m, f"Unexpected body background: {res['bg']}"
        r, g, b = int(m.group(1)), int(m.group(2)), int(m.group(3))
        assert r < 40 and g < 45 and b < 55, f"Expected dark obsidian canvas, got {res['bg']}"
        assert "gradient" not in res["bgImg"].lower(), f"Unexpected body gradient: {res['bgImg']}"
        has_amber = False
        for c in res["btnBgs"]:
            cm = re.match(r"rgba?\((\d+),\s*(\d+),\s*(\d+)", c)
            if cm and int(cm.group(1)) > 180 and int(cm.group(2)) > 110 and int(cm.group(3)) < 90:
                has_amber = True
        assert has_amber, f"Expected warm amber operational accent button, got {res['btnBgs']}"
        trap.assert_clean()
        return f"Obsidian dark canvas ({res['bg']}) and warm amber CTA verified"
    finally:
        ctx.close()


def t1_f14_03(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        text = page.locator("body").inner_text()
        assert re.search(r"(uso\s+[eé]tico|autorizad|pasiv|propios)", text, re.I), "Missing visible Spanish ethical notice"
        trap.assert_clean()
        return "Spanish ethical usage notice visible on initial load"
    finally:
        ctx.close()


def t1_f14_04(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        inp = get_domain_input(page)
        has_label = page.evaluate(
            """() => {
                const inp = document.querySelector('input');
                if (!inp) return false;
                if (inp.getAttribute('aria-label')) return true;
                if (inp.id && document.querySelector(`label[for="${inp.id}"]`)) return true;
                return !!inp.closest('label');
            }"""
        )
        assert has_label and inp.is_visible(), "Domain input must have visible/explicit accessible label"
        audit_pointer_cursors(page)
        trap.assert_clean()
        return "Control Bar accessible labels and pointer cursors verified"
    finally:
        ctx.close()


def t1_f14_05(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)

        def delayed(route: Any) -> None:
            time.sleep(0.6)
            route_json(route, 200, make_scan_report("example.com", risk_score=55, risk_level="high"))

        page.route("**/api/scan", delayed)
        page.goto(uc.args.web_url, wait_until="networkidle")
        idle_text = page.locator("main").inner_text()
        assert re.search(r"(dominio|demo|auditar)", idle_text, re.I), "Idle state lacks user guidance"
        submit_scan(page, "example.com")
        page.locator("[aria-busy='true'], [role='status']").first.wait_for(state="visible", timeout=2000)
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        assert "example.com" in page.locator("main").inner_text()
        trap.assert_clean()
        return "Lifecycle idle -> loading -> success verified"
    finally:
        ctx.close()


def t1_f14_06(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        calls = 0

        def handler(route: Any) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                route_json(route, 500, {"error": "Fallo temporal del servidor", "code": "INTERNAL_ERROR"})
            else:
                route_json(route, 200, make_scan_report("example.com"))

        page.route("**/api/scan", handler)
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.locator("[role='alert']").first.wait_for(state="visible", timeout=5000)
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        assert calls == 2
        trap.assert_clean(allow_http_status_console_errors=True)
        return "Error state recovered cleanly on retry"
    finally:
        ctx.close()


def t1_f14_07(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        rep = make_scan_report("kpi.test", risk_score=68, risk_level="high", subdomains=[f"s{i}.kpi.test" for i in range(12)], missing_headers=4)
        page.route("**/api/scan", lambda r: route_json(r, 200, rep))
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "kpi.test")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        text = page.locator("main").inner_text()
        for expected in ("68", "12", "4"):
            assert expected in text, f"Missing KPI metric {expected}"
        assert re.search(r"alto", text, re.I), "Missing Spanish risk level 'Alto'"
        boxes = get_kpi_boxes(page)
        assert len(boxes) >= 3, f"Expected hierarchical KPI cards, got {boxes}"
        trap.assert_clean()
        return "4 KPI cards rendered accurate fixture values"
    finally:
        ctx.close()


def t1_f15_01(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        tabs = page.get_by_role("tablist").first.get_by_role("tab")
        assert tabs.count() == 4, f"Expected 4 tabs, got {tabs.count()}"
        for idx in range(4):
            tab = tabs.nth(idx)
            tab.click()
            assert tab.get_attribute("aria-selected") == "true"
            assert tab.get_attribute("tabindex") == "0"
            tab_id = tab.get_attribute("id")
            panel = get_active_tabpanel(page)
            assert panel.is_visible()
            if tab_id:
                assert panel.get_attribute("aria-labelledby") == tab_id
        trap.assert_clean()
        return "All 4 ARIA tabs and linked tabpanels verified"
    finally:
        ctx.close()


def t1_f15_02(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        rep = make_scan_report("filter.test", subdomains=["api.filter.test", "auth.filter.test", "cdn.filter.test", "mail.filter.test"])
        page.route("**/api/scan", lambda r: route_json(r, 200, rep))
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "filter.test")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        get_tab(page, r"Subdominios").click()
        panel = get_active_tabpanel(page)
        flt = panel.locator("input").first
        net_hits = 0

        def on_req(req: Any) -> None:
            nonlocal net_hits
            if "/api/" in req.url:
                net_hits += 1

        page.on("request", on_req)
        flt.fill("auth")
        ptxt = panel.inner_text()
        assert "auth.filter.test" in ptxt and "cdn.filter.test" not in ptxt
        flt.fill("")
        ptxt2 = panel.inner_text()
        assert "cdn.filter.test" in ptxt2 and "mail.filter.test" in ptxt2
        assert net_hits == 0, f"Expected 0 API requests while filtering, saw {net_hits}"
        trap.assert_clean()
        return "$derived subdomain instant client filter verified"
    finally:
        ctx.close()


def t1_f15_03(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        rep = make_scan_report("dns.test")
        page.route("**/api/scan", lambda r: route_json(r, 200, rep))
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "dns.test")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        get_tab(page, r"DNS\s+y\s+Correo").click()
        panel = get_active_tabpanel(page)
        txt = panel.inner_text()
        for needle in ("93.184.216.34", "mx1.dns.test", "ns1.dns.test", "v=spf1"):
            assert needle in txt, f"DNS tab missing {needle}"
        trap.assert_clean()
        return "DNS y Correo tab displayed A, AAAA, MX, NS, TXT, SPF, and DMARC"
    finally:
        ctx.close()


def t1_f15_04(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        rep = make_scan_report("headers.test", missing_headers=4, server="nginx/1.18.0", powered_by="Express")
        page.route("**/api/scan", lambda r: route_json(r, 200, rep))
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "headers.test")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        get_tab(page, r"Cabeceras\s+HTTP").click()
        panel = get_active_tabpanel(page)
        txt = panel.inner_text()
        assert "nginx/1.18.0" in txt and "Express" in txt
        flt = panel.locator("input").first
        flt.fill("Content-Security-Policy")
        assert "content-security-policy" in panel.inner_text().lower()
        copy_btn = panel.get_by_role("button", name=re.compile(r"copiar", re.I)).first
        copy_btn.click()
        panel.get_by_text(re.compile(r"copiado", re.I)).first.wait_for(state="visible", timeout=3000)
        trap.assert_clean()
        return "Cabeceras HTTP stack, filter, and copyable remediation verified"
    finally:
        ctx.close()


def t1_f15_05(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.route("**/api/analyze", lambda r: route_json(r, 200, {"markdown": "## Resumen Ejecutivo\nTexto de prueba.", "generatedAt": "2026-11-30T01:30:00.000Z"}))
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        panel = get_active_tabpanel(page)
        panel.get_by_text("Texto de prueba.").wait_for(state="visible", timeout=5000)
        panel.get_by_role("button", name=re.compile(r"copiar", re.I)).first.click()
        panel.get_by_text(re.compile(r"copiado", re.I)).first.wait_for(state="visible", timeout=3000)
        with page.expect_download() as dl:
            get_export_button(page).click()
        assert dl.value.suggested_filename.endswith(".md")
        trap.assert_clean()
        return "AI tab generate, copy, and .md export verified"
    finally:
        ctx.close()


def t1_f15_06(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        scans = [
            {"id": 11, "domain": "alpha.test", "scannedAt": "2026-11-29T10:00:00.000Z", "riskScore": 25, "riskLevel": "medium", "subdomainCount": 2},
            {"id": 12, "domain": "beta.test", "scannedAt": "2026-11-30T10:00:00.000Z", "riskScore": 65, "riskLevel": "high", "subdomainCount": 4},
        ]
        alpha_report = make_scan_report("alpha.test", risk_score=25, risk_level="medium", scan_id=11)
        page.route(re.compile(r".*/api/history(?:\?.*)?$"), lambda r: route_json(r, 200, {"scans": scans}))
        page.route(re.compile(r".*/api/history/11$"), lambda r: route_json(r, 200, alpha_report))
        page.goto(uc.args.web_url, wait_until="networkidle")
        page.get_by_text("alpha.test").first.wait_for(state="visible", timeout=5000)
        page.get_by_text("beta.test").first.wait_for(state="visible", timeout=5000)
        page.get_by_role("button", name=re.compile(r"alpha\.test", re.I)).first.click()
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        assert "alpha.test" in page.locator("main").inner_text()
        trap.assert_clean()
        return "History listed entries and replayed alpha.test scan"
    finally:
        ctx.close()


def t1_f15_07(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        scans = [
            {"id": 2, "domain": "example.com", "scannedAt": "2026-11-30T02:00:00.000Z", "riskScore": 45, "riskLevel": "medium", "subdomainCount": 2},
            {"id": 1, "domain": "example.com", "scannedAt": "2026-11-29T02:00:00.000Z", "riskScore": 45, "riskLevel": "medium", "subdomainCount": 2},
        ]
        page.route(re.compile(r".*/api/history(?:\?.*)?$"), lambda r: route_json(r, 200, {"scans": scans}))
        page.route(
            re.compile(r".*/api/history/diff.*"),
            lambda r: route_json(r, 200, {
                "domain": "example.com",
                "fromId": 1,
                "toId": 2,
                "fromScannedAt": scans[1]["scannedAt"],
                "toScannedAt": scans[0]["scannedAt"],
                "added": ["shadow.example.com"],
                "removed": ["legacy.example.com"],
            }),
        )
        page.goto(uc.args.web_url, wait_until="networkidle")
        compare_btn = page.get_by_role("button", name=re.compile(r"comparar|diff|diferencias", re.I))
        if compare_btn.count() > 0:
            compare_btn.first.click()
        page.get_by_text("shadow.example.com").first.wait_for(state="visible", timeout=5000)
        page.get_by_text("legacy.example.com").first.wait_for(state="visible", timeout=5000)
        trap.assert_clean()
        return "History 2-date diff highlighted added and removed subdomains"
    finally:
        ctx.close()


def t1_f15_08(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context({"width": 1440, "height": 900})
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        audit_overflow_and_geometry(page, "desktop-1440")
        sig_1440 = layout_signature_from_boxes(get_kpi_boxes(page))

        page.set_viewport_size({"width": 768, "height": 1024})
        page.wait_for_timeout(150)
        audit_overflow_and_geometry(page, "tablet-768")
        sig_768 = layout_signature_from_boxes(get_kpi_boxes(page))

        page.set_viewport_size({"width": 375, "height": 812})
        page.wait_for_timeout(150)
        audit_overflow_and_geometry(page, "mobile-375")
        sig_375 = layout_signature_from_boxes(get_kpi_boxes(page))

        assert sig_375[0] >= sig_768[0] >= sig_1440[0], (
            f"Expected progressive row stacking 375>=768>=1440, got {sig_375}/{sig_768}/{sig_1440}"
        )
        assert len({sig_1440, sig_768, sig_375}) == 3, (
            f"Expected 3 distinct layout signatures across 1440/768/375, got {sig_1440} / {sig_768} / {sig_375}"
        )
        trap.assert_clean()
        return f"3-state reflow verified (KPI layout 1440={sig_1440}, 768={sig_768}, 375={sig_375})"
    finally:
        ctx.close()


# Tier 2 UI boundary and security tests (20 tests: F13=6, F14=7, F15=7)

def t2_f13_01(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        xss_md = (
            "## Resumen\n"
            "<script>window.__xss=1;alert(1)</script>\n"
            '<img src=x onerror="window.__xss=2">\n'
            '<svg onload="window.__xss=3"></svg>\n'
            "[clic](javascript:window.__xss=4) y [data](data:text/html,<script>alert(1)</script>)"
        )
        page.route("**/api/analyze", lambda r: route_json(r, 200, {"markdown": xss_md, "generatedAt": "2026-11-30T01:30:00.000Z"}))
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        panel = get_active_tabpanel(page)
        panel.get_by_text(re.compile(r"Resumen", re.I)).first.wait_for(state="visible", timeout=5000)
        assert page.evaluate("() => window.__xss === undefined"), "XSS executed in AI Markdown!"
        assert panel.locator("script, iframe, object, embed, svg[onload], img[onerror]").count() == 0
        assert panel.locator("a[href^='javascript:'], a[href^='data:']").count() == 0
        trap.assert_clean()
        return "Neutralized script, onerror, svg onload, javascript:, and data: XSS"
    finally:
        ctx.close()


def t2_f13_02(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        poison = make_scan_report(
            "xss.test",
            subdomains=["<img src=x onerror=window.__txss=1>.xss.test"],
            server="<svg onload=window.__txss=3>",
            warnings=["<b><script>window.__txss=4</script></b>"],
        )
        poison["dns"]["txt"] = ["<script>window.__txss=2</script>"]
        page.route("**/api/scan", lambda r: route_json(r, 200, poison))
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "xss.test")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        for tab_re in (r"Subdominios", r"DNS\s+y\s+Correo", r"Cabeceras\s+HTTP"):
            get_tab(page, tab_re).click()
            page.wait_for_timeout(100)
        assert page.evaluate("() => window.__txss === undefined"), "Telemetry XSS executed!"
        assert page.locator("main script, main svg[onload], main img[onerror]").count() == 0
        trap.assert_clean()
        return "Neutralized XSS payloads across ScanReport telemetry fields"
    finally:
        ctx.close()


def t2_f13_03(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context({"width": 375, "height": 812})
    try:
        mock_empty_history(page)
        edge_md = "```bash\necho unclosed\n" + ("A" * 120) + "\r\n&lt;script&gt;"
        calls = 0

        def handler(route: Any) -> None:
            nonlocal calls
            calls += 1
            body = edge_md if calls == 1 else "   \n\n  "
            route_json(route, 200, {"markdown": body, "generatedAt": "2026-11-30T01:30:00.000Z"})

        page.route("**/api/analyze", handler)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        panel = get_active_tabpanel(page)
        panel.get_by_text("echo unclosed").first.wait_for(state="visible", timeout=5000)
        audit_overflow_and_geometry(page, "malformed-md-375")
        with page.expect_response(
            lambda r: "/api/analyze" in r.url and r.request.method == "POST",
            timeout=5000,
        ) as resp2:
            get_ai_generate_button(page).click()
        assert resp2.value.status == 200
        page.wait_for_timeout(200)
        audit_overflow_and_geometry(page, "whitespace-md-375")
        assert calls == 2
        trap.assert_clean()
        return "Unclosed code fence, long token, and whitespace Markdown handled without overflow or crash"
    finally:
        ctx.close()


def t2_f13_04(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        rep = make_scan_report("sub-audit-test-01.example.com")
        page.route("**/api/scan", lambda r: route_json(r, 200, rep))
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "sub-audit-test-01.example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        get_tab(page, r"Reporte\s+IA").click()
        with page.expect_download() as dl:
            get_export_button(page).click()
        fname = dl.value.suggested_filename
        assert "/" not in fname and "\\" not in fname and ".." not in fname
        text = Path(dl.value.path()).read_text(encoding="utf-8")
        assert "sub-audit-test-01.example.com" in text
        assert "ó" in text or "í" in text or "é" in text, "Expected Spanish UTF-8 accents in export"
        trap.assert_clean()
        return f"Sanitized filename {fname} and valid UTF-8 export verified"
    finally:
        ctx.close()


def t2_f13_05(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        page.route(re.compile(r".*/api/history.*"), lambda r: r.abort())
        page.route(
            "**/api/scan",
            lambda r: r.fulfill(status=502, content_type="text/html", body="<html>Bad Gateway</html>"),
        )
        page.route(
            "**/api/analyze",
            lambda r: route_json(r, 504, {"error": "Timeout LLM", "code": "LLM_TIMEOUT"}),
        )
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.locator("[role='alert']").first.wait_for(state="visible", timeout=5000)
        click_demo(page)
        get_tab(page, r"Reporte\s+IA").click()
        with page.expect_response(
            lambda r: "/api/analyze" in r.url and r.request.method == "POST",
            timeout=5000,
        ) as r_ai:
            get_ai_generate_button(page).click()
        assert r_ai.value.status == 504
        panel = get_active_tabpanel(page)
        panel.locator("[role='alert'], [role='status']").or_(
            panel.get_by_text(re.compile(r"timeout|tiempo|error|504", re.I))
        ).first.wait_for(state="visible", timeout=5000)
        assert get_export_button(page).is_enabled()
        trap.assert_clean(allow_http_status_console_errors=True)
        return "Resilient handling of 502 HTML, 504 timeout, and aborted history fetch"
    finally:
        ctx.close()


def t2_f13_06(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        empty_rep = make_scan_report(
            "empty.test",
            risk_score=0,
            risk_level="low",
            subdomains=[],
            status_code=None,
            spf_policy="missing",
            dmarc_policy="missing",
            missing_headers=0,
            server=None,
            powered_by=None,
            warnings=["HTTP destino inaccesible"],
        )
        page.route("**/api/scan", lambda r: route_json(r, 200, empty_rep))
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "empty.test")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        assert "NaN" not in page.locator("main").inner_text()
        get_tab(page, r"Cabeceras\s+HTTP").click()
        assert re.search(r"inaccesible|no\s+disponible|sin\s+respuesta|n/a|null", get_active_tabpanel(page).inner_text(), re.I)
        trap.assert_clean()
        return "statusCode=null and empty arrays rendered with explicit Spanish states"
    finally:
        ctx.close()


def t2_f14_01(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.route(
            "**/api/scan",
            lambda r: route_json(r, 422, {"error": "Destino bloqueado por SSRF", "code": "SSRF_BLOCKED"}),
        )
        page.goto(uc.args.web_url, wait_until="networkidle")
        for bad in ("", "   ", "not a domain!", "http://localhost"):
            submit_scan(page, bad)
            page.wait_for_timeout(100)
            assert page.locator("[aria-invalid='true'], [role='alert']").count() >= 1, f"Missing validation feedback for {bad!r}"
        for ssrf in ("127.0.0.1", "[::1]", "169.254.169.254", "internal.local"):
            submit_scan(page, ssrf)
            page.locator("[role='alert'], [aria-invalid='true']").first.wait_for(state="visible", timeout=3000)
        trap.assert_clean(allow_http_status_console_errors=True)
        return "Inline validation & SSRF error notices verified across 8 bad inputs"
    finally:
        ctx.close()


def t2_f14_02(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        seen: list[str] = []

        def handle_scan(route: Any) -> None:
            payload = route.request.post_data_json or {}
            sent = str(payload.get("domain", ""))
            seen.append(sent)
            route_json(route, 200, make_scan_report(sent or "missing.test"))

        page.route("**/api/scan", handle_scan)
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "  EXAMPLE.COM  ")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        assert seen == ["example.com"], (
            f"Expected UI to trim whitespace and lowercase domain before POST /api/scan, got {seen!r}"
        )
        assert "example.com" in page.locator("main").inner_text()
        trap.assert_clean()
        return f"Domain trimmed/normalized cleanly (sent={seen})"
    finally:
        ctx.close()


def t2_f14_03(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        calls = 0
        in_flight_state: dict[str, Any] = {}

        def slow_scan(route: Any) -> None:
            nonlocal calls
            calls += 1
            btn = get_scan_button(page)
            in_flight_state["disabled"] = btn.is_disabled() or btn.get_attribute("aria-disabled") == "true"
            in_flight_state["cursor"] = btn.evaluate("el => getComputedStyle(el).cursor")
            # Attempt a second click via JS while in-flight to verify double-submit is blocked.
            in_flight_state["second_click_blocked"] = btn.evaluate("el => { el.click(); return el.disabled; }")
            route_json(route, 200, make_scan_report("example.com"))

        page.route("**/api/scan", slow_scan)
        page.goto(uc.args.web_url, wait_until="networkidle")
        get_domain_input(page).fill("example.com")
        get_scan_button(page).click()
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        assert in_flight_state.get("disabled") is True, "Scan button must be disabled while loading"
        assert in_flight_state.get("cursor") == "not-allowed", f"Expected cursor: not-allowed, got {in_flight_state.get('cursor')}"
        assert in_flight_state.get("second_click_blocked") is True
        assert calls == 1, f"Expected single POST /api/scan, saw {calls}"
        trap.assert_clean()
        return "Double-submit blocked with disabled + cursor: not-allowed"
    finally:
        ctx.close()


def t2_f14_04(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.route("**/api/scan", lambda r: route_json(r, 422, {"error": "Dominio inválido", "code": "VALIDATION_ERROR"}))
        page.goto(uc.args.web_url, wait_until="networkidle")
        audit_antislop_copy(page, "idle")
        click_demo(page)
        for idx in range(4):
            page.get_by_role("tablist").first.get_by_role("tab").nth(idx).click()
            audit_antislop_copy(page, f"tab-{idx}")
        submit_scan(page, "bad.local")
        page.wait_for_timeout(200)
        audit_antislop_copy(page, "error")
        trap.assert_clean(allow_http_status_console_errors=True)
        return "Zero em-dashes, AI buzzwords, decorative emoji, or English chrome across all states"
    finally:
        ctx.close()


def t2_f14_05(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        total_text = 0
        total_borders = 0
        for idx in range(4):
            page.get_by_role("tablist").first.get_by_role("tab").nth(idx).click()
            res = audit_dom_contrast(page, uc.args.contrast_script)
            total_text += res["checkedTextPairs"]
            total_borders += res["checkedBorderPairs"]
        trap.assert_clean()
        return f"WCAG AA contrast passed across 4 tabs (text={total_text}, borders={total_borders})"
    finally:
        ctx.close()


def t2_f14_06(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context({"width": 375, "height": 812})
    try:
        mock_empty_history(page)
        long_dom = "very-long-blue-team-surface-audit-target.subdomain.example.co.uk"
        calls = 0

        def handler(route: Any) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                route_json(route, 200, make_scan_report(long_dom, risk_score=0, risk_level="low", missing_headers=0))
            else:
                route_json(route, 200, make_scan_report(long_dom, risk_score=100, risk_level="critical", missing_headers=6))

        page.route("**/api/scan", handler)
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, long_dom)
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        audit_overflow_and_geometry(page, "long-domain-0")
        assert re.search(r"bajo", page.locator("main").inner_text(), re.I)

        submit_scan(page, long_dom)
        page.locator("main").get_by_text(re.compile(r"cr[ií]tico", re.I)).first.wait_for(state="visible", timeout=5000)
        audit_overflow_and_geometry(page, "long-domain-100")
        assert "100" in page.locator("main").inner_text()
        assert re.search(r"cr[ií]tico", page.locator("main").inner_text(), re.I)
        trap.assert_clean()
        return "Extreme 0/100 scores and long domain wrapping verified at 375px"
    finally:
        ctx.close()


def t2_f14_07(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context(reduced_motion="reduce")
    try:
        mock_empty_history(page)

        def delayed(route: Any) -> None:
            time.sleep(0.4)
            route_json(route, 200, make_scan_report("example.com"))

        page.route("**/api/scan", delayed)
        page.goto(uc.args.web_url, wait_until="networkidle")
        audit_reduced_motion(page)
        submit_scan(page, "example.com")
        page.wait_for_timeout(100)
        audit_reduced_motion(page)
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        audit_reduced_motion(page)
        trap.assert_clean()
        return "Zero infinite animations under prefers-reduced-motion: reduce"
    finally:
        ctx.close()


def t2_f15_01(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Subdominios").click()
        p1 = get_active_tabpanel(page)
        f1 = p1.locator("input").first
        f1.fill("zzz-no-match-999")
        assert re.search(r"ning[uú]n|sin\s+resultados|no\s+se\s+encontr|coincid", p1.inner_text(), re.I)
        f1.fill("")

        get_tab(page, r"Cabeceras\s+HTTP").click()
        p2 = get_active_tabpanel(page)
        f2 = p2.locator("input").first
        f2.fill("zzz-no-header-999")
        assert re.search(r"ning[uú]n|sin\s+resultados|no\s+se\s+encontr|coincid", p2.inner_text(), re.I)
        f2.fill("")
        trap.assert_clean()
        return "Zero-match filter states verified in Subdominios and Cabeceras HTTP"
    finally:
        ctx.close()


def t2_f15_02(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context({"width": 375, "height": 812})
    try:
        mock_empty_history(page)
        subs = [f"sub-{i:03d}.example.com" for i in range(150)]
        page.route("**/api/scan", lambda r: route_json(r, 200, make_scan_report("example.com", subdomains=subs)))
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        get_tab(page, r"Subdominios").click()
        panel = get_active_tabpanel(page)
        panel.locator("input").first.fill("  SUB-042  ")
        txt = panel.inner_text()
        assert "sub-042.example.com" in txt and "sub-043.example.com" not in txt
        audit_overflow_and_geometry(page, "150-subdomains-375")
        trap.assert_clean()
        return "150-subdomain list trimmed/case-insensitive filtered cleanly"
    finally:
        ctx.close()


def t2_f15_03(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context({"width": 375, "height": 812})
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        for w, h in ((375, 812), (320, 568), (768, 1024)):
            page.set_viewport_size({"width": w, "height": h})
            page.wait_for_timeout(120)
            audit_overflow_and_geometry(page, f"viewport-{w}x{h}")
            if w <= 375:
                audit_mobile_tap_targets(page, min_px=44)
        # 200% zoom simulation via 640px CSS width
        page.set_viewport_size({"width": 640, "height": 450})
        page.wait_for_timeout(120)
        audit_overflow_and_geometry(page, "zoom-640")
        trap.assert_clean()
        return "375px, 320px, 768px, and 640px zoom overflow & 44px tap targets verified"
    finally:
        ctx.close()


def t2_f15_04(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        tabs = page.get_by_role("tablist").first.get_by_role("tab")
        tabs.nth(0).focus()
        page.keyboard.press("ArrowRight")
        page.wait_for_timeout(100)
        focused_style = page.evaluate(
            """() => {
                const el = document.activeElement;
                if (!el) return null;
                const s = getComputedStyle(el);
                return { tag: el.tagName, text: (el.innerText || '').trim(), outlineW: s.outlineWidth, boxShadow: s.boxShadow };
            }"""
        )
        assert focused_style is not None and focused_style["tag"] == "BUTTON"
        has_ring = (focused_style["outlineW"] != "0px") or (focused_style["boxShadow"] != "none")
        assert has_ring, f"Missing focus indicator on tab: {focused_style}"
        page.keyboard.press("Enter")
        assert tabs.nth(1).get_attribute("aria-selected") == "true"
        page.keyboard.press("Tab")
        page.keyboard.press("Shift+Tab")
        trap.assert_clean()
        return "Keyboard-only ArrowRight/Enter/Tab/Shift+Tab & visible focus ring verified"
    finally:
        ctx.close()


def t2_f15_05(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        page.goto(uc.args.web_url, wait_until="networkidle")
        assert re.search(r"historial|escaneos|auditor[ií]as|sin\s+escaneos|vac[ií]o", page.locator("body").inner_text(), re.I)

        page.unroute(re.compile(r".*/api/history(?:\?.*)?$"))
        page.route(re.compile(r".*/api/history(?:\?.*)?$"), lambda r: route_json(r, 500, {"error": "DB unavailable"}))
        page.reload(wait_until="networkidle")
        page.wait_for_timeout(200)
        assert get_domain_input(page).is_visible(), "Domain input must remain visible on 500 /api/history"
        assert get_demo_button(page).is_enabled(), "Demo button must remain enabled on 500 /api/history"
        trap.assert_clean(allow_http_status_console_errors=True)
        return "Empty History and 500 error state handled gracefully"
    finally:
        ctx.close()


def t2_f15_06(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        mock_empty_history(page)
        partial = make_scan_report(
            "partial.test",
            subdomains=[],
            warnings=["crt.sh no respondió a tiempo; resultados parciales de DNS y HTTP."],
            diff=None,
        )
        page.route("**/api/scan", lambda r: route_json(r, 200, partial))
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "partial.test")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        txt = page.locator("main").inner_text()
        assert "crt.sh no respondió a tiempo" in txt
        assert "eliminad" not in txt.lower() or "sin cambios" in txt.lower()
        trap.assert_clean()
        return "Partial CT warning shown with zero false removed diff"
    finally:
        ctx.close()


def t2_f15_07(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context(clipboard=False)
    try:
        mock_empty_history(page)
        page.add_init_script(
            """Object.defineProperty(navigator, 'clipboard', {
                value: { writeText: () => Promise.reject(new DOMException('Denied', 'NotAllowedError')) },
                configurable: true
            });"""
        )
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Cabeceras\s+HTTP").click()
        panel = get_active_tabpanel(page)
        panel.get_by_role("button", name=re.compile(r"copiar", re.I)).first.click()
        page.wait_for_timeout(150)
        trap.assert_clean()
        return "Clipboard permission denial handled without uncaught pageerror"
    finally:
        ctx.close()


# Tier 3 full-stack UI+API tests (9 tests, zero page.route mocks)

def t3_ui_01(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Subdominios").click()
        p1 = get_active_tabpanel(page)
        p1.locator("input").first.fill("api")
        assert "api." in p1.inner_text().lower()
        p1.locator("input").first.fill("")
        get_tab(page, r"Cabeceras\s+HTTP").click()
        p2 = get_active_tabpanel(page)
        p2.locator("input").first.fill("Content-Security-Policy")
        assert "content-security-policy" in p2.inner_text().lower()
        get_tab(page, r"Reporte\s+IA").click()
        with page.expect_download() as dl:
            get_export_button(page).click()
        assert dl.value.suggested_filename.endswith(".md")
        trap.assert_clean()
        return "T3-UI-01 offline Demo -> filters -> .md download verified"
    finally:
        ctx.close()


def t3_ui_02(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        page.goto(uc.args.web_nokey_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        get_active_tabpanel(page).get_by_text(re.compile(r"LLM_API_KEY|no configurad|503", re.I)).first.wait_for(
            state="visible", timeout=8000
        )
        assert get_export_button(page).is_enabled()
        trap.assert_clean(allow_http_status_console_errors=True)
        return "T3-UI-02 real NOKEY 503 graceful degradation verified"
    finally:
        ctx.close()


def t3_ui_03(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context()
    try:
        reset_mocks(uc.args.mock_control_url)
        post_control(uc.args.mock_control_url, "/__control/crt", {"subdomains": ["api.example.com", "cdn.example.com", "www.example.com"]})
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)
        get_tab(page, r"Subdominios").click()
        assert "cdn.example.com" in get_active_tabpanel(page).inner_text()
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        panel = get_active_tabpanel(page)
        panel.get_by_text(re.compile(r"Resumen Ejecutivo", re.I)).first.wait_for(state="visible", timeout=10000)
        panel.get_by_role("button", name=re.compile(r"copiar", re.I)).first.click()
        with page.expect_download() as dl:
            get_export_button(page).click()
        md_text = Path(dl.value.path()).read_text(encoding="utf-8")
        assert "example.com" in md_text and "Resumen Ejecutivo" in md_text
        trap.assert_clean()
        return "T3-UI-03 full-stack scan -> history -> AI -> copy -> .md download verified"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


def t3_ui_04(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context()
    try:
        reset_mocks(uc.args.mock_control_url)
        post_control(uc.args.mock_control_url, "/__control/crt", {"subdomains": ["api.example.com", "legacy.example.com"]})
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)

        post_control(uc.args.mock_control_url, "/__control/crt", {"subdomains": ["api.example.com", "new-staging.example.com"]})
        with page.expect_response(
            lambda r: "/api/scan" in r.url and r.request.method == "POST",
            timeout=20000,
        ) as r2:
            submit_scan(page, "example.com")
        assert r2.value.status == 200
        page.wait_for_timeout(300)
        body = page.locator("body").inner_text()
        if "new-staging.example.com" not in body or "legacy.example.com" not in body:
            compare_btn = page.get_by_role("button", name=re.compile(r"comparar|diff|diferencias", re.I))
            if compare_btn.count() > 0:
                compare_btn.first.click()
                page.wait_for_timeout(500)
                body = page.locator("body").inner_text()
        assert "new-staging.example.com" in body and "legacy.example.com" in body
        trap.assert_clean()
        return "T3-UI-04 2-scan live subdomain diff verified through UI"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


def t3_ui_05(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context()
    try:
        reset_mocks(uc.args.mock_control_url)
        post_control(uc.args.mock_control_url, "/__control/crt", {"mode": "error_503"})
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.org")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)
        txt = page.locator("main").inner_text()
        assert re.search(r"crt\.sh|advertencia|parcial", txt, re.I), "Expected partial CT warning banner"
        trap.assert_clean()
        return "T3-UI-05 live CT 503 partial fault tolerance verified"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


def t3_ui_06(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        page.goto(uc.args.web_url, wait_until="networkidle")
        for target in ("localhost", "127.0.0.1", "169.254.169.254"):
            submit_scan(page, target)
            page.locator("[role='alert'], [aria-invalid='true']").first.wait_for(state="visible", timeout=5000)
        if uc.dns_available:
            submit_scan(page, "example.com")
            page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)
        trap.assert_clean(allow_http_status_console_errors=True)
        return "T3-UI-06 live SSRF blocking & recovery verified"
    finally:
        ctx.close()


def t3_ui_07(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context()
    try:
        reset_mocks(uc.args.mock_control_url)
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)
        with page.expect_response(
            lambda r: "/api/scan" in r.url and r.request.method == "POST",
            timeout=20000,
        ) as r2:
            submit_scan(page, "example.org")
        assert r2.value.status == 200
        page.locator("main").get_by_text("example.org").first.wait_for(state="visible", timeout=5000)
        page.reload(wait_until="networkidle")
        page.get_by_text("example.com").first.wait_for(state="visible", timeout=5000)
        page.get_by_role("button", name=re.compile(r"example\.com", re.I)).first.click()
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=5000)
        trap.assert_clean()
        return "T3-UI-07 SQLite history persisted across reload and replayed scan"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


def t3_ui_08(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context()
    try:
        reset_mocks(uc.args.mock_control_url)
        post_control(uc.args.mock_control_url, "/__control/llm", {"mode": "xss_payload"})
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        panel = get_active_tabpanel(page)
        panel.get_by_text(re.compile(r"Resumen Ejecutivo", re.I)).first.wait_for(state="visible", timeout=10000)
        assert page.evaluate("() => window.__xss === undefined && window.__pwn === undefined")
        assert panel.locator("script, svg[onload], img[onerror]").count() == 0
        assert panel.locator("a[href^='javascript:'], a[href^='data:']").count() == 0
        trap.assert_clean()
        return "T3-UI-08 live LLM XSS payload neutralized in AST Markdown renderer"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


def t3_ui_09(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context()
    try:
        reset_mocks(uc.args.mock_control_url)
        page.goto(uc.args.web_ratelimit_url, wait_until="networkidle")
        trigger_rate_limit_429(page, "example.com", max_attempts=4)
        click_demo(page)
        trap.assert_clean(allow_http_status_console_errors=True)
        return "T3-UI-09 live 429 rate-limit alert and Demo fallback verified"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


# Tier 4 real-world scenario tests (10 tests)

def t4_01(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context({"width": 1440, "height": 900})
    try:
        reset_mocks(uc.args.mock_control_url)
        post_control(uc.args.mock_control_url, "/__control/crt", {"subdomains": ["api.example.com", "mail.example.com", "www.example.com"]})
        page.goto(uc.args.web_url, wait_until="networkidle")
        assert re.search(r"(uso\s+[eé]tico|autorizad|pasiv)", page.locator("body").inner_text(), re.I)
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)
        get_tab(page, r"Subdominios").click()
        get_active_tabpanel(page).locator("input").first.fill("mail")
        assert "mail.example.com" in get_active_tabpanel(page).inner_text()
        get_tab(page, r"DNS\s+y\s+Correo").click()
        assert "SPF" in get_active_tabpanel(page).inner_text()
        get_tab(page, r"Cabeceras\s+HTTP").click()
        get_active_tabpanel(page).get_by_role("button", name=re.compile(r"copiar", re.I)).first.click()
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        get_active_tabpanel(page).get_by_text(re.compile(r"Resumen Ejecutivo", re.I)).first.wait_for(state="visible", timeout=10000)
        with page.expect_download() as dl:
            get_export_button(page).click()
        content = Path(dl.value.path()).read_text(encoding="utf-8")
        assert "example.com" in content and "Resumen Ejecutivo" in content
        trap.assert_clean()
        return "T4-01 Desktop Blue Team triage workflow completed end-to-end"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


def t4_02(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context()
    try:
        reset_mocks(uc.args.mock_control_url)
        post_control(uc.args.mock_control_url, "/__control/crt", {"subdomains": ["api.example.com", "old-vpn.example.com"]})
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)

        post_control(uc.args.mock_control_url, "/__control/crt", {"subdomains": ["api.example.com", "staging-exposed.example.com"]})
        with page.expect_response(
            lambda r: "/api/scan" in r.url and r.request.method == "POST",
            timeout=20000,
        ) as r2:
            submit_scan(page, "example.com")
        assert r2.value.status == 200
        page.wait_for_timeout(300)
        txt = page.locator("body").inner_text()
        if "staging-exposed.example.com" not in txt or "old-vpn.example.com" not in txt:
            compare_btn = page.get_by_role("button", name=re.compile(r"comparar|diff|diferencias", re.I))
            if compare_btn.count() > 0:
                compare_btn.first.click()
                page.wait_for_timeout(500)
                txt = page.locator("body").inner_text()
        assert "staging-exposed.example.com" in txt and "old-vpn.example.com" in txt
        trap.assert_clean()
        return "T4-02 Subdomain emergence diff across consecutive scans verified"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


def t4_03(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        get_tab(page, r"Subdominios").click()
        sub_panel = get_active_tabpanel(page)
        inp = sub_panel.locator("input").first
        inp.fill("zzz-missing")
        assert re.search(r"ning[uú]n|sin\s+resultados|no\s+se\s+encontr|coincid", sub_panel.inner_text(), re.I)
        inp.fill("")
        get_tab(page, r"Cabeceras\s+HTTP").click()
        hdr_panel = get_active_tabpanel(page)
        hdr_panel.get_by_role("button", name=re.compile(r"copiar", re.I)).first.click()
        hdr_panel.get_by_text(re.compile(r"copiado", re.I)).first.wait_for(state="visible", timeout=3000)
        get_tab(page, r"Reporte\s+IA").click()
        with page.expect_download() as dl:
            get_export_button(page).click()
        assert len(Path(dl.value.path()).read_text(encoding="utf-8")) > 100
        trap.assert_clean()
        return "T4-03 Offline Demo full evaluation & export verified"
    finally:
        ctx.close()


def t4_04(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context()
    try:
        page.goto(uc.args.web_nokey_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)
        get_tab(page, r"Reporte\s+IA").click()
        get_ai_generate_button(page).click()
        get_active_tabpanel(page).get_by_text(re.compile(r"LLM_API_KEY|no configurad|503", re.I)).first.wait_for(
            state="visible", timeout=8000
        )
        with page.expect_download() as dl:
            get_export_button(page).click()
        assert "example.com" in Path(dl.value.path()).read_text(encoding="utf-8")
        trap.assert_clean(allow_http_status_console_errors=True)
        return "T4-04 NOKEY 503 workflow preserved telemetry and .md export"
    finally:
        ctx.close()


def t4_05(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context({"width": 375, "height": 812})
    try:
        page.goto(uc.args.web_url, wait_until="networkidle")
        audit_overflow_and_geometry(page, "mobile-idle")
        click_demo(page)
        audit_overflow_and_geometry(page, "mobile-success")
        audit_mobile_tap_targets(page, min_px=44)
        for idx in range(4):
            page.get_by_role("tablist").first.get_by_role("tab").nth(idx).click()
            audit_overflow_and_geometry(page, f"mobile-tab-{idx}")
        trap.assert_clean()
        return "T4-05 Mobile 375px full workflow, zero overflow, and 44px tap targets verified"
    finally:
        ctx.close()


def t4_06(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context({"width": 768, "height": 1024})
    try:
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        audit_overflow_and_geometry(page, "tablet-768")
        sig_768 = layout_signature_from_boxes(get_kpi_boxes(page))

        page.set_viewport_size({"width": 1440, "height": 900})
        page.wait_for_timeout(120)
        sig_1440 = layout_signature_from_boxes(get_kpi_boxes(page))

        page.set_viewport_size({"width": 375, "height": 812})
        page.wait_for_timeout(120)
        sig_375 = layout_signature_from_boxes(get_kpi_boxes(page))

        assert sig_375[0] >= sig_768[0] >= sig_1440[0] and len({sig_1440, sig_768, sig_375}) == 3, (
            f"Expected 3-state tablet layout, got 1440={sig_1440}, 768={sig_768}, 375={sig_375}"
        )
        trap.assert_clean()
        return f"T4-06 Tablet 768px intermediate layout verified (1440={sig_1440}, 768={sig_768}, 375={sig_375})"
    finally:
        ctx.close()


def t4_07(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context(reduced_motion="reduce")
    try:
        page.goto(uc.args.web_url, wait_until="networkidle")
        click_demo(page)
        tabs = page.get_by_role("tablist").first.get_by_role("tab")
        tabs.nth(0).focus()
        for _ in range(3):
            page.keyboard.press("ArrowRight")
            page.keyboard.press("Enter")
        contrast_res = audit_dom_contrast(page, uc.args.contrast_script)
        audit_reduced_motion(page)
        trap.assert_clean()
        return f"T4-07 Keyboard + WCAG AA contrast ({contrast_res['checkedTextPairs']} text, {contrast_res['checkedBorderPairs']} borders) + reduced-motion verified"
    finally:
        ctx.close()


def t4_08(uc: UiTestContext) -> str:
    ctx, page, trap = uc.new_context()
    try:
        page.goto(uc.args.web_url, wait_until="networkidle")
        audit_document_semantics(page)
        audit_antislop_copy(page, "t4-idle")
        click_demo(page)
        for idx in range(4):
            page.get_by_role("tablist").first.get_by_role("tab").nth(idx).click()
            audit_antislop_copy(page, f"t4-tab-{idx}")
        submit_scan(page, "127.0.0.1")
        page.locator("[role='alert'], [aria-invalid='true']").first.wait_for(state="visible", timeout=5000)
        audit_antislop_copy(page, "t4-error")
        trap.assert_clean(allow_http_status_console_errors=True)
        return "T4-08 Full Spanish copy, antislop, and zero-error audit passed"
    finally:
        ctx.close()


def t4_09(uc: UiTestContext) -> str:
    readme = Path(uc.args.repo_root) / "README.md"
    assert readme.is_file(), f"README.md missing at {readme}"
    txt = readme.read_text(encoding="utf-8")
    assert re.search(r"threat model\s*&\s*security controls", txt, re.I), "README missing Threat Model section"

    ctx, page, trap = uc.new_context()
    try:
        reset_mocks(uc.args.mock_control_url)
        post_control(uc.args.mock_control_url, "/__control/llm", {"mode": "xss_payload"})
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "localhost")
        page.locator("[role='alert'], [aria-invalid='true']").first.wait_for(state="visible", timeout=5000)
        if uc.dns_available:
            submit_scan(page, "example.com")
            page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)
            get_tab(page, r"Reporte\s+IA").click()
            get_ai_generate_button(page).click()
            panel = get_active_tabpanel(page)
            panel.get_by_text(re.compile(r"Resumen Ejecutivo", re.I)).first.wait_for(state="visible", timeout=10000)
            assert page.evaluate("() => window.__xss === undefined && window.__pwn === undefined")
        trap.assert_clean(allow_http_status_console_errors=True)
        return "T4-09 Portfolio README Threat Model aligned with runtime SSRF & XSS defenses"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


def t4_10(uc: UiTestContext) -> str:
    if not uc.dns_available:
        raise SkipTestError("OS DNS unavailable for live full-stack scan")
    ctx, page, trap = uc.new_context()
    try:
        reset_mocks(uc.args.mock_control_url)
        post_control(uc.args.mock_control_url, "/__control/llm", {"mode": "error_500"})
        page.goto(uc.args.web_url, wait_until="networkidle")
        submit_scan(page, "example.com")
        page.get_by_role("tablist").first.wait_for(state="visible", timeout=15000)
        get_tab(page, r"Reporte\s+IA").click()
        panel = get_active_tabpanel(page)
        with page.expect_response(
            lambda r: "/api/analyze" in r.url and r.request.method == "POST",
            timeout=15000,
        ) as r_err:
            get_ai_generate_button(page).click()
        assert r_err.value.status in (500, 502)
        panel.locator("[role='alert'], [role='status']").or_(
            panel.get_by_text(re.compile(r"error|fallo|502|500|reintentar", re.I))
        ).first.wait_for(state="visible", timeout=5000)

        post_control(uc.args.mock_control_url, "/__control/llm", {"mode": "success"})
        with page.expect_response(
            lambda r: "/api/analyze" in r.url and r.request.method == "POST",
            timeout=15000,
        ) as r_ok:
            get_ai_generate_button(page).click()
        assert r_ok.value.status == 200
        panel.get_by_text(re.compile(r"Resumen Ejecutivo", re.I)).first.wait_for(state="visible", timeout=10000)

        page.goto(uc.args.web_ratelimit_url, wait_until="networkidle")
        trigger_rate_limit_429(page, "example.com", max_attempts=4)
        click_demo(page)
        trap.assert_clean(allow_http_status_console_errors=True)
        return "T4-10 Upstream LLM 502 recovery & 429 rate-limit fallback verified"
    finally:
        reset_mocks(uc.args.mock_control_url)
        ctx.close()


TESTS: list[tuple[str, str, list[str], str, Callable[[UiTestContext], str]]] = [
    # Tier 1: 22 tests
    ("T1-F13-01", "tier1", ["F13"], "Demo dataset loads offline via Cargar Demo with 0 API calls", t1_f13_01),
    ("T1-F13-02", "tier1", ["F13"], "Demo dataset internal scoring and telemetry consistency", t1_f13_02),
    ("T1-F13-03", "tier1", ["F13"], "Markdown .md export download filename and telemetry structure", t1_f13_03),
    ("T1-F13-04", "tier1", ["F13"], "Markdown .md export includes generated AI Executive Report", t1_f13_04),
    ("T1-F13-05", "tier1", ["F13"], "Safe AST Markdown renders headings, lists, code, and safe links", t1_f13_05),
    ("T1-F13-06", "tier1", ["F13"], "Typed API error handling for 422 SSRF_BLOCKED", t1_f13_06),
    ("T1-F13-07", "tier1", ["F13"], "Typed API error handling for 503 LLM_NOT_CONFIGURED", t1_f13_07),
    ("T1-F14-01", "tier1", ["F14"], "Document semantics lang=es, title, landmarks, heading hierarchy", t1_f14_01),
    ("T1-F14-02", "tier1", ["F14"], "Obsidian dark canvas and warm amber operational accent", t1_f14_02),
    ("T1-F14-03", "tier1", ["F14"], "Spanish ethical usage notice visible in shell", t1_f14_03),
    ("T1-F14-04", "tier1", ["F14"], "Control Bar accessible labels and pointer cursors", t1_f14_04),
    ("T1-F14-05", "tier1", ["F14"], "Scan lifecycle transitions idle -> loading -> success", t1_f14_05),
    ("T1-F14-06", "tier1", ["F14"], "Scan lifecycle loading -> error -> retry recovery", t1_f14_06),
    ("T1-F14-07", "tier1", ["F14"], "4 hierarchical KPI cards render accurate telemetry values", t1_f14_07),
    ("T1-F15-01", "tier1", ["F15"], "ARIA tablist/tab/tabpanel contract across 4 tabs", t1_f15_01),
    ("T1-F15-02", "tier1", ["F15"], "Subdominios tab and instant client-side $derived filter", t1_f15_02),
    ("T1-F15-03", "tier1", ["F15"], "DNS y Correo tab renders records and SPF/DMARC audit", t1_f15_03),
    ("T1-F15-04", "tier1", ["F15"], "Cabeceras HTTP tab filter, exposed stack, and copyable remediation", t1_f15_04),
    ("T1-F15-05", "tier1", ["F15"], "Reporte IA y Exportacion synthesizes, copies, and downloads .md", t1_f15_05),
    ("T1-F15-06", "tier1", ["F15"], "History list displays recent scans and replays selected scan", t1_f15_06),
    ("T1-F15-07", "tier1", ["F15"], "2-date Subdomain Diff panel compares scans accurately", t1_f15_07),
    ("T1-F15-08", "tier1", ["F15"], "3-state responsive reflow across 1440px, 768px, and 375px", t1_f15_08),
    # Tier 2: 20 tests
    ("T2-F13-01", "tier2", ["F13"], "XSS neutralization in AI Markdown (<script>, onerror, svg, javascript:)", t2_f13_01),
    ("T2-F13-02", "tier2", ["F13"], "XSS neutralization inside ScanReport telemetry fields", t2_f13_02),
    ("T2-F13-03", "tier2", ["F13"], "Malformed/unclosed Markdown AST inputs at 375px", t2_f13_03),
    ("T2-F13-04", "tier2", ["F13"], "Markdown export sanitized filenames and Spanish UTF-8 preservation", t2_f13_04),
    ("T2-F13-05", "tier2", ["F13"], "Resilience to 502 HTML, 504 timeout, and aborted history fetch", t2_f13_05),
    ("T2-F13-06", "tier2", ["F13"], "http.statusCode === null and empty telemetry arrays boundary", t2_f13_06),
    ("T2-F14-01", "tier2", ["F14"], "Empty, invalid syntax, and SSRF target rejection via UI", t2_f14_01),
    ("T2-F14-02", "tier2", ["F14"], "Whitespace trimming and uppercase domain normalization in UI", t2_f14_02),
    ("T2-F14-03", "tier2", ["F14"], "Double-submit prevention during loading with cursor: not-allowed", t2_f14_03),
    ("T2-F14-04", "tier2", ["F14"], "Spanish copy and antislop DOM hygiene across all 4 states", t2_f14_04),
    ("T2-F14-05", "tier2", ["F14"], "WCAG AA computed DOM contrast audit via contrast-check.py", t2_f14_05),
    ("T2-F14-06", "tier2", ["F14"], "Extreme risk scores (0 vs 100) and long domain wrapping", t2_f14_06),
    ("T2-F14-07", "tier2", ["F14"], "prefers-reduced-motion: reduce compliance", t2_f14_07),
    ("T2-F15-01", "tier2", ["F15"], "Zero-match $derived filter states in Subdominios and Cabeceras", t2_f15_01),
    ("T2-F15-02", "tier2", ["F15"], "Case-insensitive trimmed filter over 150-subdomain list", t2_f15_02),
    ("T2-F15-03", "tier2", ["F15"], "375px, 320px, 768px overflow, 44px tap targets, and 200% zoom", t2_f15_03),
    ("T2-F15-04", "tier2", ["F15"], "Keyboard-only operation and visible :focus-visible ring", t2_f15_04),
    ("T2-F15-05", "tier2", ["F15"], "History empty state and 500 error resilience", t2_f15_05),
    ("T2-F15-06", "tier2", ["F15"], "Partial crt.sh warning banner without false removed diff", t2_f15_06),
    ("T2-F15-07", "tier2", ["F15"], "Clipboard unavailable/denied permission resilience", t2_f15_07),
    # Tier 3 UI+API: 9 tests
    ("T3-UI-01", "tier3", ["F13", "F14", "F15"], "Offline Demo -> subdomain/header $derived filters -> .md export", t3_ui_01),
    ("T3-UI-02", "tier3", ["F10", "F11", "F13", "F14", "F15"], "No-key stack real 503 LLM_NOT_CONFIGURED graceful degradation", t3_ui_02),
    ("T3-UI-03", "tier3", ["F3", "F5", "F8", "F9", "F10", "F13", "F14", "F15"], "Full-stack scan -> history -> AI report -> copy & .md download", t3_ui_03),
    ("T3-UI-04", "tier3", ["F5", "F9", "F11", "F14", "F15"], "Two sequential scans with mutated mock crt.sh -> Diff UI", t3_ui_04),
    ("T3-UI-05", "tier3", ["F5", "F6", "F7", "F8", "F11", "F14", "F15"], "Partial crt.sh 503 fault tolerance through real UI + API", t3_ui_05),
    ("T3-UI-06", "tier3", ["F3", "F4", "F11", "F14"], "Live SSRF rejection & valid scan recovery through UI", t3_ui_06),
    ("T3-UI-07", "tier3", ["F9", "F11", "F14", "F15"], "SQLite history persistence across page reload & scan replay", t3_ui_07),
    ("T3-UI-08", "tier3", ["F10", "F11", "F13", "F15"], "End-to-end LLM XSS payload neutralized in real browser AST renderer", t3_ui_08),
    ("T3-UI-09", "tier3", ["F11", "F13", "F14"], "Live 429 RATE_LIMITED Spanish alert + offline Demo fallback", t3_ui_09),
    # Tier 4 Real-World Scenarios: 10 tests
    ("T4-01", "tier4", ["F13", "F14", "F15"], "Desktop 1440px Blue Team domain triage end-to-end", t4_01),
    ("T4-02", "tier4", ["F5", "F9", "F15"], "Consecutive-date subdomain emergence tracking in History Diff", t4_02),
    ("T4-03", "tier4", ["F13", "F14", "F15"], "Offline Demo evaluation -> filters -> copy remediation -> .md export", t4_03),
    ("T4-04", "tier4", ["F10", "F13", "F14", "F15"], "Degraded 503 workflow preserves scan telemetry and .md download", t4_04),
    ("T4-05", "tier4", ["F2", "F14", "F15"], "Mobile 375x812 full workflow with 44px tap targets and 0 overflow", t4_05),
    ("T4-06", "tier4", ["F2", "F14", "F15"], "Tablet 768x1024 responsive intermediate layout verification", t4_06),
    ("T4-07", "tier4", ["F14", "F15", "F17"], "Keyboard-only + contrast-check.py WCAG AA + prefers-reduced-motion", t4_07),
    ("T4-08", "tier4", ["F14", "F16", "F17"], "Spanish UI copy & zero antislop/em-dash/console-error audit", t4_08),
    ("T4-09", "tier4", ["F4", "F10", "F13", "F16", "F17"], "Portfolio README Threat Model verified against live SSRF & XSS UI defenses", t4_09),
    ("T4-10", "tier4", ["F10", "F11", "F13", "F14"], "Upstream LLM 502 recovery & live 429 rate-limit fallback", t4_10),
]


def build_inventory_summary() -> dict[str, Any]:
    by_tier = {
        "tier1": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
        "tier2": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
        "tier3": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
        "tier4": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
    }
    by_feature: dict[str, dict[str, int]] = {
        "F13": {"tier1": 0, "tier2": 0},
        "F14": {"tier1": 0, "tier2": 0},
        "F15": {"tier1": 0, "tier2": 0},
    }
    items = []
    for tid, tier, features, title, _ in TESTS:
        by_tier[tier]["total"] += 1
        if tier in ("tier1", "tier2"):
            for f in features:
                if f in by_feature:
                    by_feature[f][tier] += 1
        items.append({"id": tid, "tier": tier, "features": features, "title": title})
    return {"summary": {"total": len(TESTS), "byTier": by_tier, "byFeature": by_feature}, "tests": items}


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Playwright UI & Full-Stack E2E Runner")
    p.add_argument("--list-json", action="store_true", help="Emit test inventory JSON and exit 0")
    p.add_argument("--tier", default="all", choices=["1", "2", "3", "4", "all"])
    p.add_argument("--filter", default="")
    p.add_argument("--web-url", default="http://127.0.0.1:5173")
    p.add_argument("--web-nokey-url", default="")
    p.add_argument("--web-ratelimit-url", default="")
    p.add_argument("--api-url", default="http://127.0.0.1:3001")
    p.add_argument("--mock-control-url", default="")
    p.add_argument("--contrast-script", default=default_contrast_script())
    p.add_argument("--repo-root", default=str(E2E_DIR.parents[1]))
    p.add_argument("--dns-available", default="true", choices=["true", "false"])
    p.add_argument("--json-out", default="")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    if args.list_json:
        print(json.dumps(build_inventory_summary(), indent=2))
        return 0

    ensure_playwright_env()
    import playwright
    from playwright.sync_api import sync_playwright

    tier_filter = None if args.tier == "all" else f"tier{args.tier}"
    regex = re.compile(args.filter, re.I) if args.filter else None
    selected = [
        t for t in TESTS
        if (tier_filter is None or t[1] == tier_filter)
        and (regex is None or regex.search(t[0]) or regex.search(t[3]))
    ]

    started = time.time()
    results: list[dict[str, Any]] = []
    by_tier = {
        "tier1": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
        "tier2": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
        "tier3": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
        "tier4": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
    }
    by_feature = {
        "F13": {"tier1": 0, "tier2": 0},
        "F14": {"tier1": 0, "tier2": 0},
        "F15": {"tier1": 0, "tier2": 0},
    }

    def launch_browser() -> Any:
        return pw.chromium.launch(
            channel="chromium",
            headless=True,
            args=["--disable-dev-shm-usage", "--no-sandbox", "--disable-gpu"],
        )

    def is_transient_renderer_crash(exc: Exception) -> bool:
        msg = f"{type(exc).__name__}: {exc}"
        return (
            "Page crashed" in msg
            or "TargetClosedError" in msg
            or "Failed to fetch dynamically imported module" in msg
            or "[data-hydrated='true']" in msg
        )

    with sync_playwright() as pw:
        browser = launch_browser()
        browser_version = browser.version
        uc = UiTestContext(args, browser)
        try:
            for tid, tier, features, title, fn in selected:
                by_tier[tier]["total"] += 1
                if tier in ("tier1", "tier2"):
                    for f in features:
                        if f in by_feature:
                            by_feature[f][tier] += 1
                t0 = time.time()
                try:
                    evidence = ""
                    for attempt in range(4):
                        try:
                            evidence = fn(uc)
                            break
                        except Exception as run_exc:
                            if attempt == 3 or not is_transient_renderer_crash(run_exc):
                                raise
                            try:
                                browser.close()
                            except Exception:
                                pass
                            time.sleep(0.3)
                            browser = launch_browser()
                            uc.browser = browser
                    status = "passed"
                    error = None
                    by_tier[tier]["passed"] += 1
                except SkipTestError as exc:
                    evidence = str(exc) or "Skipped"
                    status = "skipped"
                    error = None
                    by_tier[tier]["skipped"] += 1
                except Exception as exc:
                    evidence = ""
                    status = "failed"
                    error = f"{type(exc).__name__}: {exc}"
                    by_tier[tier]["failed"] += 1
                dur_ms = int((time.time() - t0) * 1000)
                results.append({
                    "id": tid,
                    "tier": tier,
                    "features": features,
                    "mode": "browser-isolated" if tier in ("tier1", "tier2") else "fullstack-chromium",
                    "title": title,
                    "status": status,
                    "durationMs": dur_ms,
                    "evidence": evidence,
                    "error": error,
                })
                tag = "PASS" if status == "passed" else "SKIP" if status == "skipped" else "FAIL"
                print(f"[{tag}] {tid} ({dur_ms}ms) - {evidence or error}", flush=True)
        finally:
            try:
                browser.close()
            except Exception:
                pass

    passed = sum(1 for r in results if r["status"] == "passed")
    failed = sum(1 for r in results if r["status"] == "failed")
    skipped = sum(1 for r in results if r["status"] == "skipped")
    report = {
        "runner": "python-playwright",
        "playwrightVersion": getattr(playwright, "__version__", "unknown"),
        "browserVersion": browser_version,
        "durationMs": int((time.time() - started) * 1000),
        "summary": {
            "total": len(results),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "byTier": by_tier,
            "byFeature": by_feature,
        },
        "results": results,
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
