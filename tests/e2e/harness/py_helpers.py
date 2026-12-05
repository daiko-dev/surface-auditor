#!/usr/bin/env python3
"""Playwright Chromium helpers, DOM contrast walker, and antislop audits."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


def default_contrast_script() -> str:
    return str(Path.home() / ".gemini" / "skills" / "antislop-human" / "contrast-check.py")


def ensure_playwright_env() -> None:
    if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "/opt/ms-playwright"


class PageTrap:
    """Captures pageerror, JS dialogs, and unexpected console.error messages."""

    def __init__(self, page: Any) -> None:
        self.page = page
        self.pageerrors: list[str] = []
        self.dialogs: list[str] = []
        self.console_errors: list[str] = []

        page.on("pageerror", lambda err: self.pageerrors.append(str(err)))
        page.on("dialog", self._on_dialog)
        page.on("console", self._on_console)

    def _on_dialog(self, dialog: Any) -> None:
        self.dialogs.append(f"{dialog.type}: {dialog.message}")
        try:
            dialog.dismiss()
        except Exception:
            pass

    def _on_console(self, msg: Any) -> None:
        if msg.type == "error":
            self.console_errors.append(msg.text)

    def assert_clean(self, allow_http_status_console_errors: bool = False) -> None:
        if self.dialogs:
            raise AssertionError(f"Unexpected browser dialog(s): {self.dialogs}")
        if self.pageerrors:
            raise AssertionError(f"Uncaught pageerror(s): {self.pageerrors}")
        filtered = self.console_errors
        if allow_http_status_console_errors:
            filtered = [
                c
                for c in filtered
                if "Failed to load resource: the server responded with a status of" not in c
                and "ERR_FAILED" not in c
            ]
        if filtered:
            raise AssertionError(f"Unexpected console.error(s): {filtered}")


def assert_no_em_dash(page: Any, label: str = "page") -> None:
    text = page.evaluate("() => document.body ? document.body.innerText : ''")
    if "\u2014" in text:
        raise AssertionError(f"{label} contains forbidden em dash (U+2014)")


AI_BUZZWORDS = [
    r"\bAI\s+Powered\b",
    r"\bRevolutionary\b",
    r"\bNext\s+Generation\b",
    r"\bSeamless\b",
    r"\bCutting\s+Edge\b",
    r"\bLorem\s+ipsum\b",
    r"\bGet\s+Started\b",
    r"\bLearn\s+More\b",
    r"\b10K\+\b",
    r"\b99\.9%\b",
]

FORBIDDEN_EMOJI = ["🚀", "💡", "✅", "🔥", "🤖", "✨"]

UNTRANSLATED_CHROME = [
    "Load Demo",
    "Download Markdown",
    "No data available",
    "Search subdomains",
]


def audit_antislop_copy(page: Any, label: str = "UI") -> None:
    assert_no_em_dash(page, label)
    text = page.evaluate("() => document.body ? document.body.innerText : ''")
    for pattern in AI_BUZZWORDS:
        if re.search(pattern, text, re.IGNORECASE):
            raise AssertionError(f"{label} contains forbidden AI buzzword matching {pattern!r}")
    for emoji in FORBIDDEN_EMOJI:
        if emoji in text:
            raise AssertionError(f"{label} contains forbidden decorative emoji {emoji!r}")
    for phrase in UNTRANSLATED_CHROME:
        if phrase in text:
            raise AssertionError(f"{label} contains untranslated English chrome {phrase!r}")


def audit_document_semantics(page: Any) -> dict[str, Any]:
    info = page.evaluate(
        """() => {
            const lang = document.documentElement.getAttribute('lang') || '';
            const title = (document.title || '').trim();
            const hasHeader = !!document.querySelector('header');
            const hasMain = !!document.querySelector('main');
            const headings = [...document.querySelectorAll('h1,h2,h3,h4,h5,h6')].map(el => ({
                level: Number(el.tagName[1]),
                text: (el.innerText || '').trim()
            }));
            const viewport = document.querySelector('meta[name="viewport"]')?.getAttribute('content') || '';
            return { lang, title, hasHeader, hasMain, headings, viewport };
        }"""
    )
    if info["lang"].lower() != "es":
        raise AssertionError(f"Expected <html lang='es'>, got {info['lang']!r}")
    if not info["title"] or info["title"].lower() in ("sveltekit", "vite app", "document"):
        raise AssertionError(f"Expected unique non-default <title>, got {info['title']!r}")
    if not info["hasHeader"] or not info["hasMain"]:
        raise AssertionError(f"Missing landmarks: header={info['hasHeader']} main={info['hasMain']}")
    h1s = [h for h in info["headings"] if h["level"] == 1]
    if len(h1s) != 1:
        raise AssertionError(f"Expected exactly 1 <h1>, found {len(h1s)}: {h1s}")
    prev_level = 1
    for h in info["headings"]:
        if h["level"] > prev_level + 1:
            raise AssertionError(f"Skipped heading level {prev_level} -> h{h['level']} ({h['text']})")
        prev_level = h["level"]
    vp_lower = info["viewport"].lower().replace(" ", "")
    if "user-scalable=no" in vp_lower or "maximum-scale=1" in vp_lower:
        raise AssertionError(f"Viewport meta blocks pinch-zoom: {info['viewport']!r}")
    return info


def audit_overflow_and_geometry(page: Any, label: str = "viewport") -> dict[str, Any]:
    metrics = page.evaluate(
        """() => {
            const scrollWidth = document.documentElement.scrollWidth;
            const innerWidth = window.innerWidth;
            const clipped = [];
            for (const el of document.querySelectorAll('p, span, h1, h2, h3, button, a, label, td, th')) {
                const style = getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden') continue;
                const rect = el.getBoundingClientRect();
                if (rect.width === 0 || rect.height === 0) continue;
                if (rect.right > innerWidth + 2) {
                    clipped.push({ tag: el.tagName, text: (el.innerText || '').slice(0, 40), right: rect.right, innerWidth });
                }
            }
            return { scrollWidth, innerWidth, clipped };
        }"""
    )
    if metrics["scrollWidth"] > metrics["innerWidth"]:
        raise AssertionError(
            f"{label}: horizontal overflow scrollWidth={metrics['scrollWidth']} > innerWidth={metrics['innerWidth']}"
        )
    if metrics["clipped"]:
        raise AssertionError(f"{label}: elements exceed viewport right edge: {metrics['clipped'][:3]}")
    return metrics


def audit_mobile_tap_targets(page: Any, min_px: int = 44) -> None:
    issues = page.evaluate(
        f"""() => {{
            const minPx = {min_px};
            const issues = [];
            const els = [...document.querySelectorAll('button, a[href], input, select, [role="tab"]')];
            const boxes = [];
            for (const el of els) {{
                const style = getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') continue;
                if (el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
                const r = el.getBoundingClientRect();
                if (r.width === 0 || r.height === 0) continue;
                if (r.height < minPx - 1 || r.width < minPx - 1) {{
                    issues.push({{
                        kind: 'small_target',
                        tag: el.tagName,
                        text: (el.innerText || el.getAttribute('aria-label') || el.id || '').slice(0, 40),
                        width: Math.round(r.width),
                        height: Math.round(r.height),
                    }});
                }}
                boxes.push({{ el, r, label: (el.innerText || el.tagName).slice(0, 25) }});
            }}
            for (let i = 0; i < boxes.length; i++) {{
                for (let j = i + 1; j < boxes.length; j++) {{
                    const a = boxes[i].r;
                    const b = boxes[j].r;
                    const overlapX = Math.min(a.right, b.right) - Math.max(a.left, b.left);
                    const overlapY = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
                    if (overlapX > 2 && overlapY > 2) {{
                        issues.push({{
                            kind: 'overlap',
                            a: boxes[i].label,
                            b: boxes[j].label,
                        }});
                    }}
                }}
            }}
            return issues;
        }}"""
    )
    if issues:
        raise AssertionError(f"Mobile tap target violations: {issues[:5]}")


def audit_pointer_cursors(page: Any) -> None:
    bad = page.evaluate(
        """() => {
            const bad = [];
            for (const el of document.querySelectorAll('button, a[href], [role="tab"], select')) {
                const style = getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden') continue;
                const r = el.getBoundingClientRect();
                if (r.width === 0 || r.height === 0) continue;
                const disabled = el.disabled || el.getAttribute('aria-disabled') === 'true';
                if (disabled) {
                    if (style.cursor !== 'not-allowed') {
                        bad.push({ text: (el.innerText || el.tagName).slice(0, 30), expected: 'not-allowed', got: style.cursor });
                    }
                } else {
                    if (style.cursor !== 'pointer') {
                        bad.push({ text: (el.innerText || el.tagName).slice(0, 30), expected: 'pointer', got: style.cursor });
                    }
                }
            }
            return bad;
        }"""
    )
    if bad:
        raise AssertionError(f"Cursor affordance violations: {bad[:5]}")


def audit_reduced_motion(page: Any) -> None:
    infinite = page.evaluate(
        """() => {
            return document.getAnimations().filter(a => {
                const timing = a.effect && a.effect.getComputedTiming ? a.effect.getComputedTiming() : null;
                return timing && timing.iterations === Infinity;
            }).length;
        }"""
    )
    if infinite > 0:
        raise AssertionError(f"Found {infinite} infinite animation(s) while prefers-reduced-motion: reduce")


def run_contrast_script(contrast_script: str, fg_hex: str, bg_hex: str) -> tuple[int, float, bool, bool]:
    proc = subprocess.run(
        [sys.executable, contrast_script, fg_hex, bg_hex],
        capture_output=True,
        text=True,
        check=False,
    )
    out = proc.stdout + "\n" + proc.stderr
    m_ratio = re.search(r"ratio:\s*([0-9.]+):1", out)
    ratio = float(m_ratio.group(1)) if m_ratio else 0.0
    normal_pass = "normal text (4.5:1): PASS" in out
    large_pass = "large text  (3.0:1): PASS" in out or "large text (3.0:1): PASS" in out
    return proc.returncode, ratio, normal_pass, large_pass


def audit_dom_contrast(page: Any, contrast_script: str) -> dict[str, Any]:
    """Extracts composited fg/bg pairs and verifies every unique pair via contrast-check.py."""
    extracted = page.evaluate(
        """() => {
            function parseRgba(str) {
                if (!str || str === 'transparent') return [0, 0, 0, 0];
                const m = str.match(/rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/);
                if (!m) return null;
                return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] !== undefined ? Number(m[4]) : 1];
            }
            function blend(fg, bg) {
                const a = fg[3];
                return [
                    fg[0] * a + bg[0] * (1 - a),
                    fg[1] * a + bg[1] * (1 - a),
                    fg[2] * a + bg[2] * (1 - a),
                    1
                ];
            }
            function toHex(rgb) {
                const h = v => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0');
                return '#' + h(rgb[0]) + h(rgb[1]) + h(rgb[2]);
            }
            function effectiveBg(el) {
                const chain = [];
                let cur = el;
                while (cur && cur.nodeType === 1) {
                    chain.unshift(cur);
                    cur = cur.parentElement;
                }
                let bg = [11, 14, 18, 1];
                const rootBg = parseRgba(getComputedStyle(document.documentElement).backgroundColor);
                if (rootBg && rootBg[3] > 0) bg = blend(rootBg, [255, 255, 255, 1]);
                for (const node of chain) {
                    const c = parseRgba(getComputedStyle(node).backgroundColor);
                    if (c && c[3] > 0) bg = blend(c, bg);
                }
                return bg;
            }
            const textPairs = [];
            const borderPairs = [];
            const seenText = new Set();
            const seenBorders = new Set();

            const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
            let tNode;
            while ((tNode = walker.nextNode())) {
                if (!tNode.nodeValue || !tNode.nodeValue.trim()) continue;
                const el = tNode.parentElement;
                if (!el) continue;
                if (el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
                const style = getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) continue;
                const r = el.getBoundingClientRect();
                if (r.width === 0 || r.height === 0) continue;
                const fgRaw = parseRgba(style.color);
                if (!fgRaw) continue;
                const bg = effectiveBg(el);
                const fg = fgRaw[3] < 1 ? blend(fgRaw, bg) : fgRaw;
                const fgHex = toHex(fg);
                const bgHex = toHex(bg);
                const fontSize = parseFloat(style.fontSize) || 14;
                const isLarge = fontSize >= 18;
                const key = `${fgHex}|${bgHex}|${isLarge ? 'L' : 'N'}`;
                if (!seenText.has(key)) {
                    seenText.add(key);
                    textPairs.push({ fg: fgHex, bg: bgHex, isLarge, sample: tNode.nodeValue.trim().slice(0, 30) });
                }
            }

            for (const el of document.querySelectorAll('button, input, select, textarea, [role="tab"]')) {
                if (el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
                const style = getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden') continue;
                const r = el.getBoundingClientRect();
                if (r.width === 0 || r.height === 0) continue;
                const isUnselectedTab = el.getAttribute('role') === 'tab' && el.getAttribute('aria-selected') !== 'true';
                const parentBg = effectiveBg(el.parentElement || document.body);
                const ownBg = parseRgba(style.backgroundColor);
                const borderW = Math.max(
                    parseFloat(style.borderTopWidth) || 0,
                    parseFloat(style.borderBottomWidth) || 0,
                    parseFloat(style.borderLeftWidth) || 0,
                    parseFloat(style.borderRightWidth) || 0
                );
                const borderC = parseRgba(
                    (parseFloat(style.borderBottomWidth) || 0) >= (parseFloat(style.borderTopWidth) || 0)
                        ? style.borderBottomColor
                        : style.borderTopColor
                );
                const candidates = [];
                if (borderW >= 1 && borderC && borderC[3] > 0.1) {
                    candidates.push(toHex(blend(borderC, parentBg)));
                }
                if (ownBg && ownBg[3] > 0.1) {
                    const bgHex = toHex(blend(ownBg, parentBg));
                    if (bgHex !== toHex(parentBg)) {
                        candidates.push(bgHex);
                    }
                }
                if (candidates.length > 0 && !isUnselectedTab) {
                    const pHex = toHex(parentBg);
                    const key = `${candidates.join(',')}|${pHex}`;
                    if (!seenBorders.has(key)) {
                        seenBorders.add(key);
                        borderPairs.push({ candidates, bg: pHex, sample: (el.innerText || el.tagName).slice(0, 25) });
                    }
                }
            }
            return { textPairs, borderPairs };
        }"""
    )

    failures: list[str] = []
    checked_text = 0
    for pair in extracted["textPairs"]:
        checked_text += 1
        code, ratio, normal_ok, large_ok = run_contrast_script(contrast_script, pair["fg"], pair["bg"])
        if pair["isLarge"]:
            if not large_ok:
                failures.append(f"Large text FAIL {pair['fg']} on {pair['bg']} ({ratio}:1 < 3.0:1, sample={pair['sample']!r})")
        else:
            if code != 0 or not normal_ok:
                failures.append(f"Normal text FAIL {pair['fg']} on {pair['bg']} ({ratio}:1 < 4.5:1, sample={pair['sample']!r})")

    checked_borders = 0
    for pair in extracted["borderPairs"]:
        checked_borders += 1
        best_ratio = 0.0
        any_pass = False
        for fg in pair["candidates"]:
            _, ratio, _, large_ok = run_contrast_script(contrast_script, fg, pair["bg"])
            best_ratio = max(best_ratio, ratio)
            if large_ok:
                any_pass = True
                break
        if not any_pass:
            failures.append(
                f"Control border/surface FAIL {pair['candidates']} on {pair['bg']} (best {best_ratio}:1 < 3.0:1, sample={pair['sample']!r})"
            )

    if failures:
        raise AssertionError("WCAG AA contrast failures:\n" + "\n".join(failures))
    return {"checkedTextPairs": checked_text, "checkedBorderPairs": checked_borders}


def run_selftest(contrast_script: str) -> dict[str, Any]:
    """Runs Chromium + contrast-check.py + negative anti-tautology checks."""
    ensure_playwright_env()
    from playwright.sync_api import sync_playwright

    # 1. Contrast checker selftest + PASS/FAIL reference pairs
    st_proc = subprocess.run(
        [sys.executable, contrast_script, "--selftest"],
        capture_output=True,
        text=True,
        check=False,
    )
    if st_proc.returncode != 0:
        raise AssertionError(f"contrast-check.py --selftest failed: {st_proc.stdout} {st_proc.stderr}")

    code_pass, ratio_pass, _, _ = run_contrast_script(contrast_script, "#F59E0B", "#0B0E12")
    if code_pass != 0:
        raise AssertionError(f"Expected #F59E0B on #0B0E12 to PASS, got exit {code_pass} ({ratio_pass}:1)")

    code_fail, ratio_fail, _, _ = run_contrast_script(contrast_script, "#555555", "#0B0E12")
    if code_fail == 0:
        raise AssertionError(f"Expected #555555 on #0B0E12 to FAIL, got exit 0 ({ratio_fail}:1)")

    # 2. Local loopback HTML fixture for Chromium launch + negative assertions
    good_html = """<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SelfTest Auditor</title>
<style>
  body { background: #0B0E12; color: #F8FAFC; font-family: sans-serif; margin: 0; padding: 16px; }
  button { background: #F59E0B; color: #0B0E12; border: 2px solid #FBBF24; min-height: 44px; min-width: 44px; cursor: pointer; padding: 8px 16px; }
</style>
</head>
<body>
  <header><h1>Surface Auditor Self-Test</h1></header>
  <main><p>Texto de prueba accesible.</p><button type="button">Auditar Superficie</button></main>
</body>
</html>"""

    bad_html = """<!doctype html>
<html lang="es">
<head><meta charset="utf-8"><title>Bad</title></head>
<body style="background:#0B0E12;color:#555555;margin:0;">
  <main><p>Texto roto \u2014 con em dash</p><div style="width:520px;">overflow</div></main>
</body>
</html>"""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = (bad_html if self.path == "/bad" else good_html).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                channel="chromium",
                headless=True,
                args=["--disable-dev-shm-usage", "--no-sandbox", "--disable-gpu"],
            )
            try:
                browser_version = browser.version
                ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                page = ctx.new_page()
                trap = PageTrap(page)
                page.goto(f"http://127.0.0.1:{port}/good", wait_until="domcontentloaded")
                audit_document_semantics(page)
                audit_antislop_copy(page, "selftest-good")
                audit_overflow_and_geometry(page, "selftest-1440")
                audit_contrast = audit_dom_contrast(page, contrast_script)
                page.set_viewport_size({"width": 375, "height": 812})
                audit_overflow_and_geometry(page, "selftest-375")
                audit_mobile_tap_targets(page)
                trap.assert_clean()

                # Negative checks (must REJECT broken fixtures)
                page.goto(f"http://127.0.0.1:{port}/bad", wait_until="domcontentloaded")
                rejected_em = False
                try:
                    assert_no_em_dash(page, "selftest-bad")
                except AssertionError:
                    rejected_em = True
                if not rejected_em:
                    raise AssertionError("Negative check failed: em dash was not rejected")

                rejected_overflow = False
                try:
                    audit_overflow_and_geometry(page, "selftest-bad-375")
                except AssertionError:
                    rejected_overflow = True
                if not rejected_overflow:
                    raise AssertionError("Negative check failed: 375px horizontal overflow was not rejected")

                rejected_contrast = False
                try:
                    audit_dom_contrast(page, contrast_script)
                except AssertionError:
                    rejected_contrast = True
                if not rejected_contrast:
                    raise AssertionError("Negative check failed: low contrast #555555 on #0B0E12 was not rejected")

                ctx.close()
                return {
                    "ok": True,
                    "browserVersion": browser_version,
                    "contrastSelftest": st_proc.stdout.strip(),
                    "amberContrast": f"{ratio_pass}:1",
                    "greyContrastRejected": f"{ratio_fail}:1",
                    "checkedGoodDomPairs": audit_contrast,
                    "negativeChecks": {
                        "emDashRejected": rejected_em,
                        "overflowRejected": rejected_overflow,
                        "lowContrastRejected": rejected_contrast,
                    },
                }
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--selftest":
        import json

        script_path = sys.argv[2] if len(sys.argv) >= 3 else default_contrast_script()
        res = run_selftest(script_path)
        print(json.dumps(res, indent=2))
        sys.exit(0)
