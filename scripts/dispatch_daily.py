#!/usr/bin/env python3
"""
Zero-leak In-Memory Encrypted Cloud Dispatcher (Public GitHub Actions -> Telegram).
Decrypts data/vault.enc strictly in RAM, dispatches 10 diverse items over TLS to Telegram,
updates seen_ledger in RAM, and re-seals data/vault.enc with a fresh 96-bit AES-256-GCM nonce.
NEVER prints candidate names, URLs, or personal metadata to stdout/CI logs.
"""

import argparse
from datetime import datetime
import html
import json
import os
import sys
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

from vault_crypto import load_vault_in_memory, save_vault_from_memory

sys.stdout.reconfigure(encoding="utf-8")

TZ_NICOSIA = ZoneInfo("Europe/Nicosia")


def norm_url(u: str) -> str:
    if not u:
        return ""
    return u.split("?")[0].rstrip("/").lower()


def select_batch(verified: list, fallback: list, excluded: set, target: int = 10) -> tuple[list, int]:
    avail_verified = [c for c in verified if norm_url(c.get("url", "")) not in excluded]
    avail_fallback = [c for c in fallback if norm_url(c.get("url", "")) not in excluded]
    avail_fallback.sort(key=lambda c: (1 if c.get("is_quant") else 0, -(c.get("mutuals") or 0)))

    pool = avail_verified + avail_fallback
    picked = []
    picked_urls = set()
    city_counts: dict[str, int] = {}
    quant_count = 0

    for cand in pool:
        if len(picked) >= target:
            break
        u = norm_url(cand["url"])
        if u in picked_urls:
            continue
        is_q = bool(cand.get("is_quant"))
        if is_q and quant_count >= 1:
            continue
        city = (cand.get("city") or "").strip().lower()
        max_for_city = 1 if (cand.get("city_network_count") is not None and cand["city_network_count"] <= 5) else 2
        if city and city_counts.get(city, 0) >= max_for_city:
            continue

        picked.append(cand)
        picked_urls.add(u)
        if is_q:
            quant_count += 1
        if city:
            city_counts[city] = city_counts.get(city, 0) + 1

    if len(picked) < target:
        for cand in pool:
            if len(picked) >= target:
                break
            u = norm_url(cand["url"])
            if u in picked_urls:
                continue
            if cand.get("is_quant") and quant_count >= 1:
                continue
            picked.append(cand)
            picked_urls.add(u)
            if cand.get("is_quant"):
                quant_count += 1

    verified_used = sum(1 for c in picked if c.get("source") != "roman_dump")
    remaining_verified = len(avail_verified) - verified_used
    return picked, max(0, remaining_verified)


def format_telegram_messages(batch: list, now_local: datetime, mode: str, remaining_verified: int) -> list[str]:
    date_label = now_local.strftime("%d %b %Y")
    header_tag = "🧪 Laptop-Off Cloud Test (AES-256-GCM)" if mode == "test" else "🕛 Daily LinkedIn 10"
    header = (
        f"<b>{header_tag} — {html.escape(date_label)}</b>\n"
        f"<i>Live-verified 2nd-degree picks (max 1 quant, sparse EU hubs + builders)</i>\n"
    )

    items_html = []
    for i, c in enumerate(batch, 1):
        url = html.escape(c["url"], quote=True)
        name = html.escape(c["name"])
        headline_raw = c.get("headline") or ""
        if len(headline_raw) > 90:
            headline_raw = headline_raw[:87].rstrip() + "..."
        headline = html.escape(headline_raw)

        loc_parts = [p for p in [c.get("city"), c.get("country")] if p]
        loc = html.escape(", ".join(loc_parts)) if loc_parts else ""
        city_cnt = c.get("city_network_count")
        loc_badge = f"📍 {loc}" if loc else ""
        if loc_badge and city_cnt is not None and city_cnt <= 5:
            loc_badge += f" <i>({city_cnt} in net)</i>"

        mut = c.get("mutuals")
        mut_badge = f"🤝 {mut} mut" if mut else "🤝 2nd"
        meta = " · ".join(b for b in [loc_badge, mut_badge] if b)
        why = html.escape(c.get("why") or "")

        entry = (
            f"<b>{i}. <a href=\"{url}\">{name}</a></b>\n"
            f"{headline}\n"
            f"{meta}\n"
            f"→ {why}"
        )
        items_html.append(entry)

    run_num = os.environ.get("GITHUB_RUN_NUMBER", "").strip()
    runner_tag = f" · GH Cloud Run #{run_num}" if run_num else ""
    footer = f"\n<i>Verified pool left: {remaining_verified} (+429 fallback){html.escape(runner_tag)}</i>"
    if remaining_verified < 15:
        footer += "\n<i>⚡ Open laptop anytime so local Antigravity harvester refills the encrypted buffer.</i>"

    messages = []
    current = header
    for entry in items_html:
        candidate = current + "\n\n" + entry
        if len(candidate) > 4100:
            messages.append(current)
            current = entry
        else:
            current = candidate

    if len(current) + len(footer) > 4250:
        messages.append(current)
        messages.append(footer.strip())
    else:
        messages.append(current + "\n" + footer)

    return messages


def send_telegram(token: str, chat_id: str, text: str) -> None:
    payload = json.dumps({
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            if not body.get("ok"):
                raise RuntimeError("Telegram API returned ok=false")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Telegram HTTP error {e.code}") from e


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["daily", "test", "manual"], default="daily")
    parser.add_argument("--check-only", action="store_true", help="Verify decryption & batch build without logging PII or sending")
    args = parser.parse_args()

    now_local = datetime.now(TZ_NICOSIA)
    today_str = now_local.strftime("%Y-%m-%d")

    vault, key = load_vault_in_memory()
    ledger = vault["seen_ledger"]
    verified = vault["verified_pool"]
    fallback = vault["roman_fallback_pool"]

    if not args.check_only:
        if args.mode == "test" and ledger.get("laptop_off_test_completed"):
            print("Test run already marked complete in vault; exiting cleanly.")
            return 0
        if args.mode == "daily":
            if now_local.hour != 12:
                print(f"Skipping non-noon UTC twin tick (local hour={now_local.hour}).")
                return 0
            if ledger.get("last_daily_sent_date") == today_str:
                print(f"Daily batch for {today_str} already sent; exiting cleanly.")
                return 0

    excluded = (
        set(norm_url(u) for u in ledger.get("already_recommended", []))
        | set(norm_url(u) for u in ledger.get("live_pending_sent_urls", []))
        | set(norm_url(u) for u in ledger.get("excluded_historical_urls", []))
    )

    batch, remaining_verified = select_batch(verified, fallback, excluded, target=10)
    if not batch:
        print("Pool exhausted.", file=sys.stderr)
        return 1

    messages = format_telegram_messages(batch, now_local, args.mode, remaining_verified)

    if args.check_only:
        print(f"Check-only OK: decrypted vault in RAM, built {len(messages)} msg(s) ({sum(len(m) for m in messages)} chars), batch_size={len(batch)}, remaining_verified={remaining_verified}.")
        return 0

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        print("Missing TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID.", file=sys.stderr)
        return 1

    for m in messages:
        send_telegram(token, chat_id, m)

    rec_set = list(ledger.get("already_recommended", []))
    for c in batch:
        u = norm_url(c["url"])
        if u not in rec_set:
            rec_set.append(u)
    ledger["already_recommended"] = rec_set
    ledger["last_updated"] = now_local.isoformat()
    if args.mode == "test":
        ledger["laptop_off_test_completed"] = True
        ledger["last_daily_sent_date"] = today_str
    else:
        ledger["last_daily_sent_date"] = today_str

    save_vault_from_memory(vault, key)
    print(f"Dispatched {len(batch)} items and re-sealed vault.enc with fresh nonce (remaining_verified={remaining_verified}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
