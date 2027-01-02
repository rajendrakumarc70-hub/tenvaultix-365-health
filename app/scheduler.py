"""Automatic scans inside the web app, so one server needs no separate cron job.

Turned on with TVX_SCHEDULER=on. Every 15 minutes it scans each connected company whose plan interval has passed
(weekly on the trial and Essentials, daily on Business and Partner, or whatever the console's Pricing page says),
skipping companies whose licence has ended or is suspended, and waiting 6 hours before retrying one that failed.
Several companies are scanned at the same time (TVX_SCAN_WORKERS, default 4); Microsoft limits each company
separately, so they don't slow each other down. A lease in the database makes sure only one process does this,
even when the app runs several workers or servers. Once a day it also deletes reports older than
TVX_KEEP_REPORTS_DAYS (each company's latest report is always kept). Companies that turned server checks on have
their servers read from Microsoft Defender about once a day. PayU subscriptions get their renewal notices and
charges here too (Razorpay charges by itself).

`python -m app.cli scan-due` does the same job from cron, for hosts that prefer that.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from typing import Callable

from .db import Store, utcnow
from .graph import GraphError
from .scanner import can_scan, run_scan, scan_due

log = logging.getLogger(__name__)

LEASE_KEY = "scheduler_lease"
PAYMENTS_LEASE = "payments_lease"
LAST_RUN_KEY = "scheduler_last_run"
PRUNED_KEY = "scheduler_pruned_at"
WATCH_KEY = "alert_watch_at"
WATCH_EVERY = timedelta(minutes=30)  # how often Microsoft's email alerts are read between scans
CHECK_EVERY = 15 * 60          # seconds between checks
LEASE_FOR = timedelta(minutes=30)
INSTANCE = uuid.uuid4().hex[:12]


def tick(store: Store, collect: Callable[[str], dict], owner: str = INSTANCE,
         paused: Callable[[], bool] = lambda: False, workers: int = 1, keep_reports: int = 0,
         alerts: Callable[[str], list[dict]] | None = None,
         servers: Callable[[str], str] | None = None) -> int | None:
    """Scan every company that's due, `workers` at a time. Returns how many scans ran, or None if the emergency stop
    is on or another process holds the lease. `keep_reports` (days, 0 = forever) prunes old reports once a day."""
    if paused() or not store.take_lease(LEASE_KEY, owner, LEASE_FOR):
        return None
    times = store.scan_times()
    plans = {p["id"]: p for p in store.list_plans()}
    due = []
    for tenant in store.list_tenants():
        try:
            if scan_due(store, tenant, times.get(tenant["id"], {}), plans):
                due.append(tenant["id"])
        except Exception:  # one company must never stop the others
            log.exception("Couldn't check whether %s is due", tenant["id"])

    def scan_one(tenant_id: str) -> int:
        if paused():  # the emergency stop was turned on part-way through
            return 0
        try:
            run_scan(store, tenant_id, collect)  # records its own failures
        except Exception:
            log.exception("Scheduled scan for %s crashed", tenant_id)
        return 1

    ran = 0
    if due:
        with ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix="tvx-scan") as pool:
            for done in as_completed([pool.submit(scan_one, tid) for tid in due]):
                ran += done.result()
                store.take_lease(LEASE_KEY, owner, LEASE_FOR)  # long runs keep the lease
    store.set_option(LAST_RUN_KEY, f"{utcnow().isoformat(timespec='seconds')}|{ran}")
    if ran:
        log.info("Scheduler ran %s scan%s", ran, "" if ran == 1 else "s")
    if keep_reports:
        prune(store, keep_reports)
    if alerts:
        watch(store, alerts, paused)
    if servers:
        servers_watch(store, servers, paused)
    return ran


def payments_tick(store: Store, job: Callable[[], int], owner: str = INSTANCE) -> int | None:
    """PayU renewals (the notice, then the charge). Its own lease, so exactly one process charges at a time, and it
    runs even while the emergency stop is on: that stops Microsoft access, not customers' billing."""
    if not store.take_lease(PAYMENTS_LEASE, owner, LEASE_FOR):
        return None
    try:
        return job()
    except Exception:
        log.exception("Payment renewals failed")
        return None


def servers_watch(store: Store, refresh: Callable[[str], str], paused: Callable[[], bool] = lambda: False,
                  every: timedelta = timedelta(hours=20)) -> int:
    """Read the servers of each company that turned server checks on and wasn't read in the last `every`.
    Companies whose trial or licence has ended keep their last results but aren't read again. Returns how many
    were read."""
    read = 0
    for tenant_id in store.servers_due(every):
        if paused():
            break
        tenant = store.get_tenant(tenant_id)
        if not tenant or not can_scan(tenant):
            continue
        try:
            refresh(tenant_id)  # stores its own result, success or not
            read += 1
        except Exception:
            log.exception("Couldn't read servers for %s", tenant_id)
    return read


def watch(store: Store, alerts: Callable[[str], list[dict]], paused: Callable[[], bool] = lambda: False) -> int | None:
    """Every 30 minutes, read each active company's email alerts from Microsoft, so a hacked account shows on its
    dashboard within the hour instead of at the next weekly scan. Returns how many alerts were new, or None if it
    isn't time yet. A company that hasn't approved the alerts permission is skipped quietly."""
    last = store.get_option(WATCH_KEY)
    if last and utcnow() - datetime.fromisoformat(last) < WATCH_EVERY - timedelta(minutes=1):
        return None
    store.set_option(WATCH_KEY, utcnow().isoformat(timespec="seconds"))
    new = 0
    for tenant in store.list_tenants():
        if paused():
            break
        if not can_scan(tenant):
            continue
        try:
            new += store.save_email_alerts(tenant["id"], alerts(tenant["id"]))
        except GraphError:
            continue
        except Exception:
            log.exception("Couldn't read email alerts for %s", tenant["id"])
    if new:
        log.info("Alert watch found %s new email alert%s", new, "" if new == 1 else "s")
    return new


def prune(store: Store, keep_days: int) -> int | None:
    """At most once a day: delete reports older than `keep_days`, keeping each company's latest."""
    last = store.get_option(PRUNED_KEY)
    if last and utcnow() - datetime.fromisoformat(last) < timedelta(days=1):
        return None
    deleted = store.prune_scans(timedelta(days=keep_days))
    store.set_option(PRUNED_KEY, utcnow().isoformat(timespec="seconds"))
    if deleted:
        log.info("Deleted %s report%s older than %s days", deleted, "" if deleted == 1 else "s", keep_days)
    return deleted


def last_run(store: Store) -> dict | None:
    value = store.get_option(LAST_RUN_KEY)
    if not value:
        return None
    at, _, ran = value.partition("|")
    return {"at": at, "scans": int(ran) if ran.isdigit() else 0}


def start(store: Store, collect: Callable[[str], dict], every: int = CHECK_EVERY,
          first_wait: int = 30, paused: Callable[[], bool] = lambda: False, workers: int = 4,
          keep_reports: int = 0, alerts: Callable[[str], list[dict]] | None = None,
          servers: Callable[[str], str] | None = None,
          payments: Callable[[], int] | None = None) -> threading.Thread:
    def loop() -> None:
        time.sleep(first_wait)  # let the app finish starting
        while True:
            if payments:
                payments_tick(store, payments)
            try:
                tick(store, collect, paused=paused, workers=workers, keep_reports=keep_reports, alerts=alerts,
                     servers=servers)
            except Exception:
                log.exception("Scheduler check failed")
            time.sleep(every)

    thread = threading.Thread(target=loop, name="tvx-scheduler", daemon=True)
    thread.start()
    log.info("Automatic scans are on (checking every %s minutes)", every // 60)
    return thread
