"""Command line for the Tenvaultix team.

  python -m app.cli scan-due                 # run every hour (cron, Azure WebJob, GitHub Actions)
  python -m app.cli scan <tenant-id>         # scan one tenant now
  python -m app.cli list                     # connected tenants, plans and last scores
  python -m app.cli set-plan <tenant-id> <plan>   # a plan id from the console's Pricing page
  python -m app.cli backup <file>            # a safe copy of the whole database ("-" writes it to stdout)
  python -m app.cli restore <file> --yes     # replace the whole database with a backup ("-" reads stdin)
  python -m app.cli sign-out-everyone        # end every sign-in session now (for an incident)
  python -m app.cli prune                    # delete reports older than TVX_KEEP_REPORTS_DAYS now
  python -m app.cli add-licences <plan> <count> [--months 12]   # put licences in stock for the console

Backups are always a SQLite file, from SQLite or PostgreSQL alike. To move an existing SQLite database into
PostgreSQL, set TVX_DATABASE_URL and run `restore` with the SQLite file (a backup, or the old health.db itself).
"""
from __future__ import annotations

import argparse
import logging
import sys

from .collector import collect
from .config import load_settings
from datetime import timedelta

from .db import Store
from .dnscheck import SystemResolver
from .graph import GraphClient, app_token_provider
from .scanner import run_scan, scan_due, trial_days_left


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("scan-due", help="scan every tenant whose next scan is due")
    one = sub.add_parser("scan", help="scan one tenant now")
    one.add_argument("tenant_id")
    sub.add_parser("list", help="list connected tenants")
    plan = sub.add_parser("set-plan", help="change a tenant's plan")
    plan.add_argument("tenant_id")
    plan.add_argument("plan")
    backup = sub.add_parser("backup", help="copy the whole database safely while the app runs")
    backup.add_argument("target", help="file to write, or - for standard output")
    restore = sub.add_parser("restore", help="replace the whole database with a backup")
    restore.add_argument("source", help="backup file, or - for standard input")
    restore.add_argument("--yes", action="store_true", help="confirm: everything now in the database is replaced")
    sub.add_parser("sign-out-everyone", help="end every sign-in session")
    sub.add_parser("prune", help="delete reports older than TVX_KEEP_REPORTS_DAYS (each company's latest is kept)")
    stock = sub.add_parser("add-licences", help="put licences in stock, to assign to customers in the console")
    stock.add_argument("plan", help="a package id from the console's Pricing page, e.g. business")
    stock.add_argument("count", type=int)
    stock.add_argument("--months", type=int, default=12, help="how long each runs once assigned (default 12)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = load_settings()
    store = Store(settings.database)

    def collect_tenant(tenant_id: str) -> dict:
        return collect(GraphClient(app_token_provider(settings, tenant_id)), SystemResolver(), tenant_id)

    if args.command == "list":
        for t in store.list_tenants():
            last = store.latest_scan(t["id"])
            left = trial_days_left(t)
            print(f"{t['id']}  {t['name'] or '-':30.30}  {t['plan']:10}"
                  f"{f' ({left}d left)' if left is not None else '':12}"
                  f"  last score: {last['score'] if last else '-'}  owner: {t['connected_by']}")
        return 0

    if args.command == "backup":
        store.backup_to(sys.stdout.buffer if args.target == "-" else args.target)
        if args.target != "-":
            print(f"Database copied to {args.target}")
        return 0

    if args.command == "restore":
        if not args.yes:
            print("This replaces everything in the database. Add --yes to go ahead.", file=sys.stderr)
            return 1
        try:
            counts = store.restore_from(sys.stdin.buffer if args.source == "-" else args.source)
        except ValueError as exc:
            print(f"Nothing was restored: {exc}", file=sys.stderr)
            return 1
        detail = f" into {store.engine}: " + ", ".join(f"{n} {t}" for t, n in counts.items()) if counts else ""
        print(f"Database restored{detail}. Everyone will need to sign in again.", file=sys.stderr)
        return 0

    if args.command == "sign-out-everyone":
        ended = store.end_all_sessions()
        print(f"Ended {ended} sign-in session{'s' if ended != 1 else ''}. Everyone must sign in again.")
        return 0

    if args.command == "add-licences":
        if args.plan == "trial" or not store.get_plan(args.plan):
            print(f"No package {args.plan}. Packages: "
                  f"{', '.join(p['id'] for p in store.list_plans() if p['id'] != 'trial')}", file=sys.stderr)
            return 1
        if not 1 <= args.count <= 100 or not 1 <= args.months <= 36:
            print("Count must be 1 to 100 and --months 1 to 36.", file=sys.stderr)
            return 1
        for code in store.add_licences(args.plan, args.count, args.months, "command line"):
            print(code)
        return 0

    if args.command == "prune":
        if not settings.keep_reports_days:
            print("TVX_KEEP_REPORTS_DAYS is 0, so reports are kept forever.")
            return 0
        deleted = store.prune_scans(timedelta(days=settings.keep_reports_days))
        print(f"Deleted {deleted} report{'s' if deleted != 1 else ''} older than {settings.keep_reports_days} days.")
        return 0

    if args.command == "set-plan":
        if not store.get_plan(args.plan):
            print(f"No plan {args.plan}. Plans: {', '.join(p['id'] for p in store.list_plans())}", file=sys.stderr)
            return 1
        if not store.get_tenant(args.tenant_id):
            print(f"No tenant {args.tenant_id}", file=sys.stderr)
            return 1
        store.save_licence(args.tenant_id, {"plan": args.plan}, "command line", f"Plan set to {args.plan}")
        print(f"{args.tenant_id} is now on {args.plan}")
        return 0

    if not settings.microsoft_configured:
        print("Microsoft app credentials aren't configured (see README).", file=sys.stderr)
        return 1

    if args.command == "scan":
        if not store.get_tenant(args.tenant_id):
            print(f"No tenant {args.tenant_id}", file=sys.stderr)
            return 1
        scan = store.get_scan(run_scan(store, args.tenant_id, collect_tenant))
        print(f"Scan {scan['id']}: {scan['status']} score={scan['score']} {scan['error'] or ''}")
        return 0 if scan["status"] == "done" else 1

    from .safety import stop_state
    if settings.payu_configured:  # PayU renewals: the notice before each charge, then the charge
        from . import billing, payu
        from .scheduler import payments_tick
        client = payu.PayU(settings.payu_key, settings.payu_salt, live=settings.payu_live)
        payments_tick(store, lambda: billing.payu_renew(
            store, lambda area, code, detail=None, tenant_id=None: store.add_problem(area, code, detail, tenant_id),
            client))
    if stop_state(settings, store):
        print("The emergency stop is on, so no scans run. Turn it off in the console (Security).", file=sys.stderr)
        return 0
    failures = 0
    times = store.scan_times()
    for tenant in store.list_tenants():
        if scan_due(store, tenant, times.get(tenant["id"], {})):
            scan = store.get_scan(run_scan(store, tenant["id"], collect_tenant))
            failures += scan["status"] != "done"
    if settings.servers_configured:  # companies that turned server checks on: about once a day
        from . import servers
        from .scheduler import servers_watch
        servers_watch(store, lambda tid: servers.refresh(store, tid, lambda t: servers.client_for(settings, t)),
                      lambda: stop_state(settings, store) is not None)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
