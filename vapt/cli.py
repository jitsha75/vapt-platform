"""Command line: ``vapt create-admin``, ``vapt worker``, ``vapt check-host``."""

from __future__ import annotations

import argparse
import getpass
import logging
import sys

from sqlalchemy import select


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vapt")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init-db", help="create database tables")

    a = sub.add_parser("create-admin", help="create or reset an admin account")
    a.add_argument("--email", required=True)
    a.add_argument("--name", default="")
    a.add_argument("--password", help="omit to be prompted")

    w = sub.add_parser("worker", help="run a scan worker")
    w.add_argument("--queue", choices=["code", "runtime"], required=True)

    c = sub.add_parser("check-host", help="show whether a host is on the permanent block list")
    c.add_argument("host")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.cmd == "init-db":
        from vapt.db import init_db

        init_db()
        print("database ready")
        return 0

    if args.cmd == "create-admin":
        from vapt.auth import hash_password, password_problem
        from vapt.db import init_db, session_scope
        from vapt.models import Role, User, audit

        password = args.password or getpass.getpass("Password: ")
        problem = password_problem(password)
        if problem:
            print(problem, file=sys.stderr)
            return 1
        init_db()
        with session_scope() as s:
            email = args.email.strip().lower()
            user = s.scalars(select(User).where(User.email == email)).first()
            if user:
                user.password_hash = hash_password(password)
                user.role = Role.admin.value
                user.active = True
            else:
                user = User(email=email, name=args.name, role=Role.admin.value, password_hash=hash_password(password))
                s.add(user)
            s.flush()
            audit(s, None, "admin.created_by_cli", email=email)
        print(f"admin {email} ready")
        return 0

    if args.cmd == "worker":
        from vapt.worker import run_forever

        run_forever(args.queue)
        return 0

    if args.cmd == "check-host":
        from vapt.scope import blocked_reason

        reason = blocked_reason(args.host)
        print(reason or f"{args.host} is not on the block list (an authorisation is still required)")
        return 2 if reason else 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
