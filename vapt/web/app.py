"""Web UI and HTTP endpoints (server-rendered, no JavaScript framework)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
import secrets
import shutil
from datetime import date, timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from vapt import auth, engine, reports, scope
from vapt.blocklist import blocked_rule, load as load_blocklist
from vapt.config import get_settings
from vapt.db import get_session, init_db
from vapt.models import (
    AuditLog,
    Authorisation,
    Finding,
    FindingStatus,
    Job,
    Project,
    Role,
    Scan,
    Target,
    TargetKind,
    User,
    audit,
)
from vapt.scanners import PROFILES, profiles_for

HERE = Path(__file__).parent
settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if settings.secret_key == "change-me" and settings.secure_cookies:
        raise RuntimeError("Set VAPT_SECRET_KEY before running with secure cookies")
    for d in (settings.uploads_dir, settings.work_dir, settings.raw_dir, settings.reports_dir, settings.letters_dir):
        d.mkdir(parents=True, exist_ok=True)
    init_db()
    load_blocklist()
    yield


app = FastAPI(title="VAPT Platform", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=settings.secret_key, session_cookie="vapt_session",
                   max_age=8 * 3600, same_site="strict", https_only=settings.secure_cookies)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals["PROFILES"] = PROFILES


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if settings.secure_cookies:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.exception_handler(auth.NotLoggedIn)
async def _login_redirect(request: Request, exc):  # noqa: ARG001
    return RedirectResponse("/login", status_code=303)


def render(request: Request, name: str, user: User | None = None, **ctx) -> HTMLResponse:
    flash = request.session.pop("flash", None)
    return templates.TemplateResponse(request, name, {"user": user, "csrf": auth.csrf_token(request),
                                                      "flash": flash, **ctx})


def flash(request: Request, message: str, kind: str = "ok") -> None:
    request.session["flash"] = {"message": message, "kind": kind}


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def get_project(session: Session, pid: int) -> Project:
    p = session.get(Project, pid)
    if not p:
        raise HTTPException(404, "Project not found")
    return p


# ---------------------------------------------------------------- auth ----

@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return render(request, "login.html")


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...), csrf: str = Form(""),
          session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    key = f"{request.client.host if request.client else '-'}|{email.lower()}"
    if auth.throttled(key):
        flash(request, "Too many attempts. Wait 15 minutes and try again.", "error")
        return back("/login")
    user = session.scalars(select(User).where(User.email == email.lower().strip())).first()
    if not user or not user.active or not auth.verify_password(password, user.password_hash):
        auth.record_failure(key)
        audit(session, None, "login.failed", email=email.lower()[:200])
        flash(request, "Email or password is wrong.", "error")
        return back("/login")
    auth.clear_failures(key)
    request.session.clear()
    request.session["uid"] = user.id
    audit(session, user.id, "login")
    return back("/")


@app.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    auth.check_csrf(request, csrf)
    request.session.clear()
    return back("/login")


@app.get("/account", response_class=HTMLResponse)
def account(request: Request, session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    return render(request, "account.html", user)


@app.post("/account/password")
def change_password(request: Request, current: str = Form(...), new: str = Form(...), csrf: str = Form(""),
                    session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    if not auth.verify_password(current, user.password_hash):
        flash(request, "Current password is wrong.", "error")
        return back("/account")
    problem = auth.password_problem(new)
    if problem:
        flash(request, problem, "error")
        return back("/account")
    user.password_hash = auth.hash_password(new)
    audit(session, user.id, "password.changed")
    flash(request, "Password changed.")
    return back("/account")


# ----------------------------------------------------------- dashboard ----

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    open_q = select(Finding.priority, func.count()).where(Finding.status == FindingStatus.open.value)
    prio = dict(session.execute(open_q.group_by(Finding.priority)).all())
    projects = session.scalars(select(Project).order_by(Project.created_at.desc())).all()
    proj_counts = dict(session.execute(
        select(Target.project_id, func.count()).join(Finding).where(
            Finding.status == FindingStatus.open.value, Finding.priority.in_(["P1", "P2"]))
        .group_by(Target.project_id)).all())
    scans = session.scalars(select(Scan).order_by(Scan.id.desc()).limit(10)).all()
    return render(request, "dashboard.html", user, prio={p: prio.get(p, 0) for p in reports.PRIO},
                  projects=projects, proj_counts=proj_counts, scans=scans)


# ------------------------------------------------------------ projects ----

@app.post("/projects")
def create_project(request: Request, name: str = Form(...), client_name: str = Form(""), csrf: str = Form(""),
                   session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.analyst)
    p = Project(name=name.strip()[:255], client_name=client_name.strip()[:255])
    session.add(p)
    session.flush()
    audit(session, user.id, "project.created", project_id=p.id, name=p.name)
    return back(f"/projects/{p.id}")


@app.get("/projects/{pid}", response_class=HTMLResponse)
def project_page(pid: int, request: Request, session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    p = get_project(session, pid)
    counts = dict(session.execute(
        select(Finding.target_id, func.count()).join(Target).where(
            Target.project_id == pid, Finding.status == FindingStatus.open.value).group_by(Finding.target_id)).all())
    scans = session.scalars(select(Scan).join(Target).where(Target.project_id == pid)
                            .order_by(Scan.id.desc()).limit(25)).all()
    return render(request, "project.html", user, project=p, counts=counts, scans=scans,
                  profiles_for=profiles_for, today=date.today(), allow_local=settings.allow_local_targets)


@app.post("/projects/{pid}/targets")
async def add_target(pid: int, request: Request, kind: str = Form(...), name: str = Form(...),
                     ref: str = Form(""), criticality: str = Form("medium"), internet_facing: str = Form(""),
                     csrf: str = Form(""), upload: UploadFile | None = File(None),
                     session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.analyst)
    p = get_project(session, pid)
    if kind not in {k.value for k in TargetKind}:
        raise HTTPException(400, "Unknown target type")
    ref = ref.strip()
    if kind == "code":
        if not upload or not upload.filename:
            flash(request, "Choose a ZIP file to upload.", "error")
            return back(f"/projects/{pid}")
        ref = secrets.token_hex(12)
        dest = settings.uploads_dir / f"{ref}.zip"
        limit = settings.max_upload_mb * 1024 * 1024
        size = 0
        with open(dest, "wb") as out:
            while chunk := await upload.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    out.close()
                    dest.unlink(missing_ok=True)
                    flash(request, f"Upload is larger than {settings.max_upload_mb} MB.", "error")
                    return back(f"/projects/{pid}")
                out.write(chunk)
        import zipfile

        if not zipfile.is_zipfile(dest):
            dest.unlink(missing_ok=True)
            flash(request, "That file is not a ZIP archive.", "error")
            return back(f"/projects/{pid}")
    elif kind == "url":
        try:
            host = scope.host_of(ref)
        except scope.ScopeError as exc:
            flash(request, str(exc), "error")
            return back(f"/projects/{pid}")
        reason = scope.blocked_reason(host)
        if reason:
            audit(session, user.id, "target.refused", project_id=pid, url=ref[:500], reason=reason)
            flash(request, f"Refused: {reason}. This platform never tests government, critical "
                           "infrastructure or public sector systems.", "error")
            return back(f"/projects/{pid}")
    elif kind in ("container", "image"):
        if not ref:
            flash(request, "Enter the container name or image reference.", "error")
            return back(f"/projects/{pid}")
        if kind == "container" and not settings.allow_local_targets:
            flash(request, "Local container scanning is disabled on this installation.", "error")
            return back(f"/projects/{pid}")
    t = Target(project_id=p.id, kind=kind, name=name.strip()[:255], ref=ref[:1000],
               criticality=criticality if criticality in ("low", "medium", "high") else "medium",
               internet_facing=bool(internet_facing))
    session.add(t)
    session.flush()
    audit(session, user.id, "target.created", project_id=pid, target_id=t.id, kind=kind)
    flash(request, f"Added {t.name}.")
    return back(f"/projects/{pid}")


@app.post("/projects/{pid}/authorisations")
async def add_authorisation(pid: int, request: Request, host_pattern: str = Form(...), method: str = Form(...),
                            reference: str = Form(""), valid_days: int = Form(90), attest: str = Form(""),
                            csrf: str = Form(""), letter: UploadFile | None = File(None),
                            session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.analyst)
    get_project(session, pid)
    pattern = host_pattern.strip().lower()
    bare = pattern[2:] if pattern.startswith("*.") else pattern
    if not bare or "/" in bare or ":" in bare:
        flash(request, "Enter a host name such as app.example.com or *.example.com.", "error")
        return back(f"/projects/{pid}")
    rule = blocked_rule(bare)
    if rule:
        flash(request, f"Refused: {bare} is on the permanent block list ({rule}).", "error")
        return back(f"/projects/{pid}")
    if method not in ("letter", "http-file", "dns-txt"):
        raise HTTPException(400, "Unknown method")
    if pattern.startswith("*.") and method == "http-file":
        flash(request, "Wildcards need a DNS record or a signed letter.", "error")
        return back(f"/projects/{pid}")
    valid_days = max(1, min(valid_days, 365))
    a = Authorisation(project_id=pid, host_pattern=pattern, method=method, reference=reference[:2000],
                      valid_from=date.today(), valid_until=date.today() + timedelta(days=valid_days),
                      token=scope.new_token(), created_by=user.id)
    if method == "letter":
        if not letter or not letter.filename or not attest:
            flash(request, "Upload the signed letter and confirm the declaration.", "error")
            return back(f"/projects/{pid}")
        suffix = Path(letter.filename).suffix.lower()
        if suffix not in (".pdf", ".png", ".jpg", ".jpeg"):
            flash(request, "The letter must be a PDF or an image.", "error")
            return back(f"/projects/{pid}")
        dest = settings.letters_dir / f"{secrets.token_hex(12)}{suffix}"
        with open(dest, "wb") as out:
            shutil.copyfileobj(letter.file, out, length=1024 * 1024)
        a.letter_path = str(dest)
        a.verified = True  # verified by the analyst's attestation; recorded in the audit log
    session.add(a)
    session.flush()
    audit(session, user.id, "authorisation.created", project_id=pid, authorisation_id=a.id, host=pattern,
          method=method, attested=bool(attest))
    flash(request, "Authorisation saved." if a.verified else
          "Authorisation created. Publish the token, then press Verify.")
    return back(f"/projects/{pid}")


@app.post("/authorisations/{aid}/verify")
def verify_authorisation(aid: int, request: Request, csrf: str = Form(""), session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.analyst)
    a = session.get(Authorisation, aid)
    if not a:
        raise HTTPException(404)
    host = a.host_pattern[2:] if a.host_pattern.startswith("*.") else a.host_pattern
    ok = scope.verify_http_file(host, a.token) if a.method == "http-file" else scope.verify_dns_txt(host, a.token)
    a.verified = ok
    audit(session, user.id, "authorisation.verify", authorisation_id=aid, ok=ok)
    flash(request, "Ownership verified." if ok else "Token not found yet. Check the record or file and retry.",
          "ok" if ok else "error")
    return back(f"/projects/{a.project_id}")


@app.post("/authorisations/{aid}/revoke")
def revoke_authorisation(aid: int, request: Request, csrf: str = Form(""), session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.analyst)
    a = session.get(Authorisation, aid)
    if not a:
        raise HTTPException(404)
    a.verified = False
    a.valid_until = date.today() - timedelta(days=1)
    audit(session, user.id, "authorisation.revoked", authorisation_id=aid)
    return back(f"/projects/{a.project_id}")


@app.get("/authorisations/{aid}/letter")
def download_letter(aid: int, request: Request, session: Session = Depends(get_session)):
    auth.current_user(request, session)
    a = session.get(Authorisation, aid)
    if not a or not a.letter_path:
        raise HTTPException(404)
    path = Path(a.letter_path)
    media = "application/pdf" if path.suffix == ".pdf" else f"image/{path.suffix.lstrip('.').replace('jpg', 'jpeg')}"
    return Response(path.read_bytes(), media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="authorisation-{aid}{path.suffix}"'})


# --------------------------------------------------------------- scans ----

@app.post("/targets/{tid}/scans")
def start_scan(tid: int, request: Request, profile: str = Form(...), port: str = Form(""), path: str = Form("/"),
               csrf: str = Form(""), session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.analyst)
    t = session.get(Target, tid)
    if not t:
        raise HTTPException(404)
    options = {}
    if port.strip():
        if not port.strip().isdigit() or not 0 < int(port) < 65536:
            flash(request, "Port must be a number between 1 and 65535.", "error")
            return back(f"/projects/{t.project_id}")
        options["port"] = int(port)
    if path.strip() and path.strip() != "/":
        options["path"] = "/" + path.strip().lstrip("/")
    try:
        scan = engine.create_scan(session, t, profile, user_id=user.id, options=options)
    except engine.ScanRefused as exc:
        session.commit()  # keep the audit record of the refusal
        flash(request, f"Scan refused: {exc}", "error")
        return back(f"/projects/{t.project_id}")
    return back(f"/scans/{scan.id}")


@app.get("/scans/{sid}", response_class=HTMLResponse)
def scan_page(sid: int, request: Request, session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    scan = session.get(Scan, sid)
    if not scan:
        raise HTTPException(404)
    findings = session.scalars(select(Finding).where(Finding.target_id == scan.target_id,
                                                     Finding.last_seen_scan == sid)
                               .order_by(Finding.priority, Finding.id)).all()
    return render(request, "scan.html", user, scan=scan, target=scan.target, findings=findings,
                  running=scan.status in ("queued", "running"))


@app.get("/scans/{sid}/status")
def scan_status(sid: int, request: Request, session: Session = Depends(get_session)):
    auth.current_user(request, session)
    scan = session.get(Scan, sid)
    if not scan:
        raise HTTPException(404)
    return JSONResponse({"status": scan.status,
                         "jobs": [{"tool": j.tool, "status": j.status} for j in scan.jobs]})


@app.post("/scans/{sid}/cancel")
def cancel(sid: int, request: Request, csrf: str = Form(""), session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.analyst)
    scan = session.get(Scan, sid)
    if not scan:
        raise HTTPException(404)
    engine.cancel_scan(session, scan, user.id)
    flash(request, "Scan stopped. Tools already running finish their current step.")
    return back(f"/scans/{sid}")


@app.get("/jobs/{jid}/raw")
def raw_output(jid: int, request: Request, session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    auth.require_role(user, Role.analyst)
    job = session.get(Job, jid)
    if not job or not job.raw_path:
        raise HTTPException(404)
    path = Path(job.raw_path).resolve()
    if settings.data_dir.resolve() not in path.parents or not path.is_file():
        raise HTTPException(404)
    return PlainTextResponse(path.read_text(errors="replace")[:5_000_000])


# ------------------------------------------------------------ findings ----

@app.get("/findings", response_class=HTMLResponse)
def findings_page(request: Request, project: int | None = None, priority: str = "", status: str = "open",
                  category: str = "", q: str = "", session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    stmt = select(Finding).join(Target)
    if project:
        stmt = stmt.where(Target.project_id == project)
    if priority:
        stmt = stmt.where(Finding.priority == priority)
    if status:
        stmt = stmt.where(Finding.status == status)
    if category:
        stmt = stmt.where(Finding.category == category)
    if q:
        like = f"%{q[:100]}%"
        stmt = stmt.where(Finding.title.ilike(like) | Finding.location.ilike(like) | Finding.cve.ilike(like))
    rows = session.scalars(stmt.order_by(Finding.priority, Finding.id.desc()).limit(500)).all()
    projects = session.scalars(select(Project).order_by(Project.name)).all()
    return render(request, "findings.html", user, findings=rows, projects=projects,
                  filters={"project": project, "priority": priority, "status": status, "category": category, "q": q})


@app.get("/findings/{fid}", response_class=HTMLResponse)
def finding_page(fid: int, request: Request, session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    f = session.get(Finding, fid)
    if not f:
        raise HTTPException(404)
    target = session.get(Target, f.target_id)
    return render(request, "finding.html", user, f=f, target=target)


@app.post("/findings/{fid}/status")
def set_finding_status(fid: int, request: Request, status: str = Form(...), note: str = Form(""),
                       csrf: str = Form(""), session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.analyst)
    f = session.get(Finding, fid)
    if not f or status not in {s.value for s in FindingStatus}:
        raise HTTPException(400)
    if status in ("accepted", "false_positive") and not note.strip():
        flash(request, "Add a reason when accepting a risk or marking a false positive.", "error")
        return back(f"/findings/{fid}")
    audit(session, user.id, "finding.status", finding_id=fid, old=f.status, new=status, note=note[:1000])
    f.status = status
    f.note = note[:4000]
    return back(f"/findings/{fid}")


# ------------------------------------------------------------- reports ----

@app.get("/projects/{pid}/report")
def report(pid: int, request: Request, format: str = "html", session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    p = get_project(session, pid)
    ctx = reports.report_context(session, p, prepared_by=user.name or user.email)
    audit(session, user.id, "report.generated", project_id=pid, format=format)
    stem = f"vapt-report-{p.id}-{date.today().isoformat()}"
    if format == "pdf":
        return Response(reports.render_pdf(ctx), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{stem}.pdf"'})
    if format == "sarif":
        body = json.dumps(reports.to_sarif(ctx["findings"]), indent=1)
        return Response(body, media_type="application/sarif+json",
                        headers={"Content-Disposition": f'attachment; filename="{stem}.sarif"'})
    if format == "csv":
        return Response(reports.to_csv(ctx["findings"], ctx["targets"]), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{stem}.csv"'})
    return HTMLResponse(reports.render_html(ctx))


# --------------------------------------------------------------- admin ----

@app.get("/admin/users", response_class=HTMLResponse)
def users_page(request: Request, session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    auth.require_role(user, Role.admin)
    users = session.scalars(select(User).order_by(User.id)).all()
    return render(request, "users.html", user, users=users, new_password=request.session.pop("new_password", None))


@app.post("/admin/users")
def invite_user(request: Request, email: str = Form(...), name: str = Form(""), role: str = Form("analyst"),
                csrf: str = Form(""), session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.admin)
    email = email.strip().lower()
    if role not in {r.value for r in Role} or "@" not in email:
        raise HTTPException(400)
    if session.scalars(select(User).where(User.email == email)).first():
        flash(request, "That email already has an account.", "error")
        return back("/admin/users")
    password = auth.generate_password()
    session.add(User(email=email, name=name.strip()[:255], role=role, password_hash=auth.hash_password(password)))
    audit(session, user.id, "user.invited", email=email, role=role)
    request.session["new_password"] = {"email": email, "password": password}
    return back("/admin/users")


@app.post("/admin/users/{uid}/toggle")
def toggle_user(uid: int, request: Request, csrf: str = Form(""), session: Session = Depends(get_session)):
    auth.check_csrf(request, csrf)
    user = auth.current_user(request, session)
    auth.require_role(user, Role.admin)
    target = session.get(User, uid)
    if not target or target.id == user.id:
        raise HTTPException(400, "You cannot disable your own account.")
    target.active = not target.active
    audit(session, user.id, "user.toggled", user_id=uid, active=target.active)
    return back("/admin/users")


@app.get("/admin/audit", response_class=HTMLResponse)
def audit_page(request: Request, session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    auth.require_role(user, Role.admin)
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(500)).all()
    names = {u.id: u.email for u in session.scalars(select(User))}
    return render(request, "audit.html", user, rows=rows, names=names)


@app.get("/blocklist", response_class=HTMLResponse)
def blocklist_page(request: Request, session: Session = Depends(get_session)):
    user = auth.current_user(request, session)
    bl = load_blocklist()
    return render(request, "blocklist.html", user, domains=sorted(bl.domains), suffixes=bl.suffixes,
                  patterns=[p.pattern for p in bl.patterns])
