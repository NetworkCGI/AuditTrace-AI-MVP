from pathlib import Path

from fastapi import FastAPI, Depends, UploadFile, File, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from .database import Base, engine, get_db
from . import models, schemas
from .services import save_upload, parse_mfa_csv, seed_defaults, evaluate_mfa_control, seed_frameworks_and_controls
from .auth import verify_password, create_access_token


app = FastAPI(title="AuditTrace AI MVP")

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

Base.metadata.create_all(bind=engine)


@app.on_event("startup")
def startup_seed():
    db = next(get_db())
    try:
        seed_defaults(db)
        seed_frameworks_and_controls(db)
    finally:
        db.close()


@app.get("/logo-test")
def logo_test():
    logo_path = STATIC_DIR / "logo.png"
    return {
        "base_dir": str(BASE_DIR),
        "static_dir": str(STATIC_DIR),
        "logo_exists": logo_path.exists(),
        "logo_path": str(logo_path),
    }


@app.get("/", response_class=HTMLResponse)
def dashboard_page(request: Request, db: Session = Depends(get_db)):
    org = db.query(models.Organization).first()
    latest_result = db.query(models.ControlResult).order_by(
        models.ControlResult.evaluated_at.desc()
    ).first()
    findings = db.query(models.Finding).order_by(
        models.Finding.created_at.desc()
    ).all()

    passed_controls = db.query(models.ControlResult).filter(
        models.ControlResult.status == "pass"
    ).count()
    failed_controls = db.query(models.ControlResult).filter(
        models.ControlResult.status == "fail"
    ).count()
    total_results = passed_controls + failed_controls
    compliance_score = round((passed_controls / total_results) * 100, 2) if total_results else 0.0

    summary = {
        "organization": org.name if org else "Demo Organization",
        "compliance_score": compliance_score,
        "passed_controls": passed_controls,
        "failed_controls": failed_controls,
        "open_findings": db.query(models.Finding).filter(
            models.Finding.status == "open"
        ).count(),
        "latest_result_summary": latest_result.result_summary if latest_result else "No evaluation yet.",
    }

    return templates.TemplateResponse(
        "dashboard.html",
        {"request": request, "summary": summary, "findings": findings},
    )


@app.post("/auth/login", response_model=schemas.LoginResponse)
def login(payload: schemas.LoginRequest, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token(user.id)
    return schemas.LoginResponse(access_token=token)


@app.post("/evidence/upload", response_model=schemas.UploadResponse)
async def upload_and_evaluate(file: UploadFile = File(...), db: Session = Depends(get_db)):
    org = db.query(models.Organization).first()
    if not org:
        raise HTTPException(status_code=500, detail="Organization not initialized")

    file_bytes = await file.read()
    path, digest = save_upload(file_bytes, file.filename)

    evidence_file = models.EvidenceFile(
        organization_id=org.id,
        file_name=file.filename,
        file_path=path,
        file_hash_sha256=digest,
    )
    db.add(evidence_file)
    db.flush()

    evidence_item = models.EvidenceItem(
        organization_id=org.id,
        evidence_file_id=evidence_file.id,
        evidence_type="mfa_status_csv",
    )
    db.add(evidence_item)
    db.flush()

    try:
        parsed_rows = parse_mfa_csv(path)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    for row in parsed_rows:
        db.add(
            models.EvidenceNormalizedRecord(
                evidence_item_id=evidence_item.id,
                subject_identifier=row["subject_identifier"],
                mfa_enabled=row["mfa_enabled"],
                is_admin=row["is_admin"],
            )
        )

    db.commit()

    result, findings_created = evaluate_mfa_control(db, org.id, evidence_item.id)
    return schemas.UploadResponse(
        evidence_item_id=evidence_item.id,
        parsed_rows=len(parsed_rows),
        evaluation_status=result.status,
        findings_created=findings_created,
    )


@app.get("/control-results", response_model=list[schemas.ControlResultOut])
def get_control_results(db: Session = Depends(get_db)):
    results = db.query(models.ControlResult).order_by(
        models.ControlResult.evaluated_at.desc()
    ).all()
    return [
        schemas.ControlResultOut(
            id=r.id,
            status=r.status,
            score=float(r.score),
            result_summary=r.result_summary,
        )
        for r in results
    ]


@app.get("/findings", response_model=list[schemas.FindingOut])
def get_findings(db: Session = Depends(get_db)):
    findings = db.query(models.Finding).order_by(
        models.Finding.created_at.desc()
    ).all()
    return [
        schemas.FindingOut(
            id=f.id,
            title=f.title,
            description=f.description,
            severity=f.severity,
            status=f.status,
        )
        for f in findings
    ]


@app.get("/dashboard/summary", response_model=schemas.DashboardSummary)
def get_dashboard_summary(db: Session = Depends(get_db)):
    latest_result = db.query(models.ControlResult).order_by(
        models.ControlResult.evaluated_at.desc()
    ).first()
    passed_controls = db.query(models.ControlResult).filter(
        models.ControlResult.status == "pass"
    ).count()
    failed_controls = db.query(models.ControlResult).filter(
        models.ControlResult.status == "fail"
    ).count()
    total_results = passed_controls + failed_controls
    compliance_score = round((passed_controls / total_results) * 100, 2) if total_results else 0.0
    open_findings = db.query(models.Finding).filter(
        models.Finding.status == "open"
    ).count()

    return schemas.DashboardSummary(
        compliance_score=compliance_score,
        passed_controls=passed_controls,
        failed_controls=failed_controls,
        open_findings=open_findings,
        latest_result_summary=latest_result.result_summary if latest_result else None,
    )


@app.get("/frameworks", response_class=HTMLResponse)
def frameworks_page(request: Request, db: Session = Depends(get_db)):
    frameworks = db.query(models.Framework).all()
    return templates.TemplateResponse(
        "frameworks.html",
        {"request": request, "frameworks": frameworks},
    )


@app.get("/controls", response_class=HTMLResponse)
def controls_page(request: Request, db: Session = Depends(get_db)):
    controls = db.query(models.Control).all()
    return templates.TemplateResponse(
        "controls.html",
        {"request": request, "controls": controls},
    )


@app.get("/history", response_class=HTMLResponse)
def history_page(request: Request, db: Session = Depends(get_db)):
    evidence_items = db.query(models.EvidenceItem).order_by(
        models.EvidenceItem.id.desc()
    ).all()
    return templates.TemplateResponse(
        "history.html",
        {"request": request, "evidence_items": evidence_items},
    )


@app.get("/reports", response_class=HTMLResponse)
def reports_page(request: Request):
    return templates.TemplateResponse(
        "reports.html",
        {"request": request},
    )
