# AuditTrace AI MVP

Minimal working MVP for:

Upload CSV -> parse data -> evaluate MFA control -> create finding -> show dashboard

## Features
- FastAPI backend
- SQLite by default (easy local run); easy to switch to PostgreSQL with `DATABASE_URL`
- CSV upload for MFA evidence
- Control evaluation for admin MFA coverage
- Automatic finding creation on control failure
- Simple dashboard UI

## Expected CSV format

```csv
User,MFA Enabled,Is Admin
admin1@company.com,Yes,Yes
admin2@company.com,No,Yes
user1@company.com,Yes,No
```

Accepted truthy values: `Yes`, `True`, `1`, `Y`

## Run

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open:
- Dashboard: http://127.0.0.1:8000/
- API docs: http://127.0.0.1:8000/docs

## PostgreSQL
Set environment variable before running:

```bash
export DATABASE_URL=postgresql+psycopg://user:password@localhost:5432/audittrace
```

Then install a PostgreSQL driver such as:

```bash
pip install psycopg[binary]
```
