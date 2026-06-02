"""
Run this ONCE to migrate your existing database.
From your project folder: python migrate_db.py
"""
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "audittrace.db")

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

# Add framework_id column to controls if missing
try:
    cur.execute("ALTER TABLE controls ADD COLUMN framework_id TEXT REFERENCES frameworks(id)")
    print("Added framework_id to controls")
except sqlite3.OperationalError:
    print("framework_id already exists")

# Add category column to controls if missing
try:
    cur.execute("ALTER TABLE controls ADD COLUMN category TEXT")
    print("Added category to controls")
except sqlite3.OperationalError:
    print("category already exists")

# Create frameworks table if missing
cur.execute("""
CREATE TABLE IF NOT EXISTS frameworks (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    version TEXT,
    description TEXT
)
""")
print("frameworks table ready")

conn.commit()
conn.close()
print("Migration complete. Now restart your server.")
