"""Respaldo inmediato y consistente de la base de flytrap.
Uso (dentro del contenedor):  python scripts/backup_now.py /data/backups/ahora.db
"""
import sqlite3
import sys

dest = sys.argv[1] if len(sys.argv) > 1 else "/data/backups/ahora.db"
src = sqlite3.connect("/data/flytrap.db")
dst = sqlite3.connect(dest)
with dst:
    src.backup(dst)
n = dst.execute("select count(*) from sessions").fetchone()[0]
dst.close()
src.close()
print(f"ok: {n} sesiones respaldadas en {dest}")
