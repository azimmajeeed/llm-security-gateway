import sqlite3

conn = sqlite3.connect("audit.db")

rows = conn.execute(
    """
    SELECT timestamp, direction, action, attack_type, ROUND(risk_score, 2), scan_latency_ms, snippet_preview
    FROM audit
    ORDER BY id DESC
    LIMIT 10
    """
).fetchall()

for row in rows:
    print(row)

summary = conn.execute(
    """
    SELECT action, COUNT(*), ROUND(AVG(scan_latency_ms), 1)
    FROM audit
    GROUP BY action
    """
).fetchall()

print("Summary (action, count, avg_scan_ms):", summary)
conn.close()