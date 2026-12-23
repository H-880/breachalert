"""Run the nightly scan now, for a demo: python nightly.py (stop the app first)."""
import app

app.scanner.enqueue_all()
while not app.scanner.jobs.empty():
    app.scanner.run_one()
