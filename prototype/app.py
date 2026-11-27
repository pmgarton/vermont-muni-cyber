"""Vermont Municipal Cybersecurity Assistant: prototype web app.

Step 1: a single page that proves the app is deployed and running on Azure App Service.
"""
from datetime import datetime, timezone

from flask import Flask

app = Flask(__name__)


@app.route("/")
def home():
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vermont Municipal Cybersecurity Assistant (prototype)</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 720px; margin: 3rem auto; padding: 0 1rem; color: #1f2933; }}
    h1 {{ color: #1F3A5F; font-size: 1.6rem; }}
    .note {{ background: #EEF3F8; border-left: 4px solid #1F3A5F; padding: .75rem 1rem; }}
    footer {{ margin-top: 2rem; color: #5A6472; font-size: .85rem; }}
  </style>
</head>
<body>
  <h1>Vermont Municipal Cybersecurity Assistant</h1>
  <p class="note"><strong>Prototype.</strong> Step 1 of 5: the page is deployed and running on Azure App Service.
  No advisories are shown yet.</p>
  <footer>Page generated {now}. Not an official State of Vermont service.</footer>
</body>
</html>"""


if __name__ == "__main__":
    app.run(debug=True, port=8000)
