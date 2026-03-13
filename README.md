# QR2

Flask demo for time-limited QR sign-in.

## What it does

- Teachers create sign-in activities and display a QR code.
- QR payloads include an HMAC-SHA256 signature and timestamp.
- Codes expire quickly and refresh automatically.
- Students can sign in through the QR link and duplicate sign-ins are blocked per activity.
- A dashboard shows sign-in records for each activity.

## Tech stack

- Python
- Flask
- qrcode[pil]

## Run locally

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open `http://127.0.0.1:5000`.

## Project layout

- `app.py` - Flask app and signing logic
- `templates/` - Jinja templates for teacher, student, and dashboard views
- `static/style.css` - UI styling
- `requirements.txt` - Python dependencies

## Notes

- Runtime data is stored in memory, so activities and sign records reset when the app restarts.
- `QR2.MD` is kept as an existing project note and is not used as repository metadata.
