"""Отдельная точка входа CyberKorme с панелью по адресу /desk/."""
from pathlib import Path

from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.main import app

WEB = Path(__file__).resolve().parent / "desk"


@app.get("/", include_in_schema=False)
def home():
    return RedirectResponse("/desk/")


@app.get("/desk/", include_in_schema=False)
@app.get("/desk/index.html", include_in_schema=False)
def desk():
    source = (WEB / "index.html").read_text(encoding="utf-8")
    # Только серверный маршрут загружает клиент FastAPI. Обычный файл открывается как демо.
    assert source.count('src="./demo.js"') == 1
    source = source.replace('src="./demo.js"', 'src="./live.js"')
    return HTMLResponse(
        source,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self'; connect-src 'self'; "
                "style-src 'self' 'unsafe-inline'; object-src 'none'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            ),
        },
    )


app.mount("/desk", StaticFiles(directory=WEB), name="cyberkorme_desk")
