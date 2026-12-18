from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel
from scanner import analyze_url, analyze_message

app = FastAPI(title="PhishGuard API")


class ScanRequest(BaseModel):
    content: str


@app.get("/")
def serve_home():
    return FileResponse("index.html")


@app.get("/style.css")
def serve_css():
    return FileResponse("style.css")


@app.get("/script.js")
def serve_js():
    return FileResponse("script.js")


@app.post("/api/scan-url")
def scan_url(payload: ScanRequest):
    return analyze_url(payload.content)


@app.post("/api/scan-message")
def scan_message(payload: ScanRequest):
    return analyze_message(payload.content) 