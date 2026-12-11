"""CUSTOS desktop app: starts the backend on a free local port and shows the interface in its own window.

Data and settings live in %LOCALAPPDATA%\\CUSTOS (data\\custos.db and .env), not next to the executable.
Run from source with:  python desktop.py
"""

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

APP_NAME = "CUSTOS"


def _home() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    home = Path(base) / APP_NAME
    (home / "data").mkdir(parents=True, exist_ok=True)
    return home


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _ollama_models() -> list[str] | None:
    try:
        with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=2) as response:
            return [m["name"] for m in json.load(response).get("models") or []]
    except (OSError, ValueError):
        return None


def _installed_ollama_model() -> str | None:
    """First model already pulled in Ollama. Starts Ollama first if it is installed but not running."""
    models = _ollama_models()
    if models is None:
        exe = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama" / "ollama.exe"
        if not exe.is_file():
            return None
        subprocess.Popen([str(exe), "serve"], creationflags=0x08000000 | 0x00000008, close_fds=True)  # no window, detached
        for _ in range(30):
            time.sleep(0.5)
            if (models := _ollama_models()) is not None:
                break
    return models[0] if models else None


def _env_value(env_file: Path, key: str) -> str:
    if not env_file.exists():
        return ""
    for line in env_file.read_text(encoding="utf-8").splitlines():
        name, _, value = line.partition("=")
        if name.strip() == key:
            return value.strip()
    return ""


def _configure(home: Path, port: int) -> None:
    os.environ["CUSTOS_HOME"] = str(home)
    os.environ["CUSTOS_ALLOWED_ORIGINS"] = f"http://127.0.0.1:{port}"
    os.environ.setdefault("CUSTOS_STEP_DELAY", "0.3")
    bundle = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    web = bundle / "web" if hasattr(sys, "_MEIPASS") else bundle.parent / "frontend" / "out"
    os.environ["CUSTOS_WEB_DIR"] = str(web)
    env_file = home / ".env"
    if not env_file.exists():
        env_file.write_text(
            "CUSTOS_SEED_ON_START=false\n"
            "# Set CUSTOS_LLM_PROVIDER and CUSTOS_OLLAMA_MODEL to pin a model; otherwise the first installed Ollama model is used.\n",
            encoding="utf-8",
        )
    # Pick the model at every launch unless one is pinned, so starting Ollama later still works.
    if _env_value(env_file, "CUSTOS_LLM_PROVIDER") in ("", "auto") and not _env_value(env_file, "CUSTOS_OLLAMA_MODEL"):
        model = _installed_ollama_model()
        if model:
            os.environ["CUSTOS_LLM_PROVIDER"] = "ollama"
            os.environ["CUSTOS_OLLAMA_MODEL"] = model


def main() -> None:
    home = _home()
    if sys.stdout is None or sys.stderr is None:  # windowed build has no console
        log = open(home / "custos.log", "a", encoding="utf-8", buffering=1)  # noqa: SIM115 - lives for the whole process
        sys.stdout = sys.stdout or log
        sys.stderr = sys.stderr or log
    port = _free_port()
    _configure(home, port)

    import uvicorn

    from app.main import app  # imported after the environment is set, so settings pick it up

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", log_config=None))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/"
    for _ in range(300):
        try:
            urllib.request.urlopen(url + "api/health", timeout=1)
            break
        except OSError:
            time.sleep(0.1)

    try:
        import webview
    except ImportError:
        webview = None
    if webview:
        webview.create_window(APP_NAME, url, width=1440, height=900, min_size=(1000, 680), background_color="#05070d")
        webview.start(private_mode=False, storage_path=str(home / "webview"))
    else:  # no embedded browser available: use the default one and keep serving until closed
        import webbrowser

        webbrowser.open(url)
        try:
            thread.join()
        except KeyboardInterrupt:
            pass
    server.should_exit = True


if __name__ == "__main__":
    main()
