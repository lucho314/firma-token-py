"""
Logging + reporte de errores del Firmador Token.

Dos cosas:
  1) setup_logging():  log rotativo en disco (%LOCALAPPDATA%\\FirmadorToken\\firmador.log)
     y captura de stdout/stderr — así los print() de todo el código y las libs
     terminan en el mismo archivo aunque la app corra sin consola (--windowed).
  2) report_exception() / install_global_handlers():  manda el traceback + contexto
     al backend para poder diagnosticar fallas en la máquina del usuario sin pedirle
     el log a mano. Nunca rompe el flujo principal: si el reporte falla, se ignora.

El envío usa BASE_URL del .env (mismo backend del portal). Endpoint por defecto:
  {BASE_URL}/api/firmador/errores   (POST JSON)
Se puede pisar con ERROR_REPORT_URL. Si el backend aún no tiene el endpoint, el
reporte simplemente falla en silencio y el log local sigue siendo la fuente de verdad.
"""

import os
import sys
import ssl
import json
import socket
import logging
import threading
import traceback
import urllib.request
import certifi
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

# Debe coincidir con MyAppVersion en installer.iss — identifica qué build falló.
APP_VERSION = "1.0.4"

# CA bundle fijo (certifi) en vez del store del sistema o env vars como SSL_CERT_FILE:
# ver mismo fix en server.py, evita CERTIFICATE_VERIFY_FAILED en máquinas con esas
# variables mal seteadas.
_SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())

LOG_DIR  = os.path.join(os.getenv("LOCALAPPDATA", os.path.expanduser("~")), "FirmadorToken")
LOG_FILE = os.path.join(LOG_DIR, "firmador.log")

_LOG_MAX_BYTES = 2_000_000  # ~2 MB por archivo
_LOG_BACKUPS   = 5          # firmador.log + .1 .. .5  => ~12 MB techo total


# ── Captura de prints ─────────────────────────────────────────────────────────

class _StreamToLogger:
    """File-like que manda cada línea escrita a un logger. Reemplaza stdout/stderr
    para que los print() existentes caigan en el log rotativo sin reescribirlos."""

    def __init__(self, logger: logging.Logger, level: int):
        self._logger = logger
        self._level  = level
        self._buf    = ""

    def write(self, msg: str) -> int:
        self._buf += msg
        while "\n" in self._buf:
            linea, self._buf = self._buf.split("\n", 1)
            if linea.strip():
                self._logger.log(self._level, linea)
        return len(msg)

    def flush(self) -> None:
        if self._buf.strip():
            self._logger.log(self._level, self._buf)
        self._buf = ""

    def isatty(self) -> bool:
        return False


# ── Setup de logging ──────────────────────────────────────────────────────────

def setup_logging() -> None:
    """Configura el log rotativo y redirige stdout/stderr. Idempotente:
    llamarlo dos veces no duplica handlers. Llamar ANTES de importar server.py
    para capturar también lo que imprime al importarse."""
    os.makedirs(LOG_DIR, exist_ok=True)

    root = logging.getLogger()
    if getattr(root, "_firmador_ready", False):
        return

    root.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s",
                            datefmt="%Y-%m-%d %H:%M:%S")

    fh = RotatingFileHandler(LOG_FILE, maxBytes=_LOG_MAX_BYTES,
                             backupCount=_LOG_BACKUPS, encoding="utf-8")
    fh.setFormatter(fmt)
    root.addHandler(fh)

    # Consola sólo en desarrollo (empaquetado --windowed no tiene stdout real).
    real_stdout = sys.__stdout__
    if real_stdout is not None and not getattr(sys, "frozen", False):
        ch = logging.StreamHandler(real_stdout)
        ch.setFormatter(fmt)
        root.addHandler(ch)

    # Los print() de todo el código y de las libs -> mismo archivo rotativo.
    sys.stdout = _StreamToLogger(logging.getLogger("stdout"), logging.INFO)
    sys.stderr = _StreamToLogger(logging.getLogger("stderr"), logging.ERROR)

    root._firmador_ready = True  # type: ignore[attr-defined]
    logging.getLogger("firmador").info(
        "Logging iniciado (v%s) — archivo: %s", APP_VERSION, LOG_FILE)


# ── Reporte al backend ────────────────────────────────────────────────────────

def _report_url() -> str:
    base = os.getenv("BASE_URL", "https://portalt.ater.gob.ar").rstrip("/")
    return os.getenv("ERROR_REPORT_URL") or f"{base}/api/firmador/errores"


def _formatear_traceback(exc: BaseException | None) -> str:
    if exc is not None:
        return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    return traceback.format_exc()


def _enviar(req: urllib.request.Request) -> None:
    try:
        with urllib.request.urlopen(req, timeout=10, context=_SSL_CONTEXT) as resp:
            resp.read()
    except Exception as e:  # el reporte nunca debe romper nada
        logging.getLogger("error_reporting").warning(
            "No se pudo enviar el reporte de error: %s", e)


def report_exception(contexto: str, exc: BaseException | None = None,
                     extra: dict | None = None) -> None:
    """Manda traceback + metadatos al backend, en un hilo aparte para no bloquear.
    'contexto' = etiqueta corta de dónde ocurrió (p.ej. 'procesar-job').
    'extra' = datos no sensibles útiles para diagnosticar (job id, cantidad, etc.).
    Nunca lanza: cualquier problema al reportar se loguea y se ignora."""
    try:
        payload = {
            "app":       "firmador-token",
            "version":   APP_VERSION,
            "host":      socket.gethostname(),
            "usuario":   os.getenv("USERNAME", ""),
            "contexto":  contexto,
            "traceback": _formatear_traceback(exc),
            "ts":        datetime.now(timezone.utc).isoformat(),
        }
        if extra:
            payload["extra"] = extra

        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req  = urllib.request.Request(
            _report_url(), data=data,
            headers={"Content-Type": "application/json"}, method="POST")
        threading.Thread(target=_enviar, args=(req,), daemon=True).start()
    except Exception as e:
        logging.getLogger("error_reporting").warning(
            "No se pudo preparar el reporte de error: %s", e)


# ── Handlers globales de excepciones no capturadas ────────────────────────────

def install_global_handlers() -> None:
    """Captura excepciones que se escapan del try/except: las loguea y las reporta.
    Cubre el hilo principal (sys.excepthook) y los hilos de firma (threading)."""

    def _hook(exc_type, exc_value, exc_tb):
        logging.getLogger("uncaught").error(
            "Excepción no capturada", exc_info=(exc_type, exc_value, exc_tb))
        report_exception("excepcion-no-capturada", exc_value)

    sys.excepthook = _hook

    if hasattr(threading, "excepthook"):
        def _thread_hook(args):
            logging.getLogger("uncaught").error(
                "Excepción no capturada en hilo",
                exc_info=(args.exc_type, args.exc_value, args.exc_traceback))
            report_exception("excepcion-hilo", args.exc_value)

        threading.excepthook = _thread_hook
