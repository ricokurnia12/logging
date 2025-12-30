from fastapi import FastAPI, Request, HTTPException
import logging
from logging.handlers import TimedRotatingFileHandler
import time
import uuid
import os

# ============================================================
# LOGGING CONFIGURATION
# ============================================================

LOG_DIR = "logs"
os.makedirs(LOG_DIR, exist_ok=True)

LOG_FORMAT = "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
formatter = logging.Formatter(LOG_FORMAT)

handler = TimedRotatingFileHandler(
    f"{LOG_DIR}/auth-service.log",
    when="midnight",
    backupCount=7,
    encoding="utf-8"
)
handler.setFormatter(formatter)

logger = logging.getLogger("auth-service")
logger.setLevel(logging.DEBUG)   # DEBUG aktif untuk materi
logger.addHandler(handler)
logger.propagate = False

# ============================================================
# FASTAPI APP
# ============================================================

app = FastAPI()

# ============================================================
# HELPER
# ============================================================

def sanitize_payload(payload: dict, allowed_fields: list):
    return {k: payload.get(k) for k in allowed_fields if k in payload}

def generate_request_id():
    return f"req-{uuid.uuid4().hex[:6]}"

# ============================================================
# MIDDLEWARE
# ============================================================

@app.middleware("http")
async def logging_middleware(request: Request, call_next):
    request_id = generate_request_id()
    start = time.time()

    logger.debug(
        "requestId=%s step=request_received method=%s path=%s",
        request_id, request.method, request.url.path
    )

    response = await call_next(request)

    duration = round(time.time() - start, 3)

    logger.info(
        "requestId=%s method=%s path=%s status=%s duration=%ss clientIp=%s",
        request_id,
        request.method,
        request.url.path,
        response.status_code,
        duration,
        request.client.host if request.client else "-"
    )

    return response

# ============================================================
# LOGIN
# ============================================================

@app.post("/api/v1/login")
async def login(request: Request):
    request_id = generate_request_id()
    body = await request.json()

    logger.debug("requestId=%s step=login_start", request_id)
    logger.debug("requestId=%s payload_keys=%s", request_id, list(body.keys()))

    if body.get("username") != "admin":
        logger.warning(
            "requestId=%s username=%s reason=user_not_found",
            request_id, body.get("username")
        )
        raise HTTPException(status_code=401, detail="User not found")

    if body.get("password") != "secret":
        logger.warning(
            "requestId=%s username=%s reason=wrong_password",
            request_id, body.get("username")
        )
        raise HTTPException(status_code=401, detail="Wrong password")

    logger.info(
        "requestId=%s username=%s message=login_success",
        request_id, body.get("username")
    )

    return {"message": "Login success"}

# ============================================================
# REGISTER USER (VALIDASI & WARNING)
# ============================================================

@app.post("/api/v1/register")
async def register(request: Request):
    request_id = generate_request_id()
    body = await request.json()

    logger.info("requestId=%s message=register_attempt", request_id)
    logger.debug("requestId=%s payload_keys=%s", request_id, list(body.keys()))

    if len(body.get("password", "")) < 6:
        logger.warning(
            "requestId=%s username=%s reason=weak_password",
            request_id, body.get("username")
        )
        raise HTTPException(status_code=400, detail="Password too weak")

    logger.info(
        "requestId=%s username=%s message=register_success",
        request_id, body.get("username")
    )

    return {"message": "Register success"}

# ============================================================
# GET PROFILE (READ FLOW)
# ============================================================

@app.get("/api/v1/profile/{username}")
async def get_profile(username: str):
    request_id = generate_request_id()

    logger.info(
        "requestId=%s username=%s message=get_profile",
        request_id, username
    )

    logger.debug(
        "requestId=%s step=query_user_profile",
        request_id
    )

    return {
        "username": username,
        "email": f"{username}@mail.com"
    }

# ============================================================
# UPDATE PROFILE (AUDIT STYLE LOG)
# ============================================================

@app.put("/api/v1/profile/{username}")
async def update_profile(username: str, request: Request):
    request_id = generate_request_id()
    body = await request.json()

    safe_payload = sanitize_payload(body, ["email", "phone"])

    logger.info(
        "requestId=%s username=%s action=update_profile payload=%s",
        request_id, username, safe_payload
    )

    return {"message": "Profile updated"}

# ============================================================
# RATE LIMIT SIMULATION
# ============================================================

@app.get("/api/v1/rate-limit")
async def rate_limit():
    request_id = generate_request_id()

    logger.warning(
        "requestId=%s message=rate_limit_exceeded",
        request_id
    )

    raise HTTPException(status_code=429, detail="Too many requests")

# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/health")
async def health():
    logger.info("message=health_check_ok")
    return {"status": "ok"}

# ============================================================
# CRITICAL SIMULATION
# ============================================================

@app.get("/critical")
async def critical():
    request_id = generate_request_id()

    logger.fatal(
        "requestId=%s message=database_connection_lost",
        request_id
    )

    raise HTTPException(status_code=503, detail="Service unavailable")


@app.post("/api/v1/divide")
async def divide(request: Request):
    request_id = generate_request_id()
    start_time = time.time()

    # =========================
    # DEBUG → mulai request
    # =========================
    logger.debug("requestId=%s step=divide_start", request_id)

    try:
        body = await request.json()
        logger.debug(
            "requestId=%s payload_keys=%s",
            request_id, list(body.keys())
        )
    except Exception as e:
        # =========================
        # ERROR → request gagal total
        # =========================
        logger.error(
            "requestId=%s step=parse_json_failed error=%s",
            request_id, str(e)
        )
        raise HTTPException(status_code=400, detail="Invalid JSON")

    a = body.get("a")
    b = body.get("b")

    # =========================
    # WARN → input user tidak ideal tapi masih ditangani
    # =========================
    if a is None or b is None:
        logger.warning(
            "requestId=%s reason=missing_parameter a=%s b=%s",
            request_id, a, b
        )
        raise HTTPException(status_code=400, detail="Parameter a and b required")

    # =========================
    # WARN → pembagi nol (kesalahan user)
    # =========================
    if b == 0:
        logger.warning(
            "requestId=%s a=%s b=%s reason=division_by_zero",
            request_id, a, b
        )
        raise HTTPException(status_code=400, detail="Cannot Division by zero")

    # =========================
    # DEBUG → sebelum proses bisnis
    # =========================
    logger.debug(
        "requestId=%s step=calculate a=%s b=%s",
        request_id, a, b
    )

    try:
        result = a / b
    except Exception as e:
        # =========================
        # ERROR → error sistem / tak terduga
        # =========================
        logger.error(
            "requestId=%s step=calculation_failed error=%s",
            request_id, str(e),
            exc_info=True
        )
        raise HTTPException(status_code=500, detail="Internal server error")

    execution_time = round((time.time() - start_time) * 1000, 2)

    # =========================
    # INFO → proses sukses
    # =========================
    logger.info(
        "requestId=%s a=%s b=%s result=%s execution_time_ms=%s",
        request_id, a, b, result, execution_time
    )

    return {
        "request_id": request_id,
        "result": result,
        "execution_time_ms": execution_time
    }
