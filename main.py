import base64
import hashlib
import json
import os
import secrets
import time
from typing import Any, Dict, Optional, Tuple

import requests
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
from flask import Flask, jsonify, make_response, redirect, request
from flask_cors import CORS

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", secrets.token_hex(32))

FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")
CORS(app, origins=[FRONTEND_ORIGIN], supports_credentials=True)

XAI_BASE_URL = os.getenv("XAI_BASE_URL", "https://api.x.ai/v1").rstrip("/")
DEFAULT_ISSUER = "https://auth.x.ai"
DEFAULT_CLIENT_ID = "b1a00492-073a-47ea-816f-4c329264a828"
DEFAULT_SCOPE = "openid profile email offline_access grok-cli:access api:access"

TOKEN_COOKIE = "grok_studio_token"
STATE_COOKIE = "grok_studio_oauth"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() not in {"0", "false", "no"}
COOKIE_SAMESITE = os.getenv("COOKIE_SAMESITE", "None" if COOKIE_SECURE else "Lax")

LAST_ERROR: Optional[Dict[str, Any]] = None


class UserFacingError(Exception):
    def __init__(self, code: str, message: str, action: str = "입력값과 로그인 상태를 확인한 뒤 다시 시도하세요.", status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.action = action
        self.status = status


def error_response(exc: UserFacingError):
    global LAST_ERROR
    LAST_ERROR = {"code": exc.code, "message": exc.message, "time": int(time.time())}
    return jsonify({"ok": False, "error": {"code": exc.code, "message": exc.message, "action": exc.action}}), exc.status


@app.errorhandler(UserFacingError)
def handle_user_error(exc: UserFacingError):
    return error_response(exc)


@app.errorhandler(Exception)
def handle_unexpected(exc: Exception):
    return error_response(UserFacingError("server_error", "서버에서 예상하지 못한 오류가 발생했습니다.", "잠시 후 다시 시도하세요.", 500))


def settings() -> Dict[str, Any]:
    return {
        "mock_mode": os.getenv("XAI_MOCK_MODE", "true").lower() not in {"0", "false", "no"},
        "oauth_logged_in": bool(load_token()),
        "oauth_login_url": "/auth/login",
        "image_model": os.getenv("XAI_IMAGE_MODEL", "grok-imagine-image"),
        "image_quality_model": os.getenv("XAI_IMAGE_QUALITY_MODEL", "grok-imagine-image-quality"),
        "video_model": os.getenv("XAI_VIDEO_MODEL", "grok-imagine-video"),
        "vision_model": os.getenv("XAI_VISION_MODEL", "grok-4.3"),
        "last_error": LAST_ERROR,
    }


def encryption_key() -> bytes:
    key = os.getenv("TOKEN_ENCRYPTION_KEY", "").strip()
    if key:
        return key.encode("ascii")
    digest = hashlib.sha256(app.secret_key.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def fernet() -> Fernet:
    return Fernet(encryption_key())


def encrypt_json(data: Dict[str, Any]) -> str:
    return fernet().encrypt(json.dumps(data, separators=(",", ":")).encode("utf-8")).decode("ascii")


def decrypt_json(value: str) -> Dict[str, Any]:
    try:
        data = json.loads(fernet().decrypt(value.encode("ascii")).decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (InvalidToken, ValueError, TypeError):
        return {}


def set_cookie(resp, name: str, value: str, max_age: int) -> None:
    resp.set_cookie(name, value, max_age=max_age, httponly=True, secure=COOKIE_SECURE, samesite=COOKIE_SAMESITE, path="/")


def clear_cookie(resp, name: str) -> None:
    resp.delete_cookie(name, secure=COOKIE_SECURE, samesite=COOKIE_SAMESITE, path="/")


def load_token() -> Dict[str, Any]:
    raw = request.cookies.get(TOKEN_COOKIE, "")
    if not raw:
        return {}
    return decrypt_json(raw)


def oauth_issuer() -> str:
    return os.getenv("XAI_OAUTH_ISSUER", DEFAULT_ISSUER).rstrip("/")


def oauth_client_id() -> str:
    return os.getenv("XAI_OAUTH_CLIENT_ID", DEFAULT_CLIENT_ID)


def oauth_scope() -> str:
    return os.getenv("XAI_OAUTH_SCOPE", DEFAULT_SCOPE)


def oauth_redirect_uri() -> str:
    return os.getenv("XAI_OAUTH_REDIRECT_URI", "").strip() or request.url_root.rstrip("/") + "/auth/callback"


def oauth_endpoints() -> Dict[str, str]:
    authorize_url = os.getenv("XAI_OAUTH_AUTHORIZE_URL", "").strip()
    token_url = os.getenv("XAI_OAUTH_TOKEN_URL", "").strip()
    if authorize_url and token_url:
        return {"authorization_endpoint": authorize_url, "token_endpoint": token_url}
    res = requests.get(f"{oauth_issuer()}/.well-known/openid-configuration", timeout=15)
    res.raise_for_status()
    data = res.json()
    return {"authorization_endpoint": data["authorization_endpoint"], "token_endpoint": data["token_endpoint"]}


def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def token_payload() -> Dict[str, Any]:
    token = load_token()
    if not token.get("access_token"):
        raise UserFacingError("not_logged_in", "Grok OAuth 로그인이 필요합니다.", "설정에서 Grok OAuth 로그인을 진행하세요.", 401)
    if token.get("expires_at") and int(token["expires_at"]) - int(time.time()) < 90 and token.get("refresh_token"):
        token = refresh_token(token)
    return token


def refresh_token(token: Dict[str, Any]) -> Dict[str, Any]:
    payload = {"grant_type": "refresh_token", "client_id": oauth_client_id(), "refresh_token": token["refresh_token"]}
    client_secret = os.getenv("XAI_OAUTH_CLIENT_SECRET", "").strip()
    if client_secret:
        payload["client_secret"] = client_secret
    res = requests.post(oauth_endpoints()["token_endpoint"], data=payload, timeout=30)
    if res.status_code >= 400:
        return token
    new_token = res.json()
    if "refresh_token" not in new_token:
        new_token["refresh_token"] = token["refresh_token"]
    if "expires_in" in new_token:
        new_token["expires_at"] = int(time.time()) + int(new_token["expires_in"])
    return new_token


def xai_headers() -> Dict[str, str]:
    token = token_payload()["access_token"]
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def post_xai(path: str, payload: Dict[str, Any], timeout: int = 180) -> Dict[str, Any]:
    if settings()["mock_mode"] and not path.startswith("/chat"):
        return mock_xai(path, payload)
    try:
        res = requests.post(f"{XAI_BASE_URL}{path}", headers=xai_headers(), json=payload, timeout=timeout)
    except requests.Timeout as exc:
        raise UserFacingError("network_timeout", "xAI 응답 시간이 초과되었습니다.", "잠시 후 다시 시도하세요.", 504) from exc
    except requests.RequestException as exc:
        raise UserFacingError("network_error", "xAI API에 연결하지 못했습니다.", "네트워크 상태를 확인하세요.", 502) from exc
    if res.status_code in {401, 403}:
        raise UserFacingError("auth_error", "OAuth 인증에 실패했습니다.", "다시 로그인하세요.", res.status_code)
    if res.status_code >= 400:
        raise UserFacingError("xai_error", "xAI가 요청을 처리하지 못했습니다.", "프롬프트, 모델 권한, 한도를 확인하세요.", res.status_code)
    try:
        data = res.json()
    except ValueError as exc:
        raise UserFacingError("bad_response", "xAI 응답을 해석하지 못했습니다.", status=502) from exc
    if not isinstance(data, dict) or not data:
        raise UserFacingError("empty_response", "xAI 응답이 비어 있습니다.", status=502)
    return data


def get_xai(path: str, timeout: int = 60) -> Dict[str, Any]:
    res = requests.get(f"{XAI_BASE_URL}{path}", headers={"Authorization": xai_headers()["Authorization"]}, timeout=timeout)
    if res.status_code >= 400:
        raise UserFacingError("xai_error", "xAI 조회에 실패했습니다.", "잠시 후 다시 시도하세요.", res.status_code)
    data = res.json()
    return data if isinstance(data, dict) else {}


def extract_base64(data: Dict[str, Any]) -> Optional[str]:
    items = data.get("data") if isinstance(data.get("data"), list) else [data]
    for item in items:
        if isinstance(item, dict):
            for key in ["b64_json", "base64", "image_base64"]:
                if isinstance(item.get(key), str):
                    return item[key].split(",", 1)[-1]
    return None


def extract_media_url(data: Dict[str, Any]) -> Optional[str]:
    items = data.get("data") if isinstance(data.get("data"), list) else []
    items.append(data)
    for item in items:
        if not isinstance(item, dict):
            continue
        for key in ["url", "image_url", "video_url", "download_url"]:
            if isinstance(item.get(key), str):
                return item[key]
        for nested_key in ["image", "video"]:
            nested = item.get(nested_key)
            if isinstance(nested, dict):
                for key in ["url", "download_url"]:
                    if isinstance(nested.get(key), str):
                        return nested[key]
    return None


def image_result(data: Dict[str, Any]) -> Dict[str, Any]:
    encoded = extract_base64(data)
    if encoded:
        return {"image_data_url": f"data:image/png;base64,{encoded}"}
    url = extract_media_url(data)
    if not url:
        raise UserFacingError("missing_image", "이미지 결과를 찾지 못했습니다.", status=502)
    res = requests.get(url, timeout=180)
    res.raise_for_status()
    mime = res.headers.get("Content-Type", "image/png").split(";")[0]
    encoded = base64.b64encode(res.content).decode("ascii")
    return {"image_data_url": f"data:{mime};base64,{encoded}"}


def poll_video_url(request_id: str) -> str:
    for _ in range(90):
        data = get_xai(f"/videos/{request_id}", timeout=60)
        status = str(data.get("status", "")).lower()
        url = extract_media_url(data)
        if url and status in {"", "done", "succeeded", "completed"}:
            return url
        if status in {"failed", "expired", "cancelled", "canceled"}:
            raise UserFacingError("video_failed", f"영상 생성이 {status} 상태로 종료되었습니다.", "프롬프트를 바꿔 다시 시도하세요.", 502)
        time.sleep(4)
    raise UserFacingError("video_timeout", "영상 생성 대기 시간이 초과되었습니다.", "잠시 후 다시 시도하세요.", 504)


def mock_xai(path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if path.startswith("/videos"):
        return {"status": "completed", "video": {"url": "https://interactive-examples.mdn.mozilla.net/media/cc0-videos/flower.mp4"}}
    svg = f"""<svg xmlns='http://www.w3.org/2000/svg' width='1024' height='1024'>
<rect width='100%' height='100%' fill='#f6f7f8'/>
<rect x='60' y='680' width='904' height='260' rx='16' fill='white' stroke='#17212b'/>
<text x='90' y='740' font-family='Arial' font-size='34' fill='#17212b'>MOCK IMAGE</text>
<text x='90' y='800' font-family='Arial' font-size='24' fill='#43515c'>{payload.get('prompt','')[:70]}</text>
</svg>"""
    return {"data": [{"b64_json": base64.b64encode(svg.encode("utf-8")).decode("ascii")}]}


@app.get("/health")
def health():
    return jsonify({"ok": True, "settings": settings()})


@app.get("/auth/login")
def auth_login():
    verifier = secrets.token_urlsafe(64)
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    state_payload = {"state": state, "verifier": verifier, "created_at": int(time.time())}
    params = {
        "response_type": "code",
        "client_id": oauth_client_id(),
        "redirect_uri": oauth_redirect_uri(),
        "scope": oauth_scope(),
        "state": state,
        "nonce": nonce,
        "code_challenge": pkce_challenge(verifier),
        "code_challenge_method": "S256",
        "plan": "generic",
    }
    referrer = os.getenv("XAI_OAUTH_REFERRER", "").strip()
    if referrer:
        params["referrer"] = referrer
    url = requests.Request("GET", oauth_endpoints()["authorization_endpoint"], params=params).prepare().url
    resp = redirect(url)
    set_cookie(resp, STATE_COOKIE, encrypt_json(state_payload), 600)
    return resp


@app.get("/auth/callback")
def auth_callback():
    if request.args.get("error"):
        return redirect(f"{FRONTEND_ORIGIN}?auth=error")
    state_payload = decrypt_json(request.cookies.get(STATE_COOKIE, ""))
    if not state_payload or state_payload.get("state") != request.args.get("state"):
        return redirect(f"{FRONTEND_ORIGIN}?auth=state_error")
    code = request.args.get("code", "")
    payload = {
        "grant_type": "authorization_code",
        "client_id": oauth_client_id(),
        "code": code,
        "redirect_uri": oauth_redirect_uri(),
        "code_verifier": state_payload["verifier"],
    }
    client_secret = os.getenv("XAI_OAUTH_CLIENT_SECRET", "").strip()
    if client_secret:
        payload["client_secret"] = client_secret
    res = requests.post(oauth_endpoints()["token_endpoint"], data=payload, timeout=30)
    if res.status_code >= 400:
        return redirect(f"{FRONTEND_ORIGIN}?auth=token_error")
    token = res.json()
    if "expires_in" in token:
        token["expires_at"] = int(time.time()) + int(token["expires_in"])
    resp = redirect(f"{FRONTEND_ORIGIN}?auth=ok")
    set_cookie(resp, TOKEN_COOKIE, encrypt_json(token), 60 * 60 * 24 * 30)
    clear_cookie(resp, STATE_COOKIE)
    return resp


@app.post("/auth/logout")
def auth_logout():
    resp = jsonify({"ok": True})
    clear_cookie(resp, TOKEN_COOKIE)
    return resp


@app.post("/api/t2i")
def api_t2i():
    body = request.get_json(silent=True) or {}
    prompt = str(body.get("prompt", "")).strip()
    if not prompt:
        raise UserFacingError("missing_prompt", "프롬프트를 입력해 주세요.")
    data = post_xai("/images/generations", {"model": settings()["image_model"], "prompt": prompt})
    return jsonify({"ok": True, "kind": "image", **image_result(data)})


@app.post("/api/i2i")
def api_i2i():
    body = request.get_json(silent=True) or {}
    prompt = str(body.get("prompt", "")).strip()
    image_data_url = str(body.get("image_data_url", "")).strip()
    if not prompt or not image_data_url.startswith("data:image/"):
        raise UserFacingError("bad_request", "이미지와 편집 프롬프트를 입력해 주세요.")
    payload = {"model": settings()["image_quality_model"], "prompt": prompt, "image": {"type": "image_url", "url": image_data_url}}
    data = post_xai("/images/edits", payload)
    return jsonify({"ok": True, "kind": "image", **image_result(data)})


@app.post("/api/i2v")
def api_i2v():
    body = request.get_json(silent=True) or {}
    prompt = str(body.get("prompt", "")).strip()
    image_data_url = str(body.get("image_data_url", "")).strip()
    if not prompt or not image_data_url.startswith("data:image/"):
        raise UserFacingError("bad_request", "첫 프레임 이미지와 영상 프롬프트를 입력해 주세요.")
    payload = {"model": settings()["video_model"], "prompt": prompt, "image": {"url": image_data_url}, "duration": int(body.get("duration", 6))}
    data = post_xai("/videos/generations", payload, timeout=180)
    video_url = extract_media_url(data)
    request_id = data.get("request_id") or data.get("id")
    if not video_url and request_id:
        video_url = poll_video_url(request_id)
    if not video_url:
        raise UserFacingError("missing_video", "영상 URL을 찾지 못했습니다.", status=502)
    return jsonify({"ok": True, "kind": "video", "video_url": video_url})


@app.post("/api/reverse-prompt")
def api_reverse_prompt():
    body = request.get_json(silent=True) or {}
    image_data_url = str(body.get("image_data_url", "")).strip()
    if not image_data_url.startswith("data:image/"):
        raise UserFacingError("missing_image", "분석할 이미지를 선택해 주세요.")
    if settings()["mock_mode"]:
        return jsonify({"ok": True, "prompt": "A polished mobile-first product image with clean lighting, sharp subject focus, and cinematic composition."})
    payload = {
        "model": settings()["vision_model"],
        "stream": False,
        "messages": [{
            "role": "user",
            "content": [
                {"type": "image_url", "image_url": {"url": image_data_url, "detail": "high"}},
                {"type": "text", "text": "Analyze this image and return one concise English prompt for generating a similar image or video. Return only the prompt."},
            ],
        }],
    }
    data = post_xai("/chat/completions", payload, timeout=180)
    choices = data.get("choices") if isinstance(data.get("choices"), list) else []
    content = choices[0].get("message", {}).get("content") if choices and isinstance(choices[0], dict) else ""
    if not isinstance(content, str) or not content.strip():
        raise UserFacingError("empty_prompt", "프롬프트를 추출하지 못했습니다.", status=502)
    return jsonify({"ok": True, "prompt": content.strip()})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "8080")), debug=True)
