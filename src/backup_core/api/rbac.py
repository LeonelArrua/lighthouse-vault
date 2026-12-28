"""RBAC enforcement and signed session cookie management."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, HTTPException, Request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from backup_core.catalog import CatalogDB
from backup_core.config import AppSettings

SESSION_COOKIE_NAME = "backup_core_session"
ROLE_LEVEL: dict[str, int] = {
    "viewer": 1,
    "operator": 2,
    "security_admin": 3,
}


@dataclass
class SessionUser:
    upn: str
    oid: str
    role: str


def _serializer(secret: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret, salt="backup-core-saml-session")


def issue_session_token(settings: AppSettings, user: SessionUser) -> str:
    return _serializer(settings.session_secret).dumps(
        {"upn": user.upn, "oid": user.oid, "role": user.role}
    )


def verify_session_token(settings: AppSettings, token: str, max_age: int = 3600) -> SessionUser:
    try:
        data = _serializer(settings.session_secret).loads(token, max_age=max_age)
    except (BadSignature, SignatureExpired) as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired session") from exc
    role = data.get("role")
    if role not in ROLE_LEVEL:
        raise HTTPException(status_code=401, detail="Invalid session role")
    return SessionUser(upn=str(data["upn"]), oid=str(data["oid"]), role=str(role))


def get_settings_dep(request: Request) -> AppSettings:
    return request.app.state.settings


def get_catalog_dep(request: Request) -> CatalogDB:
    return request.app.state.catalog


def get_current_user(
    request: Request,
    settings: AppSettings = Depends(get_settings_dep),
) -> SessionUser:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required (SAML SSO)")
    return verify_session_token(settings, token)


def require_role(min_role: str) -> Callable[..., SessionUser]:
    """Dependency enforcing minimum RBAC role and auditing authorization denials."""
    min_level = ROLE_LEVEL[min_role]

    def _checker(
        request: Request,
        user: SessionUser = Depends(get_current_user),
        catalog: CatalogDB = Depends(get_catalog_dep),
    ) -> SessionUser:
        if ROLE_LEVEL.get(user.role, 0) < min_level:
            catalog.record_audit(
                actor_upn=user.upn,
                actor_oid=user.oid,
                role=user.role,
                action=f"HTTP_{request.method}_{request.url.path}",
                target_id=None,
                result="DENIED_RBAC",
                detail=f"Required minimum role: {min_role}",
            )
            raise HTTPException(
                status_code=403,
                detail=f"Forbidden: requires {min_role} role (current={user.role})",
            )
        return user

    return _checker
