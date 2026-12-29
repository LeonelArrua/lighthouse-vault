"""SAML 2.0 SP authentication tailored for Microsoft Entra ID claims and metadata."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
from fastapi import HTTPException, Request
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser

from backup_core.config import SamlConfig

ROLE_PRECEDENCE = ("security_admin", "operator", "viewer")


@dataclass
class SamlPrincipal:
    upn: str
    oid: str
    role: str
    raw_roles: list[str]
    raw_groups: list[str]


def _load_idp_settings(saml_cfg: SamlConfig) -> dict[str, Any]:
    if saml_cfg.idp_metadata_file and saml_cfg.idp_metadata_file.exists():
        xml_text = saml_cfg.idp_metadata_file.read_text(encoding="utf-8")
        return OneLogin_Saml2_IdPMetadataParser.parse(xml_text)
    if saml_cfg.idp_metadata_url:
        resp = httpx.get(saml_cfg.idp_metadata_url, timeout=10.0)
        resp.raise_for_status()
        return OneLogin_Saml2_IdPMetadataParser.parse(resp.text)
    raise RuntimeError("Neither idp_metadata_url nor idp_metadata_file is configured")


def build_saml_settings(saml_cfg: SamlConfig) -> dict[str, Any]:
    """Assemble python3-saml settings dict combining SP config and Entra/IdP metadata."""
    idp_meta = _load_idp_settings(saml_cfg)
    settings: dict[str, Any] = {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": saml_cfg.sp_entity_id,
            "assertionConsumerService": {
                "url": saml_cfg.acs_url,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            },
            "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        },
        "idp": idp_meta["idp"],
        "security": {
            "nameIdEncrypted": False,
            "authnRequestsSigned": False,
            "logoutRequestSigned": False,
            "logoutResponseSigned": False,
            "signMetadata": False,
            "wantMessagesSigned": False,
            "wantAssertionsSigned": True,
            "wantAssertionsEncrypted": False,
            "wantNameId": True,
            "wantNameIdEncrypted": False,
            "wantAttributeStatement": True,
        },
    }
    return settings


def prepare_saml_request(request: Request, form_data: dict[str, Any] | None = None) -> dict[str, Any]:
    """Convert FastAPI Request into the dictionary expected by python3-saml."""
    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    scheme = forwarded_proto if forwarded_proto in ("http", "https") else request.url.scheme
    is_https = scheme == "https"

    host_header = (
        (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
        or request.headers.get("host")
        or request.url.netloc
    )
    if ":" in host_header:
        port = int(host_header.rsplit(":", 1)[1])
    else:
        port = 443 if is_https else 80
    return {
        "https": "on" if is_https else "off",
        "http_host": host_header,
        "server_port": port,
        "script_name": request.url.path,
        "get_data": dict(request.query_params),
        "post_data": dict(form_data) if form_data else {},
    }


def make_saml_auth(
    request: Request,
    saml_cfg: SamlConfig,
    form_data: dict[str, Any] | None = None,
) -> OneLogin_Saml2_Auth:
    req_dict = prepare_saml_request(request, form_data=form_data)
    settings_dict = build_saml_settings(saml_cfg)
    return OneLogin_Saml2_Auth(req_dict, old_settings=settings_dict)


def _resolve_rbac_role(
    saml_cfg: SamlConfig,
    claims_roles: list[str],
    claims_groups: list[str],
) -> str:
    for candidate_role in ROLE_PRECEDENCE:
        mapped_values = set(saml_cfg.role_mapping.get(candidate_role, []))
        if mapped_values.intersection(claims_roles):
            return candidate_role

    for candidate_role in ROLE_PRECEDENCE:
        mapped_groups = set(saml_cfg.group_mapping.get(candidate_role, []))
        if mapped_groups.intersection(claims_groups):
            return candidate_role

    raise HTTPException(status_code=403, detail="No authorized RBAC role in SAML claims")


def process_acs_response(
    request: Request,
    saml_cfg: SamlConfig,
    form_data: dict[str, Any],
) -> SamlPrincipal:
    """Validate SAMLResponse assertion signature and extract Entra ID claims."""
    auth = make_saml_auth(request, saml_cfg, form_data=form_data)
    auth.process_response()
    errors = auth.get_errors()
    if errors:
        reason = auth.get_last_error_reason() or ""
        raise HTTPException(status_code=401, detail=f"SAML validation failed: {errors} ({reason})")
    if not auth.is_authenticated():
        raise HTTPException(status_code=401, detail="SAML assertion not authenticated")

    upn = auth.get_nameid()
    if not upn:
        raise HTTPException(status_code=401, detail="Missing NameID in SAML assertion")

    attrs = auth.get_attributes() or {}
    oid_vals = attrs.get(saml_cfg.oid_claim) or [upn]
    oid = str(oid_vals[0])
    raw_roles = [str(x) for x in (attrs.get(saml_cfg.role_claim) or [])]
    raw_groups = [str(x) for x in (attrs.get(saml_cfg.groups_claim) or [])]
    rbac_role = _resolve_rbac_role(saml_cfg, raw_roles, raw_groups)

    return SamlPrincipal(
        upn=upn,
        oid=oid,
        role=rbac_role,
        raw_roles=raw_roles,
        raw_groups=raw_groups,
    )
