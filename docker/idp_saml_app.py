"""Lightweight local SAML 2.0 IdP mimicking Microsoft Entra ID claims."""

from __future__ import annotations

import base64
import html
import os
import uuid
import zlib
from datetime import datetime, timedelta, timezone

import xmlsec
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Form, Query
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from lxml import etree

IDP_BASE_URL = os.environ.get("IDP_BASE_URL", "http://172.28.0.30:8080")
IDP_ENTITY_ID = f"{IDP_BASE_URL}/metadata.xml"
SSO_URL = f"{IDP_BASE_URL}/sso"

LAB_USERS: dict[str, dict[str, object]] = {
    "viewer@lab.local": {
        "oid": "11111111-1111-4111-8111-111111111111",
        "roles": ["backup.viewer"],
        "groups": ["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"],
    },
    "operator@lab.local": {
        "oid": "22222222-2222-4222-8222-222222222222",
        "roles": ["backup.operator"],
        "groups": ["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2"],
    },
    "secadmin@lab.local": {
        "oid": "33333333-3333-4333-8333-333333333333",
        "roles": ["backup.security_admin"],
        "groups": ["cccccccc-cccc-4ccc-8ccc-ccccccccccc3"],
    },
}


def _generate_signing_material() -> tuple[bytes, bytes, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp-saml-lab")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
    return key_pem, cert_pem, cert_b64


PRIVATE_KEY_PEM, CERT_PEM, CERT_B64 = _generate_signing_material()

app = FastAPI(title="Lab Entra-compatible SAML IdP")


def _parse_authn_request(saml_request: str) -> tuple[str, str, str]:
    raw = base64.b64decode(saml_request)
    try:
        xml_bytes = zlib.decompress(raw, -zlib.MAX_WBITS)
    except zlib.error:
        xml_bytes = raw
    root = etree.fromstring(xml_bytes)
    req_id = root.attrib["ID"]
    acs_url = root.attrib.get("AssertionConsumerServiceURL", "http://172.28.0.10:8000/saml/acs")
    issuer_el = root.find("{urn:oasis:names:tc:SAML:2.0:assertion}Issuer")
    sp_entity_id = issuer_el.text.strip() if issuer_el is not None and issuer_el.text else "https://backup-central.lab/saml/metadata"
    return req_id, acs_url, sp_entity_id


def _build_signed_saml_response(
    upn: str,
    req_id: str,
    acs_url: str,
    sp_entity_id: str,
) -> str:
    user_info = LAB_USERS[upn]
    now = datetime.now(timezone.utc)
    issue_instant = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    not_on_or_after = (now + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    not_before = (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    resp_id = f"_resp_{uuid.uuid4().hex}"
    assert_id = f"_assert_{uuid.uuid4().hex}"
    session_idx = f"_sess_{uuid.uuid4().hex}"

    ns_samlp = "urn:oasis:names:tc:SAML:2.0:protocol"
    ns_saml = "urn:oasis:names:tc:SAML:2.0:assertion"
    nsmap = {"samlp": ns_samlp, "saml": ns_saml}

    response = etree.Element(
        f"{{{ns_samlp}}}Response",
        nsmap=nsmap,
        ID=resp_id,
        Version="2.0",
        IssueInstant=issue_instant,
        Destination=acs_url,
        InResponseTo=req_id,
    )
    resp_issuer = etree.SubElement(response, f"{{{ns_saml}}}Issuer")
    resp_issuer.text = IDP_ENTITY_ID

    status = etree.SubElement(response, f"{{{ns_samlp}}}Status")
    etree.SubElement(
        status,
        f"{{{ns_samlp}}}StatusCode",
        Value="urn:oasis:names:tc:SAML:2.0:status:Success",
    )

    assertion = etree.SubElement(
        response,
        f"{{{ns_saml}}}Assertion",
        nsmap={"saml": ns_saml},
        ID=assert_id,
        Version="2.0",
        IssueInstant=issue_instant,
    )
    assert_issuer = etree.SubElement(assertion, f"{{{ns_saml}}}Issuer")
    assert_issuer.text = IDP_ENTITY_ID

    sig_node = xmlsec.template.create(
        assertion,
        xmlsec.Transform.EXCL_C14N,
        xmlsec.Transform.RSA_SHA256,
        ns="ds",
    )
    assertion.append(sig_node)
    ref = xmlsec.template.add_reference(sig_node, xmlsec.Transform.SHA256, uri=f"#{assert_id}")
    xmlsec.template.add_transform(ref, xmlsec.Transform.ENVELOPED)
    xmlsec.template.add_transform(ref, xmlsec.Transform.EXCL_C14N)
    key_info = xmlsec.template.ensure_key_info(sig_node)
    xmlsec.template.add_x509_data(key_info)

    subject = etree.SubElement(assertion, f"{{{ns_saml}}}Subject")
    name_id = etree.SubElement(
        subject,
        f"{{{ns_saml}}}NameID",
        Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    )
    name_id.text = upn
    subj_conf = etree.SubElement(
        subject,
        f"{{{ns_saml}}}SubjectConfirmation",
        Method="urn:oasis:names:tc:SAML:2.0:cm:bearer",
    )
    etree.SubElement(
        subj_conf,
        f"{{{ns_saml}}}SubjectConfirmationData",
        NotOnOrAfter=not_on_or_after,
        Recipient=acs_url,
        InResponseTo=req_id,
    )

    conditions = etree.SubElement(
        assertion,
        f"{{{ns_saml}}}Conditions",
        NotBefore=not_before,
        NotOnOrAfter=not_on_or_after,
    )
    aud_rest = etree.SubElement(conditions, f"{{{ns_saml}}}AudienceRestriction")
    aud = etree.SubElement(aud_rest, f"{{{ns_saml}}}Audience")
    aud.text = sp_entity_id

    authn_stmt = etree.SubElement(
        assertion,
        f"{{{ns_saml}}}AuthnStatement",
        AuthnInstant=issue_instant,
        SessionIndex=session_idx,
    )
    authn_ctx = etree.SubElement(authn_stmt, f"{{{ns_saml}}}AuthnContext")
    ctx_ref = etree.SubElement(authn_ctx, f"{{{ns_saml}}}AuthnContextClassRef")
    ctx_ref.text = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

    attr_stmt = etree.SubElement(assertion, f"{{{ns_saml}}}AttributeStatement")

    def _add_attr(name: str, values: list[str]) -> None:
        attr = etree.SubElement(
            attr_stmt,
            f"{{{ns_saml}}}Attribute",
            Name=name,
            NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
        )
        for val in values:
            val_el = etree.SubElement(attr, f"{{{ns_saml}}}AttributeValue")
            val_el.text = val

    _add_attr("http://schemas.microsoft.com/identity/claims/objectidentifier", [str(user_info["oid"])])
    _add_attr("http://schemas.microsoft.com/ws/2008/06/identity/claims/role", list(user_info["roles"]))  # type: ignore[arg-type]
    _add_attr("http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", list(user_info["groups"]))  # type: ignore[arg-type]

    xmlsec.tree.add_ids(assertion, ["ID"])
    ctx = xmlsec.SignatureContext()
    key = xmlsec.Key.from_memory(PRIVATE_KEY_PEM, xmlsec.KeyFormat.PEM, None)
    key.load_cert_from_memory(CERT_PEM, xmlsec.KeyFormat.PEM)
    ctx.key = key
    ctx.sign(sig_node)

    xml_bytes = etree.tostring(response, xml_declaration=True, encoding="UTF-8")
    return base64.b64encode(xml_bytes).decode("ascii")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/metadata.xml")
def metadata() -> Response:
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing">
      <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
        <X509Data>
          <X509Certificate>{CERT_B64}</X509Certificate>
        </X509Data>
      </KeyInfo>
    </KeyDescriptor>
    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{SSO_URL}"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{SSO_URL}"/>
  </IDPSSODescriptor>
</EntityDescriptor>"""
    return Response(content=xml, media_type="application/samlmetadata+xml")


def _render_post_form(acs_url: str, saml_response: str, relay_state: str) -> HTMLResponse:
    body = f"""<!doctype html>
<html>
<body onload="document.forms[0].submit()">
  <form method="post" action="{html.escape(acs_url)}">
    <input type="hidden" name="SAMLResponse" value="{html.escape(saml_response)}"/>
    <input type="hidden" name="RelayState" value="{html.escape(relay_state)}"/>
    <noscript><button type="submit">Continue</button></noscript>
  </form>
</body>
</html>"""
    return HTMLResponse(content=body)


@app.get("/sso")
def sso_get(
    SAMLRequest: str = Query(...),
    RelayState: str = Query(""),
    user: str | None = Query(None),
) -> Response:
    req_id, acs_url, sp_entity_id = _parse_authn_request(SAMLRequest)
    if user:
        if user not in LAB_USERS:
            return PlainTextResponse(f"Unknown lab user: {user}", status_code=400)
        saml_resp = _build_signed_saml_response(user, req_id, acs_url, sp_entity_id)
        return _render_post_form(acs_url, saml_resp, RelayState)

    options = "".join(f'<option value="{html.escape(u)}">{html.escape(u)}</option>' for u in LAB_USERS)
    selector = f"""<!doctype html>
<html><body>
  <h3>Lab SAML IdP Login</h3>
  <form method="post" action="/sso">
    <input type="hidden" name="SAMLRequest" value="{html.escape(SAMLRequest)}"/>
    <input type="hidden" name="RelayState" value="{html.escape(RelayState)}"/>
    <select name="user">{options}</select>
    <button type="submit">Sign In</button>
  </form>
</body></html>"""
    return HTMLResponse(content=selector)


@app.post("/sso")
def sso_post(
    SAMLRequest: str = Form(...),
    RelayState: str = Form(""),
    user: str = Form(...),
) -> Response:
    if user not in LAB_USERS:
        return PlainTextResponse(f"Unknown lab user: {user}", status_code=400)
    req_id, acs_url, sp_entity_id = _parse_authn_request(SAMLRequest)
    saml_resp = _build_signed_saml_response(user, req_id, acs_url, sp_entity_id)
    return _render_post_form(acs_url, saml_resp, RelayState)
