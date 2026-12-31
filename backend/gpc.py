"""Gentle Phone Center (GPC) API, backed by the shared Neon database.

The JSON document preserves GPC's existing application data shape. Credentials use
the same Werkzeug password-hash format as BMY app_users; raw passwords and hashes
are never returned to the browser.
"""
import os
import base64
import json
import re
import secrets
import time
from functools import wraps
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from flask import Blueprint, request, jsonify, g, current_app
from database import get_db_connection
from extensions import limiter, login_rate_limit_key
from werkzeug.security import check_password_hash, generate_password_hash

bp = Blueprint("gpc", __name__)
TOKEN_MAX_AGE = 12 * 60 * 60
DEFAULT_STATE = {"owner": None, "owner_user": None, "owner_email": None, "owner_name": None, "agents": [], "stock": [], "pays": [], "receipts": [], "next_no": 1}
LEGACY_DB_KEY = "gpc_db_v2"
LEGACY_RECEIPTS_KEY = "gpc_receipts_v1"
LEGACY_NEXT_KEY = "gpc_next_v1"


def unpack_state(raw):
    """Read either the exact legacy localStorage-key layout or the API shape."""
    if isinstance(raw, dict) and LEGACY_DB_KEY in raw:
        db = raw.get(LEGACY_DB_KEY) or {}
        return {"owner": db.get("owner"), "owner_user": db.get("owner_user"), "owner_email": db.get("owner_email"), "owner_name": db.get("owner_name"), "owner_temp": db.get("owner_temp"), "agents": db.get("agents", []),
                "stock": db.get("stock", []), "pays": db.get("pays", []),
                "receipts": raw.get(LEGACY_RECEIPTS_KEY, []),
                "next_no": raw.get(LEGACY_NEXT_KEY, 1)}
    return {**DEFAULT_STATE, **(raw if isinstance(raw, dict) else {})}


def pack_state(state):
    """Persist under the original browser storage keys for exact format continuity."""
    return {LEGACY_DB_KEY: {"owner": state.get("owner"), "owner_user": state.get("owner_user"), "owner_email": state.get("owner_email"), "owner_name": state.get("owner_name"), "owner_temp": state.get("owner_temp"), "agents": state.get("agents", []),
                            "stock": state.get("stock", []), "pays": state.get("pays", [])},
            LEGACY_RECEIPTS_KEY: state.get("receipts", []),
            LEGACY_NEXT_KEY: state.get("next_no", 1)}


def serializer():
    secret = os.getenv("BMY_SECRET_KEY")
    if not secret:
        raise RuntimeError("BMY_SECRET_KEY is not configured.")
    return URLSafeTimedSerializer(secret, salt="gpc-auth-v1")




EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
USER_RE = re.compile(r"[a-z0-9._-]{3,}")


def admin_names(state):
    """Names the admin can sign in with. Accounts created before admin usernames
    existed keep working with "owner" (and the new label "admin")."""
    email = str(state.get("owner_email") or state.get("owner_user") or "").strip().lower()
    return {email} if email else set()


def load_system(cur, lock=False):
    cur.execute("SELECT enabled, state, version FROM gpc_system WHERE system_id=1" + (" FOR UPDATE" if lock else ""))
    row = cur.fetchone()
    if not row:
        cur.execute("INSERT INTO gpc_system (system_id, enabled, state, version) VALUES (1, TRUE, %s::jsonb, 1) ON CONFLICT DO NOTHING", (json.dumps(pack_state(DEFAULT_STATE)),))
        return True, dict(DEFAULT_STATE), 1
    return bool(row[0]), unpack_state(row[1]), int(row[2] or 1)


def save_system(cur, state):
    cur.execute("UPDATE gpc_system SET state=%s::jsonb, version=version+1, updated_at=CURRENT_TIMESTAMP WHERE system_id=1 RETURNING version", (json.dumps(pack_state(state)),))
    return int(cur.fetchone()[0])


AGREEMENT_VERSION = "1"
# Must match the wording shown by the frontend. Change both, and the version, together.
AGREEMENT_TEXT = """By accepting phone stock, the agent agrees to:
1. Keep every allocated phone safe and in good condition.
2. Keep serial numbers and stock movements traceable. Do not swap, lend or transfer stock without Admin approval.
3. Record every sale accurately with the correct customer, selling price and payment details.
4. Never sell, conceal, give away or personally use business stock without permission.
5. Earn only the commission assigned to the specific phone sold. Commission belongs to the individual phone, not a flat agent rate.
6. Immediately report loss, damage, theft, disputes or stock discrepancies to the Admin.
7. Return unsold stock and business property when requested or when the working relationship ends.
8. Cooperate with stock counts and account for all phones in your custody and recorded transactions.
Misuse, unexplained shortages, false records or failure to account for stock may lead to deactivation and further action by the business."""
SIGNATURE_PREFIX = "data:image/png;base64,"


def must_sign(cur, state, actor):
    """True only for agents created with sign_required who have not signed yet."""
    if actor.get("kind") != "agent":
        return False
    agent = next((a for a in state.get("agents", []) if str(a.get("id")) == str(actor.get("id"))), None)
    if not agent or not agent.get("sign_required"):
        return False
    cur.execute("SELECT 1 FROM gpc_agreement_signatures WHERE agent_id=%s", (int(actor["id"]),))
    return cur.fetchone() is None


def must_change(state, actor):
    """True while the account still uses a password that someone else set for it."""
    if actor.get("kind") == "owner":
        return bool(state.get("owner_temp"))
    agent = next((a for a in state.get("agents", []) if str(a.get("id")) == str(actor.get("id"))), None)
    return bool(agent and agent.get("temp_pw"))


CHANGE_FIRST = "Set a new password first."


def token_actor():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None, (jsonify({"error": "Authentication required."}), 401)
    try:
        actor = serializer().loads(header[7:].strip(), max_age=TOKEN_MAX_AGE)
        if actor.get("kind") not in ("owner", "agent"):
            raise BadSignature("Invalid actor")
        return actor, None
    except SignatureExpired:
        return None, (jsonify({"error": "Session expired. Please sign in again."}), 401)
    except (BadSignature, TypeError, AttributeError):
        return None, (jsonify({"error": "Invalid session."}), 401)


def require_gpc(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        actor, error = token_actor()
        if error:
            return error
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    enabled, state, version = load_system(cur)
            if not enabled:
                return jsonify({"error": "GPC has been temporarily deactivated by the platform administrator."}), 403
            if actor["kind"] == "agent":
                agent = next((a for a in state.get("agents", []) if str(a.get("id")) == str(actor.get("id"))), None)
                if not agent or not agent.get("on"):
                    return jsonify({"error": "This agent account is deactivated."}), 403
            if must_change(state, actor) and request.endpoint not in ("gpc.get_state", "gpc.change_password"):
                return jsonify({"error": CHANGE_FIRST}), 403
            g.gpc_actor = actor
            return view(*args, **kwargs)
        except Exception:
            current_app.logger.exception("GPC authorization failed")
            return jsonify({"error": "Unable to verify GPC access."}), 500
    return wrapped


def public_state(state, actor=None):
    """Return the same application state but never expose password hashes."""
    out = json.loads(json.dumps(state))
    out["owner"] = None
    out.pop("owner_user", None)
    out.pop("owner_email", None)
    out.pop("owner_name", None)
    if actor and actor.get("kind") == "owner":
        out["admin"] = {"user": state.get("owner_user") or "", "email": state.get("owner_email") or "", "name": state.get("owner_name") or "GPC Admin"}
    out["agents"] = [{k: v for k, v in a.items() if k != "pw"} for a in out.get("agents", [])]
    return out


@bp.get("/api/gpc/status")
def status():
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                enabled, state, version = load_system(cur)
        return jsonify({"enabled": enabled, "initialized": bool(state.get("owner"))}), 200
    except Exception:
        current_app.logger.exception("GPC status failed")
        return jsonify({"error": "GPC is temporarily unavailable."}), 503


@bp.post("/api/gpc/login")
@limiter.limit("5 per minute", key_func=login_rate_limit_key)
def login():
    body = request.get_json(silent=True) or {}
    username = str(body.get("email") or body.get("username") or "").strip().lower()
    password = body.get("password")
    setup = body.get("setup_owner") is True
    if not isinstance(password, str) or len(password) < 8:
        return jsonify({"error": "Password must contain at least 8 characters."}), 400
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                enabled, state, version = load_system(cur, lock=True)
                if not enabled:
                    return jsonify({"error": "GPC is temporarily unavailable."}), 403
                if not state.get("owner"):
                    if not setup:
                        return jsonify({"error": "Set up the admin account first."}), 409
                    email = str(body.get("email") or username).strip().lower()
                    name = str(body.get("name") or "").strip()
                    if not name or not EMAIL_RE.fullmatch(email):
                        return jsonify({"error": "Enter the admin full name and a valid email address."}), 400
                    if any(str(a.get("email") or a.get("user") or "").strip().lower() == email for a in state.get("agents", [])):
                        return jsonify({"error": "That email address is already in use."}), 409
                    state["owner"] = generate_password_hash(password)
                    state["owner_user"] = email
                    state["owner_email"] = email
                    state["owner_name"] = name
                    version = save_system(cur, state)
                    actor = {"kind": "owner"}
                elif setup:
                    return jsonify({"error": "The admin account is already configured."}), 409
                elif username in admin_names(state) and check_password_hash(state.get("owner") or "", password):
                    actor = {"kind": "owner"}
                else:
                    agent = next((a for a in state.get("agents", []) if str(a.get("email") or a.get("user") or "").strip().lower() == username and check_password_hash(a.get("pw") or "", password)), None)
                    if not agent:
                        return jsonify({"error": "Wrong email or password."}), 401
                    if not agent.get("on"):
                        return jsonify({"error": "This account is deactivated. Contact the admin."}), 403
                    actor = {"kind": "agent", "id": agent.get("id")}
                pending = must_sign(cur, state, actor)
                change = must_change(state, actor)
        return jsonify({"status": "success", "token": serializer().dumps(actor), "expires_in": TOKEN_MAX_AGE, "actor": actor, "state": public_state(state, actor), "version": version, "must_sign": pending, "must_change": change}), 200
    except Exception:
        current_app.logger.exception("GPC login failed")
        return jsonify({"error": "Unable to complete sign in."}), 500


def require_owner(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        actor, error = token_actor()
        if error:
            return error
        if actor.get("kind") != "owner":
            return jsonify({"error": "Only the GPC admin can manage agents."}), 403
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    enabled, state, _version = load_system(cur)
            if not enabled:
                return jsonify({"error": "GPC is deactivated."}), 403
            if must_change(state, actor):
                return jsonify({"error": CHANGE_FIRST}), 403
        except Exception:
            current_app.logger.exception("GPC owner authorization failed")
            return jsonify({"error": "Unable to verify GPC access."}), 500
        g.gpc_actor = actor
        return view(*args, **kwargs)
    return wrapped


@bp.post("/api/gpc/agents")
@require_owner
@limiter.limit("20 per hour")
def create_agent():
    body = request.get_json(silent=True) or {}
    name = str(body.get("name") or "").strip()
    phone = str(body.get("phone") or "").strip()
    email = str(body.get("email") or body.get("user") or "").strip().lower()
    password = body.get("password")
    try:
        rate = max(0, int(body.get("rate") or 0))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid commission amount."}), 400
    if not name or not phone or not EMAIL_RE.fullmatch(email):
        return jsonify({"error": "Enter the agent full name, phone and a valid email address."}), 400
    if not isinstance(password, str) or len(password) < 8:
        return jsonify({"error": "Password must contain at least 8 characters."}), 400
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                enabled, state, version = load_system(cur, lock=True)
                if not enabled:
                    return jsonify({"error": "GPC is deactivated."}), 403
                if email in admin_names(state) or any(str(a.get("email") or a.get("user") or "").strip().lower() == email for a in state.get("agents", [])):
                    return jsonify({"error": "That email address is already in use."}), 409
                agent = {"id": int(time.time() * 1000000) + secrets.randbelow(1000), "name": name, "phone": phone,
                         "user": email, "email": email, "pw": generate_password_hash(password), "rate": rate, "on": True, "sign_required": True, "temp_pw": True}
                state.setdefault("agents", []).append(agent)
                version = save_system(cur, state)
        return jsonify({"status": "created", "agent": {k: v for k, v in agent.items() if k != "pw"}, "version": version}), 201
    except Exception:
        current_app.logger.exception("GPC agent creation failed")
        return jsonify({"error": "Unable to create agent."}), 500


@bp.post("/api/gpc/agents/<int:agent_id>/password")
@require_owner
@limiter.limit("20 per hour")
def reset_agent_password(agent_id):
    body = request.get_json(silent=True) or {}
    password = body.get("password")
    if not isinstance(password, str) or len(password) < 8:
        return jsonify({"error": "Password must contain at least 8 characters."}), 400
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                enabled, state, version = load_system(cur, lock=True)
                if not enabled:
                    return jsonify({"error": "GPC is deactivated."}), 403
                agent = next((a for a in state.get("agents", []) if int(a.get("id", -1)) == agent_id), None)
                if not agent:
                    return jsonify({"error": "Agent not found."}), 404
                agent["pw"] = generate_password_hash(password)
                agent["temp_pw"] = True
                version = save_system(cur, state)
        return jsonify({"status": "ok", "version": version}), 200
    except Exception:
        current_app.logger.exception("GPC agent password reset failed")
        return jsonify({"error": "Unable to reset agent password."}), 500


@bp.post("/api/gpc/agreement/sign")
@require_gpc
@limiter.limit("30 per hour")
def sign_agreement():
    actor = g.gpc_actor
    if actor.get("kind") != "agent":
        return jsonify({"error": "Only agents sign the agreement."}), 403
    body = request.get_json(silent=True) or {}
    name = " ".join(str(body.get("name") or "").split())
    signature = body.get("signature")
    if body.get("agreed") is not True:
        return jsonify({"error": "Tick the box to accept the agreement."}), 400
    if not isinstance(signature, str) or not signature.startswith(SIGNATURE_PREFIX) or len(signature) > 200_000:
        return jsonify({"error": "Draw your signature and try again."}), 400
    try:
        if not base64.b64decode(signature[len(SIGNATURE_PREFIX):], validate=True).startswith(b"\x89PNG"):
            raise ValueError("Not a PNG")
    except ValueError:
        return jsonify({"error": "Draw your signature and try again."}), 400
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                _enabled, state, _version = load_system(cur)
                agent = next((a for a in state.get("agents", []) if str(a.get("id")) == str(actor.get("id"))), None)
                if name.lower() != " ".join(str(agent.get("name") or "").split()).lower():
                    return jsonify({"error": "Type your full name exactly as shown on your account."}), 400
                # A signature is never overwritten once recorded.
                cur.execute("INSERT INTO gpc_agreement_signatures (agent_id, signed_name, signature, agreement_version, agreement_text) VALUES (%s, %s, %s, %s, %s) ON CONFLICT (agent_id) DO NOTHING",
                            (int(actor["id"]), name, signature, AGREEMENT_VERSION, AGREEMENT_TEXT))
        return jsonify({"status": "signed"}), 200
    except Exception:
        current_app.logger.exception("GPC agreement signing failed")
        return jsonify({"error": "Unable to save your signature."}), 500


@bp.get("/api/gpc/agreement/signatures")
@require_gpc
def list_signatures():
    """The admin sees every signature; an agent sees only their own."""
    actor = g.gpc_actor
    sql = "SELECT agent_id, signed_name, signature, agreement_version, signed_at FROM gpc_agreement_signatures"
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            if actor["kind"] == "owner":
                cur.execute(sql + " ORDER BY signed_at DESC")
            else:
                cur.execute(sql + " WHERE agent_id=%s", (int(actor["id"]),))
            rows = cur.fetchall()
    return jsonify({"signatures": [{"agent_id": r[0], "name": r[1], "signature": r[2], "version": r[3], "signed_at": r[4].isoformat()} for r in rows]}), 200


@bp.get("/api/gpc/state")
@require_gpc
def get_state():
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            enabled, state, version = load_system(cur)
            pending = must_sign(cur, state, g.gpc_actor)
    return jsonify({"state": public_state(state, g.gpc_actor), "actor": g.gpc_actor, "version": version, "must_sign": pending, "must_change": must_change(state, g.gpc_actor)}), 200


def agent_state_is_safe(old, new, actor):
    """Agents may only mark their allocated phones sold and append their own receipts."""
    aid = str(actor.get("id"))
    if [{k:v for k,v in a.items() if k != "pw"} for a in new.get("agents", [])] != [{k:v for k,v in a.items() if k != "pw"} for a in old.get("agents", [])]:
        return False
    if new.get("pays") != old.get("pays"):
        return False
    old_stock = old.get("stock", [])
    new_stock = new.get("stock", [])
    if len(old_stock) != len(new_stock):
        return False
    for before, after in zip(old_stock, new_stock):
        a, b = dict(before), dict(after)
        a_sold, b_sold = a.pop("sold", None), b.pop("sold", None)
        if a != b or (a_sold != b_sold and (str(before.get("ag")) != aid or b_sold is not True)):
            return False
    old_receipts = old.get("receipts", [])
    new_receipts = new.get("receipts", [])
    if new_receipts[:len(old_receipts)] != old_receipts or len(new_receipts) < len(old_receipts):
        return False
    added_receipts = new_receipts[len(old_receipts):]
    if any(str(r.get("aid")) != aid for r in added_receipts):
        return False
    old_by_id = {str(x.get("id")): x for x in old_stock}
    all_sold_ids = set()
    for receipt in added_receipts:
        items = receipt.get("items", [])
        if not items:
            return False
        try:
            if int(receipt.get("com") or 0) != sum(max(0, int(item.get("commission") or 0)) for item in items):
                return False
        except (TypeError, ValueError):
            return False
        seen_ids = set()
        for item in items:
            sid = str(item.get("sid"))
            before = old_by_id.get(sid)
            sold_stock = next((x for x in new_stock if str(x.get("id")) == sid), None)
            if sid in seen_ids or sid in all_sold_ids or not before or before.get("sold") is True or str(before.get("ag")) != aid:
                return False
            if not sold_stock or str(sold_stock.get("ag")) != aid or sold_stock.get("sold") is not True:
                return False
            try:
                if int(item.get("commission") or 0) != max(0, int(before.get("commission") or 0)):
                    return False
            except (TypeError, ValueError):
                return False
            seen_ids.add(sid)
            all_sold_ids.add(sid)
    changed_to_sold = {str(before.get("id")) for before, after in zip(old_stock, new_stock) if before.get("sold") is not True and after.get("sold") is True}
    if changed_to_sold != all_sold_ids:
        return False
    try:
        if int(new.get("next_no", 1)) < int(old.get("next_no", 1)):
            return False
    except (TypeError, ValueError):
        return False
    return True


@bp.put("/api/gpc/state")
@require_gpc
def put_state():
    incoming = request.get_json(silent=True) or {}
    if not isinstance(incoming, dict):
        return jsonify({"error": "Invalid GPC data."}), 400
    for key, default in DEFAULT_STATE.items():
        if key not in incoming:
            incoming[key] = default
    if not all(isinstance(incoming.get(k), list) for k in ("agents", "stock", "pays", "receipts")):
        return jsonify({"error": "GPC data format is invalid."}), 400
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                enabled, old, version = load_system(cur, lock=True)
                if not enabled:
                    return jsonify({"error": "GPC is deactivated."}), 403
                actor = g.gpc_actor
                if must_sign(cur, old, actor):
                    return jsonify({"error": "Sign the Agent Agreement first."}), 403
                try:
                    client_version = int(incoming.pop("_version"))
                except (TypeError, ValueError, KeyError):
                    return jsonify({"error": "Your GPC session needs a refresh. Reload the page and try again."}), 409
                if client_version != version:
                    return jsonify({"error": "GPC data changed in another session. Refresh the page before saving again."}), 409
                # Credentials are server-managed and never accepted from the browser.
                incoming["owner"] = old.get("owner")
                incoming["owner_user"] = old.get("owner_user")
                incoming["owner_email"] = old.get("owner_email")
                incoming["owner_name"] = old.get("owner_name")
                incoming["owner_temp"] = old.get("owner_temp")
                if actor["kind"] == "agent":
                    if not agent_state_is_safe(old, incoming, actor):
                        return jsonify({"error": "Agents can only record their own sales."}), 403
                    # The public state omits credential hashes. Restore the canonical
                    # server copy before saving an agent's sales update.
                    incoming["agents"] = old.get("agents", [])
                else:
                    # Only server-created agents may exist. Keep each credential hash
                    # from the database; client-submitted password fields are ignored.
                    old_agents = {str(a.get("id")): a for a in old.get("agents", [])}
                    merged_agents = []
                    for agent in incoming["agents"]:
                        existing = old_agents.get(str(agent.get("id")))
                        if existing:
                            clean_agent = dict(agent)
                            clean_agent["pw"] = existing.get("pw")
                            clean_agent["temp_pw"] = existing.get("temp_pw")
                            merged_agents.append(clean_agent)
                    incoming["agents"] = merged_agents
                    new_version = save_system(cur, incoming)
                if actor["kind"] == "agent":
                    new_version = save_system(cur, incoming)
        return jsonify({"status": "saved", "version": new_version}), 200
    except Exception:
        current_app.logger.exception("GPC state save failed")
        return jsonify({"error": "Unable to save GPC data."}), 500


@bp.post("/api/gpc/password")
@require_gpc
@limiter.limit("10 per hour", key_func=lambda: request.headers.get("Authorization", ""))
def change_password():
    """Replace a temporary password with one only the account holder knows."""
    actor = g.gpc_actor
    password = (request.get_json(silent=True) or {}).get("password")
    if not isinstance(password, str) or len(password) < 8:
        return jsonify({"error": "Password must contain at least 8 characters."}), 400
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                _enabled, state, version = load_system(cur, lock=True)
                if not must_change(state, actor):
                    return jsonify({"error": "There is no temporary password to replace."}), 409
                agent = None
                if actor["kind"] == "agent":
                    agent = next(a for a in state.get("agents", []) if str(a.get("id")) == str(actor.get("id")))
                if check_password_hash((agent["pw"] if agent else state.get("owner")) or "", password):
                    return jsonify({"error": "Choose a password different from the temporary one."}), 400
                if agent:
                    agent["pw"] = generate_password_hash(password)
                    agent["temp_pw"] = False
                else:
                    state["owner"] = generate_password_hash(password)
                    state["owner_temp"] = False
                version = save_system(cur, state)
        return jsonify({"status": "ok", "version": version}), 200
    except Exception:
        current_app.logger.exception("GPC password change failed")
        return jsonify({"error": "Unable to change password."}), 500


@bp.post("/api/gpc/admin/profile")
@require_owner
def update_admin_profile():
    body = request.get_json(silent=True) or {}
    name = str(body.get("name") or "").strip()
    email = str(body.get("email") or "").strip().lower()
    if not name or not EMAIL_RE.fullmatch(email):
        return jsonify({"error": "Enter a full name and valid email address."}), 400
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                enabled, state, version = load_system(cur, lock=True)
                if not enabled:
                    return jsonify({"error": "GPC is deactivated."}), 403
                if any(str(a.get("email") or a.get("user") or "").strip().lower() == email for a in state.get("agents", [])):
                    return jsonify({"error": "That email address is already in use."}), 409
                state["owner_name"] = name
                state["owner_user"] = email
                state["owner_email"] = email
                version = save_system(cur, state)
        return jsonify({"status": "ok", "version": version}), 200
    except Exception:
        current_app.logger.exception("GPC admin profile update failed")
        return jsonify({"error": "Unable to update admin profile."}), 500
