"""
routes/sales.py — GDMR Connect
================================
Sales Activity & Field Visit Management.

Sales people record leads, schedule client appointments, check in / out of client sites with GPS + a live selfie,
submit meeting reports and manage follow-ups. Managers monitor their team, review reports and approve geofence
exceptions. Admins / owners configure the module (geofence radius, mandatory selfie / report, targets, retention) and
see the audit trail.

Access: employees see only their own records, managers their team (department / direct reports / headed departments),
admins & owners (and holders of a "sales" access grant) see everything.

Check-in / check-out records are append-only for employees. Corrections go through an authorised amendment (manager /
admin, with a reason) that keeps the before / after values.
"""
import math
import re
import threading
from datetime import datetime, timezone, timedelta

import requests
from bson import ObjectId
from flask import Blueprint, request, jsonify

from config import IST, DEMO_MODE
from database import (
    users_col, sales_leads_col, sales_appointments_col, sales_visits_col, sales_followups_col,
    sales_settings_col, sales_audit_col, sales_notifs_col, sales_consents_col,
)
from decorators import token_required
from helpers import _is_admin, _has_module_grant, _team_ids_incl_dept_head, _today_ist, is_offboarded
from utils import send_email

bp = Blueprint("sales", __name__)

LEAD_SOURCES = ["Direct Visit", "Reference", "Cold Calling", "Social Media", "Website Enquiry",
                "Existing Client Reference", "Networking", "Other"]
LEAD_STATUSES = ["New Lead", "Contacted", "Interested", "Appointment Scheduled", "Proposal Shared",
                 "Negotiation", "Converted", "Lost", "On Hold"]
MEETING_TYPES = ["New Business Meeting", "Existing Client Meeting", "Follow-up Meeting", "Proposal Discussion",
                 "Product/Service Presentation", "Negotiation", "Other"]
OUTCOMES = ["Successful – Business Opportunity Identified", "Interested – Further Discussion Required",
            "Proposal Requested", "Follow-up Required", "Not Interested", "Meeting Cancelled",
            "Client Unavailable", "Other"]
INTEREST_LEVELS = ["Hot", "Warm", "Cold"]

DEFAULT_CFG = {
    "geofence_radius_m": 150,          # acceptable distance between the client location and the check-in point
    "require_selfie": True,
    "require_report": True,            # a visit is not "Submitted" until the meeting report is in
    "email_notifications": True,
    "retention_days": 365,             # selfies / evidence older than this are purged
    "target_leads_per_month": 20,
    "target_meetings_per_month": 15,
    "targets_by_user": {},             # {user_id: {"leads": n, "meetings": n}}
    "consent_text": ("To record field visits, GDMR Connect collects your GPS location, the time and a live selfie at "
                     "check-in and check-out. This is used only to verify client visits and is visible to you, your "
                     "reporting manager and HR / Admin. Records are kept for the retention period set by HR."),
}


# ── small helpers ────────────────────────────────────────────────────────────

def _uid(u):
    return str(u["_id"])


def _now():
    return datetime.now(timezone.utc)


def _today():
    return _today_ist().isoformat()


def _s(v, n=500):
    return str(v or "").strip()[:n]


def _date(v):
    try:
        return datetime.strptime(str(v)[:10], "%Y-%m-%d").date()
    except (ValueError, TypeError):
        return None


def _time(v):
    return str(v) if re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(v or "")) else None


def _num(v):
    try:
        f = float(v)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError):
        return None


def _digits(p):
    d = re.sub(r"\D", "", str(p or ""))
    return d[-9:]


def _clean(o):
    """Make a Mongo document JSON-safe."""
    if isinstance(o, dict):
        return {k: _clean(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_clean(v) for v in o]
    if isinstance(o, ObjectId):
        return str(o)
    if isinstance(o, datetime):
        if o.tzinfo is None:
            o = o.replace(tzinfo=timezone.utc)
        return o.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return o


def _out(doc, hide_media=False):
    d = _clean(dict(doc))
    d["id"] = d.pop("_id")
    if hide_media:
        d = _strip_media(d)
    return d


def _strip_media(v):
    """List views never carry photo links; only the authorised detail view does."""
    ci = v.get("checkin") or {}
    v["has_selfie"] = bool(ci.get("selfie_url"))
    if ci:
        ci.pop("selfie_url", None)
    v["evidence_count"] = len(v.get("evidence") or [])
    v.pop("evidence", None)
    return v


def _cfg():
    doc = sales_settings_col.find_one({"_id": "cfg"}) or {}
    cfg = dict(DEFAULT_CFG)
    cfg.update({k: v for k, v in doc.items() if k != "_id"})
    return cfg


def _name(u):
    return (u or {}).get("name") or (u or {}).get("email") or "Employee"


def _audit(user, action, entity, ref="", detail=None):
    try:
        sales_audit_col.insert_one({"at": _now(), "user_id": _uid(user), "user_name": _name(user), "role": user.get("role"),
                                    "action": action, "entity": entity, "ref": str(ref), "detail": detail or {}})
    except Exception:
        pass


# ── access scope ─────────────────────────────────────────────────────────────

def _scope(user):
    """None = everyone (admin / owner / sales grant); otherwise the set of user ids this person may see."""
    if _is_admin(user) or _has_module_grant(user, "sales"):
        return None
    ids = {_uid(user)}
    if user.get("role") == "manager":
        ids |= set(_team_ids_incl_dept_head(user))
    return ids


def _owner_q(scope, extra=None):
    ids = scope
    if extra is not None:
        ids = set(extra) if scope is None else (set(extra) & scope)
    return {} if ids is None else {"owner_id": {"$in": list(ids)}}


def _can(user, owner_id):
    sc = _scope(user)
    return sc is None or owner_id in sc


def _is_reviewer(user, owner_id):
    """Manager of this person (or admin) — someone other than the owner who may review / amend."""
    return owner_id != _uid(user) and _can(user, owner_id) and (user.get("role") in ("manager", "admin", "owner") or _has_module_grant(user, "sales"))


def _managers_of(owner):
    """Who is told about this person's activity: their direct manager, else department managers, else admins/owners."""
    out = {}
    mid = owner.get("manager_id")
    if mid:
        try:
            m = users_col.find_one({"_id": ObjectId(mid)})
            if m and not is_offboarded(m):
                out[_uid(m)] = m
        except Exception:
            pass
    if not out:
        depts = owner.get("department")
        depts = depts if isinstance(depts, list) else ([depts] if depts else [])
        if depts:
            for m in users_col.find({"role": "manager", "department": {"$in": depts}}):
                if _uid(m) != _uid(owner) and not is_offboarded(m):
                    out[_uid(m)] = m
    if not out:
        for m in users_col.find({"role": {"$in": ["admin", "owner"]}}):
            if _uid(m) != _uid(owner):
                out[_uid(m)] = m
    return list(out.values())


def _notify(users, title, body, kind, ref="", email=True):
    """In-app notification (+ email when enabled). `users` = user docs."""
    cfg = _cfg()
    for u in users:
        try:
            sales_notifs_col.insert_one({"user_id": _uid(u), "title": title, "body": body, "kind": kind, "ref": str(ref),
                                         "created_at": _now(), "read": False})
            if email and cfg.get("email_notifications") and u.get("email"):
                threading.Thread(target=send_email, args=(u["email"], title, f"Hello {_name(u)},\n\n{body}\n\nOpen GDMR Connect → Sales Activity to see the details."), daemon=True).start()
        except Exception:
            pass


# ── location helpers ─────────────────────────────────────────────────────────

def _haversine_m(lat1, lng1, lat2, lng2):
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _reverse_geocode(lat, lng):
    """Approximate address for a GPS point (OpenStreetMap Nominatim). Best effort — empty string on any failure."""
    if DEMO_MODE:
        return ""
    try:
        r = requests.get("https://nominatim.openstreetmap.org/reverse",
                         params={"format": "jsonv2", "lat": lat, "lon": lng, "zoom": 18},
                         headers={"User-Agent": "GDMR-Connect-Field-Visits/1.0"}, timeout=3)
        if r.ok:
            return _s((r.json() or {}).get("display_name"), 300)
    except Exception:
        pass
    return ""


def _gps(d, prefix=""):
    """Read a GPS fix from a request body. Returns dict or None when not usable."""
    lat, lng = _num(d.get(prefix + "lat")), _num(d.get(prefix + "lng"))
    if lat is None or lng is None or not (-90 <= lat <= 90 and -180 <= lng <= 180):
        return None
    acc = _num(d.get(prefix + "accuracy"))
    ts = d.get(prefix + "gps_ts")
    return {"lat": lat, "lng": lng, "accuracy": acc, "gps_ts": _s(ts, 40) or None}


def _upload_image(data_url, folder):
    if not isinstance(data_url, str) or not data_url.startswith("data:image/"):
        return None
    if len(data_url) > 8 * 1024 * 1024:
        raise ValueError("Image is too large (max about 6 MB).")
    import cloudinary.uploader
    res = cloudinary.uploader.upload(data_url, folder=folder)
    return res.get("secure_url")


# ── consent + settings ───────────────────────────────────────────────────────

@bp.route("/api/sales/me", methods=["GET"])
@token_required
def sales_me():
    u = request.user
    cfg = _cfg()
    consent = sales_consents_col.find_one({"user_id": _uid(u)})
    sc = _scope(u)
    return jsonify({
        "user_id": _uid(u), "role": u.get("role"), "is_admin": _is_admin(u), "can_review": u.get("role") in ("manager", "admin", "owner") or _has_module_grant(u, "sales"),
        "sees_all": sc is None,
        "consented": bool(consent), "consent_text": cfg["consent_text"],
        "config": {k: cfg[k] for k in ("geofence_radius_m", "require_selfie", "require_report", "retention_days", "target_leads_per_month", "target_meetings_per_month")},
        "lists": {"sources": LEAD_SOURCES, "lead_statuses": LEAD_STATUSES, "meeting_types": MEETING_TYPES, "outcomes": OUTCOMES, "interest": INTEREST_LEVELS},
    }), 200


@bp.route("/api/sales/consent", methods=["POST"])
@token_required
def sales_consent():
    u = request.user
    sales_consents_col.update_one({"user_id": _uid(u)}, {"$set": {"user_id": _uid(u), "name": _name(u), "accepted_at": _now(), "text": _cfg()["consent_text"]}}, upsert=True)
    _audit(u, "consent", "user", _uid(u))
    return jsonify({"consented": True}), 200


@bp.route("/api/sales/settings", methods=["GET", "PUT"])
@token_required
def sales_settings():
    u = request.user
    if request.method == "GET":
        if not _is_admin(u):
            return jsonify({"message": "Admins only."}), 403
        return jsonify(_cfg()), 200
    if not _is_admin(u):
        return jsonify({"message": "Only HR / Admin can change these settings."}), 403
    d = request.get_json(silent=True) or {}
    upd = {}
    if "geofence_radius_m" in d:
        r = _num(d["geofence_radius_m"])
        if r is None or not (10 <= r <= 5000):
            return jsonify({"message": "Geofence radius must be between 10 and 5000 metres."}), 400
        upd["geofence_radius_m"] = int(r)
    for k in ("require_selfie", "require_report", "email_notifications"):
        if k in d:
            upd[k] = bool(d[k])
    for k, lo, hi in (("retention_days", 30, 3650), ("target_leads_per_month", 0, 10000), ("target_meetings_per_month", 0, 10000)):
        if k in d:
            n = _num(d[k])
            if n is None or not (lo <= n <= hi):
                return jsonify({"message": f"{k.replace('_', ' ').capitalize()} must be between {lo} and {hi}."}), 400
            upd[k] = int(n)
    if "consent_text" in d:
        t = _s(d["consent_text"], 2000)
        if len(t) < 20:
            return jsonify({"message": "Consent text is too short."}), 400
        upd["consent_text"] = t
    if isinstance(d.get("targets_by_user"), dict):
        upd["targets_by_user"] = {str(k): {"leads": int(_num(v.get("leads")) or 0), "meetings": int(_num(v.get("meetings")) or 0)}
                                  for k, v in d["targets_by_user"].items() if isinstance(v, dict)}
    if upd:
        sales_settings_col.update_one({"_id": "cfg"}, {"$set": upd}, upsert=True)
        _audit(u, "settings_update", "settings", "cfg", {k: v for k, v in upd.items() if k != "consent_text"})
    return jsonify(_cfg()), 200


@bp.route("/api/sales/audit", methods=["GET"])
@token_required
def sales_audit_log():
    if not _is_admin(request.user):
        return jsonify({"message": "Admins only."}), 403
    q = {}
    if request.args.get("entity"):
        q["entity"] = request.args["entity"]
    if request.args.get("user_id"):
        q["user_id"] = request.args["user_id"]
    rows = list(sales_audit_col.find(q).sort("at", -1).limit(min(int(request.args.get("limit", 200) or 200), 500)))
    return jsonify([_out(r) for r in rows]), 200


# ── people (for assigning / filtering) ───────────────────────────────────────

@bp.route("/api/sales/people", methods=["GET"])
@token_required
def sales_people():
    sc = _scope(request.user)
    q = {} if sc is None else {"_id": {"$in": [ObjectId(i) for i in sc]}}
    out = []
    for u in users_col.find(q, {"name": 1, "department": 1, "role": 1, "resignation": 1, "manager_id": 1}):
        if is_offboarded(u):
            continue
        out.append({"id": _uid(u), "name": _name(u), "department": u.get("department") if not isinstance(u.get("department"), list) else ", ".join(u["department"]), "role": u.get("role"), "manager_id": u.get("manager_id")})
    out.sort(key=lambda x: (x["name"] or "").lower())
    return jsonify(out), 200


# ── leads ────────────────────────────────────────────────────────────────────

LEAD_REQ = [("company", "Lead / Company name"), ("contact_person", "Contact person"), ("phone", "Contact number"), ("email", "Email address"),
            ("location", "Company location"), ("industry", "Business / Industry type"), ("source", "Source of lead"),
            ("product_interest", "Product / Service interested in"), ("description", "Lead description"), ("requirement", "Initial requirement / enquiry")]


def _lead_hist(user, action, remarks=""):
    return {"at": _now(), "by": _uid(user), "by_name": _name(user), "action": action, "remarks": _s(remarks, 600)}


@bp.route("/api/sales/leads", methods=["POST"])
@token_required
def lead_create():
    u = request.user
    d = request.get_json(silent=True) or {}
    for k, label in LEAD_REQ:
        if not _s(d.get(k)):
            return jsonify({"message": f"{label} is required."}), 400
    if "@" not in _s(d.get("email")) or "." not in _s(d.get("email")).split("@")[-1]:
        return jsonify({"message": "Enter a valid email address."}), 400
    if len(_digits(d.get("phone"))) < 7:
        return jsonify({"message": "Enter a valid contact number."}), 400
    if d.get("source") not in LEAD_SOURCES:
        return jsonify({"message": "Choose a valid lead source."}), 400
    status = d.get("status") or "New Lead"
    if status not in LEAD_STATUSES:
        return jsonify({"message": "Choose a valid lead status."}), 400
    ld = _date(d.get("lead_date")) or _today_ist()

    # duplicate protection: same phone, or same company at the same location
    ph = _digits(d.get("phone"))
    comp = _s(d.get("company")).lower()
    loc = _s(d.get("location")).lower()
    dup = None
    for cand in sales_leads_col.find({"$or": [{"phone_key": ph}, {"company_key": comp}]}):
        if cand.get("phone_key") == ph or (cand.get("company_key") == comp and (cand.get("location") or "").strip().lower() == loc):
            dup = cand
            break
    if dup:
        return jsonify({"message": f"A lead for this {'number' if dup.get('phone_key') == ph else 'company'} already exists ({dup.get('company')}, handled by {dup.get('owner_name')}).",
                        "duplicate": {"id": str(dup["_id"]), "company": dup.get("company"), "owner_name": dup.get("owner_name"), "status": dup.get("status")}}), 409

    doc = {k: _s(d.get(k), 1000) for k, _ in LEAD_REQ}
    doc.update({"lead_date": ld.isoformat(), "status": status, "phone_key": ph, "company_key": comp,
                "owner_id": _uid(u), "owner_name": _name(u), "created_by": _uid(u), "created_by_name": _name(u),
                "created_at": _now(), "created_date": _today(), "updated_at": _now(),
                "history": [_lead_hist(u, "Lead created", f"Status: {status}")]})
    res = sales_leads_col.insert_one(doc)
    _audit(u, "create", "lead", res.inserted_id, {"company": doc["company"]})
    return jsonify({"id": str(res.inserted_id), "message": "Lead added."}), 201


@bp.route("/api/sales/leads", methods=["GET"])
@token_required
def lead_list():
    u = request.user
    q = _owner_q(_scope(u), [request.args["owner_id"]] if request.args.get("owner_id") else None)
    if request.args.get("status"):
        q["status"] = request.args["status"]
    if request.args.get("q"):
        rx = {"$regex": re.escape(request.args["q"]), "$options": "i"}
        q["$or"] = [{"company": rx}, {"contact_person": rx}, {"phone": rx}, {"location": rx}]
    rows = list(sales_leads_col.find(q).sort("created_at", -1).limit(500))
    out = []
    for r in rows:
        o = _out(r)
        o.pop("phone_key", None); o.pop("company_key", None)
        o["history"] = o.get("history", [])[-1:]            # list view: just the latest event
        out.append(o)
    return jsonify(out), 200


@bp.route("/api/sales/leads/<lid>", methods=["GET", "PUT"])
@token_required
def lead_one(lid):
    u = request.user
    try:
        lead = sales_leads_col.find_one({"_id": ObjectId(lid)})
    except Exception:
        lead = None
    if not lead or not _can(u, lead["owner_id"]):
        return jsonify({"message": "Lead not found."}), 404
    if request.method == "GET":
        o = _out(lead); o.pop("phone_key", None); o.pop("company_key", None)
        o["followups"] = [_fu_out(f) for f in sales_followups_col.find({"lead_id": lid}).sort("due_date", 1)]
        o["appointments"] = [_out(a) for a in sales_appointments_col.find({"lead_id": lid}).sort("date", -1)]
        return jsonify(o), 200
    # edit details (owner, or reviewer)
    if lead["owner_id"] != _uid(u) and not _is_reviewer(u, lead["owner_id"]):
        return jsonify({"message": "You can only edit your own leads."}), 403
    d = request.get_json(silent=True) or {}
    upd = {}
    for k in ("contact_person", "email", "location", "industry", "product_interest", "description", "requirement"):
        if k in d:
            if not _s(d[k]):
                return jsonify({"message": f"{k.replace('_', ' ').capitalize()} cannot be empty."}), 400
            upd[k] = _s(d[k], 1000)
    if "phone" in d:
        if len(_digits(d["phone"])) < 7:
            return jsonify({"message": "Enter a valid contact number."}), 400
        other = sales_leads_col.find_one({"phone_key": _digits(d["phone"]), "_id": {"$ne": lead["_id"]}})
        if other:
            return jsonify({"message": f"Another lead already uses this number ({other.get('company')})."}), 409
        upd["phone"] = _s(d["phone"], 40); upd["phone_key"] = _digits(d["phone"])
    if not upd:
        return jsonify({"message": "Nothing to update."}), 400
    upd["updated_at"] = _now()
    sales_leads_col.update_one({"_id": lead["_id"]}, {"$set": upd, "$push": {"history": _lead_hist(u, "Details updated", ", ".join(k for k in upd if k not in ("updated_at", "phone_key")))}})
    _audit(u, "update", "lead", lid, {"fields": [k for k in upd if k != "updated_at"]})
    return jsonify({"message": "Lead updated."}), 200


@bp.route("/api/sales/leads/<lid>/status", methods=["POST"])
@token_required
def lead_status(lid):
    u = request.user
    try:
        lead = sales_leads_col.find_one({"_id": ObjectId(lid)})
    except Exception:
        lead = None
    if not lead or not _can(u, lead["owner_id"]):
        return jsonify({"message": "Lead not found."}), 404
    d = request.get_json(silent=True) or {}
    st = d.get("status")
    if st not in LEAD_STATUSES:
        return jsonify({"message": "Choose a valid status."}), 400
    remarks = _s(d.get("remarks"), 600)
    if not remarks:
        return jsonify({"message": "Remarks are required when you change the status."}), 400
    sales_leads_col.update_one({"_id": lead["_id"]}, {"$set": {"status": st, "updated_at": _now()},
                                                      "$push": {"history": _lead_hist(u, f"Status: {lead.get('status')} → {st}", remarks)}})
    _audit(u, "status", "lead", lid, {"from": lead.get("status"), "to": st})
    return jsonify({"message": "Status updated."}), 200


@bp.route("/api/sales/leads/<lid>/note", methods=["POST"])
@token_required
def lead_note(lid):
    u = request.user
    try:
        lead = sales_leads_col.find_one({"_id": ObjectId(lid)})
    except Exception:
        lead = None
    if not lead or not _can(u, lead["owner_id"]):
        return jsonify({"message": "Lead not found."}), 404
    t = _s((request.get_json(silent=True) or {}).get("text"), 600)
    if not t:
        return jsonify({"message": "Write a note first."}), 400
    sales_leads_col.update_one({"_id": lead["_id"]}, {"$push": {"history": _lead_hist(u, "Note" if lead["owner_id"] == _uid(u) else "Manager remark", t)}, "$set": {"updated_at": _now()}})
    return jsonify({"message": "Note added."}), 200


@bp.route("/api/sales/leads/<lid>/assign", methods=["POST"])
@token_required
def lead_assign(lid):
    u = request.user
    if not (u.get("role") in ("manager", "admin", "owner") or _has_module_grant(u, "sales")):
        return jsonify({"message": "Only managers and admins can assign leads."}), 403
    try:
        lead = sales_leads_col.find_one({"_id": ObjectId(lid)})
    except Exception:
        lead = None
    if not lead or not _can(u, lead["owner_id"]):
        return jsonify({"message": "Lead not found."}), 404
    to = str((request.get_json(silent=True) or {}).get("user_id") or "")
    if not to or not _can(u, to):
        return jsonify({"message": "Choose someone from your team."}), 400
    try:
        target = users_col.find_one({"_id": ObjectId(to)})
    except Exception:
        target = None
    if not target or is_offboarded(target):
        return jsonify({"message": "That person is not available."}), 400
    sales_leads_col.update_one({"_id": lead["_id"]}, {"$set": {"owner_id": to, "owner_name": _name(target), "updated_at": _now()},
                                                      "$push": {"history": _lead_hist(u, f"Assigned to {_name(target)}")}})
    _audit(u, "assign", "lead", lid, {"to": to})
    if to != _uid(u):
        _notify([target], f"Lead assigned: {lead.get('company')}", f"{_name(u)} assigned the lead \"{lead.get('company')}\" to you.", "lead_assigned", lid)
    return jsonify({"message": f"Assigned to {_name(target)}."}), 200


# ── appointments ─────────────────────────────────────────────────────────────

APPT_REQ = [("company", "Client / company name"), ("contact_person", "Contact person"), ("phone", "Contact number"), ("location", "Meeting location"), ("purpose", "Purpose of meeting")]


def _appt_state(a):
    st = a.get("status")
    if st in ("Scheduled", "Rescheduled") and a.get("date") and a["date"] < _today():
        return "Missed"
    return st


def _appt_out(a):
    o = _out(a)
    o["state"] = _appt_state(a)
    return o


@bp.route("/api/sales/appointments", methods=["POST"])
@token_required
def appt_create():
    u = request.user
    d = request.get_json(silent=True) or {}
    for k, label in APPT_REQ:
        if not _s(d.get(k)):
            return jsonify({"message": f"{label} is required."}), 400
    dt = _date(d.get("date"))
    tm = _time(d.get("time"))
    if not dt:
        return jsonify({"message": "Choose the meeting date."}), 400
    if dt < _today_ist():
        return jsonify({"message": "The meeting date cannot be in the past."}), 400
    if not tm:
        return jsonify({"message": "Choose the meeting time."}), 400
    if d.get("meeting_type") not in MEETING_TYPES:
        return jsonify({"message": "Choose the meeting type."}), 400
    lead_id = _s(d.get("lead_id"), 40) or None
    if lead_id:
        try:
            lead = sales_leads_col.find_one({"_id": ObjectId(lead_id)})
        except Exception:
            lead = None
        if not lead or not _can(u, lead["owner_id"]):
            return jsonify({"message": "That lead was not found."}), 400
    lat, lng = _num(d.get("client_lat")), _num(d.get("client_lng"))
    doc = {"company": _s(d["company"], 200), "contact_person": _s(d["contact_person"], 120), "phone": _s(d["phone"], 40),
           "location": _s(d["location"], 300), "purpose": _s(d["purpose"], 500), "meeting_type": d["meeting_type"],
           "remarks": _s(d.get("remarks"), 600), "date": dt.isoformat(), "time": tm, "lead_id": lead_id,
           "client_lat": lat if lat is not None and -90 <= lat <= 90 else None, "client_lng": lng if lng is not None and -180 <= lng <= 180 else None,
           "status": "Scheduled", "owner_id": _uid(u), "owner_name": _name(u), "created_at": _now(), "created_date": _today(),
           "history": [{"at": _now(), "by": _name(u), "action": "Scheduled"}], "reminded": False}
    res = sales_appointments_col.insert_one(doc)
    if lead_id and lead.get("status") in ("New Lead", "Contacted", "Interested"):
        sales_leads_col.update_one({"_id": lead["_id"]}, {"$set": {"status": "Appointment Scheduled", "updated_at": _now()}, "$push": {"history": _lead_hist(u, "Appointment scheduled", f"{dt} {tm}")}})
    _audit(u, "create", "appointment", res.inserted_id, {"company": doc["company"], "date": doc["date"]})
    _notify(_managers_of(u), f"New appointment: {doc['company']}", f"{_name(u)} scheduled a {doc['meeting_type']} with {doc['company']} on {doc['date']} at {tm} ({doc['location']}).", "appt_new", res.inserted_id)
    return jsonify({"id": str(res.inserted_id), "message": "Appointment scheduled."}), 201


@bp.route("/api/sales/appointments", methods=["GET"])
@token_required
def appt_list():
    u = request.user
    q = _owner_q(_scope(u), [request.args["owner_id"]] if request.args.get("owner_id") else None)
    fr, to = request.args.get("from"), request.args.get("to")
    if fr or to:
        q["date"] = {}
        if fr: q["date"]["$gte"] = fr
        if to: q["date"]["$lte"] = to
    if request.args.get("status"):
        q["status"] = request.args["status"]
    rows = [_appt_out(a) for a in sales_appointments_col.find(q).sort([("date", 1), ("time", 1)]).limit(800)]
    if request.args.get("state"):
        rows = [r for r in rows if r["state"] == request.args["state"]]
    return jsonify(rows), 200


def _own_appt(u, aid):
    try:
        a = sales_appointments_col.find_one({"_id": ObjectId(aid)})
    except Exception:
        a = None
    return a if a and _can(u, a["owner_id"]) else None


@bp.route("/api/sales/appointments/<aid>/reschedule", methods=["POST"])
@token_required
def appt_reschedule(aid):
    u = request.user
    a = _own_appt(u, aid)
    if not a:
        return jsonify({"message": "Appointment not found."}), 404
    if a["owner_id"] != _uid(u) and not _is_reviewer(u, a["owner_id"]):
        return jsonify({"message": "Not allowed."}), 403
    if a["status"] not in ("Scheduled", "Rescheduled"):
        return jsonify({"message": f"A {a['status'].lower()} appointment cannot be rescheduled."}), 400
    d = request.get_json(silent=True) or {}
    dt, tm, reason = _date(d.get("date")), _time(d.get("time")), _s(d.get("reason"), 500)
    if not reason:
        return jsonify({"message": "A reason is required to reschedule."}), 400
    if not dt or dt < _today_ist() or not tm:
        return jsonify({"message": "Choose a valid new date (not in the past) and time."}), 400
    sales_appointments_col.update_one({"_id": a["_id"]}, {"$set": {"date": dt.isoformat(), "time": tm, "status": "Rescheduled", "reminded": False},
                                                          "$inc": {"reschedules": 1},
                                                          "$push": {"history": {"at": _now(), "by": _name(u), "action": f"Rescheduled {a['date']} {a['time']} → {dt} {tm}", "reason": reason}}})
    _audit(u, "reschedule", "appointment", aid, {"reason": reason})
    owner = users_col.find_one({"_id": ObjectId(a["owner_id"])}) or u
    _notify(_managers_of(owner), f"Appointment rescheduled: {a['company']}", f"{_name(u)} moved the meeting with {a['company']} to {dt} {tm}. Reason: {reason}", "appt_resched", aid)
    return jsonify({"message": "Appointment rescheduled."}), 200


@bp.route("/api/sales/appointments/<aid>/cancel", methods=["POST"])
@token_required
def appt_cancel(aid):
    u = request.user
    a = _own_appt(u, aid)
    if not a:
        return jsonify({"message": "Appointment not found."}), 404
    if a["owner_id"] != _uid(u) and not _is_reviewer(u, a["owner_id"]):
        return jsonify({"message": "Not allowed."}), 403
    if a["status"] not in ("Scheduled", "Rescheduled"):
        return jsonify({"message": f"A {a['status'].lower()} appointment cannot be cancelled."}), 400
    reason = _s((request.get_json(silent=True) or {}).get("reason"), 500)
    if not reason:
        return jsonify({"message": "A reason is required to cancel."}), 400
    sales_appointments_col.update_one({"_id": a["_id"]}, {"$set": {"status": "Cancelled", "cancel_reason": reason},
                                                          "$push": {"history": {"at": _now(), "by": _name(u), "action": "Cancelled", "reason": reason}}})
    _audit(u, "cancel", "appointment", aid, {"reason": reason})
    owner = users_col.find_one({"_id": ObjectId(a["owner_id"])}) or u
    _notify(_managers_of(owner), f"Appointment cancelled: {a['company']}", f"{_name(u)} cancelled the meeting with {a['company']} ({a['date']} {a['time']}). Reason: {reason}", "appt_cancel", aid)
    return jsonify({"message": "Appointment cancelled."}), 200


# ── follow-ups ───────────────────────────────────────────────────────────────

def _fu_out(f):
    o = _out(f)
    o["overdue"] = f.get("status") == "Open" and f.get("due_date", "9999") < _today()
    return o


@bp.route("/api/sales/followups", methods=["POST"])
@token_required
def fu_create():
    u = request.user
    d = request.get_json(silent=True) or {}
    due = _date(d.get("due_date"))
    note = _s(d.get("note"), 600)
    if not due or due < _today_ist():
        return jsonify({"message": "Choose a follow-up date (today or later)."}), 400
    if not note:
        return jsonify({"message": "Say what the follow-up is about."}), 400
    lead_id, client = _s(d.get("lead_id"), 40) or None, _s(d.get("client"), 200)
    if lead_id:
        try:
            lead = sales_leads_col.find_one({"_id": ObjectId(lead_id)})
        except Exception:
            lead = None
        if not lead or not _can(u, lead["owner_id"]):
            return jsonify({"message": "That lead was not found."}), 400
        client = client or lead.get("company", "")
    if not client:
        return jsonify({"message": "Pick a lead or enter the client name."}), 400
    doc = {"lead_id": lead_id, "client": client, "due_date": due.isoformat(), "note": note, "status": "Open",
           "owner_id": _uid(u), "owner_name": _name(u), "created_at": _now(), "source": "manual"}
    res = sales_followups_col.insert_one(doc)
    if lead_id:
        sales_leads_col.update_one({"_id": ObjectId(lead_id)}, {"$push": {"history": _lead_hist(u, "Follow-up planned", f"{due}: {note}")}})
    _audit(u, "create", "followup", res.inserted_id)
    return jsonify({"id": str(res.inserted_id), "message": "Follow-up added."}), 201


@bp.route("/api/sales/followups", methods=["GET"])
@token_required
def fu_list():
    u = request.user
    q = _owner_q(_scope(u), [request.args["owner_id"]] if request.args.get("owner_id") else None)
    flt = request.args.get("filter")                     # open | overdue | done | all
    if flt == "done":
        q["status"] = "Done"
    elif flt in ("open", "overdue", None, ""):
        q["status"] = "Open"
        if flt == "overdue":
            q["due_date"] = {"$lt": _today()}
    rows = [_fu_out(f) for f in sales_followups_col.find(q).sort("due_date", 1).limit(500)]
    return jsonify(rows), 200


@bp.route("/api/sales/followups/<fid>/complete", methods=["POST"])
@token_required
def fu_complete(fid):
    u = request.user
    try:
        f = sales_followups_col.find_one({"_id": ObjectId(fid)})
    except Exception:
        f = None
    if not f or not _can(u, f["owner_id"]):
        return jsonify({"message": "Follow-up not found."}), 404
    if f["owner_id"] != _uid(u):
        return jsonify({"message": "Only the owner can complete a follow-up."}), 403
    if f["status"] != "Open":
        return jsonify({"message": "Already completed."}), 400
    outcome = _s((request.get_json(silent=True) or {}).get("outcome"), 600)
    if not outcome:
        return jsonify({"message": "Write the outcome of this follow-up."}), 400
    sales_followups_col.update_one({"_id": f["_id"]}, {"$set": {"status": "Done", "outcome": outcome, "completed_at": _now(), "completed_date": _today()}})
    if f.get("lead_id"):
        sales_leads_col.update_one({"_id": ObjectId(f["lead_id"])}, {"$push": {"history": _lead_hist(u, "Follow-up done", outcome)}})
    _audit(u, "complete", "followup", fid)
    return jsonify({"message": "Follow-up completed."}), 200


# ── field visits ─────────────────────────────────────────────────────────────

def _visit(u, vid):
    try:
        v = sales_visits_col.find_one({"_id": ObjectId(vid)})
    except Exception:
        v = None
    return v if v and _can(u, v["owner_id"]) else None


def _consented(u):
    return bool(sales_consents_col.find_one({"user_id": _uid(u)}))


@bp.route("/api/sales/visits/checkin", methods=["POST"])
@token_required
def visit_checkin():
    u = request.user
    if is_offboarded(u):
        return jsonify({"message": "Your employment has ended."}), 403
    if not _consented(u):
        return jsonify({"message": "Please accept the location & photo consent first.", "needs_consent": True}), 403
    if sales_visits_col.find_one({"owner_id": _uid(u), "status": "Checked In"}):
        return jsonify({"message": "You are already checked in to a visit. Check out of it first."}), 409
    d = request.get_json(silent=True) or {}
    cfg = _cfg()

    appt = None
    if d.get("appointment_id"):
        appt = _own_appt(u, d["appointment_id"])
        if not appt or appt["owner_id"] != _uid(u):
            return jsonify({"message": "Appointment not found."}), 404
        if appt["status"] not in ("Scheduled", "Rescheduled"):
            return jsonify({"message": f"This appointment is {appt['status'].lower()}."}), 400
        client, person = appt["company"], appt["contact_person"]
    else:
        client, person = _s(d.get("client_name"), 200), _s(d.get("contact_person"), 120)
        if not client:
            return jsonify({"message": "Choose an appointment or enter the client name."}), 400

    gps = _gps(d)
    reason = _s(d.get("exception_reason"), 500)
    geo = {"flag": False}
    distance = None
    if gps is None:
        if not reason:
            return jsonify({"message": "We could not get your GPS location. Turn location on and try again, or send an exception request with a reason.", "gps_required": True}), 400
        geo = {"flag": True, "kind": "no_gps", "status": "Pending", "reason": reason}
    elif appt and appt.get("client_lat") is not None:
        distance = round(_haversine_m(gps["lat"], gps["lng"], appt["client_lat"], appt["client_lng"]))
        if distance > cfg["geofence_radius_m"]:
            if not reason:
                return jsonify({"message": f"You are {distance} m from the client location (allowed: {cfg['geofence_radius_m']} m). Move closer, or send an exception request with a reason.",
                                "geofence": True, "distance_m": distance, "radius_m": cfg["geofence_radius_m"]}), 409
            geo = {"flag": True, "kind": "outside_geofence", "status": "Pending", "reason": reason, "distance_m": distance, "radius_m": cfg["geofence_radius_m"]}

    selfie = None
    if d.get("image"):
        try:
            selfie = _upload_image(d["image"], "sales_visit_selfies")
        except ValueError as e:
            return jsonify({"message": str(e)}), 400
        except Exception:
            return jsonify({"message": "The selfie could not be saved. Please try again."}), 502
    if cfg["require_selfie"] and not selfie:
        return jsonify({"message": "A live selfie from the client location is required to check in."}), 400

    addr = _reverse_geocode(gps["lat"], gps["lng"]) if gps else ""
    now = _now()
    ci = {"at": now, "lat": gps["lat"] if gps else None, "lng": gps["lng"] if gps else None, "accuracy": gps["accuracy"] if gps else None,
          "gps_ts": gps["gps_ts"] if gps else None, "address": addr, "gps_verified": bool(gps),
          "address_manual": _s(d.get("address_manual"), 300), "selfie_url": selfie, "distance_m": distance, "device_ts": _s(d.get("device_ts"), 40) or None}
    doc = {"owner_id": _uid(u), "owner_name": _name(u), "department": u.get("department") if not isinstance(u.get("department"), list) else ", ".join(u["department"]),
           "appointment_id": str(appt["_id"]) if appt else None, "lead_id": (appt or {}).get("lead_id"),
           "client_name": client, "contact_person": person, "date": _today(), "status": "Checked In",
           "checkin": ci, "checkout": None, "duration_min": None,
           "geofence": geo, "report": None, "evidence": [], "amendments": [], "review_history": [],
           "created_at": now, "unscheduled": appt is None}
    res = sales_visits_col.insert_one(doc)
    if appt:
        sales_appointments_col.update_one({"_id": appt["_id"]}, {"$set": {"status": "In Progress", "visit_id": str(res.inserted_id)}, "$push": {"history": {"at": now, "by": _name(u), "action": "Checked in"}}})
    _audit(u, "checkin", "visit", res.inserted_id, {"client": client, "distance_m": distance, "geofence_flag": geo["flag"]})
    mgrs = _managers_of(u)
    _notify(mgrs, f"{_name(u)} checked in at {client}", f"{_name(u)} checked in at {client} ({addr or 'GPS location recorded'}).", "visit_checkin", res.inserted_id)
    if geo["flag"]:
        _notify(mgrs, f"Geofence exception: {_name(u)}", f"{_name(u)} checked in at {client} outside the allowed area" + (f" ({distance} m away)" if distance is not None else " without GPS") + f". Reason: {reason}. Approval pending.", "geofence", res.inserted_id)
    return jsonify({"id": str(res.inserted_id), "message": "Checked in." + (" Your location exception was sent to your manager." if geo["flag"] else ""), "geofence_flag": geo["flag"], "distance_m": distance}), 201


@bp.route("/api/sales/visits/<vid>/checkout", methods=["POST"])
@token_required
def visit_checkout(vid):
    u = request.user
    v = _visit(u, vid)
    if not v or v["owner_id"] != _uid(u):
        return jsonify({"message": "Visit not found."}), 404
    if v["status"] != "Checked In":
        return jsonify({"message": "This visit is already checked out."}), 400
    d = request.get_json(silent=True) or {}
    outcome, nxt = d.get("outcome"), _s(d.get("next_action"), 500)
    if outcome not in OUTCOMES:
        return jsonify({"message": "Choose the meeting outcome."}), 400
    if not nxt:
        return jsonify({"message": "Write the next action."}), 400
    fu = _date(d.get("follow_up_date"))
    needs_fu = outcome not in ("Not Interested", "Meeting Cancelled")
    if needs_fu and not fu:
        return jsonify({"message": "Choose the next follow-up date."}), 400
    if fu and fu < _today_ist():
        return jsonify({"message": "The follow-up date cannot be in the past."}), 400
    gps = _gps(d)
    addr = _reverse_geocode(gps["lat"], gps["lng"]) if gps else ""
    now = _now()
    ci_at = v["checkin"]["at"]
    ci_at = ci_at.replace(tzinfo=timezone.utc) if ci_at.tzinfo is None else ci_at
    mins = max(0, int((now - ci_at).total_seconds() // 60))
    co = {"at": now, "lat": gps["lat"] if gps else None, "lng": gps["lng"] if gps else None, "accuracy": gps["accuracy"] if gps else None,
          "gps_ts": gps["gps_ts"] if gps else None, "address": addr, "gps_verified": bool(gps), "outcome": outcome, "next_action": nxt,
          "follow_up_date": fu.isoformat() if fu else None, "device_ts": _s(d.get("device_ts"), 40) or None}
    sales_visits_col.update_one({"_id": v["_id"]}, {"$set": {"checkout": co, "duration_min": mins, "status": "Report Pending"}})
    if v.get("appointment_id"):
        try:
            sales_appointments_col.update_one({"_id": ObjectId(v["appointment_id"])}, {"$set": {"status": "Completed"}, "$push": {"history": {"at": now, "by": _name(u), "action": "Meeting completed"}}})
        except Exception:
            pass
    _audit(u, "checkout", "visit", vid, {"minutes": mins, "outcome": outcome})
    _notify(_managers_of(u), f"{_name(u)} checked out of {v['client_name']}", f"{_name(u)} spent {mins} min at {v['client_name']}. Outcome: {outcome}.", "visit_checkout", vid)
    return jsonify({"message": "Checked out. Now submit the meeting report.", "duration_min": mins}), 200


REPORT_REQ = [("person_met", "Person met"), ("summary", "Discussion summary"), ("client_requirements", "Client requirements"), ("opportunity", "Business opportunity identified")]


@bp.route("/api/sales/visits/<vid>/report", methods=["POST"])
@token_required
def visit_report(vid):
    u = request.user
    v = _visit(u, vid)
    if not v or v["owner_id"] != _uid(u):
        return jsonify({"message": "Visit not found."}), 404
    if v["status"] not in ("Report Pending", "Clarification Requested"):
        return jsonify({"message": "A report cannot be submitted for this visit now."}), 400
    d = request.get_json(silent=True) or {}
    for k, label in REPORT_REQ:
        if not _s(d.get(k)):
            return jsonify({"message": f"{label} is required."}), 400
    if d.get("interest_level") not in INTEREST_LEVELS:
        return jsonify({"message": "Choose the interest level."}), 400
    co = v.get("checkout") or {}
    fu = _date(d.get("follow_up_date") or co.get("follow_up_date"))
    if fu and fu < _today_ist() and not v.get("report"):
        return jsonify({"message": "The follow-up date cannot be in the past."}), 400
    ev = _num(d.get("expected_value"))
    rep = {"person_met": _s(d["person_met"], 200), "summary": _s(d["summary"], 3000), "client_requirements": _s(d["client_requirements"], 2000),
           "interest_level": d["interest_level"], "opportunity": _s(d["opportunity"], 1000), "expected_value": ev if ev is not None and ev >= 0 else None,
           "outcome": co.get("outcome"), "next_action": co.get("next_action"), "follow_up_date": fu.isoformat() if fu else None,
           "remarks": _s(d.get("remarks"), 1000), "submitted_at": _now()}
    sales_visits_col.update_one({"_id": v["_id"]}, {"$set": {"report": rep, "status": "Submitted"},
                                                    "$push": {"review_history": {"at": _now(), "by": _name(u), "action": "Report submitted" if v["status"] == "Report Pending" else "Report re-submitted"}}})
    if fu and not sales_followups_col.find_one({"visit_id": vid}):
        sales_followups_col.insert_one({"lead_id": v.get("lead_id"), "visit_id": vid, "client": v["client_name"], "due_date": fu.isoformat(),
                                        "note": co.get("next_action") or "Follow up after meeting", "status": "Open", "owner_id": _uid(u), "owner_name": _name(u),
                                        "created_at": _now(), "source": "visit"})
    if v.get("lead_id"):
        try:
            sales_leads_col.update_one({"_id": ObjectId(v["lead_id"])}, {"$push": {"history": _lead_hist(u, "Meeting held", f"{co.get('outcome')} — {rep['summary'][:200]}")}, "$set": {"updated_at": _now()}})
        except Exception:
            pass
    _audit(u, "report", "visit", vid)
    _notify(_managers_of(u), f"Meeting report submitted: {v['client_name']}", f"{_name(u)} submitted the report for the meeting with {v['client_name']}. Outcome: {co.get('outcome')}. Interest: {rep['interest_level']}.", "report", vid)
    return jsonify({"message": "Report submitted."}), 200


@bp.route("/api/sales/visits/<vid>/evidence", methods=["POST"])
@token_required
def visit_evidence(vid):
    """Extra proof (business card, documents, client-site photo). Add-only; nothing can be replaced or removed."""
    u = request.user
    v = _visit(u, vid)
    if not v or v["owner_id"] != _uid(u):
        return jsonify({"message": "Visit not found."}), 404
    d = request.get_json(silent=True) or {}
    try:
        url = _upload_image(d.get("image"), "sales_visit_evidence")
    except ValueError as e:
        return jsonify({"message": str(e)}), 400
    except Exception:
        return jsonify({"message": "The photo could not be saved. Please try again."}), 502
    if not url:
        return jsonify({"message": "Attach a photo."}), 400
    sales_visits_col.update_one({"_id": v["_id"]}, {"$push": {"evidence": {"url": url, "label": _s(d.get("label"), 100) or "Supporting photo", "at": _now(), "by": _name(u)}}})
    _audit(u, "evidence", "visit", vid)
    return jsonify({"message": "Photo added."}), 200


@bp.route("/api/sales/visits", methods=["GET"])
@token_required
def visit_list():
    u = request.user
    q = _owner_q(_scope(u), [request.args["owner_id"]] if request.args.get("owner_id") else None)
    fr, to = request.args.get("from"), request.args.get("to")
    if fr or to:
        q["date"] = {}
        if fr: q["date"]["$gte"] = fr
        if to: q["date"]["$lte"] = to
    if request.args.get("status"):
        q["status"] = request.args["status"]
    if request.args.get("exceptions") == "1":
        q["geofence.status"] = "Pending"
    if request.args.get("q"):
        q["client_name"] = {"$regex": re.escape(request.args["q"]), "$options": "i"}
    rows = [_out(v, hide_media=True) for v in sales_visits_col.find(q).sort("created_at", -1).limit(500)]
    return jsonify(rows), 200


@bp.route("/api/sales/visits/<vid>", methods=["GET"])
@token_required
def visit_detail(vid):
    u = request.user
    v = _visit(u, vid)
    if not v:
        return jsonify({"message": "Visit not found."}), 404
    if v["owner_id"] != _uid(u):
        _audit(u, "view", "visit", vid, {"owner": v["owner_id"]})   # who looked at someone's location + selfie
    return jsonify(_out(v)), 200


@bp.route("/api/sales/visits/<vid>/exception", methods=["POST"])
@token_required
def visit_exception(vid):
    u = request.user
    v = _visit(u, vid)
    if not v or not _is_reviewer(u, v["owner_id"]):
        return jsonify({"message": "Visit not found."}), 404
    if (v.get("geofence") or {}).get("status") != "Pending":
        return jsonify({"message": "There is no pending exception on this visit."}), 400
    d = request.get_json(silent=True) or {}
    dec, rm = d.get("decision"), _s(d.get("remarks"), 500)
    if dec not in ("Approved", "Rejected"):
        return jsonify({"message": "Choose Approved or Rejected."}), 400
    if dec == "Rejected" and not rm:
        return jsonify({"message": "Give a reason for rejecting."}), 400
    sales_visits_col.update_one({"_id": v["_id"]}, {"$set": {"geofence.status": dec, "geofence.reviewed_by": _name(u), "geofence.reviewed_at": _now(), "geofence.remarks": rm},
                                                    "$push": {"review_history": {"at": _now(), "by": _name(u), "action": f"Geofence exception {dec.lower()}", "remarks": rm}}})
    _audit(u, "exception_" + dec.lower(), "visit", vid, {"remarks": rm})
    owner = users_col.find_one({"_id": ObjectId(v["owner_id"])})
    if owner:
        _notify([owner], f"Location exception {dec.lower()}", f"{_name(u)} {dec.lower()} your location exception for {v['client_name']}." + (f" {rm}" if rm else ""), "exception_result", vid)
    return jsonify({"message": f"Exception {dec.lower()}."}), 200


@bp.route("/api/sales/visits/<vid>/review", methods=["POST"])
@token_required
def visit_review(vid):
    u = request.user
    v = _visit(u, vid)
    if not v or not _is_reviewer(u, v["owner_id"]):
        return jsonify({"message": "Visit not found."}), 404
    d = request.get_json(silent=True) or {}
    dec, rm = d.get("decision"), _s(d.get("remarks"), 800)
    if dec not in ("Approved", "Rejected", "Clarification", "Remark"):
        return jsonify({"message": "Choose a decision."}), 400
    if dec != "Approved" and not rm:
        return jsonify({"message": "Write your remarks."}), 400
    if dec != "Remark" and v["status"] not in ("Submitted", "Clarification Requested", "Approved", "Rejected"):
        return jsonify({"message": "The report has not been submitted yet."}), 400
    upd = {}
    if dec == "Approved": upd["status"] = "Approved"
    elif dec == "Rejected": upd["status"] = "Rejected"
    elif dec == "Clarification": upd["status"] = "Clarification Requested"
    label = {"Approved": "Report approved", "Rejected": "Report rejected", "Clarification": "More details requested", "Remark": "Manager remark"}[dec]
    op = {"$push": {"review_history": {"at": _now(), "by": _name(u), "action": label, "remarks": rm}}}
    if upd: op["$set"] = upd
    sales_visits_col.update_one({"_id": v["_id"]}, op)
    _audit(u, "review_" + dec.lower(), "visit", vid, {"remarks": rm})
    owner = users_col.find_one({"_id": ObjectId(v["owner_id"])})
    if owner:
        _notify([owner], f"{label}: {v['client_name']}", f"{_name(u)}: {label.lower()} for your meeting with {v['client_name']}." + (f" \"{rm}\"" if rm else ""), "review", vid)
    return jsonify({"message": label + "."}), 200


@bp.route("/api/sales/visits/<vid>/amend", methods=["POST"])
@token_required
def visit_amend(vid):
    """Authorised correction of a submitted record (manager / admin). Keeps the before and after."""
    u = request.user
    v = _visit(u, vid)
    if not v or not _is_reviewer(u, v["owner_id"]):
        return jsonify({"message": "Only the manager or HR can amend a visit."}), 403
    d = request.get_json(silent=True) or {}
    reason = _s(d.get("reason"), 600)
    if not reason:
        return jsonify({"message": "A reason is required for an amendment."}), 400
    changes, before, set_ = {}, {}, {}
    for k in ("client_name", "contact_person"):
        if _s(d.get(k)) and _s(d[k]) != v.get(k):
            before[k], changes[k], set_[k] = v.get(k), _s(d[k], 200), _s(d[k], 200)
    if d.get("duration_min") not in (None, ""):
        n = _num(d["duration_min"])
        if n is None or not (0 <= n <= 1440):
            return jsonify({"message": "Duration must be between 0 and 1440 minutes."}), 400
        before["duration_min"], changes["duration_min"], set_["duration_min"] = v.get("duration_min"), int(n), int(n)
    if not changes:
        return jsonify({"message": "Nothing to change."}), 400
    set_["amended"] = True
    sales_visits_col.update_one({"_id": v["_id"]}, {"$set": set_, "$push": {"amendments": {"at": _now(), "by": _name(u), "reason": reason, "before": before, "after": changes}}})
    _audit(u, "amend", "visit", vid, {"reason": reason, "before": before, "after": changes})
    return jsonify({"message": "Amendment recorded."}), 200


@bp.route("/api/sales/visits/<vid>/amend-request", methods=["POST"])
@token_required
def visit_amend_request(vid):
    u = request.user
    v = _visit(u, vid)
    if not v or v["owner_id"] != _uid(u):
        return jsonify({"message": "Visit not found."}), 404
    t = _s((request.get_json(silent=True) or {}).get("text"), 800)
    if not t:
        return jsonify({"message": "Say what needs to be corrected."}), 400
    sales_visits_col.update_one({"_id": v["_id"]}, {"$push": {"review_history": {"at": _now(), "by": _name(u), "action": "Correction requested", "remarks": t}}})
    _notify(_managers_of(u), f"Correction requested: {v['client_name']}", f"{_name(u)} asks for a correction on the visit to {v['client_name']}: {t}", "amend_request", vid)
    _audit(u, "amend_request", "visit", vid)
    return jsonify({"message": "Request sent to your manager."}), 200


# ── notifications + reminders ────────────────────────────────────────────────

@bp.route("/api/sales/notifications", methods=["GET"])
@token_required
def notifs():
    rows = list(sales_notifs_col.find({"user_id": _uid(request.user)}).sort("created_at", -1).limit(40))
    return jsonify({"unread": sum(1 for r in rows if not r.get("read")), "items": [_out(r) for r in rows]}), 200


@bp.route("/api/sales/notifications/read", methods=["POST"])
@token_required
def notifs_read():
    sales_notifs_col.update_many({"user_id": _uid(request.user), "read": False}, {"$set": {"read": True}})
    return jsonify({"ok": True}), 200


def _reminders_for(uid):
    today = _today()
    now_ist = datetime.now(IST)
    out = []
    for a in sales_appointments_col.find({"owner_id": uid, "status": {"$in": ["Scheduled", "Rescheduled"]}, "date": today}):
        try:
            when = IST.localize(datetime.strptime(f"{a['date']} {a['time']}", "%Y-%m-%d %H:%M"))
        except Exception:
            continue
        mins = int((when - now_ist).total_seconds() // 60)
        if -60 <= mins <= 120:
            out.append({"kind": "appointment", "id": str(a["_id"]), "text": f"Meeting with {a['company']} at {a['time']}" + (f" (in {mins} min)" if mins >= 0 else " (started)")})
    for f in sales_followups_col.find({"owner_id": uid, "status": "Open", "due_date": {"$lte": today}}):
        out.append({"kind": "followup", "id": str(f["_id"]), "text": f"Follow-up {'overdue' if f['due_date'] < today else 'due today'}: {f.get('client')}", "overdue": f["due_date"] < today})
    for v in sales_visits_col.find({"owner_id": uid, "status": {"$in": ["Report Pending", "Clarification Requested"]}}):
        out.append({"kind": "report", "id": str(v["_id"]), "text": f"Meeting report pending: {v['client_name']}" + (" — manager asked for more details" if v["status"] == "Clarification Requested" else "")})
    for v in sales_visits_col.find({"owner_id": uid, "status": "Checked In", "date": {"$lt": today}}):
        out.append({"kind": "checkout", "id": str(v["_id"]), "text": f"You are still checked in at {v['client_name']} from {v['date']} — please check out"})
    return out


@bp.route("/api/sales/reminders", methods=["GET"])
@token_required
def reminders():
    return jsonify(_reminders_for(_uid(request.user))), 200


def run_sales_alerts():
    """Scheduler job (every 30 min): appointment reminders, due / overdue follow-ups, missing meeting reports."""
    now_utc = _now()
    for a in sales_appointments_col.find({"status": {"$in": ["Scheduled", "Rescheduled"]}, "date": _today(), "reminded": {"$ne": True}}):
        try:
            when = IST.localize(datetime.strptime(f"{a['date']} {a['time']}", "%Y-%m-%d %H:%M"))
        except Exception:
            continue
        mins = int((when - datetime.now(IST)).total_seconds() // 60)
        if 0 <= mins <= 90:
            owner = users_col.find_one({"_id": ObjectId(a["owner_id"])})
            if owner:
                _notify([owner], f"Reminder: meeting with {a['company']} at {a['time']}", f"Your {a['meeting_type']} with {a['company']} is at {a['time']} ({a['location']}).", "appt_reminder", a["_id"])
            sales_appointments_col.update_one({"_id": a["_id"]}, {"$set": {"reminded": True}})
    for f in sales_followups_col.find({"status": "Open", "due_date": {"$lte": _today()}}):
        tag = "overdue" if f["due_date"] < _today() else "due"
        if f.get("alerted") == f"{tag}-{_today()}":
            continue
        owner = users_col.find_one({"_id": ObjectId(f["owner_id"])})
        if owner:
            _notify([owner], f"Follow-up {tag}: {f.get('client')}", f"Your follow-up with {f.get('client')} is {'overdue since ' + f['due_date'] if tag == 'overdue' else 'due today'}: {f.get('note')}", "followup_" + tag, f["_id"])
            if tag == "overdue":
                _notify(_managers_of(owner), f"Overdue follow-up: {_name(owner)}", f"{_name(owner)}'s follow-up with {f.get('client')} is overdue (due {f['due_date']}).", "followup_overdue_mgr", f["_id"], email=False)
        sales_followups_col.update_one({"_id": f["_id"]}, {"$set": {"alerted": f"{tag}-{_today()}"}})
    for v in sales_visits_col.find({"status": "Report Pending", "missing_notified": {"$ne": True}}):
        co = (v.get("checkout") or {}).get("at")
        if co is None:
            continue
        co = co.replace(tzinfo=timezone.utc) if co.tzinfo is None else co
        if now_utc - co > timedelta(hours=4):
            owner = users_col.find_one({"_id": ObjectId(v["owner_id"])})
            if owner:
                _notify([owner], f"Meeting report missing: {v['client_name']}", f"Please submit your meeting report for {v['client_name']}.", "report_missing", v["_id"])
                _notify(_managers_of(owner), f"Missing meeting report: {_name(owner)}", f"{_name(owner)} has not submitted the report for {v['client_name']}.", "report_missing_mgr", v["_id"], email=False)
            sales_visits_col.update_one({"_id": v["_id"]}, {"$set": {"missing_notified": True}})


def purge_old_sales_media():
    """Retention: drop selfie / evidence links (and GPS detail) from visits older than the configured period."""
    days = int(_cfg().get("retention_days") or 365)
    cutoff = (_today_ist() - timedelta(days=days)).isoformat()
    res = sales_visits_col.update_many({"date": {"$lt": cutoff}, "purged": {"$ne": True}},
                                       {"$set": {"purged": True, "checkin.selfie_url": None, "evidence": [], "checkin.lat": None, "checkin.lng": None, "checkout.lat": None, "checkout.lng": None}})
    return res.modified_count


@bp.route("/api/sales/purge", methods=["POST"])
@token_required
def purge_now():
    if not _is_admin(request.user):
        return jsonify({"message": "Admins only."}), 403
    n = purge_old_sales_media()
    _audit(request.user, "purge", "visit", "", {"visits": n})
    return jsonify({"purged": n}), 200


# ── dashboards ───────────────────────────────────────────────────────────────

def _targets(cfg, uid):
    t = (cfg.get("targets_by_user") or {}).get(uid) or {}
    return {"leads": int(t.get("leads") or cfg["target_leads_per_month"]), "meetings": int(t.get("meetings") or cfg["target_meetings_per_month"])}


def _metrics(uids, fr, to):
    """Numbers for a set of owners (None = all) between two dates (YYYY-MM-DD, inclusive)."""
    oq = {} if uids is None else {"owner_id": {"$in": list(uids)}}
    today = _today()
    leads = list(sales_leads_col.find({**oq, "created_date": {"$gte": fr, "$lte": to}}, {"status": 1}))
    appts = list(sales_appointments_col.find({**oq, "date": {"$gte": fr, "$lte": to}}, {"status": 1, "reschedules": 1, "date": 1}))
    visits = list(sales_visits_col.find({**oq, "date": {"$gte": fr, "$lte": to}}, {"status": 1, "duration_min": 1, "checkout": 1, "geofence": 1}))
    backlog_v = list(sales_visits_col.find({**oq, "status": {"$in": ["Report Pending", "Clarification Requested"]}}, {"_id": 1}))
    open_fu = list(sales_followups_col.find({**oq, "status": "Open"}, {"due_date": 1}))
    done_fu = sales_followups_col.count_documents({**oq, "status": "Done", "completed_date": {"$gte": fr, "$lte": to}})
    pend_exc = sales_visits_col.count_documents({**oq, "geofence.status": "Pending"})
    durs = [v["duration_min"] for v in visits if v.get("duration_min") is not None]
    converted = sum(1 for l in leads if l.get("status") == "Converted")
    return {
        "leads": len(leads), "appointments": sum(1 for a in appts if a["status"] != "Cancelled"),
        "upcoming": sum(1 for a in appts if a["status"] in ("Scheduled", "Rescheduled") and a["date"] >= today),
        "cancelled": sum(1 for a in appts if a["status"] == "Cancelled"), "postponed": sum(1 for a in appts if a.get("reschedules")),
        "meetings": sum(1 for v in visits if v.get("checkout")), "field_visits": len(visits),
        "pending_reports": len(backlog_v), "followups_pending": len(open_fu), "followups_overdue": sum(1 for f in open_fu if f["due_date"] < today),
        "followups_done": done_fu, "geofence_pending": pend_exc, "geofence_total": sum(1 for v in visits if (v.get("geofence") or {}).get("flag")),
        "avg_duration_min": round(sum(durs) / len(durs)) if durs else 0, "converted": converted,
        "conversion_pct": round(100 * converted / len(leads)) if leads else 0,
    }


@bp.route("/api/sales/dashboard", methods=["GET"])
@token_required
def dashboard():
    u = request.user
    cfg = _cfg()
    today = _today()
    month_start = _today_ist().replace(day=1).isoformat()
    me = _uid(u)
    mine = _metrics({me}, today, today)
    _t = _today_ist()
    month_end = ((_t.replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)).isoformat()
    month = _metrics({me}, month_start, month_end)
    t = _targets(cfg, me)
    upcoming = [_appt_out(a) for a in sales_appointments_col.find({"owner_id": me, "status": {"$in": ["Scheduled", "Rescheduled"]}, "date": {"$gte": today}}).sort([("date", 1), ("time", 1)]).limit(8)]
    todays_visits = [_out(v, hide_media=True) for v in sales_visits_col.find({"owner_id": me, "date": today}).sort("created_at", -1)]
    active = sales_visits_col.find_one({"owner_id": me, "status": "Checked In"})
    out = {"today": mine, "month": month, "targets": {"leads": t["leads"], "meetings": t["meetings"], "leads_done": month["leads"], "meetings_done": month["meetings"]},
           "upcoming_appointments": upcoming, "todays_visits": todays_visits, "active_visit": _out(active, hide_media=True) if active else None,
           "reminders": _reminders_for(me)}
    return jsonify(out), 200


@bp.route("/api/sales/team", methods=["GET"])
@token_required
def team_dashboard():
    u = request.user
    if not (u.get("role") in ("manager", "admin", "owner") or _has_module_grant(u, "sales")):
        return jsonify({"message": "Managers and admins only."}), 403
    sc = _scope(u)
    today = _today()
    fr = request.args.get("from") or (_today_ist() - timedelta(days=_today_ist().weekday())).isoformat()   # default: this week
    to = request.args.get("to") or today
    if sc is None:
        active_ids = set(sales_leads_col.distinct("owner_id")) | set(sales_appointments_col.distinct("owner_id")) | set(sales_visits_col.distinct("owner_id")) | set(sales_followups_col.distinct("owner_id"))
        ids = active_ids
        if request.args.get("all") == "1":
            ids = {_uid(x) for x in users_col.find({}, {"_id": 1})}
    else:
        ids = set(sc)
    people = {_uid(x): x for x in users_col.find({"_id": {"$in": [ObjectId(i) for i in ids]}}, {"name": 1, "department": 1, "role": 1, "resignation": 1}) if not is_offboarded(x)}
    rows = []
    for uid, usr in people.items():
        m = _metrics({uid}, fr, to)
        rows.append({"user_id": uid, "name": _name(usr), "department": usr.get("department") if not isinstance(usr.get("department"), list) else ", ".join(usr["department"]), **m})
    rows.sort(key=lambda r: (-r["meetings"], -r["leads"], (r["name"] or "").lower()))
    total = _metrics(set(people) if people else set(), fr, to) if people else _metrics(set(), fr, to)
    # work waiting on this reviewer
    pend_exc = [_out(v, hide_media=True) for v in sales_visits_col.find({**_owner_q(sc), "geofence.status": "Pending"}).sort("created_at", -1).limit(30)]
    pend_rev = [_out(v, hide_media=True) for v in sales_visits_col.find({**_owner_q(sc), "status": "Submitted"}).sort("created_at", -1).limit(30)]
    pend_rep = [_out(v, hide_media=True) for v in sales_visits_col.find({**_owner_q(sc), "status": {"$in": ["Report Pending", "Clarification Requested"]}}).sort("created_at", -1).limit(30)]
    live = [_out(v, hide_media=True) for v in sales_visits_col.find({**_owner_q(sc), "status": "Checked In"}).sort("created_at", -1).limit(50)]
    lead_status = {}
    for l in sales_leads_col.find({**_owner_q(sc), "created_date": {"$gte": fr, "$lte": to}}, {"status": 1}):
        lead_status[l["status"]] = lead_status.get(l["status"], 0) + 1
    return jsonify({"from": fr, "to": to, "total": total, "people": rows, "lead_status": lead_status,
                    "pending_exceptions": pend_exc, "pending_reviews": pend_rev, "pending_reports": pend_rep, "live": live}), 200


# ── reports ──────────────────────────────────────────────────────────────────

REPORTS = {
    "daily_activity": "Daily Sales Activity Report", "leads_by_employee": "Employee-wise Lead Generation Report",
    "meetings_by_employee": "Employee-wise Outdoor Meeting Report", "appointments": "Client Appointment Report",
    "outcomes": "Meeting Outcome Report", "lead_conversion": "Lead Conversion Report",
    "followups_pending": "Pending Follow-up Report", "followups_overdue": "Overdue Follow-up Report",
    "checkins": "Field Visit Check-in / Check-out Report", "geofence": "Geofence Exception Report",
    "monthly_performance": "Employee-wise Monthly Performance Report", "team_activity": "Team-wise Sales Activity Report",
}


def _ts(dt):
    if not isinstance(dt, datetime):
        return ""
    d = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    return d.astimezone(IST).strftime("%Y-%m-%d %H:%M")


def _allowed_ids(u, a):
    sc = _scope(u)
    ids = sc
    def narrow(new):
        nonlocal ids
        ids = set(new) if ids is None else (ids & set(new))
    if a.get("employee_id"):
        narrow({a["employee_id"]})
    if a.get("department"):
        narrow({_uid(x) for x in users_col.find({"department": a["department"]}, {"_id": 1})})
    if a.get("manager_id"):
        narrow({_uid(x) for x in users_col.find({"manager_id": a["manager_id"]}, {"_id": 1})})
    return ids


@bp.route("/api/sales/reports/<kind>", methods=["GET"])
@token_required
def report(kind):
    u = request.user
    if kind not in REPORTS:
        return jsonify({"message": "Unknown report."}), 404
    a = request.args
    today = _today()
    fr = a.get("from") or _today_ist().replace(day=1).isoformat()
    to = a.get("to") or today
    ids = _allowed_ids(u, a)
    oq = {} if ids is None else {"owner_id": {"$in": list(ids)}}
    names = {}
    def nm(i):
        if i not in names:
            try:
                names[i] = _name(users_col.find_one({"_id": ObjectId(i)}))
            except Exception:
                names[i] = ""
        return names[i]
    client_rx = {"$regex": re.escape(a["client"]), "$options": "i"} if a.get("client") else None
    loc_rx = {"$regex": re.escape(a["location"]), "$options": "i"} if a.get("location") else None
    cols, rows = [], []

    def leads_q():
        q = {**oq, "created_date": {"$gte": fr, "$lte": to}}
        if a.get("lead_status"): q["status"] = a["lead_status"]
        if client_rx: q["company"] = client_rx
        if loc_rx: q["location"] = loc_rx
        return q

    def appts_q():
        q = {**oq, "date": {"$gte": fr, "$lte": to}}
        if a.get("meeting_status"): q["status"] = a["meeting_status"]
        if client_rx: q["company"] = client_rx
        if loc_rx: q["location"] = loc_rx
        return q

    def visits_q():
        q = {**oq, "date": {"$gte": fr, "$lte": to}}
        if a.get("meeting_status"): q["status"] = a["meeting_status"]
        if client_rx: q["client_name"] = client_rx
        if loc_rx: q["checkin.address"] = loc_rx
        return q

    if kind in ("daily_activity", "team_activity", "monthly_performance"):
        owners = ids if ids is not None else {x for x in sales_leads_col.distinct("owner_id")} | set(sales_visits_col.distinct("owner_id")) | set(sales_appointments_col.distinct("owner_id"))
        cols = ["Employee", "Leads", "Appointments", "Meetings completed", "Field visits", "Pending reports", "Follow-ups pending", "Follow-ups overdue", "Follow-ups done", "Cancelled", "Avg meeting (min)", "Converted"]
        if kind == "monthly_performance":
            cols += ["Lead target", "Meeting target"]
        cfg = _cfg()
        agg = {"leads": 0, "appointments": 0, "meetings": 0, "field_visits": 0}
        for oid in sorted(owners, key=lambda i: nm(i).lower()):
            fr2, to2 = (today, today) if kind == "daily_activity" else (fr, to)
            m = _metrics({oid}, fr2, to2)
            row = [nm(oid), m["leads"], m["appointments"], m["meetings"], m["field_visits"], m["pending_reports"], m["followups_pending"], m["followups_overdue"], m["followups_done"], m["cancelled"], m["avg_duration_min"], m["converted"]]
            if kind == "monthly_performance":
                t = _targets(cfg, oid)
                row += [f"{m['leads']} / {t['leads']}", f"{m['meetings']} / {t['meetings']}"]
            rows.append(row)
    elif kind == "leads_by_employee":
        cols = ["Date", "Employee", "Company", "Contact person", "Phone", "Email", "Location", "Industry", "Source", "Product / service", "Status"]
        for l in sales_leads_col.find(leads_q()).sort("created_at", -1):
            rows.append([l["lead_date"], l["owner_name"], l["company"], l["contact_person"], l["phone"], l["email"], l["location"], l["industry"], l["source"], l["product_interest"], l["status"]])
    elif kind == "lead_conversion":
        cols = ["Employee", "Total leads", "Converted", "Lost", "In progress", "Conversion %"]
        by = {}
        for l in sales_leads_col.find(leads_q(), {"owner_id": 1, "status": 1}):
            b = by.setdefault(l["owner_id"], [0, 0, 0]); b[0] += 1
            if l["status"] == "Converted": b[1] += 1
            elif l["status"] == "Lost": b[2] += 1
        for oid, b in sorted(by.items(), key=lambda kv: nm(kv[0]).lower()):
            rows.append([nm(oid), b[0], b[1], b[2], b[0] - b[1] - b[2], f"{round(100 * b[1] / b[0])}%" if b[0] else "0%"])
    elif kind == "appointments":
        cols = ["Date", "Time", "Employee", "Client", "Contact", "Location", "Type", "Purpose", "Status", "Reschedules"]
        for x in sales_appointments_col.find(appts_q()).sort([("date", 1), ("time", 1)]):
            rows.append([x["date"], x["time"], x["owner_name"], x["company"], x["contact_person"], x["location"], x["meeting_type"], x["purpose"], _appt_state(x), x.get("reschedules", 0)])
    elif kind in ("meetings_by_employee", "checkins"):
        cols = ["Date", "Employee", "Client", "Check-in", "Check-out", "Minutes", "Check-in address", "Distance (m)", "GPS verified", "Geofence", "Outcome", "Report status"]
        if kind == "checkins":
            cols += ["Check-in lat", "Check-in lng", "Check-out lat", "Check-out lng"]
        for v in sales_visits_col.find(visits_q()).sort("created_at", -1):
            ci, co = v.get("checkin") or {}, v.get("checkout") or {}
            g = v.get("geofence") or {}
            row = [v["date"], v["owner_name"], v["client_name"], _ts(ci.get("at")), _ts(co.get("at")), v.get("duration_min", ""), ci.get("address", ""), ci.get("distance_m", ""),
                   "Yes" if ci.get("gps_verified") else "No", (g.get("status") or "Within area") if g.get("flag") else "Within area", co.get("outcome", ""), v["status"]]
            if kind == "checkins":
                row += [ci.get("lat", ""), ci.get("lng", ""), co.get("lat", ""), co.get("lng", "")]
            rows.append(row)
    elif kind == "outcomes":
        cols = ["Outcome", "Meetings", "Hot", "Warm", "Cold"]
        by = {}
        for v in sales_visits_col.find({**visits_q(), "checkout": {"$ne": None}}):
            o = (v.get("checkout") or {}).get("outcome") or "—"
            b = by.setdefault(o, {"n": 0, "Hot": 0, "Warm": 0, "Cold": 0}); b["n"] += 1
            lv = (v.get("report") or {}).get("interest_level")
            if lv in b: b[lv] += 1
        for o, b in sorted(by.items(), key=lambda kv: -kv[1]["n"]):
            rows.append([o, b["n"], b["Hot"], b["Warm"], b["Cold"]])
    elif kind in ("followups_pending", "followups_overdue"):
        cols = ["Due date", "Employee", "Client", "Note", "Days overdue"]
        q = {**oq, "status": "Open"}
        if kind == "followups_overdue": q["due_date"] = {"$lt": today}
        if client_rx: q["client"] = client_rx
        for f in sales_followups_col.find(q).sort("due_date", 1):
            late = (_today_ist() - _date(f["due_date"])).days
            rows.append([f["due_date"], f["owner_name"], f.get("client", ""), f.get("note", ""), max(late, 0)])
    elif kind == "geofence":
        cols = ["Date", "Employee", "Client", "Type", "Distance (m)", "Allowed (m)", "Reason", "Decision", "Reviewed by", "Remarks"]
        q = {**visits_q(), "geofence.flag": True}
        for v in sales_visits_col.find(q).sort("created_at", -1):
            g = v["geofence"]
            rows.append([v["date"], v["owner_name"], v["client_name"], "No GPS" if g.get("kind") == "no_gps" else "Outside geofence", g.get("distance_m", ""), g.get("radius_m", ""), g.get("reason", ""), g.get("status", ""), g.get("reviewed_by", ""), g.get("remarks", "")])

    if a.get("export") == "1":
        _audit(u, "export", "report", kind, {"rows": len(rows), "from": fr, "to": to})
    return jsonify({"kind": kind, "title": REPORTS[kind], "from": fr, "to": to, "columns": cols, "rows": rows, "list": [{"key": k, "title": t} for k, t in REPORTS.items()]}), 200
