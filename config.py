"""
config.py — GDMR Connect
========================
All environment variables and application-level constants.
Import from here; never call os.getenv() directly in route modules.
"""
import os
import pytz
from dotenv import load_dotenv

load_dotenv()

# ── Timezone ──────────────────────────────────────────────────────────────────
IST = pytz.timezone("Asia/Kolkata")

# ── Demo (sales-demo deployment only; inert unless DEMO_MODE=1) ───────────────
# A second, disposable deployment can run this same code against its OWN database
# (MONGO_DB_NAME) filled with fake data (tools/seed_demo.py). Production never sets these.
DEMO_MODE     = os.getenv("DEMO_MODE", "").strip().lower() in ("1", "true", "yes")
# DEMO_INMEMORY=1 (with DEMO_MODE=1): no MongoDB needed — the demo keeps its fake data in memory and re-seeds itself on every start.
DEMO_INMEMORY = DEMO_MODE and os.getenv("DEMO_INMEMORY", "").strip().lower() in ("1", "true", "yes")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "attendance_db").strip() or "attendance_db"
DEMO_PLACEHOLDER_URL = os.getenv("DEMO_PLACEHOLDER_URL", "https://placehold.co/600x600/1b4052/ffffff?text=Demo")

# ── Work updates ──────────────────────────────────────────────────────────────
# Employees/managers must submit today's work plan and an end-of-day status update (with remarks) before a
# photo check-out is accepted. Set WORK_UPDATE_ENFORCE=0 to turn the check-out gate off.
WORK_UPDATE_ENFORCE = os.getenv("WORK_UPDATE_ENFORCE", "1").strip().lower() not in ("0", "false", "no")
# Emails nudging people who have not submitted their plan (morning) / end-of-day update (evening).
WORK_REMINDERS = os.getenv("WORK_REMINDERS", "1").strip().lower() not in ("0", "false", "no")

# ── Security ──────────────────────────────────────────────────────────────────
SECRET_KEY  = os.getenv("SECRET_KEY")
CRON_SECRET = os.getenv("CRON_SECRET")
REDIS_URL   = os.getenv("REDIS_URL", "memory://")

# Websites allowed to call this API from a browser (CORS). Comma-separated env
# var CORS_ORIGINS adds to the defaults — e.g. a Vercel preview URL.
CORS_ORIGINS = [o.strip() for o in (
    "https://www.gdmrconnect.com,https://gdmrconnect.com,http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173"
    + ("," + os.getenv("CORS_ORIGINS", "") if os.getenv("CORS_ORIGINS") else "")
).split(",") if o.strip()]
# Set REQUIRE_ADMIN_MFA=1 to make the login response tell the app that admins/owners
# should turn on two-step verification (the app then prompts them).
REQUIRE_ADMIN_MFA = os.getenv("REQUIRE_ADMIN_MFA", "").strip().lower() in ("1", "true", "yes")
# Set STRICT_SECRET=1 to refuse to start when SECRET_KEY is shorter than 32 characters.
STRICT_SECRET = os.getenv("STRICT_SECRET", "").strip().lower() in ("1", "true", "yes")

# Relieving cum Service Certificate (routes/certificates.py) — wording/numbering from the approved template.
COE_PREFIX        = os.getenv("COE_PREFIX", "EMC")
# Number the NEXT certificate gets. The approved template's sample code is EMC11, so numbering
# starts at 12; set COE_START_NUMBER on Railway if HR has already issued more letters by hand.
# Only read the first time a certificate is generated.
COE_START_NUMBER  = int(os.getenv("COE_START_NUMBER", "12") or 12)
# Contractual-employment certificate (sample code in the template: EMC24 → next is 25) and
# Internship certificate (sample code INC10 → next is 11). Separate running numbers; each only
# read the first time that type is generated.
COE_CONTRACT_PREFIX = os.getenv("COE_CONTRACT_PREFIX", "EMC")
COE_CONTRACT_START  = int(os.getenv("COE_CONTRACT_START", "25") or 25)
COE_INTERN_PREFIX   = os.getenv("COE_INTERN_PREFIX", "INC")
COE_INTERN_START    = int(os.getenv("COE_INTERN_START", "11") or 11)
COE_SIGNATORY_NAME        = os.getenv("COE_SIGNATORY_NAME", "Sarah Mitchell" if DEMO_MODE else "Jofin Mejo Jacob")
COE_SIGNATORY_DESIGNATION = os.getenv("COE_SIGNATORY_DESIGNATION", "Managing Director" if DEMO_MODE else "Head Of Human Resources")
COE_DEFAULT_POSTING       = os.getenv("COE_DEFAULT_POSTING", "Thiruvananthapuram office")

# ── Database ──────────────────────────────────────────────────────────────────
MONGO_URI = os.getenv("MONGO_URI")

# ── Cloudinary ────────────────────────────────────────────────────────────────
CLOUDINARY_CLOUD_NAME = os.getenv("CLOUDINARY_CLOUD_NAME")
CLOUDINARY_API_KEY    = os.getenv("CLOUDINARY_API_KEY")
CLOUDINARY_API_SECRET = os.getenv("CLOUDINARY_API_SECRET")

# ── Groq LLM (optional) ───────────────────────────────────────────────────────
GROQ_API_KEY = os.getenv("GROQ_API_KEY")
# llama-3.3-70b-versatile was decommissioned by Groq (announced 2026-06-17,
# stopped serving entirely by August 2026) -- every assistant call was
# silently failing against a dead model until this was caught. Groq's own
# migration guidance points to gpt-oss-120b, which also supports tool use
# (required for the assistant's tool-calling orchestrator).
GROQ_MODEL   = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

# ── Company constants ─────────────────────────────────────────────────────────
# Owners always receive org-wide work-plan digests and leave notifications.
OWNER_EMAILS  = ["gina.gdmr@gmail.com", "githi@gdmrfoundation.com"]
HR_EMAIL      = "hr@gdmrfoundation.com"
DASHBOARD_URL = "https://www.gdmrconnect.com"
# The backend's own public URL — shown to Admin as the "Cloud Server
# Address" to type into a biometric device's on-screen menu (routes/biometric.py).
# Same host the frontend already hardcodes as its API fallback (src/api.jsx).
BACKEND_PUBLIC_URL = os.getenv("BACKEND_PUBLIC_URL", "https://gdmrconnect-backend-production.up.railway.app")

# ── File uploads ──────────────────────────────────────────────────────────────
UPLOAD_FOLDER = "uploads/attendance_photos"
