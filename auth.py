"""
NetMon login: accounts, roles, password hashes, sessions, brute-force protection.

* Two roles:  "admin"  - can do everything, including managing accounts and company branding.
              "viewer" - "Monitor only": can look at everything, can change nothing.
* Passwords are never stored - only a salted PBKDF2-SHA256 hash (in users.json).
* There is NO default account. A fresh install has no users.json, so the first visit shows the
  setup wizard (company name, logo, administrator account).
* Sessions live in memory: restarting NetMon signs everyone out.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time

ITERATIONS = 200_000
SESSION_HOURS = 12
MAX_FAILS = 5            # wrong passwords from one address ...
LOCK_SECONDS = 300       # ... lock that address for 5 minutes
MIN_PASSWORD = 8
ROLES = ("admin", "viewer")
USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,39}$")
_DUMMY_SALT = "00" * 16


def _hash(password, salt_hex, iterations=ITERATIONS):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex),
                               iterations).hex()


class Auth:
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.sessions = {}          # token -> {"user":..., "exp":...}
        self.fails = {}             # ip -> [count, locked_until]
        self.users = self._load()

    # ---- user file ----
    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                users = json.load(f)
            if isinstance(users, dict):
                for rec in users.values():          # files from older versions have no role
                    rec.setdefault("role", "admin")
                return users
        except Exception:
            pass
        return {}

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.users, f, indent=1)
        os.replace(tmp, self.path)

    def needs_setup(self):
        with self.lock:
            return not any(r.get("role") == "admin" for r in self.users.values())

    def _admins(self):
        return [u for u, r in self.users.items() if r.get("role") == "admin"]

    @staticmethod
    def _make(password, role):
        salt = os.urandom(16).hex()
        return {"salt": salt, "hash": _hash(password, salt), "iter": ITERATIONS, "role": role}

    def _find(self, user):
        """Case-insensitive lookup; returns the stored spelling or None."""
        u = str(user).strip()
        if u in self.users:
            return u
        low = u.lower()
        for k in self.users:
            if k.lower() == low:
                return k
        return None

    # ---- account management (callers check that the requester is an admin) ----
    def create_first_admin(self, user, password):
        """Only works while no administrator exists. Returns an error text or None."""
        with self.lock:
            if not self.needs_setup():
                return "NetMon is already set up."
            return self._add(user, password, "admin")

    def _add(self, user, password, role):
        user = str(user).strip()
        if not USER_RE.match(user):
            return "User ID must be 2-40 characters: letters, numbers, . _ - @ (no spaces)."
        if self._find(user):
            return "That User ID already exists."
        if role not in ROLES:
            return "Unknown access level."
        if len(password) < MIN_PASSWORD:
            return "Password must be at least %d characters." % MIN_PASSWORD
        self.users[user] = self._make(password, role)
        self._save()
        return None

    def add_user(self, user, password, role):
        with self.lock:
            return self._add(user, str(password), role)

    def list_users(self):
        with self.lock:
            return [{"user": u, "role": r.get("role", "viewer")}
                    for u, r in sorted(self.users.items(), key=lambda kv: kv[0].lower())]

    def set_role(self, user, role):
        with self.lock:
            u = self._find(user)
            if not u:
                return "No such user."
            if role not in ROLES:
                return "Unknown access level."
            if self.users[u].get("role") == "admin" and role != "admin" and len(self._admins()) <= 1:
                return "There must always be at least one administrator."
            self.users[u]["role"] = role
            self._save()
            self._kick(u)                                    # new role applies on next sign-in
        return None

    def reset_password(self, user, new):
        with self.lock:
            u = self._find(user)
            if not u:
                return "No such user."
            if len(new) < MIN_PASSWORD:
                return "Password must be at least %d characters." % MIN_PASSWORD
            role = self.users[u].get("role", "viewer")
            self.users[u] = self._make(new, role)
            self._save()
            self._kick(u)
        return None

    def delete_user(self, user):
        with self.lock:
            u = self._find(user)
            if not u:
                return "No such user."
            if self.users[u].get("role") == "admin" and len(self._admins()) <= 1:
                return "There must always be at least one administrator."
            del self.users[u]
            self._save()
            self._kick(u)
        return None

    def _kick(self, user, keep=None):
        for t in [t for t, s in self.sessions.items() if s["user"] == user and t != keep]:
            self.sessions.pop(t, None)

    # ---- login ----
    def check(self, user, password):
        with self.lock:
            u = self._find(user)
            rec = self.users.get(u) if u else None
        if rec is None:                                     # same work for unknown users
            _hash(password, _DUMMY_SALT)
            return None
        ok = hmac.compare_digest(_hash(password, rec["salt"], rec.get("iter", ITERATIONS)), rec["hash"])
        return u if ok else None

    def login(self, user, password, ip):
        """Returns (token, error)."""
        now = time.time()
        with self.lock:
            f = self.fails.get(ip, [0, 0])
            if f[1] > now:
                return None, "Too many wrong attempts. Try again in %d minutes." % (int((f[1] - now) // 60) + 1)
        name = self.check(str(user), str(password))
        if name:
            token = secrets.token_urlsafe(32)
            with self.lock:
                self.fails.pop(ip, None)
                self.sessions[token] = {"user": name, "exp": now + SESSION_HOURS * 3600}
            return token, None
        time.sleep(0.6)                                     # slows down guessing
        with self.lock:
            f = self.fails.get(ip, [0, 0])
            f[0] += 1
            if f[0] >= MAX_FAILS:
                f[0], f[1] = 0, now + LOCK_SECONDS
            self.fails[ip] = f
        return None, "Wrong user ID or password."

    def start_session(self, user):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = {"user": user, "exp": time.time() + SESSION_HOURS * 3600}
        return token

    def user_for(self, token):
        """Returns the user name for a valid session, else None."""
        if not token:
            return None
        now = time.time()
        with self.lock:
            s = self.sessions.get(token)
            if not s:
                return None
            if s["exp"] < now or s["user"] not in self.users:
                self.sessions.pop(token, None)
                return None
            s["exp"] = now + SESSION_HOURS * 3600           # sliding expiry
            if len(self.sessions) > 200:                    # tidy up old ones
                for k in [k for k, v in self.sessions.items() if v["exp"] < now]:
                    self.sessions.pop(k, None)
            return s["user"]

    def role_of(self, user):
        with self.lock:
            return self.users.get(user, {}).get("role", "viewer")

    def logout(self, token):
        with self.lock:
            self.sessions.pop(token, None)

    def change_password(self, user, old, new, keep_token=None):
        if not self.check(user, old):
            return "Current password is wrong."
        if len(new) < MIN_PASSWORD:
            return "New password must be at least %d characters." % MIN_PASSWORD
        if new == old:
            return "New password must be different."
        with self.lock:
            role = self.users[user].get("role", "viewer")
            self.users[user] = self._make(new, role)
            self._save()
            self._kick(user, keep=keep_token)               # sign out other devices
        return None
