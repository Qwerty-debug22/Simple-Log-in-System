import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

// BACK END: Netlify serverless function for login, passkey login, and registration.
const GMAIL_RE = /^[A-Za-z0-9._%+-]+@(gmail\.com|googlemail\.com)$/;
const PASSKEY_RE = /^[0-9]+$/;
const DEMO_EMAIL = "demo@gmail.com";
const DEMO_PASS = "demo1234";
const DEMO_PASSKEY = "123456";
const MAX_FAILED_ATTEMPTS = 3;
const LOCKOUT_WINDOW_MS = 30_000;

function hashSecret(val, saltHex = crypto.randomBytes(16).toString("hex")) {
  const digest = crypto.pbkdf2Sync(val, saltHex, 200_000, 32, "sha256").toString("hex");
  return `pbkdf2$${saltHex}$${digest}`;
}

function verifySecret(val, stored) {
  if (!val || !stored || !stored.startsWith("pbkdf2$")) return false;
  const parts = stored.split("$");
  if (parts.length !== 3) return false;
  const [, saltHex, expectedHex] = parts;
  const actualBuf = crypto.pbkdf2Sync(val, saltHex, 200_000, 32, "sha256");
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function signToken(username, secret) {
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const payload = Buffer.from(`${username}|${exp}`).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
  return `${payload}.${sig}`;
}

function getDefaultState() {
  return {
    users: {
      [DEMO_EMAIL]: {
        username: DEMO_EMAIL,
        passwordHash: hashSecret(DEMO_PASS),
        passkeyHash: hashSecret(DEMO_PASSKEY),
      },
    },
    failedAttempts: {},
  };
}

async function loadState(store) {
  // DATA STORAGE (not an RDBMS): auth_state is one JSON object in Netlify Blobs.
  let state = await store.get("auth_state", { type: "json" });
  const defaults = getDefaultState();
  if (!state || !state.users) {
    state = defaults;
  } else if (!state.users[DEMO_EMAIL]) {
    state.users[DEMO_EMAIL] = defaults.users[DEMO_EMAIL];
  }
  if (!state.failedAttempts) state.failedAttempts = {};
  return state;
}

function nowClock() {
  return new Date().toTimeString().slice(0, 8);
}

function recordFail(state, uname) {
  const now = Date.now();
  const list = (state.failedAttempts[uname] || []).filter((t) => now - t < LOCKOUT_WINDOW_MS);
  list.push(now);
  state.failedAttempts[uname] = list;
  const attemptNum = list.length;
  const attemptsLeft = Math.max(0, MAX_FAILED_ATTEMPTS - attemptNum);
  return { attemptNum, attemptsLeft, timeStr: nowClock() };
}

function jsonRes(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

export default async (req) => {
  if (req.method !== "POST") {
    return jsonRes({ ok: false, error: "Method not allowed" }, 405);
  }

  let body;
  try {
    body = await req.json();
  } catch {
    return jsonRes({ ok: false, error: "Invalid request payload" }, 400);
  }

  const action = String(body.action || "");
  const uname = String(body.username || "").trim().toLowerCase();
  const clock = nowClock();

  // DATABASE / RDBMS: no relational database or SQL; Netlify Blobs stores JSON key-value data.
  const store = getStore("ias_auth_store");
  const state = await loadState(store);
  const signingSecret = Netlify.env.get("SESSION_SECRET");
  if (!signingSecret) {
    return jsonRes({ ok: false, error: "Authentication service is not configured" }, 500);
  }

  // BACK-END ACTION: verify the password and track failed login attempts.
  if (action === "login") {
    const pw = String(body.password || "");
    if (!GMAIL_RE.test(uname)) {
      return jsonRes({
        ok: false,
        draftUser: uname,
        error: `Use a valid @gmail.com address (Time: ${clock}).`,
      });
    }

    const user = state.users[uname];
    if (!user || !verifySecret(pw, user.passwordHash)) {
      const { attemptNum, attemptsLeft, timeStr } = recordFail(state, uname);
      await store.setJSON("auth_state", state);

      if (attemptsLeft === 0) {
        return jsonRes({
          ok: false,
          showPopup: true,
          lockedUser: uname,
          draftUser: uname,
          error: `Attempt ${attemptNum}/${MAX_FAILED_ATTEMPTS} failed at ${timeStr}. Enter passkey to log in.`,
        });
      }

      return jsonRes({
        ok: false,
        showPopup: false,
        draftUser: uname,
        error: `Attempt ${attemptNum}/${MAX_FAILED_ATTEMPTS} failed at ${timeStr}. ${attemptsLeft} attempt(s) left.`,
      });
    }

    delete state.failedAttempts[uname];
    await store.setJSON("auth_state", state);
    return jsonRes({ ok: true, user: uname, token: signToken(uname, signingSecret) });
  }

  // BACK-END ACTION: verify the numeric passkey after failed password attempts.
  if (action === "passkey_login") {
    const pk = String(body.passkey || "").trim();
    const user = GMAIL_RE.test(uname) ? state.users[uname] : null;

    if (!pk || !PASSKEY_RE.test(pk) || !user || !verifySecret(pk, user.passkeyHash)) {
      const target = uname || "unknown";
      const { attemptNum, timeStr } = recordFail(state, target);
      await store.setJSON("auth_state", state);
      const reason = !pk ? "empty passkey" : "wrong passkey";
      return jsonRes({
        ok: false,
        showPopup: true,
        lockedUser: uname,
        draftUser: uname,
        error: `Attempt ${attemptNum}/${MAX_FAILED_ATTEMPTS} failed at ${timeStr} (${reason}).`,
      });
    }

    delete state.failedAttempts[uname];
    await store.setJSON("auth_state", state);
    return jsonRes({ ok: true, user: uname, token: signToken(uname, signingSecret) });
  }

  // BACK-END ACTION: validate a new account and save its password/passkey hashes.
  if (action === "register") {
    const pw = String(body.password || "");
    const pk = String(body.passkey || "").trim();
    if (!uname || !pw || !pk) {
      return jsonRes({ ok: false, error: "Fill all fields." });
    }
    if (!GMAIL_RE.test(uname)) {
      return jsonRes({ ok: false, error: "Only @gmail.com addresses are allowed." });
    }
    if (!PASSKEY_RE.test(pk)) {
      return jsonRes({ ok: false, error: "Passkey must contain numbers only (0-9)." });
    }
    if (state.users[uname]) {
      return jsonRes({ ok: false, error: "Gmail account already registered." });
    }

    state.users[uname] = {
      username: uname,
      passwordHash: hashSecret(pw),
      passkeyHash: hashSecret(pk),
    };
    await store.setJSON("auth_state", state);
    return jsonRes({ ok: true, msg: "Account and numeric passkey created. You can log in now." });
  }

  return jsonRes({ ok: false, error: "Unknown action" }, 400);
};
