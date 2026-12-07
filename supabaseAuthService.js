import crypto from "node:crypto";

export const PRINCIPAL_ROLES = new Set(["PRINCIPAL"]);
export const ADMIN_ROLES = new Set(["PRINCIPAL", "ADMIN"]);
export const STAFF_ROLES = new Set(["PRINCIPAL", "ADMIN", "STAFF", "TEACHER"]);
export const DEFAULT_STAFF_TTL_SEC = 3600;
export const DEFAULT_STUDENT_TTL_SEC = 14400;

function base64UrlEncode(bufOrStr) {
  const buf = typeof bufOrStr === "string" ? Buffer.from(bufOrStr, "utf8") : Buffer.from(bufOrStr);
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(str) {
  if (!str || !/^[A-Za-z0-9_-]+$/.test(str)) return null;
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

export function signEdgeSessionToken(input, secret, ttlSeconds = DEFAULT_STAFF_TTL_SEC, nowEpochSec = Math.floor(Date.now() / 1000)) {
  const effectiveSecret = String(secret ?? "").trim();
  if (effectiveSecret.length < 32) {
    const err = new Error(
      "Server signing secret is not configured. Set STAFF_SESSION_SIGNING_SECRET (minimum 32 characters).",
    );
    err.code = "SERVER_SIGNING_SECRET_NOT_CONFIGURED";
    err.status = 500;
    throw err;
  }
  const safeTtl = Math.max(60, Math.min(Math.floor(ttlSeconds), 28800));
  const header = { alg: "HS256", typ: "JWT" };
  const claims = {
    sub: String(input.sub).trim(),
    role: String(input.role).trim().toUpperCase(),
    ...(input.email ? { email: String(input.email).trim() } : {}),
    ...(input.staff_code ? { staff_code: String(input.staff_code).trim() } : {}),
    ...(input.admission_number ? { admission_number: String(input.admission_number).trim() } : {}),
    ...(input.must_change_password !== undefined ? { must_change_password: Boolean(input.must_change_password) } : {}),
    iss: "english-edge-auth",
    iat: nowEpochSec,
    exp: nowEpochSec + safeTtl,
    jti: crypto.randomUUID(),
  };

  const signingInput = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(claims))}`;
  const sig = crypto.createHmac("sha256", effectiveSecret).update(signingInput).digest();
  return {
    token: `${signingInput}.${base64UrlEncode(sig)}`,
    expiresAt: claims.exp,
    expiresIn: safeTtl,
    claims,
  };
}

export function verifyEdgeSessionToken(rawToken, secret, nowEpochSec = Math.floor(Date.now() / 1000)) {
  const token = String(rawToken ?? "").trim();
  if (!token) {
    return { ok: false, status: 401, code: "MISSING_TOKEN", message: "Missing authenticated session token." };
  }
  const effectiveSecret = String(secret ?? "").trim();
  if (effectiveSecret.length < 32) {
    return {
      ok: false,
      status: 500,
      code: "SERVER_SIGNING_SECRET_NOT_CONFIGURED",
      message: "Server signing secret is not configured. Set STAFF_SESSION_SIGNING_SECRET (minimum 32 characters).",
    };
  }

  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) {
    return { ok: false, status: 401, code: "MALFORMED_TOKEN", message: "Malformed session token." };
  }

  const [encodedHeader, encodedPayload, encodedSig] = parts;
  const headerBuf = base64UrlDecode(encodedHeader);
  const payloadBuf = base64UrlDecode(encodedPayload);
  const sigBuf = base64UrlDecode(encodedSig);
  if (!headerBuf || !payloadBuf || !sigBuf) {
    return { ok: false, status: 401, code: "MALFORMED_TOKEN", message: "Invalid base64url token encoding." };
  }

  let headerObj;
  let payloadObj;
  try {
    headerObj = JSON.parse(headerBuf.toString("utf8"));
    payloadObj = JSON.parse(payloadBuf.toString("utf8"));
  } catch {
    return { ok: false, status: 401, code: "MALFORMED_TOKEN", message: "Unreadable session token JSON." };
  }

  if (!headerObj || typeof headerObj !== "object" || headerObj.alg !== "HS256" || headerObj.typ !== "JWT") {
    return { ok: false, status: 401, code: "UNSUPPORTED_TOKEN_ALGORITHM", message: "Unsupported token algorithm." };
  }

  const expectedSig = crypto
    .createHmac("sha256", effectiveSecret)
    .update(`${encodedHeader}.${encodedPayload}`)
    .digest();
  if (sigBuf.length !== expectedSig.length || !crypto.timingSafeEqual(sigBuf, expectedSig)) {
    return { ok: false, status: 401, code: "INVALID_SIGNATURE", message: "Invalid session token signature." };
  }

  if (payloadObj.iss !== "english-edge-auth") {
    return { ok: false, status: 401, code: "INVALID_CLAIMS", message: "Invalid session token issuer." };
  }

  const sub = String(payloadObj.sub ?? "").trim();
  const role = String(payloadObj.role ?? "").trim().toUpperCase();
  const iat = Number(payloadObj.iat);
  const exp = Number(payloadObj.exp);
  if (!sub || !Number.isFinite(iat) || !Number.isFinite(exp)) {
    return { ok: false, status: 401, code: "INVALID_CLAIMS", message: "Incomplete session token claims." };
  }
  if (!["PRINCIPAL", "ADMIN", "STAFF", "TEACHER", "STUDENT"].includes(role)) {
    return { ok: false, status: 401, code: "INVALID_CLAIMS", message: "Invalid session role." };
  }
  if (nowEpochSec >= exp) {
    return { ok: false, status: 401, code: "TOKEN_EXPIRED", message: "Session token expired. Please sign in again." };
  }
  if (iat > nowEpochSec + 60) {
    return { ok: false, status: 401, code: "INVALID_CLAIMS", message: "Invalid session timestamp." };
  }

  return { ok: true, claims: { ...payloadObj, sub, role, iat, exp } };
}

export function extractEdgeSessionToken(req, anonKey = "") {
  const stripBearer = (val) => {
    const trimmed = String(val ?? "").trim();
    if (trimmed.toLowerCase().startsWith("bearer ")) {
      return trimmed.slice(7).trim();
    }
    return trimmed;
  };

  const dedicated = stripBearer(req.headers["x-edge-session"]);
  if (dedicated && dedicated !== anonKey) return dedicated;

  const auth = String(req.headers.authorization ?? "").trim();
  if (auth.toLowerCase().startsWith("bearer ")) {
    const candidate = auth.slice(7).trim();
    if (candidate && candidate !== anonKey) return candidate;
  }
  return "";
}

function normalizeClassToken(raw) {
  const trimmed = String(raw ?? "").trim().toLowerCase();
  const digits = trimmed.replace(/[^0-9]/g, "");
  return digits ? `class_${digits}` : trimmed;
}

export function matchesStudentClassAndSection(targetClass, targetSection, studentClassName, studentSection, targetClasses = []) {
  const cleanStudentClass = normalizeClassToken(studentClassName);
  const cleanStudentSection = String(studentSection ?? "")
    .trim()
    .replace(/^section\s+/i, "")
    .toLowerCase();

  let classMatch = false;
  if (Array.isArray(targetClasses) && targetClasses.length > 0) {
    classMatch = targetClasses.some((c) => {
      const low = String(c ?? "").trim().toLowerCase();
      return !low || low === "all classes" || low === "all" || normalizeClassToken(low) === cleanStudentClass;
    });
  } else {
    const cleanTargetClass = String(targetClass ?? "").trim();
    const parts = cleanTargetClass.split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length === 0) {
      classMatch = true;
    } else {
      classMatch = parts.some((p) => {
        const low = p.toLowerCase();
        return low === "all classes" || low === "all" || normalizeClassToken(low) === cleanStudentClass;
      });
    }
  }

  if (!classMatch) return false;

  const cleanTargetSection = String(targetSection ?? "")
    .trim()
    .replace(/^section\s+/i, "")
    .toLowerCase();
  if (!cleanTargetSection || cleanTargetSection === "all sections" || cleanTargetSection === "all") {
    return true;
  }
  return cleanTargetSection === cleanStudentSection;
}

/**
 * Integrates with the existing English Edge Supabase PostgreSQL database, custom staff/student
 * RPC authentication (never assuming auth.uid() represents custom staff IDs), and legacy
 * Supabase Storage signed URL fallback during B2 transition.
 */
export class SupabaseAuthAndDataService {
  constructor(config, options = {}) {
    this.url = config.supabase.url.replace(/\/+$/, "");
    this.serviceRoleKey = config.supabase.serviceRoleKey;
    this.anonKey = config.supabase.anonKey;
    this.signingSecret = config.auth.signingSecret;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.nowEpochSec = options.nowEpochSec ?? (() => Math.floor(Date.now() / 1000));
  }

  serviceHeaders(extra = {}) {
    return {
      apikey: this.serviceRoleKey,
      Authorization: `Bearer ${this.serviceRoleKey}`,
      ...extra,
    };
  }

  async verifyStaffCredentials(identifier, password) {
    if (!this.serviceRoleKey) {
      return {
        ok: false,
        status: 500,
        code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
        message: "Backend Supabase service-role key is not configured (SUPABASE_SERVICE_ROLE_KEY).",
      };
    }
    const cleanIdentifier = String(identifier ?? "").trim();
    const rawPassword = String(password ?? "");
    const res = await this.fetchImpl(`${this.url}/rest/v1/rpc/verify_staff_credentials`, {
      method: "POST",
      headers: this.serviceHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        p_identifier: cleanIdentifier,
        p_password: rawPassword,
      }),
    });
    const text = await res.text();
    if (!res.ok) {
      let msg = "Invalid staff credentials.";
      let status = 401;
      let code = "INVALID_CREDENTIALS";
      let rpcMissing = res.status === 404;
      try {
        const parsed = JSON.parse(text);
        if (parsed.message) msg = parsed.message;
        if (parsed.code === "PGRST202") rpcMissing = true;
        if (parsed.code === "42501" || msg.toLowerCase().includes("deactivated")) {
          status = 403;
          code = "STAFF_DEACTIVATED";
        }
        if (msg.toLowerCase().includes("no api key found")) {
          status = 500;
          code = "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED";
          msg = "Backend Supabase service-role key is invalid or missing (SUPABASE_SERVICE_ROLE_KEY).";
        }
      } catch {
        // Generic error
      }
      if (rpcMissing) {
        return this.verifyStaffViaTableFallback(cleanIdentifier, rawPassword);
      }
      return { ok: false, status, code, message: msg };
    }
    const parsed = JSON.parse(text);
    const row = Array.isArray(parsed) ? parsed[0] : parsed;
    if (!row?.id || !STAFF_ROLES.has(String(row.role).toUpperCase()) || row.is_active !== true) {
      return { ok: false, status: 403, message: "Staff account is inactive or unauthorized." };
    }
    return {
      ok: true,
      staff: {
        id: String(row.id),
        staff_code: String(row.staff_code ?? ""),
        full_name: String(row.full_name ?? ""),
        email: String(row.email ?? ""),
        role: String(row.role).toUpperCase(),
        department: String(row.department ?? ""),
        is_active: true,
      },
    };
  }

  async verifyStaffViaTableFallback(cleanIdentifier, rawPassword) {
    if (!cleanIdentifier || !rawPassword) {
      return { ok: false, status: 401, code: "INVALID_CREDENTIALS", message: "Invalid staff credentials." };
    }
    const isEmail = cleanIdentifier.includes("@");
    const filter = isEmail
      ? `email=ilike.${encodeURIComponent(cleanIdentifier.toLowerCase())}`
      : `staff_code=eq.${encodeURIComponent(cleanIdentifier.toUpperCase())}`;
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/staff?${filter}&select=id,staff_code,full_name,email,role,department,is_active,password_hash&limit=1`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      if (errText.toLowerCase().includes("no api key found") || res.status === 401 || res.status === 403) {
        return {
          ok: false,
          status: 500,
          code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
          message: "Backend Supabase service-role key is invalid or missing (SUPABASE_SERVICE_ROLE_KEY).",
        };
      }
      return { ok: false, status: 401, code: "STAFF_LOOKUP_FAILED", message: "Invalid staff credentials." };
    }
    const rows = await res.json();
    const row = Array.isArray(rows) ? rows[0] : null;
    if (!row?.id) {
      return { ok: false, status: 401, code: "INVALID_CREDENTIALS", message: "Invalid staff credentials." };
    }
    if (row.is_active !== true || !STAFF_ROLES.has(String(row.role).toUpperCase())) {
      return { ok: false, status: 403, code: "STAFF_DEACTIVATED", message: "Staff account is inactive or unauthorized." };
    }
    const expectedHash = crypto
      .createHash("sha256")
      .update(`englishedge_salt_${rawPassword}`, "utf8")
      .digest("hex");
    const storedHash = String(row.password_hash ?? "").trim();
    const storedLower = storedHash.toLowerCase();
    let match = false;
    if (storedLower && storedLower.length === expectedHash.length) {
      match = crypto.timingSafeEqual(Buffer.from(storedLower, "utf8"), Buffer.from(expectedHash, "utf8"));
    }

    // If staff uses Supabase Auth password hashing (bcrypt $2... or empty local password_hash)
    // and identifier is an email, verify password against Supabase GoTrue and validate auth_user_id mapping.
    if (!match && isEmail && (!storedHash || storedHash.startsWith("$2")) && this.anonKey) {
      try {
        const goTrueRes = await this.fetchImpl(`${this.url}/auth/v1/token?grant_type=password`, {
          method: "POST",
          headers: {
            apikey: this.anonKey,
            Authorization: `Bearer ${this.anonKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            email: cleanIdentifier.toLowerCase(),
            password: rawPassword,
          }),
        });
        if (goTrueRes.ok) {
          const goTrueJson = await goTrueRes.json().catch(() => null);
          const accessToken = String(goTrueJson?.access_token ?? "").trim();
          if (accessToken) {
            return await this.verifySupabaseAccessTokenAndResolveStaff(accessToken);
          }
        }
      } catch {
        // Fall through to INVALID_CREDENTIALS
      }
    }

    if (!match) {
      return { ok: false, status: 401, code: "INVALID_CREDENTIALS", message: "Invalid staff credentials." };
    }
    return {
      ok: true,
      staff: {
        id: String(row.id),
        staff_code: String(row.staff_code ?? ""),
        full_name: String(row.full_name ?? ""),
        email: String(row.email ?? ""),
        role: String(row.role).toUpperCase(),
        department: String(row.department ?? ""),
        is_active: true,
      },
    };
  }

  /**
   * Validates a Supabase Auth access token server-side via GoTrue (/auth/v1/user)
   * using SUPABASE_SERVICE_ROLE_KEY, never trusting client-supplied claims or roles,
   * and resolves the authoritative public.staff record via:
   *   1. public.staff.auth_user_id = authUser.id (preferred UUID mapping)
   *   2. public.staff.id = authUser.id (UUID match)
   *   3. Unambiguous verified email match when auth_user_id is not yet bound
   * Fails closed with an explicit missing-mapping diagnostic if no reliable match exists.
   */
  async verifySupabaseAccessTokenAndResolveStaff(rawAccessToken) {
    if (!this.serviceRoleKey) {
      return {
        ok: false,
        status: 500,
        code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
        message: "Backend Supabase service-role key is not configured (SUPABASE_SERVICE_ROLE_KEY).",
      };
    }

    let cleanToken = String(rawAccessToken ?? "").trim();
    if (cleanToken.toLowerCase().startsWith("bearer ")) {
      cleanToken = cleanToken.slice(7).trim();
    }
    if (!cleanToken || cleanToken.length > 8192) {
      return {
        ok: false,
        status: 400,
        code: "MISSING_SUPABASE_TOKEN",
        message: "A valid Supabase access token is required.",
      };
    }

    let authRes;
    let authBodyText = "";
    try {
      authRes = await this.fetchImpl(`${this.url}/auth/v1/user`, {
        method: "GET",
        headers: {
          apikey: this.serviceRoleKey,
          Authorization: `Bearer ${cleanToken}`,
        },
      });
      authBodyText = await authRes.text();
    } catch {
      return {
        ok: false,
        status: 502,
        code: "SUPABASE_AUTH_VERIFY_FAILED",
        message: "Unable to verify Supabase access token against Supabase Auth.",
      };
    }

    if (!authRes.ok) {
      if (authBodyText.toLowerCase().includes("no api key found")) {
        return {
          ok: false,
          status: 500,
          code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
          message: "Backend Supabase service-role key is invalid or missing (SUPABASE_SERVICE_ROLE_KEY).",
        };
      }
      return {
        ok: false,
        status: 401,
        code: "INVALID_SUPABASE_TOKEN",
        message: "Supabase access token is invalid, expired, or revoked.",
      };
    }

    let authUser;
    try {
      authUser = JSON.parse(authBodyText);
    } catch {
      return {
        ok: false,
        status: 401,
        code: "INVALID_SUPABASE_TOKEN",
        message: "Supabase Auth returned an unreadable user response.",
      };
    }

    const authUserId = String(authUser?.id ?? "").trim();
    const aud = String(authUser?.aud ?? "").trim();
    if (!authUserId || !/^[A-Za-z0-9_-]{4,128}$/.test(authUserId) || (aud && aud !== "authenticated")) {
      return {
        ok: false,
        status: 401,
        code: "INVALID_SUPABASE_TOKEN",
        message: "Supabase access token does not represent an authenticated user.",
      };
    }

    const authEmail = String(authUser?.email ?? "").trim().toLowerCase();
    const isEmailVerified = Boolean(
      authUser?.email_confirmed_at ||
        authUser?.confirmed_at ||
        authUser?.user_metadata?.email_verified === true,
    );

    const parseJsonSafe = (raw) => {
      try {
        return JSON.parse(raw);
      } catch {
        return null;
      }
    };

    const isServiceKeyError = (status, rawText) =>
      String(rawText ?? "").toLowerCase().includes("no api key found") || status === 401 || status === 403;

    let matchedRow = null;
    let mappingSource = "";
    let authUserIdColumnMissing = false;

    // 1. Primary mapping: public.staff.auth_user_id == Supabase auth.users.id
    const byAuthIdRes = await this.fetchImpl(
      `${this.url}/rest/v1/staff?auth_user_id=eq.${encodeURIComponent(authUserId)}&select=id,auth_user_id,staff_code,full_name,email,role,department,is_active&limit=2`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    const byAuthIdText = await byAuthIdRes.text();
    if (!byAuthIdRes.ok) {
      if (isServiceKeyError(byAuthIdRes.status, byAuthIdText)) {
        return {
          ok: false,
          status: 500,
          code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
          message: "Backend Supabase service-role key is invalid or missing (SUPABASE_SERVICE_ROLE_KEY).",
        };
      }
      const errObj = parseJsonSafe(byAuthIdText);
      const errCode = String(errObj?.code ?? "");
      const errMsg = String(errObj?.message ?? byAuthIdText).toLowerCase();
      if (
        byAuthIdRes.status === 400 &&
        (errCode === "PGRST204" || errCode === "42703" || errMsg.includes("auth_user_id"))
      ) {
        authUserIdColumnMissing = true;
      } else {
        return {
          ok: false,
          status: 502,
          code: "STAFF_LOOKUP_FAILED",
          message: "Unable to query public.staff by auth_user_id.",
        };
      }
    } else {
      const rows = parseJsonSafe(byAuthIdText);
      if (Array.isArray(rows) && rows.length > 1) {
        return {
          ok: false,
          status: 409,
          code: "AMBIGUOUS_STAFF_MAPPING",
          message: `Multiple public.staff records are linked to auth_user_id ${authUserId}.`,
        };
      }
      if (Array.isArray(rows) && rows.length === 1) {
        matchedRow = rows[0];
        mappingSource = "auth_user_id";
      }
    }

    // 2. Secondary UUID mapping: public.staff.id == Supabase auth.users.id
    if (!matchedRow) {
      const selectCols = authUserIdColumnMissing
        ? "id,staff_code,full_name,email,role,department,is_active"
        : "id,auth_user_id,staff_code,full_name,email,role,department,is_active";
      const byStaffIdRes = await this.fetchImpl(
        `${this.url}/rest/v1/staff?id=eq.${encodeURIComponent(authUserId)}&select=${selectCols}&limit=1`,
        { method: "GET", headers: this.serviceHeaders() },
      );
      const byStaffIdText = await byStaffIdRes.text();
      if (byStaffIdRes.ok) {
        const rows = parseJsonSafe(byStaffIdText);
        if (Array.isArray(rows) && rows.length === 1) {
          const candidate = rows[0];
          const existingAuthId = String(candidate?.auth_user_id ?? "").trim();
          if (existingAuthId && existingAuthId.toLowerCase() !== authUserId.toLowerCase()) {
            return {
              ok: false,
              status: 403,
              code: "STAFF_MAPPING_MISMATCH",
              message: `public.staff record ${candidate.id} is linked to a different Supabase user UUID.`,
            };
          }
          matchedRow = candidate;
          mappingSource = "staff_id";
        }
      } else if (isServiceKeyError(byStaffIdRes.status, byStaffIdText)) {
        return {
          ok: false,
          status: 500,
          code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
          message: "Backend Supabase service-role key is invalid or missing (SUPABASE_SERVICE_ROLE_KEY).",
        };
      }
    }

    // 3. Secondary verified-email mapping (ONLY when verified by Supabase Auth, unambiguous, and auth_user_id is unbound)
    if (!matchedRow && authEmail && authEmail.includes("@") && isEmailVerified) {
      const selectCols = authUserIdColumnMissing
        ? "id,staff_code,full_name,email,role,department,is_active"
        : "id,auth_user_id,staff_code,full_name,email,role,department,is_active";
      const byEmailRes = await this.fetchImpl(
        `${this.url}/rest/v1/staff?email=ilike.${encodeURIComponent(authEmail)}&select=${selectCols}&limit=2`,
        { method: "GET", headers: this.serviceHeaders() },
      );
      const byEmailText = await byEmailRes.text();
      if (byEmailRes.ok) {
        const rows = parseJsonSafe(byEmailText);
        if (Array.isArray(rows) && rows.length > 1) {
          return {
            ok: false,
            status: 409,
            code: "AMBIGUOUS_STAFF_MAPPING",
            message: "Multiple public.staff records matched this verified email. Set public.staff.auth_user_id to disambiguate.",
          };
        }
        if (Array.isArray(rows) && rows.length === 1) {
          const candidate = rows[0];
          const existingAuthId = String(candidate?.auth_user_id ?? "").trim();
          if (existingAuthId && existingAuthId.toLowerCase() !== authUserId.toLowerCase()) {
            return {
              ok: false,
              status: 403,
              code: "STAFF_MAPPING_MISMATCH",
              message: `public.staff record for this email is already bound to a different Supabase Auth user.`,
            };
          }
          matchedRow = candidate;
          mappingSource = "verified_email";

          // Best-effort atomic backfill of auth_user_id if column exists and is currently NULL
          if (!authUserIdColumnMissing && !existingAuthId && candidate?.id) {
            await this.fetchImpl(
              `${this.url}/rest/v1/staff?id=eq.${encodeURIComponent(String(candidate.id))}&auth_user_id=is.null`,
              {
                method: "PATCH",
                headers: this.serviceHeaders({ "Content-Type": "application/json" }),
                body: JSON.stringify({ auth_user_id: authUserId }),
              },
            ).catch(() => null);
          }
        }
      } else if (isServiceKeyError(byEmailRes.status, byEmailText)) {
        return {
          ok: false,
          status: 500,
          code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
          message: "Backend Supabase service-role key is invalid or missing (SUPABASE_SERVICE_ROLE_KEY).",
        };
      }
    }

    if (!matchedRow?.id) {
      const schemaHint = authUserIdColumnMissing
        ? " Apply migration 20261207_staff_auth_user_id_mapping.sql to add public.staff.auth_user_id and link this user."
        : " Link this user's Supabase Auth UUID in public.staff.auth_user_id.";
      const verifyHint =
        authEmail && !isEmailVerified
          ? " Supabase Auth email is unverified so email fallback was blocked."
          : "";
      return {
        ok: false,
        status: 403,
        code: "STAFF_RECORD_NOT_MAPPED",
        message: `Authenticated Supabase user (${authUserId}) is not mapped to any public.staff record.${verifyHint}${schemaHint}`,
      };
    }

    const staffRole = String(matchedRow.role ?? "").trim().toUpperCase();
    if (matchedRow.is_active !== true) {
      return {
        ok: false,
        status: 403,
        code: "STAFF_DEACTIVATED",
        message: "Staff account is deactivated.",
      };
    }
    if (!STAFF_ROLES.has(staffRole)) {
      return {
        ok: false,
        status: 403,
        code: "STAFF_ROLE_UNAUTHORIZED",
        message: "Account does not have an authorized staff or admin role in public.staff.",
      };
    }

    const mustChangePassword =
      authUser?.app_metadata?.must_change_password === true ||
      authUser?.user_metadata?.must_change_password === true;

    return {
      ok: true,
      mappingSource,
      staff: {
        id: String(matchedRow.id),
        auth_user_id: authUserId,
        staff_code: String(matchedRow.staff_code ?? ""),
        full_name: String(matchedRow.full_name ?? ""),
        email: String(matchedRow.email ?? ""),
        role: staffRole,
        department: String(matchedRow.department ?? ""),
        is_active: true,
        must_change_password: mustChangePassword,
      },
    };
  }

  async authenticateStudent(admissionNumber, password) {
    if (!this.serviceRoleKey) {
      return {
        ok: false,
        status: 500,
        code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
        message: "Backend Supabase service-role key is not configured (SUPABASE_SERVICE_ROLE_KEY).",
      };
    }
    const res = await this.fetchImpl(`${this.url}/rest/v1/rpc/authenticate_student`, {
      method: "POST",
      headers: this.serviceHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        p_admission_number: String(admissionNumber ?? "").trim().toUpperCase(),
        p_password: String(password ?? ""),
      }),
    });
    const text = await res.text();
    if (!res.ok) {
      let msg = "Invalid admission number or password.";
      let status = 401;
      let code = "INVALID_STUDENT_CREDENTIALS";
      try {
        const parsed = JSON.parse(text);
        if (parsed.message) msg = parsed.message;
        if (msg.toLowerCase().includes("no api key found")) {
          status = 500;
          code = "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED";
          msg = "Backend Supabase service-role key is invalid or missing (SUPABASE_SERVICE_ROLE_KEY).";
        }
      } catch {
        // Generic error
      }
      return { ok: false, status, code, message: msg };
    }
    const parsed = JSON.parse(text);
    const row = Array.isArray(parsed) ? parsed[0] : parsed;
    if (!row?.id) return { ok: false, status: 401, code: "INVALID_STUDENT_CREDENTIALS", message: "Invalid student credentials." };
    return {
      ok: true,
      student: {
        id: String(row.id),
        admission_number: String(row.admission_number ?? ""),
        full_name: String(row.full_name ?? ""),
        class_number: Number(row.class_number ?? 10),
        class_name: String(row.class_name ?? "Class 10"),
        section: String(row.section ?? ""),
        xp: Number(row.xp ?? 100),
        streak: Number(row.streak ?? 1),
      },
    };
  }

  async fetchStaffById(staffId) {
    let res = await this.fetchImpl(
      `${this.url}/rest/v1/staff?id=eq.${encodeURIComponent(staffId)}&select=id,auth_user_id,staff_code,full_name,email,role,department,is_active&limit=1`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok && res.status === 400) {
      res = await this.fetchImpl(
        `${this.url}/rest/v1/staff?id=eq.${encodeURIComponent(staffId)}&select=id,staff_code,full_name,email,role,department,is_active&limit=1`,
        { method: "GET", headers: this.serviceHeaders() },
      );
    }
    if (!res.ok) return null;
    const rows = await res.json();
    const row = Array.isArray(rows) ? rows[0] : null;
    if (!row?.id) return null;
    return {
      id: String(row.id),
      auth_user_id: String(row.auth_user_id ?? ""),
      staff_code: String(row.staff_code ?? ""),
      full_name: String(row.full_name ?? ""),
      email: String(row.email ?? ""),
      role: String(row.role ?? "").toUpperCase(),
      department: String(row.department ?? ""),
      is_active: row.is_active === true,
    };
  }

  async fetchStudentById(studentId) {
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/students?id=eq.${encodeURIComponent(studentId)}&select=id,admission_number,full_name,class_number,class_name,section&limit=1`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) return null;
    const rows = await res.json();
    const row = Array.isArray(rows) ? rows[0] : null;
    if (!row?.id) return null;
    return {
      id: String(row.id),
      admission_number: String(row.admission_number ?? ""),
      full_name: String(row.full_name ?? ""),
      class_number: Number(row.class_number ?? 10),
      class_name: String(row.class_name ?? "Class 10"),
      section: String(row.section ?? ""),
    };
  }

  /**
   * Verifies any caller (Staff/Admin/Teacher OR Student) against the live Supabase database.
   */
  async authenticateRequest(
    req,
    { requireStaff = false, requireAdmin = false, requirePrincipal = false, allowPendingPasswordChange = false } = {},
  ) {
    const token = extractEdgeSessionToken(req, this.anonKey);
    const verified = verifyEdgeSessionToken(token, this.signingSecret, this.nowEpochSec());
    if (!verified.ok) {
      return { ok: false, status: verified.status ?? 401, code: verified.code, message: verified.message };
    }

    const { sub, role } = verified.claims;
    if (!this.serviceRoleKey) {
      return {
        ok: false,
        status: 500,
        code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
        message: "Backend Supabase service-role key is not configured (SUPABASE_SERVICE_ROLE_KEY).",
      };
    }
    if (STAFF_ROLES.has(role)) {
      const staff = await this.fetchStaffById(sub);
      if (!staff || !staff.is_active || !STAFF_ROLES.has(staff.role)) {
        return { ok: false, status: 403, code: "STAFF_FORBIDDEN", message: "Staff account is inactive or unauthorized." };
      }
      if (verified.claims.must_change_password === true && !allowPendingPasswordChange) {
        return {
          ok: false,
          status: 403,
          code: "PASSWORD_CHANGE_REQUIRED",
          message: "You must change your temporary password on first login before accessing staff tools.",
        };
      }
      if (requirePrincipal && !PRINCIPAL_ROLES.has(staff.role)) {
        return { ok: false, status: 403, code: "PRINCIPAL_REQUIRED", message: "Principal privileges are required." };
      }
      if (requireAdmin && !ADMIN_ROLES.has(staff.role)) {
        return { ok: false, status: 403, code: "ADMIN_REQUIRED", message: "Administrator privileges are required." };
      }
      return {
        ok: true,
        actorType: "STAFF",
        staff: { ...staff, must_change_password: Boolean(verified.claims.must_change_password) },
        claims: verified.claims,
      };
    }

    if (requireStaff || requireAdmin || requirePrincipal) {
      return { ok: false, status: 403, code: "FORBIDDEN_ROLE", message: "Students are not permitted to perform this operation." };
    }

    const student = await this.fetchStudentById(sub);
    if (!student) {
      return { ok: false, status: 401, code: "STUDENT_NOT_FOUND", message: "Student account not found." };
    }
    return { ok: true, actorType: "STUDENT", student, claims: verified.claims };
  }

  // ---------------------------------------------------------------------------
  // Supabase PostgreSQL Media Metadata Access (audio_podcasts & videos)
  // ---------------------------------------------------------------------------
  async listAudioPodcasts(publishedOnly = false) {
    const filter = publishedOnly ? "&status=eq.PUBLISHED" : "";
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/audio_podcasts?select=*${filter}&order=created_at.desc`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) throw new Error(`Failed to list audio_podcasts (HTTP ${res.status})`);
    const rows = await res.json();
    return Array.isArray(rows) ? rows : [];
  }

  async findAudioPodcast({ id, audioPath, b2ObjectKey }) {
    const queryOnce = async (filter) => {
      const res = await this.fetchImpl(
        `${this.url}/rest/v1/audio_podcasts?${filter}&select=*&limit=1`,
        { method: "GET", headers: this.serviceHeaders() },
      );
      if (!res.ok) return null;
      const rows = await res.json();
      return Array.isArray(rows) && rows.length > 0 ? rows[0] : null;
    };

    if (id) {
      const byId = await queryOnce(`id=eq.${encodeURIComponent(id)}`);
      if (byId) return byId;
    }
    const candidatePath = String(audioPath || b2ObjectKey || "").trim();
    if (candidatePath) {
      const byPath = await queryOnce(`audio_path=eq.${encodeURIComponent(candidatePath)}`);
      if (byPath) return byPath;
    }
    if (b2ObjectKey) {
      const byB2 = await queryOnce(`b2_object_key=eq.${encodeURIComponent(b2ObjectKey)}`);
      if (byB2) return byB2;
    }
    return null;
  }

  async upsertAudioPodcast(payload) {
    const send = async (body) => {
      const res = await this.fetchImpl(`${this.url}/rest/v1/audio_podcasts?on_conflict=id`, {
        method: "POST",
        headers: this.serviceHeaders({
          "Content-Type": "application/json",
          Prefer: "resolution=merge-duplicates,return=representation",
        }),
        body: JSON.stringify(body),
      });
      const text = await res.text();
      return { res, text };
    };

    let { res, text } = await send(payload);
    if (!res.ok && res.status === 400 && text.toLowerCase().includes("pgrst204")) {
      // Fallback gracefully to the core live public.audio_podcasts columns
      const allowedCols = new Set([
        "id",
        "title",
        "description",
        "audio_path",
        "duration",
        "target_class",
        "category",
        "status",
        "created_at",
      ]);
      const stripped = {};
      for (const [k, v] of Object.entries(payload)) {
        if (allowedCols.has(k) && v !== undefined) {
          stripped[k] = v;
        }
      }
      ({ res, text } = await send(stripped));
    }
    if (!res.ok) {
      throw new Error(`Failed to save audio_podcasts metadata (HTTP ${res.status}): ${text}`);
    }
    const parsed = text ? JSON.parse(text) : payload;
    return Array.isArray(parsed) ? parsed[0] : parsed;
  }

  async deleteAudioPodcastRow(id) {
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/audio_podcasts?id=eq.${encodeURIComponent(id)}`,
      { method: "DELETE", headers: this.serviceHeaders() },
    );
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`Database delete failed on audio_podcasts (HTTP ${res.status}): ${text}`);
    }
    return true;
  }

  async listVideos(publishedOnly = false) {
    const filter = publishedOnly ? "&status=eq.PUBLISHED" : "";
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/videos?select=*${filter}&order=created_at.desc`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) throw new Error(`Failed to list videos (HTTP ${res.status})`);
    const rows = await res.json();
    return Array.isArray(rows) ? rows : [];
  }

  async findVideo({ id, storagePath, b2ObjectKey }) {
    const queryOnce = async (filter) => {
      const res = await this.fetchImpl(
        `${this.url}/rest/v1/videos?${filter}&select=*&limit=1`,
        { method: "GET", headers: this.serviceHeaders() },
      );
      if (!res.ok) return null;
      const rows = await res.json();
      return Array.isArray(rows) && rows.length > 0 ? rows[0] : null;
    };

    if (id) {
      const byId = await queryOnce(`id=eq.${encodeURIComponent(id)}`);
      if (byId) return byId;
    }
    const candidatePath = String(storagePath || b2ObjectKey || "").trim();
    if (candidatePath) {
      const byPath = await queryOnce(`storage_path=eq.${encodeURIComponent(candidatePath)}`);
      if (byPath) return byPath;
    }
    if (b2ObjectKey) {
      const byB2 = await queryOnce(`b2_object_key=eq.${encodeURIComponent(b2ObjectKey)}`);
      if (byB2) return byB2;
    }
    return null;
  }

  async upsertVideo(payload) {
    const send = async (body) => {
      const res = await this.fetchImpl(`${this.url}/rest/v1/videos?on_conflict=id`, {
        method: "POST",
        headers: this.serviceHeaders({
          "Content-Type": "application/json",
          Prefer: "resolution=merge-duplicates,return=representation",
        }),
        body: JSON.stringify(body),
      });
      const text = await res.text();
      return { res, text };
    };

    let { res, text } = await send(payload);
    if (!res.ok && res.status === 400 && text.toLowerCase().includes("pgrst204")) {
      const allowedCols = new Set([
        "id",
        "title",
        "description",
        "target_class",
        "target_classes",
        "target_section",
        "category",
        "duration",
        "video_url",
        "thumbnail_url",
        "status",
        "storage_path",
        "cloudinary_public_id",
        "lesson_notes",
        "created_by",
        "created_at",
        "updated_at",
        "source_type",
        "youtube_video_id",
        "require_like",
        "require_subscribe",
        "is_featured",
        "language",
      ]);
      const stripped = {};
      for (const [k, v] of Object.entries(payload)) {
        if (allowedCols.has(k) && v !== undefined) {
          stripped[k] = v;
        }
      }
      ({ res, text } = await send(stripped));
    }
    if (!res.ok) {
      throw new Error(`Failed to save videos metadata (HTTP ${res.status}): ${text}`);
    }
    const parsed = text ? JSON.parse(text) : payload;
    return Array.isArray(parsed) ? parsed[0] : parsed;
  }

  async deleteVideoRow(id) {
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/videos?id=eq.${encodeURIComponent(id)}`,
      { method: "DELETE", headers: this.serviceHeaders() },
    );
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`Database delete failed on videos (HTTP ${res.status}): ${text}`);
    }
    return true;
  }

  // ---------------------------------------------------------------------------
  // Existing Supabase Storage Fallback (Read/Sign ONLY — never deletes originals!)
  // ---------------------------------------------------------------------------
  async createSupabaseFallbackSignedUrl(bucket, storagePath, expiresInSeconds = 300) {
    const cleanPath = String(storagePath ?? "").replace(/^\/+/, "");
    const clampedTtl = Math.max(60, Math.min(Math.floor(Number(expiresInSeconds) || 300), 900));
    const res = await this.fetchImpl(
      `${this.url}/storage/v1/object/sign/${encodeURIComponent(bucket)}/${cleanPath}`,
      {
        method: "POST",
        headers: this.serviceHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ expiresIn: clampedTtl }),
      },
    );
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Supabase fallback signed URL failed (HTTP ${res.status}): ${text}`);
    }
    const parsed = JSON.parse(text);
    const signedPart = String(parsed.signedURL ?? parsed.signedUrl ?? "").trim();
    if (!signedPart) throw new Error("Supabase Storage did not return signedURL.");
    const signedUrl = signedPart.startsWith("http")
      ? signedPart
      : `${this.url}/storage/v1${signedPart.startsWith("/") ? signedPart : `/${signedPart}`}`;
    return {
      signedUrl,
      expiresIn: clampedTtl,
      expiresAt: this.nowEpochSec() + clampedTtl,
    };
  }

  async downloadFromSupabaseStorage(bucket, storagePath, rangeHeader = null) {
    const cleanPath = String(storagePath ?? "").replace(/^\/+/, "");
    const extra = rangeHeader ? { Range: String(rangeHeader).trim() } : {};
    const res = await this.fetchImpl(
      `${this.url}/storage/v1/object/${encodeURIComponent(bucket)}/${cleanPath}`,
      { method: "GET", headers: this.serviceHeaders(extra) },
    );
    if (!res.ok && res.status !== 206) {
      throw new Error(`Could not download legacy Supabase object '${bucket}/${cleanPath}' (HTTP ${res.status})`);
    }
    const contentType = res.headers.get("content-type") ?? "application/octet-stream";
    const contentRange = res.headers.get("content-range") ?? null;
    const buf = new Uint8Array(await res.arrayBuffer());
    return {
      bytes: buf,
      contentType,
      contentRange,
      statusCode: res.status === 206 ? 206 : 200,
    };
  }

  // ---------------------------------------------------------------------------
  // Notifications, Deliveries, Preferences, Device Push Tokens & App Content
  // ---------------------------------------------------------------------------
  async listNotifications({ limit = 100 } = {}) {
    const safeLimit = Math.max(1, Math.min(Number(limit) || 100, 250));
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/app_notifications?select=*&order=created_at.desc&limit=${safeLimit}`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) throw new Error(`Failed to fetch notifications (HTTP ${res.status})`);
    const rows = await res.json();
    return Array.isArray(rows) ? rows : [];
  }

  async findNotificationByDedupKey(dedupKey) {
    const clean = String(dedupKey ?? "").trim();
    if (!clean) return null;
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/app_notifications?dedup_key=eq.${encodeURIComponent(clean)}&select=*&limit=1`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) return null;
    const rows = await res.json();
    return Array.isArray(rows) && rows.length > 0 ? rows[0] : null;
  }

  async createNotification(payload) {
    const res = await this.fetchImpl(`${this.url}/rest/v1/app_notifications?on_conflict=id`, {
      method: "POST",
      headers: this.serviceHeaders({
        "Content-Type": "application/json",
        Prefer: "resolution=merge-duplicates,return=representation",
      }),
      body: JSON.stringify(payload),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Failed to create notification (HTTP ${res.status}): ${text}`);
    }
    const parsed = text ? JSON.parse(text) : payload;
    return Array.isArray(parsed) ? parsed[0] : parsed;
  }

  async listNotificationDeliveries({ notificationId, studentAdmission, limit = 200 } = {}) {
    const filters = [];
    if (notificationId) filters.push(`notification_id=eq.${encodeURIComponent(notificationId)}`);
    if (studentAdmission) filters.push(`student_admission=eq.${encodeURIComponent(String(studentAdmission).toUpperCase())}`);
    const safeLimit = Math.max(1, Math.min(Number(limit) || 200, 500));
    const query = filters.length > 0 ? `${filters.join("&")}&` : "";
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/notification_deliveries?${query}select=*&order=updated_at.desc&limit=${safeLimit}`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) throw new Error(`Failed to fetch notification deliveries (HTTP ${res.status})`);
    const rows = await res.json();
    return Array.isArray(rows) ? rows : [];
  }

  async upsertNotificationDelivery(payload) {
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/notification_deliveries?on_conflict=notification_id,recipient_identifier`,
      {
        method: "POST",
        headers: this.serviceHeaders({
          "Content-Type": "application/json",
          Prefer: "resolution=merge-duplicates,return=representation",
        }),
        body: JSON.stringify(payload),
      },
    );
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Failed to save notification delivery (HTTP ${res.status}): ${text}`);
    }
    const parsed = text ? JSON.parse(text) : payload;
    return Array.isArray(parsed) ? parsed[0] : parsed;
  }

  async getNotificationPreferences(userIdentifier) {
    const clean = String(userIdentifier ?? "").trim();
    if (!clean) return null;
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/notification_preferences?user_identifier=eq.${encodeURIComponent(clean)}&select=*&limit=1`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) return null;
    const rows = await res.json();
    return Array.isArray(rows) && rows.length > 0 ? rows[0] : null;
  }

  async upsertNotificationPreferences(payload) {
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/notification_preferences?on_conflict=user_identifier`,
      {
        method: "POST",
        headers: this.serviceHeaders({
          "Content-Type": "application/json",
          Prefer: "resolution=merge-duplicates,return=representation",
        }),
        body: JSON.stringify(payload),
      },
    );
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Failed to save notification preferences (HTTP ${res.status}): ${text}`);
    }
    const parsed = text ? JSON.parse(text) : payload;
    return Array.isArray(parsed) ? parsed[0] : parsed;
  }

  async upsertDevicePushToken(payload) {
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/device_push_tokens?on_conflict=user_identifier,push_token`,
      {
        method: "POST",
        headers: this.serviceHeaders({
          "Content-Type": "application/json",
          Prefer: "resolution=merge-duplicates,return=representation",
        }),
        body: JSON.stringify(payload),
      },
    );
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Failed to register device push token (HTTP ${res.status}): ${text}`);
    }
    const parsed = text ? JSON.parse(text) : payload;
    return Array.isArray(parsed) ? parsed[0] : parsed;
  }

  async listDevicePushTokens({ recipientIdentifiers = [] } = {}) {
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/device_push_tokens?select=*`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) return [];
    const rows = await res.json();
    if (!Array.isArray(rows)) return [];
    if (!Array.isArray(recipientIdentifiers) || recipientIdentifiers.length === 0) return rows;
    const allowed = new Set(recipientIdentifiers.map((x) => String(x).trim().toUpperCase()));
    return rows.filter((r) => allowed.has(String(r.user_identifier ?? "").trim().toUpperCase()));
  }

  async listStudents() {
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/students?select=id,admission_number,full_name,class_name,section`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) return [];
    const rows = await res.json();
    return Array.isArray(rows) ? rows : [];
  }

  async upsertAppContentItem(item) {
    const res = await this.fetchImpl(`${this.url}/rest/v1/app_content?on_conflict=key`, {
      method: "POST",
      headers: this.serviceHeaders({
        "Content-Type": "application/json",
        Prefer: "resolution=merge-duplicates,return=representation",
      }),
      body: JSON.stringify(item),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Failed to save app_content (HTTP ${res.status}): ${text}`);
    }
    const parsed = text ? JSON.parse(text) : item;
    return Array.isArray(parsed) ? parsed[0] : parsed;
  }

  sanitizeAuditText(rawText) {
    return String(rawText ?? "")
      .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED]")
      .replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, "[JWT_REDACTED]")
      .replace(/(password|secret|service_role|token|api_key)\s*[:=]\s*\S+/gi, "$1=[REDACTED]")
      .slice(0, 600);
  }

  async recordAuditLog({ userEmail, action, targetType = "STAFF_ACCOUNT", targetId = "", details = "" }) {
    if (!this.serviceRoleKey) return { ok: false, skipped: true };
    const payload = {
      user_email: String(userEmail ?? "system@engedge.com").trim().slice(0, 200),
      action: String(action ?? "AUDIT").trim().toUpperCase().slice(0, 80),
      target_type: String(targetType ?? "STAFF_ACCOUNT").trim().toUpperCase().slice(0, 80),
      target_id: String(targetId ?? "").trim().slice(0, 128),
      details: this.sanitizeAuditText(details),
    };
    try {
      const res = await this.fetchImpl(`${this.url}/rest/v1/audit_logs`, {
        method: "POST",
        headers: this.serviceHeaders({
          "Content-Type": "application/json",
          Prefer: "return=representation",
        }),
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        return { ok: false, status: res.status };
      }
      const rows = await res.json().catch(() => null);
      return { ok: true, entry: Array.isArray(rows) ? rows[0] : payload };
    } catch {
      return { ok: false };
    }
  }

  async listAuditLogs(limit = 50) {
    if (!this.serviceRoleKey) return [];
    const safeLimit = Math.max(1, Math.min(Number(limit) || 50, 200));
    const res = await this.fetchImpl(
      `${this.url}/rest/v1/audit_logs?select=id,user_email,action,target_type,target_id,details,created_at&order=created_at.desc&limit=${safeLimit}`,
      { method: "GET", headers: this.serviceHeaders() },
    );
    if (!res.ok) return [];
    const rows = await res.json().catch(() => []);
    return Array.isArray(rows) ? rows : [];
  }
}
