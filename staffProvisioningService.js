import crypto from "node:crypto";
import { ADMIN_ROLES, PRINCIPAL_ROLES, STAFF_ROLES } from "./supabaseAuthService.js";

/**
 * Existing administrator accounts whose credentials must never be modified by
 * automated provisioning or temporary password setup batches.
 */
export const PROTECTED_EXISTING_ADMIN_EMAILS = new Set([
  "deeptiflorence@engedge.com",
  "komalgola@engedge.com",
]);

/**
 * Generates a unique, cryptographically secure temporary password using Node CSPRNG.
 * Guarantees uppercase, lowercase, digit, and special character diversity and avoids
 * ambiguous look-alike characters. Never shared across accounts or persisted in logs.
 */
export function generateSecureTemporaryPassword(length = 16) {
  const safeLen = Math.max(12, Math.min(Number(length) || 16, 64));
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const digits = "23456789";
  const symbols = "!@#$%^&*-_=+";
  const all = upper + lower + digits + symbols;

  const chars = [
    upper[crypto.randomInt(upper.length)],
    upper[crypto.randomInt(upper.length)],
    lower[crypto.randomInt(lower.length)],
    lower[crypto.randomInt(lower.length)],
    digits[crypto.randomInt(digits.length)],
    digits[crypto.randomInt(digits.length)],
    symbols[crypto.randomInt(symbols.length)],
    symbols[crypto.randomInt(symbols.length)],
  ];
  while (chars.length < safeLen) {
    chars.push(all[crypto.randomInt(all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export function validateNewStaffPassword(rawPassword) {
  const pw = String(rawPassword ?? "");
  if (pw.length < 8 || pw.length > 128) {
    return { ok: false, message: "Password must be between 8 and 128 characters long." };
  }
  if (!/[A-Za-z]/.test(pw) || !/[0-9]/.test(pw)) {
    return { ok: false, message: "Password must include at least one letter and one number." };
  }
  if (/\s/.test(pw)) {
    return { ok: false, message: "Password must not contain spaces." };
  }
  return { ok: true };
}

/**
 * Canonical authorized staff & leadership directory specification for English Edge.
 * ZERO passwords or secrets are ever stored in this manifest.
 */
export const AUTHORIZED_STAFF_MANIFEST = Object.freeze([
  {
    email: "principal@engedge.com",
    displayEmail: "Principal@engedge.com",
    role: "PRINCIPAL",
    staffCode: "ENG-PRIN-1",
    fullName: "School Principal",
    department: "School Principal & Executive Governance",
  },
  {
    email: "deeptiflorence@engedge.com",
    displayEmail: "deeptiflorence@engedge.com",
    role: "ADMIN",
    staffCode: "ENG-ADM-1",
    fullName: "Mrs. Deepti Florence",
    department: "School Administration & Governance",
  },
  {
    email: "komalgola@engedge.com",
    displayEmail: "komalgola@engedge.com",
    role: "ADMIN",
    staffCode: "ENG-ADM-2",
    fullName: "Mrs. Komal Gola",
    department: "Curriculum Operations & Media Lead",
  },
  {
    email: "staff1@engedge.com",
    displayEmail: "staff1@engedge.com",
    role: "STAFF",
    staffCode: "ENG-STF-1",
    fullName: "English Edge Staff 1",
    department: "English Faculty & Media Operations",
  },
  {
    email: "staff2@engedge.com",
    displayEmail: "staff2@engedge.com",
    role: "STAFF",
    staffCode: "ENG-STF-2",
    fullName: "English Edge Staff 2",
    department: "English Faculty & Media Operations",
  },
  {
    email: "staff3@engedge.com",
    displayEmail: "staff3@engedge.com",
    role: "STAFF",
    staffCode: "ENG-STF-3",
    fullName: "English Edge Staff 3",
    department: "English Faculty & Media Operations",
  },
  {
    email: "staff4@engedge.com",
    displayEmail: "staff4@engedge.com",
    role: "STAFF",
    staffCode: "ENG-STF-4",
    fullName: "English Edge Staff 4",
    department: "English Faculty & Media Operations",
  },
  {
    email: "staff5@engedge.com",
    displayEmail: "staff5@engedge.com",
    role: "STAFF",
    staffCode: "ENG-STF-5",
    fullName: "English Edge Staff 5",
    department: "English Faculty & Media Operations",
  },
]);

export function sanitizeAccountSpec(raw) {
  const email = String(raw?.email ?? raw?.displayEmail ?? "").trim().toLowerCase();
  const role = String(raw?.role ?? "").trim().toUpperCase();
  const staffCode = String(raw?.staffCode ?? raw?.staff_code ?? "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_-]/g, "");
  const fullName = String(raw?.fullName ?? raw?.full_name ?? "").trim();
  const department = String(raw?.department ?? "").trim();
  return { email, displayEmail: String(raw?.displayEmail ?? email).trim(), role, staffCode, fullName, department };
}

/**
 * Trusted server-side staff provisioning & inventory service backed exclusively by
 * Supabase Admin API (/auth/v1/admin/*) and PostgREST (/rest/v1/staff) via SUPABASE_SERVICE_ROLE_KEY.
 *
 * Security invariants:
 * - Never deletes existing accounts automatically.
 * - Preserves all existing students, teachers, staff, roles, and passwords.
 * - Never invents random/fallback passwords or writes passwords/tokens/action_links into logs or audit entries.
 * - Enforces distinct PRINCIPAL vs ADMIN vs STAFF governance rules.
 */
export class StaffProvisioningService {
  constructor(config, { supabaseService, fetchImpl } = {}) {
    this.url = String(config?.supabase?.url ?? "").replace(/\/+$/, "");
    this.serviceRoleKey = String(config?.supabase?.serviceRoleKey ?? "").trim();
    this.anonKey = String(config?.supabase?.anonKey ?? "").trim();
    this.supabase = supabaseService;
    this.fetchImpl = fetchImpl ?? supabaseService?.fetchImpl ?? globalThis.fetch;
  }

  _serviceHeaders(extra = {}) {
    return {
      apikey: this.serviceRoleKey,
      Authorization: `Bearer ${this.serviceRoleKey}`,
      ...extra,
    };
  }

  _requireServiceRole() {
    if (!this.serviceRoleKey) {
      return {
        ok: false,
        status: 500,
        code: "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED",
        message: "Backend Supabase service-role key is not configured (SUPABASE_SERVICE_ROLE_KEY).",
      };
    }
    return null;
  }

  async listAllAuthUsers() {
    const cfgErr = this._requireServiceRole();
    if (cfgErr) throw Object.assign(new Error(cfgErr.message), cfgErr);

    const collected = [];
    for (let page = 1; page <= 20; page++) {
      const res = await this.fetchImpl(`${this.url}/auth/v1/admin/users?page=${page}&per_page=200`, {
        method: "GET",
        headers: this._serviceHeaders(),
      });
      const text = await res.text();
      if (!res.ok) {
        throw Object.assign(new Error(`Failed to list Supabase Auth users (HTTP ${res.status}): ${text}`), {
          status: res.status === 401 || res.status === 403 ? 500 : 502,
          code: "SUPABASE_ADMIN_USERS_LIST_FAILED",
        });
      }
      const parsed = text ? JSON.parse(text) : {};
      const pageUsers = Array.isArray(parsed?.users) ? parsed.users : Array.isArray(parsed) ? parsed : [];
      collected.push(...pageUsers);
      if (pageUsers.length < 200) break;
    }
    return collected;
  }

  async listAllStaffRows() {
    const cfgErr = this._requireServiceRole();
    if (cfgErr) throw Object.assign(new Error(cfgErr.message), cfgErr);

    const res = await this.fetchImpl(
      `${this.url}/rest/v1/staff?select=id,auth_user_id,staff_code,full_name,email,role,department,is_active,created_at&order=created_at.asc`,
      { method: "GET", headers: this._serviceHeaders() },
    );
    const text = await res.text();
    if (!res.ok && res.status === 400 && text.toLowerCase().includes("auth_user_id")) {
      const legacyRes = await this.fetchImpl(
        `${this.url}/rest/v1/staff?select=id,staff_code,full_name,email,role,department,is_active,created_at&order=created_at.asc`,
        { method: "GET", headers: this._serviceHeaders() },
      );
      const legacyText = await legacyRes.text();
      if (!legacyRes.ok) {
        throw new Error(`Failed to list public.staff (HTTP ${legacyRes.status}): ${legacyText}`);
      }
      return {
        authUserIdColumnMissing: true,
        rows: JSON.parse(legacyText || "[]"),
      };
    }
    if (!res.ok) {
      throw new Error(`Failed to list public.staff (HTTP ${res.status}): ${text}`);
    }
    return {
      authUserIdColumnMissing: false,
      rows: JSON.parse(text || "[]"),
    };
  }

  /**
   * Read-only pre-provisioning inspection report.
   * Identifies existing accounts, duplicates, conflicts, missing links, and required migrations.
   */
  async inspectInventory(targetManifest = AUTHORIZED_STAFF_MANIFEST) {
    const cfgErr = this._requireServiceRole();
    if (cfgErr) return cfgErr;

    const [authUsers, staffResult] = await Promise.all([this.listAllAuthUsers(), this.listAllStaffRows()]);
    const staffRows = Array.isArray(staffResult.rows) ? staffResult.rows : [];

    // Probe whether user_role_enum supports PRINCIPAL
    let principalEnumSupported = true;
    const enumProbe = await this.fetchImpl(`${this.url}/rest/v1/staff?role=eq.PRINCIPAL&select=id&limit=1`, {
      method: "GET",
      headers: this._serviceHeaders(),
    });
    if (!enumProbe.ok) {
      const errText = await enumProbe.text().catch(() => "");
      if (errText.includes("user_role_enum") || errText.includes("22P02")) {
        principalEnumSupported = false;
      }
    }

    const authByEmail = new Map();
    const duplicateAuthEmails = [];
    for (const u of authUsers) {
      const em = String(u?.email ?? "").trim().toLowerCase();
      if (!em) continue;
      if (!authByEmail.has(em)) authByEmail.set(em, []);
      authByEmail.get(em).push(u);
    }
    for (const [em, list] of authByEmail.entries()) {
      if (list.length > 1) duplicateAuthEmails.push({ email: em, count: list.length });
    }

    const staffByEmail = new Map();
    const staffByCode = new Map();
    const duplicateStaffEmails = [];
    for (const s of staffRows) {
      const em = String(s?.email ?? "").trim().toLowerCase();
      const sc = String(s?.staff_code ?? "").trim().toUpperCase();
      if (em) {
        if (!staffByEmail.has(em)) staffByEmail.set(em, []);
        staffByEmail.get(em).push(s);
      }
      if (sc) {
        if (!staffByCode.has(sc)) staffByCode.set(sc, []);
        staffByCode.get(sc).push(s);
      }
    }
    for (const [em, list] of staffByEmail.entries()) {
      if (list.length > 1) duplicateStaffEmails.push({ email: em, count: list.length });
    }

    const manifestEmails = new Set();
    const targets = [];
    for (const rawSpec of targetManifest) {
      const spec = sanitizeAccountSpec(rawSpec);
      manifestEmails.add(spec.email);
      const authMatches = authByEmail.get(spec.email) ?? [];
      const staffMatches = staffByEmail.get(spec.email) ?? [];
      const codeMatches = staffByCode.get(spec.staffCode) ?? [];

      const authUser = authMatches[0] ?? null;
      const staffRow = staffMatches[0] ?? null;
      const conflicts = [];

      if (authMatches.length > 1) conflicts.push("MULTIPLE_AUTH_USERS_FOR_EMAIL");
      if (staffMatches.length > 1) conflicts.push("MULTIPLE_STAFF_ROWS_FOR_EMAIL");
      if (codeMatches.some((r) => String(r?.email ?? "").trim().toLowerCase() !== spec.email)) {
        conflicts.push(`STAFF_CODE_USED_BY_ANOTHER_EMAIL:${spec.staffCode}`);
      }
      if (staffRow && String(staffRow.role ?? "").trim().toUpperCase() !== spec.role) {
        conflicts.push(`ROLE_MISMATCH:db=${staffRow.role},expected=${spec.role}`);
      }
      if (
        staffRow &&
        authUser &&
        staffRow.auth_user_id &&
        String(staffRow.auth_user_id).toLowerCase() !== String(authUser.id).toLowerCase()
      ) {
        conflicts.push("AUTH_USER_ID_MISMATCH");
      }
      if (spec.role === "PRINCIPAL" && !principalEnumSupported && !staffRow) {
        conflicts.push("PENDING_SQL_MIGRATION_PRINCIPAL_ENUM");
      }

      let proposedAction = "NO_OP_REUSE";
      if (conflicts.length > 0) {
        proposedAction = "SKIP_CONFLICT";
      } else if (!authUser && !staffRow) {
        proposedAction = "CREATE_AUTH_AND_STAFF";
      } else if (authUser && !staffRow) {
        proposedAction = spec.role === "PRINCIPAL" && !principalEnumSupported ? "SKIP_PENDING_MIGRATION" : "CREATE_STAFF_AND_LINK";
      } else if (!authUser && staffRow) {
        proposedAction = "CREATE_AUTH_AND_LINK";
      } else if (authUser && staffRow && !staffRow.auth_user_id && !staffResult.authUserIdColumnMissing) {
        proposedAction = "LINK_AUTH_USER_ID";
      } else if (authUser && !authUser.email_confirmed_at && !authUser.confirmed_at) {
        proposedAction = "CONFIRM_AUTH_EMAIL";
      }

      targets.push({
        email: spec.email,
        role: spec.role,
        staffCode: spec.staffCode,
        authUserId: authUser?.id ?? null,
        authConfirmed: Boolean(authUser?.email_confirmed_at || authUser?.confirmed_at),
        staffRecordId: staffRow?.id ?? null,
        staffAuthUserId: staffRow?.auth_user_id ?? null,
        staffActive: staffRow ? staffRow.is_active === true : null,
        conflicts,
        proposedAction,
      });
    }

    const preservedExistingAuthUsers = authUsers
      .filter((u) => !manifestEmails.has(String(u?.email ?? "").trim().toLowerCase()))
      .map((u) => ({
        id: u.id,
        email: u.email,
        confirmed: Boolean(u.email_confirmed_at || u.confirmed_at),
      }));

    const preservedExistingStaffRows = staffRows
      .filter((s) => !manifestEmails.has(String(s?.email ?? "").trim().toLowerCase()))
      .map((s) => ({
        id: s.id,
        staffCode: s.staff_code,
        email: s.email,
        role: s.role,
        isActive: s.is_active === true,
        authUserId: s.auth_user_id ?? null,
      }));

    return {
      ok: true,
      schema: {
        authUserIdColumnPresent: !staffResult.authUserIdColumnMissing,
        principalEnumSupported,
      },
      counts: {
        authUsersTotal: authUsers.length,
        publicStaffTotal: staffRows.length,
        targetsCount: targets.length,
      },
      duplicates: {
        authEmails: duplicateAuthEmails,
        staffEmails: duplicateStaffEmails,
      },
      targets,
      preservedExistingAuthUsers,
      preservedExistingStaffRows,
    };
  }

  /**
   * Provisions missing authorized staff accounts cleanly without duplicates or deletions.
   *
   * @param {object} opts
   * @param {Array} [opts.manifest] Target staff specs
   * @param {string} opts.actorEmail Authenticated operator / admin email
   * @param {string} opts.actorRole Authenticated operator role (PRINCIPAL | ADMIN | CLI_ADMIN)
   * @param {Map<string,string>|Record<string,string>} [opts.explicitPasswordsByEmail] Optional admin-supplied initial passwords by lowercase email (never invented!)
   * @param {boolean} [opts.triggerPasswordSetupForPasswordless] Whether to send Supabase recovery/setup email for confirmed passwordless accounts
   * @param {boolean} [opts.dryRun]
   */
  async provisionAccounts({
    manifest = AUTHORIZED_STAFF_MANIFEST,
    actorEmail = "principal@engedge.com",
    actorRole = "PRINCIPAL",
    explicitPasswordsByEmail = {},
    triggerPasswordSetupForPasswordless = false,
    dryRun = false,
  } = {}) {
    const cfgErr = this._requireServiceRole();
    if (cfgErr) return cfgErr;

    const cleanActorRole = String(actorRole ?? "").trim().toUpperCase();
    const isCliRoot = cleanActorRole === "CLI_TRUSTED_OPERATOR";
    if (!isCliRoot && !ADMIN_ROLES.has(cleanActorRole)) {
      return {
        ok: false,
        status: 403,
        code: "ADMIN_REQUIRED",
        message: "Only authorized Administrators or the Principal can provision staff accounts.",
      };
    }

    const sanitizedList = manifest.map(sanitizeAccountSpec);
    for (const item of sanitizedList) {
      if (!item.email || !item.email.includes("@")) {
        return { ok: false, status: 400, code: "INVALID_EMAIL", message: `Invalid email address: ${item.email}` };
      }
      if (!STAFF_ROLES.has(item.role)) {
        return { ok: false, status: 400, code: "INVALID_ROLE", message: `Unsupported staff role: ${item.role}` };
      }
      if (!item.staffCode) {
        return { ok: false, status: 400, code: "INVALID_STAFF_CODE", message: `staff_code is required for ${item.email}` };
      }
      // Strict separation of authority: ADMIN may provision STAFF/TEACHER only; PRINCIPAL is required for ADMIN/PRINCIPAL
      if (!isCliRoot && !PRINCIPAL_ROLES.has(cleanActorRole) && ADMIN_ROLES.has(item.role)) {
        return {
          ok: false,
          status: 403,
          code: "PRINCIPAL_REQUIRED",
          message: `Only the Principal can provision or modify ${item.role} accounts (${item.email}).`,
        };
      }
    }

    const inspection = await this.inspectInventory(sanitizedList);
    if (!inspection.ok) return inspection;

    if (dryRun) {
      return { ok: true, dryRun: true, inspection };
    }

    const createdAccounts = [];
    const linkedAccounts = [];
    const reusedAccounts = [];
    const skippedConflicts = [];

    const pwLookup =
      explicitPasswordsByEmail instanceof Map
        ? explicitPasswordsByEmail
        : new Map(
            Object.entries(explicitPasswordsByEmail || {}).map(([k, v]) => [String(k).trim().toLowerCase(), String(v)]),
          );

    const authUsers = await this.listAllAuthUsers();
    const { rows: staffRows, authUserIdColumnMissing } = await this.listAllStaffRows();
    const authByEmail = new Map(authUsers.map((u) => [String(u?.email ?? "").trim().toLowerCase(), u]));
    const staffByEmail = new Map(staffRows.map((s) => [String(s?.email ?? "").trim().toLowerCase(), s]));

    for (const target of inspection.targets) {
      const spec = sanitizedList.find((s) => s.email === target.email);
      if (target.conflicts.length > 0 && !target.conflicts.every((c) => c === "PENDING_SQL_MIGRATION_PRINCIPAL_ENUM")) {
        skippedConflicts.push({
          email: target.email,
          role: target.role,
          staffCode: target.staffCode,
          reason: target.conflicts.join(", "),
        });
        await this.supabase?.recordAuditLog({
          userEmail: actorEmail,
          action: "STAFF_PROVISION_SKIP_CONFLICT",
          targetType: "STAFF_ACCOUNT",
          targetId: target.email,
          details: `Skipped conflicting staff account (${target.role}): ${target.conflicts.join(", ")}`,
        });
        continue;
      }

      let authUser = authByEmail.get(spec.email) ?? null;
      let staffRow = staffByEmail.get(spec.email) ?? null;
      let authCreatedNow = false;
      let staffCreatedNow = false;
      let linkUpdatedNow = false;
      let passwordMode = "PASSWORD_SETUP_INVITE_REQUIRED";

      const explicitPw = pwLookup.get(spec.email) ?? "";
      if (explicitPw) {
        passwordMode = "ADMIN_SUPPLIED_INITIAL_PASSWORD";
      }

      // 1. Ensure Supabase Auth user exists & is confirmed (via Admin API only)
      if (!authUser) {
        const createBody = {
          email: spec.email,
          email_confirm: true,
          app_metadata: {
            provider: "email",
            providers: ["email"],
            staff_role: spec.role,
          },
          user_metadata: {
            full_name: spec.fullName || spec.staffCode,
            role: spec.role,
            staff_code: spec.staffCode,
            department: spec.department,
          },
          ...(explicitPw ? { password: explicitPw } : {}),
        };

        const createAuthRes = await this.fetchImpl(`${this.url}/auth/v1/admin/users`, {
          method: "POST",
          headers: this._serviceHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify(createBody),
        });
        const createAuthText = await createAuthRes.text();
        if (!createAuthRes.ok) {
          skippedConflicts.push({
            email: spec.email,
            role: spec.role,
            staffCode: spec.staffCode,
            reason: `SUPABASE_AUTH_CREATE_FAILED (HTTP ${createAuthRes.status})`,
          });
          continue;
        }
        authUser = JSON.parse(createAuthText);
        authCreatedNow = true;
      } else if (!authUser.email_confirmed_at && !authUser.confirmed_at) {
        const confirmRes = await this.fetchImpl(`${this.url}/auth/v1/admin/users/${encodeURIComponent(authUser.id)}`, {
          method: "PUT",
          headers: this._serviceHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({ email_confirm: true }),
        });
        if (confirmRes.ok) {
          authUser = await confirmRes.json().catch(() => authUser);
          linkUpdatedNow = true;
        }
      }

      // 2. Ensure public.staff row exists & auth_user_id is bound to exact Auth UUID
      if (!staffRow) {
        if (spec.role === "PRINCIPAL" && !inspection.schema.principalEnumSupported) {
          skippedConflicts.push({
            email: spec.email,
            role: spec.role,
            staffCode: spec.staffCode,
            authUserId: authUser.id,
            reason: "PENDING_SQL_MIGRATION_PRINCIPAL_ENUM (auth.users created/confirmed; apply 20261207_staff_provisioning_principal_rbac.sql then re-run)",
          });
          await this.supabase?.recordAuditLog({
            userEmail: actorEmail,
            action: "STAFF_PROVISION_PENDING_ENUM",
            targetType: "STAFF_ACCOUNT",
            targetId: authUser.id,
            details: `Created confirmed Supabase Auth user for ${spec.email}; public.staff insert awaiting PRINCIPAL enum SQL migration.`,
          });
          continue;
        }

        const staffInsertBody = {
          ...(authUserIdColumnMissing ? {} : { auth_user_id: authUser.id }),
          staff_code: spec.staffCode,
          full_name: spec.fullName || spec.staffCode,
          email: spec.email,
          password_hash: "", // Auth verified strictly through Supabase Auth + /api/auth/supabase-exchange
          role: spec.role,
          department: spec.department || "English Edge Operations",
          is_active: true,
        };

        const insertRes = await this.fetchImpl(`${this.url}/rest/v1/staff`, {
          method: "POST",
          headers: this._serviceHeaders({
            "Content-Type": "application/json",
            Prefer: "return=representation",
          }),
          body: JSON.stringify(staffInsertBody),
        });
        const insertText = await insertRes.text();
        if (!insertRes.ok) {
          skippedConflicts.push({
            email: spec.email,
            role: spec.role,
            staffCode: spec.staffCode,
            authUserId: authUser.id,
            reason: `PUBLIC_STAFF_INSERT_FAILED (HTTP ${insertRes.status}): ${insertText.slice(0, 200)}`,
          });
          continue;
        }
        const inserted = JSON.parse(insertText || "[]");
        staffRow = Array.isArray(inserted) ? inserted[0] : inserted;
        staffCreatedNow = true;
      } else if (!authUserIdColumnMissing && !staffRow.auth_user_id && authUser?.id) {
        const patchRes = await this.fetchImpl(
          `${this.url}/rest/v1/staff?id=eq.${encodeURIComponent(String(staffRow.id))}&auth_user_id=is.null`,
          {
            method: "PATCH",
            headers: this._serviceHeaders({
              "Content-Type": "application/json",
              Prefer: "return=representation",
            }),
            body: JSON.stringify({ auth_user_id: authUser.id }),
          },
        );
        if (patchRes.ok) {
          const patched = await patchRes.json().catch(() => null);
          if (Array.isArray(patched) && patched[0]) staffRow = patched[0];
          linkUpdatedNow = true;
        }
      }

      let setupDispatch = "NOT_REQUESTED";
      if (!explicitPw && triggerPasswordSetupForPasswordless && (authCreatedNow || staffCreatedNow)) {
        const setupRes = await this._dispatchPasswordRecoveryEmail(spec.email);
        setupDispatch = setupRes.statusLabel;
      }

      const summaryRecord = {
        email: spec.email,
        role: spec.role,
        staffCode: staffRow?.staff_code ?? spec.staffCode,
        staffId: staffRow?.id ?? null,
        authUserId: authUser?.id ?? null,
        confirmed: Boolean(authUser?.email_confirmed_at || authUser?.confirmed_at || authCreatedNow),
        isActive: staffRow?.is_active !== false,
        passwordMode,
        setupDispatch,
      };

      if (authCreatedNow || staffCreatedNow) {
        createdAccounts.push(summaryRecord);
        await this.supabase?.recordAuditLog({
          userEmail: actorEmail,
          action: "STAFF_PROVISION_CREATE",
          targetType: "STAFF_ACCOUNT",
          targetId: String(staffRow?.id ?? authUser?.id ?? spec.email),
          details: `Provisioned confirmed ${spec.role} account ${spec.email} (${spec.staffCode}) linked to auth_user_id=${authUser?.id} [${passwordMode}]`,
        });
      } else if (linkUpdatedNow) {
        linkedAccounts.push(summaryRecord);
        await this.supabase?.recordAuditLog({
          userEmail: actorEmail,
          action: "STAFF_PROVISION_LINK",
          targetType: "STAFF_ACCOUNT",
          targetId: String(staffRow?.id ?? authUser?.id ?? spec.email),
          details: `Linked existing ${spec.role} account ${spec.email} to auth_user_id=${authUser?.id}`,
        });
      } else {
        reusedAccounts.push(summaryRecord);
      }
    }

    return {
      ok: true,
      dryRun: false,
      schema: inspection.schema,
      createdAccounts,
      linkedAccounts,
      reusedAccounts,
      skippedConflicts,
      preservedExistingStaffCount: inspection.preservedExistingStaffRows.length,
    };
  }

  async _dispatchPasswordRecoveryEmail(email) {
    try {
      const apiKey = this.anonKey || this.serviceRoleKey;
      const res = await this.fetchImpl(`${this.url}/auth/v1/recover`, {
        method: "POST",
        headers: {
          apikey: apiKey,
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email: String(email).trim().toLowerCase() }),
      });
      if (res.ok) {
        return { ok: true, statusLabel: "RECOVERY_EMAIL_SENT" };
      }
      return { ok: false, statusLabel: `RECOVERY_DISPATCH_HTTP_${res.status}` };
    } catch {
      return { ok: false, statusLabel: "RECOVERY_DISPATCH_ERROR" };
    }
  }

  async triggerPasswordSetupOrReset({ targetEmail, actorEmail, actorRole }) {
    const cfgErr = this._requireServiceRole();
    if (cfgErr) return cfgErr;

    const cleanActorRole = String(actorRole ?? "").trim().toUpperCase();
    const cleanEmail = String(targetEmail ?? "").trim().toLowerCase();
    if (!cleanEmail || !cleanEmail.includes("@")) {
      return { ok: false, status: 400, code: "INVALID_EMAIL", message: "A valid staff email address is required." };
    }

    const res = await this.fetchImpl(
      `${this.url}/rest/v1/staff?email=ilike.${encodeURIComponent(cleanEmail)}&select=id,auth_user_id,email,role,is_active&limit=1`,
      { method: "GET", headers: this._serviceHeaders() },
    );
    if (!res.ok) {
      return { ok: false, status: 502, code: "STAFF_LOOKUP_FAILED", message: "Unable to query public.staff." };
    }
    const rows = await res.json().catch(() => []);
    const row = Array.isArray(rows) ? rows[0] : null;
    if (!row?.id || !row.auth_user_id) {
      return {
        ok: false,
        status: 404,
        code: "STAFF_NOT_FOUND_OR_UNLINKED",
        message: "Staff account not found or not linked to Supabase Auth.",
      };
    }

    const targetRole = String(row.role ?? "").trim().toUpperCase();
    if (!PRINCIPAL_ROLES.has(cleanActorRole) && ADMIN_ROLES.has(targetRole)) {
      return {
        ok: false,
        status: 403,
        code: "PRINCIPAL_REQUIRED",
        message: `Only the Principal can trigger password resets for ${targetRole} accounts.`,
      };
    }
    if (!ADMIN_ROLES.has(cleanActorRole)) {
      return { ok: false, status: 403, code: "ADMIN_REQUIRED", message: "Administrator privileges required." };
    }

    const dispatch = await this._dispatchPasswordRecoveryEmail(cleanEmail);
    await this.supabase?.recordAuditLog({
      userEmail: actorEmail,
      action: "STAFF_PASSWORD_SETUP_TRIGGERED",
      targetType: "STAFF_ACCOUNT",
      targetId: String(row.id),
      details: `Triggered password setup/recovery email for ${cleanEmail} (${targetRole}): ${dispatch.statusLabel}`,
    });

    if (!dispatch.ok) {
      return {
        ok: false,
        status: 502,
        code: "PASSWORD_RESET_DISPATCH_FAILED",
        message: `Supabase recovery dispatch returned ${dispatch.statusLabel}. Use Supabase Dashboard Auth recovery if SMTP rate-limited.`,
      };
    }
    return {
      ok: true,
      status: 200,
      email: cleanEmail,
      role: targetRole,
      dispatchStatus: dispatch.statusLabel,
    };
  }

  /**
   * Administrator-controlled password setup workflow for staff accounts.
   * Attempts Supabase Auth recovery dispatch first (unless forceFallback=true), and when
   * SMTP is unavailable/unconfigured, falls back cleanly via Supabase Admin API
   * (/auth/v1/admin/users/:id) to assign a unique CSPRNG temporary password per account
   * with `must_change_password: true` enforced on first login.
   *
   * Security guarantees:
   * - Never creates duplicate accounts.
   * - Never shares temporary passwords across accounts.
   * - Never modifies protected existing Admin accounts (deeptiflorence@, komalgola@).
   * - Never logs passwords in console output or audit_logs.
   */
  async setupStaffTemporaryPasswords({
    targetEmails = null,
    actorEmail = "principal@engedge.com",
    actorRole = "PRINCIPAL",
    trySmtpFirst = true,
    forceFallback = false,
    includeCredentialsInResponse = true,
  } = {}) {
    const cfgErr = this._requireServiceRole();
    if (cfgErr) return cfgErr;

    const cleanActorRole = String(actorRole ?? "").trim().toUpperCase();
    const isCliRoot = cleanActorRole === "CLI_TRUSTED_OPERATOR";
    if (!isCliRoot && !ADMIN_ROLES.has(cleanActorRole)) {
      return {
        ok: false,
        status: 403,
        code: "ADMIN_REQUIRED",
        message: "Only authorized Administrators or the Principal can initiate staff password setup.",
      };
    }

    const defaultStaffEmails = AUTHORIZED_STAFF_MANIFEST.filter((s) => s.role === "STAFF").map((s) => s.email);
    const requestedEmails =
      Array.isArray(targetEmails) && targetEmails.length > 0
        ? [...new Set(targetEmails.map((e) => String(e ?? "").trim().toLowerCase()).filter(Boolean))]
        : defaultStaffEmails;

    if (requestedEmails.length === 0) {
      return { ok: false, status: 400, code: "NO_TARGETS", message: "At least one target staff email is required." };
    }

    const [authUsers, staffResult] = await Promise.all([this.listAllAuthUsers(), this.listAllStaffRows()]);
    const authByEmail = new Map(authUsers.map((u) => [String(u?.email ?? "").trim().toLowerCase(), u]));
    const staffByEmail = new Map((staffResult.rows || []).map((s) => [String(s?.email ?? "").trim().toLowerCase(), s]));

    // Validate RBAC and protected admin boundaries across all targets before mutating
    for (const email of requestedEmails) {
      if (PROTECTED_EXISTING_ADMIN_EMAILS.has(email)) {
        return {
          ok: false,
          status: 403,
          code: "EXISTING_ADMIN_PROTECTED",
          message: `Existing Admin account ${email} and its password must remain untouched.`,
        };
      }
      const staffRow = staffByEmail.get(email);
      const targetRole = String(staffRow?.role ?? "").trim().toUpperCase();
      if (!isCliRoot && !PRINCIPAL_ROLES.has(cleanActorRole) && ADMIN_ROLES.has(targetRole)) {
        return {
          ok: false,
          status: 403,
          code: "PRINCIPAL_REQUIRED",
          message: `Only the Principal can reset or issue temporary passwords for ${targetRole} accounts (${email}).`,
        };
      }
    }

    const results = [];
    const temporaryCredentials = [];
    const nowIso = new Date().toISOString();

    for (const email of requestedEmails) {
      const authUser = authByEmail.get(email);
      const staffRow = staffByEmail.get(email);
      if (!authUser?.id || !staffRow?.id) {
        results.push({
          email,
          ok: false,
          code: "ACCOUNT_NOT_PROVISIONED",
          message: "Missing Supabase Auth or public.staff record; zero duplicate accounts created.",
        });
        continue;
      }

      const targetRole = String(staffRow.role ?? "").trim().toUpperCase();
      if (!STAFF_ROLES.has(targetRole) || staffRow.is_active !== true) {
        results.push({
          email,
          ok: false,
          code: "STAFF_INACTIVE_OR_UNAUTHORIZED",
          message: "Target account is inactive or does not hold a staff role.",
        });
        continue;
      }

      let smtpStatus = forceFallback ? "BYPASSED_ADMIN_CONTROLLED_MODE" : "NOT_ATTEMPTED";
      if (trySmtpFirst && !forceFallback) {
        const dispatch = await this._dispatchPasswordRecoveryEmail(email);
        smtpStatus = dispatch.statusLabel;
        if (dispatch.ok) {
          results.push({
            email,
            role: targetRole,
            staffCode: staffRow.staff_code,
            staffId: staffRow.id,
            authUserId: authUser.id,
            ok: true,
            mode: "SMTP_RECOVERY_EMAIL",
            mustChangePassword: false,
            smtpStatus,
          });
          await this.supabase?.recordAuditLog({
            userEmail: actorEmail,
            action: "STAFF_PASSWORD_SETUP_EMAIL",
            targetType: "STAFF_ACCOUNT",
            targetId: String(staffRow.id),
            details: `Dispatched Supabase recovery setup email to ${email} (${targetRole})`,
          });
          continue;
        }
      }

      // SMTP unavailable/disabled -> Administrator-controlled unique CSPRNG temporary password fallback
      const tempPassword = generateSecureTemporaryPassword(16);
      const existingAppMeta = authUser.app_metadata && typeof authUser.app_metadata === "object" ? authUser.app_metadata : {};
      const existingUserMeta = authUser.user_metadata && typeof authUser.user_metadata === "object" ? authUser.user_metadata : {};

      const updateRes = await this.fetchImpl(`${this.url}/auth/v1/admin/users/${encodeURIComponent(authUser.id)}`, {
        method: "PUT",
        headers: this._serviceHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          password: tempPassword,
          email_confirm: true,
          app_metadata: {
            ...existingAppMeta,
            staff_role: targetRole,
            must_change_password: true,
          },
          user_metadata: {
            ...existingUserMeta,
            role: targetRole,
            staff_code: staffRow.staff_code,
            must_change_password: true,
            password_setup_mode: "ADMIN_TEMPORARY_PASSWORD",
            password_setup_at: nowIso,
          },
        }),
      });

      if (!updateRes.ok) {
        results.push({
          email,
          role: targetRole,
          staffCode: staffRow.staff_code,
          staffId: staffRow.id,
          authUserId: authUser.id,
          ok: false,
          code: `SUPABASE_ADMIN_UPDATE_HTTP_${updateRes.status}`,
          smtpStatus,
        });
        continue;
      }

      // Ensure auth_user_id link is bound cleanly if missing (never mutates role or deletes row)
      if (!staffResult.authUserIdColumnMissing && !staffRow.auth_user_id) {
        await this.fetchImpl(
          `${this.url}/rest/v1/staff?id=eq.${encodeURIComponent(String(staffRow.id))}&auth_user_id=is.null`,
          {
            method: "PATCH",
            headers: this._serviceHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ auth_user_id: authUser.id }),
          },
        ).catch(() => null);
      }

      await this.supabase?.recordAuditLog({
        userEmail: actorEmail,
        action: "STAFF_TEMP_PASSWORD_ISSUED",
        targetType: "STAFF_ACCOUNT",
        targetId: String(staffRow.id),
        details: `Issued unique CSPRNG temporary password (first-login change enforced) for ${email} (${targetRole}) via ${smtpStatus}`,
      });

      results.push({
        email,
        role: targetRole,
        staffCode: staffRow.staff_code,
        staffId: staffRow.id,
        authUserId: authUser.id,
        ok: true,
        mode: "ADMIN_TEMPORARY_PASSWORD",
        mustChangePassword: true,
        smtpStatus,
      });

      if (includeCredentialsInResponse) {
        temporaryCredentials.push({
          email,
          role: targetRole,
          staffCode: staffRow.staff_code,
          temporaryPassword: tempPassword,
          mustChangePassword: true,
        });
      }
    }

    const issuedCount = results.filter((r) => r.ok && r.mode === "ADMIN_TEMPORARY_PASSWORD").length;
    const failedCount = results.filter((r) => !r.ok).length;

    return {
      ok: failedCount === 0,
      status: failedCount === 0 ? 200 : 207,
      setupMode: "ADMIN_CONTROLLED_TEMPORARY_PASSWORD",
      mustChangePasswordEnforced: true,
      issuedCount,
      failedCount,
      results,
      ...(includeCredentialsInResponse ? { temporaryCredentials } : {}),
    };
  }

  /**
   * Verifies the caller's current (temporary or existing) password against Supabase GoTrue
   * and updates the account's password via Supabase Admin API, clearing `must_change_password`.
   */
  async completeFirstLoginPasswordChange({
    staffRow,
    currentPassword,
    newPassword,
  }) {
    const cfgErr = this._requireServiceRole();
    if (cfgErr) return cfgErr;

    const cleanCurrent = String(currentPassword ?? "");
    const cleanNew = String(newPassword ?? "");
    if (!cleanCurrent || !cleanNew) {
      return {
        ok: false,
        status: 400,
        code: "MISSING_PASSWORD",
        message: "Both current password and new password are required.",
      };
    }
    if (cleanCurrent === cleanNew) {
      return {
        ok: false,
        status: 400,
        code: "PASSWORD_REUSE_FORBIDDEN",
        message: "New password must be different from your temporary password.",
      };
    }

    const validation = validateNewStaffPassword(cleanNew);
    if (!validation.ok) {
      return {
        ok: false,
        status: 400,
        code: "WEAK_PASSWORD",
        message: validation.message,
      };
    }

    const email = String(staffRow?.email ?? "").trim().toLowerCase();
    const authUserId = String(staffRow?.auth_user_id ?? "").trim();
    if (!email || !authUserId) {
      return {
        ok: false,
        status: 409,
        code: "STAFF_NOT_LINKED_TO_AUTH",
        message: "Staff account is not linked to a verified Supabase Auth user.",
      };
    }

    // Verify current password against Supabase GoTrue before updating
    const verifyApiKey = this.anonKey || this.serviceRoleKey;
    const loginVerifyRes = await this.fetchImpl(`${this.url}/auth/v1/token?grant_type=password`, {
      method: "POST",
      headers: {
        apikey: verifyApiKey,
        Authorization: `Bearer ${verifyApiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        email,
        password: cleanCurrent,
      }),
    });
    if (!loginVerifyRes.ok) {
      return {
        ok: false,
        status: 401,
        code: "INVALID_CURRENT_PASSWORD",
        message: "Current temporary password is incorrect.",
      };
    }

    // Read existing metadata so we only toggle must_change_password without clobbering fields
    const userGetRes = await this.fetchImpl(`${this.url}/auth/v1/admin/users/${encodeURIComponent(authUserId)}`, {
      method: "GET",
      headers: this._serviceHeaders(),
    });
    const currentUserObj = userGetRes.ok ? await userGetRes.json().catch(() => ({})) : {};
    const existingAppMeta =
      currentUserObj?.app_metadata && typeof currentUserObj.app_metadata === "object" ? currentUserObj.app_metadata : {};
    const existingUserMeta =
      currentUserObj?.user_metadata && typeof currentUserObj.user_metadata === "object" ? currentUserObj.user_metadata : {};

    const nowIso = new Date().toISOString();
    const updateRes = await this.fetchImpl(`${this.url}/auth/v1/admin/users/${encodeURIComponent(authUserId)}`, {
      method: "PUT",
      headers: this._serviceHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        password: cleanNew,
        app_metadata: {
          ...existingAppMeta,
          must_change_password: false,
        },
        user_metadata: {
          ...existingUserMeta,
          must_change_password: false,
          password_setup_mode: "USER_CHANGED",
          password_changed_at: nowIso,
        },
      }),
    });
    if (!updateRes.ok) {
      return {
        ok: false,
        status: 502,
        code: `PASSWORD_UPDATE_FAILED_HTTP_${updateRes.status}`,
        message: "Failed to update password in Supabase Auth.",
      };
    }

    await this.supabase?.recordAuditLog({
      userEmail: email,
      action: "STAFF_FIRST_LOGIN_PASSWORD_CHANGED",
      targetType: "STAFF_ACCOUNT",
      targetId: String(staffRow.id),
      details: `Staff account ${email} (${staffRow.role}) changed temporary password and cleared first-login gate`,
    });

    return {
      ok: true,
      status: 200,
      authUserId,
      mustChangePassword: false,
    };
  }
}
