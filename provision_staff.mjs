import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { loadBackendConfig } from "../src/config/env.js";
import { createApp } from "../src/app.js";
import { SupabaseAuthAndDataService } from "../src/services/supabaseAuthService.js";
import {
  AUTHORIZED_STAFF_MANIFEST,
  PROTECTED_EXISTING_ADMIN_EMAILS,
  StaffProvisioningService,
} from "../src/services/staffProvisioningService.js";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const cwdEnvPath = path.resolve(process.cwd(), ".env");
const pkgEnvPath = path.resolve(scriptDir, "../.env");
const envPath = fs.existsSync(cwdEnvPath) ? cwdEnvPath : pkgEnvPath;
const fileEnv = fs.existsSync(envPath) ? dotenv.parse(fs.readFileSync(envPath, "utf8")) : {};
const mergedEnv = { ...fileEnv, ...process.env };
const config = loadBackendConfig(mergedEnv);

const supabaseService = new SupabaseAuthAndDataService(config);
const provisioning = new StaffProvisioningService(config, { supabaseService });

const args = new Set(process.argv.slice(2));
const modePrincipalOnly = args.has("--principal-only");
const modeProvision = args.has("--provision");
const modeSetupAndVerify = args.has("--setup-and-verify");
const triggerSetup = args.has("--setup-links");

// Operator-supplied initial admin password passed via environment variable at execution time only.
// Never stored in code, never printed, never logged.
const adminPw = String(process.env.PROVISION_ADMIN_PASSWORD ?? "").trim();
const explicitPasswordsByEmail = {};
if (adminPw) {
  for (const spec of AUTHORIZED_STAFF_MANIFEST) {
    if (spec.role === "ADMIN") {
      explicitPasswordsByEmail[spec.email] = adminPw;
    }
  }
}

function decodeJwtHeaderAlg(token) {
  const parts = String(token ?? "").split(".");
  if (parts.length !== 3) return null;
  try {
    const padded = parts[0].replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (parts[0].length % 4)) % 4);
    return JSON.parse(Buffer.from(padded, "base64").toString("utf8"))?.alg ?? null;
  } catch {
    return null;
  }
}

async function mintSupabaseAccessTokenWithoutMutatingPassword(email) {
  const linkRes = await fetch(`${config.supabase.url}/auth/v1/admin/generate_link`, {
    method: "POST",
    headers: {
      apikey: config.supabase.serviceRoleKey,
      Authorization: `Bearer ${config.supabase.serviceRoleKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      type: "magiclink",
      email,
    }),
  });
  const linkJson = await linkRes.json().catch(() => ({}));
  if (!linkRes.ok) {
    throw new Error(`generate_link failed for ${email}: HTTP ${linkRes.status}`);
  }
  const hashedToken = linkJson?.hashed_token ?? linkJson?.properties?.hashed_token ?? "";
  if (!hashedToken) {
    throw new Error(`generate_link returned no hashed_token for ${email}`);
  }
  const verifyApiKey = config.supabase.anonKey || config.supabase.serviceRoleKey;
  const verifyRes = await fetch(`${config.supabase.url}/auth/v1/verify`, {
    method: "POST",
    headers: {
      apikey: verifyApiKey,
      Authorization: `Bearer ${verifyApiKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      type: "magiclink",
      token_hash: hashedToken,
    }),
  });
  const verifyJson = await verifyRes.json().catch(() => ({}));
  if (!verifyRes.ok || !verifyJson?.access_token) {
    throw new Error(`GoTrue /auth/v1/verify failed for ${email}: HTTP ${verifyRes.status}`);
  }
  return verifyJson.access_token;
}

async function authenticateWithPassword(email, password) {
  const apiKey = config.supabase.anonKey || config.supabase.serviceRoleKey;
  const res = await fetch(`${config.supabase.url}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: {
      apikey: apiKey,
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ email, password }),
  });
  const json = await res.json().catch(() => ({}));
  return { ok: res.ok && Boolean(json?.access_token), status: res.status, accessToken: json?.access_token ?? "" };
}

async function setupStaffPasswordsAndVerifyAll8Accounts() {
  const beforeInspection = await provisioning.inspectInventory(AUTHORIZED_STAFF_MANIFEST);
  if (!beforeInspection.ok) {
    throw new Error(`Pre-check inspection failed: ${beforeInspection.code || beforeInspection.message}`);
  }

  const staffTargets = AUTHORIZED_STAFF_MANIFEST.filter((s) => s.role === "STAFF").map((s) => s.email);
  const setupRes = await provisioning.setupStaffTemporaryPasswords({
    targetEmails: staffTargets,
    actorEmail: "principal@engedge.com",
    actorRole: "CLI_TRUSTED_OPERATOR",
    trySmtpFirst: true,
    forceFallback: false,
    includeCredentialsInResponse: true, // Kept in local memory only; NEVER printed or persisted
  });

  const creds = Array.isArray(setupRes.temporaryCredentials) ? setupRes.temporaryCredentials : [];
  const tempPwByEmail = new Map(creds.map((c) => [c.email, c.temporaryPassword]));
  const uniqueTempPwCount = new Set(creds.map((c) => c.temporaryPassword)).size;

  const app = createApp(config, { persistAiVaultToDisk: false });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const accountChecks = [];
  const rbacChecks = {};
  const firstLoginFlowChecks = {};

  try {
    // 1. Verify all 5 STAFF accounts (live GoTrue password login -> HS256 exchange -> blocked until password change)
    for (const email of staffTargets) {
      const tempPw = tempPwByEmail.get(email) ?? "";
      const login = tempPw ? await authenticateWithPassword(email, tempPw) : { ok: false, status: 0 };
      let exchangeStatus = 0;
      let exchangeAlg = null;
      let exchangeRole = null;
      let mustChangeFlag = null;
      let uploadBlockedCode = null;
      let adminInspectStatus = 0;

      if (login.ok) {
        const exRes = await fetch(`${baseUrl}/api/auth/supabase-exchange`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ supabase_access_token: login.accessToken }),
        });
        exchangeStatus = exRes.status;
        const exJson = await exRes.json().catch(() => ({}));
        exchangeAlg = decodeJwtHeaderAlg(exJson?.token);
        exchangeRole = exJson?.user?.role ?? null;
        mustChangeFlag = exJson?.must_change_password ?? null;

        if (exJson?.token) {
          const uploadRes = await fetch(`${baseUrl}/api/media/upload`, {
            method: "POST",
            headers: {
              Authorization: `Bearer ${exJson.token}`,
              "X-Edge-Session": `Bearer ${exJson.token}`,
            },
          });
          const uploadJson = await uploadRes.json().catch(() => ({}));
          uploadBlockedCode = `${uploadRes.status}:${uploadJson?.code ?? ""}`;

          const inspectRes = await fetch(`${baseUrl}/api/admin/staff/inspect`, {
            headers: {
              Authorization: `Bearer ${exJson.token}`,
              "X-Edge-Session": `Bearer ${exJson.token}`,
            },
          });
          adminInspectStatus = inspectRes.status;

          // Exercise first-login password change flow end-to-end on staff1, then re-issue a fresh CSPRNG temp password
          if (email === "staff1@engedge.com") {
            const wrongCurrentRes = await fetch(`${baseUrl}/api/auth/change-password`, {
              method: "POST",
              headers: {
                Authorization: `Bearer ${exJson.token}`,
                "X-Edge-Session": `Bearer ${exJson.token}`,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                current_password: "WrongTempPassword123!",
                new_password: "ValidTempCheck99!Aa",
                confirm_new_password: "ValidTempCheck99!Aa",
              }),
            });

            const ephemNewPw = `Verified${crypto.randomInt(100000, 999999)}!Aa`;
            const changeRes = await fetch(`${baseUrl}/api/auth/change-password`, {
              method: "POST",
              headers: {
                Authorization: `Bearer ${exJson.token}`,
                "X-Edge-Session": `Bearer ${exJson.token}`,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                current_password: tempPw,
                new_password: ephemNewPw,
                confirm_new_password: ephemNewPw,
              }),
            });
            const changeJson = await changeRes.json().catch(() => ({}));
            const changedToken = changeJson?.token ?? "";
            const changedAlg = decodeJwtHeaderAlg(changedToken);

            // Verify unlocked token passes staff gate on /api/media/upload-url & remains RBAC-blocked on admin routes
            let unlockedUploadUrlStatus = 0;
            let unlockedAdminInspectStatus = 0;
            if (changedToken) {
              const upUrlRes = await fetch(`${baseUrl}/api/media/upload-url`, {
                method: "POST",
                headers: {
                  Authorization: `Bearer ${changedToken}`,
                  "X-Edge-Session": `Bearer ${changedToken}`,
                  "Content-Type": "application/json",
                },
                body: JSON.stringify({ prefix: "podcasts", file_name: "smoke.mp3" }),
              });
              unlockedUploadUrlStatus = upUrlRes.status;

              const admRes = await fetch(`${baseUrl}/api/admin/staff/inspect`, {
                headers: {
                  Authorization: `Bearer ${changedToken}`,
                  "X-Edge-Session": `Bearer ${changedToken}`,
                },
              });
              unlockedAdminInspectStatus = admRes.status;
            }

            // Re-issue a fresh unique CSPRNG temporary password so staff1 stays in first-login pending state
            const reissue = await provisioning.setupStaffTemporaryPasswords({
              targetEmails: ["staff1@engedge.com"],
              actorEmail: "principal@engedge.com",
              actorRole: "CLI_TRUSTED_OPERATOR",
              trySmtpFirst: false,
              forceFallback: true,
              includeCredentialsInResponse: true,
            });
            const freshTempPw = reissue?.temporaryCredentials?.[0]?.temporaryPassword ?? "";
            const reAuth = freshTempPw ? await authenticateWithPassword("staff1@engedge.com", freshTempPw) : { ok: false };

            firstLoginFlowChecks.staff1EndToEnd = {
              wrongCurrentRejectedStatus: wrongCurrentRes.status,
              changePasswordStatus: changeRes.status,
              clearedMustChangePassword: changeJson?.must_change_password === false,
              refreshedTokenAlg: changedAlg,
              unlockedStaffUploadUrlStatus: unlockedUploadUrlStatus,
              unlockedStaffBlockedFromAdminStatus: unlockedAdminInspectStatus,
              reissuedFreshUniqueTempPassword: Boolean(freshTempPw && freshTempPw !== tempPw),
              reissuedTempPasswordAuthenticates: reAuth.ok,
            };
          }
        }
      }

      const targetMeta = beforeInspection.targets.find((t) => t.email === email);
      accountChecks.push({
        email,
        role: targetMeta?.role ?? "STAFF",
        authConfirmed: Boolean(targetMeta?.authConfirmed),
        staffRecordLinked: Boolean(targetMeta?.staffRecordId && targetMeta?.staffAuthUserId === targetMeta?.authUserId),
        staffActive: targetMeta?.staffActive === true,
        tempPasswordLengthOk: tempPw.length >= 12,
        supabasePasswordLoginOk: login.ok,
        exchangeStatus,
        tokenAlgorithm: exchangeAlg,
        exchangedRole: exchangeRole,
        mustChangePasswordClaim: mustChangeFlag,
        blockedBeforeChange: uploadBlockedCode,
        staffBlockedFromAdminStatus: adminInspectStatus,
      });
    }

    // 2. Verify PRINCIPAL and PROTECTED EXISTING ADMINS without touching their passwords
    const leadershipEmails = AUTHORIZED_STAFF_MANIFEST.filter((s) => s.role !== "STAFF").map((s) => s.email);
    for (const email of leadershipEmails) {
      const targetMeta = beforeInspection.targets.find((t) => t.email === email);
      const accessToken = await mintSupabaseAccessTokenWithoutMutatingPassword(email);
      const exRes = await fetch(`${baseUrl}/api/auth/supabase-exchange`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ supabase_access_token: accessToken }),
      });
      const exJson = await exRes.json().catch(() => ({}));
      const edgeToken = exJson?.token ?? "";
      const tokenAlg = decodeJwtHeaderAlg(edgeToken);

      const inspectRes = await fetch(`${baseUrl}/api/admin/staff/inspect`, {
        headers: {
          Authorization: `Bearer ${edgeToken}`,
          "X-Edge-Session": `Bearer ${edgeToken}`,
        },
      });
      const auditLogsRes = await fetch(`${baseUrl}/api/admin/audit-logs?limit=5`, {
        headers: {
          Authorization: `Bearer ${edgeToken}`,
          "X-Edge-Session": `Bearer ${edgeToken}`,
        },
      });

      if (exJson?.user?.role === "ADMIN" && email === "deeptiflorence@engedge.com") {
        const protectAdminRes = await fetch(`${baseUrl}/api/admin/staff/password-setup`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${edgeToken}`,
            "X-Edge-Session": `Bearer ${edgeToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ emails: ["komalgola@engedge.com"], force_fallback: true }),
        });
        rbacChecks.adminBlockedFromTargetAdmin = protectAdminRes.status;
      }

      rbacChecks[email] = {
        adminInspectStatus: inspectRes.status,
        principalAuditLogsStatus: auditLogsRes.status,
      };

      accountChecks.push({
        email,
        role: targetMeta?.role ?? exJson?.user?.role,
        passwordUntouched: PROTECTED_EXISTING_ADMIN_EMAILS.has(email) || email === "principal@engedge.com",
        authConfirmed: Boolean(targetMeta?.authConfirmed),
        staffRecordLinked: Boolean(targetMeta?.staffRecordId && targetMeta?.staffAuthUserId === targetMeta?.authUserId),
        staffActive: targetMeta?.staffActive === true,
        supabaseAuthSessionVerified: true,
        exchangeStatus: exRes.status,
        tokenAlgorithm: tokenAlg,
        exchangedRole: exJson?.user?.role ?? null,
        mustChangePasswordClaim: exJson?.must_change_password ?? false,
      });
    }

    // Check public self-registration remains disabled
    const publicRegRes = await fetch(`${baseUrl}/api/auth/register-staff`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "rogue@engedge.com" }),
    });
    rbacChecks.publicRegistrationStatus = publicRegRes.status;

    console.log(
      JSON.stringify(
        {
          mode: "SETUP_AND_VERIFY_ALL_8",
          schema: beforeInspection.schema,
          duplicates: beforeInspection.duplicates,
          counts: beforeInspection.counts,
          staffPasswordSetup: {
            ok: setupRes.ok,
            setupMode: setupRes.setupMode,
            issuedCount: setupRes.issuedCount,
            failedCount: setupRes.failedCount,
            allUniquePasswordsIssued: uniqueTempPwCount === staffTargets.length,
            smtpStatusSample: setupRes.results?.[0]?.smtpStatus ?? null,
          },
          firstLoginFlowChecks,
          rbacChecks,
          accountChecks,
        },
        null,
        2,
      ),
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  if (modeSetupAndVerify) {
    await setupStaffPasswordsAndVerifyAll8Accounts();
    return;
  }

  if (!modeProvision) {
    const report = await provisioning.inspectInventory(AUTHORIZED_STAFF_MANIFEST);
    console.log(JSON.stringify({ mode: "INSPECT_ONLY", ...report }, null, 2));
    return;
  }

  const targetManifest = modePrincipalOnly
    ? AUTHORIZED_STAFF_MANIFEST.filter((s) => s.email === "principal@engedge.com")
    : AUTHORIZED_STAFF_MANIFEST;

  const result = await provisioning.provisionAccounts({
    manifest: targetManifest,
    actorEmail: "principal@engedge.com",
    actorRole: "CLI_TRUSTED_OPERATOR",
    explicitPasswordsByEmail: modePrincipalOnly ? {} : explicitPasswordsByEmail,
    triggerPasswordSetupForPasswordless: triggerSetup,
    dryRun: false,
  });
  console.log(JSON.stringify({ mode: modePrincipalOnly ? "PROVISION_PRINCIPAL_ONLY" : "PROVISION", ...result }, null, 2));
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }));
  process.exit(1);
});
