import crypto from "node:crypto";
import cors from "cors";
import express from "express";
import multer from "multer";
import {
  BackblazeB2StorageService,
  isSafeB2ObjectKey,
  normalizePrefix,
} from "./services/b2StorageService.js";
import {
  ADMIN_ROLES,
  DEFAULT_STAFF_TTL_SEC,
  DEFAULT_STUDENT_TTL_SEC,
  PRINCIPAL_ROLES,
  STAFF_ROLES,
  SupabaseAuthAndDataService,
  matchesStudentClassAndSection,
  signEdgeSessionToken,
} from "./services/supabaseAuthService.js";
import { SafeB2MigrationService } from "./services/migrationService.js";
import { UploadSecurityCodeService } from "./services/uploadSecurityService.js";
import { BackendAiKeyVaultService } from "./services/aiKeyVaultService.js";
import {
  AUTHORIZED_STAFF_MANIFEST,
  StaffProvisioningService,
} from "./services/staffProvisioningService.js";

const MAX_MULTIPART_BYTES = 100 * 1024 * 1024; // 100 MB video ceiling
const MAX_TRACKED_EVENTS = 25;
const NOTIFICATION_CATEGORIES = new Set([
  "DAILY_REMINDER",
  "NEW_LESSON",
  "NEW_MEDIA",
  "ASSIGNMENT_NEW",
  "ASSIGNMENT_DEADLINE",
  "TEACHER_ANNOUNCEMENT",
  "SCHOOL_ANNOUNCEMENT",
  "ACHIEVEMENT",
]);
const NOTIFICATION_SCOPES = new Set(["SCHOOL_WIDE", "CLASS", "SECTION", "STUDENT"]);

function normalizeNotificationCategory(raw) {
  const clean = String(raw ?? "").trim().toUpperCase();
  return NOTIFICATION_CATEGORIES.has(clean) ? clean : "SCHOOL_ANNOUNCEMENT";
}

function normalizeNotificationScope(raw) {
  const clean = String(raw ?? "").trim().toUpperCase();
  return NOTIFICATION_SCOPES.has(clean) ? clean : "SCHOOL_WIDE";
}

function defaultRouteForCategory(category) {
  switch (category) {
    case "DAILY_REMINDER":
      return "home";
    case "NEW_LESSON":
      return "phonics";
    case "NEW_MEDIA":
      return "videos";
    case "ASSIGNMENT_NEW":
    case "ASSIGNMENT_DEADLINE":
      return "assignments";
    case "TEACHER_ANNOUNCEMENT":
    case "SCHOOL_ANNOUNCEMENT":
      return "announcements";
    case "ACHIEVEMENT":
      return "profile";
    default:
      return "notifications";
  }
}

function isCategoryEnabledInPrefs(prefs, category) {
  if (!prefs) return true;
  switch (category) {
    case "DAILY_REMINDER":
      return prefs.daily_reminder_enabled !== false;
    case "NEW_LESSON":
      return prefs.new_lesson_enabled !== false;
    case "NEW_MEDIA":
      return prefs.new_media_enabled !== false;
    case "ASSIGNMENT_NEW":
    case "ASSIGNMENT_DEADLINE":
      return prefs.assignment_enabled !== false;
    case "TEACHER_ANNOUNCEMENT":
    case "SCHOOL_ANNOUNCEMENT":
      return prefs.announcement_enabled !== false;
    case "ACHIEVEMENT":
      return prefs.achievement_enabled !== false;
    default:
      return true;
  }
}

function matchesNotificationForStudent(notif, student) {
  const scope = String(notif.target_scope ?? "SCHOOL_WIDE").toUpperCase();
  if (scope === "SCHOOL_WIDE") return true;
  if (scope === "STUDENT") {
    return (
      String(notif.target_student_admission ?? "").trim().toUpperCase() ===
      String(student.admission_number ?? "").trim().toUpperCase()
    );
  }
  if (scope === "CLASS") {
    return matchesStudentClassAndSection(notif.target_class, "All Sections", student.class_name, student.section);
  }
  if (scope === "SECTION") {
    return matchesStudentClassAndSection(notif.target_class, notif.target_section, student.class_name, student.section);
  }
  return false;
}

async function sendOptionalFcmPush(fcmConfig, fetchImpl, tokens, notification) {
  if (!fcmConfig?.isConfigured) {
    return {
      attempted: false,
      sentCount: 0,
      failedCount: tokens.length,
      reason: "FCM_UNCONFIGURED: Server FCM_PROJECT_ID / FCM_SERVICE_ACCOUNT_JSON not configured (WorkManager & in-app sync active).",
    };
  }
  if (!tokens || tokens.length === 0) {
    return {
      attempted: false,
      sentCount: 0,
      failedCount: 0,
      reason: "NO_DEVICE_TOKENS: Target devices will receive notification via WorkManager & in-app sync.",
    };
  }

  try {
    const sa = typeof fcmConfig.serviceAccountJson === "string"
      ? JSON.parse(fcmConfig.serviceAccountJson)
      : fcmConfig.serviceAccountJson;
    if (!sa?.client_email || !sa?.private_key) {
      return {
        attempted: false,
        sentCount: 0,
        failedCount: tokens.length,
        reason: "INVALID_FCM_SERVICE_ACCOUNT: Missing client_email or private_key.",
      };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const claims = Buffer.from(
      JSON.stringify({
        iss: sa.client_email,
        scope: "https://www.googleapis.com/auth/firebase.messaging",
        aud: "https://oauth2.googleapis.com/token",
        iat: nowSec,
        exp: nowSec + 3600,
      }),
    ).toString("base64url");
    const signer = crypto.createSign("RSA-SHA256");
    signer.update(`${header}.${claims}`);
    const jwtSignature = signer.sign(sa.private_key).toString("base64url");

    const oauthRes = await fetchImpl("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${header}.${claims}.${jwtSignature}`,
    });
    if (!oauthRes.ok) {
      return {
        attempted: true,
        sentCount: 0,
        failedCount: tokens.length,
        reason: `FCM_OAUTH_ERROR: HTTP ${oauthRes.status}`,
      };
    }
    const { access_token: accessToken } = await oauthRes.json();
    let sentCount = 0;
    let failedCount = 0;
    let lastError = "";
    for (const token of tokens) {
      const fcmRes = await fetchImpl(
        `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(fcmConfig.projectId)}/messages:send`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${accessToken}`,
          },
          body: JSON.stringify({
            message: {
              token,
              notification: {
                title: notification.title,
                body: notification.body,
              },
              data: {
                notification_id: String(notification.id),
                category: String(notification.category),
                target_route: String(notification.target_route || "notifications"),
                target_item_id: String(notification.target_item_id || ""),
              },
            },
          }),
        },
      );
      if (fcmRes.ok) {
        sentCount++;
      } else {
        failedCount++;
        lastError = `HTTP ${fcmRes.status}`;
      }
    }
    return {
      attempted: true,
      sentCount,
      failedCount,
      reason: failedCount > 0 ? `FCM_PARTIAL_OR_FAILED (${lastError})` : "FCM_DELIVERED",
    };
  } catch (err) {
    return {
      attempted: true,
      sentCount: 0,
      failedCount: tokens.length,
      reason: `FCM_EXCEPTION: ${err?.message ?? "Unknown error"}`,
    };
  }
}

export function createApp(config, overrides = {}) {
  const app = express();
  const b2 = overrides.b2Service ?? new BackblazeB2StorageService(config.b2);
  const supabase = overrides.supabaseService ?? new SupabaseAuthAndDataService(config);
  const migrationService = overrides.migrationService ?? new SafeB2MigrationService(b2, supabase);
  const staffProvisioning =
    overrides.staffProvisioningService ??
    new StaffProvisioningService(config, {
      supabaseService: supabase,
      fetchImpl: overrides.fetchImpl ?? supabase.fetchImpl,
    });
  const aiVault =
    overrides.aiVaultService ??
    new BackendAiKeyVaultService({
      encryptionSecret: config.auth?.signingSecret || config.supabase?.serviceRoleKey,
      fetchImpl: overrides.fetchImpl ?? globalThis.fetch,
      persistToDisk: overrides.persistAiVaultToDisk !== false,
    });
  const nowEpochSec = overrides.nowEpochSec ?? (() => Math.floor(Date.now() / 1000));

  const recentUploads = [];
  const uploadErrors = [];
  let uploadSuccessCount = 0;
  let uploadFailureCount = 0;

  function recordUploadSuccess(entry) {
    uploadSuccessCount++;
    recentUploads.unshift(entry);
    if (recentUploads.length > MAX_TRACKED_EVENTS) recentUploads.pop();
  }

  function recordUploadError(entry) {
    uploadFailureCount++;
    uploadErrors.unshift(entry);
    if (uploadErrors.length > MAX_TRACKED_EVENTS) uploadErrors.pop();
  }

  // Strict explicit CORS origin policy (never wildcard on authenticated routes)
  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) return callback(null, true); // Native Android / curl requests have no Origin header
        if (config.allowedCorsOrigins.includes(origin)) return callback(null, true);
        return callback(new Error("CORS origin not allowed."));
      },
      methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      allowedHeaders: ["Content-Type", "Authorization", "X-Edge-Session", "X-File-Name", "X-Media-Prefix", "Range"],
      exposedHeaders: ["Content-Range", "Accept-Ranges", "Content-Length"],
    }),
  );

  app.use(express.json({ limit: "2mb" }));

  const uploadMiddleware = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: MAX_MULTIPART_BYTES, files: 1 },
  });

  // ---------------------------------------------------------------------------
  // Health Check (No secrets exposed)
  // ---------------------------------------------------------------------------
  app.get("/api/health", (_req, res) => {
    res.json({
      status: "ok",
      storageProvider: "Backblaze B2",
      bucket: config.b2.bucketName,
      bucketId: config.b2.bucketId,
      region: config.b2.region,
      b2Configured: b2.isConfigured,
      signingSecretConfigured: Boolean(config.auth?.isConfigured),
      supabaseConfigured: Boolean(config.supabase?.isConfigured),
      tokenAlgorithm: "HS256",
      fcmConfigured: Boolean(config.fcm?.isConfigured),
    });
  });

  function logSafeAuthExchange({ route, status, code, tokenIssued, algorithm = "HS256", role = "" }) {
    const entry = {
      event: "auth_exchange",
      route,
      status,
      code,
      tokenIssued: Boolean(tokenIssued),
      algorithm,
      role,
    };
    if (status >= 500) {
      console.error("[EnglishEdgeAuth]", JSON.stringify(entry));
    } else if (status >= 400) {
      console.warn("[EnglishEdgeAuth]", JSON.stringify(entry));
    } else {
      console.info("[EnglishEdgeAuth]", JSON.stringify(entry));
    }
  }

  // ---------------------------------------------------------------------------
  // Existing Supabase Auth Bridge (Custom Staff + Student Admission Number Auth)
  // ---------------------------------------------------------------------------
  app.post("/api/auth/staff-login", async (req, res) => {
    try {
      const identifier = String(req.body?.identifier ?? req.body?.email ?? req.body?.staff_code ?? "").trim();
      const password = String(req.body?.password ?? "");
      if (!identifier || !password) {
        logSafeAuthExchange({
          route: "/api/auth/staff-login",
          status: 400,
          code: "MISSING_CREDENTIALS",
          tokenIssued: false,
        });
        return res.status(400).json({ code: "MISSING_CREDENTIALS", message: "Identifier and password are required." });
      }
      const verified = await supabase.verifyStaffCredentials(identifier, password);
      if (!verified.ok) {
        const errCode = verified.code ?? "INVALID_CREDENTIALS";
        logSafeAuthExchange({
          route: "/api/auth/staff-login",
          status: verified.status,
          code: errCode,
          tokenIssued: false,
        });
        return res.status(verified.status).json({
          code: errCode,
          message: verified.message,
        });
      }
      const signed = signEdgeSessionToken(
        {
          sub: verified.staff.id,
          role: verified.staff.role,
          email: verified.staff.email,
          staff_code: verified.staff.staff_code,
          ...(verified.staff.must_change_password !== undefined
            ? { must_change_password: Boolean(verified.staff.must_change_password) }
            : {}),
        },
        config.auth.signingSecret,
        DEFAULT_STAFF_TTL_SEC,
        nowEpochSec(),
      );
      logSafeAuthExchange({
        route: "/api/auth/staff-login",
        status: 200,
        code: "TOKEN_ISSUED",
        tokenIssued: Boolean(signed.token),
        algorithm: "HS256",
        role: verified.staff.role,
      });
      return res.json({
        token: signed.token,
        token_type: "Bearer",
        session_scope: "edge_staff",
        algorithm: "HS256",
        expires_at: signed.expiresAt,
        expires_in: signed.expiresIn,
        must_change_password: Boolean(verified.staff.must_change_password),
        user: verified.staff,
      });
    } catch (err) {
      const status = err?.status ?? 500;
      const code = err?.code ?? "AUTH_ERROR";
      logSafeAuthExchange({
        route: "/api/auth/staff-login",
        status,
        code,
        tokenIssued: false,
      });
      return res.status(status).json({
        code,
        message: err?.message ?? "Staff authentication failed.",
      });
    }
  });

  // Dedicated server-side Supabase Auth access-token exchange bridge:
  // Validates Supabase Auth token against Supabase (/auth/v1/user with service_role),
  // resolves authoritative public.staff record via auth_user_id UUID (or fallback mapping),
  // verifies is_active=true & authorized staff role, and mints a backend HS256 token.
  app.post("/api/auth/supabase-exchange", async (req, res) => {
    try {
      const authHeader = String(req.headers?.authorization ?? "").trim();
      const headerToken = authHeader.toLowerCase().startsWith("bearer ") ? authHeader.slice(7).trim() : "";
      const supabaseAccessToken = String(
        req.body?.supabase_access_token ?? req.body?.access_token ?? headerToken ?? "",
      ).trim();

      if (!supabaseAccessToken) {
        logSafeAuthExchange({
          route: "/api/auth/supabase-exchange",
          status: 400,
          code: "MISSING_SUPABASE_TOKEN",
          tokenIssued: false,
        });
        return res.status(400).json({
          code: "MISSING_SUPABASE_TOKEN",
          message: "supabase_access_token is required.",
        });
      }

      const verified = await supabase.verifySupabaseAccessTokenAndResolveStaff(supabaseAccessToken);
      if (!verified.ok) {
        const errCode = verified.code ?? "SUPABASE_EXCHANGE_DENIED";
        logSafeAuthExchange({
          route: "/api/auth/supabase-exchange",
          status: verified.status,
          code: errCode,
          tokenIssued: false,
        });
        return res.status(verified.status).json({
          code: errCode,
          message: verified.message,
        });
      }

      const signed = signEdgeSessionToken(
        {
          sub: verified.staff.id,
          role: verified.staff.role,
          email: verified.staff.email,
          staff_code: verified.staff.staff_code,
          must_change_password: Boolean(verified.staff.must_change_password),
        },
        config.auth.signingSecret,
        DEFAULT_STAFF_TTL_SEC,
        nowEpochSec(),
      );

      logSafeAuthExchange({
        route: "/api/auth/supabase-exchange",
        status: 200,
        code: "TOKEN_ISSUED",
        tokenIssued: Boolean(signed.token),
        algorithm: "HS256",
        role: verified.staff.role,
      });

      return res.json({
        token: signed.token,
        token_type: "Bearer",
        session_scope: "edge_staff",
        algorithm: "HS256",
        expires_at: signed.expiresAt,
        expires_in: signed.expiresIn,
        mapping_source: verified.mappingSource,
        must_change_password: Boolean(verified.staff.must_change_password),
        user: verified.staff,
      });
    } catch (err) {
      const status = err?.status ?? 500;
      const code = err?.code ?? "AUTH_ERROR";
      logSafeAuthExchange({
        route: "/api/auth/supabase-exchange",
        status,
        code,
        tokenIssued: false,
      });
      return res.status(status).json({
        code,
        message: err?.message ?? "Supabase staff token exchange failed.",
      });
    }
  });

  app.post("/api/auth/student-login", async (req, res) => {
    try {
      const admissionNumber = String(req.body?.admission_number ?? "").trim().toUpperCase();
      const password = String(req.body?.password ?? "");
      if (!admissionNumber || !password) {
        logSafeAuthExchange({
          route: "/api/auth/student-login",
          status: 400,
          code: "MISSING_CREDENTIALS",
          tokenIssued: false,
        });
        return res.status(400).json({ code: "MISSING_CREDENTIALS", message: "Admission number and password are required." });
      }
      const verified = await supabase.authenticateStudent(admissionNumber, password);
      if (!verified.ok) {
        const errCode = verified.code ?? "INVALID_STUDENT_CREDENTIALS";
        logSafeAuthExchange({
          route: "/api/auth/student-login",
          status: verified.status,
          code: errCode,
          tokenIssued: false,
        });
        return res.status(verified.status).json({
          code: errCode,
          message: verified.message,
        });
      }
      const signed = signEdgeSessionToken(
        {
          sub: verified.student.id,
          role: "STUDENT",
          admission_number: verified.student.admission_number,
        },
        config.auth.signingSecret,
        DEFAULT_STUDENT_TTL_SEC,
        nowEpochSec(),
      );
      logSafeAuthExchange({
        route: "/api/auth/student-login",
        status: 200,
        code: "TOKEN_ISSUED",
        tokenIssued: Boolean(signed.token),
        algorithm: "HS256",
        role: "STUDENT",
      });
      return res.json({
        token: signed.token,
        token_type: "Bearer",
        session_scope: "edge_student",
        algorithm: "HS256",
        expires_at: signed.expiresAt,
        expires_in: signed.expiresIn,
        user: { ...verified.student, role: "STUDENT" },
      });
    } catch (err) {
      const status = err?.status ?? 500;
      const code = err?.code ?? "AUTH_ERROR";
      logSafeAuthExchange({
        route: "/api/auth/student-login",
        status,
        code,
        tokenIssued: false,
      });
      return res.status(status).json({
        code,
        message: err?.message ?? "Student authentication failed.",
      });
    }
  });

  app.post("/api/auth/refresh", async (req, res) => {
    try {
      const auth = await supabase.authenticateRequest(req, { allowPendingPasswordChange: true });
      if (!auth.ok) {
        logSafeAuthExchange({
          route: "/api/auth/refresh",
          status: auth.status,
          code: auth.code ?? "REFRESH_DENIED",
          tokenIssued: false,
        });
        return res.status(auth.status).json({ code: auth.code, message: auth.message });
      }
      if (auth.actorType === "STAFF") {
        const mustChange = Boolean(auth.claims?.must_change_password);
        const signed = signEdgeSessionToken(
          {
            sub: auth.staff.id,
            role: auth.staff.role,
            email: auth.staff.email,
            staff_code: auth.staff.staff_code,
            ...(mustChange ? { must_change_password: true } : {}),
          },
          config.auth.signingSecret,
          DEFAULT_STAFF_TTL_SEC,
          nowEpochSec(),
        );
        logSafeAuthExchange({
          route: "/api/auth/refresh",
          status: 200,
          code: "TOKEN_REFRESHED",
          tokenIssued: Boolean(signed.token),
          algorithm: "HS256",
          role: auth.staff.role,
        });
        return res.json({
          token: signed.token,
          token_type: "Bearer",
          session_scope: "edge_staff",
          algorithm: "HS256",
          expires_at: signed.expiresAt,
          expires_in: signed.expiresIn,
          must_change_password: mustChange,
          user: auth.staff,
        });
      }
      const signed = signEdgeSessionToken(
        {
          sub: auth.student.id,
          role: "STUDENT",
          admission_number: auth.student.admission_number,
        },
        config.auth.signingSecret,
        DEFAULT_STUDENT_TTL_SEC,
        nowEpochSec(),
      );
      logSafeAuthExchange({
        route: "/api/auth/refresh",
        status: 200,
        code: "TOKEN_REFRESHED",
        tokenIssued: Boolean(signed.token),
        algorithm: "HS256",
        role: "STUDENT",
      });
      return res.json({
        token: signed.token,
        token_type: "Bearer",
        session_scope: "edge_student",
        algorithm: "HS256",
        expires_at: signed.expiresAt,
        expires_in: signed.expiresIn,
        user: { ...auth.student, role: "STUDENT" },
      });
    } catch (err) {
      const status = err?.status ?? 500;
      const code = err?.code ?? "REFRESH_ERROR";
      logSafeAuthExchange({
        route: "/api/auth/refresh",
        status,
        code,
        tokenIssued: false,
      });
      return res.status(status).json({
        code,
        message: err?.message ?? "Session refresh failed.",
      });
    }
  });

  // ---------------------------------------------------------------------------
  // 1. Authenticated Upload Authorization (Presigned B2 PUT URL — Staff/Admin ONLY)
  // ---------------------------------------------------------------------------
  app.post("/api/media/upload-url", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) {
      return res.status(auth.status).json({ code: auth.code, message: auth.message });
    }
    try {
      const prefix = String(req.body?.prefix ?? "podcasts").trim();
      const fileName = String(req.body?.file_name ?? req.body?.original_file_name ?? "").trim();
      const mimeType = String(req.body?.mime_type ?? "").trim();
      const expiresIn = Number(req.body?.expires_in ?? 300);

      if (!fileName) {
        return res.status(400).json({ code: "MISSING_FILE_NAME", message: "file_name is required." });
      }
      const result = await b2.getPresignedUploadUrl({
        prefix,
        originalFileName: fileName,
        mimeType,
        expiresInSeconds: expiresIn,
      });
      return res.json(result);
    } catch (err) {
      return res.status(err?.status ?? 500).json({ code: err?.code ?? "UPLOAD_URL_FAILED", message: err?.message ?? "Failed to authorize upload." });
    }
  });

  // ---------------------------------------------------------------------------
  // 2. Authenticated Direct Media Upload to Backblaze B2 (Multipart OR Raw Binary)
  //    Auth runs BEFORE body buffering to prevent unauthenticated memory exhaustion.
  // ---------------------------------------------------------------------------
  app.post(
    "/api/media/upload",
    async (req, res, next) => {
      const auth = await supabase.authenticateRequest(req, { requireStaff: true });
      if (!auth.ok) {
        return res.status(auth.status).json({ code: auth.code, message: auth.message });
      }
      req.edgeAuth = auth;
      return next();
    },
    (req, res, next) => {
      const ct = String(req.headers["content-type"] ?? "").toLowerCase();
      if (ct.includes("multipart/form-data")) {
        return uploadMiddleware.single("file")(req, res, (err) => {
          if (err) {
            return res.status(err.code === "LIMIT_FILE_SIZE" ? 413 : 400).json({
              code: err.code ?? "MULTIPART_ERROR",
              message: err.message,
            });
          }
          next();
        });
      }
      return express.raw({ type: "*/*", limit: MAX_MULTIPART_BYTES })(req, res, next);
    },
    async (req, res) => {
      const auth = req.edgeAuth;

      let prefix = "podcasts";
      let originalFileName = "";
      let mimeType = "";
      let fileBytes = null;

      try {
        const decodeHeaderFileName = (raw) => {
          const val = String(raw ?? "").trim();
          if (!val) return "";
          try {
            return decodeURIComponent(val).trim();
          } catch {
            return val;
          }
        };

        if (req.file) {
          prefix = normalizePrefix(req.body?.prefix ?? req.headers["x-media-prefix"] ?? "podcasts");
          originalFileName = String(req.body?.file_name || req.file.originalname || "").trim();
          mimeType = String(req.body?.mime_type || req.file.mimetype || "").trim();
          fileBytes = new Uint8Array(req.file.buffer);
        } else {
          prefix = normalizePrefix(req.query?.prefix ?? req.headers["x-media-prefix"] ?? "podcasts");
          const utf8HeaderName = decodeHeaderFileName(req.headers["x-file-name-utf8"]);
          originalFileName = utf8HeaderName || String(req.headers["x-file-name"] ?? req.query?.file_name ?? "").trim();
          mimeType = String(req.headers["content-type"] ?? "").split(";")[0].trim();
          fileBytes = Buffer.isBuffer(req.body) ? new Uint8Array(req.body) : new Uint8Array(0);
        }

        if (!originalFileName) {
          return res.status(400).json({ code: "MISSING_FILE_NAME", message: "Original file name is required." });
        }

        const uploaded = await b2.uploadObject({
          prefix,
          originalFileName,
          bytes: fileBytes,
          mimeType,
          metadata: {
            uploaded_by: auth.staff.email || auth.staff.staff_code,
            uploader_role: auth.staff.role,
          },
        });

        recordUploadSuccess({
          objectKey: uploaded.objectKey,
          originalFileName: uploaded.originalFileName,
          prefix,
          fileSizeBytes: uploaded.fileSizeBytes,
          mimeType: uploaded.mimeType,
          uploadedBy: auth.staff.email || auth.staff.staff_code,
          uploadedAt: new Date().toISOString(),
        });

        return res.status(201).json({
          provider: "backblaze_b2",
          bucket: uploaded.bucket,
          object_key: uploaded.objectKey,
          storage_path: uploaded.objectKey,
          original_file_name: uploaded.originalFileName,
          mime_type: uploaded.mimeType,
          file_size_bytes: uploaded.fileSizeBytes,
          content_hash: uploaded.contentHash,
          multipart_used: Boolean(uploaded.multipartUsed),
          parts_count: Number(uploaded.partsCount ?? 1),
          uploaded_by: auth.staff.email || auth.staff.staff_code,
        });
      } catch (err) {
        recordUploadError({
          fileName: originalFileName || "unknown",
          prefix,
          error: err?.message ?? "Upload failed",
          occurredAt: new Date().toISOString(),
        });
        const status = err?.status && err.status >= 400 && err.status < 600 ? err.status : 500;
        return res.status(status).json({
          code: err?.code ?? "B2_UPLOAD_FAILED",
          message: err?.message ?? "Backblaze B2 upload failed.",
        });
      }
    },
  );

  // ---------------------------------------------------------------------------
  // 2b. S3 Multipart Upload Endpoints for Large Media Files (Staff/Admin ONLY)
  // ---------------------------------------------------------------------------
  app.post("/api/media/multipart/init", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const prefix = String(req.body?.prefix ?? "videos").trim();
      const fileName = String(req.body?.file_name ?? req.body?.original_file_name ?? "").trim();
      const mimeType = String(req.body?.mime_type ?? "").trim();
      if (!fileName) {
        return res.status(400).json({ code: "MISSING_FILE_NAME", message: "file_name is required." });
      }
      const initRes = await b2.initiateMultipartUpload({
        prefix,
        originalFileName: fileName,
        mimeType,
        metadata: {
          uploaded_by: auth.staff.email || auth.staff.staff_code,
          uploader_role: auth.staff.role,
        },
      });
      return res.status(201).json({
        provider: initRes.provider,
        bucket: initRes.bucket,
        object_key: initRes.objectKey,
        upload_id: initRes.uploadId,
        mime_type: initRes.mimeType,
        recommended_part_size_bytes: initRes.recommendedPartSizeBytes,
      });
    } catch (err) {
      return res.status(err?.status ?? 500).json({
        code: err?.code ?? "MULTIPART_INIT_FAILED",
        message: err?.message ?? "Failed to initiate multipart upload.",
      });
    }
  });

  app.post("/api/media/multipart/part-url", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const objectKey = String(req.body?.object_key ?? "").trim();
      const uploadId = String(req.body?.upload_id ?? "").trim();
      const partNumber = Number(req.body?.part_number);
      const expiresIn = Number(req.body?.expires_in ?? 300);
      const partRes = await b2.getPresignedUploadPartUrl({
        objectKey,
        uploadId,
        partNumber,
        expiresInSeconds: expiresIn,
      });
      return res.json({
        object_key: partRes.objectKey,
        upload_id: partRes.uploadId,
        part_number: partRes.partNumber,
        upload_url: partRes.uploadUrl,
        expires_in: partRes.expiresIn,
        expires_at: partRes.expiresAt,
      });
    } catch (err) {
      return res.status(err?.status ?? 500).json({
        code: err?.code ?? "MULTIPART_PART_URL_FAILED",
        message: err?.message ?? "Failed to generate part upload URL.",
      });
    }
  });

  app.post("/api/media/multipart/complete", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const objectKey = String(req.body?.object_key ?? "").trim();
      const uploadId = String(req.body?.upload_id ?? "").trim();
      const parts = Array.isArray(req.body?.parts) ? req.body.parts : [];
      const originalFileName = String(req.body?.original_file_name ?? objectKey.split("/").pop() ?? "media").trim();

      const completed = await b2.completeMultipartUpload({ objectKey, uploadId, parts });
      recordUploadSuccess({
        objectKey: completed.objectKey,
        originalFileName,
        prefix: completed.objectKey.split("/")[0] || "videos",
        fileSizeBytes: completed.fileSizeBytes,
        mimeType: completed.mimeType,
        uploadedBy: auth.staff.email || auth.staff.staff_code,
        uploadedAt: new Date().toISOString(),
      });
      return res.json({
        provider: completed.provider,
        bucket: completed.bucket,
        object_key: completed.objectKey,
        storage_path: completed.objectKey,
        file_size_bytes: completed.fileSizeBytes,
        mime_type: completed.mimeType,
        etag: completed.etag,
        parts_count: completed.partsCount,
      });
    } catch (err) {
      recordUploadError({
        fileName: String(req.body?.object_key ?? "multipart"),
        prefix: "multipart",
        error: err?.message ?? "Multipart completion failed",
        occurredAt: new Date().toISOString(),
      });
      return res.status(err?.status ?? 500).json({
        code: err?.code ?? "MULTIPART_COMPLETE_FAILED",
        message: err?.message ?? "Failed to complete multipart upload.",
      });
    }
  });

  app.post("/api/media/multipart/abort", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const objectKey = String(req.body?.object_key ?? "").trim();
      const uploadId = String(req.body?.upload_id ?? "").trim();
      const aborted = await b2.abortMultipartUpload({ objectKey, uploadId });
      return res.json({
        aborted: aborted.aborted,
        object_key: aborted.objectKey,
        upload_id: aborted.uploadId,
      });
    } catch (err) {
      return res.status(err?.status ?? 500).json({
        code: err?.code ?? "MULTIPART_ABORT_FAILED",
        message: err?.message ?? "Failed to abort multipart upload.",
      });
    }
  });

  // ---------------------------------------------------------------------------
  // 3. Authenticated Media Playback Authorization (B2 Presigned URL + Supabase Fallback)
  //    YouTube videos remain untouched and return their existing YouTube info.
  // ---------------------------------------------------------------------------
  app.post("/api/media/playback-url", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) {
      return res.status(auth.status).json({ code: auth.code, message: auth.message });
    }

    try {
      const mediaType = String(req.body?.media_type ?? "podcast").trim().toLowerCase();
      const id = String(req.body?.id ?? req.body?.podcast_id ?? req.body?.video_id ?? "").trim();
      const objectKeyOrPath = String(
        req.body?.object_key ?? req.body?.audio_path ?? req.body?.storage_path ?? "",
      ).trim();
      const expiresIn = Number(req.body?.expires_in ?? 300);

      if (!id && !objectKeyOrPath) {
        return res.status(400).json({ code: "MISSING_TARGET", message: "id or storage path/key is required." });
      }

      if (mediaType === "video") {
        const video = await supabase.findVideo({
          id: id || undefined,
          b2ObjectKey: isSafeB2ObjectKey(objectKeyOrPath) ? objectKeyOrPath : undefined,
          storagePath: !id ? objectKeyOrPath : undefined,
        });
        if (!video) {
          return res.status(404).json({ code: "VIDEO_NOT_FOUND", message: "Video record not found." });
        }

        // YouTube videos are never migrated to B2 — preserve existing YouTube playback untouched!
        if (String(video.source_type ?? "").toLowerCase() === "youtube" || video.youtube_video_id) {
          return res.json({
            provider: "youtube",
            source_type: "youtube",
            video_id: video.id,
            youtube_video_id: video.youtube_video_id,
            video_url: video.video_url,
          });
        }

        if (auth.actorType === "STUDENT") {
          if (String(video.status).toUpperCase() !== "PUBLISHED") {
            return res.status(403).json({ code: "VIDEO_NOT_PUBLISHED", message: "Unpublished videos are not accessible to students." });
          }
          const eligible = matchesStudentClassAndSection(
            video.target_class,
            video.target_section,
            auth.student.class_name,
            auth.student.section,
            video.target_classes,
          );
          if (!eligible) {
            return res.status(403).json({ code: "CLASS_SECTION_FORBIDDEN", message: "This video is restricted to another class or section." });
          }
        }

        const b2Key = String(video.b2_object_key ?? "").trim() ||
          (isSafeB2ObjectKey(video.storage_path) ? String(video.storage_path).trim() : "");
        const useB2 = String(video.storage_provider ?? "").toLowerCase() === "backblaze_b2" || Boolean(b2Key);

        if (useB2 && b2Key) {
          const meta = await b2.getObjectMetadata(b2Key);
          if (!meta?.exists) {
            return res.status(404).json({
              code: "OBJECT_NOT_FOUND_IN_B2",
              message: `Video object '${b2Key}' was not found in Backblaze B2 bucket '${config.b2.bucketName}'.`,
            });
          }
          const signed = await b2.getPresignedDownloadUrl(b2Key, expiresIn);
          return res.json({
            provider: "backblaze_b2",
            video_id: video.id,
            object_key: b2Key,
            file_size_bytes: meta.contentLength ?? 0,
            mime_type: meta.contentType ?? "video/mp4",
            signed_url: signed.signedUrl,
            expires_in: signed.expiresIn,
            expires_at: signed.expiresAt,
          });
        }

        // Seamless legacy Supabase Storage fallback for unmigrated videos
        const legacyPath = String(video.storage_path ?? "").trim();
        if (!legacyPath) {
          return res.status(404).json({ code: "MISSING_STORAGE_PATH", message: "Video has no playable storage object." });
        }
        const fallbackSigned = await supabase.createSupabaseFallbackSignedUrl("english-edge-videos", legacyPath, expiresIn);
        return res.json({
          provider: "supabase_fallback",
          video_id: video.id,
          storage_path: legacyPath,
          signed_url: fallbackSigned.signedUrl,
          expires_in: fallbackSigned.expiresIn,
          expires_at: fallbackSigned.expiresAt,
        });
      }

      // Default: audio / podcast playback
      const podcast = await supabase.findAudioPodcast({
        id: id || undefined,
        b2ObjectKey: isSafeB2ObjectKey(objectKeyOrPath) ? objectKeyOrPath : undefined,
        audioPath: !id ? objectKeyOrPath : undefined,
      });
      if (!podcast) {
        return res.status(404).json({ code: "PODCAST_NOT_FOUND", message: "Audio podcast not found." });
      }

      if (auth.actorType === "STUDENT") {
        if (String(podcast.status).toUpperCase() !== "PUBLISHED") {
          return res.status(403).json({ code: "PODCAST_NOT_PUBLISHED", message: "Draft or unpublished podcasts are not accessible to students." });
        }
        const eligible = matchesStudentClassAndSection(
          podcast.target_class,
          podcast.target_section,
          auth.student.class_name,
          auth.student.section,
        );
        if (!eligible) {
          return res.status(403).json({ code: "CLASS_SECTION_FORBIDDEN", message: "This podcast is restricted to another class or section." });
        }
      }

      const b2Key = String(podcast.b2_object_key ?? "").trim() ||
        (isSafeB2ObjectKey(podcast.audio_path) ? String(podcast.audio_path).trim() : "");
      const useB2 = String(podcast.storage_provider ?? "").toLowerCase() === "backblaze_b2" || Boolean(b2Key);

      if (useB2 && b2Key) {
        const meta = await b2.getObjectMetadata(b2Key);
        if (!meta?.exists) {
          return res.status(404).json({
            code: "OBJECT_NOT_FOUND_IN_B2",
            message: `Audio object '${b2Key}' was not found in Backblaze B2 bucket '${config.b2.bucketName}'.`,
          });
        }
        const signed = await b2.getPresignedDownloadUrl(b2Key, expiresIn);
        return res.json({
          provider: "backblaze_b2",
          podcast_id: podcast.id,
          object_key: b2Key,
          file_size_bytes: meta.contentLength ?? 0,
          mime_type: meta.contentType ?? "audio/mpeg",
          signed_url: signed.signedUrl,
          expires_in: signed.expiresIn,
          expires_at: signed.expiresAt,
        });
      }

      // Seamless legacy Supabase Storage fallback for unmigrated audio
      const legacyPath = String(podcast.audio_path ?? "").trim();
      const fallbackSigned = await supabase.createSupabaseFallbackSignedUrl("english-edge-audio", legacyPath, expiresIn);
      return res.json({
        provider: "supabase_fallback",
        podcast_id: podcast.id,
        audio_path: legacyPath,
        signed_url: fallbackSigned.signedUrl,
        expires_in: fallbackSigned.expiresIn,
        expires_at: fallbackSigned.expiresAt,
      });
    } catch (err) {
      return res.status(err?.status ?? 500).json({
        code: err?.code ?? "PLAYBACK_URL_FAILED",
        message: err?.message ?? "Failed to authorize media playback.",
      });
    }
  });

  // ---------------------------------------------------------------------------
  // 3a. Explicit Post-Upload Object Verification in Backblaze B2 (HeadObject)
  // ---------------------------------------------------------------------------
  app.post("/api/media/verify-object", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const objectKey = String(req.body?.object_key ?? "").trim();
      const expectedSize = Number(req.body?.expected_size_bytes ?? 0);
      if (!isSafeB2ObjectKey(objectKey)) {
        return res.status(400).json({
          code: "INVALID_OBJECT_KEY",
          message: `Invalid Backblaze B2 object key '${objectKey}'.`,
        });
      }
      const meta = await b2.getObjectMetadata(objectKey);
      if (!meta?.exists || !meta.contentLength || meta.contentLength <= 0) {
        return res.status(422).json({
          code: "OBJECT_NOT_FOUND_IN_B2",
          message: `Object '${objectKey}' does not exist in Backblaze B2 bucket '${config.b2.bucketName}'.`,
        });
      }
      if (expectedSize > 0 && meta.contentLength !== expectedSize) {
        return res.status(422).json({
          code: "OBJECT_SIZE_MISMATCH",
          message: `Object '${objectKey}' size mismatch in Backblaze B2 (expected ${expectedSize} bytes, stored ${meta.contentLength} bytes).`,
        });
      }
      return res.json({
        verified: true,
        provider: "backblaze_b2",
        bucket: config.b2.bucketName,
        object_key: objectKey,
        file_size_bytes: meta.contentLength,
        mime_type: meta.contentType ?? "video/mp4",
        etag: meta.etag ?? "",
      });
    } catch (err) {
      return res.status(err?.status ?? 500).json({
        code: err?.code ?? "VERIFY_OBJECT_FAILED",
        message: err?.message ?? "Failed to verify object in Backblaze B2.",
      });
    }
  });

  // ---------------------------------------------------------------------------
  // 3b. Authenticated HTTP Range Media Streaming Proxy (B2 + Supabase Fallback)
  //     Supports HTTP `Range: bytes=start-end` -> `206 Partial Content` seeking.
  // ---------------------------------------------------------------------------
  app.get("/api/media/stream/:type/:id", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) {
      return res.status(auth.status).json({ code: auth.code, message: auth.message });
    }

    try {
      const mediaType = String(req.params.type ?? "").trim().toLowerCase();
      const id = String(req.params.id ?? "").trim();
      const rangeHeader = req.headers.range ? String(req.headers.range).trim() : null;

      if (rangeHeader && !/^bytes=\d*-\d*$/.test(rangeHeader)) {
        return res.status(416).json({ code: "INVALID_RANGE", message: "Unsupported Range header format." });
      }

      const isVideo = mediaType === "video";
      const record = isVideo
        ? await supabase.findVideo({ id })
        : await supabase.findAudioPodcast({ id });

      if (!record) {
        return res.status(404).json({ code: "NOT_FOUND", message: "Media record not found." });
      }

      if (isVideo && (String(record.source_type ?? "").toLowerCase() === "youtube" || record.youtube_video_id)) {
        return res.status(400).json({
          code: "YOUTUBE_NOT_STREAMABLE",
          message: "YouTube videos play via YouTube embed player rather than B2 byte streaming.",
        });
      }

      if (auth.actorType === "STUDENT") {
        if (String(record.status).toUpperCase() !== "PUBLISHED") {
          return res.status(403).json({ code: "FORBIDDEN", message: "Unpublished media is not accessible to students." });
        }
        const eligible = matchesStudentClassAndSection(
          record.target_class,
          record.target_section,
          auth.student.class_name,
          auth.student.section,
          isVideo ? record.target_classes : null,
        );
        if (!eligible) {
          return res.status(403).json({
            code: "CLASS_SECTION_FORBIDDEN",
            message: "This media lesson is restricted to another class or section.",
          });
        }
      }

      const rawPath = isVideo ? record.storage_path : record.audio_path;
      const b2Key = String(record.b2_object_key ?? "").trim() ||
        (isSafeB2ObjectKey(rawPath) ? String(rawPath).trim() : "");
      const useB2 = String(record.storage_provider ?? "").toLowerCase() === "backblaze_b2" || Boolean(b2Key);

      if (useB2 && b2Key) {
        const obj = await b2.downloadObject(b2Key, rangeHeader);
        res.status(obj.statusCode);
        res.setHeader("Content-Type", obj.contentType || (isVideo ? "video/mp4" : "audio/mpeg"));
        res.setHeader("Accept-Ranges", obj.acceptRanges || "bytes");
        res.setHeader("Cache-Control", "private, max-age=60");
        if (obj.contentRange) res.setHeader("Content-Range", obj.contentRange);
        if (obj.contentLength !== null && obj.contentLength !== undefined) {
          res.setHeader("Content-Length", String(obj.contentLength));
        }

        if (obj.body instanceof Uint8Array || Buffer.isBuffer(obj.body)) {
          return res.send(Buffer.from(obj.body));
        }
        if (typeof obj.body?.transformToByteArray === "function") {
          const arr = await obj.body.transformToByteArray();
          return res.send(Buffer.from(arr));
        }
        if (typeof obj.body?.pipe === "function") {
          return obj.body.pipe(res);
        }
        return res.status(502).json({ code: "UNREADABLE_STREAM", message: "Unable to stream B2 response body." });
      }

      const legacyPath = String(rawPath ?? "").trim();
      if (!legacyPath) {
        return res.status(404).json({ code: "MISSING_STORAGE_PATH", message: "Media has no stored file path." });
      }
      const bucket = isVideo ? "english-edge-videos" : "english-edge-audio";
      const supaObj = await supabase.downloadFromSupabaseStorage(bucket, legacyPath, rangeHeader);
      res.status(supaObj.statusCode);
      res.setHeader("Content-Type", supaObj.contentType);
      res.setHeader("Accept-Ranges", "bytes");
      res.setHeader("Cache-Control", "private, max-age=60");
      if (supaObj.contentRange) res.setHeader("Content-Range", supaObj.contentRange);
      res.setHeader("Content-Length", String(supaObj.bytes.byteLength));
      return res.send(Buffer.from(supaObj.bytes));
    } catch (err) {
      return res.status(err?.status ?? 500).json({
        code: err?.code ?? "STREAM_FAILED",
        message: err?.message ?? "Failed to stream media file.",
      });
    }
  });

  // ---------------------------------------------------------------------------
  // 4. Authenticated Media Metadata Save / List / Lookup
  // ---------------------------------------------------------------------------
  app.get("/api/media/podcasts", async (req, res) => {
    try {
      const auth = await supabase.authenticateRequest(req);
      if (auth.ok && auth.actorType === "STAFF") {
        const rows = await supabase.listAudioPodcasts(false);
        return res.json({ podcasts: rows, scope: "staff_all" });
      }
      if (auth.ok && auth.actorType === "STUDENT") {
        const rows = await supabase.listAudioPodcasts(true);
        const eligible = rows.filter(
          (r) =>
            String(r.status).toUpperCase() === "PUBLISHED" &&
            matchesStudentClassAndSection(r.target_class, r.target_section, auth.student.class_name, auth.student.section),
        );
        return res.json({ podcasts: eligible, scope: "student_published" });
      }
      const rows = await supabase.listAudioPodcasts(true);
      return res.json({
        podcasts: rows.filter((r) => String(r.status).toUpperCase() === "PUBLISHED"),
        scope: "public_published_only",
      });
    } catch (err) {
      return res.status(500).json({ code: "METADATA_FETCH_FAILED", message: err?.message ?? "Failed to fetch podcasts." });
    }
  });

  app.post("/api/media/podcasts", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const body = req.body ?? {};
      const title = String(body.title ?? "").trim();
      const audioPath = String(body.audio_path ?? body.b2_object_key ?? "").trim();
      const status = String(body.status ?? "DRAFT").trim().toUpperCase();
      if (!title || !audioPath) {
        return res.status(400).json({ code: "INVALID_METADATA", message: "title and audio_path are required." });
      }
      if (!["DRAFT", "PUBLISHED", "ARCHIVED"].includes(status)) {
        return res.status(400).json({ code: "INVALID_STATUS", message: "Status must be DRAFT, PUBLISHED, or ARCHIVED." });
      }

      const b2Key = String(body.b2_object_key ?? (isSafeB2ObjectKey(audioPath) ? audioPath : "")).trim();
      let verifiedB2Meta = null;
      if (b2Key) {
        if (!b2.isConfigured) {
          return res.status(503).json({
            code: "B2_NOT_CONFIGURED",
            message: "Backblaze B2 credentials are not configured on the backend server. Audio metadata was NOT saved.",
          });
        }
        verifiedB2Meta = await b2.getObjectMetadata(b2Key);
        if (!verifiedB2Meta?.exists) {
          recordUploadError({
            fileName: b2Key,
            prefix: "podcasts",
            error: "Podcast metadata rejected: file object does not exist in Backblaze B2.",
            occurredAt: new Date().toISOString(),
          });
          return res.status(422).json({
            code: "OBJECT_NOT_FOUND_IN_B2",
            message: `Object '${b2Key}' was not found in Backblaze B2 bucket '${config.b2.bucketName}'. Metadata was NOT saved.`,
          });
        }
      }

      const resolvedSize = Math.max(0, Number(body.file_size_bytes ?? 0) || Number(verifiedB2Meta?.contentLength ?? 0) || 0);
      const saved = await supabase.upsertAudioPodcast({
        id: String(body.id ?? "").trim() || crypto.randomUUID(),
        title,
        description: String(body.description ?? "").trim(),
        audio_path: audioPath,
        duration: String(body.duration ?? "").trim(),
        target_class: String(body.target_class ?? "All Classes").trim() || "All Classes",
        target_section: String(body.target_section ?? "All Sections").trim() || "All Sections",
        category: String(body.category ?? "General").trim() || "General",
        status,
        file_size_bytes: resolvedSize,
        content_hash: String(body.content_hash ?? "").trim(),
        storage_provider: b2Key ? "backblaze_b2" : String(body.storage_provider ?? "supabase"),
        b2_object_key: b2Key,
        original_file_name: String(body.original_file_name ?? "").trim(),
        mime_type: String(body.mime_type ?? verifiedB2Meta?.contentType ?? "").trim(),
        created_by: auth.staff.email || auth.staff.staff_code,
        updated_at: new Date().toISOString(),
      });
      return res.status(201).json({ podcast: saved, b2Verified: Boolean(verifiedB2Meta) });
    } catch (err) {
      return res.status(500).json({ code: "SAVE_FAILED", message: err?.message ?? "Failed to save podcast metadata." });
    }
  });

  app.patch("/api/media/podcasts/:id", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const id = String(req.params.id ?? "").trim();
      const existing = await supabase.findAudioPodcast({ id });
      if (!existing) {
        return res.status(404).json({ code: "NOT_FOUND", message: "Audio podcast not found." });
      }
      const body = req.body ?? {};
      const nextStatus = body.status ? String(body.status).trim().toUpperCase() : String(existing.status).toUpperCase();
      if (!["DRAFT", "PUBLISHED", "ARCHIVED"].includes(nextStatus)) {
        return res.status(400).json({ code: "INVALID_STATUS", message: "Status must be DRAFT, PUBLISHED, or ARCHIVED." });
      }
      const saved = await supabase.upsertAudioPodcast({
        ...existing,
        title: body.title !== undefined ? String(body.title).trim() : existing.title,
        description: body.description !== undefined ? String(body.description).trim() : existing.description,
        duration: body.duration !== undefined ? String(body.duration).trim() : existing.duration,
        target_class: body.target_class !== undefined ? String(body.target_class).trim() : existing.target_class,
        target_section: body.target_section !== undefined ? String(body.target_section).trim() : existing.target_section,
        category: body.category !== undefined ? String(body.category).trim() : existing.category,
        status: nextStatus,
        updated_at: new Date().toISOString(),
      });
      return res.json({ podcast: saved });
    } catch (err) {
      return res.status(500).json({ code: "UPDATE_FAILED", message: err?.message ?? "Failed to update podcast metadata." });
    }
  });

  app.post("/api/media/videos", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const body = req.body ?? {};
      const title = String(body.title ?? "").trim();
      const sourceType = String(body.source_type ?? "upload").trim().toLowerCase();
      const status = String(body.status ?? "DRAFT").trim().toUpperCase();
      if (!title) {
        return res.status(400).json({ code: "INVALID_METADATA", message: "title is required." });
      }
      if (!["DRAFT", "PENDING_REVIEW", "PUBLISHED", "ARCHIVED"].includes(status)) {
        return res.status(400).json({ code: "INVALID_STATUS", message: "Invalid video status." });
      }
      if (sourceType === "youtube") {
        return res.status(400).json({
          code: "YOUTUBE_UNCHANGED",
          message: "YouTube videos continue to use the existing Supabase YouTube flow and are not stored in Backblaze B2.",
        });
      }
      const storagePath = String(body.storage_path ?? body.b2_object_key ?? "").trim();
      if (!storagePath) {
        return res.status(400).json({ code: "MISSING_STORAGE_PATH", message: "storage_path or b2_object_key is required." });
      }
      const b2Key = String(body.b2_object_key ?? (isSafeB2ObjectKey(storagePath) ? storagePath : "")).trim();
      let verifiedB2Meta = null;
      if (b2Key) {
        if (!b2.isConfigured) {
          return res.status(503).json({
            code: "B2_NOT_CONFIGURED",
            message: "Backblaze B2 credentials are not configured on the backend server. Video metadata was NOT saved.",
          });
        }
        verifiedB2Meta = await b2.getObjectMetadata(b2Key);
        if (!verifiedB2Meta?.exists) {
          recordUploadError({
            fileName: b2Key,
            prefix: "videos",
            error: "Video metadata rejected: file object does not exist in Backblaze B2.",
            occurredAt: new Date().toISOString(),
          });
          return res.status(422).json({
            code: "OBJECT_NOT_FOUND_IN_B2",
            message: `Object '${b2Key}' was not found in Backblaze B2 bucket '${config.b2.bucketName}'. Video metadata was NOT saved.`,
          });
        }
      }

      const targetClasses = Array.isArray(body.target_classes) ? body.target_classes : [];
      const saved = await supabase.upsertVideo({
        id: String(body.id ?? "").trim() || crypto.randomUUID(),
        title,
        description: String(body.description ?? "").trim(),
        target_class: String(body.target_class ?? "All Classes").trim() || "All Classes",
        target_classes: targetClasses,
        target_section: String(body.target_section ?? "All Sections").trim() || "All Sections",
        category: String(body.category ?? "General").trim() || "General",
        duration: String(body.duration ?? "").trim(),
        video_url: String(body.video_url ?? `storage://${storagePath}`).trim(),
        thumbnail_url: String(body.thumbnail_url ?? "").trim(),
        status,
        storage_path: storagePath,
        cloudinary_public_id: String(body.cloudinary_public_id ?? "").trim(),
        lesson_notes: String(body.lesson_notes ?? "").trim(),
        source_type: "upload",
        youtube_video_id: "",
        require_like: false,
        require_subscribe: false,
        is_featured: Boolean(body.is_featured ?? false),
        language: String(body.language ?? "English").trim() || "English",
        storage_provider: b2Key ? "backblaze_b2" : String(body.storage_provider ?? "supabase"),
        b2_object_key: b2Key,
        original_file_name: String(body.original_file_name ?? "").trim(),
        mime_type: String(body.mime_type ?? verifiedB2Meta?.contentType ?? "").trim(),
        created_by: auth.staff.email || auth.staff.staff_code,
        updated_at: new Date().toISOString(),
      });
      return res.status(201).json({ video: saved, b2Verified: Boolean(verifiedB2Meta) });
    } catch (err) {
      return res.status(500).json({ code: "SAVE_VIDEO_FAILED", message: err?.message ?? "Failed to save video metadata." });
    }
  });

  app.get("/api/media/metadata/:type/:id", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const type = String(req.params.type ?? "").toLowerCase();
      const id = String(req.params.id ?? "").trim();
      const record = type === "video"
        ? await supabase.findVideo({ id })
        : await supabase.findAudioPodcast({ id });
      if (!record) return res.status(404).json({ code: "NOT_FOUND", message: "Media record not found." });

      if (auth.actorType === "STUDENT") {
        if (String(record.status).toUpperCase() !== "PUBLISHED") {
          return res.status(403).json({ code: "FORBIDDEN", message: "Unpublished media is restricted." });
        }
        const ok = matchesStudentClassAndSection(
          record.target_class,
          record.target_section,
          auth.student.class_name,
          auth.student.section,
          record.target_classes,
        );
        if (!ok) return res.status(403).json({ code: "CLASS_SECTION_FORBIDDEN", message: "Restricted to another class or section." });
      }

      const b2Key = String(record.b2_object_key ?? "").trim() ||
        (isSafeB2ObjectKey(record.audio_path || record.storage_path) ? String(record.audio_path || record.storage_path).trim() : "");
      const objectMeta = b2Key && b2.isConfigured ? await b2.getObjectMetadata(b2Key) : null;
      return res.json({ metadata: record, b2Object: objectMeta });
    } catch (err) {
      return res.status(500).json({ code: "METADATA_ERROR", message: err?.message ?? "Failed to read media metadata." });
    }
  });

  // ---------------------------------------------------------------------------
  // 5. Safe Two-Phase Media Deletion & Orphan Rollback (Staff/Admin ONLY)
  // ---------------------------------------------------------------------------
  app.post("/api/media/rollback", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const key = String(req.body?.object_key ?? req.body?.audio_path ?? "").trim();
      if (!isSafeB2ObjectKey(key)) {
        return res.status(400).json({ code: "INVALID_KEY", message: "Valid B2 object key is required for rollback." });
      }
      const refPodcast = await supabase.findAudioPodcast({ b2ObjectKey: key });
      const refVideo = await supabase.findVideo({ b2ObjectKey: key });
      if (refPodcast || refVideo) {
        return res.status(409).json({
          code: "OBJECT_IN_USE",
          message: "Cannot roll back object because it is referenced by a saved database record.",
        });
      }
      await b2.deleteObject(key);
      return res.json({ rolled_back: true, object_key: key });
    } catch (err) {
      return res.status(500).json({ code: "ROLLBACK_FAILED", message: err?.message ?? "Rollback failed." });
    }
  });

  app.delete("/api/media/:type/:id", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });

    try {
      const type = String(req.params.type ?? "").toLowerCase();
      const id = String(req.params.id ?? "").trim();

      if (type === "video") {
        const video = await supabase.findVideo({ id });
        if (!video) return res.status(404).json({ code: "NOT_FOUND", message: "Video record not found." });

        // Phase 1: Confirm DB deletion FIRST
        await supabase.deleteVideoRow(id);

        // Phase 2: Delete B2 object ONLY AFTER confirmed DB delete (never touch YouTube or legacy Supabase originals automatically)
        let storageDeleted = false;
        let storageWarning;
        const b2Key = String(video.b2_object_key ?? "").trim() ||
          (isSafeB2ObjectKey(video.storage_path) ? String(video.storage_path).trim() : "");
        if (b2Key && String(video.source_type).toLowerCase() !== "youtube") {
          try {
            await b2.deleteObject(b2Key);
            storageDeleted = true;
          } catch (delErr) {
            storageWarning = delErr?.message ?? "B2 cleanup warning";
          }
        }
        return res.json({ deleted_id: id, db_deleted: true, storage_deleted: storageDeleted, ...(storageWarning ? { storage_warning: storageWarning } : {}) });
      }

      const podcast = await supabase.findAudioPodcast({ id });
      if (!podcast) return res.status(404).json({ code: "NOT_FOUND", message: "Audio podcast not found." });

      // Phase 1: Confirm DB deletion FIRST
      await supabase.deleteAudioPodcastRow(id);

      // Phase 2: Delete B2 object ONLY AFTER confirmed DB delete
      let storageDeleted = false;
      let storageWarning;
      const b2Key = String(podcast.b2_object_key ?? "").trim() ||
        (isSafeB2ObjectKey(podcast.audio_path) ? String(podcast.audio_path).trim() : "");
      if (b2Key) {
        try {
          await b2.deleteObject(b2Key);
          storageDeleted = true;
        } catch (delErr) {
          storageWarning = delErr?.message ?? "B2 cleanup warning";
        }
      }
      return res.json({ deleted_id: id, db_deleted: true, storage_deleted: storageDeleted, ...(storageWarning ? { storage_warning: storageWarning } : {}) });
    } catch (err) {
      return res.status(500).json({
        code: "DELETE_FAILED",
        message: err?.message ?? "Safe deletion failed; storage object preserved.",
        storage_preserved: true,
      });
    }
  });

  // ---------------------------------------------------------------------------
  // 6. Admin Storage Management & Safe Migration Endpoints (NEVER exposes secrets!)
  // ---------------------------------------------------------------------------
  app.get("/api/admin/storage/status", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });

    try {
      const [conn, stats, podcasts, videos] = await Promise.all([
        b2.testConnection(),
        b2.getBucketStats(),
        supabase.listAudioPodcasts(false).catch(() => []),
        supabase.listVideos(false).catch(() => []),
      ]);

      const uploadedVideos = videos.filter((v) => String(v.source_type ?? "upload").toLowerCase() !== "youtube");
      const youtubeVideosCount = videos.length - uploadedVideos.length;
      const migratedPodcasts = podcasts.filter(
        (p) => String(p.storage_provider ?? "") === "backblaze_b2" || isSafeB2ObjectKey(p.b2_object_key || p.audio_path),
      ).length;
      const migratedVideos = uploadedVideos.filter(
        (v) => String(v.storage_provider ?? "") === "backblaze_b2" || isSafeB2ObjectKey(v.b2_object_key || v.storage_path),
      ).length;
      const legacySupabasePodcasts = podcasts.length - migratedPodcasts;
      const legacySupabaseVideos = uploadedVideos.length - migratedVideos;

      return res.json({
        provider: "Backblaze B2",
        connected: conn.connected,
        connectionMessage: conn.message,
        errorCategory: conn.errorCategory ?? null,
        capabilities: conn.capabilities ?? null,
        bucketName: config.b2.bucketName,
        bucketId: config.b2.bucketId,
        region: config.b2.region,
        endpoint: config.b2.endpoint,
        storageUsageBytes: stats.available ? stats.totalBytes : null,
        totalUploadedFiles: stats.available ? stats.totalFiles : null,
        audioFileCount: stats.available ? stats.audioCount : null,
        podcastFileCount: stats.available ? stats.podcastCount : null,
        videoFileCount: stats.available ? stats.videoCount : null,
        thumbnailFileCount: stats.available ? stats.thumbnailCount : null,
        documentFileCount: stats.available ? stats.documentCount : null,
        youtubeVideosPreservedCount: youtubeVideosCount,
        uploadSuccessCount,
        uploadFailureCount,
        recentUploads,
        uploadErrors,
        migrationStatus: {
          migratedPodcasts,
          legacySupabasePodcasts,
          migratedVideos,
          legacySupabaseVideos,
          originalSupabaseMediaPreserved: true,
        },
      });
    } catch (err) {
      return res.status(500).json({ code: "STATUS_ERROR", message: err?.message ?? "Failed to read storage status." });
    }
  });

  app.post("/api/admin/storage/test-connection", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const verifyWriteReadDelete = Boolean(req.body?.verify_write_read_delete ?? false);
    const result = await b2.testConnection({ verifyWriteReadDelete });
    return res.status(result.connected ? 200 : 503).json(result);
  });

  app.post("/api/admin/storage/migrate", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const mediaType = String(req.body?.media_type ?? "all").trim().toLowerCase();
      const dryRun = Boolean(req.body?.dry_run ?? false);
      const limit = Math.max(1, Math.min(Number(req.body?.limit ?? 50) || 50, 200));
      const report = await migrationService.migrate({ mediaType, dryRun, limit });
      return res.json(report);
    } catch (err) {
      return res.status(err?.status ?? 500).json({
        code: err?.code ?? "MIGRATION_ERROR",
        message: err?.message ?? "Safe migration failed.",
      });
    }
  });

  app.post("/api/admin/config/media-backend-url", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const mediaBackendUrl = String(req.body?.media_backend_url ?? "").trim();
      const saved = await supabase.upsertAppContentItem({
        key: "media_backend_url",
        section: "Configuration",
        label: "Backblaze B2 Media Backend URL",
        value: mediaBackendUrl,
        updated_by: auth.staff.email || auth.staff.staff_code,
        updated_at: new Date().toISOString(),
      });
      return res.json({ setting: saved });
    } catch (err) {
      return res.status(500).json({ code: "CONFIG_SAVE_FAILED", message: err?.message ?? "Failed to update backend URL setting." });
    }
  });

  // ---------------------------------------------------------------------------
  // 7. Notifications System (Supabase Source-of-Truth + Optional FCM Push)
  // ---------------------------------------------------------------------------
  app.get("/api/notifications", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const includeScheduled = auth.actorType === "STAFF" && String(req.query?.include_scheduled ?? "true") !== "false";
      const allRows = await supabase.listNotifications({ limit: Number(req.query?.limit ?? 100) || 100 });
      const nowMs = nowEpochSec() * 1000;

      const userIdentifier =
        auth.actorType === "STUDENT"
          ? String(auth.student.admission_number).toUpperCase()
          : String(auth.staff.email || auth.staff.staff_code);

      const filtered = allRows.filter((row) => {
        const scheduledMs = row.scheduled_at ? Date.parse(row.scheduled_at) : NaN;
        const isDue = !row.scheduled_at || Number.isNaN(scheduledMs) || scheduledMs <= nowMs;
        if (auth.actorType === "STAFF") {
          return includeScheduled ? true : isDue;
        }
        return isDue && matchesNotificationForStudent(row, auth.student);
      });

      const deliveries = await supabase.listNotificationDeliveries(
        auth.actorType === "STUDENT" ? { studentAdmission: userIdentifier, limit: 250 } : { limit: 250 },
      );
      const deliveryByNotif = new Map();
      for (const d of deliveries) {
        if (String(d.recipient_identifier ?? "").toUpperCase() === userIdentifier.toUpperCase()) {
          deliveryByNotif.set(d.notification_id, d);
        }
      }

      const items = filtered.map((row) => {
        const delivery = deliveryByNotif.get(row.id);
        const status = delivery?.status ?? "DELIVERED";
        return {
          ...row,
          delivery_status: status,
          is_read: status === "READ" || Boolean(delivery?.read_at),
          read_at: delivery?.read_at ?? null,
        };
      });

      const unreadCount = items.filter((n) => !n.is_read).length;
      return res.json({ notifications: items, unread_count: unreadCount });
    } catch (err) {
      return res.status(500).json({ code: "NOTIFICATIONS_FETCH_FAILED", message: err?.message ?? "Failed to fetch notifications." });
    }
  });

  app.post("/api/notifications", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const body = req.body ?? {};
      const title = String(body.title ?? "").trim();
      const messageBody = String(body.body ?? body.message ?? "").trim();
      if (!title || !messageBody) {
        return res.status(400).json({ code: "INVALID_NOTIFICATION", message: "title and body are required." });
      }

      const category = normalizeNotificationCategory(body.category);
      const targetScope = normalizeNotificationScope(body.target_scope);
      const targetClass = String(body.target_class ?? "All Classes").trim() || "All Classes";
      const targetSection = String(body.target_section ?? "All Sections").trim() || "All Sections";
      const targetStudentAdmission = String(body.target_student_admission ?? "").trim().toUpperCase();
      const targetRoute = String(body.target_route ?? "").trim() || defaultRouteForCategory(category);
      const targetItemId = String(body.target_item_id ?? "").trim();
      const scheduledAt = body.scheduled_at ? String(body.scheduled_at).trim() : null;
      const dedupKey = String(body.dedup_key ?? "").trim();

      if (targetScope === "STUDENT" && !targetStudentAdmission) {
        return res.status(400).json({
          code: "MISSING_TARGET_STUDENT",
          message: "target_student_admission is required when target_scope is STUDENT.",
        });
      }

      if (dedupKey) {
        const existing = await supabase.findNotificationByDedupKey(dedupKey);
        if (existing) {
          return res.status(200).json({
            notification: existing,
            deduplicated: true,
            delivery_summary: { pending: 0, scheduled: 0, delivered: 0, read: 0, failed: 0 },
          });
        }
      }

      const nowIso = new Date().toISOString();
      const scheduledMs = scheduledAt ? Date.parse(scheduledAt) : NaN;
      const isFutureScheduled = Boolean(scheduledAt && !Number.isNaN(scheduledMs) && scheduledMs > nowEpochSec() * 1000);

      const saved = await supabase.createNotification({
        id: String(body.id ?? "").trim() || crypto.randomUUID(),
        title,
        body: messageBody,
        category,
        target_scope: targetScope,
        target_class: targetClass,
        target_section: targetSection,
        target_student_admission: targetStudentAdmission,
        target_route: targetRoute,
        target_item_id: targetItemId,
        scheduled_at: scheduledAt,
        dedup_key: dedupKey || null,
        created_by: auth.staff.email || auth.staff.staff_code,
        created_at: nowIso,
      });

      const allStudents = await supabase.listStudents();
      const matchingStudents = allStudents.filter((s) => matchesNotificationForStudent(saved, s));

      const recipientTargets =
        matchingStudents.length > 0
          ? matchingStudents.map((s) => String(s.admission_number).toUpperCase())
          : targetScope === "STUDENT"
            ? [targetStudentAdmission]
            : ["ALL_ELIGIBLE_STUDENTS"];

      const summary = { pending: 0, scheduled: 0, delivered: 0, read: 0, failed: 0 };
      const activePushTokens = [];

      for (const admission of recipientTargets) {
        const prefs = admission === "ALL_ELIGIBLE_STUDENTS"
          ? null
          : await supabase.getNotificationPreferences(admission).catch(() => null);
        const allowedByUser = isCategoryEnabledInPrefs(prefs, category);

        const initialStatus = isFutureScheduled
          ? "SCHEDULED"
          : allowedByUser
            ? "DELIVERED"
            : "PENDING";

        await supabase.upsertNotificationDelivery({
          notification_id: saved.id,
          recipient_identifier: admission,
          student_admission: admission === "ALL_ELIGIBLE_STUDENTS" ? null : admission,
          channel: "IN_APP",
          status: initialStatus,
          error_message: allowedByUser ? "" : `Category ${category} muted in student preferences.`,
          delivered_at: initialStatus === "DELIVERED" ? nowIso : null,
          updated_at: nowIso,
        });

        if (initialStatus === "SCHEDULED") summary.scheduled++;
        else if (initialStatus === "DELIVERED") summary.delivered++;
        else summary.pending++;

        if (!isFutureScheduled && allowedByUser && admission !== "ALL_ELIGIBLE_STUDENTS") {
          activePushTokens.push(admission);
        }
      }

      let pushDispatch = { attempted: false, sentCount: 0, failedCount: 0, reason: "NOT_DUE_OR_SKIPPED" };
      if (!isFutureScheduled && activePushTokens.length > 0) {
        const tokenRows = await supabase.listDevicePushTokens({ recipientIdentifiers: activePushTokens });
        const fcmTokens = tokenRows
          .filter((r) => String(r.transport ?? "").toLowerCase() === "fcm" && r.push_token)
          .map((r) => r.push_token);
        const fetchFn = overrides.fetchImpl ?? globalThis.fetch;
        pushDispatch = await sendOptionalFcmPush(config.fcm, fetchFn, fcmTokens, saved);
        if (pushDispatch.failedCount > 0) {
          summary.failed += pushDispatch.failedCount;
        }
      }

      return res.status(201).json({
        notification: saved,
        deduplicated: false,
        recipient_count: recipientTargets.length,
        delivery_summary: summary,
        push_dispatch: pushDispatch,
      });
    } catch (err) {
      return res.status(500).json({ code: "NOTIFICATION_CREATE_FAILED", message: err?.message ?? "Failed to create notification." });
    }
  });

  app.post("/api/notifications/:id/read", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const notificationId = String(req.params.id ?? "").trim();
      const recipientIdentifier =
        auth.actorType === "STUDENT"
          ? String(auth.student.admission_number).toUpperCase()
          : String(auth.staff.email || auth.staff.staff_code);
      const nowIso = new Date().toISOString();
      const delivery = await supabase.upsertNotificationDelivery({
        notification_id: notificationId,
        recipient_identifier: recipientIdentifier,
        student_admission: auth.actorType === "STUDENT" ? recipientIdentifier : null,
        channel: "IN_APP",
        status: "READ",
        delivered_at: nowIso,
        read_at: nowIso,
        updated_at: nowIso,
      });
      return res.json({ delivery });
    } catch (err) {
      return res.status(500).json({ code: "MARK_READ_FAILED", message: err?.message ?? "Failed to mark notification as read." });
    }
  });

  app.get("/api/notifications/preferences", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const userIdentifier =
        auth.actorType === "STUDENT"
          ? String(auth.student.admission_number).toUpperCase()
          : String(auth.staff.email || auth.staff.staff_code);
      const existing = await supabase.getNotificationPreferences(userIdentifier);
      return res.json({
        preferences: existing ?? {
          user_identifier: userIdentifier,
          daily_reminder_enabled: true,
          daily_reminder_hour: 18,
          daily_reminder_minute: 30,
          new_lesson_enabled: true,
          new_media_enabled: true,
          assignment_enabled: true,
          announcement_enabled: true,
          achievement_enabled: true,
        },
      });
    } catch (err) {
      return res.status(500).json({ code: "PREFS_FETCH_FAILED", message: err?.message ?? "Failed to load notification preferences." });
    }
  });

  app.put("/api/notifications/preferences", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const userIdentifier =
        auth.actorType === "STUDENT"
          ? String(auth.student.admission_number).toUpperCase()
          : String(auth.staff.email || auth.staff.staff_code);
      const body = req.body ?? {};
      const hour = Math.max(0, Math.min(23, Number(body.daily_reminder_hour ?? 18) || 0));
      const minute = Math.max(0, Math.min(59, Number(body.daily_reminder_minute ?? 30) || 0));
      const saved = await supabase.upsertNotificationPreferences({
        user_identifier: userIdentifier,
        daily_reminder_enabled: body.daily_reminder_enabled !== false,
        daily_reminder_hour: hour,
        daily_reminder_minute: minute,
        new_lesson_enabled: body.new_lesson_enabled !== false,
        new_media_enabled: body.new_media_enabled !== false,
        assignment_enabled: body.assignment_enabled !== false,
        announcement_enabled: body.announcement_enabled !== false,
        achievement_enabled: body.achievement_enabled !== false,
        updated_at: new Date().toISOString(),
      });
      return res.json({ preferences: saved });
    } catch (err) {
      return res.status(500).json({ code: "PREFS_SAVE_FAILED", message: err?.message ?? "Failed to save notification preferences." });
    }
  });

  app.post("/api/notifications/device-token", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const userIdentifier =
        auth.actorType === "STUDENT"
          ? String(auth.student.admission_number).toUpperCase()
          : String(auth.staff.email || auth.staff.staff_code);
      const pushToken = String(req.body?.push_token ?? "").trim();
      if (!pushToken) {
        return res.status(400).json({ code: "MISSING_TOKEN", message: "push_token is required." });
      }
      const saved = await supabase.upsertDevicePushToken({
        user_identifier: userIdentifier,
        platform: String(req.body?.platform ?? "android").trim(),
        transport: String(req.body?.transport ?? "workmanager_local").trim(),
        push_token: pushToken,
        updated_at: new Date().toISOString(),
      });
      return res.status(201).json({ registration: saved });
    } catch (err) {
      return res.status(500).json({ code: "TOKEN_REGISTER_FAILED", message: err?.message ?? "Failed to register device token." });
    }
  });

  app.get("/api/admin/notifications/deliveries", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    try {
      const notificationId = String(req.query?.notification_id ?? "").trim() || undefined;
      const deliveries = await supabase.listNotificationDeliveries({ notificationId, limit: 250 });
      const summary = { pending: 0, scheduled: 0, delivered: 0, read: 0, failed: 0 };
      for (const row of deliveries) {
        const st = String(row.status ?? "").toUpperCase();
        if (st === "PENDING") summary.pending++;
        else if (st === "SCHEDULED") summary.scheduled++;
        else if (st === "DELIVERED") summary.delivered++;
        else if (st === "READ") summary.read++;
        else if (st === "FAILED") summary.failed++;
      }
      return res.json({ summary, deliveries });
    } catch (err) {
      return res.status(500).json({ code: "DELIVERIES_FETCH_FAILED", message: err?.message ?? "Failed to fetch notification deliveries." });
    }
  });

  // ===========================================================================
  // PART 2 — ADMIN UPLOAD SECURITY CODE MANAGEMENT & SERVER VERIFICATION
  // ===========================================================================
  const uploadSecurityCodeService =
    overrides.uploadSecurityCodeService ??
    new UploadSecurityCodeService({
      getResendApiKey: () => aiVault.resolveActiveKey("RESEND")?.rawPrivateKey ?? "",
      fetchImpl: overrides.fetchImpl ?? globalThis.fetch,
    });

  app.get("/api/admin/security/upload-code/status", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    if (!ADMIN_ROLES.has(String(auth.staff?.role ?? "").toUpperCase())) {
      return res.status(403).json({
        code: "FORBIDDEN_ROLE",
        message: "Only an authorized Administrator or Principal can access Admin Security Settings.",
      });
    }
    return res.json({ securityStatus: uploadSecurityCodeService.getPublicStatus() });
  });

  app.post("/api/admin/security/upload-code", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireStaff: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const result = uploadSecurityCodeService.setOrChangeCode({
      actorRole: auth.staff?.role,
      actorEmail: auth.staff?.email || auth.staff?.staff_code,
      currentCode: req.body?.current_code ?? "",
      newCode: req.body?.new_code ?? "",
      confirmNewCode: req.body?.confirm_new_code ?? req.body?.new_code ?? "",
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({ securityStatus: result.securityStatus });
  });

  app.post("/api/security/upload-code/verify", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const actorRole = auth.actorType === "STUDENT" ? "STUDENT" : String(auth.staff?.role ?? "");
    const hasUploadPermission = auth.actorType === "STAFF" && auth.staff?.is_active !== false;
    const result = uploadSecurityCodeService.verifyForUpload({
      actorRole,
      hasUploadPermission,
      securityCode: req.body?.security_code ?? "",
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({ verified: true });
  });

  // Part 3 — Admin Security Code Recovery Using Email OTP
  app.post("/api/admin/security/upload-code/recovery/request", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const actorRole = auth.actorType === "STUDENT" ? "STUDENT" : String(auth.staff?.role ?? "");
    const actorEmail =
      auth.actorType === "STUDENT"
        ? String(auth.student?.admission_number ?? "Student")
        : String(auth.staff?.email || auth.staff?.staff_code || "Staff");
    const result = await uploadSecurityCodeService.requestRecoveryOtp({
      actorRole,
      actorEmail,
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({
      maskedRecoveryEmail: result.maskedRecoveryEmail,
      expiresInSeconds: result.expiresInSeconds,
      resendCooldownSeconds: result.resendCooldownSeconds,
      message: result.message,
    });
  });

  app.post("/api/admin/security/upload-code/recovery/verify-otp", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const actorRole = auth.actorType === "STUDENT" ? "STUDENT" : String(auth.staff?.role ?? "");
    const actorEmail =
      auth.actorType === "STUDENT"
        ? String(auth.student?.admission_number ?? "Student")
        : String(auth.staff?.email || auth.staff?.staff_code || "Staff");
    const result = uploadSecurityCodeService.verifyRecoveryOtp({
      actorRole,
      actorEmail,
      otpInput: req.body?.otp ?? "",
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({
      recoveryGrantToken: result.recoveryGrantToken,
      expiresInSeconds: result.expiresInSeconds,
      message: result.message,
    });
  });

  app.post("/api/admin/security/upload-code/recovery/reset", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const actorRole = auth.actorType === "STUDENT" ? "STUDENT" : String(auth.staff?.role ?? "");
    const actorEmail =
      auth.actorType === "STUDENT"
        ? String(auth.student?.admission_number ?? "Student")
        : String(auth.staff?.email || auth.staff?.staff_code || "Staff");
    const result = uploadSecurityCodeService.resetCodeWithRecoveryGrant({
      actorRole,
      actorEmail,
      recoveryGrantToken: req.body?.recovery_grant_token ?? "",
      newCode: req.body?.new_code ?? "",
      confirmNewCode: req.body?.confirm_new_code ?? "",
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({ securityStatus: result.securityStatus });
  });

  // ===========================================================================
  // CENTRALIZED ADMIN-ONLY AI & RESEND API KEY VAULT + SECURE BACKEND PROXY
  // (Never exposes complete API keys in any client/admin response)
  // ===========================================================================
  app.get("/api/admin/ai-vault", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    return res.json({ vaultState: aiVault.getPublicMaskedState() });
  });

  app.put("/api/admin/ai-vault/slots/:slotId", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const result = aiVault.setOrReplaceKey({
      actorRole: auth.staff?.role,
      actorEmail: auth.staff?.email || auth.staff?.staff_code,
      slotId: req.params.slotId,
      rawApiKey: req.body?.api_key ?? "",
      enabled: req.body?.enabled !== false,
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({ slot: result.slot, vaultState: result.vaultState });
  });

  app.patch("/api/admin/ai-vault/slots/:slotId/enabled", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const result = aiVault.setSlotEnabled({
      actorRole: auth.staff?.role,
      actorEmail: auth.staff?.email || auth.staff?.staff_code,
      slotId: req.params.slotId,
      enabled: Boolean(req.body?.enabled),
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({ slot: result.slot, vaultState: result.vaultState });
  });

  app.delete("/api/admin/ai-vault/slots/:slotId", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const result = aiVault.deleteKey({
      actorRole: auth.staff?.role,
      actorEmail: auth.staff?.email || auth.staff?.staff_code,
      slotId: req.params.slotId,
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({ slot: result.slot, vaultState: result.vaultState });
  });

  app.post("/api/admin/ai-vault/providers/:provider/skip", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const result = aiVault.skipProviderTemporarily({
      actorRole: auth.staff?.role,
      provider: req.params.provider,
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({ provider: result.provider, vaultState: result.vaultState });
  });

  app.put("/api/admin/ai-vault/models", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const result = aiVault.updateDefaultModels({
      actorRole: auth.staff?.role,
      models: {
        OPENROUTER: req.body?.openrouter_model,
        GEMINI: req.body?.gemini_model,
        ELEVENLABS: req.body?.elevenlabs_model,
        OPENAI: req.body?.openai_model,
      },
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({ vaultState: result.vaultState });
  });

  app.post("/api/admin/ai-vault/slots/:slotId/test", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const out = await aiVault.testSlotConnection({
      actorRole: auth.staff?.role,
      slotId: req.params.slotId,
    });
    if (!out.ok) {
      return res.status(out.status).json({ code: out.code, message: out.message });
    }
    return res.json({ result: out.result, vaultState: out.vaultState });
  });

  app.post("/api/admin/ai-vault/resend/test-otp", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const actorEmail = String(auth.staff?.email || auth.staff?.staff_code || "Admin");
    const otpOutcome = await uploadSecurityCodeService.requestRecoveryOtp({
      actorRole: auth.staff?.role,
      actorEmail,
    });
    if (!otpOutcome.ok) {
      aiVault.featureTestResults.set("RESEND", "FAIL");
      return res.status(otpOutcome.status).json({
        code: otpOutcome.code,
        message: otpOutcome.message,
        vaultState: aiVault.getPublicMaskedState(),
      });
    }
    aiVault.featureTestResults.set("RESEND", "PASS");
    const resendSlot = aiVault.slots.get("resend_slot_1");
    if (resendSlot && resendSlot.rawPrivateKey) {
      resendSlot.status = "ACTIVE";
      resendSlot.lastTestedAt = new Date().toISOString().replace("T", " ").slice(0, 19);
      resendSlot.lastErrorMessage = "";
      aiVault._saveVaultToDisk();
    }
    return res.json({
      delivered: true,
      maskedRecoveryEmail: otpOutcome.maskedRecoveryEmail,
      message: otpOutcome.message,
      vaultState: aiVault.getPublicMaskedState(),
    });
  });

  app.post("/api/admin/ai-vault/test-fallback", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const chatRes = await aiVault.queryBestAiProvider({
      messages: [{ role: "user", content: "Reply with the word READY." }],
      maxTokens: 20,
      temperature: 0.1,
    });
    if (!chatRes.ok) {
      return res.status(chatRes.status).json({ code: chatRes.code, message: chatRes.message, vaultState: aiVault.getPublicMaskedState() });
    }
    return res.json({
      success: true,
      providerUsed: chatRes.provider,
      preview: chatRes.text.slice(0, 120),
      vaultState: aiVault.getPublicMaskedState(),
    });
  });

  app.post("/api/ai/chat", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const messages = Array.isArray(req.body?.messages) ? req.body.messages : [];
    if (messages.length === 0) {
      return res.status(400).json({ code: "MISSING_MESSAGES", message: "messages array is required." });
    }
    const result = await aiVault.queryBestAiProvider({
      messages,
      jsonObjectMode: Boolean(req.body?.json_object_mode ?? false),
      maxTokens: Number(req.body?.max_tokens ?? 900) || 900,
      temperature: Number(req.body?.temperature ?? 0.4),
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.json({ text: result.text, provider: result.provider });
  });

  app.post("/api/ai/tts", async (req, res) => {
    const auth = await supabase.authenticateRequest(req);
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const result = await aiVault.synthesizeSpeech({
      text: req.body?.text ?? "",
      voiceId: req.body?.voice_id ?? "21m00Tcm4TlvDq8ikWAM",
      speed: Number(req.body?.speed ?? 1.0),
      modelId: req.body?.model_id,
    });
    if (!result.ok) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    res.setHeader("Content-Type", "audio/mpeg");
    return res.send(Buffer.from(result.audioBytes));
  });

  // ===========================================================================
  // AUTHORIZED STAFF PROVISIONING, DISTINCT PRINCIPAL/ADMIN/STAFF RBAC & AUDIT
  // (Public staff self-registration is permanently disabled)
  // ===========================================================================
  app.post("/api/auth/register-staff", (_req, res) => {
    return res.status(403).json({
      code: "PUBLIC_STAFF_REGISTRATION_DISABLED",
      message: "Public staff registration is disabled. Staff accounts are provisioned exclusively by authorized administrators.",
    });
  });

  app.get("/api/admin/staff/inspect", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const report = await staffProvisioning.inspectInventory(AUTHORIZED_STAFF_MANIFEST);
    if (!report.ok) {
      return res.status(report.status ?? 500).json({ code: report.code, message: report.message });
    }
    return res.json(report);
  });

  app.post("/api/admin/staff/provision", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });

    const requestedAccounts = Array.isArray(req.body?.accounts) && req.body.accounts.length > 0
      ? req.body.accounts
      : AUTHORIZED_STAFF_MANIFEST;
    const explicitPasswords = {};
    for (const acc of requestedAccounts) {
      const em = String(acc?.email ?? "").trim().toLowerCase();
      const pw = String(acc?.initial_password ?? acc?.password ?? "");
      if (em && pw) explicitPasswords[em] = pw;
    }

    const result = await staffProvisioning.provisionAccounts({
      manifest: requestedAccounts,
      actorEmail: auth.staff.email || auth.staff.staff_code,
      actorRole: auth.staff.role,
      explicitPasswordsByEmail: explicitPasswords,
      triggerPasswordSetupForPasswordless: req.body?.trigger_password_setup === true,
      dryRun: req.body?.dry_run === true,
    });
    if (!result.ok) {
      return res.status(result.status ?? 400).json({ code: result.code, message: result.message });
    }
    return res.json(result);
  });

  app.post("/api/admin/staff/password-reset", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });

    const result = await staffProvisioning.triggerPasswordSetupOrReset({
      targetEmail: req.body?.email ?? "",
      actorEmail: auth.staff.email || auth.staff.staff_code,
      actorRole: auth.staff.role,
    });
    if (!result.ok) {
      return res.status(result.status ?? 400).json({ code: result.code, message: result.message });
    }
    return res.json(result);
  });

  app.post("/api/admin/staff/password-setup", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requireAdmin: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });

    const emails = Array.isArray(req.body?.emails)
      ? req.body.emails
      : req.body?.email
        ? [req.body.email]
        : null;
    const result = await staffProvisioning.setupStaffTemporaryPasswords({
      targetEmails: emails,
      actorEmail: auth.staff.email || auth.staff.staff_code,
      actorRole: auth.staff.role,
      trySmtpFirst: req.body?.try_smtp_first !== false,
      forceFallback: req.body?.force_fallback === true,
      includeCredentialsInResponse: true,
    });
    if (!result.ok && result.status && result.status >= 400) {
      return res.status(result.status).json({ code: result.code, message: result.message });
    }
    return res.status(result.status ?? 200).json(result);
  });

  app.post("/api/auth/change-password", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, {
      requireStaff: true,
      allowPendingPasswordChange: true,
    });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });

    const currentPassword = String(req.body?.current_password ?? "");
    const newPassword = String(req.body?.new_password ?? "");
    const confirmPassword = String(req.body?.confirm_new_password ?? newPassword);
    if (newPassword !== confirmPassword) {
      return res.status(400).json({
        code: "PASSWORD_MISMATCH",
        message: "New password and confirmation do not match.",
      });
    }

    const changeRes = await staffProvisioning.completeFirstLoginPasswordChange({
      staffRow: auth.staff,
      currentPassword,
      newPassword,
    });
    if (!changeRes.ok) {
      return res.status(changeRes.status ?? 400).json({ code: changeRes.code, message: changeRes.message });
    }

    const updatedStaff = { ...auth.staff, must_change_password: false };
    const signed = signEdgeSessionToken(
      {
        sub: updatedStaff.id,
        role: updatedStaff.role,
        email: updatedStaff.email,
        staff_code: updatedStaff.staff_code,
        must_change_password: false,
      },
      config.auth.signingSecret,
      DEFAULT_STAFF_TTL_SEC,
      nowEpochSec(),
    );

    logSafeAuthExchange({
      route: "/api/auth/change-password",
      status: 200,
      code: "PASSWORD_CHANGED_TOKEN_ISSUED",
      tokenIssued: Boolean(signed.token),
      algorithm: "HS256",
      role: updatedStaff.role,
    });

    return res.json({
      ok: true,
      must_change_password: false,
      token: signed.token,
      token_type: "Bearer",
      session_scope: "edge_staff",
      algorithm: "HS256",
      expires_at: signed.expiresAt,
      expires_in: signed.expiresIn,
      user: updatedStaff,
    });
  });

  // Executive Governance (PRINCIPAL-only): activate/deactivate staff, view audit logs, or explicitly approved deletion
  app.patch("/api/admin/staff/:id/status", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requirePrincipal: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });

    const targetId = String(req.params.id ?? "").trim();
    const isActive = req.body?.is_active;
    if (!targetId || typeof isActive !== "boolean") {
      return res.status(400).json({ code: "INVALID_REQUEST", message: "target id and boolean is_active are required." });
    }
    if (targetId === auth.staff.id && isActive === false) {
      return res.status(400).json({ code: "CANNOT_DEACTIVATE_SELF", message: "Principal cannot deactivate their own active session." });
    }
    const patchRes = await supabase.fetchImpl(
      `${supabase.url}/rest/v1/staff?id=eq.${encodeURIComponent(targetId)}`,
      {
        method: "PATCH",
        headers: supabase.serviceHeaders({
          "Content-Type": "application/json",
          Prefer: "return=representation",
        }),
        body: JSON.stringify({ is_active: isActive }),
      },
    );
    if (!patchRes.ok) {
      return res.status(502).json({ code: "STAFF_UPDATE_FAILED", message: "Failed to update staff active status." });
    }
    const updated = await patchRes.json().catch(() => []);
    const row = Array.isArray(updated) ? updated[0] : null;
    if (!row?.id) {
      return res.status(404).json({ code: "STAFF_NOT_FOUND", message: "Staff record not found." });
    }
    await supabase.recordAuditLog({
      userEmail: auth.staff.email || auth.staff.staff_code,
      action: isActive ? "STAFF_ACTIVATED" : "STAFF_DEACTIVATED",
      targetType: "STAFF_ACCOUNT",
      targetId: String(row.id),
      details: `Principal set is_active=${isActive} for ${row.email || row.staff_code} (${row.role})`,
    });
    return res.json({
      id: row.id,
      email: row.email,
      role: row.role,
      is_active: row.is_active === true,
    });
  });

  app.delete("/api/admin/staff/:id", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requirePrincipal: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    if (req.body?.confirm_delete !== true || !req.body?.confirm_email) {
      return res.status(409).json({
        code: "DESTRUCTIVE_APPROVAL_REQUIRED",
        message: "Staff deletion requires Principal role plus explicit confirm_delete=true and confirm_email approval.",
      });
    }
    const targetId = String(req.params.id ?? "").trim();
    const target = await supabase.fetchStaffById(targetId);
    if (!target) {
      return res.status(404).json({ code: "STAFF_NOT_FOUND", message: "Staff record not found." });
    }
    if (String(target.email).toLowerCase() !== String(req.body.confirm_email).trim().toLowerCase()) {
      return res.status(409).json({
        code: "CONFIRM_EMAIL_MISMATCH",
        message: "confirm_email does not match the target staff record.",
      });
    }
    if (target.id === auth.staff.id) {
      return res.status(400).json({ code: "CANNOT_DELETE_SELF", message: "Cannot delete the currently authenticated Principal account." });
    }
    const delRes = await supabase.fetchImpl(
      `${supabase.url}/rest/v1/staff?id=eq.${encodeURIComponent(target.id)}`,
      { method: "DELETE", headers: supabase.serviceHeaders() },
    );
    if (!delRes.ok) {
      return res.status(502).json({ code: "STAFF_DELETE_FAILED", message: "Failed to delete public.staff record." });
    }
    await supabase.recordAuditLog({
      userEmail: auth.staff.email || auth.staff.staff_code,
      action: "STAFF_DELETED_EXPLICIT_APPROVAL",
      targetType: "STAFF_ACCOUNT",
      targetId: target.id,
      details: `Explicitly approved deletion of public.staff record ${target.email} (${target.role})`,
    });
    return res.json({ deleted: true, id: target.id, email: target.email });
  });

  app.get("/api/admin/audit-logs", async (req, res) => {
    const auth = await supabase.authenticateRequest(req, { requirePrincipal: true });
    if (!auth.ok) return res.status(auth.status).json({ code: auth.code, message: auth.message });
    const logs = await supabase.listAuditLogs(req.query?.limit ?? 50);
    return res.json({ count: logs.length, logs });
  });

  // Global safe error handler (never leaks secrets or stack traces in response)
  app.use((err, _req, res, _next) => {
    res.status(err?.status ?? 500).json({
      code: err?.code ?? "INTERNAL_ERROR",
      message: err?.message ?? "Unexpected backend error.",
    });
  });

  return app;
}
