import crypto from "node:crypto";

const SIX_DIGIT_REGEX = /^[0-9]{6}$/;
const PBKDF2_ITERATIONS = 120000;
const PBKDF2_KEYLEN = 32;
const PBKDF2_DIGEST = "sha256";
const DEFAULT_MAX_ATTEMPTS = 5;
const DEFAULT_LOCKOUT_MS = 30000;

export const CENTRAL_ADMIN_RECOVERY_EMAIL = "shreyashaswal@gmail.com";
export const RECOVERY_EMAIL_SUBJECT = "English Edge — Admin Security Code Recovery";

export function maskEmailAddress(email) {
  const clean = String(email ?? "").trim();
  const atIndex = clean.indexOf("@");
  if (atIndex <= 2) return "****";
  return `${clean.slice(0, 2)}********${clean.slice(atIndex)}`;
}

export function buildRecoveryEmailBody(otp) {
  return [
    "Hello Admin,",
    "",
    "A request was made to reset the English Edge Upload Security Code.",
    "",
    "Your verification OTP is:",
    "",
    String(otp),
    "",
    "This OTP expires in 5 minutes and can only be used once.",
    "",
    "Do not share this OTP with anyone.",
    "",
    "If you did not request this recovery, ignore this email.",
    "",
    "English Edge Security System",
  ].join("\n");
}

export class UploadSecurityCodeService {
  constructor({
    maxAttempts = DEFAULT_MAX_ATTEMPTS,
    lockoutDurationMs = DEFAULT_LOCKOUT_MS,
    otpExpiryMs = 5 * 60 * 1000,
    resendCooldownMs = 60 * 1000,
    maxRecoveryRequestsPerWindow = 3,
    recoveryRateWindowMs = 15 * 60 * 1000,
    maxOtpVerifyAttempts = 5,
    recoveryGrantExpiryMs = 5 * 60 * 1000,
    nowMs = () => Date.now(),
    sendRecoveryEmail = null,
    getResendApiKey = null,
    fetchImpl = null,
  } = {}) {
    this.maxAttempts = maxAttempts;
    this.lockoutDurationMs = lockoutDurationMs;
    this.otpExpiryMs = otpExpiryMs;
    this.resendCooldownMs = resendCooldownMs;
    this.maxRecoveryRequestsPerWindow = maxRecoveryRequestsPerWindow;
    this.recoveryRateWindowMs = recoveryRateWindowMs;
    this.maxOtpVerifyAttempts = maxOtpVerifyAttempts;
    this.recoveryGrantExpiryMs = recoveryGrantExpiryMs;
    this.nowMs = nowMs;
    this.getResendApiKey = getResendApiKey;
    this.fetchImpl = fetchImpl || globalThis.fetch;
    this.sendRecoveryEmail = sendRecoveryEmail || this._defaultServerEmailSender.bind(this);

    this.record = null;
    this.failedAttempts = 0;
    this.lockoutUntilMs = 0;

    this.centralRecoveryEmail = CENTRAL_ADMIN_RECOVERY_EMAIL;
    this.activeOtpRecord = null;
    this.activeRecoveryGrant = null;
    this.lastOtpSentAtMs = 0;
    this.recentRecoveryRequestsMs = [];
    this.securityAuditEvents = [];
  }

  isValidSixDigitCode(code) {
    return SIX_DIGIT_REGEX.test(String(code ?? "").trim());
  }

  getPublicStatus() {
    const now = this.nowMs();
    const isLockedOut = now < this.lockoutUntilMs;
    const lockoutRemainingSeconds = isLockedOut
      ? Math.max(1, Math.ceil((this.lockoutUntilMs - now) / 1000))
      : 0;
    const isConfigured = this.record !== null;

    const otp = this.activeOtpRecord;
    const hasPendingOtp = Boolean(
      otp && !otp.isUsed && now < otp.expiresAtMs && otp.failedAttempts < this.maxOtpVerifyAttempts,
    );
    const otpExpiresInSeconds = hasPendingOtp
      ? Math.max(0, Math.ceil((otp.expiresAtMs - now) / 1000))
      : 0;

    const resendCooldownRemainingSeconds =
      this.lastOtpSentAtMs > 0 && now < this.lastOtpSentAtMs + this.resendCooldownMs
        ? Math.max(0, Math.ceil((this.lastOtpSentAtMs + this.resendCooldownMs - now) / 1000))
        : 0;

    const grant = this.activeRecoveryGrant;
    const hasActiveRecoveryGrant = Boolean(grant && !grant.isUsed && now < grant.expiresAtMs);

    return {
      isConfigured,
      statusLabel: isConfigured ? "Configured" : "Not Configured",
      lastChangedAt: this.record?.lastChangedAt ?? "",
      updatedBy: this.record?.updatedBy ?? "",
      isLockedOut,
      lockoutRemainingSeconds,
      failedAttempts: this.failedAttempts,
      maxAttempts: this.maxAttempts,
      maskedRecoveryEmail: maskEmailAddress(this.centralRecoveryEmail),
      hasPendingOtp,
      otpExpiresInSeconds,
      resendCooldownRemainingSeconds,
      hasActiveRecoveryGrant,
      recentSecurityEvents: this.securityAuditEvents.slice(0, 20),
    };
  }

  setOrChangeCode({ actorRole, actorEmail, currentCode = "", newCode = "", confirmNewCode = newCode }) {
    const roleUpper = String(actorRole ?? "").toUpperCase();
    if (roleUpper !== "ADMIN" && roleUpper !== "PRINCIPAL") {
      return {
        ok: false,
        status: 403,
        code: "FORBIDDEN_ROLE",
        message: "Unauthorized: Only an authorized Administrator or Principal can configure or change the Upload Security Code.",
      };
    }

    const lockErr = this._checkLockout();
    if (lockErr) return lockErr;

    if (this.record !== null) {
      const cleanCurrent = String(currentCode ?? "").trim();
      if (!this.isValidSixDigitCode(cleanCurrent)) {
        return {
          ok: false,
          status: 400,
          code: "INVALID_CURRENT_CODE_FORMAT",
          message: "Current security code is required and must be 6 numeric digits.",
        };
      }
      if (!this._verifyTimingSafe(cleanCurrent, this.record)) {
        return this._recordFailedAttempt("Incorrect current security code.");
      }
    }

    const cleanNew = String(newCode ?? "").trim();
    const cleanConfirm = String(confirmNewCode ?? "").trim();
    if (!this.isValidSixDigitCode(cleanNew)) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_CODE_FORMAT",
        message: "New security code must contain exactly 6 numeric digits (0-9).",
      };
    }
    if (cleanNew !== cleanConfirm) {
      return {
        ok: false,
        status: 400,
        code: "CODE_CONFIRM_MISMATCH",
        message: "New security code and confirmation code do not match.",
      };
    }

    this._saveNewSaltedCode(cleanNew, actorEmail);
    return {
      ok: true,
      status: 200,
      securityStatus: this.getPublicStatus(),
    };
  }

  async requestRecoveryOtp({ actorRole, actorEmail }) {
    const cleanActor = String(actorEmail || actorRole || "Unknown").trim();
    const roleUpper = String(actorRole ?? "").toUpperCase();
    if (roleUpper !== "ADMIN" && roleUpper !== "PRINCIPAL") {
      this._recordSecurityEvent(
        "UNAUTHORIZED_RECOVERY_ATTEMPT",
        cleanActor,
        `Blocked unauthorized security code recovery request from role ${actorRole}`,
        false,
      );
      return {
        ok: false,
        status: 403,
        code: "FORBIDDEN_ROLE",
        message: "Unauthorized: Only an authenticated Administrator or Principal can request security code recovery.",
      };
    }

    const now = this.nowMs();
    if (this.lastOtpSentAtMs > 0 && now < this.lastOtpSentAtMs + this.resendCooldownMs) {
      const waitSec = Math.max(1, Math.ceil((this.lastOtpSentAtMs + this.resendCooldownMs - now) / 1000));
      this._recordSecurityEvent(
        "RECOVERY_RATE_LIMIT_TRIGGERED",
        cleanActor,
        `OTP resend requested before cooldown elapsed (${waitSec}s remaining)`,
        false,
      );
      return {
        ok: false,
        status: 429,
        code: "OTP_RESEND_COOLDOWN",
        message: `Please wait ${waitSec} seconds before requesting another verification OTP.`,
      };
    }

    this.recentRecoveryRequestsMs = this.recentRecoveryRequestsMs.filter(
      (ts) => ts > now - this.recoveryRateWindowMs,
    );
    if (this.recentRecoveryRequestsMs.length >= this.maxRecoveryRequestsPerWindow) {
      this._recordSecurityEvent(
        "RECOVERY_RATE_LIMIT_TRIGGERED",
        cleanActor,
        `Recovery request rate limit exceeded (${this.maxRecoveryRequestsPerWindow} requests per window)`,
        false,
      );
      return {
        ok: false,
        status: 429,
        code: "RECOVERY_RATE_LIMIT_EXCEEDED",
        message: "Too many security code recovery requests. Please wait before trying again.",
      };
    }

    this._recordSecurityEvent(
      "RECOVERY_REQUESTED",
      cleanActor,
      "Admin requested Upload Security Code recovery OTP",
      true,
    );

    this.activeOtpRecord = null;
    this.activeRecoveryGrant = null;

    const otpInt = crypto.randomInt(0, 1000000);
    const otpValue = String(otpInt).padStart(6, "0");
    const salt = crypto.randomBytes(16);
    const derivedKey = crypto.pbkdf2Sync(otpValue, salt, PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST);

    this.activeOtpRecord = {
      salt,
      derivedKey,
      iterations: PBKDF2_ITERATIONS,
      issuedAtMs: now,
      expiresAtMs: now + this.otpExpiryMs,
      isUsed: false,
      failedAttempts: 0,
    };

    const maskedEmail = maskEmailAddress(this.centralRecoveryEmail);
    const emailBody = buildRecoveryEmailBody(otpValue);

    try {
      const sendRes = await this.sendRecoveryEmail({
        to: this.centralRecoveryEmail,
        subject: RECOVERY_EMAIL_SUBJECT,
        text: emailBody,
      });
      if (!sendRes || sendRes.ok === false) {
        throw new Error(sendRes?.message || "Email provider declined delivery.");
      }
      this.lastOtpSentAtMs = now;
      this.recentRecoveryRequestsMs.push(now);
      this._recordSecurityEvent(
        "OTP_DELIVERY_SUCCEEDED",
        cleanActor,
        `Delivered verification OTP email to ${maskedEmail} (expires in 5 minutes)`,
        true,
      );
      return {
        ok: true,
        status: 200,
        maskedRecoveryEmail: maskedEmail,
        expiresInSeconds: Math.floor(this.otpExpiryMs / 1000),
        resendCooldownSeconds: Math.floor(this.resendCooldownMs / 1000),
        message: `Verification OTP sent to ${maskedEmail}. It expires in 5 minutes.`,
      };
    } catch (err) {
      this.activeOtpRecord = null;
      this._recordSecurityEvent(
        "OTP_DELIVERY_FAILED",
        cleanActor,
        `Failed to deliver recovery OTP email to ${maskedEmail}`,
        false,
      );
      return {
        ok: false,
        status: 502,
        code: "OTP_EMAIL_DELIVERY_FAILED",
        message: `OTP email could not be sent to ${maskedEmail}: ${err?.message || "Email service unavailable."}`,
      };
    }
  }

  verifyRecoveryOtp({ actorRole, actorEmail, otpInput }) {
    const cleanActor = String(actorEmail || actorRole || "Unknown").trim();
    const roleUpper = String(actorRole ?? "").toUpperCase();
    if (roleUpper !== "ADMIN" && roleUpper !== "PRINCIPAL") {
      this._recordSecurityEvent(
        "UNAUTHORIZED_RECOVERY_ATTEMPT",
        cleanActor,
        `Blocked unauthorized OTP verification attempt from role ${actorRole}`,
        false,
      );
      return {
        ok: false,
        status: 403,
        code: "FORBIDDEN_ROLE",
        message: "Unauthorized: Only an authenticated Administrator or Principal can verify a recovery OTP.",
      };
    }

    const genericFailure = {
      ok: false,
      status: 401,
      code: "INVALID_OR_EXPIRED_OTP",
      message: "Invalid or expired verification OTP. Please check the code or request a new OTP.",
    };

    const cleanOtp = String(otpInput ?? "").trim();
    const record = this.activeOtpRecord;
    const now = this.nowMs();

    if (!record || !this.isValidSixDigitCode(cleanOtp)) {
      if (record) {
        record.failedAttempts += 1;
        if (record.failedAttempts >= this.maxOtpVerifyAttempts) {
          record.isUsed = true;
        }
      }
      this._recordSecurityEvent("OTP_VERIFICATION_FAILED", cleanActor, "Recovery OTP verification failed", false);
      return genericFailure;
    }

    const isExpired = now > record.expiresAtMs;
    const isAlreadyUsed = record.isUsed;
    const isAttemptsExceeded = record.failedAttempts >= this.maxOtpVerifyAttempts;
    const hashMatches = this._verifyTimingSafe(cleanOtp, record);

    if (isExpired || isAlreadyUsed || isAttemptsExceeded || !hashMatches) {
      record.failedAttempts += 1;
      if (isExpired || record.failedAttempts >= this.maxOtpVerifyAttempts) {
        record.isUsed = true;
      }
      this._recordSecurityEvent("OTP_VERIFICATION_FAILED", cleanActor, "Recovery OTP verification failed", false);
      return genericFailure;
    }

    record.isUsed = true;
    this.activeOtpRecord = null;

    const grantToken = crypto.randomBytes(24).toString("base64url");
    const grantSalt = crypto.randomBytes(16);
    const grantHash = crypto.pbkdf2Sync(grantToken, grantSalt, PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST);

    this.activeRecoveryGrant = {
      salt: grantSalt,
      derivedKey: grantHash,
      iterations: PBKDF2_ITERATIONS,
      expiresAtMs: now + this.recoveryGrantExpiryMs,
      isUsed: false,
    };

    this._recordSecurityEvent(
      "OTP_VERIFICATION_SUCCEEDED",
      cleanActor,
      "Recovery OTP verified; issued short-lived single-use recovery authorization",
      true,
    );

    return {
      ok: true,
      status: 200,
      recoveryGrantToken: grantToken,
      expiresInSeconds: Math.floor(this.recoveryGrantExpiryMs / 1000),
      message: "OTP verified. You may now create a new 6-digit Upload Security Code.",
    };
  }

  resetCodeWithRecoveryGrant({ actorRole, actorEmail, recoveryGrantToken, newCode, confirmNewCode }) {
    const cleanActor = String(actorEmail || actorRole || "Unknown").trim();
    const roleUpper = String(actorRole ?? "").toUpperCase();
    if (roleUpper !== "ADMIN" && roleUpper !== "PRINCIPAL") {
      this._recordSecurityEvent(
        "UNAUTHORIZED_RECOVERY_ATTEMPT",
        cleanActor,
        `Blocked unauthorized security code reset attempt from role ${actorRole}`,
        false,
      );
      return {
        ok: false,
        status: 403,
        code: "FORBIDDEN_ROLE",
        message: "Unauthorized: Only an authenticated Administrator or Principal can reset the Upload Security Code.",
      };
    }

    const grant = this.activeRecoveryGrant;
    const now = this.nowMs();
    const cleanToken = String(recoveryGrantToken ?? "").trim();

    if (!grant || !cleanToken || grant.isUsed || now > grant.expiresAtMs || !this._verifyTimingSafe(cleanToken, grant)) {
      return {
        ok: false,
        status: 401,
        code: "INVALID_RECOVERY_GRANT",
        message: "Recovery authorization is invalid, expired, or already used. Please complete OTP verification first.",
      };
    }

    const cleanNew = String(newCode ?? "").trim();
    const cleanConfirm = String(confirmNewCode ?? "").trim();
    if (!this.isValidSixDigitCode(cleanNew) || !this.isValidSixDigitCode(cleanConfirm)) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_CODE_FORMAT",
        message: "Both security code fields must contain exactly 6 numeric digits (0-9).",
      };
    }
    if (cleanNew !== cleanConfirm) {
      return {
        ok: false,
        status: 400,
        code: "CODE_CONFIRM_MISMATCH",
        message: "New security code and confirmation code do not match.",
      };
    }

    grant.isUsed = true;
    this.activeRecoveryGrant = null;
    this.activeOtpRecord = null;
    this._saveNewSaltedCode(cleanNew, cleanActor);

    this._recordSecurityEvent(
      "SECURITY_CODE_RESET_SUCCEEDED",
      cleanActor,
      "Upload Security Code reset completed via verified Email OTP recovery",
      true,
    );

    return {
      ok: true,
      status: 200,
      securityStatus: this.getPublicStatus(),
    };
  }

  verifyForUpload({ actorRole, hasUploadPermission = true, securityCode = "" }) {
    const role = String(actorRole ?? "").toUpperCase();
    if (role === "STUDENT") {
      return {
        ok: false,
        status: 403,
        code: "STUDENT_UPLOAD_FORBIDDEN",
        message: "Unauthorized: Students are not permitted to upload media, even with a security code.",
      };
    }
    if (role !== "PRINCIPAL" && role !== "ADMIN" && role !== "TEACHER" && role !== "STAFF") {
      return {
        ok: false,
        status: 403,
        code: "UNAUTHORIZED_ROLE",
        message: "Unauthorized: Only authenticated Administrators, Principal, and authorized Staff/Teachers can upload media.",
      };
    }
    if (!hasUploadPermission) {
      return {
        ok: false,
        status: 403,
        code: "UPLOAD_PERMISSION_DENIED",
        message: "Unauthorized: Your account does not have active media upload permission.",
      };
    }

    const lockErr = this._checkLockout();
    if (lockErr) return lockErr;

    const cleanCode = String(securityCode ?? "").trim();
    if (!this.isValidSixDigitCode(cleanCode)) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_CODE_FORMAT",
        message: "Upload security code must contain exactly 6 numeric digits.",
      };
    }
    if (!this.record) {
      return {
        ok: false,
        status: 400,
        code: "SECURITY_CODE_NOT_CONFIGURED",
        message: "Upload security code is not configured. An Administrator must set a 6-digit security code in Security Settings.",
      };
    }
    if (!this._verifyTimingSafe(cleanCode, this.record)) {
      return this._recordFailedAttempt("Incorrect Upload Security Code.");
    }

    this.failedAttempts = 0;
    this.lockoutUntilMs = 0;
    return {
      ok: true,
      status: 200,
      verified: true,
    };
  }

  _saveNewSaltedCode(cleanNew, actorEmail) {
    const salt = crypto.randomBytes(16);
    const derivedKey = crypto.pbkdf2Sync(
      cleanNew,
      salt,
      PBKDF2_ITERATIONS,
      PBKDF2_KEYLEN,
      PBKDF2_DIGEST,
    );
    this.record = {
      salt,
      derivedKey,
      iterations: PBKDF2_ITERATIONS,
      lastChangedAt: new Date(this.nowMs()).toISOString().replace("T", " ").slice(0, 19),
      updatedBy: String(actorEmail || "Administrator"),
    };
    this.failedAttempts = 0;
    this.lockoutUntilMs = 0;
  }

  _recordSecurityEvent(eventType, actorIdentifier, summary, succeeded) {
    this.securityAuditEvents.unshift({
      id: `sec_evt_${crypto.randomUUID()}`,
      eventType,
      actorIdentifier,
      timestamp: new Date(this.nowMs()).toISOString().replace("T", " ").slice(0, 19),
      summary,
      succeeded,
    });
    if (this.securityAuditEvents.length > 50) {
      this.securityAuditEvents.pop();
    }
  }

  async _defaultServerEmailSender({ to, subject, text }) {
    const vaultKey = typeof this.getResendApiKey === "function" ? this.getResendApiKey() : "";
    const resendKey = String(vaultKey || process.env.RESEND_API_KEY || "").trim();
    const fromEmail = process.env.RECOVERY_EMAIL_FROM || "security@englishedge.school";
    if (!resendKey) {
      return {
        ok: false,
        message: "Server RESEND_API_KEY is not configured. Configure RESEND_API_KEY in the Admin API Keys Vault or backend environment to dispatch recovery emails.",
      };
    }
    const resp = await this.fetchImpl("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${resendKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: fromEmail,
        to: [to],
        subject,
        text,
      }),
    });
    if (!resp.ok) {
      return {
        ok: false,
        message: `Email provider returned HTTP ${resp.status}.`,
      };
    }
    return { ok: true };
  }

  _verifyTimingSafe(candidateCode, record) {
    const computed = crypto.pbkdf2Sync(
      candidateCode,
      record.salt,
      record.iterations,
      record.derivedKey.length,
      PBKDF2_DIGEST,
    );
    return crypto.timingSafeEqual(record.derivedKey, computed);
  }

  _checkLockout() {
    const now = this.nowMs();
    if (now < this.lockoutUntilMs) {
      const remSec = Math.max(1, Math.ceil((this.lockoutUntilMs - now) / 1000));
      return {
        ok: false,
        status: 429,
        code: "SECURITY_CODE_LOCKED_OUT",
        message: `Too many failed security code attempts. Verification is temporarily locked for ${remSec} seconds.`,
      };
    }
    return null;
  }

  _recordFailedAttempt(prefixMessage) {
    const now = this.nowMs();
    this.failedAttempts += 1;
    if (this.failedAttempts >= this.maxAttempts) {
      this.lockoutUntilMs = now + this.lockoutDurationMs;
      this.failedAttempts = 0;
      const lockSec = Math.max(1, Math.ceil(this.lockoutDurationMs / 1000));
      return {
        ok: false,
        status: 429,
        code: "SECURITY_CODE_LOCKED_OUT",
        message: `${prefixMessage} Temporary lockout activated for ${lockSec} seconds due to repeated failed attempts.`,
      };
    }
    const left = this.maxAttempts - this.failedAttempts;
    return {
      ok: false,
      status: 401,
      code: "INCORRECT_SECURITY_CODE",
      message: `${prefixMessage} ${left} attempts remaining before temporary lockout.`,
    };
  }
}
