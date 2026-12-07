import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const PROVIDER_CONFIG = Object.freeze({
  GROQ: {
    wireName: "GROQ",
    displayName: "Groq Cloud AI",
    priorityRole: "PRIMARY_FAST",
    slotCount: 10,
    defaultModel: "llama-3.3-70b-versatile",
    usageSummary: "Ultra-fast primary AI engine (14 Groq models) with automatic cascade into OpenRouter & 50+ fallbacks.",
    keyPrefixHint: "gsk_...",
  },
  OPENROUTER: {
    wireName: "OPENROUTER",
    displayName: "OpenRouter",
    priorityRole: "PRIMARY",
    slotCount: 20,
    defaultModel: "openai/gpt-4o-mini",
    usageSummary: "Primary AI provider for AI Tutor, Grammar Checker, Dictionary AI, Literature Hub, and Writing Lab.",
    keyPrefixHint: "sk-or-v1-...",
  },
  GEMINI: {
    wireName: "GEMINI",
    displayName: "Google Gemini",
    priorityRole: "SECONDARY",
    slotCount: 10,
    defaultModel: "gemini-2.5-flash",
    usageSummary: "Secondary fallback AI provider when OpenRouter experiences an eligible service or availability failure.",
    keyPrefixHint: "AIza...",
  },
  ELEVENLABS: {
    wireName: "ELEVENLABS",
    displayName: "ElevenLabs Voice AI",
    priorityRole: "VOICE_TTS_STT",
    slotCount: 3,
    defaultModel: "eleven_multilingual_v2",
    usageSummary: "Voice generation (TTS) and speech-to-text exclusively for the AI Tutor module.",
    keyPrefixHint: "sk_...",
  },
  OPENAI: {
    wireName: "OPENAI",
    displayName: "OpenAI (Direct Integration)",
    priorityRole: "THIRD_PARTY",
    slotCount: 3,
    defaultModel: "gpt-4o-mini",
    usageSummary: "Direct OpenAI chat completions for features that explicitly use OpenAI.",
    keyPrefixHint: "sk-...",
  },
  RESEND: {
    wireName: "RESEND",
    displayName: "Resend Email OTP",
    priorityRole: "EMAIL_OTP",
    slotCount: 1,
    defaultModel: "resend-emails-v1",
    usageSummary: "Dispatches live Admin Upload Security Code recovery OTP emails to sh********@gmail.com.",
    keyPrefixHint: "re_...",
  },
});

export const ALLOWED_PROVIDERS = Object.keys(PROVIDER_CONFIG);

export function maskApiKey(rawKey) {
  const clean = String(rawKey ?? "").trim();
  if (!clean) return "Not Configured";
  if (clean.length <= 8) {
    return `${clean.slice(0, 2)}••••${clean.slice(-2)}`;
  }
  let prefix = clean.slice(0, 4);
  if (clean.startsWith("gsk_")) prefix = "gsk_";
  else if (clean.startsWith("sk-or-v1-")) prefix = "sk-or-v1-";
  else if (clean.startsWith("sk-or-")) prefix = "sk-or-";
  else if (clean.startsWith("sk-")) prefix = "sk-";
  else if (clean.startsWith("AIza")) prefix = "AIza";
  else if (clean.startsWith("re_")) prefix = "re_";
  return `${prefix}••••••••${clean.slice(-4)}`;
}

export function validateApiKeyFormat(provider, rawKey) {
  const prov = String(provider ?? "").trim().toUpperCase();
  const clean = String(rawKey ?? "").trim();
  if (!clean) {
    return { valid: false, message: "API key cannot be empty." };
  }
  if (/\s/.test(clean)) {
    return { valid: false, message: "API key must not contain spaces or line breaks." };
  }
  if (clean.length < 16) {
    return { valid: false, message: "API key is too short to be a valid provider credential." };
  }

  switch (prov) {
    case "GROQ":
      if (!clean.startsWith("gsk_")) {
        return { valid: false, message: "Groq API keys must start with 'gsk_' (e.g., gsk_...)." };
      }
      return { valid: true };
    case "OPENROUTER":
      if (!clean.startsWith("sk-or-")) {
        return { valid: false, message: "OpenRouter API keys must start with 'sk-or-' (e.g., sk-or-v1-...)." };
      }
      return { valid: true };
    case "GEMINI":
      if (!clean.startsWith("AIza") || clean.length < 20) {
        return { valid: false, message: "Google Gemini API keys must start with 'AIza' and be at least 20 characters." };
      }
      return { valid: true };
    case "OPENAI":
      if (!clean.startsWith("sk-") || clean.startsWith("sk-or-")) {
        return { valid: false, message: "OpenAI API keys must start with 'sk-' (not an OpenRouter 'sk-or-' key)." };
      }
      return { valid: true };
    case "ELEVENLABS":
      if (clean.length < 16) {
        return { valid: false, message: "ElevenLabs API key must be at least 16 characters." };
      }
      return { valid: true };
    case "RESEND":
      if (!clean.startsWith("re_")) {
        return { valid: false, message: "Resend API keys must start with 're_'." };
      }
      return { valid: true };
    default:
      return { valid: false, message: `Unsupported provider '${provider}'.` };
  }
}

function nowFormatted() {
  return new Date().toISOString().replace("T", " ").slice(0, 19);
}

function extractSafeErrorDetail(rawText) {
  if (!rawText) return "";
  try {
    const obj = JSON.parse(rawText);
    const msg =
      obj?.error?.message ||
      (typeof obj?.detail === "string" ? obj.detail : obj?.detail?.message) ||
      obj?.message ||
      "";
    return String(msg).trim().slice(0, 180);
  } catch {
    return "";
  }
}

export class BackendAiKeyVaultService {
  constructor({
    vaultFilePath = path.resolve(process.cwd(), ".edge-ai-vault.enc"),
    encryptionSecret = "",
    env = process.env,
    fetchImpl = globalThis.fetch,
    persistToDisk = true,
  } = {}) {
    this.vaultFilePath = vaultFilePath;
    this.persistToDisk = Boolean(persistToDisk);
    this.fetchImpl = fetchImpl;

    const secretSeed =
      String(encryptionSecret || env.STAFF_SESSION_SIGNING_SECRET || env.SUPABASE_SERVICE_ROLE_KEY || "").trim() ||
      "english-edge-local-vault-ephemeral-key";
    this.encryptionKey = crypto.createHash("sha256").update(secretSeed, "utf8").digest();

    this.slots = new Map();
    this.skippedProviders = new Set();
    this.featureTestResults = new Map();
    this.defaultModels = {
      GROQ: PROVIDER_CONFIG.GROQ.defaultModel,
      OPENROUTER: PROVIDER_CONFIG.OPENROUTER.defaultModel,
      GEMINI: PROVIDER_CONFIG.GEMINI.defaultModel,
      ELEVENLABS: PROVIDER_CONFIG.ELEVENLABS.defaultModel,
      OPENAI: PROVIDER_CONFIG.OPENAI.defaultModel,
      RESEND: PROVIDER_CONFIG.RESEND.defaultModel,
    };
    this.lastUpdatedAt = nowFormatted();

    this._initDefaultSlots();
    this._loadVaultFromDisk();
    this._hydrateFromEnv(env);
  }

  _initDefaultSlots() {
    this.slots.clear();
    for (const [provider, cfg] of Object.entries(PROVIDER_CONFIG)) {
      for (let i = 1; i <= cfg.slotCount; i++) {
        const slotId = `${provider.toLowerCase()}_slot_${i}`;
        const label =
          provider === "RESEND"
            ? "Resend Recovery Email Key (RESEND_API_KEY)"
            : `${cfg.displayName} Key Slot #${i}`;
        this.slots.set(slotId, {
          slotId,
          provider,
          slotNumber: i,
          label,
          rawPrivateKey: "",
          isEnabled: true,
          status: "NOT_CONFIGURED",
          lastTestedAt: "",
          lastErrorMessage: "",
          updatedBy: "",
        });
      }
    }
  }

  _hydrateFromEnv(env = {}) {
    const envPairs = [
      ["GROQ", "groq_slot_1", env.GROQ_API_KEY],
      ["OPENROUTER", "openrouter_slot_1", env.OPENROUTER_API_KEY],
      ["GEMINI", "gemini_slot_1", env.GEMINI_API_KEY],
      ["ELEVENLABS", "elevenlabs_slot_1", env.ELEVENLABS_API_KEY],
      ["OPENAI", "openai_slot_1", env.OPENAI_API_KEY],
      ["RESEND", "resend_slot_1", env.RESEND_API_KEY],
    ];
    for (const [provider, slotId, rawVal] of envPairs) {
      const clean = String(rawVal ?? "").trim();
      const rec = this.slots.get(slotId);
      if (rec && !rec.rawPrivateKey && clean && validateApiKeyFormat(provider, clean).valid) {
        rec.rawPrivateKey = clean;
        rec.isEnabled = true;
        rec.status = "CONFIGURED";
        rec.updatedBy = "server_env";
        this.skippedProviders.delete(provider);
      }
    }
  }

  _loadVaultFromDisk() {
    if (!this.persistToDisk || !fs.existsSync(this.vaultFilePath)) return;
    try {
      const blob = JSON.parse(fs.readFileSync(this.vaultFilePath, "utf8"));
      const iv = Buffer.from(blob.iv, "base64");
      const tag = Buffer.from(blob.tag, "base64");
      const ciphertext = Buffer.from(blob.data, "base64");
      const decipher = crypto.createDecipheriv("aes-256-gcm", this.encryptionKey, iv);
      decipher.setAuthTag(tag);
      const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
      const parsed = JSON.parse(plaintext);

      if (parsed.defaultModels) {
        for (const provider of ALLOWED_PROVIDERS) {
          if (parsed.defaultModels[provider]) {
            this.defaultModels[provider] = String(parsed.defaultModels[provider]).trim();
          }
        }
      }
      if (Array.isArray(parsed.skippedProviders)) {
        this.skippedProviders = new Set(parsed.skippedProviders.filter((p) => ALLOWED_PROVIDERS.includes(p)));
      }
      if (Array.isArray(parsed.configuredSlots)) {
        for (const item of parsed.configuredSlots) {
          const rec = this.slots.get(item.slotId);
          if (!rec || !item.rawPrivateKey) continue;
          rec.rawPrivateKey = String(item.rawPrivateKey);
          rec.isEnabled = item.isEnabled !== false;
          rec.status = String(item.status || "CONFIGURED");
          rec.lastTestedAt = String(item.lastTestedAt || "");
          rec.lastErrorMessage = String(item.lastErrorMessage || "");
          rec.updatedBy = String(item.updatedBy || "");
        }
      }
      if (parsed.lastUpdatedAt) {
        this.lastUpdatedAt = String(parsed.lastUpdatedAt);
      }
    } catch {
      // Ignore corrupt/mismatched-secret vault file safely without crashing server startup
    }
  }

  _saveVaultToDisk() {
    if (!this.persistToDisk) return;
    const configuredSlots = [];
    for (const rec of this.slots.values()) {
      if (rec.rawPrivateKey) {
        configuredSlots.push({
          slotId: rec.slotId,
          rawPrivateKey: rec.rawPrivateKey,
          isEnabled: rec.isEnabled,
          status: rec.status,
          lastTestedAt: rec.lastTestedAt,
          lastErrorMessage: rec.lastErrorMessage,
          updatedBy: rec.updatedBy,
        });
      }
    }
    const payload = JSON.stringify({
      defaultModels: this.defaultModels,
      skippedProviders: Array.from(this.skippedProviders),
      configuredSlots,
      lastUpdatedAt: this.lastUpdatedAt,
    });
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.encryptionKey, iv);
    const encrypted = Buffer.concat([cipher.update(payload, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    fs.mkdirSync(path.dirname(this.vaultFilePath), { recursive: true });
    fs.writeFileSync(
      this.vaultFilePath,
      JSON.stringify({
        v: 1,
        alg: "aes-256-gcm",
        iv: iv.toString("base64"),
        tag: tag.toString("base64"),
        data: encrypted.toString("base64"),
      }),
      { mode: 0o600 },
    );
  }

  _toMaskedSlot(rec) {
    const configured = Boolean(rec.rawPrivateKey);
    let status = rec.status;
    if (!configured) status = "NOT_CONFIGURED";
    else if (!rec.isEnabled) status = "DISABLED";
    else if (status === "NOT_CONFIGURED") status = "CONFIGURED";

    return {
      slotId: rec.slotId,
      provider: rec.provider,
      slotNumber: rec.slotNumber,
      label: rec.label,
      isConfigured: configured,
      isEnabled: rec.isEnabled,
      maskedKeyIdentifier: configured ? maskApiKey(rec.rawPrivateKey) : "Not Configured",
      status,
      lastTestedAt: rec.lastTestedAt,
      lastErrorMessage: rec.lastErrorMessage,
      updatedBy: rec.updatedBy,
    };
  }

  getPublicMaskedState() {
    const publicSlots = Array.from(this.slots.values()).map((r) => this._toMaskedSlot(r));
    const providerSummaries = {};
    const missingProviders = [];
    const reportRows = [];

    for (const [provider, cfg] of Object.entries(PROVIDER_CONFIG)) {
      const pSlots = publicSlots.filter((s) => s.provider === provider);
      const configured = pSlots.filter((s) => s.isConfigured);
      const activeEnabled = configured.filter((s) => s.isEnabled && s.status !== "INVALID" && s.status !== "CONFIGURATION_FAILED");
      const anyVerified = configured.some((s) => s.isEnabled && s.status === "ACTIVE");
      const anyFailed = configured.some((s) => s.status === "INVALID" || s.status === "CONFIGURATION_FAILED" || s.status === "ERROR");
      const anyRateLimited = configured.some((s) => s.isEnabled && s.status === "RATE_LIMITED");
      const isSkipped = this.skippedProviders.has(provider) && configured.length === 0;
      const firstErr = pSlots.find((s) => s.lastErrorMessage)?.lastErrorMessage ?? "";

      const featureOutcome = this.featureTestResults.get(provider) ?? "NOT TESTED";
      let statusLabel = "NOT CONFIGURED";
      if (configured.length === 0 && isSkipped) {
        statusLabel = "SKIPPED TEMPORARILY";
      } else if (configured.length > 0) {
        if (featureOutcome === "FAIL") statusLabel = "FAIL";
        else if (anyVerified) statusLabel = "PASS";
        else if (anyRateLimited) statusLabel = "BLOCKED";
        else if (anyFailed && activeEnabled.length === 0) statusLabel = "CONFIGURATION FAILED";
        else statusLabel = "PENDING TEST";
      }

      const statusMessage =
        configured.length === 0
          ? isSkipped
            ? `Skipped Temporarily (Not Configured • 0/${cfg.slotCount} slots)`
            : `Not Configured (0/${cfg.slotCount} slots)`
          : activeEnabled.length === 0
            ? `No Active Valid Keys (${configured.length} configured)`
            : anyRateLimited
              ? "Rate Limited / Quota Reached"
              : anyVerified
                ? `Connected & Verified (${activeEnabled.length} active / ${configured.length} configured)`
                : `Configured — Connection Test Required (${activeEnabled.length}/${cfg.slotCount})`;

      providerSummaries[provider] = {
        provider,
        displayName: cfg.displayName,
        priorityRole: cfg.priorityRole,
        defaultModel: this.defaultModels[provider],
        totalSlots: cfg.slotCount,
        configuredCount: configured.length,
        activeEnabledCount: activeEnabled.length,
        isSkippedTemporarily: isSkipped,
        statusMessage,
        isAvailable: activeEnabled.length > 0 && !anyRateLimited,
        lastErrorMessage: firstErr,
      };

      if (configured.length === 0) {
        missingProviders.push({
          provider,
          displayName: cfg.displayName,
          priorityRole: cfg.priorityRole,
          totalSlots: cfg.slotCount,
          nextAvailableSlotId: `${provider.toLowerCase()}_slot_1`,
          usageSummary: cfg.usageSummary,
          keyPrefixHint: cfg.keyPrefixHint,
          isSkippedTemporarily: isSkipped,
        });
      }

      const connectionOutcome = anyVerified ? "PASS" : anyFailed ? "FAIL" : configured.length > 0 ? "PENDING" : "NOT TESTED";
      reportRows.push({
        provider: cfg.displayName,
        providerWireName: provider,
        configuredSlots: `${configured.length}/${cfg.slotCount}`,
        connectionTest: connectionOutcome,
        featureTest: featureOutcome,
        status: statusLabel,
      });
    }

    return {
      primaryProvider: "OPENROUTER",
      secondaryProvider: "GEMINI",
      defaultModels: { ...this.defaultModels },
      slots: publicSlots,
      providerSummaries,
      skippedProviders: Array.from(this.skippedProviders),
      missingProviders,
      configurationReport: reportRows,
      lastUpdatedAt: this.lastUpdatedAt,
    };
  }

  _requireAdmin(actorRole, actionDescription) {
    const upper = String(actorRole ?? "").toUpperCase();
    if (upper !== "ADMIN" && upper !== "PRINCIPAL") {
      return {
        ok: false,
        status: 403,
        code: "FORBIDDEN_ROLE",
        message: `Unauthorized: Only School Administrators or Principal can ${actionDescription}.`,
      };
    }
    return null;
  }

  setOrReplaceKey({ actorRole, actorEmail, slotId, rawApiKey, enabled = true }) {
    const roleErr = this._requireAdmin(actorRole, "add or replace API keys");
    if (roleErr) return roleErr;

    const rec = this.slots.get(slotId);
    if (!rec) {
      return { ok: false, status: 404, code: "UNKNOWN_SLOT", message: `Unknown API key slot: ${slotId}` };
    }

    const cleanKey = String(rawApiKey ?? "").trim();
    const formatCheck = validateApiKeyFormat(rec.provider, cleanKey);
    if (!formatCheck.valid) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_KEY_FORMAT",
        message: formatCheck.message,
      };
    }

    rec.rawPrivateKey = cleanKey;
    rec.isEnabled = enabled !== false;
    rec.status = rec.isEnabled ? "CONFIGURED" : "DISABLED";
    rec.lastErrorMessage = "";
    rec.updatedBy = String(actorEmail || "Admin").trim();
    this.skippedProviders.delete(rec.provider);
    this.lastUpdatedAt = nowFormatted();
    this._saveVaultToDisk();

    return {
      ok: true,
      status: 200,
      slot: this._toMaskedSlot(rec),
      vaultState: this.getPublicMaskedState(),
    };
  }

  setSlotEnabled({ actorRole, actorEmail, slotId, enabled }) {
    const roleErr = this._requireAdmin(actorRole, "enable or disable API key slots");
    if (roleErr) return roleErr;

    const rec = this.slots.get(slotId);
    if (!rec) return { ok: false, status: 404, code: "UNKNOWN_SLOT", message: `Unknown API key slot: ${slotId}` };
    if (!rec.rawPrivateKey) {
      return { ok: false, status: 400, code: "SLOT_NOT_CONFIGURED", message: `${rec.label} is Not Configured.` };
    }

    rec.isEnabled = Boolean(enabled);
    if (!rec.isEnabled) rec.status = "DISABLED";
    else if (rec.status === "DISABLED") rec.status = "CONFIGURED";
    rec.updatedBy = String(actorEmail || "Admin").trim();
    this.lastUpdatedAt = nowFormatted();
    this._saveVaultToDisk();

    return { ok: true, status: 200, slot: this._toMaskedSlot(rec), vaultState: this.getPublicMaskedState() };
  }

  deleteKey({ actorRole, actorEmail, slotId }) {
    const roleErr = this._requireAdmin(actorRole, "delete API keys");
    if (roleErr) return roleErr;

    const rec = this.slots.get(slotId);
    if (!rec) return { ok: false, status: 404, code: "UNKNOWN_SLOT", message: `Unknown API key slot: ${slotId}` };

    rec.rawPrivateKey = "";
    rec.isEnabled = true;
    rec.status = "NOT_CONFIGURED";
    rec.lastTestedAt = "";
    rec.lastErrorMessage = "";
    rec.updatedBy = String(actorEmail || "Admin").trim();
    this.featureTestResults.delete(rec.provider);
    this.lastUpdatedAt = nowFormatted();
    this._saveVaultToDisk();

    return { ok: true, status: 200, slot: this._toMaskedSlot(rec), vaultState: this.getPublicMaskedState() };
  }

  skipProviderTemporarily({ actorRole, provider }) {
    const roleErr = this._requireAdmin(actorRole, "skip provider configuration");
    if (roleErr) return roleErr;

    const clean = String(provider ?? "").trim().toUpperCase();
    if (!ALLOWED_PROVIDERS.includes(clean)) {
      return { ok: false, status: 400, code: "UNKNOWN_PROVIDER", message: `Unknown provider: ${provider}` };
    }
    this.skippedProviders.add(clean);
    this.lastUpdatedAt = nowFormatted();
    this._saveVaultToDisk();
    return { ok: true, status: 200, provider: clean, vaultState: this.getPublicMaskedState() };
  }

  updateDefaultModels({ actorRole, models = {} }) {
    const roleErr = this._requireAdmin(actorRole, "update default AI models");
    if (roleErr) return roleErr;

    for (const provider of ALLOWED_PROVIDERS) {
      if (models[provider] && String(models[provider]).trim()) {
        this.defaultModels[provider] = String(models[provider]).trim();
      }
    }
    this.lastUpdatedAt = nowFormatted();
    this._saveVaultToDisk();
    return { ok: true, status: 200, vaultState: this.getPublicMaskedState() };
  }

  resolveActiveKey(provider) {
    const clean = String(provider ?? "").trim().toUpperCase();
    const candidates = Array.from(this.slots.values())
      .filter((r) => r.provider === clean && r.rawPrivateKey && r.isEnabled && r.status !== "INVALID" && r.status !== "CONFIGURATION_FAILED")
      .sort((a, b) => a.slotNumber - b.slotNumber);
    return candidates[0] ?? null;
  }

  async testSlotConnection({ actorRole, slotId }) {
    const roleErr = this._requireAdmin(actorRole, "test API key connections");
    if (roleErr) return roleErr;

    const rec = this.slots.get(slotId);
    if (!rec) return { ok: false, status: 404, code: "UNKNOWN_SLOT", message: `Unknown API key slot: ${slotId}` };
    if (!rec.rawPrivateKey) {
      return { ok: false, status: 400, code: "SLOT_NOT_CONFIGURED", message: `${rec.label} is Not Configured.` };
    }

    const startMs = Date.now();
    const model = this.defaultModels[rec.provider];
    try {
      let response;
      if (rec.provider === "GROQ") {
        response = await this.fetchImpl("https://api.groq.com/openai/v1/chat/completions", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${rec.rawPrivateKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            model,
            messages: [{ role: "user", content: "Reply with OK." }],
            max_tokens: 12,
          }),
        });
      } else if (rec.provider === "OPENROUTER") {
        response = await this.fetchImpl("https://openrouter.ai/api/v1/chat/completions", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${rec.rawPrivateKey}`,
            "Content-Type": "application/json",
            "HTTP-Referer": "https://englishedge.school",
            "X-Title": "English Edge School App",
          },
          body: JSON.stringify({
            model,
            messages: [{ role: "user", content: "Reply with OK." }],
            max_tokens: 12,
          }),
        });
      } else if (rec.provider === "GEMINI") {
        response = await this.fetchImpl(
          `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(rec.rawPrivateKey)}`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              contents: [{ role: "user", parts: [{ text: "Reply with OK." }] }],
            }),
          },
        );
      } else if (rec.provider === "ELEVENLABS") {
        response = await this.fetchImpl("https://api.elevenlabs.io/v1/voices", {
          method: "GET",
          headers: {
            "xi-api-key": rec.rawPrivateKey,
            Accept: "application/json",
          },
        });
      } else if (rec.provider === "OPENAI") {
        response = await this.fetchImpl("https://api.openai.com/v1/chat/completions", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${rec.rawPrivateKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            model,
            messages: [{ role: "user", content: "Reply with OK." }],
            max_tokens: 12,
          }),
        });
      } else if (rec.provider === "RESEND") {
        response = await this.fetchImpl("https://api.resend.com/domains", {
          method: "GET",
          headers: {
            Authorization: `Bearer ${rec.rawPrivateKey}`,
            Accept: "application/json",
          },
        });
      }

      const latencyMs = Math.max(1, Date.now() - startMs);
      const rawBody = await response.text();
      rec.lastTestedAt = nowFormatted();

      if (response.ok) {
        rec.status = rec.isEnabled ? "ACTIVE" : "DISABLED";
        rec.lastErrorMessage = "";
        this.lastUpdatedAt = nowFormatted();
        this._saveVaultToDisk();
        return {
          ok: true,
          status: 200,
          result: {
            slotId: rec.slotId,
            provider: rec.provider,
            success: true,
            status: rec.status,
            message: `${PROVIDER_CONFIG[rec.provider].displayName} connection verified (HTTP ${response.status}, ${latencyMs}ms).`,
            testedModel: model,
            latencyMs,
            testedAt: rec.lastTestedAt,
          },
          vaultState: this.getPublicMaskedState(),
        };
      }

      const detail = extractSafeErrorDetail(rawBody) || `HTTP ${response.status}`;
      const friendly =
        response.status === 400 || response.status === 401 || response.status === 403
          ? `${PROVIDER_CONFIG[rec.provider].displayName} key invalid or unauthorized (HTTP ${response.status}): ${detail}`
          : response.status === 429
            ? `${PROVIDER_CONFIG[rec.provider].displayName} rate limit or quota reached (HTTP 429): ${detail}`
            : `${PROVIDER_CONFIG[rec.provider].displayName} connection failed (HTTP ${response.status}): ${detail}`;

      rec.status =
        response.status === 400 || response.status === 401 || response.status === 403
          ? "INVALID"
          : response.status === 429
            ? "RATE_LIMITED"
            : "ERROR";
      rec.lastErrorMessage = friendly;
      this.lastUpdatedAt = nowFormatted();
      this._saveVaultToDisk();

      return {
        ok: true,
        status: 200,
        result: {
          slotId: rec.slotId,
          provider: rec.provider,
          success: false,
          status: rec.status,
          message: friendly,
          testedModel: model,
          latencyMs,
          testedAt: rec.lastTestedAt,
        },
        vaultState: this.getPublicMaskedState(),
      };
    } catch (err) {
      const latencyMs = Math.max(1, Date.now() - startMs);
      const errMsg = `${PROVIDER_CONFIG[rec.provider].displayName} connection error: ${err?.message ?? "Network failure"}`;
      rec.lastTestedAt = nowFormatted();
      rec.status = "ERROR";
      rec.lastErrorMessage = errMsg;
      this.lastUpdatedAt = nowFormatted();
      this._saveVaultToDisk();
      return {
        ok: true,
        status: 200,
        result: {
          slotId: rec.slotId,
          provider: rec.provider,
          success: false,
          status: "ERROR",
          message: errMsg,
          testedModel: model,
          latencyMs,
          testedAt: rec.lastTestedAt,
        },
        vaultState: this.getPublicMaskedState(),
      };
    }
  }

  async queryBestAiProvider({ messages, jsonObjectMode = false, maxTokens = 900, temperature = 0.4 }) {
    const groqSlot = this.resolveActiveKey("GROQ");
    const openRouterSlot = this.resolveActiveKey("OPENROUTER");
    const geminiSlot = this.resolveActiveKey("GEMINI");
    const openAiSlot = this.resolveActiveKey("OPENAI");

    if (!groqSlot && !openRouterSlot && !geminiSlot && !openAiSlot) {
      return {
        ok: false,
        status: 503,
        code: "AI_NOT_CONFIGURED",
        message: "AI providers are not configured. Administrator must configure Groq, OpenRouter, or Google Gemini in the API Keys Vault.",
      };
    }

    const groqModels = [
      this.defaultModels.GROQ,
      "llama-3.3-70b-versatile",
      "llama-3.1-8b-instant",
      "meta-llama/llama-4-scout-17b-16e-instruct",
      "meta-llama/llama-4-maverick-17b-128e-instruct",
      "qwen/qwen3-32b",
      "openai/gpt-oss-120b",
      "openai/gpt-oss-20b",
      "moonshotai/kimi-k2-instruct",
      "gemma2-9b-it",
      "llama3-70b-8192",
      "llama3-8b-8192",
      "mixtral-8x7b-32768",
      "deepseek-r1-distill-llama-70b",
      "compound-beta",
    ];
    const openRouterModels = [
      this.defaultModels.OPENROUTER,
      "openai/gpt-4o-mini",
      "openrouter/auto",
      "meta-llama/llama-3.3-70b-instruct:free",
      "google/gemini-2.0-flash-exp:free",
      "google/gemini-2.5-flash",
      "google/gemma-3-27b-it:free",
      "google/gemma-3-12b-it:free",
      "google/gemma-3-4b-it:free",
      "deepseek/deepseek-chat-v3-0324:free",
      "deepseek/deepseek-r1:free",
      "deepseek/deepseek-r1-0528:free",
      "deepseek/deepseek-chat",
      "qwen/qwen3-32b:free",
      "qwen/qwen3-14b:free",
      "qwen/qwen3-8b:free",
      "qwen/qwen-2.5-72b-instruct:free",
      "qwen/qwen-2.5-7b-instruct",
      "mistralai/mistral-small-3.1-24b-instruct:free",
      "mistralai/mistral-7b-instruct:free",
      "mistralai/mistral-nemo:free",
      "meta-llama/llama-3.2-3b-instruct:free",
      "meta-llama/llama-3.1-8b-instruct:free",
      "meta-llama/llama-4-scout:free",
      "meta-llama/llama-4-maverick:free",
      "nvidia/llama-3.1-nemotron-nano-8b-v1:free",
      "microsoft/phi-4",
      "anthropic/claude-3.5-haiku",
      "openai/gpt-4.1-mini",
      "openai/gpt-4.1-nano",
      "cohere/command-r7b-12-2024",
      "nousresearch/hermes-3-llama-3.1-405b:free",
      "openrouter/free",
    ];
    const geminiModels = [this.defaultModels.GEMINI, "gemini-2.5-flash", "gemini-2.0-flash", "gemini-2.0-flash-lite", "gemini-1.5-flash"];
    const openAiModels = [this.defaultModels.OPENAI, "gpt-4o-mini", "gpt-4.1-mini"];

    const uniq = (arr) => Array.from(new Set(arr.filter(Boolean)));
    const stripThink = (s) => String(s ?? "").replace(/<think>[\s\S]*?<\/think>/gi, "").trim();
    const errors = [];

    // 1. GROQ (14 fast fallback models)
    if (groqSlot) {
      let outageCount = 0;
      for (const model of uniq(groqModels)) {
        try {
          const resp = await this.fetchImpl("https://api.groq.com/openai/v1/chat/completions", {
            method: "POST",
            headers: {
              Authorization: `Bearer ${groqSlot.rawPrivateKey}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              model,
              messages,
              max_tokens: Math.min(Math.max(100, Number(maxTokens) || 900), 2500),
              temperature: Math.min(Math.max(0, Number(temperature) ?? 0.4), 1.5),
              ...(jsonObjectMode ? { response_format: { type: "json_object" } } : {}),
            }),
          });
          const bodyText = await resp.text();
          if (resp.ok) {
            const parsed = JSON.parse(bodyText);
            const content = stripThink(parsed?.choices?.[0]?.message?.content);
            if (content) {
              groqSlot.status = "ACTIVE";
              groqSlot.lastTestedAt = nowFormatted();
              groqSlot.lastErrorMessage = "";
              this.featureTestResults.set("GROQ", "PASS");
              this._saveVaultToDisk();
              return { ok: true, status: 200, text: content, provider: `Groq (${model})` };
            }
          } else {
            const detail = extractSafeErrorDetail(bodyText) || `HTTP ${resp.status}`;
            if (errors.length < 6) errors.push(`Groq (${model}) HTTP ${resp.status}: ${detail}`);
            if (resp.status === 401 || resp.status === 403) {
              groqSlot.status = "INVALID";
              groqSlot.lastErrorMessage = `Groq HTTP ${resp.status}: ${detail}`;
              break;
            }
            if (resp.status >= 500) {
              outageCount += 1;
              if (outageCount >= 3) break;
            }
          }
        } catch (err) {
          if (errors.length < 6) errors.push(`Groq (${model}) error: ${err?.message ?? "Network error"}`);
          break;
        }
      }
    }

    // 2. OPENROUTER (32 multi-vendor & free fallback models)
    if (openRouterSlot) {
      let outageCount = 0;
      let skipPaid = false;
      for (const model of uniq(openRouterModels)) {
        if (skipPaid && !model.endsWith(":free") && model !== "openrouter/free") continue;
        try {
          const resp = await this.fetchImpl("https://openrouter.ai/api/v1/chat/completions", {
            method: "POST",
            headers: {
              Authorization: `Bearer ${openRouterSlot.rawPrivateKey}`,
              "Content-Type": "application/json",
              "HTTP-Referer": "https://englishedge.school",
              "X-Title": "English Edge School App",
            },
            body: JSON.stringify({
              model,
              messages,
              max_tokens: Math.min(Math.max(100, Number(maxTokens) || 900), 2500),
              temperature: Math.min(Math.max(0, Number(temperature) ?? 0.4), 1.5),
              ...(jsonObjectMode ? { response_format: { type: "json_object" } } : {}),
            }),
          });
          const bodyText = await resp.text();
          if (resp.ok) {
            const parsed = JSON.parse(bodyText);
            const content = stripThink(parsed?.choices?.[0]?.message?.content);
            if (content) {
              openRouterSlot.status = "ACTIVE";
              openRouterSlot.lastTestedAt = nowFormatted();
              openRouterSlot.lastErrorMessage = "";
              this.featureTestResults.set("OPENROUTER", "PASS");
              this._saveVaultToDisk();
              return { ok: true, status: 200, text: content, provider: `OpenRouter (${model})` };
            }
          } else {
            const detail = extractSafeErrorDetail(bodyText) || `HTTP ${resp.status}`;
            if (errors.length < 6) errors.push(`OpenRouter (${model}) HTTP ${resp.status}: ${detail}`);
            if (resp.status === 401 || resp.status === 403) {
              openRouterSlot.status = "INVALID";
              openRouterSlot.lastErrorMessage = `OpenRouter HTTP ${resp.status}: ${detail}`;
              break;
            }
            if (resp.status === 402) {
              skipPaid = true;
            } else if (resp.status >= 500) {
              outageCount += 1;
              if (outageCount >= 3) break;
            }
          }
        } catch (err) {
          if (errors.length < 6) errors.push(`OpenRouter (${model}) error: ${err?.message ?? "Network error"}`);
          break;
        }
      }
    }

    // 3. GOOGLE GEMINI (4 fallback models)
    if (geminiSlot) {
      const flattenedPrompt = (Array.isArray(messages) ? messages : [])
        .map((m) => `${String(m.role || "user").toUpperCase()}:\n${m.content}`)
        .join("\n\n");
      let outageCount = 0;
      for (const model of uniq(geminiModels)) {
        try {
          const resp = await this.fetchImpl(
            `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(geminiSlot.rawPrivateKey)}`,
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                contents: [{ role: "user", parts: [{ text: flattenedPrompt }] }],
                generationConfig: {
                  temperature: jsonObjectMode ? 0.2 : 0.5,
                  maxOutputTokens: 1200,
                  ...(jsonObjectMode ? { responseMimeType: "application/json" } : {}),
                },
              }),
            },
          );
          const bodyText = await resp.text();
          if (resp.ok) {
            const parsed = JSON.parse(bodyText);
            const parts = parsed?.candidates?.[0]?.content?.parts ?? [];
            const content = stripThink(parts.map((p) => p?.text ?? "").join(""));
            if (content) {
              geminiSlot.status = "ACTIVE";
              geminiSlot.lastTestedAt = nowFormatted();
              geminiSlot.lastErrorMessage = "";
              this.featureTestResults.set("GEMINI", "PASS");
              this._saveVaultToDisk();
              return { ok: true, status: 200, text: content, provider: `Gemini (${model})` };
            }
          } else {
            const detail = extractSafeErrorDetail(bodyText) || `HTTP ${resp.status}`;
            if (errors.length < 6) errors.push(`Gemini (${model}) HTTP ${resp.status}: ${detail}`);
            if (resp.status === 401 || resp.status === 403) {
              geminiSlot.status = "INVALID";
              geminiSlot.lastErrorMessage = `Gemini HTTP ${resp.status}: ${detail}`;
              break;
            }
            if (resp.status >= 500) {
              outageCount += 1;
              if (outageCount >= 3) break;
            }
          }
        } catch (err) {
          if (errors.length < 6) errors.push(`Gemini (${model}) error: ${err?.message ?? "Network error"}`);
          break;
        }
      }
    }

    // 4. DIRECT OPENAI (2 fallback models)
    if (openAiSlot) {
      for (const model of uniq(openAiModels)) {
        try {
          const resp = await this.fetchImpl("https://api.openai.com/v1/chat/completions", {
            method: "POST",
            headers: {
              Authorization: `Bearer ${openAiSlot.rawPrivateKey}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              model,
              messages,
              max_tokens: Math.min(Math.max(100, Number(maxTokens) || 900), 2500),
            }),
          });
          const bodyText = await resp.text();
          if (resp.ok) {
            const parsed = JSON.parse(bodyText);
            const content = stripThink(parsed?.choices?.[0]?.message?.content);
            if (content) {
              openAiSlot.status = "ACTIVE";
              this.featureTestResults.set("OPENAI", "PASS");
              this._saveVaultToDisk();
              return { ok: true, status: 200, text: content, provider: `OpenAI (${model})` };
            }
          } else if (errors.length < 6) {
            errors.push(`OpenAI (${model}) HTTP ${resp.status}`);
          }
        } catch (err) {
          if (errors.length < 6) errors.push(`OpenAI (${model}) error: ${err?.message ?? "Network error"}`);
          break;
        }
      }
    }

    return {
      ok: false,
      status: 502,
      code: "ALL_AI_PROVIDERS_FAILED",
      message: errors.join(" | ") || "AI providers unavailable.",
    };
  }

  async synthesizeSpeech({ text, voiceId = "21m00Tcm4TlvDq8ikWAM", speed = 1.0, modelId }) {
    const slot = this.resolveActiveKey("ELEVENLABS");
    if (!slot) {
      return {
        ok: false,
        status: 503,
        code: "ELEVENLABS_NOT_CONFIGURED",
        message: "ElevenLabs API key is not configured in the Admin API Keys Vault.",
      };
    }
    const cleanText = String(text ?? "").trim();
    if (!cleanText) {
      return { ok: false, status: 400, code: "EMPTY_TEXT", message: "Text is required for speech synthesis." };
    }

    const resp = await this.fetchImpl(`https://api.elevenlabs.io/v1/text-to-speech/${encodeURIComponent(voiceId)}`, {
      method: "POST",
      headers: {
        "xi-api-key": slot.rawPrivateKey,
        Accept: "audio/mpeg",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        text: cleanText.slice(0, 2500),
        model_id: modelId || this.defaultModels.ELEVENLABS,
        voice_settings: {
          stability: 0.55,
          similarity_boost: 0.78,
          style: 0.15,
          use_speaker_boost: true,
          speed: Math.min(Math.max(Number(speed) || 1.0, 0.7), 1.2),
        },
      }),
    });

    if (!resp.ok) {
      const detail = extractSafeErrorDetail(await resp.text()) || `HTTP ${resp.status}`;
      slot.status = resp.status === 401 || resp.status === 403 ? "INVALID" : resp.status === 429 ? "RATE_LIMITED" : "ERROR";
      slot.lastErrorMessage = `ElevenLabs HTTP ${resp.status}: ${detail}`;
      this._saveVaultToDisk();
      return { ok: false, status: resp.status, code: "ELEVENLABS_FAILED", message: slot.lastErrorMessage };
    }

    const audioBytes = new Uint8Array(await resp.arrayBuffer());
    slot.status = "ACTIVE";
    slot.lastErrorMessage = "";
    this.featureTestResults.set("ELEVENLABS", "PASS");
    this._saveVaultToDisk();
    return { ok: true, status: 200, audioBytes };
  }
}
