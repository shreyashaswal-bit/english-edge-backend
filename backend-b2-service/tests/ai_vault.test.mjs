import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createApp } from "../src/app.js";
import { BackendAiKeyVaultService, PROVIDER_CONFIG } from "../src/services/aiKeyVaultService.js";
import { UploadSecurityCodeService } from "../src/services/uploadSecurityService.js";

function createTestConfig() {
  return {
    port: 0,
    b2: {
      endpoint: "https://s3.us-east-005.backblazeb2.com",
      region: "us-east-005",
      bucketName: "english-edge-videos",
      keyId: "",
      applicationKey: "",
      presignedUploadTtlSec: 900,
      presignedPlaybackTtlSec: 300,
    },
    supabase: {
      url: "https://example.supabase.co",
      serviceRoleKey: "test-service-role-key-000",
    },
    staffSessionSigningSecret: "unit-test-vault-encryption-secret-32chars!",
    defaultAudioPrefix: "podcasts",
    defaultVideoPrefix: "videos",
  };
}

function createFakeSupabaseAuthService() {
  return {
    isConfigured: true,
    async authenticateRequest(req, opts = {}) {
      const token = String(req.headers["x-edge-session"] ?? "").trim();
      if (!token) {
        return { ok: false, status: 401, code: "MISSING_TOKEN", message: "Missing session token." };
      }
      if (token === "admin-token") {
        return {
          ok: true,
          actorType: "STAFF",
          staff: {
            id: "staff-admin-1",
            staff_code: "ADM001",
            full_name: "Mrs. Deepti Florence",
            email: "Admin1@gmail.com",
            role: "ADMIN",
            is_active: true,
          },
        };
      }
      if (token === "teacher-token") {
        if (opts.requireAdmin) {
          return { ok: false, status: 403, code: "FORBIDDEN_ADMIN_ONLY", message: "Admin privileges required." };
        }
        return {
          ok: true,
          actorType: "STAFF",
          staff: {
            id: "staff-teacher-1",
            staff_code: "TCH001",
            full_name: "Ms. Anita Sharma",
            email: "teacher@sttheresas.school",
            role: "STAFF",
            is_active: true,
          },
        };
      }
      if (token === "student-token") {
        if (opts.requireStaff || opts.requireAdmin) {
          return { ok: false, status: 403, code: "FORBIDDEN_STAFF_ONLY", message: "Staff privileges required." };
        }
        return {
          ok: true,
          actorType: "STUDENT",
          student: {
            id: "stu-1",
            admission_number: "STS-QA-2026-901",
            full_name: "QA Scholar Aarav Verma",
            class_name: "Class 10",
            section: "Lily",
          },
        };
      }
      return { ok: false, status: 401, code: "INVALID_TOKEN", message: "Invalid session token." };
    },
  };
}

async function startTestServer(app) {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test("Vault initializes 10 Groq, 20 OpenRouter, 10 Gemini, 3 ElevenLabs, 3 OpenAI, 1 Resend slots & encrypts disk storage", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "edge-ai-vault-"));
  const vaultFile = path.join(tmpDir, ".edge-ai-vault.enc");
  const secretKey = "sk-or-v1-supersecret-openrouter-value-9988";

  const vault = new BackendAiKeyVaultService({
    vaultFilePath: vaultFile,
    encryptionSecret: "vault-secret-seed-1234567890",
    env: {},
    persistToDisk: true,
  });

  const initial = vault.getPublicMaskedState();
  assert.equal(initial.slots.filter((s) => s.provider === "GROQ").length, 10);
  assert.equal(initial.slots.filter((s) => s.provider === "OPENROUTER").length, 20);
  assert.equal(initial.slots.filter((s) => s.provider === "GEMINI").length, 10);
  assert.equal(initial.slots.filter((s) => s.provider === "ELEVENLABS").length, 3);
  assert.equal(initial.slots.filter((s) => s.provider === "OPENAI").length, 3);
  assert.equal(initial.slots.filter((s) => s.provider === "RESEND").length, 1);
  assert.ok(initial.slots.every((s) => !s.isConfigured && s.maskedKeyIdentifier === "Not Configured"));
  assert.equal(initial.missingProviders.length, 6);

  const saveRes = vault.setOrReplaceKey({
    actorRole: "ADMIN",
    actorEmail: "Admin1@gmail.com",
    slotId: "openrouter_slot_1",
    rawApiKey: secretKey,
    enabled: true,
  });
  assert.equal(saveRes.ok, true);
  assert.equal(saveRes.slot.maskedKeyIdentifier, "sk-or-v1-••••••••9988");

  // Encrypted disk file must never contain plaintext key
  const encryptedBlob = fs.readFileSync(vaultFile, "utf8");
  assert.equal(encryptedBlob.includes(secretKey), false);

  // Rehydrate a fresh service instance from encrypted disk file
  const reloaded = new BackendAiKeyVaultService({
    vaultFilePath: vaultFile,
    encryptionSecret: "vault-secret-seed-1234567890",
    env: {},
    persistToDisk: true,
  });
  const active = reloaded.resolveActiveKey("OPENROUTER");
  assert.equal(active?.rawPrivateKey, secretKey);
  const reloadedOrSlot = reloaded.getPublicMaskedState().slots.find((s) => s.slotId === "openrouter_slot_1");
  assert.equal(reloadedOrSlot?.maskedKeyIdentifier, "sk-or-v1-••••••••9988");

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("Vault RBAC blocks Teacher & Student, enforces format validation, supports skip, and runs fallback & Resend OTP tests without leaking keys", async () => {
  const fetchCalls = [];
  let failOpenRouterChat = false;

  const mockFetch = async (url, options = {}) => {
    fetchCalls.push({ url: String(url), method: options.method || "GET", headers: options.headers || {}, body: options.body || "" });
    const target = String(url);

    if (target.startsWith("https://openrouter.ai/")) {
      if (failOpenRouterChat) {
        return new Response(JSON.stringify({ error: { message: "OpenRouter upstream 503" } }), {
          status: 503,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify({ choices: [{ message: { content: "READY from OpenRouter" } }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (target.startsWith("https://generativelanguage.googleapis.com/")) {
      return new Response(
        JSON.stringify({
          candidates: [{ finishReason: "STOP", content: { parts: [{ text: "READY from Gemini Fallback" }] } }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (target.startsWith("https://api.elevenlabs.io/v1/voices")) {
      return new Response(JSON.stringify({ voices: [{ voice_id: "21m00Tcm4TlvDq8ikWAM" }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (target.startsWith("https://api.elevenlabs.io/v1/text-to-speech/")) {
      return new Response(new Uint8Array([0x49, 0x44, 0x33, 0x03]), {
        status: 200,
        headers: { "Content-Type": "audio/mpeg" },
      });
    }

    if (target.startsWith("https://api.resend.com/domains")) {
      return new Response(JSON.stringify({ data: [{ name: "resend.dev" }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (target.startsWith("https://api.resend.com/emails")) {
      return new Response(JSON.stringify({ id: "email_test_001" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    return new Response("Not Found", { status: 404 });
  };

  const aiVault = new BackendAiKeyVaultService({
    persistToDisk: false,
    env: {},
    fetchImpl: mockFetch,
  });

  const uploadSecurityCodeService = new UploadSecurityCodeService({
    getResendApiKey: () => aiVault.resolveActiveKey("RESEND")?.rawPrivateKey ?? "",
    fetchImpl: mockFetch,
  });

  const fakeB2 = { isConfigured: false };
  const fakeMigration = {};

  const app = createApp(createTestConfig(), {
    b2Service: fakeB2,
    supabaseService: createFakeSupabaseAuthService(),
    migrationService: fakeMigration,
    aiVaultService: aiVault,
    uploadSecurityCodeService,
    fetchImpl: mockFetch,
  });

  const srv = await startTestServer(app);
  try {
    // 1. Teacher & Student cannot read or modify AI key vault
    const teacherGet = await fetch(`${srv.baseUrl}/api/admin/ai-vault`, {
      headers: { "X-Edge-Session": "teacher-token" },
    });
    assert.equal(teacherGet.status, 403);

    const studentPut = await fetch(`${srv.baseUrl}/api/admin/ai-vault/slots/openrouter_slot_1`, {
      method: "PUT",
      headers: { "X-Edge-Session": "student-token", "Content-Type": "application/json" },
      body: JSON.stringify({ api_key: "sk-or-v1-student-forbidden-123456" }),
    });
    assert.equal(studentPut.status, 403);

    // 2. Reject wrong provider key prefix
    const badFormat = await fetch(`${srv.baseUrl}/api/admin/ai-vault/slots/gemini_slot_1`, {
      method: "PUT",
      headers: { "X-Edge-Session": "admin-token", "Content-Type": "application/json" },
      body: JSON.stringify({ api_key: "sk-or-v1-wrong-provider-key-9999" }),
    });
    assert.equal(badFormat.status, 400);

    // 3. Store keys as Admin & verify raw keys never leak in JSON response
    const orSecret = "sk-or-v1-admin-real-openrouter-7766";
    const gemSecret = "AIzaSyAdminGeminiSecretKey889900";
    const elSecret = "sk_elevenlabs_secret_voice_112233";
    const resendSecret = "re_live_admin_otp_key_5544332211";

    for (const [slotId, key] of [
      ["openrouter_slot_1", orSecret],
      ["gemini_slot_1", gemSecret],
      ["elevenlabs_slot_1", elSecret],
      ["resend_slot_1", resendSecret],
    ]) {
      const putRes = await fetch(`${srv.baseUrl}/api/admin/ai-vault/slots/${slotId}`, {
        method: "PUT",
        headers: { "X-Edge-Session": "admin-token", "Content-Type": "application/json" },
        body: JSON.stringify({ api_key: key, enabled: true }),
      });
      const text = await putRes.text();
      assert.equal(putRes.status, 200);
      assert.equal(text.includes(key), false, "Response must NEVER echo raw private key");
    }

    // 4. Temporary skip for OpenAI does not block other providers
    const skipRes = await fetch(`${srv.baseUrl}/api/admin/ai-vault/providers/OPENAI/skip`, {
      method: "POST",
      headers: { "X-Edge-Session": "admin-token", "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(skipRes.status, 200);
    const skipJson = await skipRes.json();
    assert.ok(skipJson.vaultState.skippedProviders.includes("OPENAI"));

    // 5. Connection test on OpenRouter slot & ElevenLabs slot
    const testOr = await fetch(`${srv.baseUrl}/api/admin/ai-vault/slots/openrouter_slot_1/test`, {
      method: "POST",
      headers: { "X-Edge-Session": "admin-token", "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(testOr.status, 200);
    const testOrJson = await testOr.json();
    assert.equal(testOrJson.result.success, true);

    const testEl = await fetch(`${srv.baseUrl}/api/admin/ai-vault/slots/elevenlabs_slot_1/test`, {
      method: "POST",
      headers: { "X-Edge-Session": "admin-token", "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal((await testEl.json()).result.success, true);

    // 6. Primary OpenRouter -> Secondary Gemini automatic fallback without infinite retries
    failOpenRouterChat = true;
    fetchCalls.length = 0;
    const fallbackTest = await fetch(`${srv.baseUrl}/api/admin/ai-vault/test-fallback`, {
      method: "POST",
      headers: { "X-Edge-Session": "admin-token", "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(fallbackTest.status, 200);
    const fallbackJson = await fallbackTest.json();
    assert.ok(fallbackJson.providerUsed.includes("Gemini"));
    const orCalls = fetchCalls.filter((c) => c.url.includes("openrouter.ai")).length;
    assert.ok(orCalls >= 1 && orCalls <= 3, `Expected bounded OpenRouter outage retries (1..3), got ${orCalls}`);
    assert.equal(fetchCalls.filter((c) => c.url.includes("generativelanguage.googleapis.com")).length, 1);

    // 7. Authenticated Student can use AI Chat & TTS Proxy without seeing API keys
    failOpenRouterChat = false;
    const studentChat = await fetch(`${srv.baseUrl}/api/ai/chat`, {
      method: "POST",
      headers: { "X-Edge-Session": "student-token", "Content-Type": "application/json" },
      body: JSON.stringify({ messages: [{ role: "user", content: "Hello Tutor" }] }),
    });
    assert.equal(studentChat.status, 200);
    const studentChatJson = await studentChat.json();
    assert.equal(studentChatJson.text, "READY from OpenRouter");

    const studentTts = await fetch(`${srv.baseUrl}/api/ai/tts`, {
      method: "POST",
      headers: { "X-Edge-Session": "student-token", "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Welcome to English Edge." }),
    });
    assert.equal(studentTts.status, 200);
    assert.equal(studentTts.headers.get("content-type"), "audio/mpeg");

    // 8. Controlled Resend OTP test sends to fixed admin email while returning only masked email
    const otpRes = await fetch(`${srv.baseUrl}/api/admin/ai-vault/resend/test-otp`, {
      method: "POST",
      headers: { "X-Edge-Session": "admin-token", "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(otpRes.status, 200);
    const otpJson = await otpRes.json();
    assert.equal(otpJson.delivered, true);
    assert.equal(otpJson.maskedRecoveryEmail, "sh********@gmail.com");
    assert.equal(JSON.stringify(otpJson).includes("shreyashaswal@gmail.com"), false);

    // Verify configuration report reflects PASS & SKIPPED TEMPORARILY statuses
    const finalReport = otpJson.vaultState.configurationReport;
    assert.equal(finalReport.find((r) => r.providerWireName === "OPENROUTER").status, "PASS");
    assert.equal(finalReport.find((r) => r.providerWireName === "GEMINI").status, "PASS");
    assert.equal(finalReport.find((r) => r.providerWireName === "RESEND").status, "PASS");
    assert.equal(finalReport.find((r) => r.providerWireName === "OPENAI").status, "SKIPPED TEMPORARILY");
  } finally {
    await srv.close();
  }
});

test("Vault configuration metadata covers exact slot counts for all 6 providers", () => {
  assert.equal(PROVIDER_CONFIG.GROQ.slotCount, 10);
  assert.equal(PROVIDER_CONFIG.OPENROUTER.slotCount, 20);
  assert.equal(PROVIDER_CONFIG.GEMINI.slotCount, 10);
  assert.equal(PROVIDER_CONFIG.ELEVENLABS.slotCount, 3);
  assert.equal(PROVIDER_CONFIG.OPENAI.slotCount, 3);
  assert.equal(PROVIDER_CONFIG.RESEND.slotCount, 1);
});
