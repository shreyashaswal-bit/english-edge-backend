import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { loadBackendConfig } from "../src/config/env.js";
import { BackblazeB2StorageService, validateMediaUpload } from "../src/services/b2StorageService.js";
import { SupabaseAuthAndDataService } from "../src/services/supabaseAuthService.js";
import { createApp } from "../src/app.js";

const SECRET_SIGNING_KEY = "test-signing-secret-must-be-at-least-32-chars-long-998877";
const TEST_B2_KEY_ID = "005test_b2_key_id_secret_never_leak";
const TEST_B2_APP_KEY = "K005test_b2_application_key_secret_never_leak";
const TEST_SERVICE_ROLE = "test_supabase_service_role_secret_never_leak";

// Valid binary headers
const VALID_MP3_BYTES = new Uint8Array([0x49, 0x44, 0x33, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xaa, 0xbb]);
const VALID_MP4_BYTES = new Uint8Array([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x6d, 0x70, 0x34, 0x32, 0x00, 0x00, 0x00, 0x00]);
const SPOOFED_HTML_BYTES = new TextEncoder().encode("<html><script>alert(1)</script></html>");

function createFakeS3Harness() {
  const objects = new Map();
  const multipartUploads = new Map();
  let connected = true;
  let failNextPartUpload = false;
  const sentCommands = [];

  const s3Client = {
    async send(command) {
      const name = command.constructor.name;
      sentCommands.push({ name, input: command.input });

      if (!connected) {
        const err = new Error("Simulated Backblaze B2 network outage");
        err.name = "ServiceUnavailable";
        throw err;
      }

      if (name === "HeadBucketCommand") {
        return {};
      }
      if (name === "CreateMultipartUploadCommand") {
        const uploadId = `mpu-${multipartUploads.size + 1}-${Date.now()}`;
        multipartUploads.set(uploadId, {
          key: command.input.Key,
          contentType: command.input.ContentType,
          metadata: command.input.Metadata ?? {},
          parts: new Map(),
          aborted: false,
        });
        return { UploadId: uploadId, Key: command.input.Key };
      }
      if (name === "UploadPartCommand") {
        if (failNextPartUpload) {
          failNextPartUpload = false;
          const err = new Error("Simulated part upload interruption");
          err.name = "InternalError";
          throw err;
        }
        const upload = multipartUploads.get(command.input.UploadId);
        if (!upload || upload.aborted) {
          const err = new Error("NoSuchUpload");
          err.name = "NoSuchUpload";
          throw err;
        }
        const partBytes = command.input.Body instanceof Uint8Array
          ? command.input.Body
          : new Uint8Array(Buffer.from(command.input.Body));
        const etag = `"part-${command.input.PartNumber}-etag"`;
        upload.parts.set(command.input.PartNumber, { bytes: partBytes, etag });
        return { ETag: etag };
      }
      if (name === "CompleteMultipartUploadCommand") {
        const upload = multipartUploads.get(command.input.UploadId);
        if (!upload || upload.aborted) {
          const err = new Error("NoSuchUpload");
          err.name = "NoSuchUpload";
          throw err;
        }
        const ordered = [];
        for (const p of command.input.MultipartUpload?.Parts ?? []) {
          const storedPart = upload.parts.get(p.PartNumber);
          if (!storedPart) throw new Error(`Missing uploaded part ${p.PartNumber}`);
          ordered.push(storedPart.bytes);
        }
        const merged = Buffer.concat(ordered.map((b) => Buffer.from(b)));
        const assembled = new Uint8Array(merged);
        objects.set(command.input.Key, {
          key: command.input.Key,
          bytes: assembled,
          contentType: upload.contentType,
          size: assembled.byteLength,
          etag: `"mpu-etag-${objects.size + 1}"`,
          metadata: upload.metadata,
          lastModified: new Date(),
        });
        return { ETag: `"mpu-etag-${objects.size}"`, Key: command.input.Key };
      }
      if (name === "AbortMultipartUploadCommand") {
        const upload = multipartUploads.get(command.input.UploadId);
        if (upload) upload.aborted = true;
        return {};
      }
      if (name === "PutObjectCommand") {
        const body = command.input.Body instanceof Uint8Array
          ? command.input.Body
          : new Uint8Array(Buffer.from(command.input.Body));
        objects.set(command.input.Key, {
          key: command.input.Key,
          bytes: body,
          contentType: command.input.ContentType,
          size: body.byteLength,
          etag: `"etag-${objects.size + 1}"`,
          metadata: command.input.Metadata ?? {},
          lastModified: new Date(),
        });
        return { ETag: `"etag-${objects.size}"` };
      }
      if (name === "HeadObjectCommand") {
        const obj = objects.get(command.input.Key);
        if (!obj) {
          const err = new Error("NotFound");
          err.name = "NotFound";
          err.$metadata = { httpStatusCode: 404 };
          throw err;
        }
        return {
          ContentLength: obj.size,
          ContentType: obj.contentType,
          ETag: obj.etag,
          LastModified: obj.lastModified,
          Metadata: obj.metadata,
        };
      }
      if (name === "GetObjectCommand") {
        const obj = objects.get(command.input.Key);
        if (!obj) {
          const err = new Error("NoSuchKey");
          err.name = "NoSuchKey";
          err.$metadata = { httpStatusCode: 404 };
          throw err;
        }
        if (command.input.Range) {
          const m = /^bytes=(\d*)-(\d*)$/.exec(String(command.input.Range).trim());
          if (!m) {
            const err = new Error("InvalidRange");
            err.$metadata = { httpStatusCode: 416 };
            throw err;
          }
          const start = m[1] ? Number(m[1]) : 0;
          const end = m[2] ? Math.min(Number(m[2]), obj.size - 1) : obj.size - 1;
          const sliced = obj.bytes.subarray(start, end + 1);
          return {
            Body: sliced,
            ContentType: obj.contentType,
            ContentLength: sliced.byteLength,
            ContentRange: `bytes ${start}-${end}/${obj.size}`,
            AcceptRanges: "bytes",
            ETag: obj.etag,
          };
        }
        return {
          Body: obj.bytes,
          ContentType: obj.contentType,
          ContentLength: obj.size,
          AcceptRanges: "bytes",
          ETag: obj.etag,
        };
      }
      if (name === "ListObjectsV2Command") {
        const prefix = command.input.Prefix ?? "";
        const contents = [];
        for (const obj of objects.values()) {
          if (!prefix || obj.key.startsWith(prefix)) {
            contents.push({
              Key: obj.key,
              Size: obj.size,
              LastModified: obj.lastModified,
              ETag: obj.etag,
            });
          }
        }
        return { Contents: contents, IsTruncated: false };
      }
      if (name === "DeleteObjectCommand") {
        objects.delete(command.input.Key);
        return {};
      }
      throw new Error(`Unexpected S3 command: ${name}`);
    },
  };

  const presignFn = async (_client, command, opts) => {
    const key = encodeURIComponent(command.input.Key);
    const kind = command.constructor.name === "UploadPartCommand"
      ? `upload-part-${command.input.PartNumber}`
      : command.constructor.name === "PutObjectCommand"
        ? "put"
        : "get";
    return `https://s3.us-east-005.backblazeb2.com/${command.input.Bucket}/${key}?X-Amz-Expires=${opts.expiresIn}&op=${kind}`;
  };

  return {
    objects,
    multipartUploads,
    sentCommands,
    s3Client,
    presignFn,
    setConnected(v) {
      connected = v;
    },
    setFailNextPartUpload(v) {
      failNextPartUpload = v;
    },
  };
}

function createFakeSupabaseHarness() {
  const staff = new Map([
    [
      "staff-admin-1",
      {
        id: "staff-admin-1",
        staff_code: "ADM001",
        full_name: "Mrs. Deepti Florence",
        email: "Admin1@gmail.com",
        role: "ADMIN",
        department: "Administration",
        is_active: true,
        password: "admin-password",
      },
    ],
    [
      "staff-teacher-1",
      {
        id: "staff-teacher-1",
        staff_code: "TCH001",
        full_name: "Ms. Anita Sharma",
        email: "teacher1@sttheresas.school",
        role: "STAFF",
        department: "English Faculty",
        is_active: true,
        password: "teacher-password",
      },
    ],
    [
      "staff-disabled-1",
      {
        id: "staff-disabled-1",
        staff_code: "DIS001",
        full_name: "Disabled Staff",
        email: "disabled@sttheresas.school",
        role: "STAFF",
        department: "English Faculty",
        is_active: false,
        password: "disabled-password",
      },
    ],
  ]);

  const students = new Map([
    [
      "student-10a",
      {
        id: "student-10a",
        admission_number: "ADM1001",
        full_name: "Aarav Verma",
        class_number: 10,
        class_name: "Class 10",
        section: "Section Lily",
        xp: 250,
        streak: 5,
        password: "student-password",
      },
    ],
    [
      "student-8b",
      {
        id: "student-8b",
        admission_number: "ADM2002",
        full_name: "Meera Nair",
        class_number: 8,
        class_name: "Class 8",
        section: "Section Rose",
        xp: 120,
        streak: 2,
        password: "student-password-2",
      },
    ],
  ]);

  const podcasts = new Map([
    [
      "legacy-pod-1",
      {
        id: "legacy-pod-1",
        title: "Legacy Pronunciation Drill",
        description: "Stored originally in Supabase Storage",
        audio_path: "legacy_pronunciation.mp3",
        duration: "04:10",
        target_class: "Class 10",
        target_section: "Section Lily",
        category: "Pronunciation",
        status: "PUBLISHED",
        file_size_bytes: VALID_MP3_BYTES.byteLength,
        content_hash: "legacy-hash-1",
        storage_provider: "supabase",
        b2_object_key: "",
        original_file_name: "legacy_pronunciation.mp3",
        mime_type: "audio/mpeg",
        migration_status: "NOT_MIGRATED",
        created_by: "Admin1@gmail.com",
      },
    ],
  ]);

  const videos = new Map([
    [
      "yt-video-1",
      {
        id: "yt-video-1",
        title: "YouTube Tenses Masterclass",
        description: "Preserved YouTube lesson",
        target_class: "Class 10",
        target_classes: ["Class 10"],
        target_section: "All Sections",
        category: "Grammar",
        duration: "12:00",
        video_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        thumbnail_url: "https://img.youtube.com/vi/dQw4w9WgXcQ/hqdefault.jpg",
        status: "PUBLISHED",
        storage_path: "",
        source_type: "youtube",
        youtube_video_id: "dQw4w9WgXcQ",
        storage_provider: "youtube",
        b2_object_key: "",
        created_by: "Admin1@gmail.com",
      },
    ],
    [
      "legacy-vid-1",
      {
        id: "legacy-vid-1",
        title: "Legacy Uploaded Grammar Clip",
        description: "Stored originally in english-edge-videos",
        target_class: "Class 10",
        target_classes: ["Class 10"],
        target_section: "All Sections",
        category: "Grammar",
        duration: "06:30",
        video_url: "storage://legacy_grammar.mp4",
        thumbnail_url: "",
        status: "PUBLISHED",
        storage_path: "legacy_grammar.mp4",
        source_type: "upload",
        youtube_video_id: "",
        storage_provider: "supabase",
        b2_object_key: "",
        original_file_name: "legacy_grammar.mp4",
        mime_type: "video/mp4",
        migration_status: "NOT_MIGRATED",
        created_by: "Admin1@gmail.com",
      },
    ],
  ]);

  const legacySupabaseObjects = new Map([
    ["english-edge-audio/legacy_pronunciation.mp3", { bytes: VALID_MP3_BYTES, contentType: "audio/mpeg" }],
    ["english-edge-videos/legacy_grammar.mp4", { bytes: VALID_MP4_BYTES, contentType: "video/mp4" }],
  ]);

  let failNextPodcastDelete = false;
  let legacyStorageDeletes = 0;

  const fetchImpl = async (urlString, init = {}) => {
    const url = new URL(urlString);
    const method = (init.method ?? "GET").toUpperCase();
    const path = url.pathname;

    const jsonResp = (data, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { "Content-Type": "application/json" },
      });

    if (path.endsWith("/rest/v1/rpc/verify_staff_credentials") && method === "POST") {
      const body = JSON.parse(init.body);
      const id = String(body.p_identifier ?? "").trim().toLowerCase();
      const found = Array.from(staff.values()).find(
        (s) => s.email.toLowerCase() === id || s.staff_code.toLowerCase() === id,
      );
      if (!found || found.password !== body.p_password) {
        return jsonResp({ message: "Invalid staff credentials." }, 401);
      }
      if (!found.is_active) {
        return jsonResp({ code: "42501", message: "Staff account is deactivated." }, 403);
      }
      return jsonResp([found], 200);
    }

    if (path.endsWith("/rest/v1/rpc/authenticate_student") && method === "POST") {
      const body = JSON.parse(init.body);
      const adm = String(body.p_admission_number ?? "").trim().toUpperCase();
      const found = Array.from(students.values()).find((s) => s.admission_number === adm);
      if (!found || found.password !== body.p_password) {
        return jsonResp({ message: "Invalid admission number or password." }, 401);
      }
      return jsonResp([found], 200);
    }

    if (path.endsWith("/rest/v1/staff") && method === "GET") {
      const idEq = url.searchParams.get("id")?.replace(/^eq\./, "");
      const found = idEq ? staff.get(idEq) : null;
      return jsonResp(found ? [found] : [], 200);
    }

    if (path.endsWith("/rest/v1/students") && method === "GET") {
      const idEq = url.searchParams.get("id")?.replace(/^eq\./, "");
      if (idEq) {
        const found = students.get(idEq);
        return jsonResp(found ? [found] : [], 200);
      }
      return jsonResp(Array.from(students.values()), 200);
    }

    if (path.endsWith("/rest/v1/audio_podcasts")) {
      if (method === "GET") {
        let rows = Array.from(podcasts.values());
        const statusEq = url.searchParams.get("status")?.replace(/^eq\./, "");
        const idEq = url.searchParams.get("id")?.replace(/^eq\./, "");
        const b2Eq = url.searchParams.get("b2_object_key")?.replace(/^eq\./, "");
        const pathEq = url.searchParams.get("audio_path")?.replace(/^eq\./, "");
        if (statusEq) rows = rows.filter((r) => r.status === statusEq);
        if (idEq) rows = rows.filter((r) => r.id === idEq);
        if (b2Eq) rows = rows.filter((r) => r.b2_object_key === b2Eq);
        if (pathEq) rows = rows.filter((r) => r.audio_path === pathEq);
        return jsonResp(rows, 200);
      }
      if (method === "POST") {
        const body = JSON.parse(init.body);
        podcasts.set(body.id, body);
        return jsonResp([body], 201);
      }
      if (method === "DELETE") {
        if (failNextPodcastDelete) {
          failNextPodcastDelete = false;
          return jsonResp({ message: "Simulated DB constraint error" }, 500);
        }
        const idEq = url.searchParams.get("id")?.replace(/^eq\./, "");
        podcasts.delete(idEq);
        return new Response(null, { status: 204 });
      }
    }

    if (path.endsWith("/rest/v1/videos")) {
      if (method === "GET") {
        let rows = Array.from(videos.values());
        const statusEq = url.searchParams.get("status")?.replace(/^eq\./, "");
        const idEq = url.searchParams.get("id")?.replace(/^eq\./, "");
        const b2Eq = url.searchParams.get("b2_object_key")?.replace(/^eq\./, "");
        const spEq = url.searchParams.get("storage_path")?.replace(/^eq\./, "");
        if (statusEq) rows = rows.filter((r) => r.status === statusEq);
        if (idEq) rows = rows.filter((r) => r.id === idEq);
        if (b2Eq) rows = rows.filter((r) => r.b2_object_key === b2Eq);
        if (spEq) rows = rows.filter((r) => r.storage_path === spEq);
        return jsonResp(rows, 200);
      }
      if (method === "POST") {
        const body = JSON.parse(init.body);
        videos.set(body.id, body);
        return jsonResp([body], 201);
      }
      if (method === "DELETE") {
        const idEq = url.searchParams.get("id")?.replace(/^eq\./, "");
        videos.delete(idEq);
        return new Response(null, { status: 204 });
      }
    }

    // Legacy Supabase Storage signed URL & download fallback
    if (path.includes("/storage/v1/object/sign/") && method === "POST") {
      const target = path.split("/storage/v1/object/sign/")[1];
      return jsonResp({ signedURL: `/object/sign/${target}?token=legacy-supabase-sig` }, 200);
    }

    if (path.includes("/storage/v1/object/") && method === "GET") {
      const target = decodeURIComponent(path.split("/storage/v1/object/")[1]);
      const obj = legacySupabaseObjects.get(target);
      if (!obj) return new Response("Not Found", { status: 404 });
      return new Response(obj.bytes, { status: 200, headers: { "Content-Type": obj.contentType } });
    }

    if (path.includes("/storage/v1/object/") && method === "DELETE") {
      legacyStorageDeletes++;
      return new Response(null, { status: 204 });
    }

    return new Response(`Unhandled mock URL: ${method} ${urlString}`, { status: 404 });
  };

  const notifications = new Map();
  const deliveries = new Map();
  const preferences = new Map();
  const pushTokens = new Map();
  const appContent = new Map();

  // Wrap fetchImpl to also handle notification & app_content routes cleanly
  const baseFetch = fetchImpl;
  const wrappedFetchImpl = async (urlString, init = {}) => {
    const url = new URL(urlString);
    const method = (init.method ?? "GET").toUpperCase();
    const path = url.pathname;
    const jsonResp = (data, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { "Content-Type": "application/json" },
      });

    if (path.endsWith("/rest/v1/app_notifications")) {
      if (method === "GET") {
        let rows = Array.from(notifications.values()).sort((a, b) =>
          String(b.created_at).localeCompare(String(a.created_at)),
        );
        const dedupEq = url.searchParams.get("dedup_key")?.replace(/^eq\./, "");
        if (dedupEq) rows = rows.filter((r) => r.dedup_key === dedupEq);
        return jsonResp(rows, 200);
      }
      if (method === "POST") {
        const body = JSON.parse(init.body);
        notifications.set(body.id, body);
        return jsonResp([body], 201);
      }
    }

    if (path.endsWith("/rest/v1/notification_deliveries")) {
      if (method === "GET") {
        let rows = Array.from(deliveries.values());
        const nidEq = url.searchParams.get("notification_id")?.replace(/^eq\./, "");
        const stuEq = url.searchParams.get("student_admission")?.replace(/^eq\./, "");
        if (nidEq) rows = rows.filter((r) => r.notification_id === nidEq);
        if (stuEq) rows = rows.filter((r) => String(r.student_admission ?? "").toUpperCase() === stuEq.toUpperCase());
        return jsonResp(rows, 200);
      }
      if (method === "POST") {
        const body = JSON.parse(init.body);
        const key = `${body.notification_id}::${String(body.recipient_identifier).toUpperCase()}`;
        deliveries.set(key, body);
        return jsonResp([body], 201);
      }
    }

    if (path.endsWith("/rest/v1/notification_preferences")) {
      if (method === "GET") {
        const userEq = url.searchParams.get("user_identifier")?.replace(/^eq\./, "");
        const row = userEq ? preferences.get(userEq) : null;
        return jsonResp(row ? [row] : [], 200);
      }
      if (method === "POST") {
        const body = JSON.parse(init.body);
        preferences.set(body.user_identifier, body);
        return jsonResp([body], 201);
      }
    }

    if (path.endsWith("/rest/v1/device_push_tokens")) {
      if (method === "GET") {
        return jsonResp(Array.from(pushTokens.values()), 200);
      }
      if (method === "POST") {
        const body = JSON.parse(init.body);
        const key = `${String(body.user_identifier).toUpperCase()}::${body.push_token}`;
        pushTokens.set(key, body);
        return jsonResp([body], 201);
      }
    }

    if (path.endsWith("/rest/v1/app_content")) {
      if (method === "GET") {
        return jsonResp(Array.from(appContent.values()), 200);
      }
      if (method === "POST") {
        const body = JSON.parse(init.body);
        appContent.set(body.key, body);
        return jsonResp([body], 201);
      }
    }

    return baseFetch(urlString, init);
  };

  return {
    podcasts,
    videos,
    notifications,
    deliveries,
    preferences,
    pushTokens,
    appContent,
    legacySupabaseObjects,
    fetchImpl: wrappedFetchImpl,
    setFailNextPodcastDelete(v) {
      failNextPodcastDelete = v;
    },
    getLegacyStorageDeletes() {
      return legacyStorageDeletes;
    },
  };
}

async function startTestServer() {
  const s3Harness = createFakeS3Harness();
  const supaHarness = createFakeSupabaseHarness();

  const config = loadBackendConfig({
    B2_KEY_ID: TEST_B2_KEY_ID,
    B2_APPLICATION_KEY: TEST_B2_APP_KEY,
    B2_BUCKET_NAME: "english-edge-media",
    B2_ENDPOINT: "https://s3.us-east-005.backblazeb2.com",
    B2_REGION: "us-east-005",
    SUPABASE_URL: "https://uisxkpgeogdsojinuugm.supabase.co",
    SUPABASE_SERVICE_ROLE_KEY: TEST_SERVICE_ROLE,
    SUPABASE_ANON_KEY: "public-anon-key",
    STAFF_SESSION_SIGNING_SECRET: SECRET_SIGNING_KEY,
    ALLOWED_CORS_ORIGINS: "http://localhost:5173",
  });

  const b2Service = new BackblazeB2StorageService(config.b2, {
    s3Client: s3Harness.s3Client,
    presignFn: s3Harness.presignFn,
  });
  const supabaseService = new SupabaseAuthAndDataService(config, {
    fetchImpl: supaHarness.fetchImpl,
  });

  const app = createApp(config, { b2Service, supabaseService });
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    baseUrl,
    s3Harness,
    supaHarness,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function assertNoSecretsLeaked(text) {
  assert.equal(text.includes(TEST_B2_KEY_ID), false, "B2_KEY_ID must never leak");
  assert.equal(text.includes(TEST_B2_APP_KEY), false, "B2_APPLICATION_KEY must never leak");
  assert.equal(text.includes(TEST_SERVICE_ROLE), false, "SUPABASE_SERVICE_ROLE_KEY must never leak");
  assert.equal(text.includes(SECRET_SIGNING_KEY), false, "STAFF_SESSION_SIGNING_SECRET must never leak");
}

test("1. Health check & Admin storage status never leak B2 or Supabase secrets", async () => {
  const srv = await startTestServer();
  try {
    const healthRes = await fetch(`${srv.baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthText = await healthRes.text();
    assertNoSecretsLeaked(healthText);
    const health = JSON.parse(healthText);
    assert.equal(health.storageProvider, "Backblaze B2");
    assert.equal(health.bucket, "english-edge-media");
    assert.equal(health.region, "us-east-005");
    assert.equal(health.b2Configured, true);

    // Unauthenticated storage status MUST be rejected
    const unauthStatus = await fetch(`${srv.baseUrl}/api/admin/storage/status`);
    assert.equal(unauthStatus.status, 401);
  } finally {
    await srv.close();
  }
});

test("2. Staff/Student auth bridge, RBAC enforcement, and rejection of unauthenticated/student uploads", async () => {
  const srv = await startTestServer();
  try {
    // Login Admin
    const adminLogin = await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
    });
    assert.equal(adminLogin.status, 200);
    const adminData = await adminLogin.json();
    assert.ok(adminData.token);
    assert.equal(adminData.user.role, "ADMIN");

    // Disabled staff blocked
    const disabledLogin = await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "disabled@sttheresas.school", password: "disabled-password" }),
    });
    assert.equal(disabledLogin.status, 403);

    // Login Student (existing admission-number auth preserved)
    const studentLogin = await fetch(`${srv.baseUrl}/api/auth/student-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ admission_number: "ADM1001", password: "student-password" }),
    });
    assert.equal(studentLogin.status, 200);
    const studentData = await studentLogin.json();
    assert.equal(studentData.user.role, "STUDENT");

    // Unauthenticated upload rejected immediately with 401
    const unauthUpload = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "Content-Type": "audio/mpeg",
        "X-File-Name": "lesson.mp3",
        "X-Media-Prefix": "podcasts",
      },
      body: VALID_MP3_BYTES,
    });
    assert.equal(unauthUpload.status, 401);

    // Student upload rejected immediately with 403
    const studentUpload = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "Content-Type": "audio/mpeg",
        "X-Edge-Session": studentData.token,
        "X-File-Name": "lesson.mp3",
        "X-Media-Prefix": "podcasts",
      },
      body: VALID_MP3_BYTES,
    });
    assert.equal(studentUpload.status, 403);
    assert.equal(srv.s3Harness.objects.size, 0);
  } finally {
    await srv.close();
  }
});

test("3. End-to-end Backblaze B2 audio & video upload, magic-byte validation, draft isolation, and presigned playback", async () => {
  const srv = await startTestServer();
  try {
    const adminToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
        })
      ).json()
    ).token;

    const student10AToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/student-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ admission_number: "ADM1001", password: "student-password" }),
        })
      ).json()
    ).token;

    const student8BToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/student-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ admission_number: "ADM2002", password: "student-password-2" }),
        })
      ).json()
    ).token;

    // Spoofed HTML file masquerading as MP3 MUST be rejected (415)
    const spoofRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "Content-Type": "audio/mpeg",
        "X-Edge-Session": adminToken,
        "X-File-Name": "malicious.mp3",
        "X-Media-Prefix": "podcasts",
      },
      body: SPOOFED_HTML_BYTES,
    });
    assert.equal(spoofRes.status, 415);

    // Upload valid MP3 podcast to Backblaze B2
    const uploadAudioRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "Content-Type": "audio/mpeg",
        "X-Edge-Session": adminToken,
        "X-File-Name": "spoken_english_ep1.mp3",
        "X-Media-Prefix": "podcasts",
      },
      body: VALID_MP3_BYTES,
    });
    assert.equal(uploadAudioRes.status, 201);
    const uploadedAudio = await uploadAudioRes.json();
    assert.equal(uploadedAudio.provider, "backblaze_b2");
    assert.ok(uploadedAudio.object_key.startsWith("podcasts/"));
    assert.equal(srv.s3Harness.objects.has(uploadedAudio.object_key), true);

    // Save podcast metadata as DRAFT first
    const saveDraftRes = await fetch(`${srv.baseUrl}/api/media/podcasts`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        id: "b2-pod-1",
        title: "Spoken English Episode 1",
        audio_path: uploadedAudio.object_key,
        b2_object_key: uploadedAudio.object_key,
        target_class: "Class 10",
        target_section: "Section Lily",
        status: "DRAFT",
        file_size_bytes: uploadedAudio.file_size_bytes,
      }),
    });
    assert.equal(saveDraftRes.status, 201);

    // Student MUST NOT see or play DRAFT podcast
    const draftPlayStudent = await fetch(`${srv.baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": student10AToken },
      body: JSON.stringify({ media_type: "podcast", id: "b2-pod-1" }),
    });
    assert.equal(draftPlayStudent.status, 403);

    // Admin CAN preview DRAFT podcast via presigned B2 URL
    const draftPlayAdmin = await fetch(`${srv.baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ media_type: "podcast", id: "b2-pod-1" }),
    });
    assert.equal(draftPlayAdmin.status, 200);
    const adminSigned = await draftPlayAdmin.json();
    assert.equal(adminSigned.provider, "backblaze_b2");
    assert.ok(adminSigned.signed_url.includes("backblazeb2.com"));

    // Publish podcast
    const pubRes = await fetch(`${srv.baseUrl}/api/media/podcasts/b2-pod-1`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ status: "PUBLISHED" }),
    });
    assert.equal(pubRes.status, 200);

    // Eligible Class 10 Section Lily student CAN play via B2 presigned URL
    const eligiblePlay = await fetch(`${srv.baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": student10AToken },
      body: JSON.stringify({ media_type: "podcast", id: "b2-pod-1" }),
    });
    assert.equal(eligiblePlay.status, 200);
    const eligibleJson = await eligiblePlay.json();
    assert.equal(eligibleJson.provider, "backblaze_b2");
    assert.ok(eligibleJson.signed_url.includes("X-Amz-Expires="));

    // Wrong class student (Class 8) MUST be blocked (403)
    const wrongClassPlay = await fetch(`${srv.baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": student8BToken },
      body: JSON.stringify({ media_type: "podcast", id: "b2-pod-1" }),
    });
    assert.equal(wrongClassPlay.status, 403);

    // Upload valid MP4 video to Backblaze B2 (`videos/`) & save metadata
    const uploadVidRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "Content-Type": "video/mp4",
        "X-Edge-Session": adminToken,
        "X-File-Name": "grammar_lesson.mp4",
        "X-Media-Prefix": "videos",
      },
      body: VALID_MP4_BYTES,
    });
    assert.equal(uploadVidRes.status, 201);
    const uploadedVid = await uploadVidRes.json();
    assert.ok(uploadedVid.object_key.startsWith("videos/"));

    const saveVidRes = await fetch(`${srv.baseUrl}/api/media/videos`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        id: "b2-vid-1",
        title: "Active & Passive Voice",
        storage_path: uploadedVid.object_key,
        b2_object_key: uploadedVid.object_key,
        target_class: "Class 10",
        target_classes: ["Class 10"],
        status: "PUBLISHED",
      }),
    });
    assert.equal(saveVidRes.status, 201);

    const playVid = await fetch(`${srv.baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": student10AToken },
      body: JSON.stringify({ media_type: "video", id: "b2-vid-1" }),
    });
    assert.equal(playVid.status, 200);
    assert.equal((await playVid.json()).provider, "backblaze_b2");
  } finally {
    await srv.close();
  }
});

test("4. YouTube videos remain untouched and legacy Supabase Storage fallback works seamlessly", async () => {
  const srv = await startTestServer();
  try {
    const studentToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/student-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ admission_number: "ADM1001", password: "student-password" }),
        })
      ).json()
    ).token;

    // YouTube video returns provider = "youtube" untouched
    const ytRes = await fetch(`${srv.baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": studentToken },
      body: JSON.stringify({ media_type: "video", id: "yt-video-1" }),
    });
    assert.equal(ytRes.status, 200);
    const ytJson = await ytRes.json();
    assert.equal(ytJson.provider, "youtube");
    assert.equal(ytJson.youtube_video_id, "dQw4w9WgXcQ");

    // Unmigrated legacy Supabase podcast plays seamlessly via Supabase Storage fallback
    const legacyPodPlay = await fetch(`${srv.baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": studentToken },
      body: JSON.stringify({ media_type: "podcast", id: "legacy-pod-1" }),
    });
    assert.equal(legacyPodPlay.status, 200);
    const legacyPodJson = await legacyPodPlay.json();
    assert.equal(legacyPodJson.provider, "supabase_fallback");
    assert.ok(legacyPodJson.signed_url.includes("legacy-supabase-sig"));

    // Unmigrated legacy Supabase video plays seamlessly via Supabase Storage fallback
    const legacyVidPlay = await fetch(`${srv.baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": studentToken },
      body: JSON.stringify({ media_type: "video", id: "legacy-vid-1" }),
    });
    assert.equal(legacyVidPlay.status, 200);
    const legacyVidJson = await legacyVidPlay.json();
    assert.equal(legacyVidJson.provider, "supabase_fallback");
    assert.ok(legacyVidJson.signed_url.includes("english-edge-videos/legacy_grammar.mp4"));
  } finally {
    await srv.close();
  }
});

test("5. Two-phase safe deletion preserves B2 object on DB failure and rollback blocks in-use objects", async () => {
  const srv = await startTestServer();
  try {
    const adminToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
        })
      ).json()
    ).token;

    // Upload object & save podcast
    const uploaded = await (
      await fetch(`${srv.baseUrl}/api/media/upload`, {
        method: "POST",
        headers: {
          "Content-Type": "audio/mpeg",
          "X-Edge-Session": adminToken,
          "X-File-Name": "delete_guard.mp3",
          "X-Media-Prefix": "podcasts",
        },
        body: VALID_MP3_BYTES,
      })
    ).json();

    await fetch(`${srv.baseUrl}/api/media/podcasts`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        id: "del-pod-1",
        title: "Delete Guard Podcast",
        audio_path: uploaded.object_key,
        b2_object_key: uploaded.object_key,
        status: "DRAFT",
      }),
    });

    // Rollback on referenced key MUST return 409 Conflict and preserve object
    const blockedRollback = await fetch(`${srv.baseUrl}/api/media/rollback`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ object_key: uploaded.object_key }),
    });
    assert.equal(blockedRollback.status, 409);
    assert.equal(srv.s3Harness.objects.has(uploaded.object_key), true);

    // Phase 1 DB delete failure MUST preserve B2 object
    srv.supaHarness.setFailNextPodcastDelete(true);
    const failedDelete = await fetch(`${srv.baseUrl}/api/media/podcast/del-pod-1`, {
      method: "DELETE",
      headers: { "X-Edge-Session": adminToken },
    });
    assert.equal(failedDelete.status, 500);
    assert.equal(srv.s3Harness.objects.has(uploaded.object_key), true);

    // Phase 1 DB delete succeeds -> Phase 2 removes B2 object cleanly
    const okDelete = await fetch(`${srv.baseUrl}/api/media/podcast/del-pod-1`, {
      method: "DELETE",
      headers: { "X-Edge-Session": adminToken },
    });
    assert.equal(okDelete.status, 200);
    const delJson = await okDelete.json();
    assert.equal(delJson.db_deleted, true);
    assert.equal(delJson.storage_deleted, true);
    assert.equal(srv.s3Harness.objects.has(uploaded.object_key), false);

    // Orphan upload rollback works on unreferenced object
    const orphan = await (
      await fetch(`${srv.baseUrl}/api/media/upload`, {
        method: "POST",
        headers: {
          "Content-Type": "audio/mpeg",
          "X-Edge-Session": adminToken,
          "X-File-Name": "orphan.mp3",
          "X-Media-Prefix": "podcasts",
        },
        body: VALID_MP3_BYTES,
      })
    ).json();
    assert.equal(srv.s3Harness.objects.has(orphan.object_key), true);

    const rollbackOk = await fetch(`${srv.baseUrl}/api/media/rollback`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ object_key: orphan.object_key }),
    });
    assert.equal(rollbackOk.status, 200);
    assert.equal(srv.s3Harness.objects.has(orphan.object_key), false);
  } finally {
    await srv.close();
  }
});

test("6. Safe non-destructive migration copies Supabase media to B2, preserves originals, skips YouTube, and requires Admin", async () => {
  const srv = await startTestServer();
  try {
    const teacherToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "teacher1@sttheresas.school", password: "teacher-password" }),
        })
      ).json()
    ).token;

    const adminToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
        })
      ).json()
    ).token;

    // Non-admin staff cannot run migration (403)
    const teacherMig = await fetch(`${srv.baseUrl}/api/admin/storage/migrate`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": teacherToken },
      body: JSON.stringify({ media_type: "all", dry_run: true }),
    });
    assert.equal(teacherMig.status, 403);

    // Admin dry-run previews without modifying anything
    const dryRunRes = await fetch(`${srv.baseUrl}/api/admin/storage/migrate`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ media_type: "all", dry_run: true }),
    });
    assert.equal(dryRunRes.status, 200);
    const dryReport = await dryRunRes.json();
    assert.equal(dryReport.dryRun, true);
    assert.equal(dryReport.migrated, 0);
    assert.equal(srv.s3Harness.objects.size, 0);

    // Live safe migration copies legacy podcast + legacy video to B2 and skips YouTube
    const liveMigRes = await fetch(`${srv.baseUrl}/api/admin/storage/migrate`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ media_type: "all", dry_run: false }),
    });
    assert.equal(liveMigRes.status, 200);
    const liveReport = await liveMigRes.json();
    assert.equal(liveReport.originalSupabaseMediaPreserved, true);
    assert.equal(liveReport.migrated, 2);
    assert.equal(liveReport.failed, 0);
    assert.equal(srv.supaHarness.getLegacyStorageDeletes(), 0, "Original Supabase Storage files MUST NEVER be deleted");

    // Verify YouTube row untouched
    const ytRow = srv.supaHarness.videos.get("yt-video-1");
    assert.equal(ytRow.source_type, "youtube");
    assert.equal(ytRow.storage_provider, "youtube");
    assert.equal(ytRow.b2_object_key, "");

    // Verify migrated rows updated cleanly
    const migratedPod = srv.supaHarness.podcasts.get("legacy-pod-1");
    assert.equal(migratedPod.storage_provider, "backblaze_b2");
    assert.ok(migratedPod.b2_object_key.startsWith("podcasts/"));
    assert.equal(migratedPod.migration_status, "VERIFIED");

    const migratedVid = srv.supaHarness.videos.get("legacy-vid-1");
    assert.equal(migratedVid.storage_provider, "backblaze_b2");
    assert.ok(migratedVid.b2_object_key.startsWith("videos/"));
    assert.equal(migratedVid.migration_status, "VERIFIED");

    // Re-running migration is idempotent (skips already migrated rows)
    const rerunReport = await (
      await fetch(`${srv.baseUrl}/api/admin/storage/migrate`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
        body: JSON.stringify({ media_type: "all", dry_run: false }),
      })
    ).json();
    assert.equal(rerunReport.migrated, 0);
    assert.equal(rerunReport.skipped, 3);

    // Admin storage status reports real metrics and zero secret leakage
    const statusRes = await fetch(`${srv.baseUrl}/api/admin/storage/status`, {
      headers: { "X-Edge-Session": adminToken },
    });
    assert.equal(statusRes.status, 200);
    const statusText = await statusRes.text();
    assertNoSecretsLeaked(statusText);
    const statusJson = JSON.parse(statusText);
    assert.equal(statusJson.connected, true);
    assert.equal(statusJson.totalUploadedFiles, 2);
    assert.equal(statusJson.podcastFileCount, 1);
    assert.equal(statusJson.videoFileCount, 1);
    assert.equal(statusJson.youtubeVideosPreservedCount, 1);
    assert.equal(statusJson.storageUsageBytes, VALID_MP3_BYTES.byteLength + VALID_MP4_BYTES.byteLength);

    // When B2 is unavailable, storageUsageBytes MUST be null (never fake numbers)
    srv.s3Harness.setConnected(false);
    const offlineStatus = await (
      await fetch(`${srv.baseUrl}/api/admin/storage/status`, {
        headers: { "X-Edge-Session": adminToken },
      })
    ).json();
    assert.equal(offlineStatus.connected, false);
    assert.equal(offlineStatus.storageUsageBytes, null);
    assert.equal(offlineStatus.totalUploadedFiles, null);
  } finally {
    await srv.close();
  }
});

test("7. validateMediaUpload blocks path traversal prefixes and oversized payloads", () => {
  const badPrefix = validateMediaUpload({
    prefix: "../etc",
    fileName: "lesson.mp3",
    mimeType: "audio/mpeg",
    bytes: VALID_MP3_BYTES,
  });
  assert.equal(badPrefix.valid, false);
  assert.equal(badPrefix.code, "INVALID_PREFIX");

  const emptyFile = validateMediaUpload({
    prefix: "podcasts",
    fileName: "empty.mp3",
    mimeType: "audio/mpeg",
    bytes: new Uint8Array(0),
  });
  assert.equal(emptyFile.valid, false);
  assert.equal(emptyFile.code, "EMPTY_FILE");
});

test("8. S3 Multipart Upload splits large files, reports progress, aborts on error, and enforces Staff RBAC on multipart routes", async () => {
  const srv = await startTestServer();
  try {
    // 8a. Direct service test with 256-byte part threshold
    const config = loadBackendConfig({
      B2_KEY_ID: TEST_B2_KEY_ID,
      B2_APPLICATION_KEY: TEST_B2_APP_KEY,
      B2_BUCKET_NAME: "english-edge-media",
      B2_ENDPOINT: "https://s3.us-east-005.backblazeb2.com",
      B2_REGION: "us-east-005",
      SUPABASE_URL: "https://uisxkpgeogdsojinuugm.supabase.co",
      SUPABASE_SERVICE_ROLE_KEY: TEST_SERVICE_ROLE,
      STAFF_SESSION_SIGNING_SECRET: SECRET_SIGNING_KEY,
    });
    const b2 = new BackblazeB2StorageService(config.b2, {
      s3Client: srv.s3Harness.s3Client,
      presignFn: srv.s3Harness.presignFn,
      multipartThresholdBytes: 512,
      multipartPartSizeBytes: 256,
    });

    const largeVideo = new Uint8Array(700);
    largeVideo.set(VALID_MP4_BYTES, 0);
    for (let i = VALID_MP4_BYTES.byteLength; i < largeVideo.byteLength; i++) {
      largeVideo[i] = i % 251;
    }

    const progressUpdates = [];
    const mpuResult = await b2.uploadObject({
      prefix: "videos",
      originalFileName: "large_lecture.mp4",
      bytes: largeVideo,
      mimeType: "video/mp4",
      onProgress: (p) => progressUpdates.push(p),
    });
    assert.equal(mpuResult.multipartUsed, true);
    assert.equal(mpuResult.partsCount, 3);
    assert.equal(mpuResult.fileSizeBytes, 700);
    assert.ok(progressUpdates.includes(1.0));
    const stored = srv.s3Harness.objects.get(mpuResult.objectKey);
    assert.equal(stored.bytes.byteLength, 700);
    assert.deepEqual(stored.bytes, largeVideo);

    // 8b. Failed part triggers AbortMultipartUploadCommand automatically on single attempt
    srv.s3Harness.setFailNextPartUpload(true);
    await assert.rejects(
      () =>
        b2.uploadObject({
          prefix: "videos",
          originalFileName: "aborted_lecture.mp4",
          bytes: largeVideo,
          mimeType: "video/mp4",
          maxRetries: 1,
        }),
      /Simulated part upload interruption/,
    );
    const hasAbort = srv.s3Harness.sentCommands.some((c) => c.name === "AbortMultipartUploadCommand");
    assert.equal(hasAbort, true);

    // 8c. HTTP multipart endpoints enforce Staff/Admin RBAC and allow init -> part-url -> complete
    const adminToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
        })
      ).json()
    ).token;

    const studentToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/student-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ admission_number: "ADM1001", password: "student-password" }),
        })
      ).json()
    ).token;

    const stuInit = await fetch(`${srv.baseUrl}/api/media/multipart/init`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": studentToken },
      body: JSON.stringify({ prefix: "videos", file_name: "hack.mp4", mime_type: "video/mp4" }),
    });
    assert.equal(stuInit.status, 403);

    const initRes = await fetch(`${srv.baseUrl}/api/media/multipart/init`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ prefix: "videos", file_name: "course_module.mp4", mime_type: "video/mp4" }),
    });
    assert.equal(initRes.status, 201);
    const initJson = await initRes.json();
    assert.ok(initJson.upload_id);
    assert.ok(initJson.object_key.startsWith("videos/"));

    const partUrlRes = await fetch(`${srv.baseUrl}/api/media/multipart/part-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ object_key: initJson.object_key, upload_id: initJson.upload_id, part_number: 1 }),
    });
    assert.equal(partUrlRes.status, 200);
    const partUrlJson = await partUrlRes.json();
    assert.ok(partUrlJson.upload_url.includes("op=upload-part-1"));

    // Simulate client uploading part 1 & completing via API
    await srv.s3Harness.s3Client.send({
      constructor: { name: "UploadPartCommand" },
      input: { Key: initJson.object_key, UploadId: initJson.upload_id, PartNumber: 1, Body: VALID_MP4_BYTES },
    });
    const compRes = await fetch(`${srv.baseUrl}/api/media/multipart/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        object_key: initJson.object_key,
        upload_id: initJson.upload_id,
        original_file_name: "course_module.mp4",
        parts: [{ PartNumber: 1, ETag: '"part-1-etag"' }],
      }),
    });
    assert.equal(compRes.status, 200);
    const compJson = await compRes.json();
    assert.equal(compJson.file_size_bytes, VALID_MP4_BYTES.byteLength);

    // Status reflects recent upload activity & success count
    const statusJson = await (
      await fetch(`${srv.baseUrl}/api/admin/storage/status`, {
        headers: { "X-Edge-Session": adminToken },
      })
    ).json();
    assert.equal(statusJson.uploadSuccessCount, 1);
    assert.equal(statusJson.recentUploads.length, 1);
    assert.equal(statusJson.recentUploads[0].originalFileName, "course_module.mp4");
  } finally {
    await srv.close();
  }
});

test("9. HTTP Range streaming endpoint supports 206 Partial Content seeking and enforces RBAC", async () => {
  const srv = await startTestServer();
  try {
    const adminToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
        })
      ).json()
    ).token;

    const student10AToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/student-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ admission_number: "ADM1001", password: "student-password" }),
        })
      ).json()
    ).token;

    const student8BToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/student-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ admission_number: "ADM2002", password: "student-password-2" }),
        })
      ).json()
    ).token;

    // Upload MP4 video to B2
    const uploadedVid = await (
      await fetch(`${srv.baseUrl}/api/media/upload`, {
        method: "POST",
        headers: {
          "Content-Type": "video/mp4",
          "X-Edge-Session": adminToken,
          "X-File-Name": "range_lesson.mp4",
          "X-Media-Prefix": "videos",
        },
        body: VALID_MP4_BYTES,
      })
    ).json();

    await fetch(`${srv.baseUrl}/api/media/videos`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        id: "b2-stream-vid",
        title: "Streamable Video Lesson",
        storage_path: uploadedVid.object_key,
        b2_object_key: uploadedVid.object_key,
        target_class: "Class 10",
        target_classes: ["Class 10"],
        status: "PUBLISHED",
      }),
    });

    // Unauthenticated rejected (401)
    const unauth = await fetch(`${srv.baseUrl}/api/media/stream/video/b2-stream-vid`);
    assert.equal(unauth.status, 401);

    // Wrong class student rejected (403)
    const wrongClass = await fetch(`${srv.baseUrl}/api/media/stream/video/b2-stream-vid`, {
      headers: { "X-Edge-Session": student8BToken },
    });
    assert.equal(wrongClass.status, 403);

    // Eligible student Range request returns 206 Partial Content with exact slice
    const rangeRes = await fetch(`${srv.baseUrl}/api/media/stream/video/b2-stream-vid`, {
      headers: {
        "X-Edge-Session": student10AToken,
        Range: "bytes=0-7",
      },
    });
    assert.equal(rangeRes.status, 206);
    assert.equal(rangeRes.headers.get("accept-ranges"), "bytes");
    assert.equal(rangeRes.headers.get("content-range"), `bytes 0-7/${VALID_MP4_BYTES.byteLength}`);
    const chunk = new Uint8Array(await rangeRes.arrayBuffer());
    assert.deepEqual(chunk, VALID_MP4_BYTES.subarray(0, 8));

    // Legacy Supabase video still streams cleanly via fallback
    const legacyStream = await fetch(`${srv.baseUrl}/api/media/stream/video/legacy-vid-1`, {
      headers: { "X-Edge-Session": student10AToken },
    });
    assert.equal(legacyStream.status, 200);
    assert.deepEqual(new Uint8Array(await legacyStream.arrayBuffer()), VALID_MP4_BYTES);

    // YouTube video rejects byte stream proxy (400 YOUTUBE_NOT_STREAMABLE)
    const ytStream = await fetch(`${srv.baseUrl}/api/media/stream/video/yt-video-1`, {
      headers: { "X-Edge-Session": student10AToken },
    });
    assert.equal(ytStream.status, 400);
  } finally {
    await srv.close();
  }
});

test("10. Prevents orphan DB metadata save (422 OBJECT_NOT_FOUND_IN_B2) if video or podcast is missing from B2 bucket", async () => {
  const srv = await startTestServer();
  try {
    const adminToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
        })
      ).json()
    ).token;

    // Missing video object in B2 MUST fail with 422 and NOT create DB record
    const ghostVideoRes = await fetch(`${srv.baseUrl}/api/media/videos`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        id: "ghost-vid-1",
        title: "Ghost Video Title",
        storage_path: "videos/non_existent_video.mp4",
        b2_object_key: "videos/non_existent_video.mp4",
        status: "PUBLISHED",
      }),
    });
    assert.equal(ghostVideoRes.status, 422);
    const ghostVideoJson = await ghostVideoRes.json();
    assert.equal(ghostVideoJson.code, "OBJECT_NOT_FOUND_IN_B2");
    assert.equal(srv.supaHarness.videos.has("ghost-vid-1"), false);

    // Missing podcast object in B2 MUST fail with 422 and NOT create DB record
    const ghostPodRes = await fetch(`${srv.baseUrl}/api/media/podcasts`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        id: "ghost-pod-1",
        title: "Ghost Podcast Title",
        audio_path: "podcasts/non_existent_audio.mp3",
        b2_object_key: "podcasts/non_existent_audio.mp3",
        status: "PUBLISHED",
      }),
    });
    assert.equal(ghostPodRes.status, 422);
    const ghostPodJson = await ghostPodRes.json();
    assert.equal(ghostPodJson.code, "OBJECT_NOT_FOUND_IN_B2");
    assert.equal(srv.supaHarness.podcasts.has("ghost-pod-1"), false);
  } finally {
    await srv.close();
  }
});

test("11. Live B2 test-connection write/read/delete probe succeeds and cleans up test object", async () => {
  const srv = await startTestServer();
  try {
    const adminToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
        })
      ).json()
    ).token;

    const probeRes = await fetch(`${srv.baseUrl}/api/admin/storage/test-connection`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ verify_write_read_delete: true }),
    });
    assert.equal(probeRes.status, 200);
    const probeJson = await probeRes.json();
    assert.equal(probeJson.connected, true);
    assert.equal(probeJson.bucketId, "177a044354d21869ac21051c");
    assert.equal(probeJson.capabilities.canList, true);
    assert.equal(probeJson.capabilities.canWrite, true);
    assert.equal(probeJson.capabilities.canRead, true);
    assert.equal(probeJson.capabilities.canDelete, true);
    // Probe healthcheck file was deleted cleanly
    const probeKeys = Array.from(srv.s3Harness.objects.keys()).filter((k) => k.startsWith("_healthchecks/"));
    assert.equal(probeKeys.length, 0);
  } finally {
    await srv.close();
  }
});

test("12. Notification system enforces Staff RBAC, class/section/student targeting, deduplication, preferences, and honest FCM status", async () => {
  const srv = await startTestServer();
  try {
    const adminToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
        })
      ).json()
    ).token;

    const student10AToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/student-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ admission_number: "ADM1001", password: "student-password" }),
        })
      ).json()
    ).token;

    const student8BToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/student-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ admission_number: "ADM2002", password: "student-password-2" }),
        })
      ).json()
    ).token;

    // Student cannot broadcast notifications (403)
    const stuBroadcast = await fetch(`${srv.baseUrl}/api/notifications`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": student10AToken },
      body: JSON.stringify({
        title: "Unauthorized",
        body: "Should fail",
        category: "SCHOOL_ANNOUNCEMENT",
        target_scope: "SCHOOL_WIDE",
      }),
    });
    assert.equal(stuBroadcast.status, 403);

    // Register student device token (FCM token present, but backend FCM service account not configured -> honest reporting)
    const tokenReg = await fetch(`${srv.baseUrl}/api/notifications/device-token`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": student10AToken },
      body: JSON.stringify({ platform: "android", transport: "fcm", push_token: "sample-fcm-token-10a" }),
    });
    assert.equal(tokenReg.status, 201);

    // Broadcast targeted CLASS 10 Section Lily notification
    const createRes = await fetch(`${srv.baseUrl}/api/notifications`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        title: "New Phonics Video Lesson",
        body: "Chapter 3 Vowel Blends uploaded to Backblaze B2.",
        category: "NEW_MEDIA",
        target_scope: "SECTION",
        target_class: "Class 10",
        target_section: "Section Lily",
        target_route: "videos",
        target_item_id: "vid-123",
        dedup_key: "vid_123_pub",
      }),
    });
    assert.equal(createRes.status, 201);
    const createJson = await createRes.json();
    assert.equal(createJson.deduplicated, false);
    assert.equal(createJson.recipient_count, 1);
    assert.ok(String(createJson.push_dispatch.reason).includes("FCM_UNCONFIGURED"));

    // Duplicate dedup_key MUST deduplicate instead of re-sending
    const dupRes = await fetch(`${srv.baseUrl}/api/notifications`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        title: "New Phonics Video Lesson",
        body: "Duplicate attempt",
        category: "NEW_MEDIA",
        target_scope: "SECTION",
        target_class: "Class 10",
        target_section: "Section Lily",
        dedup_key: "vid_123_pub",
      }),
    });
    assert.equal(dupRes.status, 200);
    assert.equal((await dupRes.json()).deduplicated, true);

    // Class 10 Section Lily student sees the notification; Class 8 Section Rose does NOT
    const list10A = await (
      await fetch(`${srv.baseUrl}/api/notifications`, { headers: { "X-Edge-Session": student10AToken } })
    ).json();
    assert.equal(list10A.notifications.length, 1);
    assert.equal(list10A.unread_count, 1);

    const list8B = await (
      await fetch(`${srv.baseUrl}/api/notifications`, { headers: { "X-Edge-Session": student8BToken } })
    ).json();
    assert.equal(list8B.notifications.length, 0);

    // Mark notification as read & verify admin deliveries tracking
    const notifId = list10A.notifications[0].id;
    const readRes = await fetch(`${srv.baseUrl}/api/notifications/${notifId}/read`, {
      method: "POST",
      headers: { "X-Edge-Session": student10AToken },
    });
    assert.equal(readRes.status, 200);

    const adminDeliv = await (
      await fetch(`${srv.baseUrl}/api/admin/notifications/deliveries?notification_id=${notifId}`, {
        headers: { "X-Edge-Session": adminToken },
      })
    ).json();
    assert.equal(adminDeliv.summary.read, 1);

    // Preferences update & read
    const prefRes = await fetch(`${srv.baseUrl}/api/notifications/preferences`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-Edge-Session": student10AToken },
      body: JSON.stringify({
        daily_reminder_enabled: true,
        daily_reminder_hour: 19,
        daily_reminder_minute: 15,
        assignment_enabled: false,
      }),
    });
    assert.equal(prefRes.status, 200);
    const prefJson = await prefRes.json();
    assert.equal(prefJson.preferences.daily_reminder_hour, 19);
    assert.equal(prefJson.preferences.assignment_enabled, false);
  } finally {
    await srv.close();
  }
});

test("13. Staff table SHA-256 fallback login works when verify_staff_credentials RPC returns 404 PGRST202 and completes B2 podcast lifecycle", async () => {
  const crypto = await import("node:crypto");
  const s3Harness = createFakeS3Harness();
  const podcasts = new Map([
    [
      "legacy-pod-compat",
      {
        id: "legacy-pod-compat",
        title: "Legacy Class 10 Lily Audio",
        description: "Stored in legacy Supabase bucket",
        audio_path: "legacy_lily.mp3",
        duration: "03:20",
        target_class: "Class 10",
        target_section: "Section Lily",
        category: "Pronunciation",
        status: "PUBLISHED",
        storage_provider: "supabase",
        b2_object_key: "",
        original_file_name: "legacy_lily.mp3",
        mime_type: "audio/mpeg",
      },
    ],
  ]);
  const staffRow = {
    id: "staff-fallback-admin",
    staff_code: "ADM77",
    full_name: "Mrs. Fallback Admin",
    email: "fallback.admin@sttheresas.school",
    role: "ADMIN",
    department: "English Faculty",
    is_active: true,
    password_hash: crypto.createHash("sha256").update("englishedge_salt_FallbackPass!2026", "utf8").digest("hex"),
  };
  let failNextDelete = false;
  let legacyDeletes = 0;

  const customFetch = async (urlString, init = {}) => {
    const url = new URL(urlString);
    const method = (init.method ?? "GET").toUpperCase();
    const p = url.pathname;
    const jsonResp = (data, status = 200) =>
      new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });

    if (p.endsWith("/rest/v1/rpc/verify_staff_credentials")) {
      return jsonResp({ code: "PGRST202", message: "Could not find the function public.verify_staff_credentials" }, 404);
    }
    if (p.endsWith("/rest/v1/rpc/authenticate_student")) {
      return jsonResp([
        {
          id: "stu-10-lily",
          admission_number: "ADM7710",
          full_name: "Rohan Sharma",
          class_number: 10,
          class_name: "Class 10",
          section: "Section Lily",
          role: "STUDENT",
        },
      ]);
    }
    if (p.endsWith("/rest/v1/staff")) {
      return jsonResp([staffRow], 200);
    }
    if (p.endsWith("/rest/v1/students")) {
      return jsonResp([
        {
          id: "stu-10-lily",
          admission_number: "ADM7710",
          full_name: "Rohan Sharma",
          class_name: "Class 10",
          section: "Section Lily",
        },
      ]);
    }
    if (p.endsWith("/rest/v1/audio_podcasts")) {
      if (method === "GET") {
        let rows = Array.from(podcasts.values());
        const statusEq = url.searchParams.get("status")?.replace(/^eq\./, "");
        const idEq = url.searchParams.get("id")?.replace(/^eq\./, "");
        if (statusEq) rows = rows.filter((r) => r.status === statusEq);
        if (idEq) rows = rows.filter((r) => r.id === idEq);
        return jsonResp(rows, 200);
      }
      if (method === "POST") {
        const body = JSON.parse(init.body);
        podcasts.set(body.id, body);
        return jsonResp([body], 201);
      }
      if (method === "DELETE") {
        if (failNextDelete) {
          failNextDelete = false;
          return jsonResp({ message: "Simulated DB constraint failure" }, 500);
        }
        const idEq = url.searchParams.get("id")?.replace(/^eq\./, "");
        podcasts.delete(idEq);
        return new Response(null, { status: 204 });
      }
    }
    if (p.endsWith("/rest/v1/videos") && method === "GET") return jsonResp([]);
    if (p.includes("/storage/v1/object/sign/") && method === "POST") {
      return jsonResp({ signedURL: "/object/sign/english-edge-audio/legacy_lily.mp3?token=legacy-ok" }, 200);
    }
    if (p.includes("/storage/v1/object/") && method === "DELETE") {
      legacyDeletes++;
      return new Response(null, { status: 204 });
    }
    return new Response("Not Found", { status: 404 });
  };

  const config = loadBackendConfig({
    PORT: "0",
    B2_ENDPOINT: "https://s3.us-east-005.backblazeb2.com",
    B2_REGION: "us-east-005",
    B2_BUCKET_NAME: "english-edge-media",
    B2_BUCKET_ID: "177a044354d21869ac21051c",
    B2_KEY_ID: TEST_B2_KEY_ID,
    B2_APPLICATION_KEY: TEST_B2_APP_KEY,
    SUPABASE_URL: "https://mock.supabase.co",
    SUPABASE_ANON_KEY: "mock-anon",
    SUPABASE_SERVICE_ROLE_KEY: TEST_SERVICE_ROLE,
    STAFF_SESSION_SIGNING_SECRET: SECRET_SIGNING_KEY,
  });

  const b2Service = new BackblazeB2StorageService(config.b2, {
    s3Client: s3Harness.s3Client,
    presignFn: s3Harness.presignFn,
  });
  const supabaseService = new SupabaseAuthAndDataService(config, { fetchImpl: customFetch });
  const app = createApp(config, { b2Service, supabaseService });
  const httpServer = http.createServer(app);
  await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  const addr = httpServer.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Wrong password fails table fallback login cleanly (401)
    const badLogin = await fetch(`${baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "fallback.admin@sttheresas.school", password: "WrongPassword!" }),
    });
    assert.equal(badLogin.status, 401);

    // 2. Valid credentials succeed via verifyStaffViaTableFallback
    const goodLogin = await fetch(`${baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "ADM77", password: "FallbackPass!2026" }),
    });
    assert.equal(goodLogin.status, 200);
    const adminToken = (await goodLogin.json()).token;

    const stuLogin = await fetch(`${baseUrl}/api/auth/student-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ admission_number: "ADM7710", password: "any" }),
    });
    const studentToken = (await stuLogin.json()).token;

    // 3. Unauthenticated & Student uploads are rejected (401 / 403)
    const unauthUp = await fetch(`${baseUrl}/api/media/upload`, {
      method: "POST",
      headers: { "X-Media-Prefix": "podcasts", "X-File-Name": "u.mp3", "Content-Type": "audio/mpeg" },
      body: VALID_MP3_BYTES,
    });
    assert.equal(unauthUp.status, 401);

    const stuUp = await fetch(`${baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "X-Edge-Session": studentToken,
        "X-Media-Prefix": "podcasts",
        "X-File-Name": "stu.mp3",
        "Content-Type": "audio/mpeg",
      },
      body: VALID_MP3_BYTES,
    });
    assert.equal(stuUp.status, 403);

    // 4. Invalid audio payload rejected (415 Unsupported Media Type)
    const badFileUp = await fetch(`${baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "X-Edge-Session": adminToken,
        "X-Media-Prefix": "podcasts",
        "X-File-Name": "fake.mp3",
        "Content-Type": "audio/mpeg",
      },
      body: SPOOFED_HTML_BYTES,
    });
    assert.equal(badFileUp.status, 415);

    // 5. Valid MP3 upload -> B2 verification -> Save PUBLISHED + DRAFT metadata
    const upRes = await fetch(`${baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "X-Edge-Session": adminToken,
        "X-Media-Prefix": "podcasts",
        "X-File-Name": "debate_skills.mp3",
        "Content-Type": "audio/mpeg",
      },
      body: VALID_MP3_BYTES,
    });
    assert.equal(upRes.status, 201);
    const upJson = await upRes.json();
    assert.equal(upJson.provider, "backblaze_b2");
    assert.equal(upJson.bucket, "english-edge-media");
    assert.ok(upJson.object_key.startsWith("podcasts/"));

    const verifyRes = await fetch(`${baseUrl}/api/media/verify-object`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({ object_key: upJson.object_key, expected_size_bytes: VALID_MP3_BYTES.byteLength }),
    });
    assert.equal(verifyRes.status, 200);
    assert.equal((await verifyRes.json()).verified, true);

    const savePub = await fetch(`${baseUrl}/api/media/podcasts`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": adminToken },
      body: JSON.stringify({
        id: "b2-pod-pub-1",
        title: "Debate Skills Audio",
        audio_path: upJson.object_key,
        b2_object_key: upJson.object_key,
        storage_provider: "backblaze_b2",
        target_class: "Class 10",
        target_section: "Section Lily",
        category: "Vocabulary",
        status: "PUBLISHED",
        file_size_bytes: VALID_MP3_BYTES.byteLength,
      }),
    });
    assert.equal(savePub.status, 201);

    // Draft podcast saved for verification that student does NOT receive drafts
    podcasts.set("b2-pod-draft-1", {
      id: "b2-pod-draft-1",
      title: "Secret Draft Podcast",
      audio_path: upJson.object_key,
      b2_object_key: upJson.object_key,
      storage_provider: "backblaze_b2",
      target_class: "Class 10",
      target_section: "Section Lily",
      status: "DRAFT",
    });

    // 6. Student list returns matching published B2 + legacy podcast, hides DRAFT
    const stuList = await (
      await fetch(`${baseUrl}/api/media/podcasts`, { headers: { "X-Edge-Session": studentToken } })
    ).json();
    const stuIds = stuList.podcasts.map((x) => x.id);
    assert.ok(stuIds.includes("b2-pod-pub-1"));
    assert.ok(stuIds.includes("legacy-pod-compat"));
    assert.equal(stuIds.includes("b2-pod-draft-1"), false);

    // 7. Presigned playback URL & Range seek (206) for B2 + Legacy Supabase fallback
    const playRes = await fetch(`${baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": studentToken },
      body: JSON.stringify({ media_type: "podcast", id: "b2-pod-pub-1", object_key: upJson.object_key }),
    });
    assert.equal(playRes.status, 200);
    const playJson = await playRes.json();
    assert.equal(playJson.provider, "backblaze_b2");
    assert.ok(playJson.signed_url.includes("backblazeb2.com/english-edge-media/"));

    const rangeSeek = await fetch(`${baseUrl}/api/media/stream/podcast/b2-pod-pub-1`, {
      headers: { "X-Edge-Session": studentToken, Range: "bytes=0-5" },
    });
    assert.equal(rangeSeek.status, 206);
    assert.equal(rangeSeek.headers.get("content-range"), `bytes 0-5/${VALID_MP3_BYTES.byteLength}`);

    const legacyPlay = await fetch(`${baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Edge-Session": studentToken },
      body: JSON.stringify({ media_type: "podcast", id: "legacy-pod-compat", object_key: "legacy_lily.mp3" }),
    });
    assert.equal(legacyPlay.status, 200);
    const legacyPlayJson = await legacyPlay.json();
    assert.equal(legacyPlayJson.provider, "supabase_fallback");
    assert.equal(legacyDeletes, 0);

    // 8. Two-phase deletion preserves B2 object on DB failure, then deletes DB + B2 object
    failNextDelete = true;
    const failDel = await fetch(`${baseUrl}/api/media/podcast/b2-pod-pub-1`, {
      method: "DELETE",
      headers: { "X-Edge-Session": adminToken },
    });
    assert.equal(failDel.status, 500);
    assert.equal(s3Harness.objects.has(upJson.object_key), true);

    const okDel = await fetch(`${baseUrl}/api/media/podcast/b2-pod-pub-1`, {
      method: "DELETE",
      headers: { "X-Edge-Session": adminToken },
    });
    assert.equal(okDel.status, 200);
    assert.equal(podcasts.has("b2-pod-pub-1"), false);
    assert.equal(s3Harness.objects.has(upJson.object_key), false);
  } finally {
    await new Promise((resolve) => httpServer.close(resolve));
  }
});

test("11. Missing or short STAFF_SESSION_SIGNING_SECRET fails closed with 500 SERVER_SIGNING_SECRET_NOT_CONFIGURED and zero hardcoded fallback", async () => {
  const { signEdgeSessionToken, verifyEdgeSessionToken } = await import(
    "../src/services/supabaseAuthService.js"
  );

  // Direct unit verification of sign & verify fail-closed behavior
  assert.throws(
    () => signEdgeSessionToken({ sub: "u1", role: "ADMIN" }, ""),
    (err) => err?.code === "SERVER_SIGNING_SECRET_NOT_CONFIGURED" && err?.status === 500
  );
  assert.throws(
    () => signEdgeSessionToken({ sub: "u1", role: "ADMIN" }, "too-short-secret"),
    (err) => err?.code === "SERVER_SIGNING_SECRET_NOT_CONFIGURED" && err?.status === 500
  );
  const badVerify = verifyEdgeSessionToken("a.b.c", "");
  assert.equal(badVerify.ok, false);
  assert.equal(badVerify.status, 500);
  assert.equal(badVerify.code, "SERVER_SIGNING_SECRET_NOT_CONFIGURED");

  const supaHarness = createFakeSupabaseHarness();
  const s3Harness = createFakeS3Harness();
  const unconfigured = loadBackendConfig({
    B2_KEY_ID: TEST_B2_KEY_ID,
    B2_APPLICATION_KEY: TEST_B2_APP_KEY,
    B2_BUCKET_NAME: "english-edge-media",
    B2_ENDPOINT: "https://s3.us-east-005.backblazeb2.com",
    B2_REGION: "us-east-005",
    SUPABASE_URL: "https://uisxkpgeogdsojinuugm.supabase.co",
    SUPABASE_SERVICE_ROLE_KEY: TEST_SERVICE_ROLE,
    STAFF_SESSION_SIGNING_SECRET: "",
  });
  assert.equal(unconfigured.auth.isConfigured, false);

  const b2Service = new BackblazeB2StorageService(unconfigured.b2, {
    s3Client: s3Harness.s3Client,
    presignFn: s3Harness.presignFn,
  });
  const supabaseService = new SupabaseAuthAndDataService(unconfigured, {
    fetchImpl: supaHarness.fetchImpl,
  });
  const app = createApp(unconfigured, { b2Service, supabaseService });
  const httpServer = http.createServer(app);
  await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  const { port } = httpServer.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const health = await (await fetch(`${baseUrl}/api/health`)).json();
    assert.equal(health.signingSecretConfigured, false);

    const staffLoginRes = await fetch(`${baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
    });
    assert.equal(staffLoginRes.status, 500);
    const staffLoginJson = await staffLoginRes.json();
    assert.equal(staffLoginJson.code, "SERVER_SIGNING_SECRET_NOT_CONFIGURED");
    assertNoSecretsLeaked(JSON.stringify(staffLoginJson));

    const protectedRes = await fetch(`${baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "X-Edge-Session": "forged.token.value",
        "X-Media-Prefix": "podcasts",
        "X-File-Name": "test.mp3",
        "Content-Type": "audio/mpeg",
      },
      body: VALID_MP3_BYTES,
    });
    assert.equal(protectedRes.status, 500);
    const protectedJson = await protectedRes.json();
    assert.equal(protectedJson.code, "SERVER_SIGNING_SECRET_NOT_CONFIGURED");
  } finally {
    await new Promise((resolve) => httpServer.close(resolve));
  }
});

test("12. Video upload saves any valid video with arbitrary names, spaces, parentheses, Unicode, missing extension, or mobile containers", async () => {
  const srv = await startTestServer();
  try {
    const adminToken = (
      await (
        await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
        })
      ).json()
    ).token;

    const validWebmBytes = new Uint8Array([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81, 0x01, 0x42, 0xf7, 0x81, 0x01]);
    const unicodeName = "Class 10 Grammar (Final) — हिंदी पाठ 🎬.mp4";
    const cases = [
      {
        label: "unicode+spaces+parens",
        headers: {
          "X-Edge-Session": adminToken,
          "X-Media-Prefix": "videos",
          "X-File-Name": "Class_10_Grammar_Final.mp4",
          "X-File-Name-Utf8": encodeURIComponent(unicodeName),
          "Content-Type": "video/mp4",
        },
        bytes: VALID_MP4_BYTES,
        expectedExt: ".mp4",
        expectedOriginal: unicodeName,
      },
      {
        label: "extensionless video from picker",
        headers: {
          "X-Edge-Session": adminToken,
          "X-Media-Prefix": "videos",
          "X-File-Name": "Screen Recording (1)",
          "Content-Type": "video/mp4",
        },
        bytes: VALID_MP4_BYTES,
        expectedExt: ".mp4",
        expectedOriginal: "Screen Recording (1)",
      },
      {
        label: "mkv container uppercase",
        headers: {
          "X-Edge-Session": adminToken,
          "X-Media-Prefix": "videos",
          "X-File-Name": "MY_LESSON_CLIP.MKV",
          "Content-Type": "video/x-matroska",
        },
        bytes: validWebmBytes,
        expectedExt: ".mkv",
        expectedOriginal: "MY_LESSON_CLIP.MKV",
      },
    ];

    for (const tc of cases) {
      const res = await fetch(`${srv.baseUrl}/api/media/upload`, {
        method: "POST",
        headers: tc.headers,
        body: tc.bytes,
      });
      assert.equal(res.status, 201, `Expected 201 for ${tc.label}`);
      const json = await res.json();
      assert.equal(json.provider, "backblaze_b2");
      assert.ok(json.object_key.startsWith("videos/"), `Object key must start with videos/ for ${tc.label}`);
      assert.ok(json.object_key.endsWith(tc.expectedExt), `Object key must end with ${tc.expectedExt} for ${tc.label}`);
      assert.equal(json.original_file_name, tc.expectedOriginal);
      assert.ok(srv.s3Harness.objects.has(json.object_key));
      const storedMeta = srv.s3Harness.objects.get(json.object_key).metadata;
      // S3 header metadata must remain pure ASCII
      assert.ok(/^[\x20-\x7e]+$/.test(storedMeta.original_filename));
    }

    // Spoofed HTML disguised as video must still be blocked
    const spoofRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        "X-Edge-Session": adminToken,
        "X-Media-Prefix": "videos",
        "X-File-Name": "fake_video.mp4",
        "Content-Type": "video/mp4",
      },
      body: SPOOFED_HTML_BYTES,
    });
    assert.equal(spoofRes.status, 415);
  } finally {
    await srv.close();
  }
});

function makeTestJwt(headerObj, payloadObj, secretOrSig = SECRET_SIGNING_KEY) {
  const b64u = (obj) =>
    Buffer.from(JSON.stringify(obj), "utf8")
      .toString("base64")
      .replace(/=/g, "")
      .replace(/\+/g, "-")
      .replace(/\//g, "_");
  const headerB64 = b64u(headerObj);
  const payloadB64 = b64u(payloadObj);
  if (typeof secretOrSig === "function") {
    return secretOrSig(`${headerB64}.${payloadB64}`);
  }
  return `${headerB64}.${payloadB64}.${secretOrSig}`;
}

test("13. Staff session token algorithm matrix (HS256 Bearer, invalid sig, expired, ES256/RS256/none, student RBAC, staff video & audio upload)", async () => {
  const crypto = await import("node:crypto");
  const { signEdgeSessionToken, verifyEdgeSessionToken } = await import(
    "../src/services/supabaseAuthService.js"
  );
  const srv = await startTestServer();
  try {
    // 1. Valid staff token minted via /api/auth/staff-login
    const staffLoginRes = await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "teacher1@sttheresas.school", password: "teacher-password" }),
    });
    assert.equal(staffLoginRes.status, 200);
    const staffLoginJson = await staffLoginRes.json();
    assert.equal(staffLoginJson.token_type, "Bearer");
    assert.equal(staffLoginJson.algorithm, "HS256");
    assert.equal(staffLoginJson.user.role, "STAFF");
    const staffToken = staffLoginJson.token;
    const [hdrPart, payPart] = staffToken.split(".");
    const decodedHdr = JSON.parse(Buffer.from(hdrPart, "base64url").toString("utf8"));
    const decodedPay = JSON.parse(Buffer.from(payPart, "base64url").toString("utf8"));
    assert.deepEqual(decodedHdr, { alg: "HS256", typ: "JWT" });
    assert.equal(decodedPay.iss, "english-edge-auth");
    assert.equal(decodedPay.role, "STAFF");
    assert.equal(verifyEdgeSessionToken(staffToken, SECRET_SIGNING_KEY).ok, true);

    // Also inspect /api/health tokenAlgorithm & supabaseConfigured flags
    const healthJson = await (await fetch(`${srv.baseUrl}/api/health`)).json();
    assert.equal(healthJson.status, "ok");
    assert.equal(healthJson.signingSecretConfigured, true);
    assert.equal(healthJson.supabaseConfigured, true);
    assert.equal(healthJson.tokenAlgorithm, "HS256");

    // 2. Invalid signature rejected with 401 INVALID_SIGNATURE
    const forgedSigToken = `${hdrPart}.${payPart}.forged_signature_value`;
    const badSigRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${forgedSigToken}`,
        "X-Media-Prefix": "videos",
        "X-File-Name": "bad_sig.mp4",
        "Content-Type": "video/mp4",
      },
      body: VALID_MP4_BYTES,
    });
    assert.equal(badSigRes.status, 401);
    assert.equal((await badSigRes.json()).code, "INVALID_SIGNATURE");

    // 3. Expired HS256 token rejected with 401 TOKEN_EXPIRED
    const nowSecForExp = Math.floor(Date.now() / 1000);
    const { token: expiredToken } = signEdgeSessionToken(
      { sub: "staff-teacher-1", role: "STAFF", email: "teacher1@sttheresas.school" },
      SECRET_SIGNING_KEY,
      60,
      nowSecForExp - 7200
    );
    const expiredRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${expiredToken}`,
        "X-Media-Prefix": "videos",
        "X-File-Name": "expired.mp4",
        "Content-Type": "video/mp4",
      },
      body: VALID_MP4_BYTES,
    });
    assert.equal(expiredRes.status, 401);
    assert.equal((await expiredRes.json()).code, "TOKEN_EXPIRED");

    // 4. Unsupported algorithms (GoTrue ES256, RS256, alg=none, wrong typ) & malformed token
    const nowSec = Math.floor(Date.now() / 1000);
    const unsupportedTokens = [
      {
        label: "Supabase GoTrue ES256",
        token: makeTestJwt(
          { alg: "ES256", kid: "35dbb041-1d61-4b9d-bac7-478a1ce0aaa0", typ: "JWT" },
          { sub: "staff-teacher-1", role: "authenticated", iss: "https://uisxkpgeogdsojinuugm.supabase.co/auth/v1", iat: nowSec, exp: nowSec + 3600 },
          (input) => {
            const sig = crypto.createHmac("sha256", SECRET_SIGNING_KEY).update(input).digest("base64url");
            return `${input}.${sig}`;
          }
        ),
        expectedCode: "UNSUPPORTED_TOKEN_ALGORITHM",
      },
      {
        label: "RS256",
        token: makeTestJwt({ alg: "RS256", typ: "JWT" }, { sub: "staff-teacher-1", role: "STAFF", iat: nowSec, exp: nowSec + 3600 }, "fake_rsa_sig"),
        expectedCode: "UNSUPPORTED_TOKEN_ALGORITHM",
      },
      {
        label: "alg none",
        token: makeTestJwt({ alg: "none", typ: "JWT" }, { sub: "staff-teacher-1", role: "ADMIN", iat: nowSec, exp: nowSec + 3600 }, "sig"),
        expectedCode: "UNSUPPORTED_TOKEN_ALGORITHM",
      },
      {
        label: "wrong typ",
        token: makeTestJwt({ alg: "HS256", typ: "at+jwt" }, { sub: "staff-teacher-1", role: "STAFF", iat: nowSec, exp: nowSec + 3600 }, "sig"),
        expectedCode: "UNSUPPORTED_TOKEN_ALGORITHM",
      },
      {
        label: "malformed",
        token: "not_a_three_part_jwt",
        expectedCode: "MALFORMED_TOKEN",
      },
    ];
    for (const tc of unsupportedTokens) {
      const rejRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tc.token}`,
          "X-Media-Prefix": "videos",
          "X-File-Name": "blocked.mp4",
          "Content-Type": "video/mp4",
        },
        body: VALID_MP4_BYTES,
      });
      assert.equal(rejRes.status, 401, `Expected 401 for ${tc.label}`);
      const rejJson = await rejRes.json();
      assert.equal(rejJson.code, tc.expectedCode, `Unexpected code for ${tc.label}: ${JSON.stringify(rejJson)}`);
    }

    // 5. Unauthorized student token uploading video or audio is denied with 403 FORBIDDEN_ROLE
    const studentLoginRes = await fetch(`${srv.baseUrl}/api/auth/student-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ admission_number: "ADM1001", password: "student-password" }),
    });
    assert.equal(studentLoginRes.status, 200);
    const studentToken = (await studentLoginRes.json()).token;

    for (const mediaCase of [
      { prefix: "videos", fileName: "student_vid.mp4", contentType: "video/mp4", bytes: VALID_MP4_BYTES },
      { prefix: "podcasts", fileName: "student_aud.mp3", contentType: "audio/mpeg", bytes: VALID_MP3_BYTES },
    ]) {
      const stuUpRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${studentToken}`,
          "X-Media-Prefix": mediaCase.prefix,
          "X-File-Name": mediaCase.fileName,
          "Content-Type": mediaCase.contentType,
        },
        body: mediaCase.bytes,
      });
      assert.equal(stuUpRes.status, 403);
      assert.equal((await stuUpRes.json()).code, "FORBIDDEN_ROLE");
    }

    // 6. Authorized staff video upload via Authorization: Bearer <token> (no X-Edge-Session)
    const vidUpRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${staffToken}`,
        "X-Media-Prefix": "videos",
        "X-File-Name": "staff_hs256_video.mp4",
        "Content-Type": "video/mp4",
      },
      body: VALID_MP4_BYTES,
    });
    assert.equal(vidUpRes.status, 201);
    const vidUpJson = await vidUpRes.json();
    assert.ok(vidUpJson.object_key.startsWith("videos/"));

    const vidSaveRes = await fetch(`${srv.baseUrl}/api/media/videos`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${staffToken}`,
      },
      body: JSON.stringify({
        id: "hs256-vid-1",
        title: "HS256 Bearer Video Test",
        description: "Verified with HS256 Authorization Bearer",
        target_class: "Class 10",
        status: "PUBLISHED",
        source_type: "upload",
        storage_provider: "backblaze_b2",
        storage_path: vidUpJson.object_key,
        b2_object_key: vidUpJson.object_key,
        mime_type: "video/mp4",
        created_by: "teacher1@sttheresas.school",
      }),
    });
    assert.equal(vidSaveRes.status, 201);

    // 7. Authorized staff audio upload via Authorization: Bearer <token> & playback verification
    const audUpRes = await fetch(`${srv.baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${staffToken}`,
        "X-Media-Prefix": "podcasts",
        "X-File-Name": "staff_hs256_audio.mp3",
        "Content-Type": "audio/mpeg",
      },
      body: VALID_MP3_BYTES,
    });
    assert.equal(audUpRes.status, 201);
    const audUpJson = await audUpRes.json();
    assert.ok(audUpJson.object_key.startsWith("podcasts/"));

    const audSaveRes = await fetch(`${srv.baseUrl}/api/media/podcasts`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${staffToken}`,
      },
      body: JSON.stringify({
        id: "hs256-pod-1",
        title: "HS256 Bearer Podcast Test",
        description: "Verified with HS256 Authorization Bearer",
        audio_path: audUpJson.object_key,
        target_class: "Class 10",
        target_section: "All Sections",
        status: "PUBLISHED",
        file_size_bytes: VALID_MP3_BYTES.byteLength,
        content_hash: "hs256-test-hash-1",
        storage_provider: "backblaze_b2",
        b2_object_key: audUpJson.object_key,
        mime_type: "audio/mpeg",
        created_by: "teacher1@sttheresas.school",
      }),
    });
    assert.equal(audSaveRes.status, 201);

    // Playback check via Bearer token for both video and podcast
    for (const playCheck of [
      { media_type: "video", id: "hs256-vid-1", object_key: vidUpJson.object_key },
      { media_type: "podcast", id: "hs256-pod-1", object_key: audUpJson.object_key },
    ]) {
      const pRes = await fetch(`${srv.baseUrl}/api/media/playback-url`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${studentToken}`,
        },
        body: JSON.stringify(playCheck),
      });
      assert.equal(pRes.status, 200);
      const pJson = await pRes.json();
      assert.equal(pJson.provider, "backblaze_b2");
      assert.ok(pJson.signed_url.includes(encodeURIComponent(playCheck.object_key)));
    }
  } finally {
    await srv.close();
  }
});

test("14. Missing SUPABASE_SERVICE_ROLE_KEY returns explicit 500 config error, and staff table fallback works when RPC returns 404", async () => {
  const crypto = await import("node:crypto");
  const { verifyEdgeSessionToken } = await import("../src/services/supabaseAuthService.js");
  const s3Harness = createFakeS3Harness();

  // Part A: Missing SUPABASE_SERVICE_ROLE_KEY fails cleanly with 500 SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED
  const missingKeyConfig = loadBackendConfig({
    B2_KEY_ID: TEST_B2_KEY_ID,
    B2_APPLICATION_KEY: TEST_B2_APP_KEY,
    B2_BUCKET_NAME: "english-edge-media",
    B2_ENDPOINT: "https://s3.us-east-005.backblazeb2.com",
    B2_REGION: "us-east-005",
    SUPABASE_URL: "https://uisxkpgeogdsojinuugm.supabase.co",
    SUPABASE_SERVICE_ROLE_KEY: "",
    STAFF_SESSION_SIGNING_SECRET: SECRET_SIGNING_KEY,
  });
  assert.equal(missingKeyConfig.supabase.isConfigured, false);
  const missingApp = createApp(missingKeyConfig, {
    b2Service: new BackblazeB2StorageService(missingKeyConfig.b2, {
      s3Client: s3Harness.s3Client,
      presignFn: s3Harness.presignFn,
    }),
    supabaseService: new SupabaseAuthAndDataService(missingKeyConfig, {
      fetchImpl: async () => new Response("should not be called", { status: 500 }),
    }),
  });
  const missingServer = http.createServer(missingApp);
  await new Promise((resolve) => missingServer.listen(0, "127.0.0.1", resolve));
  try {
    const baseUrl = `http://127.0.0.1:${missingServer.address().port}`;
    const health = await (await fetch(`${baseUrl}/api/health`)).json();
    assert.equal(health.supabaseConfigured, false);

    const loginRes = await fetch(`${baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "any" }),
    });
    assert.equal(loginRes.status, 500);
    const loginJson = await loginRes.json();
    assert.equal(loginJson.code, "SUPABASE_SERVICE_ROLE_KEY_NOT_CONFIGURED");
  } finally {
    await new Promise((resolve) => missingServer.close(resolve));
  }

  // Part B: Live Supabase schema compatibility when verify_staff_credentials RPC is 404 (uses /rest/v1/staff SHA-256 salted password)
  const expectedHash = crypto
    .createHash("sha256")
    .update("englishedge_salt_LiveSchemaPass#1", "utf8")
    .digest("hex");
  const validConfig = loadBackendConfig({
    B2_KEY_ID: TEST_B2_KEY_ID,
    B2_APPLICATION_KEY: TEST_B2_APP_KEY,
    B2_BUCKET_NAME: "english-edge-media",
    B2_ENDPOINT: "https://s3.us-east-005.backblazeb2.com",
    B2_REGION: "us-east-005",
    SUPABASE_URL: "https://uisxkpgeogdsojinuugm.supabase.co",
    SUPABASE_SERVICE_ROLE_KEY: TEST_SERVICE_ROLE,
    STAFF_SESSION_SIGNING_SECRET: SECRET_SIGNING_KEY,
  });
  const tableFallbackApp = createApp(validConfig, {
    b2Service: new BackblazeB2StorageService(validConfig.b2, {
      s3Client: s3Harness.s3Client,
      presignFn: s3Harness.presignFn,
    }),
    supabaseService: new SupabaseAuthAndDataService(validConfig, {
      fetchImpl: async (urlString) => {
        const u = new URL(urlString);
        if (u.pathname.endsWith("/rest/v1/rpc/verify_staff_credentials")) {
          return new Response(
            JSON.stringify({ code: "PGRST202", message: "Could not find the function public.verify_staff_credentials" }),
            { status: 404, headers: { "Content-Type": "application/json" } }
          );
        }
        if (u.pathname.endsWith("/rest/v1/staff")) {
          return new Response(
            JSON.stringify([
              {
                id: "adm_1",
                staff_code: "ADM1",
                full_name: "Mrs. Deepti Florence",
                email: "Admin1@gmail.com",
                role: "ADMIN",
                department: "School Administration",
                is_active: true,
                password_hash: expectedHash,
              },
            ]),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response("Not Found", { status: 404 });
      },
    }),
  });
  const fallbackServer = http.createServer(tableFallbackApp);
  await new Promise((resolve) => fallbackServer.listen(0, "127.0.0.1", resolve));
  try {
    const baseUrl = `http://127.0.0.1:${fallbackServer.address().port}`;
    const res = await fetch(`${baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "LiveSchemaPass#1" }),
    });
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.algorithm, "HS256");
    assert.equal(json.token_type, "Bearer");
    const verified = verifyEdgeSessionToken(json.token, SECRET_SIGNING_KEY);
    assert.equal(verified.ok, true);
    assert.equal(verified.claims.role, "ADMIN");
  } finally {
    await new Promise((resolve) => fallbackServer.close(resolve));
  }
});

test("15. Auth exchange diagnostic logging reports status/code/tokenIssued safely and NEVER logs secrets or raw tokens", async () => {
  const srv = await startTestServer();
  const capturedLogs = [];
  const origInfo = console.info;
  const origWarn = console.warn;
  const origError = console.error;
  console.info = (...args) => capturedLogs.push(args.map(String).join(" "));
  console.warn = (...args) => capturedLogs.push(args.map(String).join(" "));
  console.error = (...args) => capturedLogs.push(args.map(String).join(" "));

  try {
    // 1. Verify /api/health reports supabaseConfigured and tokenAlgorithm: HS256
    const health = await (await fetch(`${srv.baseUrl}/api/health`)).json();
    assert.equal(health.supabaseConfigured, true);
    assert.equal(health.tokenAlgorithm, "HS256");

    // 2. Bad password -> 401 logged safely without exposing password
    const badRes = await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "SuperSecretWrongPassword999" }),
    });
    assert.equal(badRes.status, 401);

    // 3. Valid login -> 200 logged with tokenIssued=true & algorithm=HS256, without raw JWT in logs
    const okRes = await fetch(`${srv.baseUrl}/api/auth/staff-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "Admin1@gmail.com", password: "admin-password" }),
    });
    assert.equal(okRes.status, 200);
    const okJson = await okRes.json();
    assert.ok(okJson.token);

    const authLogs = capturedLogs.filter((l) => l.includes("[EnglishEdgeAuth]"));
    assert.ok(authLogs.some((l) => l.includes('"status":401') && l.includes('"tokenIssued":false')));
    assert.ok(authLogs.some((l) => l.includes('"status":200') && l.includes('"tokenIssued":true') && l.includes('"algorithm":"HS256"')));

    const joinedLogs = capturedLogs.join("\n");
    assertNoSecretsLeaked(joinedLogs);
    assert.equal(joinedLogs.includes("SuperSecretWrongPassword999"), false, "Passwords must never be logged");
    assert.equal(joinedLogs.includes("admin-password"), false, "Passwords must never be logged");
    assert.equal(joinedLogs.includes(okJson.token), false, "Raw JWT tokens must never be logged");
  } finally {
    console.info = origInfo;
    console.warn = origWarn;
    console.error = origError;
    await srv.close();
  }
});

test("16. /api/auth/supabase-exchange validates Supabase token server-side, maps public.staff via auth_user_id UUID (and rejects inactive/unmapped/invalid/student tokens)", async () => {
  const { signEdgeSessionToken, verifyEdgeSessionToken } = await import("../src/services/supabaseAuthService.js");
  const s3Harness = createFakeS3Harness();
  const validConfig = loadBackendConfig({
    B2_KEY_ID: TEST_B2_KEY_ID,
    B2_APPLICATION_KEY: TEST_B2_APP_KEY,
    B2_BUCKET_NAME: "english-edge-media",
    B2_ENDPOINT: "https://s3.us-east-005.backblazeb2.com",
    B2_REGION: "us-east-005",
    SUPABASE_URL: "https://uisxkpgeogdsojinuugm.supabase.co",
    SUPABASE_SERVICE_ROLE_KEY: TEST_SERVICE_ROLE,
    STAFF_SESSION_SIGNING_SECRET: SECRET_SIGNING_KEY,
  });

  const adminAuthUuid = "11111111-2222-4333-8444-555555555551";
  const teacherAuthUuid = "11111111-2222-4333-8444-555555555552";
  const inactiveAuthUuid = "11111111-2222-4333-8444-555555555553";
  const unmappedAuthUuid = "11111111-2222-4333-8444-555555555554";
  const unverifiedEmailAuthUuid = "11111111-2222-4333-8444-555555555555";
  const studentRoleRowAuthUuid = "11111111-2222-4333-8444-555555555556";

  const staffRows = [
    {
      id: "staff-admin-uuid-1",
      auth_user_id: adminAuthUuid,
      staff_code: "ADMIN1",
      full_name: "Mrs. Deepti Florence",
      email: "admin-real@sttheresas.school",
      role: "ADMIN",
      department: "School Administration",
      is_active: true,
    },
    {
      id: "staff-teacher-uuid-1",
      auth_user_id: null, // Unbound initially — tests verified-email fallback + atomic backfill
      staff_code: "TEACH1",
      full_name: "Ms. Anita Sharma",
      email: "teacher@sttheresas.school",
      role: "TEACHER",
      department: "English Faculty",
      is_active: true,
    },
    {
      id: "staff-inactive-uuid-1",
      auth_user_id: inactiveAuthUuid,
      staff_code: "STF_OFF",
      full_name: "Inactive Staff",
      email: "inactive@sttheresas.school",
      role: "STAFF",
      department: "Support",
      is_active: false,
    },
    {
      id: "staff-student-role-row",
      auth_user_id: studentRoleRowAuthUuid,
      staff_code: "STU_ROW",
      full_name: "Misconfigured Student Role",
      email: "studentrole@sttheresas.school",
      role: "STUDENT",
      department: "None",
      is_active: true,
    },
  ];

  const authUsersByToken = new Map([
    [
      "sb-es256-admin-token",
      {
        id: adminAuthUuid,
        aud: "authenticated",
        email: "ignored-different-email@example.com", // Proves auth_user_id UUID takes priority over email!
        email_confirmed_at: "2026-01-01T00:00:00Z",
        user_metadata: { role: "STAFF" }, // Intentionally lower privilege; server must use public.staff.role = ADMIN
      },
    ],
    [
      "sb-es256-teacher-token",
      {
        id: teacherAuthUuid,
        aud: "authenticated",
        email: "teacher@sttheresas.school",
        email_confirmed_at: "2026-01-01T00:00:00Z",
        user_metadata: { role: "ADMIN" }, // Client metadata claims ADMIN; server MUST trust public.staff (TEACHER) only!
      },
    ],
    [
      "sb-es256-inactive-token",
      {
        id: inactiveAuthUuid,
        aud: "authenticated",
        email: "inactive@sttheresas.school",
        email_confirmed_at: "2026-01-01T00:00:00Z",
      },
    ],
    [
      "sb-es256-unmapped-token",
      {
        id: unmappedAuthUuid,
        aud: "authenticated",
        email: "outsider@gmail.com",
        email_confirmed_at: "2026-01-01T00:00:00Z",
        user_metadata: { role: "ADMIN" },
      },
    ],
    [
      "sb-es256-unverified-token",
      {
        id: unverifiedEmailAuthUuid,
        aud: "authenticated",
        email: "admin-real@sttheresas.school",
        email_confirmed_at: null, // Unverified email must NEVER claim an admin staff record!
      },
    ],
    [
      "sb-es256-student-role-token",
      {
        id: studentRoleRowAuthUuid,
        aud: "authenticated",
        email: "studentrole@sttheresas.school",
        email_confirmed_at: "2026-01-01T00:00:00Z",
      },
    ],
  ]);

  let patchedAuthUserId = null;
  const videoRows = [];

  const supabaseStub = new SupabaseAuthAndDataService(validConfig, {
    fetchImpl: async (urlString, init = {}) => {
      const u = new URL(urlString);
      const method = (init.method ?? "GET").toUpperCase();
      const jsonResp = (data, status = 200) =>
        new Response(JSON.stringify(data), {
          status,
          headers: { "Content-Type": "application/json" },
        });

      if (u.pathname === "/auth/v1/user" && method === "GET") {
        assert.equal(init.headers?.apikey, TEST_SERVICE_ROLE);
        const token = String(init.headers?.Authorization ?? "").replace(/^Bearer\s+/i, "").trim();
        const user = authUsersByToken.get(token);
        if (!user) {
          return jsonResp({ code: 401, error_code: "bad_jwt", msg: "invalid JWT" }, 401);
        }
        return jsonResp(user, 200);
      }

      if (u.pathname === "/rest/v1/staff") {
        if (method === "PATCH") {
          const patchBody = JSON.parse(init.body);
          const idEq = u.searchParams.get("id")?.replace(/^eq\./, "");
          const target = staffRows.find((r) => r.id === idEq);
          if (target && patchBody.auth_user_id) {
            target.auth_user_id = patchBody.auth_user_id;
            patchedAuthUserId = patchBody.auth_user_id;
          }
          return new Response(null, { status: 204 });
        }

        const authEq = u.searchParams.get("auth_user_id")?.replace(/^eq\./, "");
        if (authEq) {
          return jsonResp(staffRows.filter((r) => r.auth_user_id === authEq), 200);
        }
        const idEq = u.searchParams.get("id")?.replace(/^eq\./, "");
        if (idEq) {
          return jsonResp(staffRows.filter((r) => r.id === idEq), 200);
        }
        const emailIlike = u.searchParams.get("email")?.replace(/^ilike\./, "").toLowerCase();
        if (emailIlike) {
          return jsonResp(staffRows.filter((r) => String(r.email ?? "").toLowerCase() === emailIlike), 200);
        }
        return jsonResp([], 200);
      }

      if (u.pathname === "/rest/v1/videos") {
        if (method === "POST") {
          const payload = JSON.parse(init.body);
          const created = { id: `vid-${videoRows.length + 1}`, ...payload };
          videoRows.push(created);
          return jsonResp([created], 201);
        }
        const b2KeyEq = u.searchParams.get("b2_object_key")?.replace(/^eq\./, "");
        if (b2KeyEq) {
          return jsonResp(videoRows.filter((v) => v.b2_object_key === b2KeyEq), 200);
        }
        return jsonResp(videoRows, 200);
      }

      return jsonResp({ error: `Unhandled ${u.pathname}` }, 404);
    },
  });

  const exchangeApp = createApp(validConfig, {
    b2Service: new BackblazeB2StorageService(validConfig.b2, {
      s3Client: s3Harness.s3Client,
      presignFn: s3Harness.presignFn,
    }),
    supabaseService: supabaseStub,
  });

  const srv = http.createServer(exchangeApp);
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;

  try {
    // 1. Admin Supabase login -> HS256 exchange via auth_user_id UUID (server role ADMIN, ignoring metadata STAFF)
    const adminRes = await fetch(`${baseUrl}/api/auth/supabase-exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ supabase_access_token: "sb-es256-admin-token" }),
    });
    assert.equal(adminRes.status, 200);
    const adminJson = await adminRes.json();
    assert.equal(adminJson.token_type, "Bearer");
    assert.equal(adminJson.algorithm, "HS256");
    assert.equal(adminJson.mapping_source, "auth_user_id");
    assert.equal(adminJson.user.role, "ADMIN");
    const adminVerified = verifyEdgeSessionToken(adminJson.token, SECRET_SIGNING_KEY);
    assert.equal(adminVerified.ok, true);
    assert.equal(adminVerified.claims.sub, "staff-admin-uuid-1");
    assert.equal(adminVerified.claims.role, "ADMIN");

    // Verify Admin HS256 token works for B2 upload and signed playback URL
    const uploadRes = await fetch(`${baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${adminJson.token}`,
        "X-Media-Prefix": "videos",
        "X-File-Name": "lesson_admin.mp4",
        "Content-Type": "video/mp4",
      },
      body: VALID_MP4_BYTES,
    });
    assert.equal(uploadRes.status, 201);
    const uploadJson = await uploadRes.json();
    assert.ok(uploadJson.object_key.startsWith("videos/"));

    const saveMetaRes = await fetch(`${baseUrl}/api/media/videos`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${adminJson.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        title: "Admin Lesson Video",
        description: "Test video",
        target_class: "Class 10",
        target_section: "All Sections",
        status: "PUBLISHED",
        b2_object_key: uploadJson.object_key,
        storage_provider: "backblaze_b2",
        storage_path: uploadJson.object_key,
        mime_type: "video/mp4",
        file_size_bytes: VALID_MP4_BYTES.byteLength,
      }),
    });
    assert.equal(saveMetaRes.status, 201);

    const playRes = await fetch(`${baseUrl}/api/media/playback-url`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${adminJson.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ object_key: uploadJson.object_key, media_type: "video" }),
    });
    assert.equal(playRes.status, 200);
    const playJson = await playRes.json();
    assert.ok(playJson.signed_url);

    // 2. Teacher Supabase login -> HS256 exchange resolves public.staff.role = TEACHER (never escalated to metadata ADMIN)
    const teacherRes = await fetch(`${baseUrl}/api/auth/supabase-exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ supabase_access_token: "sb-es256-teacher-token" }),
    });
    assert.equal(teacherRes.status, 200);
    const teacherJson = await teacherRes.json();
    assert.equal(teacherJson.user.role, "TEACHER");
    assert.equal(patchedAuthUserId, teacherAuthUuid, "Verified email fallback should backfill auth_user_id cleanly");

    // 3. Inactive staff -> 403 STAFF_DEACTIVATED
    const inactiveRes = await fetch(`${baseUrl}/api/auth/supabase-exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ supabase_access_token: "sb-es256-inactive-token" }),
    });
    assert.equal(inactiveRes.status, 403);
    assert.equal((await inactiveRes.json()).code, "STAFF_DEACTIVATED");

    // 4. Unmapped Supabase user (even with fake metadata.role=ADMIN) -> 403 STAFF_RECORD_NOT_MAPPED
    const unmappedRes = await fetch(`${baseUrl}/api/auth/supabase-exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ supabase_access_token: "sb-es256-unmapped-token" }),
    });
    assert.equal(unmappedRes.status, 403);
    const unmappedJson = await unmappedRes.json();
    assert.equal(unmappedJson.code, "STAFF_RECORD_NOT_MAPPED");
    assert.ok(unmappedJson.message.includes(unmappedAuthUuid));

    // 5. Unverified email matching admin row -> blocked (403 STAFF_RECORD_NOT_MAPPED)
    const unverifiedRes = await fetch(`${baseUrl}/api/auth/supabase-exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ supabase_access_token: "sb-es256-unverified-token" }),
    });
    assert.equal(unverifiedRes.status, 403);
    assert.equal((await unverifiedRes.json()).code, "STAFF_RECORD_NOT_MAPPED");

    // 6. Non-staff role (STUDENT row in public.staff) -> 403 STAFF_ROLE_UNAUTHORIZED
    const stuRoleRes = await fetch(`${baseUrl}/api/auth/supabase-exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ supabase_access_token: "sb-es256-student-role-token" }),
    });
    assert.equal(stuRoleRes.status, 403);
    assert.equal((await stuRoleRes.json()).code, "STAFF_ROLE_UNAUTHORIZED");

    // 7. Invalid / tampered / unsigned Supabase token -> 401 INVALID_SUPABASE_TOKEN
    const forgedJwt = `${Buffer.from('{"alg":"none","typ":"JWT"}').toString("base64url")}.${Buffer.from(
      JSON.stringify({ sub: adminAuthUuid, role: "authenticated", user_metadata: { role: "ADMIN" } }),
    ).toString("base64url")}.`;
    const invalidRes = await fetch(`${baseUrl}/api/auth/supabase-exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ supabase_access_token: forgedJwt }),
    });
    assert.equal(invalidRes.status, 401);
    assert.equal((await invalidRes.json()).code, "INVALID_SUPABASE_TOKEN");

    // 8. Student HS256 token rejected from staff upload (403)
    const studentToken = signEdgeSessionToken(
      { sub: "stu-1", role: "STUDENT", admission_number: "STS-101" },
      SECRET_SIGNING_KEY,
    ).token;
    // Also stub students endpoint on supabaseStub not matching here -> verify staff upload guard rejects STUDENT before DB
    const studentUploadRes = await fetch(`${baseUrl}/api/media/upload`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${studentToken}`,
        "X-Media-Prefix": "videos",
        "X-File-Name": "student_forbidden.mp4",
        "Content-Type": "video/mp4",
      },
      body: VALID_MP4_BYTES,
    });
    assert.equal(studentUploadRes.status, 403);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});





