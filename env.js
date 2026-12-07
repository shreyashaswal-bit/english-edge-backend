// Server-side environment configuration for Backblaze B2 & existing Supabase project.
// Credentials are read strictly from process.env and NEVER logged or returned to clients.

export const DEFAULT_B2_BUCKET = "english-edge-media";
export const DEFAULT_B2_BUCKET_ID = "177a044354d21869ac21051c";
export const DEFAULT_B2_ENDPOINT = "https://s3.us-east-005.backblazeb2.com";
export const DEFAULT_B2_REGION = "us-east-005";
export const DEFAULT_SUPABASE_URL = "https://uisxkpgeogdsojinuugm.supabase.co";

export function loadBackendConfig(env = process.env) {
  const b2KeyId = String(env.B2_KEY_ID ?? "").trim();
  const b2ApplicationKey = String(env.B2_APPLICATION_KEY ?? "").trim();
  const b2BucketName = String(env.B2_BUCKET_NAME ?? DEFAULT_B2_BUCKET).trim() || DEFAULT_B2_BUCKET;
  const b2BucketId = String(env.B2_BUCKET_ID ?? DEFAULT_B2_BUCKET_ID).trim() || DEFAULT_B2_BUCKET_ID;
  const b2Endpoint = String(env.B2_ENDPOINT ?? DEFAULT_B2_ENDPOINT).trim().replace(/\/+$/, "") || DEFAULT_B2_ENDPOINT;
  const b2Region = String(env.B2_REGION ?? DEFAULT_B2_REGION).trim() || DEFAULT_B2_REGION;

  const supabaseUrl = String(env.SUPABASE_URL ?? DEFAULT_SUPABASE_URL).trim().replace(/\/+$/, "") || DEFAULT_SUPABASE_URL;
  const supabaseServiceRoleKey = String(env.SUPABASE_SERVICE_ROLE_KEY ?? "").trim();
  const supabaseAnonKey = String(env.SUPABASE_ANON_KEY ?? "").trim();
  const signingSecret = String(env.STAFF_SESSION_SIGNING_SECRET ?? "").trim();

  const fcmProjectId = String(env.FCM_PROJECT_ID ?? "").trim();
  const fcmServiceAccountJson = String(env.FCM_SERVICE_ACCOUNT_JSON ?? "").trim();

  const port = Number(env.PORT ?? 4000) || 4000;
  const allowedCorsOrigins = String(env.ALLOWED_CORS_ORIGINS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    port,
    allowedCorsOrigins,
    b2: {
      keyId: b2KeyId,
      applicationKey: b2ApplicationKey,
      bucketName: b2BucketName,
      bucketId: b2BucketId,
      endpoint: b2Endpoint,
      region: b2Region,
      isConfigured: Boolean(b2KeyId && b2ApplicationKey && b2BucketName && b2BucketId && b2Endpoint && b2Region),
    },
    supabase: {
      url: supabaseUrl,
      serviceRoleKey: supabaseServiceRoleKey,
      anonKey: supabaseAnonKey,
      isConfigured: Boolean(supabaseUrl && supabaseServiceRoleKey),
    },
    auth: {
      signingSecret,
      isConfigured: signingSecret.length >= 32,
    },
    fcm: {
      projectId: fcmProjectId,
      serviceAccountJson: fcmServiceAccountJson,
      isConfigured: Boolean(fcmProjectId && fcmServiceAccountJson),
    },
  };
}
