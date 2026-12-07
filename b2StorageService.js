import crypto from "node:crypto";
import {
  AbortMultipartUploadCommand,
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
  UploadPartCommand,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

export const DEFAULT_MULTIPART_THRESHOLD_BYTES = 5 * 1024 * 1024; // 5 MB
export const DEFAULT_MULTIPART_PART_BYTES = 5 * 1024 * 1024; // 5 MB minimum S3/B2 part size

export const ALLOWED_PREFIXES = Object.freeze([
  "audio",
  "podcasts",
  "videos",
  "thumbnails",
  "documents",
]);

export const MEDIA_RULES = Object.freeze({
  audio: {
    maxBytes: 25 * 1024 * 1024,
    extensions: new Set(["mp3", "m4a", "aac"]),
    mimeTypes: new Set([
      "audio/mpeg",
      "audio/mp3",
      "audio/mp4",
      "audio/m4a",
      "audio/x-m4a",
      "audio/aac",
      "audio/x-aac",
      "audio/aacp",
    ]),
  },
  podcasts: {
    maxBytes: 25 * 1024 * 1024,
    extensions: new Set(["mp3", "m4a", "aac"]),
    mimeTypes: new Set([
      "audio/mpeg",
      "audio/mp3",
      "audio/mp4",
      "audio/m4a",
      "audio/x-m4a",
      "audio/aac",
      "audio/x-aac",
      "audio/aacp",
    ]),
  },
  videos: {
    maxBytes: 100 * 1024 * 1024,
    extensions: new Set(["mp4", "mov", "webm", "m4v", "mkv", "3gp", "3g2", "avi", "mpg", "mpeg", "ts"]),
    mimeTypes: new Set([
      "video/mp4",
      "video/quicktime",
      "video/webm",
      "video/x-m4v",
      "video/x-matroska",
      "video/3gpp",
      "video/3gpp2",
      "video/x-msvideo",
      "video/avi",
      "video/mpeg",
      "video/mp2t",
    ]),
  },
  thumbnails: {
    maxBytes: 10 * 1024 * 1024,
    extensions: new Set(["jpg", "jpeg", "png", "webp"]),
    mimeTypes: new Set(["image/jpeg", "image/png", "image/webp"]),
  },
  documents: {
    maxBytes: 25 * 1024 * 1024,
    extensions: new Set(["pdf", "txt", "docx"]),
    mimeTypes: new Set([
      "application/pdf",
      "text/plain",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ]),
  },
});

export function normalizePrefix(rawPrefix) {
  const clean = String(rawPrefix ?? "").trim().replace(/^\/+|\/+$/g, "").toLowerCase();
  if (!ALLOWED_PREFIXES.includes(clean)) {
    throw new Error(`Unsupported storage prefix '${rawPrefix}'. Allowed prefixes: ${ALLOWED_PREFIXES.join(", ")}.`);
  }
  return clean;
}

export function extractExtension(fileName) {
  const base = String(fileName ?? "").trim().split("/").pop()?.split("\\").pop() ?? "";
  const dot = base.lastIndexOf(".");
  if (dot <= 0 || dot === base.length - 1) return "";
  return base.slice(dot + 1).toLowerCase();
}

export function inferExtensionFromMimeOrBytes(prefix, rawMime, bytes = null) {
  const cleanMime = String(rawMime ?? "").split(";")[0].trim().toLowerCase();
  const mimeToExt = {
    "audio/mpeg": "mp3",
    "audio/mp3": "mp3",
    "audio/mp4": "m4a",
    "audio/m4a": "m4a",
    "audio/x-m4a": "m4a",
    "audio/aac": "aac",
    "audio/x-aac": "aac",
    "audio/aacp": "aac",
    "video/mp4": "mp4",
    "video/quicktime": "mov",
    "video/webm": "webm",
    "video/x-m4v": "m4v",
    "video/x-matroska": "mkv",
    "video/3gpp": "3gp",
    "video/3gpp2": "3g2",
    "video/x-msvideo": "avi",
    "video/avi": "avi",
    "video/mpeg": "mpg",
    "video/mp2t": "ts",
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
    "application/pdf": "pdf",
    "text/plain": "txt",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
  };
  if (mimeToExt[cleanMime]) return mimeToExt[cleanMime];

  if (prefix === "videos" && bytes && bytes.length >= 4) {
    const b0 = bytes[0];
    const b1 = bytes[1];
    const b2 = bytes[2];
    const b3 = bytes[3];
    const isFtyp = bytes.length >= 12 && bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70;
    if (isFtyp) return "mp4";
    const isEbml = b0 === 0x1a && b1 === 0x45 && b2 === 0xdf && b3 === 0xa3;
    if (isEbml) return "webm";
    const isAvi = bytes.length >= 12 && b0 === 0x52 && b1 === 0x49 && b2 === 0x46 && b3 === 0x46 &&
      bytes[8] === 0x41 && bytes[9] === 0x56 && bytes[10] === 0x49 && bytes[11] === 0x20;
    if (isAvi) return "avi";
    if (b0 === 0x00 && b1 === 0x00 && b2 === 0x01 && (b3 === 0xba || b3 === 0xb3)) return "mpg";
    if (b0 === 0x47) return "ts";
  }
  return prefix === "videos" ? "mp4" : "";
}

export function normalizeMimeType(prefix, rawMime, ext) {
  const clean = String(rawMime ?? "").split(";")[0].trim().toLowerCase();
  const rule = MEDIA_RULES[prefix];
  if (rule?.mimeTypes.has(clean)) {
    if (clean === "audio/mp3") return "audio/mpeg";
    if (clean === "audio/m4a" || clean === "audio/x-m4a") return "audio/mp4";
    if (clean === "audio/x-aac" || clean === "audio/aacp") return "audio/aac";
    if (clean === "video/avi") return "video/x-msvideo";
    return clean;
  }
  if (prefix === "videos" && clean.startsWith("video/")) {
    return clean;
  }
  const fallbackByExt = {
    mp3: "audio/mpeg",
    m4a: "audio/mp4",
    aac: "audio/aac",
    mp4: "video/mp4",
    mov: "video/quicktime",
    webm: "video/webm",
    m4v: "video/x-m4v",
    mkv: "video/x-matroska",
    "3gp": "video/3gpp",
    "3g2": "video/3gpp2",
    avi: "video/x-msvideo",
    mpg: "video/mpeg",
    mpeg: "video/mpeg",
    ts: "video/mp2t",
    jpg: "image/jpeg",
    jpeg: "image/jpeg",
    png: "image/png",
    webp: "image/webp",
    pdf: "application/pdf",
    txt: "text/plain",
    docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  };
  return fallbackByExt[ext] ?? "";
}

export function hasValidMagicBytes(prefix, bytes, ext) {
  if (!bytes || bytes.length < 4) return false;
  const b0 = bytes[0];
  const b1 = bytes[1];
  const b2 = bytes[2];
  const b3 = bytes[3];

  // Block HTML/XML/SVG, JSON, ELF, PE executables across media uploads
  if (
    b0 === 0x3c || // '<'
    b0 === 0x7b || // '{'
    (b0 === 0x7f && b1 === 0x45 && b2 === 0x4c && b3 === 0x46) || // ELF
    (b0 === 0x4d && b1 === 0x5a) // MZ/PE
  ) {
    return false;
  }

  const isId3 = b0 === 0x49 && b1 === 0x44 && b2 === 0x33;
  const isMpegSync = b0 === 0xff && (b1 & 0xe0) === 0xe0 && (b1 & 0x06) !== 0x00;
  const isFtyp =
    bytes.length >= 12 &&
    bytes[4] === 0x66 &&
    bytes[5] === 0x74 &&
    bytes[6] === 0x79 &&
    bytes[7] === 0x70;
  const isAdts = b0 === 0xff && (b1 & 0xf6) === 0xf0;
  const isAdif = b0 === 0x41 && b1 === 0x44 && b2 === 0x49 && b3 === 0x46;
  const isEbml = b0 === 0x1a && b1 === 0x45 && b2 === 0xdf && b3 === 0xa3; // WebM/Matroska
  const isAvi =
    bytes.length >= 12 &&
    b0 === 0x52 &&
    b1 === 0x49 &&
    b2 === 0x46 &&
    b3 === 0x46 &&
    bytes[8] === 0x41 &&
    bytes[9] === 0x56 &&
    bytes[10] === 0x49 &&
    bytes[11] === 0x20;
  const isMpegPs = b0 === 0x00 && b1 === 0x00 && b2 === 0x01 && (b3 === 0xba || b3 === 0xb3);
  const isMpegTs = b0 === 0x47;
  const isQuickTimeAtom =
    bytes.length >= 8 &&
    bytes[4] === 0x6d && bytes[5] === 0x6f && bytes[6] === 0x6f && bytes[7] === 0x76; // moov
  const isWideAtom =
    bytes.length >= 8 &&
    ((bytes[4] === 0x77 && bytes[5] === 0x69 && bytes[6] === 0x64 && bytes[7] === 0x65) ||
      (bytes[4] === 0x6d && bytes[5] === 0x64 && bytes[6] === 0x61 && bytes[7] === 0x74)); // wide/mdat
  const isJpeg = b0 === 0xff && b1 === 0xd8 && b2 === 0xff;
  const isPng = b0 === 0x89 && b1 === 0x50 && b2 === 0x4e && b3 === 0x47;
  const isWebp =
    bytes.length >= 12 &&
    b0 === 0x52 &&
    b1 === 0x49 &&
    b2 === 0x46 &&
    b3 === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50;
  const isPdf = b0 === 0x25 && b1 === 0x50 && b2 === 0x44 && b3 === 0x46;
  const isZip = b0 === 0x50 && b1 === 0x4b && b2 === 0x03 && b3 === 0x04;

  if (prefix === "audio" || prefix === "podcasts") {
    if (ext === "mp3") return isId3 || isMpegSync;
    if (ext === "m4a") return isFtyp;
    if (ext === "aac") return isAdts || isAdif || isFtyp || isId3;
    return isId3 || isMpegSync || isFtyp || isAdts || isAdif;
  }
  if (prefix === "videos") {
    if (ext === "webm" || ext === "mkv") return isEbml || isFtyp;
    if (ext === "avi") return isAvi || isFtyp;
    if (ext === "mpg" || ext === "mpeg" || ext === "ts") return isMpegPs || isMpegTs || isFtyp;
    return isFtyp || isQuickTimeAtom || isWideAtom || isEbml || isAvi || isMpegPs || isMpegTs;
  }
  if (prefix === "thumbnails") {
    if (ext === "jpg" || ext === "jpeg") return isJpeg;
    if (ext === "png") return isPng;
    if (ext === "webp") return isWebp;
    return isJpeg || isPng || isWebp;
  }
  if (prefix === "documents") {
    if (ext === "pdf") return isPdf;
    if (ext === "docx") return isZip;
    return true;
  }
  return false;
}

export function validateMediaUpload({ prefix, fileName, mimeType, bytes }) {
  let cleanPrefix;
  try {
    cleanPrefix = normalizePrefix(prefix);
  } catch (err) {
    return { valid: false, status: 400, code: "INVALID_PREFIX", message: err.message };
  }

  const rule = MEDIA_RULES[cleanPrefix];
  if (!bytes || bytes.byteLength === 0) {
    return { valid: false, status: 400, code: "EMPTY_FILE", message: "Uploaded file is empty (0 bytes)." };
  }
  if (bytes.byteLength > rule.maxBytes) {
    const maxMb = Math.round(rule.maxBytes / (1024 * 1024));
    return {
      valid: false,
      status: 413,
      code: "FILE_TOO_LARGE",
      message: `File exceeds the ${maxMb} MB limit for ${cleanPrefix}/.`,
    };
  }

  const rawExt = extractExtension(fileName);
  const rawMimeClean = String(mimeType ?? "").split(";")[0].trim().toLowerCase();
  const ext = (rawExt && rule.extensions.has(rawExt))
    ? rawExt
    : (cleanPrefix === "videos" && !rawExt ? inferExtensionFromMimeOrBytes(cleanPrefix, rawMimeClean, bytes) : rawExt);

  if (!rule.extensions.has(ext)) {
    return {
      valid: false,
      status: 415,
      code: "UNSUPPORTED_EXTENSION",
      message: `Unsupported file extension '.${ext || "none"}' for ${cleanPrefix}/. Allowed: ${Array.from(rule.extensions).join(", ")}.`,
    };
  }

  const isAllowedVideoMime = cleanPrefix === "videos" && (rawMimeClean.startsWith("video/") || rule.mimeTypes.has(rawMimeClean));
  if (rawMimeClean && rawMimeClean !== "application/octet-stream" && !rule.mimeTypes.has(rawMimeClean) && !isAllowedVideoMime) {
    return {
      valid: false,
      status: 415,
      code: "UNSUPPORTED_MIME",
      message: `Unsupported Content-Type '${rawMimeClean}' for ${cleanPrefix}/.`,
    };
  }

  if (!hasValidMagicBytes(cleanPrefix, bytes, ext)) {
    return {
      valid: false,
      status: 415,
      code: "INVALID_FILE_SIGNATURE",
      message: `File content does not match a valid ${ext.toUpperCase()} file signature.`,
    };
  }

  const normalizedMime = normalizeMimeType(cleanPrefix, rawMimeClean, ext) || (cleanPrefix === "videos" ? "video/mp4" : "application/octet-stream");
  return {
    valid: true,
    prefix: cleanPrefix,
    extension: ext,
    normalizedMimeType: normalizedMime,
  };
}

export function buildUniqueObjectKey(prefix, originalFileName, ext) {
  const cleanPrefix = normalizePrefix(prefix);
  const rawExt = extractExtension(originalFileName);
  const resolvedExt = (ext || rawExt || "bin").toLowerCase();
  const rawBase = String(originalFileName ?? "media")
    .trim()
    .split("/")
    .pop()
    ?.split("\\")
    .pop() ?? "media";
  const withoutKnownExt = rawExt ? rawBase.slice(0, Math.max(0, rawBase.length - rawExt.length - 1)) : rawBase;
  const baseName =
    withoutKnownExt
      .normalize("NFKD")
      .replace(/[^a-zA-Z0-9._-]/g, "_")
      .replace(/_+/g, "_")
      .replace(/^[._-]+|[._-]+$/g, "")
      .slice(0, 64) || "media";

  const timestamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  return `${cleanPrefix}/${timestamp}_${crypto.randomUUID()}_${baseName}.${resolvedExt}`;
}

export function toAsciiHeaderMetadataValue(value, maxLen = 256) {
  const raw = String(value ?? "").replace(/[\r\n\u0000-\u001f\u007f]/g, " ").trim();
  const encoded = encodeURIComponent(raw);
  return (encoded || "media").slice(0, maxLen);
}

export function isSafeB2ObjectKey(key) {
  const trimmed = String(key ?? "").trim();
  if (!trimmed || trimmed.length > 512) return false;
  if (trimmed.startsWith("/") || trimmed.includes("..") || trimmed.includes("\\")) return false;
  const prefix = trimmed.split("/")[0]?.toLowerCase() ?? "";
  if (!ALLOWED_PREFIXES.includes(prefix)) return false;
  return /^[a-zA-Z0-9._/-]+$/.test(trimmed);
}

export function computeSha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

/**
 * Reusable Backblaze B2 S3-compatible Cloud Storage service using AWS SDK v3.
 * Never logs or exposes B2_KEY_ID or B2_APPLICATION_KEY.
 */
export class BackblazeB2StorageService {
  constructor(b2Config, options = {}) {
    this.bucketName = b2Config.bucketName;
    this.bucketId = b2Config.bucketId || "";
    this.endpoint = b2Config.endpoint;
    this.region = b2Config.region;
    this.isConfigured = Boolean(b2Config.isConfigured);
    this.presignFn = options.presignFn ?? getSignedUrl;
    this.multipartThresholdBytes = Number(options.multipartThresholdBytes) > 0
      ? Number(options.multipartThresholdBytes)
      : DEFAULT_MULTIPART_THRESHOLD_BYTES;
    this.multipartPartSizeBytes = Number(options.multipartPartSizeBytes) > 0
      ? Number(options.multipartPartSizeBytes)
      : DEFAULT_MULTIPART_PART_BYTES;

    if (options.s3Client) {
      this.s3 = options.s3Client;
      this.isConfigured = true;
    } else if (this.isConfigured) {
      this.s3 = new S3Client({
        region: this.region,
        endpoint: this.endpoint,
        forcePathStyle: true,
        requestChecksumCalculation: "WHEN_REQUIRED",
        responseChecksumValidation: "WHEN_REQUIRED",
        credentials: {
          accessKeyId: b2Config.keyId,
          secretAccessKey: b2Config.applicationKey,
        },
        maxAttempts: 3,
      });
    } else {
      this.s3 = null;
    }
  }

  ensureReady() {
    if (!this.s3 || !this.isConfigured) {
      const err = new Error(
        "Backblaze B2 credentials are not configured on the backend server. Set B2_KEY_ID and B2_APPLICATION_KEY in backend environment settings.",
      );
      err.code = "B2_NOT_CONFIGURED";
      err.status = 503;
      throw err;
    }
  }

  classifyB2Error(err) {
    const name = String(err?.name ?? err?.Code ?? err?.code ?? "").trim();
    const message = String(err?.message ?? "").trim();
    const status = Number(err?.$metadata?.httpStatusCode ?? err?.status ?? 0) || 0;
    const lower = `${name} ${message}`.toLowerCase();

    if (lower.includes("invalidaccesskeyid") || lower.includes("keyid") && lower.includes("invalid")) {
      return {
        errorCategory: "INVALID_KEY_ID",
        hint: "Verify B2_KEY_ID matches an active Application Key ID in your Backblaze B2 console.",
      };
    }
    if (lower.includes("signaturedoesnotmatch") || lower.includes("invalidsecretaccesskey") || lower.includes("malformed") && lower.includes("key")) {
      return {
        errorCategory: "INVALID_APPLICATION_KEY",
        hint: "B2_APPLICATION_KEY does not match B2_KEY_ID. Re-enter the exact applicationKey generated by Backblaze B2.",
      };
    }
    if (lower.includes("authorizationheader") || lower.includes("region") || lower.includes("permanentredirect") || lower.includes("enotfound") || lower.includes("getaddrinfo")) {
      return {
        errorCategory: "WRONG_REGION_OR_ENDPOINT",
        hint: `Verify B2_ENDPOINT (${this.endpoint}) and B2_REGION (${this.region}) match your bucket cluster.`,
      };
    }
    if (lower.includes("nosuchbucket") || status === 404) {
      return {
        errorCategory: "BUCKET_NOT_FOUND",
        hint: `Bucket '${this.bucketName}' was not found on endpoint '${this.endpoint}'.`,
      };
    }
    if (lower.includes("accessdenied") || lower.includes("unauthorized") || status === 403) {
      return {
        errorCategory: "ACCESS_DENIED",
        hint: `Ensure the B2 application key grants listBuckets/listFiles, readFiles, writeFiles, and deleteFiles on '${this.bucketName}'.`,
      };
    }
    if (lower.includes("econnrefused") || lower.includes("etimedout") || lower.includes("fetch failed") || lower.includes("timeout")) {
      return {
        errorCategory: "NETWORK_ERROR",
        hint: "Backend server could not reach the Backblaze B2 endpoint over HTTPS.",
      };
    }
    return {
      errorCategory: "B2_CONNECTION_ERROR",
      hint: "Check Backblaze B2 credentials, bucket permissions, endpoint, and region.",
    };
  }

  async testConnection({ verifyWriteReadDelete = false } = {}) {
    const baseInfo = {
      provider: "Backblaze B2",
      bucket: this.bucketName,
      bucketId: this.bucketId,
      region: this.region,
      endpoint: this.endpoint,
    };

    if (!this.s3 || !this.isConfigured) {
      return {
        ...baseInfo,
        connected: false,
        errorCategory: "NOT_CONFIGURED",
        capabilities: { canList: false, canWrite: false, canRead: false, canDelete: false },
        message: "Backblaze B2 credentials (B2_KEY_ID and B2_APPLICATION_KEY) are not configured in backend environment variables.",
      };
    }

    const capabilities = { canList: false, canWrite: false, canRead: false, canDelete: false };
    try {
      try {
        await this.s3.send(new HeadBucketCommand({ Bucket: this.bucketName }));
      } catch (headErr) {
        // HTTP HEAD responses have no XML body, so S3 client reports UnknownError on 403/404.
        // Fall back to ListObjectsV2Command(MaxKeys: 1) so the full S3 XML error code is parsed.
        if (headErr?.name && headErr.name !== "UnknownError" && headErr.name !== "Unknown") {
          throw headErr;
        }
        await this.s3.send(new ListObjectsV2Command({ Bucket: this.bucketName, MaxKeys: 1 }));
      }

      if (!verifyWriteReadDelete) {
        return {
          ...baseInfo,
          connected: true,
          errorCategory: null,
          capabilities,
          message: `Connected to Backblaze B2 private bucket '${this.bucketName}' (${this.region}).`,
        };
      }

      // Deep verification: List -> Put -> Head -> Range Get -> Delete cleanup
      await this.s3.send(new ListObjectsV2Command({ Bucket: this.bucketName, MaxKeys: 1 }));
      capabilities.canList = true;

      const probeKey = `_healthchecks/b2_probe_${Date.now()}.txt`;
      const probeBytes = Buffer.from("B2_EDGE_PROBE_OK", "utf8");
      await this.s3.send(
        new PutObjectCommand({
          Bucket: this.bucketName,
          Key: probeKey,
          Body: probeBytes,
          ContentType: "text/plain",
        }),
      );
      capabilities.canWrite = true;

      try {
        const head = await this.s3.send(new HeadObjectCommand({ Bucket: this.bucketName, Key: probeKey }));
        const rangeObj = await this.s3.send(
          new GetObjectCommand({ Bucket: this.bucketName, Key: probeKey, Range: "bytes=0-3" }),
        );
        capabilities.canRead = Boolean(head && rangeObj);
      } finally {
        try {
          await this.s3.send(new DeleteObjectCommand({ Bucket: this.bucketName, Key: probeKey }));
          capabilities.canDelete = true;
        } catch {
          capabilities.canDelete = false;
        }
      }

      const missingPerm = Object.entries(capabilities).filter(([, ok]) => !ok).map(([k]) => k);
      if (missingPerm.length > 0) {
        return {
          ...baseInfo,
          connected: false,
          errorCategory: "ACCESS_DENIED",
          capabilities,
          message: `Connected to bucket, but capability check failed for: ${missingPerm.join(", ")}.`,
        };
      }

      return {
        ...baseInfo,
        connected: true,
        errorCategory: null,
        capabilities,
        verifiedRoundTrip: true,
        message: `Verified live Backblaze B2 List, Write, Head, Range-Read, and Delete on '${this.bucketName}' (${this.region}).`,
      };
    } catch (err) {
      const { errorCategory, hint } = this.classifyB2Error(err);
      const rawMsg = err?.name ? `${err.name}: ${err.message}` : "Failed to connect to Backblaze B2 bucket.";
      return {
        ...baseInfo,
        connected: false,
        errorCategory,
        capabilities,
        message: `${rawMsg} ${hint}`.trim(),
      };
    }
  }

  async uploadObject({
    prefix,
    originalFileName,
    bytes,
    mimeType,
    metadata = {},
    onProgress,
    maxRetries = 3,
    multipartThresholdBytes,
    multipartPartSizeBytes,
  }) {
    this.ensureReady();
    const validation = validateMediaUpload({ prefix, fileName: originalFileName, mimeType, bytes });
    if (!validation.valid) {
      const err = new Error(validation.message);
      err.code = validation.code;
      err.status = validation.status;
      throw err;
    }

    const objectKey = buildUniqueObjectKey(validation.prefix, originalFileName, validation.extension);
    const sha256 = computeSha256Hex(bytes);
    const safeMetadata = {};
    for (const [k, v] of Object.entries(metadata)) {
      if (v !== undefined && v !== null) {
        safeMetadata[String(k).toLowerCase().replace(/[^a-z0-9_-]/g, "_")] = toAsciiHeaderMetadataValue(v, 256);
      }
    }
    safeMetadata.original_filename = toAsciiHeaderMetadataValue(originalFileName, 256);
    safeMetadata.sha256 = sha256;

    const threshold = Number(multipartThresholdBytes) > 0
      ? Number(multipartThresholdBytes)
      : this.multipartThresholdBytes;
    const partSize = Math.max(
      1,
      Number(multipartPartSizeBytes) > 0 ? Number(multipartPartSizeBytes) : this.multipartPartSizeBytes,
    );
    const useMultipart = bytes.byteLength >= threshold && bytes.byteLength > partSize;

    let lastError = null;
    for (let attempt = 1; attempt <= Math.max(1, maxRetries); attempt++) {
      let activeUploadId = null;
      let partsCount = 1;
      try {
        if (typeof onProgress === "function") onProgress(0.1);
        if (useMultipart) {
          const created = await this.s3.send(
            new CreateMultipartUploadCommand({
              Bucket: this.bucketName,
              Key: objectKey,
              ContentType: validation.normalizedMimeType,
              Metadata: safeMetadata,
            }),
          );
          activeUploadId = created.UploadId;
          if (!activeUploadId) {
            throw new Error("Backblaze B2 did not return an UploadId for multipart upload.");
          }

          const totalParts = Math.ceil(bytes.byteLength / partSize);
          partsCount = totalParts;
          const completedParts = [];
          for (let partNumber = 1; partNumber <= totalParts; partNumber++) {
            const start = (partNumber - 1) * partSize;
            const end = Math.min(start + partSize, bytes.byteLength);
            const slice = bytes.subarray(start, end);
            const partRes = await this.s3.send(
              new UploadPartCommand({
                Bucket: this.bucketName,
                Key: objectKey,
                UploadId: activeUploadId,
                PartNumber: partNumber,
                Body: slice,
                ContentLength: slice.byteLength,
              }),
            );
            completedParts.push({
              PartNumber: partNumber,
              ETag: partRes.ETag ?? `"part-${partNumber}"`,
            });
            if (typeof onProgress === "function") {
              onProgress(0.1 + 0.78 * (partNumber / totalParts));
            }
          }

          await this.s3.send(
            new CompleteMultipartUploadCommand({
              Bucket: this.bucketName,
              Key: objectKey,
              UploadId: activeUploadId,
              MultipartUpload: { Parts: completedParts },
            }),
          );
          activeUploadId = null;
        } else {
          await this.s3.send(
            new PutObjectCommand({
              Bucket: this.bucketName,
              Key: objectKey,
              Body: bytes,
              ContentType: validation.normalizedMimeType,
              ContentLength: bytes.byteLength,
              Metadata: safeMetadata,
            }),
          );
        }
        if (typeof onProgress === "function") onProgress(0.9);

        // Verify object exists and size matches after upload
        const head = await this.getObjectMetadata(objectKey);
        if (!head.exists) {
          throw new Error("Uploaded object failed post-upload existence verification.");
        }
        if (head.contentLength !== null && head.contentLength !== bytes.byteLength) {
          throw new Error(
            `Uploaded object size mismatch (expected ${bytes.byteLength}, stored ${head.contentLength}).`,
          );
        }

        if (typeof onProgress === "function") onProgress(1.0);
        return {
          provider: "backblaze_b2",
          bucket: this.bucketName,
          objectKey,
          originalFileName: String(originalFileName),
          mimeType: validation.normalizedMimeType,
          fileSizeBytes: bytes.byteLength,
          contentHash: sha256,
          etag: head.etag ?? "",
          multipartUsed: useMultipart,
          partsCount,
        };
      } catch (err) {
        if (activeUploadId) {
          await this.s3
            .send(
              new AbortMultipartUploadCommand({
                Bucket: this.bucketName,
                Key: objectKey,
                UploadId: activeUploadId,
              }),
            )
            .catch(() => {});
        }
        lastError = err;
        if (attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, 150 * attempt));
        }
      }
    }
    throw lastError ?? new Error("Backblaze B2 upload failed after retries.");
  }

  async initiateMultipartUpload({ prefix, originalFileName, mimeType, metadata = {} }) {
    this.ensureReady();
    const cleanPrefix = normalizePrefix(prefix);
    const rule = MEDIA_RULES[cleanPrefix];
    const rawExt = extractExtension(originalFileName);
    const ext = (rawExt && rule.extensions.has(rawExt))
      ? rawExt
      : (cleanPrefix === "videos" && !rawExt ? inferExtensionFromMimeOrBytes(cleanPrefix, mimeType, null) : rawExt);
    if (!rule.extensions.has(ext)) {
      const err = new Error(`Unsupported extension '.${ext}' for ${cleanPrefix}/.`);
      err.status = 415;
      err.code = "UNSUPPORTED_EXTENSION";
      throw err;
    }
    const normalizedMime = normalizeMimeType(cleanPrefix, mimeType, ext);
    if (!normalizedMime) {
      const err = new Error(`Unsupported MIME type '${mimeType}' for ${cleanPrefix}/.`);
      err.status = 415;
      err.code = "UNSUPPORTED_MIME";
      throw err;
    }
    const objectKey = buildUniqueObjectKey(cleanPrefix, originalFileName, ext);
    const safeMetadata = { original_filename: toAsciiHeaderMetadataValue(originalFileName, 256) };
    for (const [k, v] of Object.entries(metadata)) {
      if (v !== undefined && v !== null) {
        safeMetadata[String(k).toLowerCase().replace(/[^a-z0-9_-]/g, "_")] = toAsciiHeaderMetadataValue(v, 256);
      }
    }
    const resp = await this.s3.send(
      new CreateMultipartUploadCommand({
        Bucket: this.bucketName,
        Key: objectKey,
        ContentType: normalizedMime,
        Metadata: safeMetadata,
      }),
    );
    return {
      provider: "backblaze_b2",
      bucket: this.bucketName,
      objectKey,
      uploadId: resp.UploadId,
      mimeType: normalizedMime,
      recommendedPartSizeBytes: this.multipartPartSizeBytes,
    };
  }

  async getPresignedUploadPartUrl({ objectKey, uploadId, partNumber, expiresInSeconds = 300 }) {
    this.ensureReady();
    if (!isSafeB2ObjectKey(objectKey) || !String(uploadId ?? "").trim()) {
      const err = new Error("Valid objectKey and uploadId are required.");
      err.status = 400;
      throw err;
    }
    const safePart = Math.floor(Number(partNumber));
    if (!Number.isFinite(safePart) || safePart < 1 || safePart > 10000) {
      const err = new Error("partNumber must be an integer between 1 and 10000.");
      err.status = 400;
      throw err;
    }
    const clampedTtl = Math.max(60, Math.min(Math.floor(Number(expiresInSeconds) || 300), 900));
    const command = new UploadPartCommand({
      Bucket: this.bucketName,
      Key: objectKey,
      UploadId: String(uploadId).trim(),
      PartNumber: safePart,
    });
    const uploadUrl = await this.presignFn(this.s3, command, { expiresIn: clampedTtl });
    return {
      objectKey,
      uploadId: String(uploadId).trim(),
      partNumber: safePart,
      uploadUrl,
      expiresIn: clampedTtl,
      expiresAt: Math.floor(Date.now() / 1000) + clampedTtl,
    };
  }

  async completeMultipartUpload({ objectKey, uploadId, parts }) {
    this.ensureReady();
    if (!isSafeB2ObjectKey(objectKey) || !String(uploadId ?? "").trim()) {
      const err = new Error("Valid objectKey and uploadId are required.");
      err.status = 400;
      throw err;
    }
    if (!Array.isArray(parts) || parts.length === 0) {
      const err = new Error("Completed parts array is required.");
      err.status = 400;
      throw err;
    }
    const formattedParts = parts
      .map((p) => ({
        PartNumber: Number(p.PartNumber ?? p.partNumber),
        ETag: String(p.ETag ?? p.etag ?? "").trim(),
      }))
      .filter((p) => Number.isInteger(p.PartNumber) && p.PartNumber >= 1 && p.ETag)
      .sort((a, b) => a.PartNumber - b.PartNumber);

    if (formattedParts.length === 0) {
      const err = new Error("Each part requires valid PartNumber and ETag.");
      err.status = 400;
      throw err;
    }

    await this.s3.send(
      new CompleteMultipartUploadCommand({
        Bucket: this.bucketName,
        Key: objectKey,
        UploadId: String(uploadId).trim(),
        MultipartUpload: { Parts: formattedParts },
      }),
    );

    const meta = await this.getObjectMetadata(objectKey);
    if (!meta.exists) {
      throw new Error("Completed multipart upload failed existence verification.");
    }
    return {
      provider: "backblaze_b2",
      bucket: this.bucketName,
      objectKey,
      fileSizeBytes: meta.contentLength ?? 0,
      mimeType: meta.contentType ?? "application/octet-stream",
      etag: meta.etag ?? "",
      partsCount: formattedParts.length,
    };
  }

  async abortMultipartUpload({ objectKey, uploadId }) {
    this.ensureReady();
    if (!isSafeB2ObjectKey(objectKey) || !String(uploadId ?? "").trim()) {
      const err = new Error("Valid objectKey and uploadId are required.");
      err.status = 400;
      throw err;
    }
    await this.s3.send(
      new AbortMultipartUploadCommand({
        Bucket: this.bucketName,
        Key: objectKey,
        UploadId: String(uploadId).trim(),
      }),
    );
    return { aborted: true, objectKey, uploadId: String(uploadId).trim() };
  }

  async listObjects(prefix = "", maxKeys = 1000) {
    this.ensureReady();
    const cleanPrefix = prefix ? `${normalizePrefix(prefix)}/` : "";
    const objects = [];
    let continuationToken = undefined;

    do {
      const resp = await this.s3.send(
        new ListObjectsV2Command({
          Bucket: this.bucketName,
          Prefix: cleanPrefix || undefined,
          MaxKeys: Math.min(1000, Math.max(1, maxKeys)),
          ContinuationToken: continuationToken,
        }),
      );
      for (const item of resp.Contents ?? []) {
        if (item.Key) {
          objects.push({
            key: item.Key,
            size: Number(item.Size ?? 0),
            lastModified: item.LastModified ? new Date(item.LastModified).toISOString() : null,
            etag: item.ETag ?? "",
          });
        }
      }
      continuationToken = resp.IsTruncated ? resp.NextContinuationToken : undefined;
    } while (continuationToken && objects.length < maxKeys);

    return objects;
  }

  async getObjectMetadata(key) {
    this.ensureReady();
    if (!isSafeB2ObjectKey(key)) {
      return { exists: false, key, contentLength: null, contentType: null, etag: null, metadata: {} };
    }
    try {
      const resp = await this.s3.send(
        new HeadObjectCommand({
          Bucket: this.bucketName,
          Key: key,
        }),
      );
      return {
        exists: true,
        key,
        contentLength: typeof resp.ContentLength === "number" ? resp.ContentLength : null,
        contentType: resp.ContentType ?? null,
        etag: resp.ETag ?? null,
        lastModified: resp.LastModified ? new Date(resp.LastModified).toISOString() : null,
        metadata: resp.Metadata ?? {},
      };
    } catch (err) {
      if (err?.name === "NotFound" || err?.$metadata?.httpStatusCode === 404) {
        return { exists: false, key, contentLength: null, contentType: null, etag: null, metadata: {} };
      }
      throw err;
    }
  }

  async objectExists(key) {
    const meta = await this.getObjectMetadata(key);
    return meta.exists;
  }

  async downloadObject(key, rangeHeader = null) {
    this.ensureReady();
    if (!isSafeB2ObjectKey(key)) {
      const err = new Error("Invalid Backblaze B2 object key.");
      err.status = 400;
      throw err;
    }
    const cleanRange = rangeHeader ? String(rangeHeader).trim() : null;
    if (cleanRange && !/^bytes=\d*-\d*$/.test(cleanRange)) {
      const err = new Error("Invalid HTTP Range header.");
      err.status = 416;
      err.code = "INVALID_RANGE";
      throw err;
    }
    const resp = await this.s3.send(
      new GetObjectCommand({
        Bucket: this.bucketName,
        Key: key,
        ...(cleanRange ? { Range: cleanRange } : {}),
      }),
    );
    const isPartial = Boolean(resp.ContentRange || cleanRange);
    return {
      body: resp.Body,
      contentType: resp.ContentType ?? "application/octet-stream",
      contentLength: resp.ContentLength ?? null,
      contentRange: resp.ContentRange ?? null,
      acceptRanges: resp.AcceptRanges ?? "bytes",
      etag: resp.ETag ?? "",
      statusCode: isPartial ? 206 : 200,
    };
  }

  async getPresignedDownloadUrl(key, expiresInSeconds = 300) {
    this.ensureReady();
    if (!isSafeB2ObjectKey(key)) {
      const err = new Error("Invalid Backblaze B2 object key.");
      err.status = 400;
      throw err;
    }
    const clampedTtl = Math.max(60, Math.min(Math.floor(Number(expiresInSeconds) || 300), 900));
    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: key,
    });
    const url = await this.presignFn(this.s3, command, { expiresIn: clampedTtl });
    return {
      signedUrl: url,
      expiresIn: clampedTtl,
      expiresAt: Math.floor(Date.now() / 1000) + clampedTtl,
    };
  }

  async getPresignedUploadUrl({ prefix, originalFileName, mimeType, expiresInSeconds = 300 }) {
    this.ensureReady();
    const cleanPrefix = normalizePrefix(prefix);
    const rule = MEDIA_RULES[cleanPrefix];
    const rawExt = extractExtension(originalFileName);
    const ext = (rawExt && rule.extensions.has(rawExt))
      ? rawExt
      : (cleanPrefix === "videos" && !rawExt ? inferExtensionFromMimeOrBytes(cleanPrefix, mimeType, null) : rawExt);
    if (!rule.extensions.has(ext)) {
      const err = new Error(`Unsupported extension '.${ext}' for ${cleanPrefix}/.`);
      err.status = 415;
      throw err;
    }
    const normalizedMime = normalizeMimeType(cleanPrefix, mimeType, ext);
    if (!normalizedMime) {
      const err = new Error(`Unsupported MIME type '${mimeType}' for ${cleanPrefix}/.`);
      err.status = 415;
      throw err;
    }
    const objectKey = buildUniqueObjectKey(cleanPrefix, originalFileName, ext);
    const clampedTtl = Math.max(60, Math.min(Math.floor(Number(expiresInSeconds) || 300), 600));
    const command = new PutObjectCommand({
      Bucket: this.bucketName,
      Key: objectKey,
      ContentType: normalizedMime,
    });
    const uploadUrl = await this.presignFn(this.s3, command, { expiresIn: clampedTtl });
    return {
      provider: "backblaze_b2",
      bucket: this.bucketName,
      objectKey,
      mimeType: normalizedMime,
      uploadUrl,
      expiresIn: clampedTtl,
      expiresAt: Math.floor(Date.now() / 1000) + clampedTtl,
    };
  }

  async deleteObject(key) {
    this.ensureReady();
    if (!isSafeB2ObjectKey(key)) {
      const err = new Error("Invalid Backblaze B2 object key.");
      err.status = 400;
      throw err;
    }
    await this.s3.send(
      new DeleteObjectCommand({
        Bucket: this.bucketName,
        Key: key,
      }),
    );
    return { deleted: true, key };
  }

  /**
   * Measures real stored object counts and total bytes across allowed prefixes.
   * Returns null metrics if B2 is unavailable (never fabricates fake usage statistics).
   */
  async getBucketStats() {
    if (!this.s3 || !this.isConfigured) {
      return {
        available: false,
        totalBytes: null,
        totalFiles: null,
        audioCount: null,
        podcastCount: null,
        videoCount: null,
        thumbnailCount: null,
        documentCount: null,
      };
    }
    try {
      const all = await this.listObjects("", 1000);
      let totalBytes = 0;
      let audioCount = 0;
      let podcastCount = 0;
      let videoCount = 0;
      let thumbnailCount = 0;
      let documentCount = 0;

      for (const obj of all) {
        totalBytes += obj.size;
        if (obj.key.startsWith("audio/")) audioCount++;
        else if (obj.key.startsWith("podcasts/")) podcastCount++;
        else if (obj.key.startsWith("videos/")) videoCount++;
        else if (obj.key.startsWith("thumbnails/")) thumbnailCount++;
        else if (obj.key.startsWith("documents/")) documentCount++;
      }

      return {
        available: true,
        totalBytes,
        totalFiles: all.length,
        audioCount,
        podcastCount,
        videoCount,
        thumbnailCount,
        documentCount,
      };
    } catch {
      return {
        available: false,
        totalBytes: null,
        totalFiles: null,
        audioCount: null,
        podcastCount: null,
        videoCount: null,
        thumbnailCount: null,
        documentCount: null,
      };
    }
  }
}
