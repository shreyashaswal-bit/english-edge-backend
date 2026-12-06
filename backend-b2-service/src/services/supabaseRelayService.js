import { isSafeB2ObjectKey } from "./b2StorageService.js";

export const RELAY_REQ_SECTION = "B2_RPC_REQ";
export const RELAY_RES_SECTION = "B2_RPC_RES";

/**
 * Server-side Supabase Relay & Auto-Sync Service for Backblaze B2.
 *
 * Security boundaries:
 * - Runs strictly on the Node.js backend where B2_KEY_ID and B2_APPLICATION_KEY reside.
 * - Never writes or exposes B2_KEY_ID, B2_APPLICATION_KEY, or SUPABASE_SERVICE_ROLE_KEY in app_content or responses.
 * - Processes authenticated B2 presign, multipart, verification, status, connection-test, and deletion requests
 *   from the Android client even when direct localhost HTTP is across a remote emulator boundary.
 */
export class SupabaseB2RelayService {
  constructor({ config, b2, supabase, migrationService }) {
    this.config = config;
    this.b2 = b2;
    this.supabase = supabase;
    this.migrationService = migrationService;
    this.isRunning = false;
    this.inFlightKeys = new Set();
    this.pollTimer = null;
    this.syncTimer = null;
  }

  async listRelayRequests() {
    if (!this.config.supabase.isConfigured) return [];
    const res = await this.supabase.fetchImpl(
      `${this.supabase.url}/rest/v1/app_content?section=eq.${RELAY_REQ_SECTION}&select=key,label,value,updated_by,updated_at&order=updated_at.asc&limit=20`,
      { method: "GET", headers: this.supabase.serviceHeaders() },
    );
    if (!res.ok) return [];
    const rows = await res.json();
    return Array.isArray(rows) ? rows : [];
  }

  async writeRelayResponse(reqKey, resultPayload) {
    const resKey = reqKey.replace(/^b2_req_/, "b2_res_");
    await this.supabase.upsertAppContentItem({
      key: resKey,
      section: RELAY_RES_SECTION,
      label: "B2_RPC_RESPONSE",
      value: JSON.stringify({
        ...resultPayload,
        respondedAt: new Date().toISOString(),
      }),
      updated_by: "backend-b2-service",
      updated_at: new Date().toISOString(),
    });
  }

  async deleteAppContentKey(key) {
    await this.supabase.fetchImpl(
      `${this.supabase.url}/rest/v1/app_content?key=eq.${encodeURIComponent(key)}`,
      { method: "DELETE", headers: this.supabase.serviceHeaders() },
    );
  }

  async cleanupStaleRelayEntries() {
    try {
      const res = await this.supabase.fetchImpl(
        `${this.supabase.url}/rest/v1/app_content?section=in.(${RELAY_REQ_SECTION},${RELAY_RES_SECTION})&select=key,updated_at`,
        { method: "GET", headers: this.supabase.serviceHeaders() },
      );
      if (!res.ok) return;
      const rows = await res.json();
      if (!Array.isArray(rows)) return;
      const cutoff = Date.now() - 120 * 1000; // 2 minutes TTL
      for (const row of rows) {
        const ts = Date.parse(row.updated_at || "");
        if (!Number.isNaN(ts) && ts < cutoff) {
          await this.deleteAppContentKey(row.key).catch(() => {});
        }
      }
    } catch {
      // Ignore cleanup errors
    }
  }

  async executeRelayAction(action, payload = {}) {
    switch (action) {
      case "test_connection": {
        const verifyWriteReadDelete = Boolean(payload.verify_write_read_delete ?? false);
        const diag = await this.b2.testConnection({ verifyWriteReadDelete });
        return { ok: diag.connected, status: diag.connected ? 200 : 503, data: diag };
      }

      case "storage_status": {
        const [conn, stats, podcasts, videos] = await Promise.all([
          this.b2.testConnection(),
          this.b2.getBucketStats(),
          this.supabase.listAudioPodcasts(false).catch(() => []),
          this.supabase.listVideos(false).catch(() => []),
        ]);
        const migratedPodcasts = podcasts.filter(
          (p) => p.storage_provider === "backblaze_b2" || isSafeB2ObjectKey(p.b2_object_key || p.audio_path),
        ).length;
        const legacyPodcasts = Math.max(0, podcasts.length - migratedPodcasts);
        const uploadedVideos = videos.filter((v) => String(v.source_type ?? "upload").toLowerCase() !== "youtube");
        const youtubeVideos = videos.length - uploadedVideos.length;
        const migratedVideos = uploadedVideos.filter(
          (v) => v.storage_provider === "backblaze_b2" || isSafeB2ObjectKey(v.b2_object_key || v.storage_path),
        ).length;
        const legacyVideos = Math.max(0, uploadedVideos.length - migratedVideos);

        return {
          ok: true,
          status: 200,
          data: {
            provider: "Backblaze B2",
            connected: conn.connected,
            connectionMessage: conn.message,
            errorCategory: conn.errorCategory ?? null,
            capabilities: conn.capabilities ?? null,
            bucketName: this.config.b2.bucketName,
            bucketId: this.config.b2.bucketId,
            region: this.config.b2.region,
            endpoint: this.config.b2.endpoint,
            storageUsageBytes: stats.available ? stats.totalBytes : null,
            totalUploadedFiles: stats.available ? stats.totalFiles : null,
            audioFileCount: stats.available ? stats.audioCount : null,
            podcastFileCount: stats.available ? stats.podcastCount : null,
            videoFileCount: stats.available ? stats.videoCount : null,
            thumbnailFileCount: stats.available ? stats.thumbnailCount : null,
            documentFileCount: stats.available ? stats.documentCount : null,
            youtubeVideosPreservedCount: youtubeVideos,
            uploadSuccessCount: stats.available ? stats.totalFiles : 0,
            uploadFailureCount: 0,
            recentUploads: [],
            uploadErrors: [],
            migrationStatus: {
              migratedPodcasts,
              legacySupabasePodcasts: legacyPodcasts,
              migratedVideos,
              legacySupabaseVideos: legacyVideos,
              originalSupabaseMediaPreserved: true,
            },
          },
        };
      }

      case "presign_upload": {
        const prefix = String(payload.prefix ?? "videos").trim();
        const fileName = String(payload.file_name ?? payload.original_file_name ?? "").trim();
        const mimeType = String(payload.mime_type ?? "video/mp4").trim();
        const expiresIn = Number(payload.expires_in ?? 600);
        const res = await this.b2.getPresignedUploadUrl({
          prefix,
          originalFileName: fileName,
          mimeType,
          expiresInSeconds: expiresIn,
        });
        return {
          ok: true,
          status: 200,
          data: {
            provider: "backblaze_b2",
            bucket: res.bucket,
            object_key: res.objectKey,
            mime_type: res.mimeType,
            upload_url: res.uploadUrl,
            expires_in: res.expiresIn,
            expires_at: res.expiresAt,
          },
        };
      }

      case "multipart_init": {
        const prefix = String(payload.prefix ?? "videos").trim();
        const fileName = String(payload.file_name ?? "").trim();
        const mimeType = String(payload.mime_type ?? "video/mp4").trim();
        const initRes = await this.b2.initiateMultipartUpload({
          prefix,
          originalFileName: fileName,
          mimeType,
        });
        return {
          ok: true,
          status: 201,
          data: {
            provider: initRes.provider,
            bucket: initRes.bucket,
            object_key: initRes.objectKey,
            upload_id: initRes.uploadId,
            mime_type: initRes.mimeType,
            recommended_part_size_bytes: initRes.recommendedPartSizeBytes,
          },
        };
      }

      case "multipart_part_url": {
        const objectKey = String(payload.object_key ?? "").trim();
        const uploadId = String(payload.upload_id ?? "").trim();
        const partNumber = Number(payload.part_number);
        const partRes = await this.b2.getPresignedUploadPartUrl({
          objectKey,
          uploadId,
          partNumber,
          expiresInSeconds: 600,
        });
        return {
          ok: true,
          status: 200,
          data: {
            object_key: partRes.objectKey,
            upload_id: partRes.uploadId,
            part_number: partRes.partNumber,
            upload_url: partRes.uploadUrl,
            expires_in: partRes.expiresIn,
            expires_at: partRes.expiresAt,
          },
        };
      }

      case "multipart_complete": {
        const objectKey = String(payload.object_key ?? "").trim();
        const uploadId = String(payload.upload_id ?? "").trim();
        const parts = Array.isArray(payload.parts) ? payload.parts : [];
        const completed = await this.b2.completeMultipartUpload({
          objectKey,
          uploadId,
          parts,
        });
        return {
          ok: true,
          status: 200,
          data: {
            provider: completed.provider,
            bucket: completed.bucket,
            object_key: completed.objectKey,
            storage_path: completed.objectKey,
            file_size_bytes: completed.fileSizeBytes,
            mime_type: completed.mimeType,
            etag: completed.etag,
            parts_count: completed.partsCount,
          },
        };
      }

      case "multipart_abort": {
        const objectKey = String(payload.object_key ?? "").trim();
        const uploadId = String(payload.upload_id ?? "").trim();
        const aborted = await this.b2.abortMultipartUpload({ objectKey, uploadId });
        return { ok: true, status: 200, data: aborted };
      }

      case "verify_object": {
        const objectKey = String(payload.object_key ?? "").trim();
        const expectedSize = Number(payload.expected_size_bytes ?? 0);
        if (!isSafeB2ObjectKey(objectKey)) {
          return {
            ok: false,
            status: 400,
            data: { code: "INVALID_OBJECT_KEY", message: `Invalid Backblaze B2 object key '${objectKey}'.` },
          };
        }
        const meta = await this.b2.getObjectMetadata(objectKey);
        if (!meta.exists || !meta.contentLength || meta.contentLength <= 0) {
          return {
            ok: false,
            status: 422,
            data: {
              code: "OBJECT_NOT_FOUND_IN_B2",
              message: `Backblaze B2 verification failed: object '${objectKey}' does not exist in bucket '${this.config.b2.bucketName}'.`,
            },
          };
        }
        if (expectedSize > 0 && meta.contentLength !== expectedSize) {
          return {
            ok: false,
            status: 422,
            data: {
              code: "OBJECT_SIZE_MISMATCH",
              message: `Backblaze B2 object size mismatch (expected ${expectedSize} bytes, stored ${meta.contentLength} bytes).`,
            },
          };
        }
        return {
          ok: true,
          status: 200,
          data: {
            verified: true,
            provider: "backblaze_b2",
            bucket: this.config.b2.bucketName,
            object_key: objectKey,
            file_size_bytes: meta.contentLength,
            mime_type: meta.contentType ?? "video/mp4",
            etag: meta.etag ?? "",
          },
        };
      }

      case "playback_url": {
        const mediaType = String(payload.media_type ?? "video").trim().toLowerCase();
        const id = String(payload.id ?? "").trim();
        const objectKeyOrPath = String(payload.object_key ?? payload.storage_path ?? "").trim();
        const expiresIn = Math.max(60, Math.min(Number(payload.expires_in ?? 300) || 300, 900));

        let resolvedKey = isSafeB2ObjectKey(objectKeyOrPath) ? objectKeyOrPath : "";
        let legacyPath = !resolvedKey ? objectKeyOrPath : "";

        if (mediaType === "video") {
          const video = await this.supabase.findVideo({
            id: id || undefined,
            storagePath: objectKeyOrPath || undefined,
            b2ObjectKey: resolvedKey || undefined,
          });
          if (video) {
            if (String(video.source_type ?? "").toLowerCase() === "youtube" || video.youtube_video_id) {
              return {
                ok: true,
                status: 200,
                data: {
                  provider: "youtube",
                  source_type: "youtube",
                  video_id: video.id,
                  youtube_video_id: video.youtube_video_id,
                  signed_url: video.video_url,
                  video_url: video.video_url,
                },
              };
            }
            const candidate = String(video.b2_object_key || video.storage_path || "").trim();
            if (isSafeB2ObjectKey(candidate)) {
              resolvedKey = candidate;
            } else if (candidate) {
              legacyPath = candidate;
            }
          }
        } else {
          const podcast = await this.supabase.findAudioPodcast({
            id: id || undefined,
            audioPath: objectKeyOrPath || undefined,
            b2ObjectKey: resolvedKey || undefined,
          });
          if (podcast) {
            const candidate = String(podcast.b2_object_key || podcast.audio_path || "").trim();
            if (isSafeB2ObjectKey(candidate)) {
              resolvedKey = candidate;
            } else if (candidate) {
              legacyPath = candidate;
            }
          }
        }

        if (resolvedKey) {
          const meta = await this.b2.getObjectMetadata(resolvedKey);
          if (!meta.exists) {
            return {
              ok: false,
              status: 404,
              data: {
                code: "OBJECT_NOT_FOUND_IN_B2",
                message: `Media object '${resolvedKey}' was not found in Backblaze B2 bucket '${this.config.b2.bucketName}'.`,
              },
            };
          }
          const signed = await this.b2.getPresignedDownloadUrl(resolvedKey, expiresIn);
          return {
            ok: true,
            status: 200,
            data: {
              provider: "backblaze_b2",
              object_key: resolvedKey,
              file_size_bytes: meta.contentLength ?? 0,
              mime_type: meta.contentType ?? (mediaType === "video" ? "video/mp4" : "audio/mpeg"),
              signed_url: signed.signedUrl,
              expires_in: signed.expiresIn,
              expires_at: signed.expiresAt,
            },
          };
        }

        if (legacyPath) {
          const bucket = mediaType === "video" ? "english-edge-videos" : "english-edge-audio";
          const fallbackSigned = await this.supabase.createSupabaseFallbackSignedUrl(bucket, legacyPath, expiresIn);
          return {
            ok: true,
            status: 200,
            data: {
              provider: "supabase_fallback",
              storage_path: legacyPath,
              signed_url: fallbackSigned.signedUrl,
              expires_in: fallbackSigned.expiresIn,
              expires_at: fallbackSigned.expiresAt,
            },
          };
        }

        return {
          ok: false,
          status: 404,
          data: { code: "MEDIA_NOT_FOUND", message: "No playable Backblaze B2 object key or storage path found." },
        };
      }

      case "delete_object": {
        const objectKey = String(payload.object_key ?? "").trim();
        if (!isSafeB2ObjectKey(objectKey)) {
          return {
            ok: false,
            status: 400,
            data: { code: "INVALID_OBJECT_KEY", message: "Valid B2 object key required." },
          };
        }
        await this.b2.deleteObject(objectKey);
        return {
          ok: true,
          status: 200,
          data: { deleted: true, object_key: objectKey },
        };
      }

      case "migrate": {
        const mediaType = String(payload.media_type ?? "all").trim().toLowerCase();
        const dryRun = Boolean(payload.dry_run ?? false);
        const report = await this.migrationService.migrate({ mediaType, dryRun });
        return { ok: true, status: 200, data: report };
      }

      default:
        return {
          ok: false,
          status: 400,
          data: { code: "UNKNOWN_ACTION", message: `Unsupported relay action '${action}'.` },
        };
    }
  }

  async pollOnce() {
    if (!this.isRunning) return;
    try {
      const requests = await this.listRelayRequests();
      for (const reqRow of requests) {
        const reqKey = String(reqRow.key ?? "").trim();
        if (!reqKey || this.inFlightKeys.has(reqKey)) continue;
        this.inFlightKeys.add(reqKey);
        this.handleSingleRequest(reqRow).finally(() => {
          this.inFlightKeys.delete(reqKey);
        });
      }
    } catch {
      // Ignore transient network errors
    }
  }

  async handleSingleRequest(reqRow) {
    const reqKey = String(reqRow.key ?? "").trim();
    try {
      let parsed = {};
      try {
        parsed = JSON.parse(reqRow.value || "{}");
      } catch {
        parsed = {};
      }
      const action = String(parsed.action || reqRow.label || "").trim().toLowerCase();
      const payload = parsed.payload ?? {};
      const result = await this.executeRelayAction(action, payload);
      await this.writeRelayResponse(reqKey, result);
    } catch (err) {
      await this.writeRelayResponse(reqKey, {
        ok: false,
        status: err?.status ?? 500,
        data: {
          code: err?.code ?? "B2_RELAY_ERROR",
          message: err?.message ?? "Backblaze B2 backend operation failed.",
        },
      }).catch(() => {});
    } finally {
      await this.deleteAppContentKey(reqKey).catch(() => {});
    }
  }

  /**
   * Automatically synchronizes any unmigrated uploaded videos (such as 'MASTI') or podcasts
   * from legacy Supabase Storage into Backblaze B2 (`english-edge-media`) without deleting
   * original records or creating duplicate rows.
   */
  async syncUnmigratedMediaToB2() {
    if (!this.b2.isConfigured || !this.config.supabase.isConfigured) return null;
    try {
      const videos = await this.supabase.listVideos(false);
      const unmigratedVideos = videos.filter((v) => {
        const isYt = String(v.source_type ?? "").toLowerCase() === "youtube" || Boolean(v.youtube_video_id);
        if (isYt) return false;
        const path = String(v.b2_object_key || v.storage_path || "").trim();
        return path.length > 0 && !isSafeB2ObjectKey(path);
      });
      const podcasts = await this.supabase.listAudioPodcasts(false);
      const unmigratedPodcasts = podcasts.filter((p) => {
        const path = String(p.b2_object_key || p.audio_path || "").trim();
        return path.length > 0 && !isSafeB2ObjectKey(path);
      });

      if (unmigratedVideos.length === 0 && unmigratedPodcasts.length === 0) {
        return null;
      }

      const report = await this.migrationService.runMigration({ mediaType: "all", dryRun: false });
      return report;
    } catch {
      return null;
    }
  }

  start({ pollIntervalMs = 350, syncIntervalMs = 15000 } = {}) {
    if (this.isRunning) return;
    this.isRunning = true;
    this.cleanupStaleRelayEntries();
    this.syncUnmigratedMediaToB2();

    this.pollTimer = setInterval(() => {
      this.pollOnce();
    }, pollIntervalMs);

    this.syncTimer = setInterval(() => {
      this.cleanupStaleRelayEntries();
      this.syncUnmigratedMediaToB2();
    }, syncIntervalMs);
  }

  stop() {
    this.isRunning = false;
    if (this.pollTimer) clearInterval(this.pollTimer);
    if (this.syncTimer) clearInterval(this.syncTimer);
    this.pollTimer = null;
    this.syncTimer = null;
  }
}
