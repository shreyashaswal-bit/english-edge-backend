// Safe, resumable, non-destructive Supabase Storage -> Backblaze B2 migration service.
// Guarantees:
// - NEVER deletes original files in Supabase Storage (`english-edge-audio`, `english-edge-videos`).
// - NEVER modifies or uploads YouTube video records (`source_type === 'youtube'`).
// - Verifies B2 object existence and byte size BEFORE updating metadata references.
// - Supports retry/resume and returns a detailed migration report.

import { isSafeB2ObjectKey } from "./b2StorageService.js";

export class SafeB2MigrationService {
  constructor(b2Service, supabaseService) {
    this.b2 = b2Service;
    this.supabase = supabaseService;
  }

  async migrate({ mediaType = "all", dryRun = false, limit = 50 } = {}) {
    const startedAt = new Date().toISOString();
    const report = {
      startedAt,
      completedAt: null,
      dryRun: Boolean(dryRun),
      originalSupabaseMediaPreserved: true,
      migrated: 0,
      skipped: 0,
      failed: 0,
      items: [],
    };

    if (!dryRun) {
      this.b2.ensureReady();
    }

    const includePodcasts = mediaType === "all" || mediaType === "podcasts" || mediaType === "audio";
    const includeVideos = mediaType === "all" || mediaType === "videos";

    if (includePodcasts) {
      const podcasts = await this.supabase.listAudioPodcasts(false);
      for (const row of podcasts.slice(0, limit)) {
        const provider = String(row.storage_provider ?? "supabase").toLowerCase();
        const existingB2Key = String(row.b2_object_key ?? "").trim();
        const audioPath = String(row.audio_path ?? "").trim();

        if ((provider === "backblaze_b2" && existingB2Key) || isSafeB2ObjectKey(audioPath)) {
          report.skipped++;
          report.items.push({ type: "podcast", id: row.id, status: "SKIPPED_ALREADY_MIGRATED", key: existingB2Key || audioPath });
          continue;
        }
        if (!audioPath) {
          report.skipped++;
          report.items.push({ type: "podcast", id: row.id, status: "SKIPPED_NO_LEGACY_SUPABASE_PATH" });
          continue;
        }
        if (dryRun) {
          report.items.push({ type: "podcast", id: row.id, title: row.title, status: "PENDING_MIGRATION", legacyPath: audioPath });
          continue;
        }

        try {
          const { bytes, contentType } = await this.supabase.downloadFromSupabaseStorage("english-edge-audio", audioPath);
          const origName = String(row.original_file_name || audioPath.split("/").pop() || "podcast.mp3");
          const uploaded = await this.b2.uploadObject({
            prefix: "podcasts",
            originalFileName: origName,
            bytes,
            mimeType: row.mime_type || contentType,
            metadata: { migrated_from: "supabase", source_id: row.id },
          });

          // Verify stored object in B2 before switching DB reference
          const verified = await this.b2.getObjectMetadata(uploaded.objectKey);
          if (!verified.exists || verified.contentLength !== bytes.byteLength) {
            throw new Error("Post-migration B2 verification failed; original metadata preserved.");
          }

          await this.supabase.upsertAudioPodcast({
            ...row,
            audio_path: uploaded.objectKey,
            storage_provider: "backblaze_b2",
            b2_object_key: uploaded.objectKey,
            original_file_name: origName,
            mime_type: uploaded.mimeType,
            migration_status: "VERIFIED",
            migrated_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          });

          report.migrated++;
          report.items.push({
            type: "podcast",
            id: row.id,
            status: "VERIFIED",
            legacySupabasePathPreserved: audioPath,
            b2ObjectKey: uploaded.objectKey,
            fileSizeBytes: uploaded.fileSizeBytes,
          });
        } catch (err) {
          report.failed++;
          report.items.push({
            type: "podcast",
            id: row.id,
            status: "FAILED",
            error: err?.message ?? "Migration failed",
          });
        }
      }
    }

    if (includeVideos) {
      const videos = await this.supabase.listVideos(false);
      for (const row of videos.slice(0, limit)) {
        const sourceType = String(row.source_type ?? "upload").toLowerCase();
        // NEVER migrate or touch YouTube videos!
        if (sourceType === "youtube" || row.youtube_video_id) {
          report.skipped++;
          report.items.push({ type: "video", id: row.id, status: "SKIPPED_YOUTUBE_UNCHANGED" });
          continue;
        }
        const provider = String(row.storage_provider ?? "supabase").toLowerCase();
        const existingB2Key = String(row.b2_object_key ?? "").trim();
        const storagePath = String(row.storage_path ?? "").trim();

        if ((provider === "backblaze_b2" && existingB2Key) || isSafeB2ObjectKey(storagePath)) {
          report.skipped++;
          report.items.push({ type: "video", id: row.id, status: "SKIPPED_ALREADY_MIGRATED", key: existingB2Key || storagePath });
          continue;
        }
        if (!storagePath) {
          report.skipped++;
          report.items.push({ type: "video", id: row.id, status: "SKIPPED_NO_LEGACY_SUPABASE_PATH" });
          continue;
        }
        if (dryRun) {
          report.items.push({ type: "video", id: row.id, title: row.title, status: "PENDING_MIGRATION", legacyPath: storagePath });
          continue;
        }

        try {
          const { bytes, contentType } = await this.supabase.downloadFromSupabaseStorage("english-edge-videos", storagePath);
          const origName = String(row.original_file_name || storagePath.split("/").pop() || "lesson.mp4");
          const uploaded = await this.b2.uploadObject({
            prefix: "videos",
            originalFileName: origName,
            bytes,
            mimeType: row.mime_type || contentType,
            metadata: { migrated_from: "supabase", source_id: row.id },
          });

          const verified = await this.b2.getObjectMetadata(uploaded.objectKey);
          if (!verified.exists || verified.contentLength !== bytes.byteLength) {
            throw new Error("Post-migration B2 verification failed; original metadata preserved.");
          }

          await this.supabase.upsertVideo({
            ...row,
            storage_path: uploaded.objectKey,
            video_url: `storage://${uploaded.objectKey}`,
            storage_provider: "backblaze_b2",
            b2_object_key: uploaded.objectKey,
            original_file_name: origName,
            mime_type: uploaded.mimeType,
            migration_status: "VERIFIED",
            migrated_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          });

          report.migrated++;
          report.items.push({
            type: "video",
            id: row.id,
            status: "VERIFIED",
            legacySupabasePathPreserved: storagePath,
            b2ObjectKey: uploaded.objectKey,
            fileSizeBytes: uploaded.fileSizeBytes,
          });
        } catch (err) {
          report.failed++;
          report.items.push({
            type: "video",
            id: row.id,
            status: "FAILED",
            error: err?.message ?? "Migration failed",
          });
        }
      }
    }

    report.completedAt = new Date().toISOString();
    return report;
  }
}
