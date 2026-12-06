import "dotenv/config";
import { loadBackendConfig } from "./config/env.js";
import { createApp } from "./app.js";
import { BackblazeB2StorageService } from "./services/b2StorageService.js";
import { SupabaseAuthAndDataService } from "./services/supabaseAuthService.js";
import { SafeB2MigrationService } from "./services/migrationService.js";
import { SupabaseB2RelayService } from "./services/supabaseRelayService.js";

const config = loadBackendConfig(process.env);
const b2Service = new BackblazeB2StorageService(config.b2);
const supabaseService = new SupabaseAuthAndDataService(config);
const migrationService = new SafeB2MigrationService(b2Service, supabaseService);

const app = createApp(config, {
  b2Service,
  supabaseService,
  migrationService,
});

const relay = new SupabaseB2RelayService({
  config,
  b2: b2Service,
  supabase: supabaseService,
  migrationService,
});

app.listen(config.port, () => {
  // Never log secrets or keys
  console.log(
    `[English Edge Media Backend] Listening on port ${config.port} | Provider: Backblaze B2 | Bucket: ${config.b2.bucketName} (${config.b2.region}) | Configured: ${config.b2.isConfigured}`,
  );
  relay.start();
});
