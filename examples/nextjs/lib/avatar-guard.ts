import { createGuard } from "blobguard";

export const MAX_BYTES = 4 * 1024 * 1024; // 4 MiB

export const avatarGuard = createGuard({
  maxBytes: MAX_BYTES,
  allow: ["image/png", "image/jpeg", "image/webp"],
  image: { maxPixels: 12_000_000, rejectTrailingData: true },
});
