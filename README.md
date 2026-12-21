# blobguard

> Zero-dependency, universal TypeScript pre-flight security validator for untrusted file uploads.

`blobguard` inspects raw bytes (`Uint8Array`, Node `Buffer`, Web `Blob`/`File`) in sub-millisecond time — **before** files reach image decoders, archive extractors, PDF renderers, or object storage.

- Detects the true file type from magic bytes and structure (never trusts extensions or `Content-Type`).
- Blocks structural DoS: image pixel floods, malformed infinite-loop chunks, zip bombs.
- Blocks common upload attacks: MIME/extension spoofing, filename traversal, double extensions, Zip Slip, SVG XSS/XXE, active PDF content.
- Runs identically in Node.js, Bun, Deno, Cloudflare Workers, and browsers.
- Zero runtime dependencies.

Supported formats: PNG, JPEG, WebP, GIF, ZIP, SVG, PDF.

> [!NOTE]
> 🚧 v0.1 is under active development. Full usage docs and policy reference coming soon.

## License

[MIT](./LICENSE)
