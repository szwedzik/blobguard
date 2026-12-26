# blobguard examples

Small apps that validate an upload before storing it. Copy a folder, then run `npm install`.

| Example                          | Run                                       | Guide                                                                                                   |
| :------------------------------- | :---------------------------------------- | :------------------------------------------------------------------------------------------------------ |
| [`express`](./express)           | `npm start`, open http://localhost:3000   | [Express + Multer](https://szwedzik.github.io/blobguard/guide/express-multer-file-validation)           |
| [`nextjs`](./nextjs)             | `npm run dev`, open http://localhost:3000 | [Next.js](https://szwedzik.github.io/blobguard/guide/nextjs-file-upload-validation)                     |
| [`hono-workers`](./hono-workers) | `npm run dev`, open http://localhost:8787 | [Hono + Cloudflare Workers](https://szwedzik.github.io/blobguard/guide/hono-cloudflare-workers-uploads) |

To see a rejection, rename any text file to `photo.png` and upload it, or try the attack samples in the
[playground](https://szwedzik.github.io/blobguard/playground).
