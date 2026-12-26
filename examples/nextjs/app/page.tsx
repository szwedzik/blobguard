export default function Page() {
  return (
    <form action="/api/avatar" method="post" encType="multipart/form-data">
      <label>
        PNG, JPEG or WebP <input type="file" name="file" required />
      </label>
      <button>Upload</button>
    </form>
  );
}
