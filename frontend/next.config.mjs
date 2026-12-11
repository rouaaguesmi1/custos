import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

const api = process.env.CUSTOS_API_URL || "http://127.0.0.1:8000";
// CUSTOS_EXPORT=1 builds static files into out/ for the desktop app, which serves them and the API from one origin.
const desktop = process.env.CUSTOS_EXPORT === "1";

export default {
  turbopack: { root: dirname(fileURLToPath(import.meta.url)) },
  devIndicators: false,
  ...(desktop
    ? { output: "export", trailingSlash: true, images: { unoptimized: true } }
    : { async rewrites() { return [{ source: "/api/:path*", destination: `${api}/api/:path*` }]; } }),
};
