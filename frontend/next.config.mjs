/** @type {import('next').NextConfig} */
const nextConfig = {
  // Disable source maps in prod build to keep the image small.
  productionBrowserSourceMaps: false,
  // SSE proxy needs streaming responses to work; the App Router enables this
  // by default with Response/ReadableStream — no extra config required.
  experimental: {
    // mermaid is heavy and only needed in the browser.
  },
};

export default nextConfig;
