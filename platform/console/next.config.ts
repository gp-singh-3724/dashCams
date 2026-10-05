import type { NextConfig } from "next";

/**
 * Where the media server (jt-media) actually listens. Its HTTP delivery
 * server defaults to :8090.
 */
const MEDIA_ORIGIN = process.env.MEDIA_ORIGIN ?? "http://localhost:8090";

/**
 * Origins the browser is allowed to talk to, beyond the console's own.
 *
 * The console reaches two other processes directly: the gateway API (fetch and
 * EventSource) and, when NEXT_PUBLIC_MEDIA_API is pointed at an absolute URL
 * rather than the same-origin rewrite below, the media server. Both are
 * configured at build time, so the policy has to be derived from the same
 * values the client code uses rather than hard-coded — a CSP that is right only
 * for localhost is a CSP that gets deleted the first time it breaks staging.
 *
 * A relative value contributes nothing: it is already covered by 'self'.
 */
function originOf(value: string | undefined): string | null {
  if (!value) return null;
  try {
    return new URL(value).origin;
  } catch {
    return null; // relative prefix such as "/media"
  }
}

const EXTRA_ORIGINS = [
  originOf(process.env.NEXT_PUBLIC_GATEWAY_API ?? "http://localhost:7809"),
  originOf(process.env.NEXT_PUBLIC_MEDIA_API),
].filter((o): o is string => o !== null);

const isDev = process.env.NODE_ENV === "development";

/**
 * Content-Security-Policy for the console.
 *
 * The console has buttons that do things an attacker would like done on an
 * operator's behalf: the reveal button discloses a device authentication code
 * that cannot be rotated for the life of the unit, and the capture toggle
 * starts recording raw traffic for a device. Both are one click inside an
 * authenticated operator's session, which is the textbook shape of a
 * clickjacking target — hence `frame-ancestors 'none'`, which is the directive
 * that actually matters here. The rest is defence in depth around a debugging
 * surface that renders attacker-influenced strings (vendor TLVs, decode errors,
 * remote addresses) on every page.
 *
 * Notes on the loose parts, so the next person does not tighten them blindly
 * and ship a blank page:
 *
 *   script-src 'unsafe-inline'  The App Router streams its RSC payload through
 *       inline `self.__next_f.push(...)` scripts. Removing 'unsafe-inline'
 *       requires a per-request nonce from middleware, which means every page
 *       becomes dynamic — a real cost for a console that is mostly static
 *       shells around client components. 'unsafe-eval' is added in development
 *       only, where the dev overlay and Fast Refresh need it.
 *
 *   style-src 'unsafe-inline'   React writes the `style` props this app uses
 *       and Next inlines critical CSS.
 *
 *   media-src blob:             LivePlayer attaches a MediaSource through
 *       URL.createObjectURL, so the video element's src is a blob: URL. Omit
 *       this and live video silently stops working.
 */
const csp = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "frame-src 'none'",
  "form-action 'self'",
  `script-src 'self' 'unsafe-inline'${isDev ? " 'unsafe-eval'" : ""}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "media-src 'self' blob:",
  "worker-src 'self' blob:",
  ["connect-src 'self'", ...EXTRA_ORIGINS].join(" "),
].join("; ");

const config: NextConfig = {
  // The console is a debugging surface for an internal network, so it is
  // deliberately not doing image optimisation, analytics or anything else that
  // would reach outside the private APN the platform runs inside.
  reactStrictMode: true,

  /**
   * Response headers for every route.
   *
   * "Internal network" is not a security boundary on its own: the console is
   * reachable from any browser that can route to it, and the browser is the
   * thing being defended here.
   */
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "Content-Security-Policy", value: csp },
          // frame-ancestors is the modern control; this covers the browsers
          // and proxies that still only understand the old header.
          { key: "X-Frame-Options", value: "DENY" },
          // The frame endpoint serves operator-supplied device payloads as
          // JSON. Content sniffing is how a payload that happens to look like
          // markup becomes markup.
          { key: "X-Content-Type-Options", value: "nosniff" },
          // Device IMEIs appear in console URLs. They must not travel to any
          // other origin in a Referer header.
          { key: "Referrer-Policy", value: "no-referrer" },
          // The console needs none of these, and a debugging surface that can
          // never ask for a camera is one fewer prompt an operator learns to
          // click through.
          {
            key: "Permissions-Policy",
            value: "camera=(), microphone=(), geolocation=(), payment=()",
          },
        ],
      },
    ];
  },

  // The media server sends no CORS headers, so a browser blocks a cross-origin
  // fetch of /streams or of a live stream before jt-media ever sees it. Serving
  // it under the console's own origin sidesteps that entirely, and it is also
  // how the platform is deployed: one reverse proxy in front of both. In
  // production, point that proxy at the same prefix and set
  // NEXT_PUBLIC_MEDIA_API to it rather than relying on this rewrite.
  async rewrites() {
    return [{ source: "/media/:path*", destination: `${MEDIA_ORIGIN}/:path*` }];
  },
};

export default config;
