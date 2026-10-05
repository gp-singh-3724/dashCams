import type { Metadata } from "next";
import { LiveConsole } from "@/components/LiveConsole";

export const metadata: Metadata = {
  title: "Live video · Dashcam Platform Console",
};

/**
 * Live video.
 *
 * The picture is built from the media server's fragmented-MP4 endpoint through
 * Media Source Extensions, with no player library involved. That is a
 * deliberate constraint and also the only correct choice here: the FLV
 * endpoint is one dependency away from working but can never carry H.265, and
 * a fleet where any variant can be configured for HEVC would then have
 * channels the console simply cannot show.
 *
 * Only the viewer needs to be interactive, so the shell stays a server
 * component.
 */
export default function Live() {
  return (
    <>
      <div className="panel">
        <h2>Live video</h2>
        <p className="note">
          Streams are delivered as fragmented MP4 and decoded by the browser
          through Media Source Extensions — no player library, no plugin. H.264
          plays everywhere; H.265 needs a browser with an HEVC decoder, and the
          viewer says so plainly rather than showing a black rectangle.
        </p>
      </div>
      <LiveConsole />
    </>
  );
}
