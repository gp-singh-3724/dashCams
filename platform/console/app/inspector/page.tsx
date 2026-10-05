import type { Metadata } from "next";
import { PacketInspector } from "@/components/PacketInspector";

export const metadata: Metadata = {
  title: "Packet inspector · Dashcam Platform Console",
  description:
    "Byte-level view of captured JT/T 808 frames with the decoder's field trace",
};

/**
 * The packet inspector.
 *
 * The rest of the console shows what the platform *understood*. This page shows
 * what actually arrived, next to the decoder's own account of how it read it —
 * which is the only way to settle the argument the other pages start. A field's
 * offset and length are a claim; lighting up exactly those bytes in the dump is
 * the proof.
 *
 * A server component holding a single client island: everything on the page is
 * live and interactive, but the framing copy is not, and the boundary keeps the
 * page's purpose readable without loading a component to find it.
 */
export default function Inspector() {
  return (
    <>
      <div className="panel intro">
        <h2>Packet inspector</h2>
        <p>
          Whole JT/T 808 frames as they crossed the wire — escaped bytes,
          delimiters and all — beside the field trace the decoder produced from
          them. Selecting a trace field lights up exactly the bytes it claims,
          and selecting a byte lights up every field that reads it.
        </p>
      </div>
      <PacketInspector />
    </>
  );
}
