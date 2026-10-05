import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "Dashcam Platform Console",
  description: "Operator and debugging console for the JT/T 808 + JT/T 1078 platform",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>
        <header className="top">
          <h1>Dashcam Platform</h1>
          <nav>
            <Link href="/">Overview</Link>
            <Link href="/devices">Devices</Link>
            <Link href="/live">Live video</Link>
            <Link href="/findings">Findings</Link>
            <Link href="/inspector">Inspector</Link>
          </nav>
          <div className="spacer" />
          <span className="muted mono">JT/T 808-2019 · JT/T 1078-2016</span>
        </header>
        <main className="wrap">{children}</main>
      </body>
    </html>
  );
}
