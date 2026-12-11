import type { Metadata } from "next";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import { Shell } from "@/components/shell";
import { LiveProvider } from "@/lib/api";
import "./globals.css";

export const metadata: Metadata = { title: "CUSTOS — Autonomous Cybersecurity Intelligence", description: "Human-supervised multi-agent security monitoring for your own systems" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${GeistSans.variable} ${GeistMono.variable}`}>
      <body className="font-sans antialiased">
        <LiveProvider>
          <Shell>{children}</Shell>
        </LiveProvider>
      </body>
    </html>
  );
}
