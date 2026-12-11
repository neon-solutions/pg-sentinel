import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-sans",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
});

export const metadata: Metadata = {
  title: "pg-sentinel — Autonomous PostgreSQL Security Factory",
  description:
    "Open-source security audit factory continuously scanning PostgreSQL master across 18 trust-boundary components with deepsec, 4-agent verification quorum, Neon AI Gateway, and live Neon Realtime telemetry.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable} dark`}>
      <body className="font-sans neon-grid-bg text-[#f3f5f8] selection:bg-[#00e599]/30 selection:text-white">
        {children}
      </body>
    </html>
  );
}
