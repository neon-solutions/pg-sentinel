import { ImageResponse } from "next/og";
import { SITE_TITLE } from "@/lib/site";

export const alt = SITE_TITLE;
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpengraphImage() {
  return new ImageResponse(
    <div
      style={{
        width: "100%",
        height: "100%",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        padding: "80px 88px",
        backgroundColor: "#0b0c0f",
        color: "#ededef",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
        <svg width="44" height="44" viewBox="0 0 64 64" fill="none">
          <path
            d="M63 0.0177909V63.5526L38.4178 42.2501V63.5526H0V0L63 0.0177909ZM7.72251 55.8389H30.6953V25.3238L55.2779 47.0476V7.72922L7.72251 7.71559V55.8389Z"
            fill="#34D59A"
          />
        </svg>
        <div style={{ fontSize: 34 }}>pg-sentinel</div>
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 28 }}>
        <div
          style={{
            fontSize: 72,
            lineHeight: 1.08,
            letterSpacing: "-0.03em",
            maxWidth: 960,
          }}
        >
          Continuous security auditing for PostgreSQL
        </div>
        <div style={{ fontSize: 30, lineHeight: 1.4, color: "#a1a1aa", maxWidth: 940 }}>
          Every high or critical finding is confirmed by at least three of four independent
          verifiers before a maintainer sees it.
        </div>
      </div>
      <div
        style={{
          display: "flex",
          borderTop: "1px solid #1c1f26",
          paddingTop: 28,
          fontSize: 24,
          color: "#82828b",
        }}
      >
        github.com/neon-solutions/pg-sentinel
      </div>
    </div>,
    size,
  );
}
