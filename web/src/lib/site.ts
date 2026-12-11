export const SITE_NAME = "pg-sentinel";

export const SITE_TITLE = "pg-sentinel: continuous security auditing for PostgreSQL";

export const SITE_DESCRIPTION =
  "pg-sentinel audits the PostgreSQL master branch with AI coding agents and checks each high or critical finding against a four-verifier quorum. Live run and spend counts.";

export const SITE_URL = new URL(
  process.env.VERCEL_PROJECT_PRODUCTION_URL
    ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
    : "http://localhost:3000",
);
