export const SITE_NAME = "pg-sentinel";

export const SITE_TITLE = "pg-sentinel: continuous security auditing for PostgreSQL";

export const SITE_DESCRIPTION =
  "pg-sentinel scans the PostgreSQL master branch with deepsec and confirms each high or critical finding with a four-verifier quorum. Live run, spend, and finding counts.";

export const SITE_URL = new URL(
  process.env.VERCEL_PROJECT_PRODUCTION_URL
    ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
    : "http://localhost:3000",
);
