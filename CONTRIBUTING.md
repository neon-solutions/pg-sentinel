# Contributing to pg-sentinel

## Local development

```bash
npm install
npm --prefix web install
npm run typecheck && npm test
npm --prefix web run typecheck && npm --prefix web run build
```

## Responsible disclosure

If `pg-sentinel` uncovers a potential security issue in PostgreSQL:

1. Do **not** open a public GitHub issue, PR, or social post describing the finding.
2. Review the private report via the authenticated MCP `get_report` tool and manually verify the root cause on `postgres/postgres` `master`.
3. Report confirmed issues privately to the PostgreSQL Security Team (`security@postgresql.org`) following [PostgreSQL's security disclosure policy](https://www.postgresql.org/support/security/).

## Pull requests

Keep pull requests scoped to one concern, include unit tests for pure core logic (`factory/src/budget.ts`, `factory/src/components.ts`), and verify that public dashboard queries never touch private finding or report tables.
