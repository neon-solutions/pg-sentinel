export type ComponentLayer =
  | "network"
  | "access-control"
  | "sql-engine"
  | "storage"
  | "extensions"
  | "client";

export interface PostgresComponent {
  readonly id: string;
  readonly name: string;
  readonly layer: ComponentLayer;
  readonly priority: 1 | 2 | 3;
  readonly paths: readonly string[];
  readonly trustBoundary: string;
  readonly focusAreas: readonly string[];
}

export const PG_COMPONENTS: readonly PostgresComponent[] = [
  {
    id: "wire-protocol-auth",
    name: "Wire Protocol & Auth",
    layer: "network",
    priority: 1,
    paths: [
      "src/backend/libpq",
      "src/backend/postmaster",
      "src/common/scram-common.c",
      "src/common/saslprep.c",
    ],
    trustBoundary:
      "Unauthenticated TCP/TLS client bytes entering postmaster startup, wire framing, HBA matching, and SCRAM/GSSAPI/OAuth/SSPI authentication.",
    focusAreas: [
      "Pre-authentication buffer or integer overflows in packet framing and startup options",
      "Authentication bypass or downgrade in HBA, SCRAM-SHA-256, GSSAPI, SSPI, or OAuth",
      "Unbounded memory allocation or pre-auth connection state corruption",
    ],
  },
  {
    id: "ddl-acl-privileges",
    name: "DDL, ACL & Privileges",
    layer: "access-control",
    priority: 1,
    paths: [
      "src/backend/commands",
      "src/backend/catalog",
    ],
    trustBoundary:
      "Authenticated low-privilege role invoking DDL, GRANT/REVOKE, SECURITY DEFINER, SET ROLE, COPY, or catalog lookups.",
    focusAreas: [
      "Role privilege escalation from non-superuser to superuser or role owner",
      "search_path or object-resolution TOCTOU during DDL, REFRESH, or SECURITY DEFINER",
      "Missing ACL checks on catalogs, tablespaces, subscriptions, publications, or COPY",
    ],
  },
  {
    id: "builtin-datatypes-io",
    name: "Built-in Data Types & I/O",
    layer: "sql-engine",
    priority: 1,
    paths: ["src/backend/utils/adt"],
    trustBoundary:
      "Untrusted SQL values and binary wire parameters parsed by C input/receive functions (JSONB, XML, array, numeric, bytea, datetime, range, network).",
    focusAreas: [
      "Heap/stack buffer overflows and out-of-bounds reads in *_in and *_recv functions",
      "Integer overflows in allocation size math for varlena, arrays, JSONB, and XML",
      "Memory disclosure of uninitialized backend memory via crafted binary receive input",
    ],
  },
  {
    id: "sql-parser-rewrite",
    name: "SQL Parser & RLS Rewrite",
    layer: "sql-engine",
    priority: 1,
    paths: [
      "src/backend/parser",
      "src/backend/rewrite",
    ],
    trustBoundary:
      "Untrusted SQL text transformed into parse trees and rewritten with views, rules, and Row-Level Security (RLS) policies.",
    focusAreas: [
      "Row-Level Security policy bypass via views, rules, MERGE, ON CONFLICT, or returning clauses",
      "Parser or rewriter stack/memory safety defects reachable by any SQL user",
      "Security-invoker vs security-definer view privilege boundary confusion",
    ],
  },
  {
    id: "encoding-mb-regex",
    name: "Multibyte Encoding & Regex",
    layer: "sql-engine",
    priority: 1,
    paths: [
      "src/backend/utils/mb",
      "src/backend/regex",
      "src/common/unicode",
    ],
    trustBoundary:
      "Untrusted client-encoded strings and regular expressions converted across character sets and evaluated in backend C routines.",
    focusAreas: [
      "Invalid multibyte sequence handling enabling quoting bypass or buffer over-read",
      "Out-of-bounds indexing or integer overflow in regex compilation and execution",
      "Locale/collation normalization or UTF-8 validation bypasses",
    ],
  },
  {
    id: "planner-optimizer",
    name: "Planner & Security Barriers",
    layer: "sql-engine",
    priority: 2,
    paths: [
      "src/backend/optimizer",
      "src/backend/statistics",
    ],
    trustBoundary:
      "Untrusted queries planned over RLS-protected tables, security_barrier views, and pg_statistic metadata.",
    focusAreas: [
      "Non-leakproof operator or function pushed below a security barrier or RLS qual",
      "Leakage of hidden rows through error side channels or planner statistics",
      "Memory corruption or assertion failure in partition pruning or join planning",
    ],
  },
  {
    id: "executor-expressions",
    name: "Executor & Expression Eval",
    layer: "sql-engine",
    priority: 2,
    paths: [
      "src/backend/executor",
      "src/backend/nodes",
    ],
    trustBoundary:
      "Compiled SQL query plans executing tuple deforming, expression evaluation, subplans, triggers, and partition routing.",
    focusAreas: [
      "Use-after-free or stale MemoryContext access across tuple slots and expression steps",
      "Trigger or generated-column execution under wrong security context (SECURITY_RESTRICTED_OPERATION)",
      "Cross-partition or subplan state corruption leading to out-of-bounds access",
    ],
  },
  {
    id: "pl-procedural-langs",
    name: "Procedural Languages (PL/*)",
    layer: "extensions",
    priority: 1,
    paths: [
      "src/pl/plpgsql",
      "src/pl/plperl",
      "src/pl/plpython",
      "src/pl/tcl",
    ],
    trustBoundary:
      "Non-superuser code executing inside trusted procedural languages (plpgsql, plperl, pltcl) and SPI call boundaries.",
    focusAreas: [
      "Sandbox escape in trusted PL/Perl or PL/Tcl to arbitrary filesystem or OS access",
      "Privilege escalation across SPI calls, trigger transitions, or SECURITY DEFINER boundaries",
      "Memory corruption in PL parameter marshaling or exception handling",
    ],
  },
  {
    id: "tcop-guc-protocol",
    name: "Query Dispatch & GUCs",
    layer: "access-control",
    priority: 2,
    paths: [
      "src/backend/tcop",
      "src/backend/utils/init",
      "src/backend/utils/misc",
    ],
    trustBoundary:
      "Extended query protocol Bind/Execute messages, session startup options, and GUC parameter hooks.",
    focusAreas: [
      "Non-superuser mutating SUSET/PGC_POSTMASTER settings or bypassing GUC check hooks",
      "Portal or prepared-statement lifecycle bugs causing use-after-free or stale permissions",
      "Session-reset or SET ROLE context leaks across pooled or parallel worker sessions",
    ],
  },
  {
    id: "replication-logical-wal",
    name: "Logical Replication & WAL",
    layer: "storage",
    priority: 2,
    paths: [
      "src/backend/replication",
      "src/backend/access/transam",
    ],
    trustBoundary:
      "Replication protocol messages, logical decoding output plugins, apply workers, and publication/subscription filters.",
    focusAreas: [
      "Logical replication apply worker executing triggers or expressions as superuser instead of table owner",
      "Row-filter or column-list bypass leaking restricted data to subscribers",
      "Bounds or integer errors in walsender/walreceiver message framing",
    ],
  },
  {
    id: "fdw-external-data",
    name: "FDWs & External Connections",
    layer: "extensions",
    priority: 2,
    paths: [
      "src/backend/foreign",
      "contrib/postgres_fdw",
      "contrib/file_fdw",
      "contrib/dblink",
    ],
    trustBoundary:
      "Non-superuser querying foreign tables or dblink using user mappings, connection strings, and remote server responses.",
    focusAreas: [
      "Credential disclosure or unauthorized connection reuse across user mappings",
      "Option injection allowing non-superuser to supply forbidden libpq parameters (e.g. sslkey, passfile)",
      "Server-side arbitrary file read via file_fdw or copy option confusion",
    ],
  },
  {
    id: "client-libpq-oauth",
    name: "libpq & OAuth Client",
    layer: "client",
    priority: 2,
    paths: [
      "src/interfaces/libpq",
      "src/interfaces/libpq-oauth",
      "src/interfaces/ecpg",
    ],
    trustBoundary:
      "Untrusted or MITM Postgres server responses, TLS certificates, OAuth bearer flows, and connection URIs processed by libpq.",
    focusAreas: [
      "Memory corruption or OOB reads when parsing hostile server protocol messages",
      "TLS certificate verification, sslmode, or channel-binding bypass",
      "OAuth token leakage, redirect handling flaws, or SSRF in libpq-oauth",
    ],
  },
  {
    id: "cli-dump-restore",
    name: "pg_dump, psql & Backup Tools",
    layer: "client",
    priority: 1,
    paths: [
      "src/bin/pg_dump",
      "src/bin/psql",
      "src/bin/pg_basebackup",
      "src/bin/pg_upgrade",
    ],
    trustBoundary:
      "Untrusted database object names, comments, definitions, and server output dumped by pg_dump and executed by a superuser in psql.",
    focusAreas: [
      "SQL injection or psql meta-command (\\!) injection via crafted object identifiers, literals, or comments in pg_dump output",
      "Path traversal in pg_basebackup tar/manifest extraction or tablespace mapping",
      "Privilege escalation when a superuser restores a non-superuser schema",
    ],
  },
  {
    id: "crypto-pgcrypto",
    name: "pgcrypto & Common Crypto",
    layer: "extensions",
    priority: 2,
    paths: [
      "contrib/pgcrypto",
      "src/common/cryptohash.c",
      "src/common/cryptohash_openssl.c",
      "src/common/hmac.c",
      "src/common/hmac_openssl.c",
    ],
    trustBoundary:
      "Untrusted ciphertext, keys, PGP packets, and password hashes processed by pgcrypto and common crypto helpers.",
    focusAreas: [
      "Buffer overflows or integer underflows parsing untrusted OpenPGP packets in pgcrypto",
      "Memory disclosure or non-constant-time secret comparison",
      "Broken padding, IV reuse, or OpenSSL error-queue mishandling",
    ],
  },
  {
    id: "storage-smgr-ipc",
    name: "Storage Manager, IPC & Paths",
    layer: "storage",
    priority: 3,
    paths: ["src/backend/storage"],
    trustBoundary:
      "Shared memory, DSM segments, file/buffer managers, and filesystem path resolution triggered by SQL backends.",
    focusAreas: [
      "Path traversal or symlink following outside PGDATA in file/tablespace operations",
      "Race conditions or shared-memory corruption across parallel worker DSM segments",
      "Integer overflow in buffer/block offset calculations",
    ],
  },
  {
    id: "access-methods-indexes",
    name: "Access Methods & Indexes",
    layer: "storage",
    priority: 3,
    paths: [
      "src/backend/access/heap",
      "src/backend/access/nbtree",
      "src/backend/access/gin",
      "src/backend/access/gist",
      "src/backend/access/brin",
      "src/backend/access/hash",
      "src/backend/access/spgist",
    ],
    trustBoundary:
      "User-controlled index keys, TOASTed datums, and custom operator classes processed by heap and index access methods.",
    focusAreas: [
      "Out-of-bounds memory access or stack corruption on extreme key sizes or compressed TOAST datums",
      "Visibility/MVCC isolation bugs leaking uncommitted or deleted tuple data",
      "Integer overflow in page/offset arithmetic during index build or scan",
    ],
  },
  {
    id: "jit-llvm-codegen",
    name: "JIT & LLVM Codegen",
    layer: "sql-engine",
    priority: 3,
    paths: ["src/backend/jit"],
    trustBoundary:
      "Untrusted SQL expressions and tuple layouts compiled into native machine code via LLVM JIT.",
    focusAreas: [
      "Integer overflow or invalid pointer arithmetic emitted in JIT tuple deforming",
      "Type confusion or out-of-bounds read/write in compiled expression IR",
      "Resource exhaustion or memory corruption when compiling pathological SQL expressions",
    ],
  },
  {
    id: "contrib-extensions-core",
    name: "Core Contrib Extensions",
    layer: "extensions",
    priority: 2,
    paths: [
      "contrib/xml2",
      "contrib/hstore",
      "contrib/ltree",
      "contrib/citext",
      "contrib/cube",
      "contrib/pageinspect",
      "contrib/amcheck",
    ],
    trustBoundary:
      "Untrusted SQL inputs to widely deployed contrib extensions and superuser checks on low-level inspection extensions.",
    focusAreas: [
      "XXE, SSRF, or memory corruption in contrib/xml2",
      "Buffer overflows or out-of-bounds reads in ltree/hstore/cube parsers",
      "Missing superuser privilege checks in pageinspect or amcheck functions",
    ],
  },
] as const;

export function getComponentById(id: string): PostgresComponent | undefined {
  return PG_COMPONENTS.find((c) => c.id === id);
}

export function buildComponentInfoMarkdown(
  component: PostgresComponent,
  commitSha: string,
): string {
  return `# PostgreSQL Security Audit Context: ${component.name}

Target: \`postgres/postgres\` (\`master\`, commit \`${commitSha}\`)
Component ID: \`${component.id}\`
Layer: \`${component.layer}\`
Scoped paths:
${component.paths.map((p) => `- \`${p}\``).join("\n")}

## Trust Boundary

${component.trustBoundary}

## Primary Focus Areas

${component.focusAreas.map((f) => `- ${f}`).join("\n")}

## Official PostgreSQL Security Team Threat Model (Strict Anti-Noise Gate)

Only report issues that represent genuine security vulnerabilities under the PostgreSQL security policy:
1. **Attacker privilege level:** The attacker is EITHER unauthenticated (pre-auth network) OR an authenticated non-superuser database role (or a malicious remote server when auditing client libraries like \`libpq\` / \`pg_dump\`).
2. **Exclude superuser-only bugs:** Issues that already require \`SUPERUSER\` privileges (or filesystem access to \`PGDATA\`) are NOT security vulnerabilities unless they escape a documented restricted-superuser boundary.
3. **Exclude non-security defects:** Do NOT report dead code, compiler warnings, style nits, theoretical null derefs guarded by earlier checks, or \`Assert()\`-only invariants unless the runtime path without assertions causes memory corruption, privilege escalation, or information disclosure.
4. **Require concrete reachability:** Every reported finding must trace an unbroken, verified call path from untrusted input (network packet, SQL query, wire parameter, remote server response, or dumped schema object) to the vulnerable C sink, citing exact file paths, function names, and line numbers.
5. **Defensive analysis only:** Do NOT generate exploit scripts, weaponized payloads, or proof-of-concept crash inputs. Document the exact source-level root cause, precondition chain, impact, and recommended defensive C patch.
`;
}
