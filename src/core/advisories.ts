/**
 * Offline table of published security advisories for popular MCP servers, and
 * the matcher that checks a launched package version against it (TS-49).
 *
 * The table is data shipped with toolsentry: nothing is fetched at scan time,
 * so it only knows what was published by `ADVISORIES_AS_OF`. A version that is
 * absent from it is NOT known to be safe, and no output may say so.
 *
 * Sources, one advisory page per ID (see `Advisory.url`): the maintainers'
 * GitHub security advisories. Ranges are the maintainers', except that a CVE
 * record's tighter lower bound is used where it gives one (mcp-atlassian), and
 * the GitHub-reviewed range is used for CVE-2025-53109 / CVE-2025-53110.
 *
 * Not listed: Kong `mcp-konnect` (CVE-2026-13341, < 1.0.0). It has no npm
 * package, so no package-runner launch could ever match a row.
 */
import type { PackageRef, Severity } from "./rules.js";

export interface Advisory {
  readonly package: string;
  readonly ecosystem: "npm" | "pypi";
  readonly ghsa: string;
  readonly cve?: string;
  readonly severity: Severity;
  /** Comparators joined by spaces (all must hold); alternatives joined by `||`. */
  readonly affected: string;
  readonly fixed: string;
  /** Primary source: the maintainers' advisory page. */
  readonly url: string;
  /** Date the row was checked against its source. */
  readonly checked: string;
}

/** `[affected, fixed, ...("<severity> GHSA-id[=CVE-id] ...")]` */
type Row = readonly [affected: string, fixed: string, ...ids: string[]];

interface KnownPackage {
  readonly name: string;
  readonly ecosystem: "npm" | "pypi";
  readonly repo: string;
  readonly checked: string;
  /** Images of this server whose tags do not state the package version. */
  readonly images?: readonly string[];
  /** Images whose `x.y.z` tags are the package version. */
  readonly versionedImages?: readonly string[];
  readonly rows: readonly Row[];
}

const REFERENCE_REPO = "modelcontextprotocol/servers";

const KNOWN_PACKAGES: readonly KnownPackage[] = [
  {
    name: "@modelcontextprotocol/server-filesystem",
    ecosystem: "npm",
    repo: REFERENCE_REPO,
    checked: "2026-12-30",
    images: ["mcp/filesystem"],
    rows: [
      ["<=0.6.2 || >=2025.1.14 <2025.7.1", "2025.7.1", "high GHSA-hc55-p739-j48w=CVE-2025-53110 GHSA-q66q-fx2p-7w4m=CVE-2025-53109"],
      ["<2.5.0", "2.5.0", "low GHSA-rppc-7pwm-qf4p"],
      ["<2.4.2", "2.4.2",
        "high GHSA-74fx-4rhc-wgcp",
        "medium GHSA-xchx-7969-4mm4 GHSA-v9mf-5f74-gfqh GHSA-wvx6-97c6-mr3g",
        "low GHSA-6ffx-f875-85xq",
      ],
      ["<2.4.0 || >=2025.1.14 <=2026.8.31", "2.4.0", "low GHSA-rq2p-q7c4-6g27"],
      ["<2.3.0 || >=2025.1.14 <=2026.8.31", "2.3.0", "medium GHSA-7m4x-rv66-mxhh GHSA-p9cv-8g75-4xcg"],
      ["=2026.8.31 || >=1.0.0 <2.0.1", "2.0.1", "medium GHSA-4gxg-m5jx-9j57"],
      [">=2025.8.21 <=2026.8.31 || >=1.0.0 <2.0.1", "2.0.1", "medium GHSA-7rgq-gccq-qphx"],
      [">=2025.1.14 <=2026.8.31 || <2.0.1", "2.0.1", "low GHSA-53mr-w429-c597"],
      [">=2025.7.1 <=2026.8.31 || >=1.0.0 <2.0.1", "2.0.1", "low GHSA-hhwq-wxfx-cj7g"],
    ],
  },
  {
    name: "@modelcontextprotocol/server-everything",
    ecosystem: "npm",
    repo: REFERENCE_REPO,
    checked: "2026-12-30",
    images: ["mcp/everything"],
    rows: [
      ["<2.4.1", "2.4.1", "medium GHSA-669j-gr7x-36h5"],
      ["<2.3.1 || >=2026.1.14 <=2026.8.31", "2.3.1", "low GHSA-38j4-j742-j7r3"],
      [">=2025.9.24 <=2026.8.31 || >=1.0.0 <2.0.1", "2.0.1", "medium GHSA-mvf5-2qqv-rg3c"],
    ],
  },
  {
    name: "@modelcontextprotocol/server-memory",
    ecosystem: "npm",
    repo: REFERENCE_REPO,
    checked: "2026-12-30",
    images: ["mcp/memory"],
    rows: [
      ["<2.2.3", "2.2.3", "medium GHSA-72p8-6x4x-6673", "low GHSA-8qfg-5898-h84g"],
      [">=1.0.0 <2.2.2", "2.2.2", "medium GHSA-48j5-hj63-c82c"],
    ],
  },
  {
    name: "mcp-server-git",
    ecosystem: "pypi",
    repo: REFERENCE_REPO,
    checked: "2026-12-30",
    images: ["mcp/git"],
    rows: [
      ["<=2026.12.18", "2026.12.25", "high GHSA-wmqp-mjqx-wrvr"],
      [">=2026.11.4 <2026.12.18", "2026.12.18", "low GHSA-3vc8-qc33-7g2j"],
      ["=2026.11.27", "2026.12.5", "high GHSA-33p6-82cm-6c2c GHSA-f3r7-67gq-3pp6 GHSA-m7x8-g56j-mf4q"],
      ["<=2026.11.27", "2026.12.5", "high GHSA-j4hr-p3xr-v32q GHSA-vv37-2wgg-9rq6", "medium GHSA-74v6-p7q4-hj96"],
      [">=2026.11.4 <2026.12.5", "2026.12.5", "low GHSA-p8rj-2xm4-cpcj"],
      [">=2026.10.28 <2026.12.5", "2026.12.5", "low GHSA-6g9w-qjjm-36hh"],
      ["<2026.12.5", "2026.12.5",
        "critical GHSA-crwj-9h86-9238 GHSA-3r4g-w7c3-fqrx GHSA-xg98-h8vw-5545",
        "critical GHSA-72h3-v69g-xwxj GHSA-pjvq-3c9r-6h2q",
        "high GHSA-v8h9-x96f-6g9w GHSA-6c7c-7g2v-v7qx GHSA-jc92-w368-24f3",
        "high GHSA-c3ph-h254-3cg4 GHSA-22r3-h6hh-63g4",
        "medium GHSA-q89q-hqvh-9586",
        "low GHSA-9mfh-3wgg-p688",
      ],
      [">=2026.11.4 <2026.11.27", "2026.11.27", "medium GHSA-wvv2-676g-r57j", "low GHSA-qf89-h82f-h5r5"],
      ["<2026.11.27", "2026.11.27", "high GHSA-6663-fm5v-gqm5", "medium GHSA-5pwg-5xfw-x322 GHSA-3whj-m8jj-x97q GHSA-f33v-89w7-f9vc"],
      [">=2026.11.4 <2026.11.18", "2026.11.18", "high GHSA-h2g3-rwxm-xfm3 GHSA-9vjp-x34c-xg6v"],
      ["<2026.11.18", "2026.11.18", "high GHSA-87qg-cmw8-jc5m GHSA-pm7p-vphh-2cg7 GHSA-8wv7-r664-7594", "medium GHSA-r2q8-f657-4r56"],
      ["<2026.11.11", "2026.11.11", "high GHSA-6hqx-gqrx-c5r2"],
      [">=2026.10.28 <2026.11.11", "2026.11.11", "medium GHSA-q74p-4wrc-q7w6"],
      ["<2026.10.28", "2026.10.28", "medium GHSA-w766-5x43-whvw=CVE-2026-134465"],
      ["<2026.1.14", "2026.1.14", "medium GHSA-vjqx-cfc4-9h6v=CVE-2026-27735"],
      ["<2025.12.18", "2025.12.18", "medium GHSA-9xwc-hfwc-8w59=CVE-2025-68144 GHSA-j22h-9j4x-23w5=CVE-2025-68145"],
      ["<2025.9.25", "2025.9.25", "medium GHSA-5cgr-j3jf-jw3v=CVE-2025-68143"],
    ],
  },
  {
    name: "mcp-server-fetch",
    ecosystem: "pypi",
    repo: REFERENCE_REPO,
    checked: "2026-12-30",
    images: ["mcp/fetch"],
    rows: [
      ["<=2026.12.5", "2026.12.11", "low GHSA-hv7x-73r7-c6pf"],
      ["<2026.12.5", "2026.12.5", "medium GHSA-3xw7-4r9f-3qf8 GHSA-8hv3-6wmw-hg7m", "low GHSA-ggc4-rvqq-2xjh GHSA-m4f6-xq5r-g74q"],
      [">=2026.10.10 <2026.11.27", "2026.11.27", "low GHSA-g7v6-hfx3-8rv6"],
      [">=2026.10.10 <2026.11.11", "2026.11.11", "low GHSA-3rxj-6jhw-qfv7=CVE-2026-134492"],
      [">=0.6.1 <2026.11.11", "2026.11.11", "low GHSA-f9hh-cmx9-2f23"],
      [">=0.6.1 <=2026.10.19", "2026.10.24", "low GHSA-3jqg-r5pp-rmp2"],
      [">=2026.10.10 <=2026.10.19", "2026.10.24", "medium GHSA-v38p-wf49-hx2j", "low GHSA-66qx-2266-pmj6"],
    ],
  },
  {
    name: "mcp-atlassian",
    ecosystem: "pypi",
    repo: "sooperset/mcp-atlassian",
    checked: "2026-12-30",
    versionedImages: ["ghcr.io/sooperset/mcp-atlassian"],
    rows: [
      ["<=0.24.8", "0.24.9", "medium GHSA-v86x-v63q-987r=CVE-2026-149066", "low GHSA-7cp7-gqfv-hg7x=CVE-2026-152929"],
      ["=0.24.8", "0.24.9", "medium GHSA-pxv4-r367-pv88=CVE-2026-152930"],
      ["<=0.24.7", "0.24.8",
        "medium GHSA-45jx-jvrm-qvm2=CVE-2026-152933 GHSA-6567-g8vf-xq69=CVE-2026-152935 GHSA-ghv2-fwfq-923p=CVE-2026-152936",
        "medium GHSA-68x4-2r5j-m2jr=CVE-2026-152669",
        "low GHSA-254j-6q43-w4c8=CVE-2026-152931 GHSA-6g2v-78xr-8523=CVE-2026-152932",
      ],
      ["=0.24.7", "0.24.8", "medium GHSA-rw8f-cvm7-4j63=CVE-2026-152934"],
      [">=0.24.5 <=0.24.7", "0.24.8", "medium GHSA-v49j-6r3q-mm6w=CVE-2026-152938"],
      ["<=0.24.6", "0.24.7", "medium GHSA-62qq-4q8q-5244=CVE-2026-152937"],
      ["=0.24.5", "0.24.6", "medium GHSA-3c26-hw8g-vvc9=CVE-2026-152943"],
      ["<0.24.5", "0.24.5",
        "high GHSA-f5qp-f5cw-2r8f=CVE-2026-152949",
        "medium GHSA-3jvr-xc3p-xhgr=CVE-2026-152944 GHSA-xqr5-x7vp-hmg9=CVE-2026-152945 GHSA-qx98-vrcc-c5w9=CVE-2026-152946",
        "medium GHSA-cvhg-qx9x-fv7g=CVE-2026-152947 GHSA-vhwv-5pg8-hh56=CVE-2026-152948",
      ],
      ["<0.24.2", "0.24.2", "low GHSA-qx5g-fhgg-wm59=CVE-2026-152950"],
      [">=0.23.1 <0.24.1", "0.24.1", "medium GHSA-2w5r-h8v2-c9cx=CVE-2026-152951"],
      ["<0.24.1", "0.24.1",
        "critical GHSA-cf68-pxw7-c8fr=CVE-2026-152952",
        "high GHSA-qh7q-jmc7-rc7j=CVE-2026-124503 GHSA-xv8h-26ch-vfh9=CVE-2026-152975",
        "medium GHSA-7876-w4xp-76fv=CVE-2026-152960 GHSA-3qhx-3fh4-8w9v=CVE-2026-152962 GHSA-jpxv-989p-f3pf=CVE-2026-152965",
        "medium GHSA-5w8q-mmhc-55fp=CVE-2026-152969",
        "low GHSA-cffg-pgvw-r443=CVE-2026-152961 GHSA-rwqj-c54w-32jr GHSA-8ffx-6c2g-75cc=CVE-2026-152977",
      ],
      [">=0.22.1 <0.24.1", "0.24.1", "high GHSA-3c6h-qwx8-hjcm=CVE-2026-152963"],
      [">=0.13.1 <0.24.1", "0.24.1", "medium GHSA-pwx2-x8g8-prvm=CVE-2026-152964"],
      [">=0.22.0 <0.24.1", "0.24.1",
        "high GHSA-rh5v-38gg-q3jj=CVE-2026-152966",
        "medium GHSA-823g-2jmv-9gmc=CVE-2026-152968 GHSA-7vjf-5wh5-87q7=CVE-2026-152976",
      ],
      [">=0.17.0 <0.24.1", "0.24.1", "medium GHSA-85p8-f4j5-j5jp=CVE-2026-152978"],
      [">=0.22.0 <=0.23.1", "0.24.0", "high GHSA-q2h8-fm7r-v7f2=CVE-2026-152967"],
      [">=0.22.0 <=0.23.0", "0.23.1", "critical GHSA-5j8j-256g-vvp5=CVE-2026-152979"],
      ["<0.22.0", "0.22.0",
        "critical GHSA-wrhw-j3f9-8vc6=CVE-2026-77244 GHSA-vc8m-84rp-53hx=CVE-2026-77254",
        "high GHSA-g5r6-gv6m-f5jv=CVE-2026-73498 GHSA-489g-7rxv-6c8q=CVE-2026-73497 GHSA-72fm-whvq-jghf=CVE-2026-77242",
        "high GHSA-wm45-qh3g-v83f=CVE-2026-73496 GHSA-3r68-hf9h-887v=CVE-2026-77243 GHSA-cc5h-2pwp-pvcc=CVE-2026-77248",
        "high GHSA-f6pj-qv47-g96w=CVE-2026-77247 GHSA-wv8v-v4c5-v75j=CVE-2026-77246 GHSA-6rrj-86cw-gg9j=CVE-2026-77245",
        "high GHSA-vc25-24vv-fxxm=CVE-2026-77253 GHSA-hgcf-4mq8-5266=CVE-2026-77274 GHSA-2xj6-xx86-cwwc=CVE-2026-77255",
        "high GHSA-mrq8-fv7v-hhjg=CVE-2026-77257 GHSA-6cr4-ccf3-x7h4=CVE-2026-77259 GHSA-93xw-j965-9mx3=CVE-2026-77258",
        "high GHSA-f4p7-qx46-wc5j=CVE-2026-77260 GHSA-6529-c226-h328=CVE-2026-77261 GHSA-p6hp-93wp-fh6p=CVE-2026-77262",
        "high GHSA-h7wj-5v37-59r2=CVE-2026-77269 GHSA-6vmq-24h2-pj7j=CVE-2026-77271",
        "medium GHSA-v9m3-wfh8-5646=CVE-2026-77249 GHSA-w66g-j6c4-hcfc=CVE-2026-77251 GHSA-g5xv-mhgm-v5f6=CVE-2026-77250",
        "medium GHSA-rqwg-9346-fjjv=CVE-2026-77252 GHSA-76pr-5669-3xf5=CVE-2026-77256 GHSA-mfv2-4wvm-9pgp=CVE-2026-77266",
        "medium GHSA-5wf4-jqxh-8gm3=CVE-2026-77267 GHSA-f26r-j276-ggg4=CVE-2026-77270 GHSA-49xv-9743-pw8w=CVE-2026-77265",
        "medium GHSA-4596-2p6p-28cv=CVE-2026-77268 GHSA-g2r2-3j32-j27x=CVE-2026-77272",
      ],
      ["<0.17.0", "0.17.0", "critical GHSA-xjgw-4wvw-rgm4=CVE-2026-27825", "high GHSA-7r34-79r5-rcc9=CVE-2026-27826"],
    ],
  },
];

export const ADVISORIES: readonly Advisory[] = KNOWN_PACKAGES.flatMap((pkg) =>
  pkg.rows.flatMap(([affected, fixed, ...groups]) =>
    groups.flatMap((group) => {
      const [severity, ...ids] = group.split(" ");
      return ids.map((id) => {
        const [ghsa, cve] = id.split("=");
        return {
          package: pkg.name,
          ecosystem: pkg.ecosystem,
          ghsa: ghsa!,
          ...(cve !== undefined ? { cve } : {}),
          severity: severity as Severity,
          affected,
          fixed,
          url: `https://github.com/${pkg.repo}/security/advisories/${ghsa}`,
          checked: pkg.checked,
        };
      });
    }),
  ),
);

/** The table is complete only up to its least recently checked package. */
export const ADVISORIES_AS_OF: string = KNOWN_PACKAGES.map((p) => p.checked).sort()[0]!;

// --------------------------------------------------------------------------
// Versions
// --------------------------------------------------------------------------

interface Version {
  readonly release: readonly number[];
  /** -1 pre-release, 0 release, 1 post-release. Enough, as every bound in the table is a release. */
  readonly stage: -1 | 0 | 1;
}

const RELEASE = /^v?(\d{1,9}(?:\.\d{1,9}){0,5})(?!\.?\d)/i;
const NPM_SUFFIX = /^(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PYPI_SUFFIX = /^(?:[._-]?(?:(a|b|c|rc|alpha|beta|pre|preview|dev)|post|rev|r)[._-]?\d*|-\d+)?(?:\+[0-9a-z._-]+)?$/i;

/** Parses one exact version. Anything else (range, wildcard, tag) is `undefined`: not verifiable. */
export function parseVersion(text: string, ecosystem: "npm" | "pypi"): Version | undefined {
  const head = RELEASE.exec(text);
  if (!head) return undefined;
  const release = head[1]!.split(".").map(Number);
  const suffix = text.slice(head[0].length);
  if (suffix === "") return { release, stage: 0 };
  const m = (ecosystem === "npm" ? NPM_SUFFIX : PYPI_SUFFIX).exec(suffix);
  if (!m) return undefined;
  if (m[1] !== undefined) return { release, stage: -1 };
  return { release, stage: suffix.startsWith("+") ? 0 : 1 };
}

function compareVersions(a: Version, b: Version): number {
  for (let i = 0; i < Math.max(a.release.length, b.release.length); i++) {
    const diff = (a.release[i] ?? 0) - (b.release[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return a.stage - b.stage;
}

type Range = ReadonlyArray<ReadonlyArray<{ readonly op: string; readonly bound: Version }>>;

/** Parses a range written as in `Advisory.affected`; throws on a malformed one. */
export function parseRange(range: string): Range {
  return range.split(" || ").map((all) =>
    all.split(" ").map((comparator) => {
      const [, op, text] = /^(<=|>=|<|>|=)(.+)$/.exec(comparator) ?? [];
      const bound = text === undefined ? undefined : parseVersion(text, "npm");
      if (op === undefined || !bound) throw new Error(`invalid comparator in advisory table: ${comparator}`);
      return { op, bound };
    }),
  );
}

export function inRange(version: Version, range: Range): boolean {
  return range.some((all) =>
    all.every(({ op, bound }) => {
      const c = compareVersions(version, bound);
      return op === "<" ? c < 0 : op === "<=" ? c <= 0 : op === ">" ? c > 0 : op === ">=" ? c >= 0 : c === 0;
    }),
  );
}

// --------------------------------------------------------------------------
// Matching
// --------------------------------------------------------------------------

export type AdvisoryCheck =
  | {
      readonly status: "affected";
      readonly package: string;
      readonly version: string;
      /** Matching advisories, most severe first. */
      readonly advisories: readonly Advisory[];
      /** Lowest fixed version that no row in the table matches. */
      readonly upgradeTo: string;
    }
  | { readonly status: "unverified"; readonly package: string }
  /** No row matches. This does not mean the version is safe. */
  | { readonly status: "no-known-advisory"; readonly package: string; readonly version: string };

const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low"];

/** Splits a launch spec into the known package it names and its exact version, if it states one. */
function identify(ref: Pick<PackageRef, "ecosystem" | "spec">): { pkg: KnownPackage; version?: string } | undefined {
  const spec = ref.spec.trim();
  if (ref.ecosystem === "docker") {
    const [, image, tag] = /^([^:@]+)(?::([^@]*))?(?:@.*)?$/.exec(spec.replace(/^(?:index\.)?docker\.io\//i, "")) ?? [];
    const name = image?.toLowerCase() ?? "";
    const pkg = KNOWN_PACKAGES.find((p) => p.images?.includes(name) || p.versionedImages?.includes(name));
    if (!pkg) return undefined;
    // `0.24` and `0` are moving tags, so only a full x.y.z tag states a version.
    const exact = pkg.versionedImages?.includes(name) && tag !== undefined && /^v?\d+\.\d+\.\d+$/.test(tag);
    return exact ? { pkg, version: tag } : { pkg };
  }
  if (ref.ecosystem === "npm") {
    const at = spec.lastIndexOf("@");
    const name = (at > 0 ? spec.slice(0, at) : spec).toLowerCase();
    const version = at > 0 ? spec.slice(at + 1) : "";
    const pkg = KNOWN_PACKAGES.find((p) => p.ecosystem === "npm" && p.name === name);
    // `pkg@2` and `pkg@2.4` are ranges in npm.
    return pkg && (/^v?\d+\.\d+\.\d+/.test(version) ? { pkg, version } : { pkg });
  }
  const [, rawName, rest] = /^([A-Za-z0-9._-]+)([^]*)$/.exec(spec) ?? [];
  const name = rawName?.toLowerCase().replace(/[-_.]+/g, "-");
  const pkg = KNOWN_PACKAGES.find((p) => p.ecosystem === "pypi" && p.name === name);
  const version = /^(?:\[[^\]]*\])?(?:===?|@)([^]*)$/.exec((rest ?? "").replace(/\s+/g, ""))?.[1];
  return pkg && (version !== undefined ? { pkg, version } : { pkg });
}

interface CompiledAdvisory {
  readonly advisory: Advisory;
  readonly range: Range;
  readonly fixed: Version;
}

/** Rows per package, most severe first, parsed once so a config with many servers stays cheap to check. */
const COMPILED: ReadonlyMap<string, readonly CompiledAdvisory[]> = new Map(
  KNOWN_PACKAGES.map((pkg) => [
    pkg.name,
    ADVISORIES.filter((a) => a.package === pkg.name)
      .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))
      .map((advisory) => ({ advisory, range: parseRange(advisory.affected), fixed: parseVersion(advisory.fixed, "npm")! })),
  ]),
);

/**
 * Ranges written `<= last-bad` leave a gap below the fixed version. A pre-release
 * of the fix, or a post-release of an affected version, falls in it and is affected.
 */
function isAffected(version: Version, { range, fixed }: CompiledAdvisory): boolean {
  if (inRange(version, range)) return true;
  const release: Version = { ...version, stage: 0 };
  if (version.stage === -1) return compareVersions(release, fixed) === 0;
  return version.stage === 1 && inRange(release, range) && compareVersions(version, fixed) < 0;
}

function matching(name: string, version: Version): CompiledAdvisory[] {
  return (COMPILED.get(name) ?? []).filter((row) => isAffected(version, row));
}

/** Follows fixed versions until one is reached that the table has no advisory for. */
function upgradeTarget(name: string, matched: readonly CompiledAdvisory[]): string {
  const seen = new Set<string>();
  let rows = matched;
  for (;;) {
    const top = rows.reduce((a, b) => (compareVersions(a.fixed, b.fixed) >= 0 ? a : b));
    const target = top.advisory.fixed;
    rows = matching(name, top.fixed);
    if (rows.length === 0 || seen.has(target)) return target;
    seen.add(target);
  }
}

/** Checks a launched package against the table; `undefined` when the package is not in it. */
export function checkAdvisories(ref: Pick<PackageRef, "ecosystem" | "spec">): AdvisoryCheck | undefined {
  const found = identify(ref);
  if (!found) return undefined;
  const { pkg, version } = found;
  const parsed = version === undefined ? undefined : parseVersion(version, pkg.ecosystem);
  if (version === undefined || !parsed) return { status: "unverified", package: pkg.name };
  const rows = matching(pkg.name, parsed);
  if (rows.length === 0) return { status: "no-known-advisory", package: pkg.name, version };
  return {
    status: "affected",
    package: pkg.name,
    version,
    advisories: rows.map((row) => row.advisory),
    upgradeTo: upgradeTarget(pkg.name, rows),
  };
}
