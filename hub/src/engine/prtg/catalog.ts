// Built-in PRTG host-to-sensor catalog ported from prtg-excel-automation
// (prtg_excel_schema.py & knowledge.json) for Telkom University shared hosting webhosts.
// Used alongside explicit HONJO_PRTG_HOST_MAP overrides and live PRTG /api/table.json discovery.

export interface PrtgCatalogEntry {
  readonly name: string;
  readonly key: string;
  readonly aliases: readonly string[];
  readonly deviceId: number | null;
  readonly uptimeSensorId: number | null;
  readonly ips: readonly string[];
}

export const PRTG_HOST_CATALOG: readonly PrtgCatalogEntry[] = [
  {
    name: "WheelJack-Hosting",
    key: "wheeljack-hosting",
    aliases: ["wheeljack", "wheeljack hosting"],
    deviceId: null,
    uptimeSensorId: 2635,
    ips: [],
  },
  {
    name: "Webhost-Chikara",
    key: "webhost-chikara",
    aliases: ["chikara", "webhost chikara", "chikara-hosting"],
    deviceId: 18198,
    uptimeSensorId: 18199,
    ips: [],
  },
  {
    name: "Sugawara-Hosting",
    key: "sugawara-hosting",
    aliases: ["sugawara", "sugawara hosting"],
    deviceId: null,
    uptimeSensorId: 4666,
    ips: [],
  },
  {
    name: "Hikari-Hosting",
    key: "hikari-hosting",
    aliases: ["hikari", "hikari hosting"],
    deviceId: null,
    uptimeSensorId: 4662,
    ips: [],
  },
  {
    name: "Webhost-sbya",
    key: "webhost-sbya",
    aliases: ["sbya", "webhost sbya", "sbya-hosting"],
    deviceId: 18192,
    uptimeSensorId: 18193,
    ips: [],
  },
  {
    name: "Abiru-Hosting",
    key: "abiru-hosting",
    aliases: ["abiru", "abiru hosting"],
    deviceId: null,
    uptimeSensorId: 10377,
    ips: [],
  },
  {
    name: "Webhost-FIT",
    key: "webhost-fit",
    aliases: ["fit", "webhost fit", "fit-hosting"],
    deviceId: 18188,
    uptimeSensorId: 18189,
    ips: ["10.252.244.26"],
  },
  {
    name: "Nishinoya-Hosting",
    key: "nishinoya-hosting",
    aliases: ["nishinoya", "nishinoya-multisite web hosting", "nishinoya hosting"],
    deviceId: null,
    uptimeSensorId: 4575,
    ips: [],
  },
  {
    name: "Coolify-Hosting",
    key: "coolify-hosting",
    aliases: ["coolify", "webhost-coolify", "webhost coolify"],
    deviceId: 18196,
    uptimeSensorId: null,
    ips: [],
  },
  {
    name: "Azumane-Hosting",
    key: "azumane-hosting",
    aliases: ["azumane", "azumane hosting"],
    deviceId: null,
    uptimeSensorId: 10444,
    ips: [],
  },
  {
    name: "Webhost-Tanaka",
    key: "webhost-tanaka",
    aliases: ["tanaka", "webhost tanaka", "tanaka-hosting"],
    deviceId: 18190,
    uptimeSensorId: 18191,
    ips: [],
  },
  {
    name: "Webhost-Center",
    key: "webhost-center",
    aliases: ["center", "webhost center", "center-hosting"],
    deviceId: 14420,
    uptimeSensorId: null,
    ips: [],
  },
  {
    name: "Santana-Hosting",
    key: "santana-hosting",
    aliases: ["santana", "webhost-akademik", "webhost akademik", "santana hosting"],
    deviceId: null,
    uptimeSensorId: 18173,
    ips: [],
  },
  {
    name: "Kiyoko-Hosting",
    key: "kiyoko-hosting",
    aliases: ["kiyoko", "kiyoko hosting"],
    deviceId: null,
    uptimeSensorId: 11094,
    ips: [],
  },
  {
    name: "Chaya-Hosting",
    key: "chaya-hosting",
    aliases: ["chaya", "chaya hosting"],
    deviceId: null,
    uptimeSensorId: 10443,
    ips: [],
  },
  {
    name: "Server Blog Student",
    key: "server-blog-student",
    aliases: ["server blog student", "blog-student", "blog student"],
    deviceId: null,
    uptimeSensorId: 4559,
    ips: [],
  },
  {
    name: "Situ Framework",
    key: "situ-framework",
    aliases: ["situ framework", "situ"],
    deviceId: null,
    uptimeSensorId: 11074,
    ips: [],
  },
  {
    name: "FE Docker Manager",
    key: "fe-docker-manager",
    aliases: ["fe docker manager", "fe-manager", "frontend docker manager"],
    deviceId: 4302,
    uptimeSensorId: 7126,
    ips: ["10.252.252.227"],
  },
  {
    name: "FE Docker Worker 01",
    key: "fe-docker-worker-01",
    aliases: ["fe docker worker 01", "fe-docker-worker-1", "frontend docker worker 01"],
    deviceId: 4303,
    uptimeSensorId: 7129,
    ips: ["10.252.252.229"],
  },
  {
    name: "BE Docker Manager",
    key: "be-docker-manager",
    aliases: ["be docker manager", "be-manager", "backend docker manager"],
    deviceId: 4528,
    uptimeSensorId: 7136,
    ips: ["10.252.252.228"],
  },
  {
    name: "Server Riset Docker",
    key: "server-riset-docker",
    aliases: ["server riset docker", "riset-docker"],
    deviceId: 4123,
    uptimeSensorId: 4132,
    ips: ["10.252.252.193"],
  },
];

const KNOWN_FQDN_SUFFIXES = [
  ".telkomuniversity.ac.id",
  ".telkomuniversity.sch.id",
  ".tel-u.ac.id",
  ".localdomain",
  ".local",
  ".internal",
] as const;

export function normalizePrtgHostToken(raw: string): string {
  let clean = raw.trim().toLowerCase();
  if (!clean) return "";
  for (const suffix of KNOWN_FQDN_SUFFIXES) {
    if (clean.endsWith(suffix) && clean.length > suffix.length) {
      clean = clean.slice(0, -suffix.length);
      break;
    }
  }
  return clean
    .replace(/[_\s]+/g, "-")
    .replace(/[^a-z0-9.-]/g, "")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}

export function extractCoreHostToken(raw: string): string {
  const normalized = normalizePrtgHostToken(raw);
  if (!normalized) return "";
  const firstLabel = normalized.includes(".") ? normalized.split(".")[0]! : normalized;
  return firstLabel
    .replace(/^webhost-/, "")
    .replace(/^hosting-/, "")
    .replace(/^server-/, "")
    .replace(/-webhost$/, "")
    .replace(/-hosting$/, "")
    .replace(/-server$/, "")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}
