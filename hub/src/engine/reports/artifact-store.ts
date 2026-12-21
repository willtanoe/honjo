import { lstat, mkdir, readFile, realpath, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const MODULE_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPORT_DIR = resolve(MODULE_DIR, "../../../../storage/reports");

function isPathInsideRoot(rootDir: string, candidatePath: string): boolean {
  const rel = relative(rootDir, candidatePath);
  return rel.length > 0 && !rel.startsWith("..") && !isAbsolute(rel);
}

export function reportsStorageRoot(): string {
  const configured = process.env["HONJO_REPORT_STORAGE_DIR"];
  return configured && configured.trim().length > 0
    ? resolve(configured)
    : DEFAULT_REPORT_DIR;
}

export async function storeReportFile(filename: string, bytes: Buffer): Promise<string> {
  const safeName = filename.replace(/[^0-9A-Za-z._-]/g, "_");
  const dir = reportsStorageRoot();
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const target = join(dir, safeName);
  await writeFile(target, bytes, { mode: 0o600 });
  return target;
}

export async function readReportFile(storagePath: string): Promise<Buffer> {
  const root = reportsStorageRoot();
  const resolved = resolve(storagePath);
  if (!isPathInsideRoot(root, resolved)) {
    throw new Error("Report artifact path is outside the configured storage root");
  }
  const entryStat = await lstat(resolved);
  if (entryStat.isSymbolicLink() || !entryStat.isFile()) {
    throw new Error("Report artifact path must be a regular file (symlinks rejected)");
  }
  const [realRoot, realTarget] = await Promise.all([realpath(root), realpath(resolved)]);
  if (!isPathInsideRoot(realRoot, realTarget)) {
    throw new Error("Report artifact realpath escapes the configured storage root");
  }
  return readFile(realTarget);
}
