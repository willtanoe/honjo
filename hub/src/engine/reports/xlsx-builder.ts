// Dependency-free multi-sheet .xlsx writer (OOXML in a ZIP container).
// Applies Excel formula-injection sanitization to text cells, bold headers, frozen header row,
// and computed column widths.

import { randomUUID } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import type { LaptriNarrative } from "../../contracts/types.ts";
import type { LaptriAggregate } from "./aggregator.ts";

export const LAPTRI_XLSX_MIME =
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

export const LAPTRI_SHEET_NAMES = [
  "Ringkasan Eksekutif",
  "Inventaris Aset",
  "Insiden & Patching",
] as const;

type CellValue = string | number | boolean | null | undefined;

const FORMULA_PREFIXES = ["=", "+", "-", "@", "\t", "\r", "\n"];
const TRIMMED_FORMULA_PREFIXES = ["=", "+", "-", "@"];

export function sanitizeExcelText(value: string): string {
  if (value.length === 0) {
    return value;
  }
  if (FORMULA_PREFIXES.some((prefix) => value.startsWith(prefix))) {
    return `'${value}`;
  }
  const trimmedStart = value.trimStart();
  if (
    trimmedStart.length > 0 &&
    TRIMMED_FORMULA_PREFIXES.some((prefix) => trimmedStart.startsWith(prefix))
  ) {
    return `'${value}`;
  }
  return value;
}

function stripInvalidXmlChars(value: string): string {
  let out = "";
  for (const ch of value) {
    const code = ch.codePointAt(0) ?? 0;
    if (
      code === 0x9 ||
      code === 0xa ||
      code === 0xd ||
      (code >= 0x20 && code <= 0xd7ff) ||
      (code >= 0xe000 && code <= 0xfffd)
    ) {
      out += ch;
    }
  }
  return out;
}

function xmlEscape(value: string): string {
  return stripInvalidXmlChars(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function columnLetter(index: number): string {
  let n = index + 1;
  let letters = "";
  while (n > 0) {
    const rem = (n - 1) % 26;
    letters = String.fromCharCode(65 + rem) + letters;
    n = Math.floor((n - 1) / 26);
  }
  return letters;
}

function displayLength(value: CellValue): number {
  if (value === null || value === undefined) {
    return 0;
  }
  return String(value).length;
}

interface SheetSpec {
  readonly name: string;
  readonly rows: readonly (readonly CellValue[])[];
  readonly headerRow: boolean;
}

function buildWorksheetXml(sheet: SheetSpec): string {
  const columnCount = sheet.rows.reduce((max, row) => Math.max(max, row.length), 0);
  const widths: number[] = Array.from({ length: columnCount }, () => 10);
  for (const row of sheet.rows) {
    row.forEach((cell, idx) => {
      const len = Math.min(60, displayLength(cell) + 2);
      if (len > (widths[idx] ?? 10)) {
        widths[idx] = len;
      }
    });
  }

  const colsXml = widths
    .map(
      (width, idx) =>
        `<col min="${idx + 1}" max="${idx + 1}" width="${width}" customWidth="1"/>`,
    )
    .join("");

  const rowsXml = sheet.rows
    .map((row, rowIndex) => {
      const cellsXml = row
        .map((cell, colIndex) => {
          const ref = `${columnLetter(colIndex)}${rowIndex + 1}`;
          const style =
            sheet.headerRow && rowIndex === 0
              ? ' s="1"'
              : "";
          if (typeof cell === "number" && Number.isFinite(cell)) {
            return `<c r="${ref}"${style}><v>${cell}</v></c>`;
          }
          if (typeof cell === "boolean") {
            return `<c r="${ref}"${style} t="b"><v>${cell ? 1 : 0}</v></c>`;
          }
          const raw = cell === null || cell === undefined ? "" : String(cell);
          const text = xmlEscape(sanitizeExcelText(raw));
          return `<c r="${ref}"${style} t="inlineStr"><is><t xml:space="preserve">${text}</t></is></c>`;
        })
        .join("");
      return `<row r="${rowIndex + 1}">${cellsXml}</row>`;
    })
    .join("");

  return [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
    '<sheetViews>',
    '<sheetView workbookViewId="0">',
    sheet.headerRow
      ? '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
      : "",
    '<selection pane="bottomLeft" activeCell="A2" sqref="A2"/>',
    "</sheetView>",
    "</sheetViews>",
    colsXml.length > 0 ? `<cols>${colsXml}</cols>` : "",
    "<sheetData>",
    rowsXml,
    "</sheetData>",
    "</worksheet>",
  ].join("");
}

function buildSummaryRows(
  aggregate: LaptriAggregate,
  narrative: LaptriNarrative,
  title: string,
): CellValue[][] {
  const rows: CellValue[][] = [
    ["Section", "Item", "Detail"],
    ["Report", "Title", title],
    [
      "Report",
      "Period",
      `${aggregate.period_start.slice(0, 10)} to ${aggregate.period_end.slice(0, 10)}`,
    ],
    ["Report", "Generated At", aggregate.generated_at],
    ["KPI", "Total Nodes", aggregate.fleet.total_nodes],
    ["KPI", "Online Nodes", aggregate.fleet.online_nodes],
    ["KPI", "Domains Inventory", aggregate.fleet.domains_inventory],
    ["KPI", "Asset Profiles", aggregate.fleet.asset_profiles],
    ["KPI", "Findings in Period", aggregate.fleet.findings_in_period],
    ["KPI", "ACC Jobs in Period", aggregate.fleet.jobs_in_period],
    ["KPI", "Audit Logs in Period", aggregate.fleet.audit_logs_in_period],
  ];
  if (aggregate.itop_sync.servers) {
    const s = aggregate.itop_sync.servers;
    rows.push(
      ["iTop Servers", "SYNCED", s.synced],
      ["iTop Servers", "DRIFT", s.drift],
      ["iTop Servers", "NEW", s.new],
      ["iTop Servers", "ORPHAN", s.orphan],
    );
  }
  rows.push(["Executive Summary", "Narrative", narrative.executive_summary]);
  narrative.key_highlights.forEach((item, idx) => {
    rows.push(["Key Highlights", String(idx + 1), item]);
  });
  if (narrative.anomaly_flags.length === 0) {
    rows.push(["Anomaly Flags", "None", "No anomaly flags reported in this period."]);
  } else {
    narrative.anomaly_flags.forEach((item, idx) => {
      rows.push(["Anomaly Flags", String(idx + 1), item]);
    });
  }
  if (narrative.recommendations.length === 0) {
    rows.push(["Recommendations", "None", "No recommendations reported in this period."]);
  } else {
    narrative.recommendations.forEach((item, idx) => {
      rows.push(["Recommendations", String(idx + 1), item]);
    });
  }
  return rows;
}

function buildAssetRows(aggregate: LaptriAggregate): CellValue[][] {
  const rows: CellValue[][] = [
    [
      "Node ID",
      "Asset Name",
      "Codename",
      "Brand",
      "Model",
      "SN",
      "CPU",
      "RAM",
      "IP",
      "OS",
      "Services",
      "Global PHP",
      "Sites",
      "iTop Sync Status",
    ],
  ];
  for (const asset of aggregate.assets) {
    rows.push([
      asset.node_id,
      asset.asset_name,
      asset.codename,
      asset.brand,
      asset.model,
      asset.serial_number,
      asset.cpu,
      asset.ram,
      asset.ip,
      asset.os,
      asset.services_count,
      asset.php_runtimes,
      asset.domains_count,
      asset.sync_status,
    ]);
  }
  return rows;
}

function buildIncidentRows(aggregate: LaptriAggregate): CellValue[][] {
  const rows: CellValue[][] = [
    [
      "Record ID",
      "Node ID",
      "Domain",
      "Severity",
      "Summary",
      "Action",
      "ACC / Job Status",
      "Approved By",
      "Execution Status",
      "Rollback",
      "Created At",
    ],
  ];
  for (const incident of aggregate.incidents) {
    rows.push([
      incident.id,
      incident.node_id,
      incident.domain,
      incident.severity,
      incident.summary,
      incident.action_type,
      incident.status,
      incident.approved_by,
      incident.execution_status,
      incident.rollback_performed ? "yes" : "no",
      incident.created_at,
    ]);
  }
  return rows;
}

export function buildLaptriXlsx(
  aggregate: LaptriAggregate,
  narrative: LaptriNarrative,
  title: string,
): Buffer {
  const sheets: SheetSpec[] = [
    {
      name: LAPTRI_SHEET_NAMES[0],
      headerRow: true,
      rows: buildSummaryRows(aggregate, narrative, title),
    },
    {
      name: LAPTRI_SHEET_NAMES[1],
      headerRow: true,
      rows: buildAssetRows(aggregate),
    },
    {
      name: LAPTRI_SHEET_NAMES[2],
      headerRow: true,
      rows: buildIncidentRows(aggregate),
    },
  ];

  const contentTypes = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
    '<Default Extension="xml" ContentType="application/xml"/>',
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
    ...sheets.map(
      (_sheet, idx) =>
        `<Override PartName="/xl/worksheets/sheet${idx + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`,
    ),
    "</Types>",
  ].join("");

  const rootRels = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>',
    "</Relationships>",
  ].join("");

  const workbook = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">',
    "<sheets>",
    ...sheets.map(
      (sheet, idx) =>
        `<sheet name="${xmlEscape(sheet.name)}" sheetId="${idx + 1}" r:id="rId${idx + 1}"/>`,
    ),
    "</sheets>",
    "</workbook>",
  ].join("");

  const workbookRels = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    ...sheets.map(
      (_sheet, idx) =>
        `<Relationship Id="rId${idx + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${idx + 1}.xml"/>`,
    ),
    `<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`,
    "</Relationships>",
  ].join("");

  const styles = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
    '<fonts count="2">',
    '<font><sz val="11"/><name val="Calibri"/></font>',
    '<font><b/><sz val="11"/><name val="Calibri"/></font>',
    "</fonts>",
    '<fills count="2">',
    '<fill><patternFill patternType="none"/></fill>',
    '<fill><patternFill patternType="gray125"/></fill>',
    "</fills>",
    '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>',
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>',
    '<cellXfs count="2">',
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>',
    '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>',
    "</cellXfs>",
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>',
    "</styleSheet>",
  ].join("");

  const files: { readonly name: string; readonly data: Buffer }[] = [
    { name: "[Content_Types].xml", data: Buffer.from(contentTypes, "utf8") },
    { name: "_rels/.rels", data: Buffer.from(rootRels, "utf8") },
    { name: "xl/workbook.xml", data: Buffer.from(workbook, "utf8") },
    { name: "xl/_rels/workbook.xml.rels", data: Buffer.from(workbookRels, "utf8") },
    { name: "xl/styles.xml", data: Buffer.from(styles, "utf8") },
    ...sheets.map((sheet, idx) => ({
      name: `xl/worksheets/sheet${idx + 1}.xml`,
      data: Buffer.from(buildWorksheetXml(sheet), "utf8"),
    })),
  ];

  return buildZip(files);
}

const CRC32_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(data: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc = (CRC32_TABLE[(crc ^ byte) & 0xff] ?? 0) ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildZip(files: readonly { readonly name: string; readonly data: Buffer }[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;
  const dosTime = 0;
  const dosDate = (0x2c << 9) | (1 << 5) | 1; // 2026-01-01

  for (const file of files) {
    const nameBuf = Buffer.from(file.name, "utf8");
    const compressed = deflateRawSync(file.data);
    const crc = crc32(file.data);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(8, 8);
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(file.data.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(file.data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, nameBuf);

    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDirectory = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralDirectory.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDirectory, eocd]);
}

export function buildLaptriFilename(periodStart: string, periodEnd: string): string {
  const safe = (value: string) => value.replace(/[^0-9A-Za-z-]/g, "");
  return `laptri-${safe(periodStart)}-${safe(periodEnd)}-${randomUUID()}.xlsx`;
}
