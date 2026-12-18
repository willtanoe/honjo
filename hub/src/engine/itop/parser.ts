// Strict RFC 4180 CSV parser for uploaded iTop baseline files.
// Handles UTF-8 BOM, quoted fields with commas/quotes/newlines, and a hard 5 MB size cap.

export const MAX_ITOP_BASELINE_BYTES = 5 * 1024 * 1024;

export interface ParsedCsv {
  readonly headers: readonly string[];
  readonly rows: readonly (readonly string[])[];
}

export class CsvParseError extends Error {}

export function parseCsvStrict(input: string | Buffer): ParsedCsv {
  const bytes = Buffer.isBuffer(input) ? input : Buffer.from(input, "utf8");
  if (bytes.length > MAX_ITOP_BASELINE_BYTES) {
    throw new CsvParseError(
      `CSV exceeds maximum size of ${MAX_ITOP_BASELINE_BYTES} bytes`,
    );
  }
  let text = bytes.toString("utf8");
  if (text.charCodeAt(0) === 0xfeff) {
    text = text.slice(1);
  }
  if (text.trim().length === 0) {
    throw new CsvParseError("CSV is empty");
  }

  const records: string[][] = [];
  let record: string[] = [];
  let field = "";
  let inQuotes = false;
  let fieldStarted = false;
  let i = 0;

  const endField = (): void => {
    record.push(field);
    field = "";
    fieldStarted = false;
  };
  const endRecord = (): void => {
    endField();
    records.push(record);
    record = [];
  };

  while (i < text.length) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i += 1;
        const next = text[i];
        if (next !== undefined && next !== "," && next !== "\r" && next !== "\n") {
          throw new CsvParseError(
            `Unexpected character after closing quote at position ${i}`,
          );
        }
        continue;
      }
      field += ch;
      i += 1;
      continue;
    }

    if (ch === '"') {
      if (fieldStarted || field.length > 0) {
        throw new CsvParseError(
          `Unexpected quote inside unquoted field at position ${i}`,
        );
      }
      inQuotes = true;
      fieldStarted = true;
      i += 1;
      continue;
    }
    if (ch === ",") {
      endField();
      i += 1;
      continue;
    }
    if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && text[i + 1] === "\n") {
        i += 2;
      } else {
        i += 1;
      }
      endRecord();
      continue;
    }
    field += ch;
    fieldStarted = true;
    i += 1;
  }

  if (inQuotes) {
    throw new CsvParseError("Unterminated quoted field");
  }
  if (field.length > 0 || record.length > 0 || fieldStarted) {
    endRecord();
  }

  const nonEmpty = records.filter(
    (row) => !(row.length === 1 && (row[0] ?? "").trim() === ""),
  );
  const headerRow = nonEmpty[0];
  if (!headerRow || headerRow.length === 0) {
    throw new CsvParseError("CSV header row is missing");
  }
  // Preserve the exact header order and names from the uploaded iTop CSV.
  const headers = [...headerRow];
  if (headers.some((h) => h.length === 0)) {
    throw new CsvParseError("CSV header contains an empty column name");
  }
  const seen = new Set<string>();
  for (const header of headers) {
    if (seen.has(header)) {
      throw new CsvParseError(`Duplicate CSV header column: ${header}`);
    }
    seen.add(header);
  }

  const rows: string[][] = [];
  for (let r = 1; r < nonEmpty.length; r += 1) {
    const row = nonEmpty[r] as string[];
    if (row.length !== headers.length) {
      throw new CsvParseError(
        `CSV row ${r} has ${row.length} columns, expected ${headers.length}`,
      );
    }
    rows.push(row);
  }

  return { headers, rows };
}
