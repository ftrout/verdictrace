export function compareText(left: string, right: string): number {
  if (left < right) {
    return -1;
  }
  if (left > right) {
    return 1;
  }
  return 0;
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sortKeys(item));
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    // A null prototype keeps a "__proto__" key as an own property. On a plain
    // object the assignment would set the prototype and drop that key.
    const sorted = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(record).sort(compareText)) {
      const nested = record[key];
      if (nested !== undefined) {
        sorted[key] = sortKeys(nested);
      }
    }
    return sorted;
  }
  return value;
}

export function stableStringify(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}
