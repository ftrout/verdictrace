// Removes a known key and strings that look like credentials from text we might print.
// Case JSON written to stdout is not passed through this. Prompts use redactKnown only.
export function redactSecrets(text: string, known?: string): string {
  let out = text;
  if (known !== undefined && known.length > 0) {
    out = out.split(known).join("[redacted]");
  }
  out = out.replace(/bearer\s+\S+/gi, "bearer [redacted]");
  out = out.replace(/\bsk-[A-Za-z0-9_-]{8,}\b/g, "[redacted]");
  out = out.replace(/\bxai-[A-Za-z0-9_-]{8,}\b/gi, "[redacted]");
  return out;
}

export function redactKnown(text: string, known: string | undefined): string {
  if (known === undefined || known.length === 0) {
    return text;
  }
  return text.split(known).join("[redacted]");
}

export function redactValue(value: unknown, known: string | undefined): unknown {
  if (known === undefined || known.length === 0) {
    return value;
  }
  if (typeof value === "string") {
    return redactKnown(value, known);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, known));
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    // Null prototype: a "__proto__" key stays an own property, as in stable-json.
    const redacted = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      redacted[redactKnown(key, known)] = redactValue(record[key], known);
    }
    return redacted;
  }
  return value;
}
