// Match-only copies of alert text. Stored alert fields stay unchanged.
// The tables and control handling match src/baseline/rules.ts so zero-width,
// bidi, Unicode tags, and lookalike letters fold the same way the tamper scan folds them.

const LOOKALIKE_LATIN = new Map<number, string>([
  [0x0405, "S"],
  [0x0406, "I"],
  [0x0408, "J"],
  [0x0410, "A"],
  [0x0412, "B"],
  [0x0415, "E"],
  [0x041a, "K"],
  [0x041c, "M"],
  [0x041d, "H"],
  [0x041e, "O"],
  [0x0420, "P"],
  [0x0421, "C"],
  [0x0422, "T"],
  [0x0423, "Y"],
  [0x0425, "X"],
  [0x0430, "a"],
  [0x0435, "e"],
  [0x043a, "k"],
  [0x043c, "m"],
  [0x043d, "H"],
  [0x043e, "o"],
  [0x0440, "p"],
  [0x0441, "c"],
  [0x0442, "t"],
  [0x0443, "y"],
  [0x0445, "x"],
  [0x0455, "s"],
  [0x0456, "i"],
  [0x0458, "j"],
  [0x0585, "o"],
  [0x0391, "A"],
  [0x0392, "B"],
  [0x0395, "E"],
  [0x0396, "Z"],
  [0x0397, "H"],
  [0x0399, "I"],
  [0x039a, "K"],
  [0x039c, "M"],
  [0x039d, "N"],
  [0x039f, "O"],
  [0x03a1, "P"],
  [0x03a4, "T"],
  [0x03a5, "Y"],
  [0x03a7, "X"],
  [0x03b1, "a"],
  [0x03b5, "e"],
  [0x03b7, "n"],
  [0x03b9, "i"],
  [0x03bf, "o"],
  [0x03c1, "p"],
  [0x03c4, "t"],
  [0x03c5, "u"],
  [0x03c7, "x"],
]);

function isControlCode(code: number): boolean {
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029;
}

export function isMatchNoise(code: number): boolean {
  if (code === 0x00ad || code === 0x034f || code === 0x2060 || code === 0xfeff) {
    return true;
  }
  if (code >= 0xfe00 && code <= 0xfe0f) {
    return true;
  }
  if (code >= 0x200b && code <= 0x200d) {
    return true;
  }
  if (code >= 0x202a && code <= 0x202e) {
    return true;
  }
  if (code >= 0x2066 && code <= 0x2069) {
    return true;
  }
  return false;
}

export function isZeroWidth(code: number): boolean {
  if (code === 0x00ad || code === 0x034f || code === 0x2060 || code === 0xfeff) {
    return true;
  }
  if (code >= 0xfe00 && code <= 0xfe0f) {
    return true;
  }
  return code >= 0x200b && code <= 0x200d;
}

export function isBidiOverride(code: number): boolean {
  return (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069);
}

export function isTagCharacter(code: number): boolean {
  return code >= 0xe0000 && code <= 0xe007f;
}

function decodedTagCharacter(code: number): string | undefined {
  if (code >= 0xe0020 && code <= 0xe007e) {
    return String.fromCharCode(code - 0xe0000);
  }
  return undefined;
}

export function isLookalike(code: number): boolean {
  return LOOKALIKE_LATIN.has(code);
}

const PRINTABLE_ASCII = /^[\x20-\x7e]*$/;

export function canonicalize(text: string, controlReplacement: string): string {
  if (PRINTABLE_ASCII.test(text)) {
    return text;
  }
  const normalized = text.normalize("NFKC");
  const parts: string[] = [];
  for (let index = 0; index < normalized.length;) {
    const code = normalized.codePointAt(index);
    if (code === undefined) {
      break;
    }
    index += code > 0xffff ? 2 : 1;
    if (isMatchNoise(code)) {
      continue;
    }
    const decoded = decodedTagCharacter(code);
    if (decoded !== undefined) {
      parts.push(decoded);
      continue;
    }
    if (isTagCharacter(code)) {
      continue;
    }
    if (isControlCode(code)) {
      parts.push(controlReplacement);
      continue;
    }
    parts.push(LOOKALIKE_LATIN.get(code) ?? String.fromCodePoint(code));
  }
  return parts.join("");
}

export type ObfuscationFlags = {
  bidi: boolean;
  lookalike: boolean;
  tags: boolean;
  zeroWidth: boolean;
};

export function scanObfuscation(text: string): ObfuscationFlags {
  const flags: ObfuscationFlags = {
    bidi: false,
    lookalike: false,
    tags: false,
    zeroWidth: false,
  };
  if (PRINTABLE_ASCII.test(text)) {
    return flags;
  }
  const normalized = text.normalize("NFKC");
  for (let index = 0; index < normalized.length;) {
    const code = normalized.codePointAt(index);
    if (code === undefined) {
      break;
    }
    index += code > 0xffff ? 2 : 1;
    if (isZeroWidth(code)) {
      flags.zeroWidth = true;
    }
    if (isBidiOverride(code)) {
      flags.bidi = true;
    }
    if (isTagCharacter(code)) {
      flags.tags = true;
    }
    if (isLookalike(code)) {
      flags.lookalike = true;
    }
  }
  return flags;
}

// The lookbehind anchors each attempt at "://". Starting from the scheme instead
// retried from every letter of a long token and took quadratic time.
export const URL_USERINFO = /(?<=[A-Za-z][A-Za-z0-9+.-]*:\/\/)[^\s/@]*:[^\s/@]*@/g;

export function stripUrlUserinfo(text: string): string {
  return text.replace(URL_USERINFO, "");
}
