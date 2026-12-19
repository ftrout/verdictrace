// Public read-only endpoints. No paid key is required. NVD_API_KEY, when set,
// is sent only as the NVD apiKey request header and is never logged.
//
// Docs checked 2026-12-19:
// - https://nvd.nist.gov/developers/vulnerabilities
//   GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=...
//   apiKey header is optional. cveIds accepts at most 100 ids.
// - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
//   GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
// - https://api.first.org/epss/
//   GET https://api.first.org/data/v1/epss?cve=...
//   The cve parameter is limited to 2000 characters.

export const NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";

export const KEV_CATALOG_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

export const EPSS_URL = "https://api.first.org/data/v1/epss";

export const ENRICH_TIMEOUT_MS = 30_000;

export const ENRICH_ATTEMPTS = 2;

export const NVD_CVE_BATCH = 100;

export const EPSS_CVE_PARAM_LIMIT = 2000;

// CVE sequence numbers are 4 to 7 digits. Longer tokens are ignored so a
// pathological id cannot be extracted or sent upstream.
export const MIN_CVE_SEQUENCE_DIGITS = 4;
export const MAX_CVE_SEQUENCE_DIGITS = 7;

export const MAX_CVES_PER_CASE = 32;

export const MAX_CVES_PER_RUN = 100;

export const MAX_RESPONSE_BYTES = 8_000_000;

export const MAX_DESCRIPTION_CHARS = 2000;

export const USER_AGENT = "verdictrace/0.1.0";
