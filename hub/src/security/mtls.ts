import type { PeerCertificate, TLSSocket } from "node:tls";

const NODE_ID_PATTERN = /^[a-zA-Z0-9._-]{1,128}$/;

export interface VerifiedAgentIdentity {
  /** Derived from the verified mTLS client certificate CN/SAN. */
  readonly nodeId: string;
  /** Node TLS colon-separated SHA-256 fingerprint (cert.fingerprint256). */
  readonly certFingerprintSha256: string;
  /** Expiration timestamp parsed from the verified mTLS peer certificate. */
  readonly certExpiresAt?: Date;
}

function parseDnsNamesFromSan(subjectAltName: string | undefined): string[] {
  if (!subjectAltName) {
    return [];
  }
  const dnsNames: string[] = [];
  for (const part of subjectAltName.split(",")) {
    const trimmed = part.trim();
    if (trimmed.startsWith("DNS:")) {
      const dns = trimmed.slice("DNS:".length).trim();
      if (dns.length > 0) {
        dnsNames.push(dns);
      }
    }
  }
  return dnsNames;
}

function extractSingleCn(cert: PeerCertificate): string | null {
  const rawCn = cert.subject?.CN;
  if (typeof rawCn === "string" && rawCn.trim().length > 0) {
    return rawCn.trim();
  }
  if (Array.isArray(rawCn) && rawCn.length === 1 && typeof rawCn[0] === "string") {
    return rawCn[0].trim();
  }
  return null;
}

// Derive node_id from a verified mTLS peer certificate (SAN DNS or CN), never from request data.
// Certificates with mismatched CN and SAN DNS or multiple DNS SANs are rejected.
export function extractVerifiedAgentIdentity(
  socket: TLSSocket,
): VerifiedAgentIdentity | null {
  if (!socket.authorized) {
    return null;
  }

  const cert = socket.getPeerCertificate(false);
  if (!cert || Object.keys(cert).length === 0 || !cert.fingerprint256) {
    return null;
  }

  const cn = extractSingleCn(cert);
  const dnsSans = parseDnsNamesFromSan(cert.subjectaltname);

  let candidateNodeId: string | null = null;

  if (dnsSans.length === 1) {
    const sanNodeId = dnsSans[0] ?? null;
    if (cn !== null && sanNodeId !== cn) {
      return null;
    }
    candidateNodeId = sanNodeId;
  } else if (dnsSans.length === 0 && cn !== null) {
    candidateNodeId = cn;
  } else {
    return null;
  }

  if (!candidateNodeId || !NODE_ID_PATTERN.test(candidateNodeId)) {
    return null;
  }

  let certExpiresAt: Date | undefined;
  if (typeof cert.valid_to === "string" && cert.valid_to.trim().length > 0) {
    const parsed = new Date(cert.valid_to);
    if (!Number.isNaN(parsed.getTime())) {
      certExpiresAt = parsed;
    }
  }

  return {
    nodeId: candidateNodeId,
    certFingerprintSha256: cert.fingerprint256,
    ...(certExpiresAt ? { certExpiresAt } : {}),
  };
}
