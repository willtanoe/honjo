import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import type {
  ExecutionBundle,
  SelfUpdateManifest,
} from "../../contracts/types.ts";
import {
  validateExecutionBundle,
  validateSelfUpdateManifest,
} from "../../contracts/validator.ts";
import type { AccJobRecord } from "../../db/repository.ts";
import { stableStringify } from "../canonical-json.ts";

export const DEFAULT_BUNDLE_TTL_SECONDS = 900;

export interface Ed25519KeyPairPem {
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

export function generateEd25519KeyPairPem(): Ed25519KeyPairPem {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey
      .export({ type: "spki", format: "pem" })
      .toString(),
    privateKeyPem: privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString(),
  };
}

// Deterministic lexicographical JSON serialization over all ExecutionBundle fields except `signature`.
export function canonicalizeUnsignedBundle(
  bundleWithoutSig: Omit<ExecutionBundle, "signature">,
): Buffer {
  const canonicalJson = stableStringify(bundleWithoutSig);
  return Buffer.from(canonicalJson, "utf8");
}

export function canonicalizeUnsignedSelfUpdateManifest(
  manifestWithoutSig: Omit<SelfUpdateManifest, "signature">,
): Buffer {
  return Buffer.from(stableStringify(manifestWithoutSig), "utf8");
}

export class Ed25519BundleSigner {
  private readonly privateKey: KeyObject;
  private readonly publicKeyPem: string;

  public constructor(privateKeyPem: string, publicKeyPem?: string) {
    this.privateKey = createPrivateKey(privateKeyPem);
    if (this.privateKey.asymmetricKeyType !== "ed25519") {
      throw new Error("Ed25519BundleSigner requires an Ed25519 private key");
    }
    if (publicKeyPem) {
      this.publicKeyPem = publicKeyPem;
    } else {
      this.publicKeyPem = createPublicKey(this.privateKey)
        .export({ type: "spki", format: "pem" })
        .toString();
    }
  }

  public getPublicKeyPem(): string {
    return this.publicKeyPem;
  }

  public signApprovedAccJob(
    job: AccJobRecord,
    approvedBy: string,
    options?: {
      readonly now?: Date;
      readonly ttlSeconds?: number;
    },
  ): ExecutionBundle {
    if (job.status !== "pending_acc" || job.accDecision !== "pending") {
      throw new Error("Only pending_acc jobs can be signed via ACC");
    }

    const now = options?.now ?? new Date();
    if (now.getTime() > job.expiresAt.getTime()) {
      throw new Error("Job ACC window has expired; re-scan required");
    }

    const ttlSeconds = options?.ttlSeconds ?? DEFAULT_BUNDLE_TTL_SECONDS;
    if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > 3600) {
      throw new RangeError("ttlSeconds must be an integer between 1 and 3600");
    }

    const issuedAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();

    const unsignedBundle: Omit<ExecutionBundle, "signature"> = {
      schema_version: "1.0.0",
      job_id: job.id,
      node_id: job.nodeId,
      status: "approved",
      action_type: job.actionType,
      action_params: job.actionParams,
      domain: job.domain,
      precondition_digest: job.preconditionDigest.toLowerCase(),
      issued_at: issuedAt,
      expires_at: expiresAt,
      approved_by: approvedBy,
    };

    const payloadBytes = canonicalizeUnsignedBundle(unsignedBundle);
    const sigBytes = cryptoSign(null, payloadBytes, this.privateKey);
    const signature = sigBytes.toString("base64");

    const signedBundle: ExecutionBundle = {
      ...unsignedBundle,
      signature,
    };

    const validation = validateExecutionBundle(signedBundle);
    if (!validation.ok) {
      throw new Error(
        `Signed ExecutionBundle failed contract validation: ${validation.errors.join("; ")}`,
      );
    }

    return validation.data;
  }

  public signSelfUpdateManifest(
    input: {
      readonly nodeId: string;
      readonly version: string;
      readonly sha256: string;
      readonly downloadPath: string;
    },
    options?: { readonly now?: Date; readonly ttlSeconds?: number },
  ): SelfUpdateManifest {
    const now = options?.now ?? new Date();
    const ttlSeconds = options?.ttlSeconds ?? DEFAULT_BUNDLE_TTL_SECONDS;
    if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > 3600) {
      throw new RangeError("ttlSeconds must be an integer between 1 and 3600");
    }

    const unsignedManifest: Omit<SelfUpdateManifest, "signature"> = {
      schema_version: "1.0.0",
      node_id: input.nodeId,
      version: input.version,
      sha256: input.sha256.toLowerCase(),
      download_path: input.downloadPath,
      issued_at: now.toISOString(),
      expires_at: new Date(now.getTime() + ttlSeconds * 1000).toISOString(),
    };

    const signature = cryptoSign(
      null,
      canonicalizeUnsignedSelfUpdateManifest(unsignedManifest),
      this.privateKey,
    ).toString("base64");

    const manifest: SelfUpdateManifest = {
      ...unsignedManifest,
      signature,
    };
    const validation = validateSelfUpdateManifest(manifest);
    if (!validation.ok) {
      throw new Error(
        `Signed SelfUpdateManifest failed contract validation: ${validation.errors.join("; ")}`,
      );
    }
    return validation.data;
  }
}

export function verifySignedSelfUpdateManifest(
  manifest: SelfUpdateManifest,
  publicKeyPem: string,
): boolean {
  const validation = validateSelfUpdateManifest(manifest);
  if (!validation.ok) {
    return false;
  }
  const pubKey = createPublicKey(publicKeyPem);
  if (pubKey.asymmetricKeyType !== "ed25519") {
    return false;
  }
  const { signature, ...unsigned } = manifest;
  const sigBytes = Buffer.from(signature, "base64");
  if (sigBytes.length !== 64) {
    return false;
  }
  return cryptoVerify(
    null,
    canonicalizeUnsignedSelfUpdateManifest(unsigned),
    pubKey,
    sigBytes,
  );
}

export function verifySignedExecutionBundle(
  bundle: ExecutionBundle,
  publicKeyPem: string,
): boolean {
  const validation = validateExecutionBundle(bundle);
  if (!validation.ok) {
    return false;
  }

  const pubKey = createPublicKey(publicKeyPem);
  if (pubKey.asymmetricKeyType !== "ed25519") {
    return false;
  }

  const { signature, ...unsigned } = bundle;
  let sigBytes: Buffer;
  try {
    sigBytes = Buffer.from(signature, "base64");
  } catch {
    return false;
  }
  if (sigBytes.length !== 64) {
    return false;
  }

  const payloadBytes = canonicalizeUnsignedBundle(unsigned);
  return cryptoVerify(null, payloadBytes, pubKey, sigBytes);
}
