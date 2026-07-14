import { createHash, randomBytes } from "node:crypto";

function base64Url(buffer: Buffer): string {
  return buffer.toString("base64url");
}

export function createOAuthEntropy(): Readonly<{
  state: string;
  nonce: string;
  codeVerifier: string;
  codeChallenge: string;
}> {
  const codeVerifier = base64Url(randomBytes(64));
  return Object.freeze({
    state: base64Url(randomBytes(32)),
    nonce: base64Url(randomBytes(32)),
    codeVerifier,
    codeChallenge: base64Url(createHash("sha256").update(codeVerifier).digest())
  });
}

