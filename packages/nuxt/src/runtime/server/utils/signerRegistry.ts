import type { DpopKeyProvider, RemoteSigner } from "@oauth-spa-kit/core";

const signers = new Map<string, RemoteSigner>();
const dpopKeyProviders = new Map<string, DpopKeyProvider>();

export function registerClientAssertionSigner(name: string, signer: RemoteSigner): void {
  signers.set(name, signer);
}

export function resolveClientAssertionSigner(name: string): RemoteSigner {
  const signer = signers.get(name);
  if (!signer) {
    throw new Error(`No client-assertion signer registered under "${name}" -- call registerClientAssertionSigner() from a Nitro plugin before any /auth/* route runs.`);
  }
  return signer;
}

export function registerDpopKeyProvider(name: string, provider: DpopKeyProvider): void {
  dpopKeyProviders.set(name, provider);
}

export function resolveDpopKeyProvider(name: string): DpopKeyProvider {
  const provider = dpopKeyProviders.get(name);
  if (!provider) {
    throw new Error(`No DPoP key provider registered under "${name}" -- call registerDpopKeyProvider() from a Nitro plugin before any /auth/* route runs.`);
  }
  return provider;
}
