import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';

export interface Wallet {
  priv: Uint8Array;
  pub: string;
}

export function newWallet(): Wallet {
  const priv = secp256k1.utils.randomPrivateKey();
  const pub = secp256k1.getPublicKey(priv, true);
  return { priv, pub: bytesToHex(pub) };
}

export function signTx(wallet: Wallet, txBytes: Uint8Array): string {
  const sig = secp256k1.sign(sha256(txBytes), wallet.priv);
  return sig.toCompactHex();
}
