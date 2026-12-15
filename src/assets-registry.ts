import { NetworkName } from './types.js';

export interface CanonicalAssetEntry {
  code: string;
  issuers: Record<NetworkName, string[]>;
  description: string;
}

/**
 * Canonical 2026 Stellar stablecoin & tokenized-dollar issuer registry.
 * Protects autonomous agents against look-alike asset-code spoofing (e.g. a
 * malicious issuer issuing fake "USDC", "EURC", "PYUSD", or "USDT0").
 */
export const CANONICAL_STELLAR_ASSETS: Record<string, CanonicalAssetEntry> = {
  USDC: {
    code: 'USDC',
    issuers: {
      mainnet: ['GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN'],
      testnet: ['GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5'],
    },
    description: 'Circle USD Coin',
  },
  EURC: {
    code: 'EURC',
    issuers: {
      mainnet: ['GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2'],
      testnet: [],
    },
    description: 'Circle Euro Coin',
  },
  PYUSD: {
    code: 'PYUSD',
    issuers: {
      mainnet: [],
      testnet: [],
    },
    description: 'PayPal USD on Stellar',
  },
  USDT0: {
    code: 'USDT0',
    issuers: {
      mainnet: [],
      testnet: [],
    },
    description: 'Omnichain Tether USDt0 on Stellar',
  },
  USDE: {
    code: 'USDE',
    issuers: {
      mainnet: [],
      testnet: [],
    },
    description: 'Ethena USDe on Stellar',
  },
  MGUSD: {
    code: 'MGUSD',
    issuers: {
      mainnet: [],
      testnet: [],
    },
    description: 'MGUSD Stablecoin on Stellar',
  },
  YLDS: {
    code: 'YLDS',
    issuers: {
      mainnet: [],
      testnet: [],
    },
    description: 'YLDS Yield-Bearing Dollar on Stellar',
  },
};

export interface StablecoinVerificationResult {
  code: string;
  issuer: string;
  network: NetworkName;
  status: 'VERIFIED' | 'SPOOFED_ISSUER' | 'UNREGISTERED_STABLECOIN_CODE' | 'CUSTOM_ASSET';
  canonicalIssuers: string[];
  message: string;
}

export function verifyStablecoinAsset(
  code: string,
  issuer: string,
  network: NetworkName = 'testnet',
  customTrustedIssuers?: Record<string, string[]>,
): StablecoinVerificationResult {
  const trimmedCode = code.trim();
  const normalizedCode = trimmedCode.toUpperCase();
  const cleanIssuer = issuer.trim();

  const customList =
    customTrustedIssuers?.[trimmedCode] ??
    customTrustedIssuers?.[normalizedCode] ??
    [];

  if (customList.includes(cleanIssuer)) {
    return {
      code: trimmedCode,
      issuer: cleanIssuer,
      network,
      status: 'VERIFIED',
      canonicalIssuers: [...customList],
      message: `${trimmedCode}:${cleanIssuer} matches customTrustedIssuers`,
    };
  }

  const entry = CANONICAL_STELLAR_ASSETS[normalizedCode];
  if (!entry) {
    return {
      code: trimmedCode,
      issuer: cleanIssuer,
      network,
      status: 'CUSTOM_ASSET',
      canonicalIssuers: [...customList],
      message: `${trimmedCode} is not a protected canonical stablecoin code`,
    };
  }

  const known = [...new Set([...entry.issuers[network], ...customList])];
  if (known.length === 0) {
    return {
      code: trimmedCode,
      issuer: cleanIssuer,
      network,
      status: 'UNREGISTERED_STABLECOIN_CODE',
      canonicalIssuers: [],
      message: `Protected stablecoin code "${trimmedCode}" on ${network} has no pinned issuer configured; pass customTrustedIssuers to allowlist an audited issuer`,
    };
  }

  if (known.includes(cleanIssuer)) {
    return {
      code: trimmedCode,
      issuer: cleanIssuer,
      network,
      status: 'VERIFIED',
      canonicalIssuers: known,
      message: `${trimmedCode}:${cleanIssuer} matches pinned canonical ${network} issuer`,
    };
  }

  return {
    code: trimmedCode,
    issuer: cleanIssuer,
    network,
    status: 'SPOOFED_ISSUER',
    canonicalIssuers: known,
    message: `Spoofed ${trimmedCode} issuer ${cleanIssuer} on ${network}; expected ${known.join(' or ')}`,
  };
}
