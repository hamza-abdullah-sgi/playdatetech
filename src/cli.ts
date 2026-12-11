#!/usr/bin/env node
/**
 * PlayDateTech CLI (@playdatetech/core v1.2.1)
 *
 * Zero-server command-line interface for creating W3C did:key identities,
 * mining DID Sybil Proof-of-Work, issuing/verifying offline Verifiable
 * Credentials, verifying audit chains, splitting/recovering Shamir secrets,
 * exporting canonical wire vectors, and benchmarking primitives.
 *
 * Supports `@path/to/file` or `-` (stdin) for secret/JSON inputs so private
 * keys and Shamir secrets do not need to appear in shell history or argv.
 */

import { realpathSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import naclUtil from 'tweetnacl-util';
import { mineDIDRegistration } from './mesh/security/sybilDefense.js';
import { TamperEvidentAuditLog, type AuditLogEntry } from './primitives/auditLog.js';
import {
  issueVerifiableCredential,
  verifyVerifiableCredential,
  type VerifiableCredential,
} from './primitives/credentials.js';
import { encryptBytes, signBytes } from './primitives/encryption.js';
import { createIdentity, exportIdentity, importIdentity, type ExportedIdentity } from './primitives/identity.js';
import { combineSharesShamir, splitSecretShamir, type ShamirShare } from './primitives/socialRecovery.js';
import { generateTestVectors } from './vectors.js';

const { decodeBase64, encodeBase64 } = naclUtil;

export interface CliIO {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
  readStdin?: () => Promise<string>;
}

/* c8 ignore next 10 */
async function readProcessStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

const DEFAULT_IO: CliIO = {
  stdout: (line) => console.log(line),
  stderr: (line) => console.error(line),
  readStdin: readProcessStdin,
};

async function resolveInputArg(raw: string, io: CliIO): Promise<string> {
  if (raw === '-') {
    const reader = io.readStdin ?? readProcessStdin;
    return (await reader()).trim();
  }
  if (raw.startsWith('@') && raw.length > 1) {
    return (await readFile(raw.slice(1), 'utf8')).trim();
  }
  return raw;
}

export async function runCli(argv: string[], io: CliIO = DEFAULT_IO): Promise<number> {
  const [group, action, ...rest] = argv;

  if (!group || group === 'help' || group === '--help' || group === '-h') {
    io.stdout(
      [
        'PlayDateTech CLI (@playdatetech/core v1.2.1)',
        'Usage (any <...Json> or <secretB64> arg accepts @filepath or - for stdin):',
        '  playdate identity create                               Generate a new W3C did:key identity JSON',
        '  playdate pow mine [difficulty] [identityJson|@file|-]  Mine DID PoW registration (default: 4)',
        '  playdate vc issue <issuerJson|@file|-> <subjectDID> <claimsJson|@file|->',
        '  playdate vc verify <vcJson|@file|->                    Verify an offline Verifiable Credential JSON',
        '  playdate audit verify <entriesJson|@file|->            Verify a TamperEvidentAuditLog JSON array',
        '  playdate recovery split <secretB64|@file|-> <n> <m>    Split base64 secret into M-of-N Shamir shares',
        '  playdate recovery combine <sharesJson|@file|->         Reconstruct base64 secret from Shamir shares',
        '  playdate vectors                                       Emit canonical cross-language test vectors',
        '  playdate benchmark                                     Run local crypto & PoW throughput check',
      ].join('\n')
    );
    return 0;
  }

  try {
    if (group === 'identity' && action === 'create') {
      const id = createIdentity();
      io.stdout(JSON.stringify(exportIdentity(id), null, 2));
      return 0;
    }

    if (group === 'pow' && action === 'mine') {
      const difficulty = rest[0] ? Number(rest[0]) : 4;
      if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 6) {
        io.stderr('Difficulty must be an integer between 1 and 6');
        return 1;
      }
      if (rest[1]) {
        const idRaw = await resolveInputArg(rest[1], io);
        const existingId = importIdentity(JSON.parse(idRaw) as ExportedIdentity);
        const reg = await mineDIDRegistration(existingId, difficulty);
        io.stdout(JSON.stringify(reg, null, 2));
      } else {
        const id = createIdentity();
        const reg = await mineDIDRegistration(id, difficulty);
        // Include the generated identity alongside the registration so keys are never discarded
        io.stdout(JSON.stringify({ ...reg, identity: exportIdentity(id) }, null, 2));
      }
      return 0;
    }

    if (group === 'vc' && action === 'issue') {
      const [issuerArg, subjectDID, claimsArg] = rest;
      if (!issuerArg || !subjectDID || !claimsArg) {
        io.stderr('Usage: playdate vc issue <issuerJson|@file|-> <subjectDID> <claimsJson|@file|->');
        return 1;
      }
      const issuerJson = await resolveInputArg(issuerArg, io);
      const claimsJson = await resolveInputArg(claimsArg, io);
      const issuer = importIdentity(JSON.parse(issuerJson) as ExportedIdentity);
      const claims = JSON.parse(claimsJson) as Record<string, unknown>;
      const vc = issueVerifiableCredential({ issuer, subjectDID, claims });
      io.stdout(JSON.stringify(vc, null, 2));
      return 0;
    }

    if (group === 'vc' && action === 'verify') {
      const [vcArg] = rest;
      if (!vcArg) {
        io.stderr('Usage: playdate vc verify <vcJson|@file|->');
        return 1;
      }
      const vcJson = await resolveInputArg(vcArg, io);
      const vc = JSON.parse(vcJson) as VerifiableCredential;
      const result = verifyVerifiableCredential(vc);
      io.stdout(JSON.stringify(result, null, 2));
      return result.valid ? 0 : 1;
    }

    if (group === 'audit' && action === 'verify') {
      const [entriesArg] = rest;
      if (!entriesArg) {
        io.stderr('Usage: playdate audit verify <entriesJson|@file|->');
        return 1;
      }
      const entriesJson = await resolveInputArg(entriesArg, io);
      const entries = JSON.parse(entriesJson) as AuditLogEntry[];
      const log = new TamperEvidentAuditLog();
      const result = await log.importEntries(entries);
      io.stdout(JSON.stringify(result, null, 2));
      return result.valid ? 0 : 1;
    }

    if (group === 'recovery' && action === 'split') {
      const [secretArg, nStr, mStr] = rest;
      if (!secretArg || !nStr || !mStr) {
        io.stderr('Usage: playdate recovery split <secretB64|@file|-> <n> <m>');
        return 1;
      }
      const secretB64 = await resolveInputArg(secretArg, io);
      const shares = splitSecretShamir(decodeBase64(secretB64), Number(nStr), Number(mStr));
      io.stdout(JSON.stringify(shares, null, 2));
      return 0;
    }

    if (group === 'recovery' && action === 'combine') {
      const [sharesArg] = rest;
      if (!sharesArg) {
        io.stderr('Usage: playdate recovery combine <sharesJson|@file|->');
        return 1;
      }
      const sharesJson = await resolveInputArg(sharesArg, io);
      const shares = JSON.parse(sharesJson) as ShamirShare[];
      const reconstructed = combineSharesShamir(shares);
      io.stdout(encodeBase64(reconstructed));
      return 0;
    }

    if (group === 'vectors') {
      io.stdout(JSON.stringify(generateTestVectors(), null, 2));
      return 0;
    }

    if (group === 'benchmark') {
      const t0 = performance.now();
      const alice = createIdentity();
      const bob = createIdentity();
      const sample = new Uint8Array(1024).fill(7);
      for (let i = 0; i < 50; i++) {
        encryptBytes(sample, bob.boxPublicKey, alice.boxSecretKey);
        signBytes(sample, alice.edSecretKey);
      }
      await mineDIDRegistration(alice, 2);
      const elapsedMs = Math.round(performance.now() - t0);
      io.stdout(JSON.stringify({ status: 'ok', ops: 100, encryptOps: 50, signOps: 50, powDifficulty: 2, elapsedMs }, null, 2));
      return 0;
    }

    io.stderr(`Unknown command: ${argv.join(' ')}`);
    return 1;
  } catch (err) {
    io.stderr(err instanceof Error ? err.message : String(err));
    return 1;
  }
}

/* c8 ignore next 9 */
if (typeof process !== 'undefined' && process.argv[1]) {
  let entryUrl = pathToFileURL(process.argv[1]).href;
  try {
    entryUrl = pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    // Fallback to raw argv[1] URL if realpath is unavailable
  }
  if (import.meta.url === entryUrl) {
    runCli(process.argv.slice(2)).then((code) => {
      process.exitCode = code;
    });
  }
}
