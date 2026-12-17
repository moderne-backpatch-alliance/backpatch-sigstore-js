/*
Copyright 2023 The Sigstore Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
import { isDeepStrictEqual } from 'util';
import { VerificationError } from './error';
import { verifyCertificate, verifyPublicKey } from './key';
import {
  verifyExtensions,
  verifyOIDs,
  verifySubjectAlternativeName,
} from './policy';
import {
  TimestampVerificationResult,
  verifyTLogTimestamp,
  verifyTSATimestamp,
} from './timestamp';
import { verifyTLogBody } from './tlog';

import type {
  CertificateIdentity,
  SignedEntity,
  Signer,
  VerificationPolicy,
} from './shared.types';
import type { TrustMaterial } from './trust';

export type VerifierOptions = {
  tlogThreshold?: number;
  ctlogThreshold?: number;
  tsaThreshold?: number;
};

export class Verifier {
  private trustMaterial: TrustMaterial;
  private options: Required<VerifierOptions>;

  constructor(trustMaterial: TrustMaterial, options: VerifierOptions = {}) {
    this.trustMaterial = trustMaterial;
    this.options = {
      ctlogThreshold: options.ctlogThreshold ?? 1,
      tlogThreshold: options.tlogThreshold ?? 1,
      tsaThreshold: options.tsaThreshold ?? 0,
    };
  }

  public verify(entity: SignedEntity, policy?: VerificationPolicy): Signer {
    const timestamps = this.verifyTimestamps(entity);
    const signer = this.verifySigningKey(entity, timestamps);
    this.verifyTLogs(entity);
    this.verifySignature(entity, signer);

    if (policy) {
      this.verifyPolicy(policy, signer.identity || {});
    }

    return signer;
  }

  // Checks that all of the timestamps in the entity are valid and returns them
  private verifyTimestamps(entity: SignedEntity): Date[] {
    let tlogCount = 0;
    let tsaCount = 0;

    const timestamps: TimestampVerificationResult[] = [];

    for (const timestamp of entity.timestamps) {
      switch (timestamp.$case) {
        case 'timestamp-authority':
          tsaCount++;
          timestamps.push(
            verifyTSATimestamp(
              timestamp.timestamp,
              entity.signature.signature,
              this.trustMaterial.timestampAuthorities
            )
          );
          break;
        case 'transparency-log': {
          tlogCount++;
          const result = verifyTLogTimestamp(
            timestamp.tlogEntry,
            this.trustMaterial.tlogs
          );
          if (result) {
            timestamps.push(result);
          }
          break;
        }
      }
    }

    // Check for duplicate timestamps
    if (containsDupes(timestamps)) {
      throw new VerificationError({
        code: 'TIMESTAMP_ERROR',
        message: 'duplicate timestamp',
      });
    }

    if (tlogCount < this.options.tlogThreshold) {
      throw new VerificationError({
        code: 'TIMESTAMP_ERROR',
        message: `expected ${this.options.tlogThreshold} tlog timestamps, got ${tlogCount}`,
      });
    }

    if (tsaCount < this.options.tsaThreshold) {
      throw new VerificationError({
        code: 'TIMESTAMP_ERROR',
        message: `expected ${this.options.tsaThreshold} tsa timestamps, got ${tsaCount}`,
      });
    }

    // An entry without an inclusion promise counts toward the tlog threshold,
    // but the signing key must still be checked against a verified time.
    if (entity.timestamps.length > 0 && timestamps.length === 0) {
      throw new VerificationError({
        code: 'TIMESTAMP_ERROR',
        message: 'expected 1 timestamps, got 0',
      });
    }

    return timestamps.map((t) => t.timestamp);
  }

  // Checks that the signing key is valid for all of the the supplied timestamps
  // and returns the signer.
  private verifySigningKey({ key }: SignedEntity, timestamps: Date[]): Signer {
    switch (key.$case) {
      case 'public-key': {
        return verifyPublicKey(key.hint, timestamps, this.trustMaterial);
      }
      case 'certificate': {
        const result = verifyCertificate(
          key.certificate,
          timestamps,
          this.trustMaterial
        );

        /* istanbul ignore next - no fixture */
        if (containsDupes(result.scts)) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: 'duplicate SCT',
          });
        }

        if (result.scts.length < this.options.ctlogThreshold) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: `expected ${this.options.ctlogThreshold} SCTs, got ${result.scts.length}`,
          });
        }

        return result.signer;
      }
    }
  }

  // Checks that the tlog entries are valid for the supplied content
  private verifyTLogs({ signature: content, tlogEntries }: SignedEntity): void {
    tlogEntries.forEach((entry) => verifyTLogBody(entry, content));

    // Check for duplicate entries so that repeated copies of a single entry
    // cannot be counted more than once toward the threshold. A proof does not
    // authenticate the integrated time that tells their timestamps apart.
    const entryIDs = tlogEntries.map((entry) => ({
      logID: entry.logId.keyId,
      body: entry.canonicalizedBody,
    }));
    if (containsDupes(entryIDs)) {
      throw new VerificationError({
        code: 'TIMESTAMP_ERROR',
        message: 'duplicate tlog entry',
      });
    }
  }

  // Checks that the signature is valid for the supplied content
  private verifySignature(entity: SignedEntity, signer: Signer): void {
    if (!entity.signature.verifySignature(signer.key)) {
      throw new VerificationError({
        code: 'SIGNATURE_ERROR',
        message: 'signature verification failed',
      });
    }
  }

  private verifyPolicy(
    policy: VerificationPolicy,
    identity: CertificateIdentity
  ) {
    // Check the subject alternative name of the signer matches the policy
    if (policy.subjectAlternativeName) {
      verifySubjectAlternativeName(
        policy.subjectAlternativeName,
        identity.subjectAlternativeName
      );
    }

    // Check that the extensions of the signer match the policy
    if (policy.extensions) {
      verifyExtensions(policy.extensions, identity.extensions);
    }

    // Check that the OIDs of the signer match the policy
    /* istanbul ignore if */
    if (policy.oids) {
      verifyOIDs(policy.oids, identity.oids);
    }
  }
}

// Checks for duplicate items in the array. Objects are compared using
// deep equality.
function containsDupes(arr: unknown[]): boolean {
  for (let i = 0; i < arr.length; i++) {
    for (let j = i + 1; j < arr.length; j++) {
      if (isDeepStrictEqual(arr[i], arr[j])) {
        return true;
      }
    }
  }

  return false;
}
