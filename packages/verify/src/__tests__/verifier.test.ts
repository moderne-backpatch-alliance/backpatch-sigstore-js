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
import { bundleFromJSON, TransparencyLogEntry } from '@sigstore/bundle';
import { crypto, json } from '@sigstore/core';
import { PublicKeyDetails } from '@sigstore/protobuf-specs';
import { fromPartial } from '@total-typescript/shoehorn';
import { generateKeyPairSync, sign } from 'crypto';
import { toSignedEntity } from '../bundle';
import { PolicyError, VerificationError } from '../error';
import { CertificateIdentity } from '../shared.types';
import { TrustMaterial, toTrustMaterial } from '../trust';
import { Verifier } from '../verifier';
import * as bundles from './__fixtures__/bundles';
import { trustedRoot } from './__fixtures__/trust';

describe('Verifier', () => {
  describe('constructor', () => {
    const trustMaterial: TrustMaterial = fromPartial({});

    it('should create a new instance', () => {
      const verifier = new Verifier(trustMaterial);
      expect(verifier).toBeDefined();
    });
  });

  describe('#verify', () => {
    const publicKey = crypto.createPublicKey(bundles.PUBLIC_KEY);

    const keys = {
      '9a76331edc1cfd3933040996615b1c06adbe6f9b4f11df4106dcceb66e3bdb1b': {
        rawBytes: publicKey.export({ type: 'spki', format: 'der' }),
        keyDetails: PublicKeyDetails.PKIX_ECDSA_P256_SHA_256,
        validFor: { start: new Date(0) },
      },
    };
    const trustMaterial = toTrustMaterial(trustedRoot, keys);
    const subject = new Verifier(trustMaterial);

    describe('when the certificate-signed message signature bundle is valid', () => {
      const subject = new Verifier(trustMaterial, {
        ctlogThreshold: 1,
        tlogThreshold: 1,
        tsaThreshold: 1,
      });
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('returns without error', () => {
        subject.verify(signedEntity);
      });
    });

    describe('when the key-signed message signature bundle is valid', () => {
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_PUBLIC_KEY
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('returns without error', () => {
        subject.verify(signedEntity);
      });
    });

    describe('when the certificate-signed DSSE bundle is valid', () => {
      const bundle = bundleFromJSON(
        bundles.V1.DSSE.WITH_SIGNING_CERT.TLOG_DSSE
      );
      const signedEntity = toSignedEntity(bundle);

      it('returns without error', () => {
        subject.verify(signedEntity);
      });
    });

    describe('when the certificate-signed message signature v3 bundle is valid', () => {
      const subject = new Verifier(trustMaterial, {
        ctlogThreshold: 1,
        tlogThreshold: 0,
        tsaThreshold: 1,
      });
      const bundle = bundleFromJSON(
        bundles.V3.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('returns without error', () => {
        subject.verify(signedEntity);
      });
    });

    describe('when the a matching policy is specified', () => {
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);
      const policy = {
        subjectAlternativeName: Buffer.from(
          'YnJpYW5AZGVoYW1lci5jb20=',
          'base64'
        ).toString(),
        extensions: {
          issuer: 'https://github.com/login/oauth',
        },
      } satisfies CertificateIdentity;

      it('returns without error', () => {
        subject.verify(signedEntity, policy);
      });
    });

    describe('when the a non-matching policy is specified', () => {
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_PUBLIC_KEY
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);
      const policy = {
        subjectAlternativeName: 'foo@bar.com',
        extensions: {},
      } satisfies CertificateIdentity;

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity, policy)).toThrowWithCode(
          PolicyError,
          'UNTRUSTED_SIGNER_ERROR'
        );
      });
    });

    describe('when the bundle contains duplicate TLog entries', () => {
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );

      // Add a duplicate tlog entry
      bundle.verificationMaterial.tlogEntries.push({
        ...bundle.verificationMaterial.tlogEntries[0],
      });

      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'TIMESTAMP_ERROR'
        );
      });
    });

    describe('when counting authenticated tlog bodies', () => {
      const ENTRY = bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT;

      function createLog() {
        const { publicKey, privateKey } = generateKeyPairSync('ed25519');
        const logID = crypto.digest(
          'sha256',
          publicKey.export({ type: 'spki', format: 'der' })
        );
        const authority = {
          logID,
          publicKey,
          baseURL: 'https://test-log.example.com',
          validFor: { start: new Date(0), end: new Date('2100-01-01') },
        };
        return { authority, privateKey };
      }

      // Entries with an inclusion proof only, each with its own integrated time
      function createEntries(
        log: ReturnType<typeof createLog>,
        bodies: Buffer[]
      ): TransparencyLogEntry[] {
        const template =
          bundleFromJSON(ENTRY).verificationMaterial.tlogEntries[0];
        const leaves = bodies.map((body) =>
          crypto.digest('sha256', Buffer.from([0]), body)
        );
        const root = crypto.digest('sha256', Buffer.from([1]), ...leaves);
        const note = `test-log.example.com\n2\n${root.toString('base64')}\n`;
        const signature = Buffer.concat([
          log.authority.logID.subarray(0, 4),
          sign(null, Buffer.from(note), log.privateKey),
        ]);
        const envelope = `${note}\n\u2014 test-log.example.com ${signature.toString('base64')}\n`;

        return bodies.map((body, index) => ({
          ...template,
          logId: { keyId: log.authority.logID },
          logIndex: String(index),
          integratedTime: String(Number(template.integratedTime) + index),
          canonicalizedBody: body,
          inclusionPromise: undefined,
          inclusionProof: {
            logIndex: String(index),
            treeSize: '2',
            rootHash: root,
            hashes: [leaves[1 - index]],
            checkpoint: { envelope },
          },
        }));
      }

      function setup(tlogThreshold: number, json: unknown = ENTRY) {
        const bundle = bundleFromJSON(json);
        const logs = [createLog(), createLog()];
        const material = {
          ...trustMaterial,
          tlogs: logs.map((log) => log.authority),
        };
        return {
          logs,
          bundle,
          body: bundle.verificationMaterial.tlogEntries[0].canonicalizedBody,
          verify: (entries: TransparencyLogEntry[]) => {
            bundle.verificationMaterial.tlogEntries = entries;
            return new Verifier(material, { tlogThreshold }).verify(
              toSignedEntity(bundle, bundles.ARTIFACT)
            );
          },
        };
      }

      it.each([
        ['logIndex', { logIndex: '547662' }],
        ['integratedTime', { integratedTime: '1667957591' }],
      ])(
        'rejects a duplicate that differs only in its unauthenticated %s',
        (_, change) => {
          const { logs, body, verify } = setup(2);
          const [entry] = createEntries(logs[0], [body, body]);

          expect(() => verify([entry, { ...entry, ...change }])).toThrow(
            'duplicate tlog entry'
          );
        }
      );

      it.each([
        ['certificate', bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT],
        ['public key', bundles.V1.MESSAGE_SIGNATURE.WITH_PUBLIC_KEY],
      ])(
        'rejects an entry without an inclusion promise as the only time for a %s',
        (_, json) => {
          const { logs, bundle, body, verify } = setup(1, json);
          bundle.verificationMaterial.timestampVerificationData = undefined;
          const [entry] = createEntries(logs[0], [body, body]);

          expect(() => verify([entry])).toThrowWithCode(
            VerificationError,
            'TIMESTAMP_ERROR'
          );
        }
      );

      it('ignores the integrated time of an entry without an inclusion promise', () => {
        const { logs, body, verify } = setup(1);
        const [entry] = createEntries(logs[0], [body, body]);

        expect(() => verify([{ ...entry, integratedTime: '0' }])).not.toThrow();
      });

      it('accepts a single entry with different global and proof-local indices', () => {
        const { logs, body, verify } = setup(1);
        const [entry] = createEntries(logs[0], [body, body]);

        expect(() =>
          verify([{ ...entry, logIndex: '123456789' }])
        ).not.toThrow();
      });

      it.each(['unknown', 'another trusted log', 'the same key hint'])(
        'rejects a duplicate claiming to come from %s',
        (log) => {
          const { logs, body, verify } = setup(2);
          const [entry] = createEntries(logs[0], [body, body]);
          const sameKeyHint = Buffer.from(entry.logId.keyId);
          sameKeyHint[4] ^= 0xff;
          const keyId =
            log === 'unknown'
              ? Buffer.alloc(32)
              : log === 'another trusted log'
                ? logs[1].authority.logID
                : sameKeyHint;

          expect(() =>
            verify([entry, { ...entry, logId: { keyId } }])
          ).toThrowWithCode(VerificationError, 'TLOG_INCLUSION_PROOF_ERROR');
        }
      );

      it('rejects identical bodies at different authenticated positions in the same log', () => {
        const { logs, body, verify } = setup(2);

        expect(() => verify(createEntries(logs[0], [body, body]))).toThrow(
          'duplicate tlog entry'
        );
      });

      it('counts identical bodies from different authenticated logs separately', () => {
        const { logs, body, verify } = setup(2);

        expect(() =>
          verify(logs.map((log) => createEntries(log, [body, body])[0]))
        ).not.toThrow();
      });

      it('counts different authenticated bodies in the same log separately', () => {
        const { logs, body, verify } = setup(2);
        const other = Buffer.concat([body, Buffer.from('\n')]);

        expect(() =>
          verify(createEntries(logs[0], [body, other]))
        ).not.toThrow();
      });

      it.each(['promise-only', 'proof-and-promise'])(
        'rejects identical bodies with %s inclusion at different indices',
        (inclusion) => {
          const { logs, body, verify } = setup(2);
          const entries = createEntries(logs[0], [body, body]);
          for (const entry of entries) {
            const payload = {
              body: body.toString('base64'),
              integratedTime: Number(entry.integratedTime),
              logIndex: Number(entry.logIndex),
              logID: entry.logId.keyId.toString('hex'),
            };
            entry.inclusionPromise = {
              signedEntryTimestamp: sign(
                null,
                Buffer.from(json.canonicalize(payload)),
                logs[0].privateKey
              ),
            };
            if (inclusion === 'promise-only') {
              entry.inclusionProof = undefined;
            }
          }

          expect(() => verify(entries)).toThrow('duplicate tlog entry');
        }
      );
    });

    describe('when the tlog timestamp threshold is not met', () => {
      const subject = new Verifier(trustMaterial, { tlogThreshold: 2 });
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'TIMESTAMP_ERROR'
        );
      });
    });

    describe('when the tsa timestamp threshold is not met', () => {
      const subject = new Verifier(trustMaterial, { tsaThreshold: 2 });
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'TIMESTAMP_ERROR'
        );
      });
    });

    describe('when the ctlog threshold is not met', () => {
      const subject = new Verifier(trustMaterial, { ctlogThreshold: 2 });
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'CERTIFICATE_ERROR'
        );
      });
    });

    describe('when the bundle signature cannot be verified', () => {
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(
        bundle,
        Buffer.from('not the artifact')
      );

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'SIGNATURE_ERROR'
        );
      });
    });
  });
});
