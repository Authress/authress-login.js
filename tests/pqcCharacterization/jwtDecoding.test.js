import { describe, it, expect, vi } from 'vitest';

import jwtManager from '../../src/jwtManager.js';
import fixtures from '../fixtures/pqc-fixtures.json';

vi.setConfig({ testTimeout: 5_000 });

const { tokens } = fixtures;
const smallToken = tokens.validEdDSA.token;
const largeToken = tokens.validMlDsa44.token;

const fixturePayload = { iss: 'https://auth.example.com', sub: 'user_fixture', aud: 'acc_fixture.accounts.authress.io', iat: 1767225600, scope: 'openid' };
// The SDK shifts exp ten seconds earlier so a token in its final seconds is treated as expired
const fixturePayloadAsDecoded = { ...fixturePayload, exp: 4102444800 - 10 };

describe('jwtManager decoding of fixture tokens (login SDK decodes but never verifies)', () => {
  describe('token sizes', () => {
    it('small EdDSA fixture token is 342 characters', () => {
      expect(smallToken.length).toEqual(342);
    });

    it('large ML-DSA-44 fixture token is 3,495 characters, which is about 10x the small token', () => {
      expect(largeToken.length).toEqual(3495);
    });
  });

  describe('decode', () => {
    it.each([
      ['small EdDSA', smallToken],
      ['large ML-DSA-44', largeToken]
    ])('decodes the %s token payload and shifts exp ten seconds earlier', (_, token) => {
      expect(jwtManager.decode(token)).toEqual(fixturePayloadAsDecoded);
    });

    it('decodes the header of the large ML-DSA-44 token without knowing the algorithm', () => {
      const decoded = jwtManager.decodeFull(largeToken);

      expect(decoded.payload).toEqual(fixturePayloadAsDecoded);
      expect(decoded.header).toEqual({ alg: 'ML-DSA-44', kid: 'mldsa44-1', typ: 'at+jwt' });
    });

    it('decodes the header of the small EdDSA token', () => {
      expect(jwtManager.decodeFull(smallToken).header).toEqual({ alg: 'EdDSA', kid: 'ed-1', typ: 'at+jwt' });
    });

    it('decodes a token with the alg none header and an empty signature', () => {
      const decoded = jwtManager.decodeFull(tokens.algNoneUnsigned.token);

      expect(decoded.header.alg).toEqual('none');
      expect(decoded.payload).toEqual(fixturePayloadAsDecoded);
    });

    it('decodes a token whose signature was tampered with, because the signature is never checked', () => {
      expect(jwtManager.decode(tokens.tamperedSignature.token)).toEqual(fixturePayloadAsDecoded);
    });

    it('decodes a token whose payload was tampered with, because the signature is never checked', () => {
      expect(jwtManager.decode(tokens.tamperedPayload.token)).toMatchObject({ iss: 'https://auth.example.com' });
    });

    it('decodes a token whose header alg differs from the signing key algorithm', () => {
      expect(jwtManager.decodeFull(tokens.headerAlgDiffersFromJwkAlg.token).header.alg).toBeDefined();
      expect(jwtManager.decode(tokens.headerAlgDiffersFromJwkAlg.token)).toMatchObject({ iss: 'https://auth.example.com' });
    });

    it('decodes an expired token and reports its exp unchanged apart from the ten second shift', () => {
      const payload = jwtManager.decode(tokens.expired.token);

      expect(payload.exp).toBeLessThan(Date.now() / 1000);
    });

    it('decodes a token from a different issuer without comparing the issuer to anything', () => {
      expect(jwtManager.decode(tokens.wrongIssuer.token).iss).not.toEqual('https://auth.example.com');
    });

    it('decodes the payload of the large token when the signature segment is missing entirely', () => {
      const tokenWithoutSignature = largeToken.split('.').slice(0, 2).join('.');

      expect(jwtManager.decode(tokenWithoutSignature)).toEqual(fixturePayloadAsDecoded);
    });

    it('decodes the payload of the large token truncated in the middle of its signature, so a cookie cut short by a browser is not detected', () => {
      const truncatedToken = largeToken.slice(0, 3000);

      expect(jwtManager.decode(truncatedToken)).toEqual(fixturePayloadAsDecoded);
    });

    it('returns undefined, not null, for the large token truncated inside its payload', () => {
      const truncatedToken = largeToken.slice(0, 150);

      expect(jwtManager.decode(truncatedToken)).toBeUndefined();
    });

    it.each([
      ['undefined', undefined],
      ['null', null],
      ['empty string', '']
    ])('returns null for %s', (_, token) => {
      expect(jwtManager.decode(token)).toBeNull();
    });

    it('returns undefined, not null, for a string that is not a jwt', () => {
      expect(jwtManager.decode('not-a-jwt')).toBeUndefined();
    });
  });

  describe('decodeOrParse', () => {
    it.each([
      ['small EdDSA', smallToken],
      ['large ML-DSA-44', largeToken]
    ])('falls back to decoding the %s token after failing to parse it as json', (_, token) => {
      expect(jwtManager.decodeOrParse(token)).toEqual(fixturePayloadAsDecoded);
    });

    it('parses a json encoded identity directly', () => {
      expect(jwtManager.decodeOrParse('{"sub":"user_fixture"}')).toEqual({ sub: 'user_fixture' });
    });

    it('returns an identity object unchanged', () => {
      const identity = { sub: 'user_fixture' };

      expect(jwtManager.decodeOrParse(identity)).toBe(identity);
    });
  });
});
