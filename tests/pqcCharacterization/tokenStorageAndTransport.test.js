// @vitest-environment jsdom
import { describe, it, beforeEach, afterEach, expect, vi } from 'vitest';

import { LoginClient, PersistenceType } from '../../src/index.js';
import jwtManager from '../../src/jwtManager.js';
import userIdentityTokenStorageManager from '../../src/userIdentityTokenStorageManager.js';
import { browseTo, clearBrowserState, storedCookie } from '../helpers/jsdomBrowser.js';
import { parseCookieWrite } from '../helpers/browserCookies.js';
import fixtures from '../fixtures/pqc-fixtures.json';

vi.setConfig({ testTimeout: 5_000 });

const { tokens } = fixtures;
const smallToken = tokens.validEdDSA.token;
const largeToken = tokens.validMlDsa44.token;
const now = new Date('2026-11-06T12:00:00.000Z');
const fixtureTokenExpiry = new Date((4102444800 - 10) * 1000);
const authenticationRequestId = 'req_size_test';
const browserSingleCookieNameAndValueLimit = 4096;

const sizeCases = [
  ['small EdDSA', smallToken, { cookieWriteLength: 428, persistedTokensJsonLength: 395, credentialsJsonLength: 396, authorizationHeaderLength: 349, localhostCallbackUrlLength: 766 }],
  ['large ML-DSA-44', largeToken, { cookieWriteLength: 3581, persistedTokensJsonLength: 3548, credentialsJsonLength: 3549, authorizationHeaderLength: 3502, localhostCallbackUrlLength: 7072 }]
];

let loginClient;
let cookieWrites;

/**
 * Wraps the jsdom cookie accessor so tests see the exact string the SDK assigned to `document.cookie`, while the standards compliant jsdom cookie jar still decides what survives.
 */
function recordCookieWrites() {
  const writes = [];
  const originalDescriptor = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
  Object.defineProperty(document, 'cookie', {
    configurable: true,
    get: () => originalDescriptor.get.call(document),
    set: value => {
      writes.push(value);
      originalDescriptor.set.call(document, value);
    }
  });
  return writes;
}

function createLoginClient(settings = {}) {
  const client = new LoginClient({ authressApiUrl: 'https://auth.example.com', applicationId: 'app_test', skipBackgroundCredentialsCheck: true, ...settings });
  vi.spyOn(client.logger, 'log').mockImplementation(() => {});
  vi.spyOn(client.logger, 'error').mockImplementation(() => {});
  return client;
}

function startPendingAuthentication(overrides = {}) {
  localStorage.setItem('AuthenticationRequestNonce', JSON.stringify({ nonce: authenticationRequestId, codeVerifier: 'code-verifier', redirectUrl: 'https://app.example.com/callback', ...overrides }));
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(now);
  browseTo('https://app.example.com/dashboard');
  cookieWrites = recordCookieWrites();
  loginClient = createLoginClient();
  vi.spyOn(jwtManager, 'calculateAntiAbuseHash').mockResolvedValue('anti-abuse-hash');
});

afterEach(async () => {
  await clearBrowserState();
  delete document.cookie;
  vi.useRealTimers();
  vi.restoreAllMocks();
  userIdentityTokenStorageManager.persistenceType = PersistenceType.Cookie;
});

describe('login SDK token storage and transport, current behavior before PQC changes', () => {
  describe('authorization cookie (default PersistenceType.Cookie)', () => {
    it.each(sizeCases)('writes the whole %s token as one unchunked authorization cookie', (_, token) => {
      userIdentityTokenStorageManager.setAuthorizationToken(token, fixtureTokenExpiry);

      expect(cookieWrites).toHaveLength(1);
      const cookieWrite = parseCookieWrite(cookieWrites[0]);
      expect(cookieWrite).toMatchObject({ name: 'authorization', value: token });
      expect(cookieWrite.attributes).toMatchObject({ path: '/', samesite: 'Strict', secure: true });
      expect(cookieWrite.attributes.expires).toEqual(fixtureTokenExpiry.toUTCString());
    });

    it.each(sizeCases)('[will change in phase 7] writes a %s token cookie string of the exact length', (_, token, expected) => {
      userIdentityTokenStorageManager.setAuthorizationToken(token, fixtureTokenExpiry);

      expect(cookieWrites[0].length).toEqual(expected.cookieWriteLength);
    });

    it('[will change in phase 7] keeps the large token cookie name and value 587 bytes under the 4096 byte browser limit', () => {
      userIdentityTokenStorageManager.setAuthorizationToken(largeToken, fixtureTokenExpiry);

      const nameAndValueLength = `authorization=${largeToken}`.length;
      expect(nameAndValueLength).toEqual(3509);
      expect(browserSingleCookieNameAndValueLimit - nameAndValueLength).toEqual(587);
    });

    it.each(sizeCases)('stores the %s token in the browser cookie jar and reads it back', async (_, token) => {
      userIdentityTokenStorageManager.setAuthorizationToken(token, fixtureTokenExpiry);

      expect(await storedCookie('authorization')).toMatchObject({ value: token, path: '/', sameSite: 'strict', secure: true });
      expect(userIdentityTokenStorageManager.getAuthorizationTokens()).toEqual([token]);
    });

    it('[will change in phase 7] writes an oversized token cookie without chunking, truncating, or rejecting it', async () => {
      const oversizedToken = `${largeToken}.${largeToken}`;

      userIdentityTokenStorageManager.setAuthorizationToken(oversizedToken, fixtureTokenExpiry);

      expect(cookieWrites).toHaveLength(1);
      expect(`authorization=${oversizedToken}`.length).toBeGreaterThan(browserSingleCookieNameAndValueLimit);
      expect(parseCookieWrite(cookieWrites[0]).value).toEqual(oversizedToken);
      // The jsdom cookie jar enforces no 4096 byte limit, unlike real browsers that silently drop such a cookie, so this only proves the SDK does not guard the size itself
      expect((await storedCookie('authorization')).value.length).toEqual(oversizedToken.length);
    });

    it('[will change in phase 7] sends a 7,011 character Cookie header when a large authorization cookie and a large user cookie are both present', () => {
      userIdentityTokenStorageManager.setAuthorizationToken(largeToken, fixtureTokenExpiry);
      document.cookie = `user=${largeToken}; Path=/`;

      expect(userIdentityTokenStorageManager.getAuthorizationTokens()).toEqual([largeToken]);
      expect(document.cookie.length).toEqual(7011);
    });

    it('removes a large authorization cookie when the stored user data is cleared', () => {
      userIdentityTokenStorageManager.setAuthorizationToken(largeToken, fixtureTokenExpiry);
      expect(userIdentityTokenStorageManager.getAuthorizationTokens()).toEqual([largeToken]);

      userIdentityTokenStorageManager.clear();

      expect(userIdentityTokenStorageManager.getAuthorizationTokens()).toEqual([]);
    });
  });

  describe('LocalStorage persistence', () => {
    beforeEach(() => {
      loginClient = createLoginClient({ persistenceType: PersistenceType.LocalStorage });
    });

    it.each(sizeCases)('stores the whole %s token under AuthressPersistedTokens and writes no cookie', (_, token) => {
      userIdentityTokenStorageManager.setAuthorizationToken(token, fixtureTokenExpiry);

      expect(cookieWrites).toHaveLength(0);
      expect(JSON.parse(localStorage.getItem('AuthressPersistedTokens'))).toEqual({ authorization: { value: token, expiry: fixtureTokenExpiry.getTime() } });
      expect(userIdentityTokenStorageManager.getAuthorizationTokens()).toEqual([token]);
    });

    it.each(sizeCases)('[will change in phase 7] stores the %s token as a persisted tokens json value of the exact length', (_, token, expected) => {
      userIdentityTokenStorageManager.setAuthorizationToken(token, fixtureTokenExpiry);

      expect(localStorage.getItem('AuthressPersistedTokens').length).toEqual(expected.persistedTokensJsonLength);
    });

    it('does not read back a large token after its stored expiry has passed', () => {
      userIdentityTokenStorageManager.setAuthorizationToken(largeToken, new Date(now.getTime() - 1000));

      expect(userIdentityTokenStorageManager.getAuthorizationTokens()).toEqual([]);
    });
  });

  describe('id token storage after exchanging the authorization code', () => {
    beforeEach(() => {
      startPendingAuthentication();
      browseTo(`https://app.example.com/callback?code=code_from_query&nonce=${authenticationRequestId}`);
    });

    it.each(sizeCases)('persists the %s access token to the authorization cookie and the id token to localStorage', async (_, token) => {
      vi.spyOn(loginClient.httpClient, 'post').mockResolvedValue({ data: { access_token: token, id_token: token, expires_in: 3600 } });

      const result = await loginClient.userSessionContinuation();

      expect(result).toEqual(true);
      expect(await storedCookie('authorization')).toMatchObject({ value: token, expires: fixtureTokenExpiry });
      expect(JSON.parse(localStorage.getItem('AuthenticationCredentialsStorage'))).toEqual({ idToken: token, expiry: fixtureTokenExpiry.getTime(), jsCookies: true });
    });

    it.each(sizeCases)('[will change in phase 7] writes a %s token cookie string of the exact length during the code exchange', async (_, token, expected) => {
      vi.spyOn(loginClient.httpClient, 'post').mockResolvedValue({ data: { access_token: token, id_token: token, expires_in: 3600 } });

      const result = await loginClient.userSessionContinuation();

      expect(result).toEqual(true);
      expect(cookieWrites.filter(write => write.startsWith('authorization='))[0].length).toEqual(expected.cookieWriteLength);
    });

    it.each(sizeCases)('[will change in phase 7] stores the %s id token as a credentials json value of the exact length', async (_, token, expected) => {
      vi.spyOn(loginClient.httpClient, 'post').mockResolvedValue({ data: { access_token: token, id_token: token, expires_in: 3600 } });

      const result = await loginClient.userSessionContinuation();

      expect(result).toEqual(true);
      expect(localStorage.getItem('AuthenticationCredentialsStorage').length).toEqual(expected.credentialsJsonLength);
    });

    it('stores the large access token in localStorage instead of a cookie when persistenceType is LocalStorage', async () => {
      loginClient = createLoginClient({ persistenceType: PersistenceType.LocalStorage });
      vi.spyOn(loginClient.httpClient, 'post').mockResolvedValue({ data: { access_token: largeToken, id_token: largeToken, expires_in: 3600 } });

      const result = await loginClient.userSessionContinuation();

      expect(result).toEqual(true);
      expect(await storedCookie('authorization')).toBeUndefined();
      expect(userIdentityTokenStorageManager.getAuthorizationTokens()).toEqual([largeToken]);
    });

    it('fails to exchange the code when the id token returned by the server cannot be decoded, and stores no tokens', async () => {
      vi.spyOn(loginClient.httpClient, 'post').mockResolvedValue({ data: { access_token: largeToken, id_token: largeToken.slice(0, 150), expires_in: 3600 } });

      await expect(loginClient.userSessionContinuation()).rejects.toBeInstanceOf(TypeError);

      expect(await storedCookie('authorization')).toBeUndefined();
    });
  });

  describe('code and access_token query parameters', () => {
    const exchangedAuthorizationCode = postSpy => postSpy.mock.calls[0][2].code;

    it.each(sizeCases)('forwards a %s sized code query parameter to the token exchange unchanged', async (_, token) => {
      startPendingAuthentication();
      browseTo(`https://app.example.com/callback?code=${token}&nonce=${authenticationRequestId}`);
      const postSpy = vi.spyOn(loginClient.httpClient, 'post').mockResolvedValue({ data: { access_token: smallToken, id_token: smallToken, expires_in: 3600 } });

      const result = await loginClient.userSessionContinuation();

      expect(result).toEqual(true);
      expect(exchangedAuthorizationCode(postSpy)).toEqual(token);
    });

    it.each(sizeCases)('forwards a %s sized auth-code cookie to the token exchange when the code query parameter is cookie', async (_, token) => {
      startPendingAuthentication();
      document.cookie = `auth-code=${token}; Path=/`;
      browseTo(`https://app.example.com/callback?code=cookie&nonce=${authenticationRequestId}`);
      const postSpy = vi.spyOn(loginClient.httpClient, 'post').mockResolvedValue({ data: { access_token: smallToken, id_token: smallToken, expires_in: 3600 } });

      const result = await loginClient.userSessionContinuation();

      expect(result).toEqual(true);
      expect(exchangedAuthorizationCode(postSpy)).toEqual(token);
    });

    describe.each(sizeCases)('on localhost with the %s access_token and id_token returned in the query string', (_, token, { localhostCallbackUrlLength: expectedLocalhostCallbackUrlLength }) => {
      let localhostUrl;

      beforeEach(() => {
        const location = new URL('http://localhost:8080/');
        Object.entries({ nonce: authenticationRequestId, access_token: token, id_token: token, expires_in: '3600' }).forEach(([key, value]) => location.searchParams.set(key, value));
        localhostUrl = location.toString();
        browseTo(localhostUrl);
        loginClient = createLoginClient();
      });

      it('stores both tokens whole', async () => {
        const result = await loginClient.userSessionContinuation();

        expect(result).toEqual(true);
        expect(await storedCookie('authorization')).toMatchObject({ value: token, secure: false });
        expect(JSON.parse(localStorage.getItem('AuthenticationCredentialsStorage')).idToken).toEqual(token);
      });

      it('[will change in phase 7] arrives on a callback url of the exact length', () => {
        expect(localhostUrl.length).toEqual(expectedLocalhostCallbackUrlLength);
      });
    });
  });

  describe('Authorization Bearer header', () => {
    let httpGetSpy;

    async function loginWithStoredTokens({ accessToken, idToken }) {
      userIdentityTokenStorageManager.setAuthorizationToken(accessToken, fixtureTokenExpiry);
      userIdentityTokenStorageManager.set(idToken, fixtureTokenExpiry);
      httpGetSpy = vi.spyOn(loginClient.httpClient, 'get').mockResolvedValue({ data: { devices: [] } });
    }

    it.each(sizeCases)('sends the whole %s token in the Bearer header', async (_, token) => {
      await loginWithStoredTokens({ accessToken: token, idToken: smallToken });

      const devices = await loginClient.getDevices();

      expect(devices).toEqual([]);
      expect(httpGetSpy).toHaveBeenCalledWith('/session/devices', true, { Authorization: `Bearer ${token}` });
    });

    it.each(sizeCases)('[will change in phase 7] sends a %s token Authorization header value of the exact length', async (_, token, expected) => {
      await loginWithStoredTokens({ accessToken: token, idToken: smallToken });

      await loginClient.getDevices();

      expect(httpGetSpy.mock.calls[0][2].Authorization.length).toEqual(expected.authorizationHeaderLength);
    });

    it('sends the Bearer header read from localStorage when persistenceType is LocalStorage', async () => {
      loginClient = createLoginClient({ persistenceType: PersistenceType.LocalStorage });
      await loginWithStoredTokens({ accessToken: largeToken, idToken: smallToken });

      const devices = await loginClient.getDevices();

      expect(devices).toEqual([]);
      expect(httpGetSpy).toHaveBeenCalledWith('/session/devices', true, { Authorization: `Bearer ${largeToken}` });
    });

    it('sends a stored token from a different issuer in the Bearer header, because the SDK falls back to the first stored token', async () => {
      await loginWithStoredTokens({ accessToken: tokens.wrongIssuer.token, idToken: smallToken });

      await loginClient.getDevices();

      expect(httpGetSpy).toHaveBeenCalledWith('/session/devices', true, { Authorization: `Bearer ${tokens.wrongIssuer.token}` });
    });

    it('sends a stored token with a tampered signature in the Bearer header, because the SDK never verifies signatures', async () => {
      await loginWithStoredTokens({ accessToken: tokens.tamperedSignature.token, idToken: smallToken });

      await loginClient.getDevices();

      expect(httpGetSpy).toHaveBeenCalledWith('/session/devices', true, { Authorization: `Bearer ${tokens.tamperedSignature.token}` });
    });

    it('sends no Authorization header from getUserProfile on a site that shares cookies with the login domain, so the large cookie is the transport', async () => {
      await loginWithStoredTokens({ accessToken: largeToken, idToken: largeToken });
      httpGetSpy.mockResolvedValue({ data: { userId: 'user_fixture' } });

      const profile = await loginClient.getUserProfile();

      expect(profile).toEqual({ userId: 'user_fixture' });
      expect(httpGetSpy).toHaveBeenCalledWith('/session/profile', true, {});
    });
  });

  describe('user identity from the user cookie and localStorage', () => {
    it.each(sizeCases)('reads the identity from a %s user cookie and caches the whole token in localStorage', (_, token) => {
      document.cookie = `user=${token}; Path=/`;

      const identity = loginClient.getUserIdentity();

      expect(identity).toMatchObject({ iss: 'https://auth.example.com', sub: 'user_fixture', userId: 'user_fixture' });
      expect(JSON.parse(localStorage.getItem('AuthenticationCredentialsStorage')).idToken).toEqual(token);
    });

    it('returns an identity from an expired user cookie token, because only the stored expiry is checked and not the exp claim', () => {
      document.cookie = `user=${tokens.expired.token}; Path=/`;

      expect(loginClient.getUserIdentity()).toMatchObject({ sub: 'user_fixture' });
    });

    it('returns an identity from a user cookie token of a different issuer, because the issuer check only runs on the localStorage path', () => {
      document.cookie = `user=${tokens.wrongIssuer.token}; Path=/`;

      expect(loginClient.getUserIdentity()).toMatchObject({ iss: expect.not.stringMatching(/^https:\/\/auth\.example\.com$/), userId: 'user_fixture' });
    });

    it('clears the stored data and returns no identity when a localStorage id token has a different issuer than the configured login domain', () => {
      userIdentityTokenStorageManager.set(tokens.wrongIssuer.token, fixtureTokenExpiry);

      expect(loginClient.getUserIdentity()).toBeNull();
      expect(localStorage.getItem('AuthenticationCredentialsStorage')).toBeNull();
    });
  });
});
