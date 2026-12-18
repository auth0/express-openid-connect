const { strict: assert, AssertionError } = require('assert');
const {
  compactDecrypt,
  errors: { JOSEError },
} = require('jose');
const onHeaders = require('on-headers');
const safePromisify = require('./utils/promisifyCompat');
const cookie = require('cookie');
const COOKIES = require('./cookies');
const {
  getKeyStore,
  verifyCookie,
  signCookieSync,
  encryptSync,
} = require('./crypto');
const debug = require('./debug')('appSession');

const { epoch } = require('./utils/epoch');
const { isSessionExpiryReached } = require('./utils/sessionExpiry');
const MAX_COOKIE_SIZE = 4096;

const REASSIGN = Symbol('reassign');
const REGENERATED_SESSION_ID = Symbol('regenerated_session_id');

function attachSessionObject(req, sessionName, value) {
  Object.defineProperty(req, sessionName, {
    enumerable: true,
    get() {
      return value;
    },
    set(arg) {
      if (arg === null || arg === undefined || arg[REASSIGN]) {
        value = arg;
      } else {
        throw new TypeError('session object cannot be reassigned');
      }
      return undefined;
    },
  });
}

async function regenerateSessionStoreId(req, config) {
  if (config.session.store) {
    req[REGENERATED_SESSION_ID] = await config.session.genid(req);
  }
}

function replaceSession(req, session, config) {
  session[REASSIGN] = true;
  req[config.session.name] = session;
}

module.exports = (config) => {
  const alg = 'dir';
  const enc = 'A256GCM';
  const sessionName = config.session.name;
  const cookieConfig = config.session.cookie;
  const {
    genid: generateId,
    absoluteDuration,
    rolling: rollingEnabled,
    rollingDuration,
    signSessionStoreCookie,
    requireSignedSessionStoreCookie,
  } = config.session;

  const { transient: emptyTransient, ...emptyCookieOptions } = cookieConfig;
  emptyCookieOptions.expires = emptyTransient ? 0 : new Date();
  emptyCookieOptions.path = emptyCookieOptions.path || '/';

  const emptyCookie = cookie.serialize(
    `${sessionName}.0`,
    '',
    emptyCookieOptions,
  );
  const cookieChunkSize = MAX_COOKIE_SIZE - emptyCookie.length;

  let [current, keystore] = getKeyStore(config.secret, true);
  // keystore is now an array of keys or a single key buffer

  async function decrypt(jwe) {
    let lastError;

    for (const key of keystore) {
      try {
        const { plaintext, protectedHeader } = await compactDecrypt(jwe, key, {
          contentEncryptionAlgorithms: [enc],
          keyManagementAlgorithms: [alg],
        });
        return {
          protected: protectedHeader,
          cleartext: new TextDecoder().decode(plaintext),
        };
      } catch (err) {
        lastError = err;
        // Try next key
      }
    }
    throw lastError;
  }

  // Calculates the session expiry Unix timestamp (seconds).
  // iat: session issued-at time (Unix seconds)
  // uat: session last-updated-at time (Unix seconds)
  // sessionExpiresAt: optional IdP-asserted ceiling (Unix seconds) from IPSIE session_expiry claim;
  //                   when present, caps the result so the cookie never outlives the IdP session.
  function calculateExp(iat, uat, sessionExpiresAt) {
    let exp;
    if (!rollingEnabled) {
      exp = iat + absoluteDuration;
    } else if (!absoluteDuration) {
      exp = uat + rollingDuration;
    } else {
      exp = Math.min(uat + rollingDuration, iat + absoluteDuration);
    }

    if (sessionExpiresAt) {
      exp = Math.min(exp, sessionExpiresAt);
    }

    return exp;
  }

  function setCookie(
    req,
    res,
    {
      uat = epoch(),
      iat = uat,
      exp = calculateExp(iat, uat, req[sessionName]?.sessionExpiresAt),
    },
  ) {
    const cookies = req[COOKIES];
    const { transient: cookieTransient, ...cookieOptions } = cookieConfig;
    cookieOptions.expires = cookieTransient ? 0 : new Date(exp * 1000);

    // session was deleted or is empty, this matches all session cookies (chunked or unchunked)
    // and clears them, essentially cleaning up what we've set in the past that is now trash
    if (!req[sessionName] || !Object.keys(req[sessionName]).length) {
      debug(
        'session was deleted or is empty, clearing all matching session cookies',
      );
      for (const cookieName of Object.keys(cookies)) {
        if (cookieName.match(`^${sessionName}(?:\\.\\d)?$`)) {
          clearCookie(cookieName, res);
        }
      }
    } else {
      debug(
        'found session, creating signed session cookie(s) with name %o(.i)',
        sessionName,
      );

      const value = encryptSync(JSON.stringify(req[sessionName]), current, {
        iat,
        uat,
        exp,
      });

      const chunkCount = Math.ceil(value.length / cookieChunkSize);

      if (chunkCount > 1) {
        debug('cookie size greater than %d, chunking', cookieChunkSize);
        for (let i = 0; i < chunkCount; i++) {
          const chunkValue = value.slice(
            i * cookieChunkSize,
            (i + 1) * cookieChunkSize,
          );

          const chunkCookieName = `${sessionName}.${i}`;
          res.cookie(chunkCookieName, chunkValue, cookieOptions);
        }
        if (sessionName in cookies) {
          debug('replacing non chunked cookie with chunked cookies');
          clearCookie(sessionName, res);
        }
        for (const cookieName of Object.keys(cookies)) {
          const match = cookieName.match(`^${sessionName}\\.(\\d+)$`);
          if (match && parseInt(match[1], 10) >= chunkCount) {
            debug('clearing stale session cookie chunk %o', cookieName);
            clearCookie(cookieName, res);
          }
        }
      } else {
        res.cookie(sessionName, value, cookieOptions);
        for (const cookieName of Object.keys(cookies)) {
          debug('replacing chunked cookies with non chunked cookies');
          if (cookieName.match(`^${sessionName}\\.\\d$`)) {
            clearCookie(cookieName, res);
          }
        }
      }
    }
  }

  function clearCookie(name, res) {
    const { domain, path, sameSite, secure } = cookieConfig;
    res.clearCookie(name, {
      domain,
      path,
      sameSite,
      secure,
    });
  }

  class CookieStore {
    async get(idOrVal) {
      const { protected: header, cleartext } = await decrypt(idOrVal);
      return {
        header,
        data: JSON.parse(cleartext),
      };
    }

    getCookie(req) {
      return req[COOKIES][sessionName];
    }

    setCookie(req, res, iat) {
      setCookie(req, res, iat);
    }
  }

  class CustomStore {
    constructor(store) {
      this._get = safePromisify(store.get, store);
      this._set = safePromisify(store.set, store);
      this._destroy = safePromisify(store.destroy, store);

      let [current, keystore] = getKeyStore(config.secret);
      // keystore is now an array of keys or a single key buffer
      this._keyStore = keystore;
      this._current = current;
    }

    async get(id) {
      return this._get(id);
    }

    async set(
      id,
      req,
      res,
      {
        uat = epoch(),
        iat = uat,
        exp = calculateExp(iat, uat, req[sessionName]?.sessionExpiresAt),
      },
    ) {
      const hasPrevSession = !!req[COOKIES][sessionName];
      const replacingPrevSession = !!req[REGENERATED_SESSION_ID];
      const hasCurrentSession =
        req[sessionName] && Object.keys(req[sessionName]).length;
      if (hasPrevSession && (replacingPrevSession || !hasCurrentSession)) {
        await this._destroy(id);
      }
      if (hasCurrentSession) {
        await this._set(req[REGENERATED_SESSION_ID] || id, {
          header: { iat, uat, exp },
          data: req[sessionName],
          cookie: {
            expires: exp * 1000,
            maxAge: exp * 1000 - Date.now(),
          },
        });
      }
    }

    async getCookie(req) {
      if (signSessionStoreCookie) {
        const verified = await verifyCookie(
          sessionName,
          req[COOKIES][sessionName],
          this._keyStore,
        );
        if (requireSignedSessionStoreCookie) {
          return verified;
        }
        return verified || req[COOKIES][sessionName];
      }
      return req[COOKIES][sessionName];
    }

    setCookie(
      id,
      req,
      res,
      {
        uat = epoch(),
        iat = uat,
        exp = calculateExp(iat, uat, req[sessionName]?.sessionExpiresAt),
      },
    ) {
      if (!req[sessionName] || !Object.keys(req[sessionName]).length) {
        if (req[COOKIES][sessionName]) {
          clearCookie(sessionName, res);
        }
      } else {
        const cookieOptions = {
          ...cookieConfig,
          expires: cookieConfig.transient ? 0 : new Date(exp * 1000),
        };
        delete cookieOptions.transient;
        let value = id;
        if (signSessionStoreCookie) {
          value = signCookieSync(sessionName, id, this._current);
        }
        res.cookie(sessionName, value, cookieOptions);
      }
    }
  }

  const isCustomStore = !!config.session.store;
  const store = isCustomStore
    ? new CustomStore(config.session.store)
    : new CookieStore();

  return async (req, res, next) => {
    if (req.hasOwnProperty(sessionName)) {
      debug(
        'request object (req) already has %o property, this is indicative of a middleware setup problem',
        sessionName,
      );
      return next(
        new Error(
          `req[${sessionName}] is already set, did you run this middleware twice?`,
        ),
      );
    }

    req[COOKIES] = cookie.parse(req.get('cookie') || '');

    let iat;
    let uat;
    let exp;
    let existingSessionValue;

    try {
      if (Object.prototype.hasOwnProperty.call(req[COOKIES], sessionName)) {
        // get JWE from unchunked session cookie
        debug('reading session from %s cookie', sessionName);
        existingSessionValue = await store.getCookie(req);
      } else if (
        Object.prototype.hasOwnProperty.call(req[COOKIES], `${sessionName}.0`)
      ) {
        // get JWE from chunked session cookie
        // iterate all cookie names
        // match and filter for the ones that match sessionName.<number>
        // sort by chunk index
        // concat
        existingSessionValue = Object.entries(req[COOKIES])
          .map(([cookie, value]) => {
            const match = cookie.match(`^${sessionName}\\.(\\d+)$`);
            if (match) {
              return [match[1], value];
            }
          })
          .filter(Boolean)
          .sort(([a], [b]) => {
            return parseInt(a, 10) - parseInt(b, 10);
          })
          .map(([i, chunk]) => {
            debug('reading session chunk from %s.%d cookie', sessionName, i);
            return chunk;
          })
          .join('');
      }
      if (existingSessionValue) {
        const sessionData = await store.get(existingSessionValue);

        // Handle case where store.get() returns undefined/null due to Redis replication lag
        // or race conditions in multi-instance deployments
        if (!sessionData || typeof sessionData !== 'object') {
          debug(
            'session data not found or invalid, treating as expired session',
          );
          // Skip to creating new session - this will be handled by the code after the try block
        } else {
          const { header, data } = sessionData;

          // Ensure header exists and has required properties
          if (!header || typeof header !== 'object') {
            debug(
              'session header missing or invalid, treating as expired session',
            );
          } else {
            ({ iat, uat, exp } = header);

            // check that the existing session isn't expired based on options when it was established
            assert(
              exp > epoch(),
              'it is expired based on options when it was established',
            );

            // check that the existing session isn't expired based on current rollingDuration rules
            if (rollingDuration) {
              assert(
                uat + rollingDuration > epoch(),
                'it is expired based on current rollingDuration rules',
              );
            }

            // check that the existing session isn't expired based on current absoluteDuration rules
            if (absoluteDuration) {
              assert(
                iat + absoluteDuration > epoch(),
                'it is expired based on current absoluteDuration rules',
              );
            }

            // check that the existing session hasn't passed the IdP-asserted session ceiling
            // (IPSIE SL1 session_expiry claim). Only enforced when the claim was present at login.
            // A 30s leeway guards against clock skew between the SDK and the authorization server.
            if (data.sessionExpiresAt) {
              assert(
                !isSessionExpiryReached(data.sessionExpiresAt),
                'it is expired based on the session_expiry claim from the upstream IdP',
              );
            }

            attachSessionObject(req, sessionName, data);
          }
        }
      }
    } catch (err) {
      if (err instanceof AssertionError) {
        debug('existing session was rejected because', err.message);
      } else if (err instanceof JOSEError) {
        debug(
          'existing session was rejected because it could not be decrypted',
          err,
        );
      } else {
        debug('unexpected error handling session', err);
      }
    }

    if (!req.hasOwnProperty(sessionName) || !req[sessionName]) {
      attachSessionObject(req, sessionName, {});
    }

    if (isCustomStore) {
      const id = existingSessionValue || (await generateId(req));

      onHeaders(res, () =>
        store.setCookie(req[REGENERATED_SESSION_ID] || id, req, res, { iat }),
      );

      const { end: origEnd } = res;
      res.end = async function resEnd(...args) {
        try {
          await store.set(id, req, res, {
            iat,
          });
          origEnd.call(res, ...args);
        } catch (e) {
          // need to restore the original `end` so that it gets
          // called after `next(e)` calls the express error handling mw
          res.end = origEnd;
          process.nextTick(() => next(e));
        }
      };
    } else {
      onHeaders(res, () => store.setCookie(req, res, { iat }));
    }

    return next();
  };
};

module.exports.regenerateSessionStoreId = regenerateSessionStoreId;
module.exports.replaceSession = replaceSession;
