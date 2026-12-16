// The globals of the two OAuth2 script types, on top of the usual bindings: an access token
// modification script changes `accessToken`, an OIDC claims script's last expression is the claims.
// Evaluated as (this file)(data); data is what oauthscript.clj knows about the request.
(function (d) {
  var g = globalThis;
  var own = function (o, k) { return Object.prototype.hasOwnProperty.call(o, k); };
  var hidden = function (target, methods) {
    Object.keys(methods).forEach(function (k) { Object.defineProperty(target, k, { value: methods[k], writable: true, configurable: true }); });
    return target;
  };
  // a Java collection as scripts use one, and a JS array at the same time
  var list = function (a) {
    var l = (a === undefined || a === null ? [] : [].concat(a)).slice();
    return hidden(l, {
      contains: function (x) { return l.indexOf(x) >= 0; },
      size: function () { return l.length; },
      isEmpty: function () { return l.length === 0; },
      get: function (i) { return l[i]; },
      toArray: function () { return l.slice(); },
      iterator: function () {
        var i = 0;
        return { hasNext: function () { return i < l.length; }, next: function () { return l[i++]; } };
      }
    });
  };
  var map = function (o) {
    var m = Object.assign({}, o);
    return hidden(m, {
      get: function (k) { return own(m, k) ? m[k] : null; },
      put: function (k, v) { m[k] = v; },
      containsKey: function (k) { return own(m, k); },
      keySet: function () { return list(Object.keys(m)); },
      size: function () { return Object.keys(m).length; },
      isEmpty: function () { return Object.keys(m).length === 0; }
    });
  };

  var token = d.token, fields = {}, extra = {}, expiry = null;
  g.accessToken = {
    setField: function (k, v) { fields[k] = v; },
    setFields: function (m) { Object.keys(m).forEach(function (k) { fields[k] = m[k]; }); },
    addExtraData: function (k, v) { extra[k] = v; },
    setExpiryTime: function (ms) { expiry = Math.floor(ms / 1000); },
    getExpiryTime: function () { return token.exp * 1000; },
    getClientId: function () { return token.client_id; },
    getResourceOwnerId: function () { return token.sub; },
    getGrantType: function () { return token.grant_type; },
    getScope: function () { return list(token.scope); },
    getRealm: function () { return token.realm; },
    getTokenName: function () { return token.tokenName; },
    getTokenType: function () { return token.token_type; },
    getSessionId: function () { return d.sessionId; }
  };
  g.scopes = list(token.scope);
  g.identity = d.user === null ? null : {
    getName: function () { return d.username; },
    getUniversalId: function () { return "id=" + d.user._id + ",ou=user," + token.realm; },
    getAttribute: function (n) { return list(d.user[n]); },
    getAttributeValues: function (n) { return list(d.user[n]); }
  };
  g.session = d.session === null ? null : {
    getProperty: function (n) { return own(d.session, n) ? d.session[n] : null; }
  };
  g.clientProperties = map(d.client);
  g.requestProperties = map({ requestUri: d.request.requestUri, realm: token.realm, requestParams: map(d.request.requestParams) });
  g.claims = map(d.claims);
  g.claimObjects = list([]);
  g.requestedClaims = map({});
  g.requestedTypedClaims = list([]);

  g.__oauth = {
    token: function () { return { fields: fields, extra: extra, expiry: expiry }; },
    claims: function (completion) {
      if (!completion || typeof completion !== "object") return null;
      return completion.values === undefined ? completion : completion.values;
    }
  };
})
