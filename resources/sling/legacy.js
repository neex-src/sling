// Legacy (evaluatorVersion 1.0) Scripted Decision bindings, layered over the next-generation ones
// in bindings.js and writing to the same state. Modelled from the docs' legacy examples: `outcome`
// as a global, sharedState/transientState maps, nodeState answering JsonValue, Java callbacks
// built through JavaImporter, fr.Action.goTo(...).build(), Request/Response for httpClient.
// The Java classes are stand-ins. One that is not listed here may be imported, as on the platform,
// and fails the script by name when it is used.
(function (ng) {
  var globalObject = globalThis;
  var o = ng.internals, out = o.out, input = o.input, list = o.list;
  var has = function (m, k) { return Object.prototype.hasOwnProperty.call(m, k); };

  var plain = function (v) { return v && typeof v.toJSON === "function" ? v.toJSON() : v; };
  var javaMap = function (m, sink) {
    var self = {
      get: function (k) { return has(m, k) ? m[k] : null; },
      put: function (k, v) { m[k] = v; sink[k] = v; return null; },
      containsKey: function (k) { return has(m, k); },
      remove: function (k) { var v = m[k]; delete m[k]; sink[k] = null; return v; },
      keySet: function () { return list(Object.keys(m)); },
      isEmpty: function () { return Object.keys(m).length === 0; },
      size: function () { return Object.keys(m).length; },
      toString: function () { return JSON.stringify(m); },
      toJSON: function () { return m; },
      putAll: function (other) { var src = plain(other); Object.keys(src).forEach(function (k) { self.put(k, src[k]); }); },
      getOrDefault: function (k, d) { return has(m, k) ? m[k] : d; },
      values: function () { return list(Object.keys(m).map(function (k) { return m[k]; })); },
      entrySet: function () {
        return list(Object.keys(m).map(function (k) { return { getKey: function () { return k; }, getValue: function () { return m[k]; } }; }));
      },
      clear: function () { Object.keys(m).forEach(function (k) { self.remove(k); }); }
    };
    return self;
  };
  var sharedState = javaMap(input.shared, out.shared);
  var transientState = javaMap(input.transient, out.transient);

  var jsonValue = function (v) {
    v = plain(v);
    if (v === null || v === undefined) return null;
    var j = {
      getObject: function () { return v; },
      asString: function () { return v === null ? null : String(v); },
      asInteger: function () { return parseInt(v, 10); },
      asLong: function () { return parseInt(v, 10); },
      asDouble: function () { return Number(v); },
      asBoolean: function () { return v === true || v === "true"; },
      asList: function () { return list(Array.isArray(v) ? v.slice() : [v]); },
      asMap: function () { return javaMap(v, {}); },
      isNull: function () { return v === null; },
      isString: function () { return typeof v === "string"; },
      isMap: function () { return v !== null && typeof v === "object" && !Array.isArray(v); },
      isList: function () { return Array.isArray(v); },
      isDefined: function (k) { return v !== null && typeof v === "object" && has(v, k); },
      get: function (k) { return jsonValue(v !== null && typeof v === "object" ? v[k] : null); },
      toString: function () { return typeof v === "string" ? v : JSON.stringify(v); },
      toJSON: function () { return v; },
      put: function (k, x) { v[k] = x; return j; },
      add: function (x) { v.push(x); return j; },
      keys: function () { return list(Object.keys(v)); },
      size: function () { return Object.keys(v).length; }
    };
    return j;
  };
  var ngState = ng.bindings.nodeState;
  var nodeState = {
    get: function (k) { return jsonValue(ngState.get(k)); },
    getObject: function (k) { return jsonValue(ngState.get(k)); },
    isDefined: function (k) { return ngState.isDefined(k); },
    keys: function () { return ngState.keys(); },
    putShared: function (k, v) { ngState.putShared(k, v); return nodeState; },
    putTransient: function (k, v) { ngState.putTransient(k, v); return nodeState; },
    mergeShared: function (m) { Object.keys(m).forEach(function (k) { ngState.putShared(k, m[k]); }); return nodeState; },
    mergeTransient: function (m) { Object.keys(m).forEach(function (k) { ngState.putTransient(k, m[k]); }); return nodeState; }
  };

  // ---- Java classes ---------------------------------------------------------------------------
  var classes = {};
  var defclass = function (name, ctor, statics) {
    ctor.__javaName = name;
    Object.keys(statics || {}).forEach(function (k) { ctor[k] = statics[k]; });
    classes[name] = ctor;
  };
  // a callback constructor takes what the callbacksBuilder method takes, so it goes through it
  var build = function (method) {
    return function () {
      ng.bindings.callbacksBuilder[method].apply(null, arguments);
      return { __cb: out.callbacks.pop() };
    };
  };
  var CB = "javax.security.auth.callback.", AMCB = "com.sun.identity.authentication.callbacks.";
  var AM = "org.forgerock.openam.authentication.callbacks.", SPI = "com.sun.identity.authentication.spi.";
  defclass(CB + "NameCallback", build("nameCallback"));
  defclass(CB + "PasswordCallback", build("passwordCallback"));
  defclass(CB + "TextInputCallback", build("textInputCallback"));
  defclass(CB + "TextOutputCallback", build("textOutputCallback"), { INFORMATION: 0, WARNING: 1, ERROR: 2 });
  defclass(CB + "ChoiceCallback", build("choiceCallback"));
  defclass(CB + "ConfirmationCallback", build("confirmationCallback"),
           { INFORMATION: 0, WARNING: 1, ERROR: 2, YES_NO_OPTION: 0, OK_CANCEL_OPTION: 2, YES: 0, NO: 1, OK: 3, CANCEL: 2 });
  defclass(AMCB + "HiddenValueCallback", build("hiddenValueCallback"));
  defclass(AMCB + "ScriptTextOutputCallback", build("scriptTextOutputCallback"));
  defclass(SPI + "RedirectCallback", build("redirectCallback"));
  defclass(SPI + "MetadataCallback", build("metadataCallback"));
  ["StringAttributeInput", "NumberAttributeInput", "BooleanAttributeInput", "ValidatedUsername",
   "ValidatedPassword", "TermsAndConditions"].forEach(function (n) {
    defclass(AM + n + "Callback", build(n.charAt(0).toLowerCase() + n.slice(1) + "Callback"));
  });

  var built = function (a) { return { __built: a }; };
  defclass("org.forgerock.openam.auth.node.api.Action", function () { throw new Error("use Action.goTo or Action.send"); }, {
    goTo: function (outcome) {
      var b = o.builder(outcome);   // the next-generation builder records into out.action
      var a = out.action;
      out.action = null;
      b.build = function () { return built(a); };
      return b;
    },
    send: function () {
      var cbs = Array.prototype.slice.call(arguments.length === 1 && Array.isArray(arguments[0]) ? arguments[0] : arguments);
      return { build: function () { return built({ send: cbs.map(function (c) { return c.__cb; }) }); } };
    }
  });

  defclass("org.forgerock.http.protocol.Request", function () {
    var r = { uri: null, method: "GET", headers: {}, body: null };
    var req = {
      __req: r,
      setUri: function (u) { r.uri = String(u); return req; },
      setMethod: function (m) { r.method = String(m); return req; },
      getHeaders: function () {
        return { add: function (k, v) { r.headers[k] = String(v); }, put: function (k, v) { r.headers[k] = String(v); } };
      },
      getEntity: function () {
        return { setString: function (s) { r.body = String(s); }, setJson: function (j) { r.body = JSON.stringify(j); } };
      }
    };
    return req;
  });
  // ---- values ---------------------------------------------------------------------------------
  var utf8 = o.utf8, fromUtf8 = o.fromUtf8;
  // Rhino gives a JS string Java's String methods too
  var javaString = {
    equals: function (x) { return x !== null && x !== undefined && String(this) === String(x); },
    equalsIgnoreCase: function (x) { return x !== null && x !== undefined && this.toLowerCase() === String(x).toLowerCase(); },
    getBytes: function () { return utf8(String(this)); },
    contains: function (x) { return this.indexOf(x) !== -1; },
    isEmpty: function () { return this.length === 0; },
    toCharArray: function () { return String(this).split(""); }
  };
  Object.keys(javaString).forEach(function (k) { Object.defineProperty(String.prototype, k, { value: javaString[k] }); });

  // boxed, so that `new` hands back the value: it drops a primitive
  defclass("java.lang.String", function (x) {
    return Object(!Array.isArray(x) ? String(x) : typeof x[0] === "number" ? fromUtf8(x) : x.join(""));
  }, { valueOf: function (x) { return String(x); } });
  var int = function (x) { return parseInt(x, 10); };
  defclass("java.lang.Integer", function (x) { return Object(int(x)); }, { parseInt: int, valueOf: int });
  var bool = function (x) { return String(x).toLowerCase() === "true"; };
  defclass("java.lang.Boolean", function (x) { return Object(bool(x)); },
           { TRUE: true, FALSE: false, parseBoolean: bool, valueOf: bool });
  defclass("java.lang.Byte", function (x) { return Object(int(x)); }, { MIN_VALUE: -128, MAX_VALUE: 127, parseByte: int, valueOf: int });
  defclass("java.lang.RuntimeException", function (message) {
    var e = new Error(message);
    e.getMessage = function () { return message === undefined ? null : String(message); };
    return e;
  });
  defclass("java.lang.System", function () {}, { currentTimeMillis: function () { return Date.now(); } });
  defclass("java.util.UUID", function () {}, { randomUUID: o.uuid });
  defclass("com.sun.identity.idm.IdType", function () {}, { USER: "user", AGENT: "agent", GROUP: "group" });

  // ---- collections ----------------------------------------------------------------------------
  var arrayList = function (from) {
    var a = list(from && from.length !== undefined ? Array.prototype.slice.call(from) : []);
    a.add = function (x, y) { if (arguments.length === 2) a.splice(x, 0, y); else a.push(x); return true; };
    a.addAll = function (other) { Array.prototype.push.apply(a, other); return true; };
    a.set = function (i, x) { var old = a[i]; a[i] = x; return old; };
    a.remove = function (x) {
      var i = typeof x === "number" ? x : a.indexOf(x);
      if (i < 0 || i >= a.length) return false;
      var gone = a.splice(i, 1)[0];
      return typeof x === "number" ? gone : true;
    };
    a.clear = function () { a.length = 0; };
    return a;
  };
  var hashMap = function (from) {
    var m = javaMap({}, {});
    if (from && typeof from === "object") m.putAll(from);
    return m;
  };
  defclass("java.util.ArrayList", function (from) { return arrayList(from); });
  defclass("java.util.HashMap", function (from) { return hashMap(from); });
  defclass("java.util.LinkedHashMap", function (from) { return hashMap(from); });
  defclass("java.util.Collections", function () {}, {
    emptyList: function () { return arrayList(); }, emptyMap: function () { return hashMap(); },
    singletonList: function (x) { return arrayList([x]); },
    singletonMap: function (k, v) { var m = hashMap(); m.put(k, v); return m; },
    unmodifiableList: function (l) { return l; }, unmodifiableMap: function (m) { return m; },
    sort: function (l) { l.sort(); }, reverse: function (l) { l.reverse(); }
  });
  defclass("org.forgerock.json.JsonValue", function (v) { return jsonValue(v); }, {
    json: function (v) { return jsonValue(v); },
    object: function () { var m = {}; Array.prototype.forEach.call(arguments, function (f) { m[f.key] = f.value; }); return m; },
    array: function () { return Array.prototype.slice.call(arguments); },
    field: function (k, v) { return { key: k, value: v }; }
  });

  // ---- time -----------------------------------------------------------------------------------
  var instant = function (t) {
    var at = function (ms) { return instant(t + ms); };
    var iso = function () { return new Date(t).toISOString(); };
    return {
      getTime: function () { return t; }, toEpochMilli: function () { return t; },
      getEpochSecond: function () { return Math.floor(t / 1000); },
      plus: function (n, unit) { return at(n * unit.ms); }, minus: function (n, unit) { return at(-n * unit.ms); },
      plusSeconds: function (n) { return at(n * 1000); }, minusSeconds: function (n) { return at(-n * 1000); },
      plusMillis: function (n) { return at(n); },
      isBefore: function (other) { return t < other.getTime(); }, isAfter: function (other) { return t > other.getTime(); },
      toString: iso, toJSON: iso
    };
  };
  var unit = function (ms) { return { ms: ms, between: function (a, b) { return Math.trunc((b.getTime() - a.getTime()) / ms); } }; };
  defclass("java.time.temporal.ChronoUnit", function () {},
           { MILLIS: unit(1), SECONDS: unit(1000), MINUTES: unit(60000), HOURS: unit(3600000), DAYS: unit(86400000) });
  var clock = { instant: function () { return instant(Date.now()); }, millis: function () { return Date.now(); } };
  defclass("java.time.Clock", function () {}, { systemUTC: function () { return clock; }, systemDefaultZone: function () { return clock; } });

  // ---- digests, Base64, random ----------------------------------------------------------------
  defclass("java.security.MessageDigest", function () { throw new Error("use MessageDigest.getInstance"); }, {
    getInstance: function (alg) {
      var seen = [];
      var md = {
        update: function (b) { seen = seen.concat(Array.prototype.slice.call(b)); },
        digest: function (b) {
          if (b) md.update(b);
          var d = o.call("crypto.digest", { alg: String(alg), bytes: seen });
          seen = [];
          return d;
        }
      };
      return md;
    }
  });
  defclass("org.forgerock.util.encode.Base64", function () {}, {
    encode: function (b) { return o.call("base64.encode", { bytes: b }); },
    decode: function (s) { return o.call("base64.decode", { text: String(s) }); }
  });
  var random = {
    nextInt: function (n) { return n === undefined ? Math.random() * 4294967296 | 0 : Math.floor(Math.random() * n); },
    nextDouble: function () { return Math.random(); },
    nextBytes: function (b) { for (var i = 0; i < b.length; i++) b[i] = (Math.random() * 256 | 0) - 128; }
  };
  defclass("org.forgerock.openam.shared.security.ThreadLocalSecureRandom", function () {}, { current: function () { return random; } });
  defclass("java.security.SecureRandom", function () { return random; }, {
    getInstance: function () { return random; }, getInstanceStrong: function () { return random; }
  });
  defclass("org.forgerock.util.encode.Base64url", function () {}, {
    encode: function (b) {
      return o.call("base64.encode", { bytes: b }).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
    },
    decode: function (s) {
      var t = String(s).replace(/-/g, "+").replace(/_/g, "/");
      while (t.length % 4) t += "=";
      return o.call("base64.decode", { text: t });
    }
  });

  // ---- HTTP status, as forgerock-http has it ------------------------------------------------------
  // one object per code, so a script may compare with ===
  var statuses = {};
  var status = function (code, reason) {
    if (statuses[code]) return statuses[code];
    var family = Math.floor(code / 100);
    var is = function (n) { return function () { return family === n; }; };
    return {
      getCode: function () { return code; }, getReasonPhrase: function () { return reason || "Unknown"; },
      isInformational: is(1), isSuccessful: is(2), isRedirection: is(3), isClientError: is(4), isServerError: is(5),
      toString: function () { return "[Status: " + code + " " + (reason || "No reason given") + "]"; }
    };
  };
  var STATUS = "org.forgerock.http.protocol.Status";
  defclass(STATUS, function () { throw new Error("use Status.valueOf"); }, {
    valueOf: function (code, reason) { return status(code, reason); }
  });
  ("100 CONTINUE Continue|101 SWITCHING_PROTOCOLS Switching Protocols|200 OK OK|201 CREATED Created|202 ACCEPTED Accepted|" +
   "203 NON_AUTHORITATIVE_INFO Non-Authoritative Information|204 NO_CONTENT No Content|205 RESET_CONTENT Reset Content|" +
   "300 MULTIPLE_CHOICES Multiple Choices|301 MOVED_PERMANENTLY Moved Permanently|302 FOUND Found|303 SEE_OTHER See Other|" +
   "305 USE_PROXY Use Proxy|306 UNUSED Unused|307 TEMPORARY_REDIRECT Temporary Redirect|400 BAD_REQUEST Bad Request|" +
   "401 UNAUTHORIZED Unauthorized|402 PAYMENT_REQUIRED Payment Required|403 FORBIDDEN Forbidden|404 NOT_FOUND Not Found|" +
   "405 METHOD_NOT_ALLOWED Method Not Allowed|406 NOT_ACCEPTABLE Not Acceptable|408 REQUEST_TIMEOUT Request Timeout|" +
   "409 CONFLICT Conflict|410 GONE Gone|411 LENGTH_REQUIRED Length Required|413 PAYLOAD_TOO_LARGE Payload Too Large|" +
   "414 URI_TOO_LONG URI Too Long|415 UNSUPPORTED_MEDIA_TYPE Unsupported Media Type|417 EXPECTATION_FAILED Expectation Failed|" +
   "418 TEAPOT I'm a teapot|426 UPGRADE_REQUIRED Upgrade Required|429 TOO_MANY_REQUESTS Too Many Requests|" +
   "500 INTERNAL_SERVER_ERROR Internal Server Error|501 NOT_IMPLEMENTED Not Implemented|502 BAD_GATEWAY Bad Gateway|" +
   "503 SERVICE_UNAVAILABLE Service Unavailable|504 GATEWAY_TIMEOUT Gateway Timeout|" +
   "505 HTTP_VERSION_NOT_SUPPORTED HTTP Version Not Supported").split("|").forEach(function (row) {
    var m = /^(\d+) (\S+) (.*)$/.exec(row);
    statuses[m[1]] = classes[STATUS][m[2]] = status(Number(m[1]), m[3]);
  });

  // ---- Apache HttpClient 4, over the same outside calls as httpClient -----------------------------
  var HC = "org.apache.http.";
  var header = function (name, value) {
    return { getName: function () { return name; }, getValue: function () { return value; },
             toString: function () { return name + ": " + value; } };
  };
  var builder = function (names, result) {
    var b = { build: function () { return result(); } };
    names.forEach(function (n) { b[n] = function () { return b; }; });
    return b;
  };
  ["Get", "Post", "Put", "Patch", "Delete"].forEach(function (verb) {
    defclass(HC + "client.methods.Http" + verb, function (uri) {
      var r = { uri: uri === undefined ? null : String(uri), method: verb.toUpperCase(), headers: {}, entity: null };
      var named = function (name) {
        return Object.keys(r.headers).filter(function (k) { return k.toLowerCase() === String(name).toLowerCase(); })[0];
      };
      var req = {
        __http: r,
        setURI: function (u) { r.uri = String(u); },
        setHeader: function (k, v) { var old = named(k); if (old) delete r.headers[old]; r.headers[String(k)] = String(v); },
        addHeader: function (k, v) { var old = named(k); if (old) r.headers[old] += ", " + v; else r.headers[String(k)] = String(v); },
        containsHeader: function (k) { return !!named(k); },
        setConfig: function () {}
      };
      // only these three carry a body, as in Java
      if (/Post|Put|Patch/.test(verb)) req.setEntity = function (e) { r.entity = e; };
      return req;
    });
  });
  defclass(HC + "entity.StringEntity", function (text, charset) {
    var type = "text/plain; charset=" + (charset === undefined ? "ISO-8859-1" : String(charset));
    return {
      __text: String(text),
      setContentType: function (t) { type = String(t); },
      getContentType: function () { return header("Content-Type", type); },
      setContentEncoding: function () {}
    };
  });
  var answer = function (res) {
    var headers = Object.keys(res.headers || {}).map(function (k) { return header(k, res.headers[k]); });
    var named = function (name) {
      return headers.filter(function (h) { return h.getName().toLowerCase() === String(name).toLowerCase(); });
    };
    var line = { getStatusCode: function () { return res.status; },
                 getReasonPhrase: function () { return status(res.status).getReasonPhrase(); },
                 toString: function () { return "HTTP/1.1 " + res.status + " " + status(res.status).getReasonPhrase(); } };
    var entity = res.status === 204 || res.body === null ? null : { __text: String(res.body) };
    return {
      getStatusLine: function () { return line; }, getEntity: function () { return entity; },
      getFirstHeader: function (n) { return named(n)[0] || null; }, getHeaders: function (n) { return list(named(n)); },
      getAllHeaders: function () { return list(headers); }, containsHeader: function (n) { return named(n).length > 0; },
      close: function () {}
    };
  };
  var client = function () {
    return {
      execute: function (request) {
        var r = request.__http, headers = {};
        Object.keys(r.headers).forEach(function (k) { headers[k] = r.headers[k]; });
        // the entity's type goes out unless the request names one itself
        if (r.entity && !request.containsHeader("Content-Type")) headers["Content-Type"] = r.entity.getContentType().getValue();
        return answer(o.call("http.send", { uri: r.uri, options: {
          method: r.method, headers: headers, body: r.entity ? r.entity.__text : null } }));
      },
      close: function () {}
    };
  };
  defclass(HC + "impl.client.HttpClients", function () {}, {
    createDefault: client, createSystem: client,
    custom: function () { return builder(["setDefaultRequestConfig", "disableRedirectHandling"], client); }
  });
  defclass(HC + "client.config.RequestConfig", function () {}, {
    custom: function () {
      return builder(["setConnectTimeout", "setSocketTimeout", "setConnectionRequestTimeout", "setRedirectsEnabled"],
                     function () { return {}; });
    }
  });
  defclass(HC + "client.protocol.HttpClientContext", function () {}, {
    create: function () {
      var kept = {};
      return { setAttribute: function (k, v) { kept[k] = v; }, getAttribute: function (k) { return has(kept, k) ? kept[k] : null; } };
    }
  });
  defclass(HC + "util.EntityUtils", function () {}, {
    toString: function (e) {
      if (!e) throw new Error("HTTP entity may not be null");
      return e.__text;
    },
    consume: function () {}
  });

  // ---- signed JWTs ----------------------------------------------------------------------------
  // A key is {secret: bytes} or {jwk: {..}}; signing and checking happen on the host.
  var JOSE = "org.forgerock.json.jose.", SEC = "org.forgerock.secrets.";
  var seconds = function (d) { return typeof d === "number" ? d : Math.floor(d.getTime() / 1000); };
  var claimsSet = function (from) {
    var c = {};
    var set = function (k, v) { c[k] = v; return self; };
    var get = function (k) { return has(c, k) ? c[k] : null; };
    var date = function (k) {
      if (!has(c, k)) return null;
      var d = new Date(c[k] * 1000);
      d.before = function (x) { return d.getTime() < x.getTime(); };
      d.after = function (x) { return d.getTime() > x.getTime(); };
      return d;
    };
    var self = {
      setClaim: set, getClaim: get,
      get: function (k) { return jsonValue(get(k)); }, keys: function () { return list(Object.keys(c)); },
      setClaims: function (m) { var src = plain(m); Object.keys(src).forEach(function (k) { c[k] = src[k]; }); return self; },
      setIssuer: function (v) { return set("iss", v); }, getIssuer: function () { return get("iss"); },
      setSubject: function (v) { return set("sub", v); }, getSubject: function () { return get("sub"); },
      setJwtId: function (v) { return set("jti", v); }, getJwtId: function () { return get("jti"); },
      addAudience: function (v) { return set("aud", has(c, "aud") ? [].concat(c.aud, v) : v); },
      getAudience: function () { return list([].concat(has(c, "aud") ? c.aud : [])); },
      setIssuedAtTime: function (d) { return set("iat", seconds(d)); }, getIssuedAtTime: function () { return date("iat"); },
      setNotBeforeTime: function (d) { return set("nbf", seconds(d)); }, getNotBeforeTime: function () { return date("nbf"); },
      setExpirationTime: function (d) { return set("exp", seconds(d)); }, getExpirationTime: function () { return date("exp"); },
      build: function () { return JSON.stringify(c); }, toString: function () { return JSON.stringify(c); },
      toJSON: function () { return c; }
    };
    if (from) self.setClaims(from);
    return self;
  };
  defclass(JOSE + "jwt.JwtClaimsSet", function (from) { return claimsSet(from); });
  defclass(JOSE + "jws.JwsAlgorithm", function () {},
           { HS256: "HS256", HS384: "HS384", HS512: "HS512", RS256: "RS256", RS384: "RS384", RS512: "RS512", PS256: "PS256" });
  var holds = function (x) {
    if (!x || !x.__key) throw new Error("sling: no key to sign with");
    return { __key: x.__key };
  };
  defclass(JOSE + "jwk.RsaJWK", function () { throw new Error("use RsaJWK.parse"); }, {
    parse: function (x) {
      var k = JSON.parse(typeof x === "string" || x instanceof String ? String(x) : JSON.stringify(x));
      var key = function () { return { __key: { jwk: k } }; };
      return { getKeyId: function () { return k.kid || null; }, toRSAPublicKey: key, toRSAPrivateKey: key };
    }
  });
  defclass(SEC + "SecretBuilder", function () {
    var take = function (k) { b.__key = k.__key; return b; };
    var same = function () { return b; };
    var b = { __key: null, secretKey: take, publicKey: take, stableId: same, expiresIn: same, expiresAt: same, clock: same };
    return b;
  });
  defclass("javax.crypto.spec.SecretKeySpec", function (bytes, alg) {
    return { getEncoded: function () { return bytes; }, getAlgorithm: function () { return String(alg); }, __key: { secret: bytes } };
  });
  defclass(SEC + "keys.SigningKey", function (b) { return holds(b); });
  defclass(SEC + "keys.VerificationKey", function (b) { return holds(b); });
  defclass(JOSE + "jws.handlers.SecretHmacSigningHandler", function (k) { return holds(k); });
  defclass(JOSE + "jws.handlers.SecretRSASigningHandler", function (k) { return holds(k); });
  defclass(JOSE + "jws.SignedJwt", function () { throw new Error("use JwtBuilderFactory"); });
  var parts = function (token) { return String(token).split(".").length; };
  // what reconstruct gives: a signed token, an encrypted one, or one inside the other
  var received = function (token) {
    var text = String(token), claims = null, inner = null;
    var read = function (t) {
      var jwt = o.call("jwt.read", { token: t });
      if (jwt === null) throw new Error("sling: not a JWT");
      claims = claimsSet(jwt.claims);
    };
    var signedOutside = parts(text) === 3;
    if (signedOutside) {
      var body = fromUtf8(o.call("base64.decode", { text: text.split(".")[1].replace(/-/g, "+").replace(/_/g, "/") }));
      if (parts(body) === 5) inner = body; else read(text);
    } else inner = text;
    return {
      decrypt: function (key) {
        var opened = o.call("jwt.open", { token: inner, key: key.__key });
        if (opened === null) throw new Error("sling: this key does not open the JWT");
        if (parts(opened.plain) === 3) { inner = opened.plain; read(opened.plain); }
        else claims = claimsSet(JSON.parse(opened.plain));
      },
      verify: function (handler) { return o.call("jwt.verify", { token: signedOutside ? text : inner, key: handler.__key }); },
      getClaimsSet: function () {
        if (claims === null) throw new Error("sling: decrypt the JWT before reading its claims");
        return claims;
      },
      build: function () { return text; }
    };
  };
  defclass(JOSE + "jws.EncryptedThenSignedJwt", function () { throw new Error("use JwtBuilderFactory"); });
  defclass(JOSE + "jwe.EncryptedJwt", function () { throw new Error("use JwtBuilderFactory"); });
  defclass(JOSE + "jwe.SignedThenEncryptedJwt", function () { throw new Error("use JwtBuilderFactory"); });
  defclass(JOSE + "jwe.JweAlgorithm", function () {}, { RSA_OAEP: "RSA-OAEP", RSA_OAEP_256: "RSA-OAEP-256", DIRECT: "dir" });
  defclass(JOSE + "jwe.EncryptionMethod", function () {},
           { A128GCM: "A128GCM", A192GCM: "A192GCM", A256GCM: "A256GCM", A128CBC_HS256: "A128CBC-HS256",
             A192CBC_HS384: "A192CBC-HS384", A256CBC_HS512: "A256CBC-HS512" });

  // a header builder that hands back `owner` when done
  var headers = function (header, owner) {
    var set = function (k) { return function (v) { header[k] = String(v); return h; }; };
    var h = { alg: set("alg"), enc: set("enc"), kid: set("kid"), typ: set("typ"), cty: set("cty"),
              header: function (k, v) { header[k] = v; return h; }, done: function () { return owner; } };
    return h;
  };
  defclass(JOSE + "builders.JwtBuilderFactory", function () {
    return {
      jws: function (handler) {
        var header = {}, claims = claimsSet(), b = {};
        b.headers = function () { return headers(header, b); };
        b.claims = function (c) { claims = c; return b; };
        b.build = function () { return o.call("jwt.sign", { header: header, claims: plain(claims), key: handler.__key }); };
        // signed, then encrypted: the token signed so far becomes what gets encrypted
        b.encrypt = function (key) {
          var outer = {}, e = {};
          e.headers = function () { return headers(outer, e); };
          e.claims = function (c) { claims = c; return e; };
          e.build = function () {
            outer.cty = "JWT";
            return o.call("jwt.encrypt", { header: outer, plain: b.build(), key: key.__key });
          };
          return e;
        };
        return b;
      },
      jwe: function (key) {
        var header = {}, claims = claimsSet(), signing = null, b = {};
        b.headers = function () { return headers(header, b); };
        b.claims = function (c) { claims = c; return b; };
        b.signedWith = b.sign = function (handler, alg) { signing = { handler: handler, alg: String(alg) }; return b; };
        // signedWith signs the outside: encrypted, then signed
        b.build = function () {
          var sealed = o.call("jwt.encrypt", { header: header, plain: JSON.stringify(plain(claims)), key: key.__key });
          if (!signing) return sealed;
          return o.call("jwt.sign", { header: { alg: signing.alg, cty: "JWT" }, claims: sealed, key: signing.handler.__key });
        };
        return b;
      },
      reconstruct: function (token) { return received(token); }
    };
  });

  // ---- OAuth2 claim scripts and SAML ----------------------------------------------------------
  defclass("org.forgerock.oauth2.core.UserInfoClaims", function (values, scopes) {
    return { values: plain(values), compositeScopes: plain(scopes),
             getValues: function () { return values; }, getCompositeScopes: function () { return scopes; } };
  });
  defclass("org.forgerock.openidconnect.Claim", function (name, value, locale) {
    return { getName: function () { return name; }, getValues: function () { return list([].concat(value === undefined ? [] : value)); },
             getValue: function () { return value; }, getLocale: function () { return locale || null; } };
  });
  var failure = function (name, code) {
    defclass(name, function (message) {
      var e = new Error(code + ": " + (message === undefined ? name : message));
      e.getMessage = function () { return message === undefined ? null : String(message); };
      return e;
    });
  };
  var OE = "org.forgerock.oauth2.core.exceptions.";
  failure(OE + "InvalidRequestException", "invalid_request");
  failure(OE + "InvalidScopeException", "invalid_scope");
  failure(OE + "ServerException", "server_error");
  failure("com.sun.identity.saml2.common.SAML2Exception", "saml_error");
  defclass("org.forgerock.http.protocol.Response", function () { throw new Error("responses come from httpClient.send"); });

  var ns = function (path) {
    if (has(classes, path)) return classes[path];
    var missing = function () { throw new Error("sling: Java class " + path + " is not modelled"); };
    return new Proxy(missing, {
      get: function (t, k) { return k === "__javaName" ? path : typeof k === "string" ? ns(path + "." + k) : undefined; },
      construct: missing, apply: missing
    });
  };
  var JavaImporter = function () {
    var imp = {};
    Array.prototype.slice.call(arguments).forEach(function (c) {
      var name = c.__javaName;
      imp[name.substring(name.lastIndexOf(".") + 1)] = c;
    });
    return imp;
  };

  // ---- what the client sent back, as Java callbacks ----------------------------------------
  var given = input.callbacks.map(function (c) {
    var v = c.value;
    return {
      // an attribute callback's name is the attribute, not what was typed
      getName: function () { return c.name === undefined ? v : c.name; },
      getText: function () { return v; }, getValue: function () { return v; },
      isAccepted: function () { return v === true; }, getAccept: function () { return v === true; },
      getPassword: function () { return String(v === null ? "" : v).split(""); },
      getSelectedIndexes: function () { return [parseInt(v, 10)]; }, getSelectedIndex: function () { return parseInt(v, 10); },
      getId: function () { return c.id; }
    };
  });
  var callbacks = list(given);

  var legacyHttp = {
    send: function (req) {
      var r = req.__req;
      var res = o.call("http.send", { uri: r.uri, options: { method: r.method, headers: r.headers, body: r.body } });
      var resp = {
        getStatus: function () { return status(res.status); },
        getEntity: function () {
          return { getString: function () { return res.body; }, getJson: function () { return JSON.parse(res.body); } };
        }
      };
      return { get: function () { return resp; } };
    }
  };

  var cookies = input.request.cookies;
  return {
    bindings: {
      sharedState: sharedState, transientState: transientState, nodeState: nodeState, callbacks: callbacks,
      httpClient: { send: function (a, b) { return a && a.__req ? legacyHttp.send(a) : ng.bindings.httpClient.send(a, b); } },
      requestCookies: { get: function (k) { return has(cookies, k) ? cookies[k] : null; }, containsKey: function (k) { return has(cookies, k); } },
      JavaImporter: JavaImporter, Packages: new Proxy({}, { get: function (t, k) { return ns(String(k)); } }),
      org: ns("org"), javax: ns("javax"), com: ns("com"), java: ns("java"),
      __javaClasses: Object.keys(classes),
      outcome: undefined
    },
    // Turn what the script left in `outcome` / `action` into the next-generation result shape.
    result: function () {
      var a = globalObject.action;
      if (a && a.__built) {
        if (a.__built.send) a.__built.send.forEach(function (c) { out.callbacks.push(c); });
        else out.action = a.__built;
      } else if (globalObject.outcome !== undefined && globalObject.outcome !== null) {
        out.action = out.action || { outcome: String(globalObject.outcome), sessionProps: {}, removeProps: [] };
      }
      return JSON.stringify(out);
    }
  };
})
