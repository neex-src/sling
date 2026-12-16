// Next-generation Scripted Decision node bindings, modelled from the public docs.
// Evaluated once per script run. `host(op, jsonArgs)` is the only door out of the sandbox:
// it returns a JSON string. `input` carries the node's view of the journey.
(function (host, inputJson) {
  var input = JSON.parse(inputJson);
  var call = function (op, args) {
    var r = host(op, JSON.stringify(args === undefined ? null : args));
    return r === null || r === undefined ? null : javaish(JSON.parse(r));
  };
  var has = function (o, k) { return Object.prototype.hasOwnProperty.call(o, k); };
  // From Java a script gets maps and lists that also read like objects and arrays. Plain values get
  // the Java methods through their prototype: keys and JSON do not show them, and a data key of the
  // same name wins.
  var hidden = function (base, methods) {
    var p = Object.create(base);
    Object.keys(methods).forEach(function (k) { Object.defineProperty(p, k, { value: methods[k], writable: true, configurable: true }); });
    return p;
  };
  var listProto = hidden(Array.prototype, {
    get: function (i) { return this[i]; },
    size: function () { return this.length; },
    isEmpty: function () { return this.length === 0; },
    contains: function (x) { return this.indexOf(x) !== -1; },
    toArray: function () { return this.slice(); },
    iterator: function () { var a = this, i = 0; return { hasNext: function () { return i < a.length; }, next: function () { return a[i++]; } }; },
    add: function (x, y) { if (arguments.length === 2) this.splice(x, 0, y); else this.push(x); return true; },
    addAll: function (other) { Array.prototype.push.apply(this, other); return true; },
    set: function (i, x) { var old = this[i]; this[i] = x; return old; },
    remove: function (x) {
      var i = typeof x === "number" ? x : this.indexOf(x);
      if (i < 0 || i >= this.length) return false;
      var gone = this.splice(i, 1)[0];
      return typeof x === "number" ? gone : true;
    },
    clear: function () { this.length = 0; }
  });
  var list = function (a) {
    if (a === null || a === undefined) return null;
    Object.setPrototypeOf(a, listProto);
    return a;
  };
  var mapProto = hidden(Object.prototype, {
    get: function (k) { return has(this, k) ? this[k] : null; },
    put: function (k, v) { var old = has(this, k) ? this[k] : null; this[k] = v; return old; },
    remove: function (k) { var old = has(this, k) ? this[k] : null; delete this[k]; return old; },
    containsKey: function (k) { return has(this, k); },
    getOrDefault: function (k, d) { return has(this, k) ? this[k] : d; },
    putAll: function (other) { var m = this; Object.keys(other).forEach(function (k) { m[k] = other[k]; }); },
    keySet: function () { return list(Object.keys(this)); },
    values: function () { var m = this; return list(Object.keys(m).map(function (k) { return m[k]; })); },
    entrySet: function () {
      var m = this;
      return list(Object.keys(m).map(function (k) { return { getKey: function () { return k; }, getValue: function () { return m[k]; } }; }));
    },
    size: function () { return Object.keys(this).length; },
    isEmpty: function () { return Object.keys(this).length === 0; },
    clear: function () { var m = this; Object.keys(m).forEach(function (k) { delete m[k]; }); }
  });
  var javaish = function (v) {
    if (v === null || typeof v !== "object") return v;
    var proto = Object.getPrototypeOf(v);
    if (Array.isArray(v)) { list(v).forEach(javaish); }
    else if (proto === Object.prototype || proto === mapProto) {
      Object.setPrototypeOf(v, mapProto);
      Object.keys(v).forEach(function (k) { javaish(v[k]); });
    }
    return v;
  };
  // a removed key comes back from the journey as null: it is gone
  var present = function (m) { Object.keys(m).forEach(function (k) { if (m[k] === null) delete m[k]; }); return m; };
  var shared = present(input.shared), transient = present(input.transient);
  var out = { callbacks: [], action: null, shared: {}, transient: {}, logs: [] };

  var isMap = function (v) { return v !== null && typeof v === "object" && !Array.isArray(v); };
  // as documented: a merged key is replaced whichever state held it; objectAttributes merges key by key
  var merging = function (state, other, put, putOther) {
    return function (m) {
      Object.keys(m).forEach(function (k) {
        var nested = k === "objectAttributes" && isMap(m[k]);
        if (nested && isMap(other[k])) {
          var rest = Object.assign({}, other[k]);
          Object.keys(m[k]).forEach(function (a) { delete rest[a]; });
          putOther(k, rest);
        } else if (!nested && has(other, k)) putOther(k, null);
        put(k, nested ? Object.assign({}, state[k], m[k]) : m[k]);
      });
      return nodeState;
    };
  };
  var nodeState = {
    // a removed transient value stays behind as null and must not hide the shared one
    get: function (k) { return javaish(has(transient, k) && transient[k] !== null ? transient[k] : has(shared, k) ? shared[k] : null); },
    // unlike get, a map is put together from both states
    getObject: function (k) {
      return isMap(shared[k]) && isMap(transient[k]) ? javaish(Object.assign({}, shared[k], transient[k])) : nodeState.get(k);
    },
    isDefined: function (k) { return has(transient, k) || has(shared, k); },
    keys: function () { return list(Object.keys(shared).concat(Object.keys(transient))); },
    // from all states, as NodeState.remove does
    remove: function (k) { delete shared[k]; delete transient[k]; out.shared[k] = null; out.transient[k] = null; },
    putShared: function (k, v) { shared[k] = v; out.shared[k] = v; return nodeState; },
    putTransient: function (k, v) { transient[k] = v; out.transient[k] = v; return nodeState; },
    mergeShared: function (m) { return merging(shared, transient, nodeState.putShared, nodeState.putTransient)(m); },
    mergeTransient: function (m) { return merging(transient, shared, nodeState.putTransient, nodeState.putShared)(m); }
  };

  var builder = function (outcome) {
    var a = { outcome: outcome, sessionProps: {}, removeProps: [] };
    out.action = a;
    var b = {
      putSessionProperty: function (k, v) { a.sessionProps[k] = String(v); return b; },
      removeSessionProperty: function (k) { a.removeProps.push(k); return b; },
      withDescription: function (d) { a.description = d; return b; },
      withErrorMessage: function (m) { a.errorMessage = m; return b; },
      withLockoutMessage: function (m) { a.lockoutMessage = m; return b; },
      withStage: function (s) { a.stage = s; return b; },
      withHeader: function (h) { a.header = h; return b; },
      withIdentifiedUser: function (u) { a.identifiedUser = u; return b; },
      withIdentifiedAgent: function (u) { a.identifiedAgent = u; return b; }
    };
    return b;
  };
  var action = { goTo: builder };

  var want = function (type, args) { out.callbacks.push({ type: type, args: args }); };
  // the platform's own callbacks carry their wire output as it is: `ask` takes an answer, `show` does not
  var ask = function (type, output, start) { want(type, { output: output, "default": start }); };
  var show = function (type, output) { want(type, { output: output, "output-only": true }); };
  // (name, prompt, value, required [, failedPolicies]) or (.. required, policies, validateOnly [, failedPolicies])
  var attribute = function (type, blank) {
    return function (name, prompt, value, required, a, validateOnly, failed) {
      var onlyFailed = Array.isArray(a);
      ask(type, { name: name, prompt: prompt, value: value, required: !!required, policies: onlyFailed ? {} : a || {},
                  validateOnly: !!validateOnly, failedPolicies: onlyFailed ? a : failed || [] },
          value === undefined || value === null ? blank : value);
    };
  };
  var callbacksBuilder = {
    nameCallback: function (prompt, def) { want("NameCallback", { prompt: prompt, default: def || "" }); },
    passwordCallback: function (prompt, echoOn) { want("PasswordCallback", { prompt: prompt, echoOn: !!echoOn }); },
    textInputCallback: function (prompt, def) { want("TextInputCallback", { prompt: prompt, default: def || "" }); },
    textOutputCallback: function (messageType, message) { want("TextOutputCallback", { messageType: messageType, message: message }); },
    hiddenValueCallback: function (id, value) { want("HiddenValueCallback", { id: id, value: value === undefined ? "" : value }); },
    choiceCallback: function (prompt, choices, def, multi) {
      want("ChoiceCallback", { prompt: prompt, choices: Array.prototype.slice.call(choices), defaultChoice: def, multiple: !!multi });
    },
    // (prompt, messageType, options[], defaultOption) or (messageType, options[], defaultOption)
    confirmationCallback: function (a, b, c, d) {
      want("ConfirmationCallback", typeof a === "string" ? { prompt: a, options: Array.prototype.slice.call(c), defaultOption: d }
                                                         : { prompt: "", options: Array.prototype.slice.call(b), defaultOption: c });
    },
    scriptTextOutputCallback: function (script) { show("ScriptTextOutputCallback", { message: script, messageType: "4" }); },
    metadataCallback: function (value) { show("MetadataCallback", { data: value }); },
    redirectCallback: function (url, data, method) {
      var o = { redirectUrl: url, redirectMethod: method || "GET", trackingCookie: true };
      if (data) o.redirectData = data;
      show("RedirectCallback", o);
    },
    termsAndConditionsCallback: function (version, terms, createDate) {
      ask("TermsAndConditionsCallback", { version: version, terms: terms, createDate: createDate }, false);
    },
    stringAttributeInputCallback: attribute("StringAttributeInputCallback", ""),
    numberAttributeInputCallback: attribute("NumberAttributeInputCallback", ""),
    booleanAttributeInputCallback: attribute("BooleanAttributeInputCallback", false),
    validatedUsernameCallback: function (prompt, policies, validateOnly, failed) {
      ask("ValidatedCreateUsernameCallback",
          { prompt: prompt, policies: policies || {}, validateOnly: !!validateOnly, failedPolicies: failed || [] }, "");
    },
    validatedPasswordCallback: function (prompt, echoOn, policies, validateOnly, failed) {
      ask("ValidatedCreatePasswordCallback",
          { prompt: prompt, echoOn: !!echoOn, policies: policies || {}, validateOnly: !!validateOnly, failedPolicies: failed || [] }, "");
    }
  };
  var got = function (type) {
    return list(input.callbacks.filter(function (c) { return c.type === type; }).map(function (c) { return c.value; }));
  };
  var callbacks = {
    isEmpty: function () { return input.callbacks.length === 0; },
    getNameCallbacks: function () { return got("NameCallback"); },
    getPasswordCallbacks: function () { return got("PasswordCallback"); },
    getTextInputCallbacks: function () { return got("TextInputCallback"); },
    getChoiceCallbacks: function () {
      return list(got("ChoiceCallback").map(function (v) { return [parseInt(v, 10)]; }));
    },
    getConfirmationCallbacks: function () { return got("ConfirmationCallback"); },
    getStringAttributeInputCallbacks: function () { return got("StringAttributeInputCallback"); },
    getNumberAttributeInputCallbacks: function () { return got("NumberAttributeInputCallback"); },
    getBooleanAttributeInputCallbacks: function () { return got("BooleanAttributeInputCallback"); },
    getValidatedUsernameCallbacks: function () { return got("ValidatedCreateUsernameCallback"); },
    getValidatedPasswordCallbacks: function () { return got("ValidatedCreatePasswordCallback"); },
    getTermsAndConditionsCallbacks: function () { return got("TermsAndConditionsCallback"); },
    getHiddenValueCallbacks: function () {
      var m = {};
      input.callbacks.forEach(function (c) { if (c.type === "HiddenValueCallback") m[c.id] = c.value; });
      return javaish(m);
    }
  };

  var multi = function (m) {
    return { get: function (k) { return has(m, k) ? list(m[k].slice()) : null; } };
  };
  var requestHeaders = multi(input.request.headers);
  var requestParameters = multi(input.request.parameters);
  var requestCookies = { get: function (k) { return has(input.request.cookies, k) ? input.request.cookies[k] : null; } };

  var idRepository = {
    getAttribute: function (user, attr) { return list(call("idRepo.getAttribute", { user: user, attr: attr })); },
    getIdentity: function (user) {
      var exists = call("idRepo.exists", { user: user });
      var changed = {};
      var values = function (attr) { return has(changed, attr) ? changed[attr] : call("idRepo.getAttribute", { user: user, attr: attr }) || []; };
      return {
        exists: function () { return exists; },
        getName: function () { return user; },
        getUniversalId: function () { return user; },
        getAttributeValues: function (attr) { return list(values(attr).slice()); },
        setAttribute: function (attr, v) { changed[attr] = [].concat(v); },
        addAttribute: function (attr, v) { changed[attr] = values(attr).concat(v); },
        store: function () { call("idRepo.store", { user: user, attrs: changed }); }
      };
    }
  };

  var response = function (r) {
    return {
      status: r.status, ok: r.status >= 200 && r.status < 300, statusText: r.statusText || "", headers: r.headers || {},
      text: function () { return r.body; },
      json: function () { return javaish(JSON.parse(r.body)); }
    };
  };
  var httpClient = {
    send: function (uri, options) {
      var r = response(call("http.send", { uri: uri, options: options || { method: "GET" } }));
      var p = Promise.resolve(r);
      p.get = function () { return r; };
      return p;
    }
  };

  var openidm = {
    read: function (path, params, fields) { return call("openidm.read", { path: path, params: params, fields: fields }); },
    query: function (path, params, fields) { return call("openidm.query", { path: path, params: params || {}, fields: fields }); },
    create: function (path, id, content, params, fields) { return call("openidm.create", { path: path, id: id, content: content, params: params, fields: fields }); },
    update: function (path, rev, content, params, fields) { return call("openidm.update", { path: path, rev: rev, content: content, params: params, fields: fields }); },
    patch: function (path, rev, ops, params, fields) { return call("openidm.patch", { path: path, rev: rev, ops: ops, params: params, fields: fields }); },
    "delete": function (path, rev) { return call("openidm.delete", { path: path, rev: rev }); },
    action: function (path, action, content, params, fields) { return call("openidm.action", { path: path, action: action, content: content, params: params, fields: fields }); }
  };
  var systemEnv = { getProperty: function (k) { return call("env.get", { key: k }); } };
  var logger = {};
  ["trace", "debug", "info", "warn", "warning", "error", "message"].forEach(function (lvl) {
    logger[lvl] = function (m) { out.logs.push({ level: lvl, message: String(m) }); };
  });
  // every level is on, under both the names the platform has
  ["Trace", "Debug", "Info", "Warn", "Error"].forEach(function (lvl) { logger["is" + lvl + "Enabled"] = function () { return true; }; });
  ["message", "warning", "error"].forEach(function (lvl) { logger[lvl + "Enabled"] = function () { return true; }; });
  var existingSession = {
    get: function (k) { return has(input.existingSession, k) ? input.existingSession[k] : null; }
  };

  // library scripts, CommonJS as the platform has it, each loaded once per run
  var modules = {};
  var require = function (name) {
    if (!has(modules, name)) {
      var source = call("script.library", { name: name });
      if (source === null) throw new Error("sling: no library script named " + name);
      var module = modules[name] = { exports: {} };
      // not new Function: it puts two lines above the source, and breakpoints go by line
      (0, eval)("(function (exports, module, require) { " + source + "\n})")(module.exports, module, require);
    }
    return modules[name].exports;
  };

  // Java bytes are signed
  var utf8 = function (s) {
    var e = encodeURIComponent(s), b = [];
    for (var i = 0; i < e.length; i++) {
      var c = e.charCodeAt(i);
      if (e[i] === "%") { c = parseInt(e.substr(i + 1, 2), 16); i += 2; }
      b.push(c > 127 ? c - 256 : c);
    }
    return b;
  };
  var fromUtf8 = function (b) {
    return decodeURIComponent(Array.prototype.map.call(b, function (x) { return "%" + ("0" + (x & 255).toString(16)).slice(-2); }).join(""));
  };
  var bytesOf = function (x) { return typeof x === "string" || x instanceof String ? utf8(String(x)) : Array.prototype.slice.call(x); };
  var codec = function (url) {
    var encode = function (x) {
      var s = call("base64.encode", { bytes: bytesOf(x) });
      return url ? s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : s;
    };
    var bytes = function (s) { return call("base64.decode", { text: String(s).replace(/-/g, "+").replace(/_/g, "/") }); };
    return { encode: encode, encodeToBytes: function (x) { return utf8(encode(x)); },
             decodeToBytes: bytes, decode: function (s) { var b = bytes(s); return b === null ? null : fromUtf8(b); } };
  };
  var uuid = function () {
    return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (c) {
      var r = Math.random() * 16 | 0; return (c === "x" ? r : (r & 3 | 8)).toString(16);
    });
  };
  var utils = {
    base64: codec(false), base64url: codec(true),
    types: { stringToUint8Array: function (s) { return new Uint8Array(utf8(String(s))); },
             arrayBufferToString: function (a) { return fromUtf8(new Int8Array(a)); },
             uint8ArrayToString: function (a) { return fromUtf8(a); } },
    crypto: {
      randomUUID: uuid,
      getRandomValues: function (a) { for (var i = 0; i < a.length; i++) a[i] = Math.random() * 4294967296; return a; },
      subtle: { digest: function (alg, data) { return call("crypto.digest", { alg: String(alg.name || alg), bytes: bytesOf(data) }); } }
    }
  };
  var secrets = {
    getGenericSecret: function (name) {
      var v = call("env.get", { key: String(name) });
      if (v === null) v = call("env.get", { key: String(name).replace(/-/g, ".") });
      if (v === null) throw new Error("sling: no secret " + name);
      return { getAsUtf8: function () { return v; }, getAsBytes: function () { return utf8(v); } };
    }
  };
  var jwtAssertion = { generateJwt: function (spec) { return call("jwt.assert", spec); } };
  var jwtValidator = { validateJwtClaims: function (spec) { return call("jwt.validate", spec); } };

  return {
    bindings: {
      nodeState: nodeState, action: action, callbacksBuilder: callbacksBuilder, callbacks: callbacks,
      requestHeaders: requestHeaders, requestParameters: requestParameters, requestCookies: requestCookies,
      idRepository: idRepository, httpClient: httpClient, openidm: openidm, systemEnv: systemEnv,
      logger: logger, existingSession: existingSession, resumedFromSuspend: false,
      require: require, scriptName: input.scriptName, realm: "/" + input.realm,
      utils: utils, secrets: secrets, jwtAssertion: jwtAssertion, jwtValidator: jwtValidator, cookieName: "iPlanetDirectoryPro"
    },
    result: function () { return JSON.stringify(out); },
    // for the legacy (1.0) layer in legacy.js, which writes to the same state
    internals: { out: out, call: call, list: list, javaish: javaish, input: input, want: want, builder: builder, response: response,
                 utf8: utf8, fromUtf8: fromUtf8, uuid: uuid }
  };
})
