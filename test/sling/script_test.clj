(ns sling.script-test
  "The decision scripts on their own: fake state in, outcome and state out. No journey, no server."
  (:require [clojure.edn :as edn]
            [clojure.test :refer [deftest is testing]]
            [sling.engine :as engine]
            [sling.idmscript :as idmscript]
            [sling.jwt :as jwt]
            [sling.script :as script]))

(def services (edn/read-string (slurp "tenant/services.edn")))
(def role-check-src (slurp "tenant/alpha/scripts/network-role-check.js"))
(def otp-check-src (slurp "tenant/alpha/scripts/otp-check.js"))

(defn- run [src in & [svc opts]] (script/run-script src in (or svc services) (or opts {})))

(deftest network-role-check
  (let [staff {:shared {"username" "alice"} :request {:headers {"x-forwarded-for" ["10.0.4.7"]}}}]
    (testing "staff on the corporate network step up"
      (let [r (run role-check-src staff)]
        (is (= "staff" (:outcome r)))
        (is (= {"tier" "staff"} (:shared r)))
        (is (= {"tier" "staff"} (get-in r [:action :sessionProps])))
        (is (= "risk score for alice: 12" (-> r :logs first :message)))))
    (testing "staff elsewhere are denied, with the message the user would see"
      (let [r (run role-check-src (assoc-in staff [:request :headers "x-forwarded-for"] ["8.8.8.8"]))]
        (is (= "denied" (:outcome r)))
        (is (= "staff must sign in from the corporate network" (get-in r [:action :errorMessage])))))
    (testing "the ESV is a fake like any other: change it, change the answer"
      (is (= "denied" (:outcome (run role-check-src staff (assoc-in services [:esv "esv.corp.network.prefix"] "192.168."))))))
    (testing "customers pass whatever the network"
      (is (= "customer" (:outcome (run role-check-src {:shared {"username" "bob"}})))))
    (testing "a risky user is denied before the role is considered"
      (is (= "denied" (:outcome (run role-check-src (assoc-in staff [:shared "username"] "mallory"))))))))

(deftest otp-check
  (testing "first visit asks for a code and has no outcome"
    (let [r (run otp-check-src {})]
      (is (nil? (:outcome r)))
      (is (= [{:type "TextInputCallback" :args {:prompt "One-time code" :default ""}}] (:callbacks r)))))
  (testing "the answer decides"
    (is (= "true" (:outcome (run otp-check-src {:callbacks [{:type "TextInputCallback" :value "123456"}]}))))
    (is (= "false" (:outcome (run otp-check-src {:callbacks [{:type "TextInputCallback" :value "000000"}]}))))))

(deftest fakes-are-loud
  (testing "an HTTP call nobody faked answers 599 and the script can see it"
    (let [r (run "var r = httpClient.send('https://nobody.test/x').get(); nodeState.putShared('s', r.status); action.goTo('true')" {})]
      (is (= {"s" 599} (:shared r)))))
  (testing "openidm reads the fake managed users"
    (let [r (run "nodeState.putShared('n', openidm.read('managed/user/alice').givenName); action.goTo('true')" {})]
      (is (= {"n" "Alice"} (:shared r)))))
  (testing "a broken script is an error value, not an exception"
    (let [r (run "this is not javascript" {})]
      (is (nil? (:outcome r)))
      (is (re-find #"script error" (:error r))))))

(def legacy-src
  "var fr = JavaImporter(org.forgerock.openam.auth.node.api.Action, javax.security.auth.callback.NameCallback,
                         org.forgerock.http.protocol.Request);
   if (callbacks.isEmpty()) {
     action = fr.Action.send(new fr.NameCallback('Member number')).build();
   } else {
     var n = callbacks.get(0).getName();
     var req = new fr.Request();
     req.setUri('https://risk.example.test/score?user=' + sharedState.get('username'));
     req.setMethod('GET');
     var score = JSON.parse(httpClient.send(req).get().getEntity().getString()).score;
     sharedState.put('member', n);
     logger.message('tier ' + nodeState.get('tier').asString());
     outcome = score > 80 ? 'false' : 'true';
   }")

(deftest legacy-scripts
  (testing "first visit: a Java callback built through JavaImporter goes out as the wire callback"
    (is (= [{:type "NameCallback" :args {:prompt "Member number" :default ""}}] (:callbacks (script/run-script legacy-src {} services {:legacy true})))))
  (testing "resume: callbacks, sharedState, Request/Response, nodeState JsonValue and the outcome global"
    (let [r (script/run-script legacy-src {:shared {"username" "bob" "tier" "gold"} :callbacks [{:type "NameCallback" :value "42"}]}
                               services {:legacy true})]
      (is (= "true" (:outcome r)))
      (is (= {"member" "42"} (:shared r)))
      (is (= "tier gold" (-> r :logs first :message))))
    (is (= "false" (:outcome (script/run-script legacy-src {:shared {"username" "mallory" "tier" "basic"} :callbacks [{:type "NameCallback" :value "1"}]}
                                                services {:legacy true})))))
  (testing "a Java class nobody modelled fails by name"
    (is (re-find #"java.util.concurrent.ConcurrentHashMap is not modelled"
                 (:error (script/run-script "var m = new java.util.concurrent.ConcurrentHashMap(); outcome = 'true';" {} services {:legacy true}))))))

(def ^:private java-imports
  "An import list with one class nobody stands in for."
  (str "var fr = JavaImporter(com.sun.identity.authentication.callbacks.HiddenValueCallback, org.example.Unlisted,"
       " org.forgerock.openam.authentication.callbacks.StringAttributeInputCallback,"
       " org.forgerock.openam.auth.node.api.Action,"
       " org.forgerock.openam.authentication.callbacks.ValidatedPasswordCallback); "))

(defn- legacy [src & [in]] (script/run-script src (or in {}) services {:legacy true}))

(deftest java-stand-ins
  (testing "an import list may name a class nobody stands in for"
    (is (= "ok" (:outcome (legacy (str java-imports "outcome = 'ok';"))))))
  (testing "callbacks built in Java go out with their wire output"
    (let [r (legacy (str java-imports
                         "with (fr) { action = Action.send(new StringAttributeInputCallback('mail', 'Email', '', true),"
                         " new ValidatedPasswordCallback('Password', false, {}, false),"
                         " new HiddenValueCallback('nonce', 'n1')).build(); }"))]
      (is (= ["StringAttributeInputCallback" "ValidatedCreatePasswordCallback" "HiddenValueCallback"]
             (map :type (:callbacks r)))
          (:error r))
      (is (= {:name "mail" :prompt "Email" :value "" :required true :policies {} :validateOnly false :failedPolicies []}
             (-> r :callbacks first :args :output)))))
  (testing "resumed: an attribute callback's name is the attribute, its value what was typed"
    (is (= "mail=a@b.test" (:outcome (legacy "var c = callbacks.get(0); outcome = c.getName() + '=' + c.getValue();"
                                             {:callbacks [{:type "StringAttributeInputCallback" :name "mail" :value "a@b.test"}]})))))
  (testing "`new java.lang.String` gives the text, and its bytes turn back into it"
    (is (= "héllo 6 true" (:outcome (legacy (str "var s = new java.lang.String('héllo'); var b = s.getBytes('UTF-8');"
                                                 "outcome = [new java.lang.String(b, 'UTF-8'), b.length, s.equals('héllo')].join(' ');"))))))
  (testing "a digest and Base64 agree with the JDK"
    (is (= "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
           (:outcome (legacy (str "var d = java.security.MessageDigest.getInstance('SHA-256');"
                                  "outcome = org.forgerock.util.encode.Base64.encode(d.digest(new java.lang.String('abc').getBytes('UTF-8')));"))))))
  (testing "maps and lists land in shared state as data"
    (let [r (legacy (str "var m = new java.util.HashMap(); m.put('a', 1); var l = new java.util.ArrayList(); l.add('x');"
                         "nodeState.putShared('m', m); nodeState.putShared('l', l); outcome = nodeState.get('m').get('a').asString();"))]
      (is (= "1" (:outcome r)) (:error r))
      (is (= {"m" {:a 1} "l" ["x"]} (:shared r))))))

(deftest signed-jwts
  (let [secret "0123456789abcdef0123456789abcdef"
        src (str "var key = new java.lang.String('" secret "').getBytes('UTF-8');"
                 "var builder = new org.forgerock.secrets.SecretBuilder();"
                 "builder.secretKey(new javax.crypto.spec.SecretKeySpec(key, 'HmacSHA256')).stableId('k')"
                 "  .expiresIn(5, java.time.temporal.ChronoUnit.MINUTES, java.time.Clock.systemUTC());"
                 "var handler = new org.forgerock.json.jose.jws.handlers.SecretHmacSigningHandler(new org.forgerock.secrets.keys.SigningKey(builder));"
                 "var claims = new org.forgerock.json.jose.jwt.JwtClaimsSet();"
                 "claims.setSubject('ana'); claims.addAudience('aud'); claims.setClaim('tier', 'gold');"
                 "claims.setExpirationTime(java.time.Clock.systemUTC().instant().plus(5, java.time.temporal.ChronoUnit.MINUTES));"
                 "var factory = new org.forgerock.json.jose.builders.JwtBuilderFactory();"
                 "var token = factory.jws(handler).headers().alg(org.forgerock.json.jose.jws.JwsAlgorithm.HS256).done().claims(claims).build();"
                 "var read = factory.reconstruct(token, org.forgerock.json.jose.jws.SignedJwt);"
                 "nodeState.putShared('token', token);"
                 "outcome = [read.getClaimsSet().getSubject(), read.getClaimsSet().getClaim('tier'), read.verify(handler)].join(',');")
        r (legacy src)
        token (get (:shared r) "token")
        k {:secret (map int (.getBytes secret "UTF-8"))}]
    (is (= "ana,gold,true" (:outcome r)) (:error r))
    (is (jwt/jws-ok? token k))
    (is (not (jwt/jws-ok? token {:secret [1 2 3]})))))

(deftest library-scripts
  (let [lib (str "exports.Greeter = function (scope) {"
                 " this.say = function (name) { scope.logger.info(scope.scriptName + ' greets ' + name); return 'hi ' + name; }; };")
        node (fn [src]
               (engine/run-node
                {:type "ScriptedDecisionNode" :config {:script "s" :outcomes ["ok"]} :session {:shared {} :transient {}}
                 :tenant {:services {}
                          :scripts {"s" {:meta {:name "main" :evaluatorVersion "2.0" :language "JAVASCRIPT"} :source src}
                                    "l" {:meta {:name "greet-lib" :context "LIBRARY"} :source lib}}}}))]
    (testing "require gives a library's exports; the caller hands it `this` for the node's bindings"
      (let [r (node "var G = require('greet-lib').Greeter; nodeState.putShared('said', new G(this).say('ana')); action.goTo('ok');")]
        (is (= "ok" (:outcome r)) (:error r))
        (is (= {"said" "hi ana"} (:shared r)))
        (is (= "main greets ana" (-> r :logs first :message)))))
    (testing "a library that is not there fails by name"
      (is (re-find #"no library script named nope" (:error (node "require('nope'); action.goTo('ok');")))))))

(def ^:private jose-imports
  "The classes and keys the JWT tests use."
  (str "var fr = JavaImporter(javax.crypto.spec.SecretKeySpec, org.forgerock.json.jose.builders.JwtBuilderFactory,"
       " org.forgerock.json.jose.jwe.EncryptedJwt, org.forgerock.json.jose.jwe.EncryptionMethod,"
       " org.forgerock.json.jose.jwe.JweAlgorithm, org.forgerock.json.jose.jwe.SignedThenEncryptedJwt,"
       " org.forgerock.json.jose.jws.EncryptedThenSignedJwt, org.forgerock.json.jose.jws.JwsAlgorithm,"
       " org.forgerock.json.jose.jws.handlers.SecretHmacSigningHandler, org.forgerock.json.jose.jwt.JwtClaimsSet,"
       " org.forgerock.secrets.SecretBuilder, org.forgerock.secrets.keys.SigningKey,"
       " org.forgerock.util.encode.Base64);"
       "var encryptionKey = fr.SecretKeySpec(fr.Base64.decode(systemEnv.getProperty('esv.enc')), 'AES');"
       "var builder = new fr.SecretBuilder(); builder.secretKey(new fr.SecretKeySpec(fr.Base64.decode(systemEnv.getProperty('esv.sig')), 'Hmac'));"
       "var handler = new fr.SecretHmacSigningHandler(new fr.SigningKey(builder));"))

(def ^:private keys-of-test
  "32 bytes each, as base64 in ESVs."
  {:enc (vec (range 32)) :sig (vec (range 32 64))})

(defn- jose [src]
  (let [b64 #(.encodeToString (java.util.Base64/getEncoder) (byte-array %))]
    (script/run-script (str jose-imports src) {} {:esv {"esv.enc" (b64 (:enc keys-of-test)) "esv.sig" (b64 (:sig keys-of-test))}}
                       {:legacy true})))

(deftest encrypted-jwts
  (testing "a token encrypted and read back: dir with A128CBC-HS256 under one AES key"
    (let [r (jose (str "var claims = new fr.JwtClaimsSet(); claims.setClaims({sub: 'ana', n: 7});"
                       "var jwt = new fr.JwtBuilderFactory().jwe(encryptionKey).headers().alg(fr.JweAlgorithm.DIRECT)"
                       "  .enc(fr.EncryptionMethod.A128CBC_HS256).done().claims(claims).build();"
                       "var read = new fr.JwtBuilderFactory().reconstruct(jwt, fr.EncryptedJwt); read.decrypt(encryptionKey);"
                       "nodeState.putShared('jwt', jwt);"
                       "outcome = read.getClaimsSet().getSubject() + read.getClaimsSet().getClaim('n') + ' ' + read.getClaimsSet();"))]
      (is (= "ana7 {\"sub\":\"ana\",\"n\":7}" (:outcome r)) (:error r))
      (is (= 5 (count (clojure.string/split (get (:shared r) "jwt") #"\." -1))))
      (is (nil? (jwt/jwe-open (get (:shared r) "jwt") {:secret (:sig keys-of-test)})) "another key opens nothing")))
  (testing "a signed token inside an encrypted one, and the other way round"
    (let [claims {:sub "ana" :exp (+ (jwt/now) 60)}
          signed (jwt/jws {:alg "HS256"} claims {:secret (:sig keys-of-test)})
          sealed #(jwt/jwe {:alg "dir" :enc "A128CBC-HS256"} % {:secret (:enc keys-of-test)})
          inner-signed (sealed signed)
          outer-signed (let [head (jwt/b64url (.getBytes "{\"alg\":\"HS256\",\"cty\":\"JWT\"}"))
                             body (jwt/b64url (.getBytes ^String (sealed (cheshire.core/generate-string claims))))
                             mac (doto (javax.crypto.Mac/getInstance "HmacSHA256")
                                   (.init (javax.crypto.spec.SecretKeySpec. (byte-array (:sig keys-of-test)) "HmacSHA256")))]
                         (str head "." body "." (jwt/b64url (.doFinal mac (.getBytes (str head "." body))))))]
      (doseq [[token cls] [[inner-signed "SignedThenEncryptedJwt"] [outer-signed "EncryptedThenSignedJwt"]]]
        (let [r (jose (str "var jwt = new fr.JwtBuilderFactory().reconstruct('" token "', fr." cls "); jwt.decrypt(encryptionKey);"
                           "outcome = jwt.verify(handler) + ' ' + jwt.getClaimsSet().getSubject();"))]
          (is (= "true ana" (:outcome r)) (str cls " " (:error r)))))))
  (testing "both nested chains of the builder, read back"
    (let [header ".headers().alg(fr.JwsAlgorithm.HS256).done()"
          sealed ".headers().alg(fr.JweAlgorithm.DIRECT).enc(fr.EncryptionMethod.A128CBC_HS256).done()"]
      (doseq [[cls chain] [["SignedThenEncryptedJwt" (str ".jws(handler)" header ".encrypt(encryptionKey)" sealed ".claims(claims)")]
                           ["EncryptedThenSignedJwt" (str ".jwe(encryptionKey)" sealed ".claims(claims)"
                                                          ".signedWith(handler, fr.JwsAlgorithm.HS256)")]]]
        (let [r (jose (str "var claims = new fr.JwtClaimsSet(); claims.setClaims({sub: 'ana'});"
                           "var jwt = new fr.JwtBuilderFactory()" chain ".build();"
                           "var read = new fr.JwtBuilderFactory().reconstruct(jwt, fr." cls "); read.decrypt(encryptionKey);"
                           "outcome = [jwt.split('.').length, read.verify(handler), read.getClaimsSet().getSubject()].join(' ');"))]
          (is (= (str (if (= cls "SignedThenEncryptedJwt") 5 3) " true ana") (:outcome r)) (str cls " " (:error r))))))))

(deftest next-generation-jwt-utils-and-secrets
  (let [r (script/run-script
           (str "var key = {kty: 'oct', k: utils.base64url.encode('0123456789abcdef0123456789abcdef')};"
                "var t = jwtAssertion.generateJwt({jwtType: 'SIGNED', jwsAlgorithm: 'HS256', issuer: 'me', subject: 'ana',"
                "  audience: 'you', validityMinutes: 5, signingKey: key, claims: {tier: 'gold'}});"
                "var c = jwtValidator.validateJwtClaims({jwtType: 'SIGNED', jwtToken: t, issuer: 'me', audience: 'you', signingKey: key});"
                "nodeState.putShared('out', [c.sub, c.tier, utils.base64.decode(utils.base64.encode('h\u00e9')),"
                "  secrets.getGenericSecret('esv.k').getAsUtf8(), utils.crypto.randomUUID().length].join(' '));"
                "try { jwtValidator.validateJwtClaims({jwtToken: t, issuer: 'other', signingKey: key}); } catch (e) { nodeState.putShared('bad', 'yes'); }"
                "action.goTo('ok');")
           {} {:secrets {"esv.k" "s3"}})]
    (is (= {"out" "ana gold h\u00e9 s3 36" "bad" "yes"} (:shared r)) (:error r))))

(deftest state-and-results-are-java-maps-and-lists
  (let [state {:shared {"objectAttributes" {"mail" "a@example.test" "code" "x" "values" ["1" "2"]}}
               :transient {"objectAttributes" {"sn" "Ta"}}}]
    (testing "next generation: get hands out a map to change, getObject puts the states together"
      (let [r (run (str "var both = nodeState.getObject('objectAttributes');"
                        "var a = nodeState.get('objectAttributes');"
                        "nodeState.putShared('read', [both.get('mail'), both.sn, a.get('sn'), a.sn === undefined].join());"
                        "var mine = nodeState.getObject('nothing') || new Set();"
                        "var shared = nodeState.getObject('objectAttributes');"
                        "shared.values.remove('1'); shared.remove('code'); shared.put('size', 3);"
                        "nodeState.putShared('objectAttributes', shared); action.goTo('true')")
                   state)]
        (is (nil? (:error r)))
        (is (= "a@example.test,Ta,Ta,false" (get-in r [:shared "read"])))
        (is (= {:mail "a@example.test" :sn "Ta" :values ["2"] :size 3}
               (get-in r [:shared "objectAttributes"])))))
    (testing "mergeShared merges objectAttributes key by key and takes them out of transient"
      (let [r (run "nodeState.mergeShared({objectAttributes: {sn: 'New'}, other: 1}); action.goTo('true')" state)]
        (is (= {:mail "a@example.test" :code "x" :values ["1" "2"] :sn "New"} (get-in r [:shared "objectAttributes"])))
        (is (= {} (get-in r [:transient "objectAttributes"])))
        (is (= 1 (get-in r [:shared "other"])))))
    (testing "legacy: what sharedState holds is a map too"
      (let [r (run (str "var a = sharedState.get('objectAttributes'); a.remove('code'); a.get('values').remove(0);"
                        "nodeState.get('objectAttributes').remove('sn'); outcome = a.containsKey('code') + ' ' + a.size();")
                   state services {:legacy true})]
        (is (nil? (:error r)))
        (is (= "false 2" (:outcome r)))))))

(deftest remove-takes-a-key-from-every-state
  (let [state {:shared {"errorMessage" "old" "keep" 1} :transient {"errorMessage" "older"}}
        src (str "nodeState.remove('errorMessage');"
                 "nodeState.putShared('seen', String(nodeState.get('errorMessage')) + ' ' + nodeState.isDefined('errorMessage'));"
                 "action.goTo('true')")]
    (doseq [opts [{} {:legacy true}]]
      (let [r (run src state services opts)]
        (is (nil? (:error r)))
        (is (= "null false" (get-in r [:shared "seen"])))
        (is (contains? (:shared r) "errorMessage"))
        (is (nil? (get-in r [:shared "errorMessage"]))))))
  (testing "a removed key stays gone in the next node"
    (is (= "false" (:outcome (run "action.goTo(String(nodeState.isDefined('errorMessage')))" {:shared {"errorMessage" nil}}))))))

(deftest identity-attributes-are-written
  (let [r (run (str "var me = idRepository.getIdentity('alice'); me.setAttribute('mail', ['n@example.test']);"
                    "me.addAttribute('mail', 'm@example.test'); nodeState.putShared('mails', me.getAttributeValues('mail').size()); action.goTo('true')")
               {})]
    (is (nil? (:error r)))
    (is (= 2 (get-in r [:shared "mails"])))))

(deftest methods-the-stand-ins-lack-are-named
  (is (= ["nodeState.nope" "utils.base64.nope"]
         (script/missing-methods ["nodeState.remove" "nodeState.nope" "logger.debug" "utils.base64.encode" "utils.base64.nope"] false)))
  (is (= ["sharedState.nope"] (script/missing-methods ["sharedState.get" "sharedState.nope" "action.goTo" "nodeState.remove"] true)))
  (is (= ["openidm.nope"] (idmscript/missing-methods ["openidm.read" "openidm.nope" "logger.debug" "identityServer.getProperty"]))))
