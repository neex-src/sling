(ns sling.script
  "Runs one next-generation Scripted Decision script in GraalJS.

  The bindings (nodeState, action, callbacksBuilder, callbacks, requestHeaders, idRepository,
  httpClient, openidm, systemEnv, logger ...) are written in JS (resources/sling/bindings.js)
  from the public Ping docs. Legacy scripts add the Java stand-ins of legacy.js. The only way out of
  the sandbox is `host`: digests, Base64 and JWTs run there, the rest is answered from the fakes in
  the `services` map:

    :users   {name {:password p :attrs {attr [values]}}}   idRepository, DataStoreDecision
    :esv     {key value}                                    systemEnv.getProperty
    :managed {name {...}}                                   openidm.read/query on managed/user
    :libraries {name source}                                require
    :http    [{:match uri-or-prefix* :method m :response {:status n :body string-or-data}}]   first hit wins

  An unmatched httpClient call answers 599 and says so: a missing fake must be loud."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [sling.idm :as idm]
            [sling.jwt :as jwt]
            [sling.log :as log]
            [sling.outside :as outside])
  (:import (java.security MessageDigest)
           (java.util Base64)
           (org.graalvm.polyglot Context Engine Source Value)
           (org.graalvm.polyglot.proxy ProxyExecutable)))

(def debug-port
  "Set before the first script runs: the engine then serves a debugger (Chrome DevTools protocol,
  what IntelliJ attaches to) on this port of 127.0.0.1, at a random path."
  (atom nil))

(def engine
  "The one engine every script runs on, so one debugger sees them all."
  (delay (let [b (-> (Engine/newBuilder (into-array String ["js"]))
                     (.option "engine.WarnInterpreterOnly" "false"))]
           (when-let [port @debug-port]
             (-> b
                 (.option "inspect" (str "127.0.0.1:" port))
                 (.option "inspect.Suspend" "false")
                 (.option "inspect.WaitAttached" "false")))
           (.build b))))

(defn url
  "A script file as the debugger names it, which is how an IDE finds it."
  [file]
  (str (.toUri (.normalize (.toAbsolutePath (.toPath (io/file file)))))))

(defn source-of
  "`text` as the engine takes it: named after `file` when it came from one, so breakpoints set in
  that file hit."
  [^String text file]
  (if file
    (-> (Source/newBuilder "js" (.toFile (.normalize (.toAbsolutePath (.toPath (io/file file))))))
        (.content text)
        (.build))
    (Source/create "js" text)))

(def ^:private prelude (delay (slurp (io/resource "sling/bindings.js"))))
(def ^:private legacy-prelude (delay (slurp (io/resource "sling/legacy.js"))))

(defn- http-send [services {:keys [uri options]}]
  (outside/http services {:uri uri :method (:method options) :headers (:headers options)
                          :body (let [b (:body options)] (when (some? b) (if (string? b) b (json/generate-string b))))}))

(defn- signed-bytes ^bytes [v] (byte-array (map unchecked-byte v)))

(defn- script-key
  "A signing or encryption key as scripts hand it over: bytes, a JWK, or a secret as base64."
  [k]
  (cond
    (sequential? k) {:secret k}
    (string? k) {:secret (vec (.decode (Base64/getDecoder) (str/replace (str/replace k "-" "+") "_" "/")))}
    (= "oct" (:kty k)) {:secret (vec (jwt/unb64url (:k k)))}
    (or (:secret k) (:jwk k)) k
    :else {:jwk k}))

(defn- generate-jwt
  "jwtAssertion.generateJwt: signed, encrypted, or signed and then encrypted."
  [{:keys [jwtType jwsAlgorithm jweAlgorithm encryptionMethod issuer subject audience type claims validityMinutes
           signingKey encryptionKey]}]
  (let [now (jwt/now)
        body (merge {:iss issuer :sub subject :aud audience :iat now :exp (+ now (* 60 (or validityMinutes 5)))
                     :jti (str (random-uuid))}
                    claims)
        body (into {} (remove (comp nil? val)) body)
        signed #(jwt/jws {:alg (or jwsAlgorithm "HS256") :typ (or type "JWT")} body (script-key signingKey))
        sealed (fn [plain extra] (jwt/jwe (merge {:alg (or jweAlgorithm "RSA-OAEP-256") :enc (or encryptionMethod "A256GCM")} extra)
                                          plain (script-key encryptionKey)))]
    (case (or jwtType "SIGNED")
      "SIGNED" (signed)
      "ENCRYPTED" (sealed (json/generate-string body) {})
      "SIGNED_THEN_ENCRYPTED" (sealed (signed) {:cty "JWT"}))))

(defn- validate-jwt
  "jwtValidator.validateJwtClaims: the claims of a token that holds up, else it throws."
  [{:keys [jwtToken issuer subject audience signingKey encryptionKey]}]
  (let [token (if (= 5 (count (str/split (str jwtToken) #"\." -1)))
                (:plain (jwt/jwe-open jwtToken (script-key encryptionKey)))
                jwtToken)
        claims (cond
                 (nil? token) nil
                 (str/starts-with? token "{") (json/parse-string token true)
                 (jwt/jws-ok? token (script-key signingKey)) (:claims (jwt/decode token)))
        audiences (let [a (:aud claims)] (set (if (sequential? a) a [a])))]
    (cond
      (nil? claims) (throw (ex-info "jwtValidator: the token cannot be opened or its signature is wrong" {}))
      (and (:exp claims) (< (:exp claims) (jwt/now))) (throw (ex-info "jwtValidator: the token has expired" {}))
      (and issuer (not= issuer (:iss claims))) (throw (ex-info "jwtValidator: wrong issuer" {}))
      (and subject (not= subject (:sub claims))) (throw (ex-info "jwtValidator: wrong subject" {}))
      (and audience (not (audiences audience))) (throw (ex-info "jwtValidator: wrong audience" {}))
      :else claims)))

(defn- eq-filter [filter-str]
  (when-let [[_ field v] (re-matches #"/?(\w+) eq '([^']*)'" (str filter-str))]
    [(keyword field) v]))

(defn- openidm-query [{:keys [managed]} {:keys [params]}]
  (let [users (map (fn [[n m]] (assoc m :_id n :userName (or (:userName m) n))) managed)
        [f v] (eq-filter (:_queryFilter params))
        found (if f (filter #(= v (str (get % f))) users) users)]
    {:result (vec found) :resultCount (count found)}))

(declare idm-op*)

(defn- router-op
  "openidm.* through the server's IDM router (managed object scripts, endpoints, external/*).
  managed/user means the realm's users, as in journey scripts."
  [{:keys [openidm realm]} op {:keys [path] :as args}]
  (when-let [[_ verb] (re-matches #"openidm\.(\w+)" op)]
    (let [res (str/replace (str path) #"^managed/user(?=/|$)" (str "managed/" realm "_user"))
          a (-> args (dissoc :path) (assoc :resource res))]
      (try (openidm verb a)
           (catch clojure.lang.ExceptionInfo e
             (if (= 404 (:code (ex-data e))) nil (throw e)))))))

(defn- idm-op
  "The same calls answered from the IDM store the server shares with REST, when there is one."
  [{:keys [idm realm] :as services} op args]
  (if (and (:openidm services) (str/starts-with? op "openidm."))
    (router-op services op args)
    (idm-op* services op args)))

(defn- idm-op* [{:keys [idm realm]} op args]
  (let [users (str realm "_user")
        attr (fn [u a] (let [x (get u (keyword a))] (cond (nil? x) [] (sequential? x) (vec x) :else [x])))]
    (case op
      "idRepo.getAttribute" (some-> (idm/find-by idm users :userName (:user args)) (attr (:attr args)))
      "idRepo.exists" (some? (idm/find-by idm users :userName (:user args)))
      "idRepo.store" (when-let [u (idm/find-by idm users :userName (:user args))]
                       (idm/replace! idm users (:_id u)
                                     (merge u (update-vals (:attrs args) #(if (= 1 (count %)) (first %) %))))
                       nil)
      "openidm.read" (let [[_ type id] (re-matches #"managed/([^/]+)/(.+)" (:path args))
                           type (if (= type "user") users type)]
                       (some-> (idm/find-by idm type :userName id) (idm/public-view nil)))
      "openidm.query" (let [[_ type] (re-matches #"managed/([^/]+)" (:path args))]
                        (idm/query idm (if (= type "user") users type) (update-keys (:params args) name)))
      ::none)))

(declare legacy-op)

(defn host-op
  "The fake world one script call sees. Returns a Clojure value, or nil for 'not there'."
  [services op args]
  (let [r (if (:idm services) (idm-op services op args) ::none)]
    (if (not= r ::none) r (legacy-op services op args))))

(defn- legacy-op [services op args]
  (case op
    "idRepo.getAttribute" (when-let [u (get-in services [:users (:user args)])]
                            (vec (get-in u [:attrs (:attr args)])))
    "idRepo.exists" (contains? (:users services) (:user args))
    "env.get" (let [v (or (get-in services [:esv (:key args)]) (get-in services [:secrets (:key args)]))]
                (when (nil? v) (log/event services "missing" {:name (:key args)} (:key args) "was read and has no value"))
                v)
    "http.send" (http-send services args)
    "script.library" (get-in services [:libraries (:name args)])
    "crypto.digest" (vec (.digest (MessageDigest/getInstance (:alg args)) (signed-bytes (:bytes args))))
    "base64.encode" (.encodeToString (Base64/getEncoder) (signed-bytes (:bytes args)))
    "base64.decode" (try (vec (.decode (Base64/getDecoder) (str (:text args)))) (catch IllegalArgumentException _ nil))
    "jwt.sign" (jwt/jws (:header args) (:claims args) (:key args))
    "jwt.encrypt" (jwt/jwe (:header args) (:plain args) (:key args))
    "jwt.open" (jwt/jwe-open (:token args) (:key args))
    "jwt.assert" (generate-jwt args)
    "jwt.validate" (validate-jwt args)
    "jwt.read" (some-> (jwt/decode (:token args)) (select-keys [:header :claims]))
    "jwt.verify" (jwt/jws-ok? (:token args) (:key args))
    "openidm.read" (let [[_ n] (re-matches #"managed/user/(.+)" (:path args))]
                     (when-let [m (get-in services [:managed n])] (assoc m :_id n)))
    "openidm.query" (openidm-query services args)
    nil))

(defn- host-of
  "The door out of the sandbox: (host op json) -> json, or nil for 'not there'."
  [services]
  (reify ProxyExecutable
    (execute [_ args]
      (let [op (.asString ^Value (aget args 0))
            a (json/parse-string (.asString ^Value (aget args 1)) true)
            r (host-op services op a)]
        (when (some? r) (json/generate-string r))))))

(def ^:private java-names ["JavaImporter" "Packages" "org" "javax" "com" "java"])

(defn install-java!
  "Put the Java stand-ins of legacy scripts into the globals of `ctx`, for a script that is not a
  journey script (IDM's). `services` answers what the classes need from outside."
  [^Context ctx services]
  (let [in (json/generate-string {:scriptName "" :realm (or (:realm services) "alpha") :shared {} :transient {}
                                  :callbacks [] :existingSession {}
                                  :request {:headers {} :parameters {} :cookies {}}})
        env (.execute (.eval ctx (Source/create "js" ^String @prelude)) (object-array [(host-of services) in]))
        legacy (.execute (.eval ctx (Source/create "js" ^String @legacy-prelude)) (object-array [env]))
        bindings (.getMember legacy "bindings")
        globals (.getBindings ctx "js")]
    (doseq [k java-names] (.putMember globals k (.getMember bindings k)))))

(defn run-script
  "Run `source` against `input` and the fakes in `services`.
  input: {:shared {} :transient {} :request {:headers {name [v]} :parameters {} :cookies {}}
          :callbacks [{:type \"NameCallback\" :value \"x\"}] :existing-session {}}
  Returns {:outcome s|nil :action {...} :callbacks [{:type :args}] :shared {} :transient {} :logs [] :error s|nil}.
  :shared/:transient hold only what the script wrote. With {:legacy true} the script runs with the
  legacy (1.0) bindings of legacy.js layered on top; :name is the script's `scriptName`. :prelude is
  JS run before the script (globals of its context), :return an expression whose value comes back
  as :value (`__completion` there is what the script's last expression gave). :file is where the
  script came from."
  ([source input services] (run-script source input services {}))
  ([source input services {:keys [legacy prelude-js return file] script-name :name}]
   (let [host (host-of services)
         in (json/generate-string
             {:scriptName (or script-name "") :realm (or (:realm services) "alpha")
              :shared (or (:shared input) {}) :transient (or (:transient input) {})
              :callbacks (or (:callbacks input) [])
              :existingSession (or (:existing-session input) {})
              :request (merge {:headers {} :parameters {} :cookies {}} (:request input))})]
     (with-open [ctx (-> (Context/newBuilder (into-array String ["js"])) (.engine @engine) (.build))]
       (let [env* (volatile! nil)
             result #(json/parse-string (.asString (.invokeMember ^Value @env* "result" (object-array 0))) true)]
       (try
         (let [factory (.eval ctx (Source/create "js" ^String @prelude))
               env (.execute factory (object-array [host in]))
               globals (.getBindings ctx "js")
               bindings (.getMember env "bindings")]
           (vreset! env* env)
           (doseq [k (.getMemberKeys bindings)]
             (.putMember globals k (.getMember bindings k)))
           (let [env (if legacy
                       (let [l (.execute (.eval ctx (Source/create "js" ^String @legacy-prelude)) (object-array [env]))
                             lb (.getMember l "bindings")]
                         (doseq [k (.getMemberKeys lb)] (.putMember globals k (.getMember lb k)))
                         l)
                       env)]
           (when prelude-js (.eval ctx (Source/create "js" ^String prelude-js)))
           (let [completion (.eval ctx (source-of source file))
                 _ (vreset! env* env)
                 value (when return
                         (.putMember globals "__completion" completion)
                         (json/parse-string
                          (.asString (.eval ctx (Source/create "js" (str "JSON.stringify(" return ")")))) true))
                 r (result)
                 a (:action r)]
             (-> r
                 (update :shared update-keys name)
                 (update :transient update-keys name)
                 (cond-> a (update-in [:action :sessionProps] update-keys name))
                 (assoc :outcome (:outcome a) :error nil :value value)))))
         (catch Exception e
           {:outcome nil :callbacks [] :shared {} :transient {}
            :logs (if @env* (try (vec (:logs (result))) (catch Exception _ [])) [])
            :error (str "script error: " (ex-message e))})))))))

(def java-classes
  "The Java classes legacy.js stands in for."
  (delay (set (json/parse-string
               (:outcome (run-script "outcome = JSON.stringify(__javaClasses);" {} {} {:legacy true}))))))

(def ^:private known
  "[call legacy?] -> whether it is missing. The bindings do not change while the process runs."
  (atom {}))

(defn missing-methods
  "Of `calls` (\"nodeState.remove\"), those that are no function among the bindings a script gets."
  [calls legacy?]
  (when-let [unseen (seq (remove #(contains? @known [% legacy?]) calls))]
    (let [gone (set (:value (run-script "" {} {} {:legacy legacy?
                                                  :return (str (json/generate-string unseen)
                                                               ".filter(function (p) { try { return typeof eval(p) !== 'function'; } catch (e) { return true; } })")})))]
      (swap! known into (for [c unseen] [[c legacy?] (contains? gone c)]))))
  (vec (filter #(@known [% legacy?]) calls)))
