(ns sling.server
  "The fake tenant: the same URLs the real one has, on one port, so a service, a lambda, a browser
  or Frodo can be pointed at it by changing a base URL and nothing else.

    journeys  POST .../authenticate[?authIndexType=service&authIndexValue=<journey>]   the callback loop
              GET|PUT .../realm-config/authentication/authenticationtrees/trees[/<name>]
              GET|PUT .../realm-config/authentication/authenticationtrees/nodes/<type>/<version>/<id>
              GET|PUT .../scripts[/<uuid>]                                       source is base64
    oauth     /am/oauth2[/realms/root/realms/<r>]/...          see sling.oauth
    idm       /openidm/managed/<type>[/<id>], /openidm/endpoint/<name>, /openidm/system/<conn>/<type>,
              /openidm/recon, /openidm/config[/<id>]           see sling.openidm
    am        /am/json/serverinfo/*, .../sessions, /am/XUI/     see sling.am
    dev       /sling/outbox[?to=&order=newest] (mail, SMS, OTPs, resume links), /sling/sync (what sync did)
    esv       /environment/variables, /environment/secrets      see sling.am
    debug     /sling/ui, /sling/api/*                         see sling.ui

  Each group is a module; start with only the ones a consumer needs ({:modules #{:oauth}}) and a
  call into a module that is off answers 404 and names it, so a hidden dependency shows at once.

  The tenant is read from a sling directory (tenant/, PUTs write the files back, so `git diff`
  shows what a deploy changed), from a Frodo export ({:frodo dir}; PUTs stay in memory unless
  {:write true}, then they go back into the export's files, see sling.frodowrite) or from a
  fr-config-manager environment folder ({:fr-config dir}, see sling.frconfig; read only).
  Every realm found is loaded unless :realm names some; a URL without a realm gets alpha.
  Management calls need a token with fr:am:* (or fr:idm:* for /openidm), an SSO session, or the
  dev token. Send `X-Sling-Debug: true` on /authenticate to get the reason and the node trace.

  A change on the page, or `reread!`, loads the tenant from its sources again: the source folder, the
  services file and local/overrides.edn (sling.overrides). Sessions and users stay.

  `bb serve` also serves a debugger for the scripts (sling.script/debug-port, 9229) and an
  nREPL into itself (sling.dev).

  Usage: clojure -M:icf -m sling.server [port] [tenant-dir] | --frodo <export> ...   (bb serve)"
  (:require [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [sling.access :as access]
            [sling.am :as am]
            [sling.engine :as engine]
            [sling.frconfig :as frconfig]
            [sling.frodo :as frodo]
            [sling.frodowrite :as fw]
            [sling.idm :as idm]
            [sling.jwt :as jwt]
            [sling.log :as log]
            [sling.mfa]
            [sling.oauth :as oauth]
            [sling.openidm :as openidm]
            [sling.overrides :as overrides]
            [sling.script :as script]
            [sling.store :as store]
            [sling.ui :as ui]
            [sling.web :as web]
            [nrepl.server :as nrepl])
  (:import (com.sun.net.httpserver HttpExchange HttpHandler HttpServer)
           (java.io File)
           (java.net InetSocketAddress ServerSocket)
           (java.util Base64 UUID)
           (java.util.concurrent ExecutorService Executors)))

(def all-modules #{:journeys :oauth :idm :am :esv})

;; ---- authorization of management calls ----------------------------------------------------

(defn- allowed? [srv req scope]
  (let [tok (web/bearer req)
        claims (some->> tok (oauth/token-claims srv))]
    (boolean (or (and tok (= tok (get-in srv [:opts :dev-token])))
                 (contains? (oauth/scopes-of claims) scope)
                 (oauth/sso-session srv req)
                 (some->> (web/header req "iplanetdirectorypro") (am/live-session srv))))))

(defn- caller
  "Who is asking /openidm: {:admin true} (dev token, service account, a client's own token), a
  managed user as {:id :realm :roles}, or nil when nobody signed in."
  [srv req]
  (let [tok (web/bearer req)
        claims (some->> tok (oauth/token-claims srv))
        sso (or (oauth/sso-session srv req)
                (some->> (web/header req "iplanetdirectorypro") (am/live-session srv)))
        user (fn [realm id]
               (let [realm (store/realm-of @(:tenant srv) realm)]
                 {:id id :realm realm
                  :roles (access/roles (idm/read-obj (:idm srv) (str realm "_user") id))}))]
    (cond
      (and tok (= tok (get-in srv [:opts :dev-token]))) {:admin true}
      claims (if (or (= "client_credentials" (:grant_type claims)) (= "service-account" (:client_id claims)))
               {:admin true}
               (user (subs (:realm claims) 1) (:sub claims)))
      sso (user (:realm sso) (:user-id sso)))))

(defn- idm-context
  "The request context an IDM script sees as `context`, from whoever is calling."
  [srv req realm]
  (let [claims (some->> (web/bearer req) (oauth/token-claims srv))
        sso (oauth/sso-session srv req)
        {:keys [admin id roles] :as who} (caller srv req)]
    {:security {:authenticationId (or (:subname claims) (:username sso) (if admin "local-dev" "anonymous"))
                :authorization {:id (cond admin (or (:sub claims) "local-dev") who id :else "anonymous")
                                :component (if (and who (not admin)) (str "managed/" (:realm who) "_user") "internal/user")
                                :roles (cond admin ["internal/role/openidm-admin"]
                                             who (vec (sort roles))
                                             :else ["internal/role/openidm-reg"])
                                :scopes (vec (:scope claims))}}
     :http {:method (:method req) :path (:path req) :headers (update-vals (:headers req) first)}}))

(defn- touched
  "The properties a PATCH or PUT from outside changes."
  [srv req type id]
  (let [body (try (web/json-body req) (catch Exception _ nil))]
    (case (openidm/rest-method req)
      "patch" (for [op body] (str/replace (str (:field op)) #"^/|/.*$" ""))
      "update" (let [old (idm/read-obj (:idm srv) type id)]
                 (for [[k v] (dissoc body :_id :_rev) :when (not= v (get old k))] (name k)))
      nil)))

(defn- openidm-allowed?
  "Without an access export: any session or fr:idm:* token. With one: administrators the same,
  end users and anonymous callers only what its rules give them."
  [srv req]
  (let [rules (get-in @(:tenant srv) [:idm-config "access" :configs])
        {:keys [admin] :as who} (caller srv req)
        signed-in (allowed? srv req "fr:idm:*")]
    (if (or (nil? rules) admin)
      signed-in
      (let [resource (subs (:path req) (count "/openidm/"))
            [_ type id] (re-matches #"managed/([^/]+)/([^/]+)" resource)]
        (and (if who signed-in (not (web/header req "authorization")))
             (access/allowed?
              rules
              {:caller (or who {:id "anonymous" :roles #{}})
               :resource resource
               :method (openidm/rest-method req)
               :action (web/param req "_action")
               :patch-fields (when type (touched srv req type id))
               :editable (into #{} (for [[k p] (get-in @(:tenant srv) [:managed-schemas type :schema :properties])
                                         :when (:userEditable p)]
                                     (name k)))}))))))

(defn- deny [srv req]
  (if (or (web/bearer req) (web/header req "authorization") (web/header req "iplanetdirectorypro")
          (oauth/sso-session srv req))
    (web/error 403 "not allowed: the token lacks the scope, or no access rule gives this caller the request")
    (web/error 401 "Access Denied")))

;; ---- journeys ------------------------------------------------------------------------------

(defn- sso-from
  "Turn a finished journey into an SSO session and its cookie."
  [{:keys [sso idm opts]} realm session]
  (let [id (str "AQIC" (str/replace (str (UUID/randomUUID)) "-" ""))
        username (get-in session [:shared "username"])
        user (when username (idm/find-by idm (str realm "_user") :userName username))]
    (swap! sso assoc id {:username username :user-id (or (:_id user) username) :user user :realm realm
                         :props (:props session) :limits (:session-limits session) :auth-time (jwt/now)})
    [id (str (:cookie-name opts) "=" id "; Path=/; HttpOnly; SameSite=Lax")]))

(defn- holds-retry-limit?
  "Whether `journey`, or a journey inside it, has a Retry Limit Decision."
  [t journey seen]
  (some (fn [[id {:keys [nodeType]}]]
          (or (= nodeType "RetryLimitDecisionNode")
              (when (= nodeType "InnerTreeEvaluatorNode")
                (let [inner (:tree (get-in t [:nodes (name id)]))]
                  (when-not (seen inner) (holds-retry-limit? t inner (conj seen inner)))))))
        (get-in t [:trees journey :nodes])))

(defn- reset-retries!
  "Signing in through such a journey clears the failed attempts saved on the user."
  [{:keys [idm]} t realm {:keys [journey shared]}]
  (let [type (str realm "_user")
        username (get shared "username")]
    (when-let [u (and username (holds-retry-limit? t journey #{journey}) (idm/find-by idm type :userName username))]
      (when (:retryLimitNodeCount u)
        (idm/patch! idm type (:_id u) [{:operation "replace" :field "/retryLimitNodeCount" :value 0}])))))

(defn- set-cookie
  "The Set-Cookie header for a Set Custom Cookie node's settings. A domain the page is not served
  under is left out, or the browser would drop the cookie."
  [req {:keys [name value maxAge domain path useSecureCookie useHttpOnlyCookie sameSite]}]
  (let [host (some-> (web/header req "host") (str/replace #":\d+$" ""))
        domain (some-> (not-empty domain) (str/replace #"^\." ""))]
    (str/join "; " (cond-> [(str name "=" value) (str "Path=" (or (not-empty path) "/"))]
                     (not-empty (str maxAge)) (conj (str "Max-Age=" maxAge))
                     (and domain host (or (= host domain) (str/ends-with? host (str "." domain)))) (conj (str "Domain=" domain))
                     useSecureCookie (conj "Secure")
                     useHttpOnlyCookie (conj "HttpOnly")
                     sameSite (conj (str "SameSite=" (str/capitalize (str sameSite))))))))

(defn- existing-session
  "The caller's current session in this realm."
  [srv req realm]
  (when-let [s (oauth/sso-session srv req)]
    (when (= realm (:realm s))
      (merge (:props s) {"UserId" (:username s) "UserToken" (:username s)}))))

;; A journey is answered one turn at a time (start, then one per round of callbacks). Each turn is
;; kept as a step {:step :run :realm :turn :status :reason :trace}: the turn holds the state it
;; started from, so it can be run again, and the trace is what it did.

(def ^:private steps-kept 500)

(defn- next-step! [history]
  (:n (swap! history update :n inc)))

(defn- keep-step! [history {:keys [step] :as entry}]
  (swap! history update :steps (fn [steps]
                                 (let [steps (assoc (or steps (sorted-map)) step entry)]
                                   (if (> (count steps) steps-kept) (dissoc steps (ffirst steps)) steps)))))

(defn- run-turn [t {:keys [kind journey request extra session callbacks]}]
  (case kind
    :start (engine/start t journey request extra)
    :resume (engine/resume t session callbacks)
    :suspended (engine/resume-suspended t session)))

(defn- root-journey
  "The journey that was asked for, when an inner one is running."
  [session]
  (or (:journey (first (:stack session))) (:journey session)))

(defn- answer-journey
  "Run `turn` and answer it as /authenticate does."
  [{:keys [tenant sessions history] :as srv} req realm {:keys [session] :as turn}]
  (let [t (store/in-realm @tenant realm)
        debug? (= "true" (web/header req "x-sling-debug"))
        step (next-step! history)
        run (or (:run session) step)
        res (run-turn t turn)
        res (cond-> res (:session res) (update :session assoc :run run :step step))
        trace (vec (drop (count (:trace session)) (get-in res [:session :trace])))
        journey (or (some-> (:session res) root-journey) (:journey turn))
        failed (when (= :failure (:status res)) (peek trace))
        dbg (when debug? {:_sling {:reason (:reason res) :trace (get-in res [:session :trace])
                                        :sessionProperties (get-in res [:session :props])}})]
    (keep-step! history {:step step :run run :realm realm :journey journey :turn turn
                         :status (:status res) :reason (:reason res) :trace trace})
    (log/event (:services t) "step"
               (cond-> {:step step :run run :realm realm :journey journey :status (:status res)}
                 failed (assoc :node (:node failed)
                               :outcomes (vec (sort (map name (keys (get-in t [:trees (:journey failed) :nodes
                                                                               (keyword (:id failed)) :connections])))))))
               (str step " of run " run ":") journey (name (:status res)))
    (assoc
     (case (:status res)
      :suspended (do (swap! sessions assoc (str "suspended:" (get-in res [:suspend :id]))
                            (assoc (:session res) :realm realm
                                   :expires (some-> (get-in res [:suspend :minutes]) (* 60) (+ (jwt/now)))))
                     (web/json 200 (merge {:authId (str (UUID/randomUUID)) :callbacks (:callbacks res)} dbg)))
      :callbacks (let [id (str (UUID/randomUUID))]
                   (swap! sessions assoc id (assoc (:session res) :realm realm))
                   (web/json 200 (merge {:authId id :callbacks (:callbacks res)} (:page res) dbg)))
      :success (let [_ (reset-retries! srv t realm (:session res))
                     [id cookie] (sso-from srv realm (:session res))]
                 (assoc-in (web/json 200 (merge {:tokenId id :successUrl (str "/enduser/?realm=/" realm)
                                                 :realm (str "/" realm)} dbg))
                           [:headers "Set-Cookie"] (into [cookie] (map #(set-cookie req %) (get-in res [:session :cookies])))))
      (web/json 401 (merge {:code 401 :reason "Unauthorized" :message "Login failure"}
                           (when-let [url (get-in res [:session :failure-url])] {:detail {:failureUrl url}})
                           dbg)))
     ::turn-status (:status res))))

(defn- refuse-turn [req reason]
  (web/json 401 (merge {:code 401 :reason "Unauthorized" :message "Login failure"}
                       (when (= "true" (web/header req "x-sling-debug")) {:_sling {:reason reason}}))))

(defn- authenticate [{:keys [tenant sessions] :as srv} req realm]
  (let [t (store/in-realm @tenant realm)
        waiting #(let [s (get @sessions %)] (when (= realm (:realm s)) s))
        in (web/json-body req)
        suspended-id (web/param req "suspendedId")
        res (cond
              suspended-id
              (if-let [s (waiting (str "suspended:" suspended-id))]
                (do (swap! sessions dissoc (str "suspended:" suspended-id))
                    (if (some-> (:expires s) (< (jwt/now)))
                      (refuse-turn req "the suspended journey has expired")
                      (answer-journey srv req realm {:kind :suspended :session s})))
                (refuse-turn req "unknown or used suspendedId"))
              (:authId in)
              (if-let [s (waiting (:authId in))]
                (answer-journey srv req realm {:kind :resume :session s :callbacks (:callbacks in)})
                (refuse-turn req "unknown or expired authId"))
              :else
              (answer-journey srv req realm
                              {:kind :start
                               :journey (if (= "service" (web/param req "authIndexType"))
                                          (web/param req "authIndexValue")
                                          (or (get-in t [:services :default-journey]) "Login"))
                               :request {:headers (:headers req) :parameters (:query req) :cookies (web/cookies req)
                                         :existing (existing-session srv req realm)}}))]
    ;; an authId is good until its journey ends
    (when (and (:authId in) (waiting (:authId in)) (not= :callbacks (::turn-status res)))
      (swap! sessions dissoc (:authId in)))
    res))

(defn retry
  "Run step `n` again from the state it started with: `shared` ({name value}) is merged into the
  journey's state first, `force` is an outcome the node the step ended at takes without running."
  [{:keys [history] :as srv} req n {:keys [shared force]}]
  (if-let [{:keys [turn realm trace]} (get-in @history [:steps n])]
    (let [node (:id (peek trace))
          force (when (and force node) {node force})
          turn (if (= :start (:kind turn))
                 (assoc turn :extra (cond-> {} shared (assoc :shared shared) force (assoc :forced force)))
                 (update turn :session #(cond-> (update % :shared merge shared) force (assoc :forced force))))]
      (answer-journey srv req realm turn))
    (web/error 404 "that step is not kept any more")))

(defn sign-in
  "A session for `username`, as if a journey had just let them in."
  [{:keys [idm] :as srv} realm username]
  (if (idm/find-by idm (str realm "_user") :userName username)
    (let [[id cookie] (sso-from srv realm {:shared {"username" username}})]
      (assoc-in (web/json 200 {:tokenId id}) [:headers "Set-Cookie"] [cookie]))
    (web/error 404 (str "no user " username " in " realm))))

(defn- update-files!
  "Writes happen inside: one at a time, never twice."
  [files f]
  (locking files (reset! files (f @files))))

(defn- persist!
  "With --write on a Frodo export, put what just changed back into the export's files."
  [{:keys [tenant files opts]} realm kind id]
  (when-let [files (get files realm)]
    (let [root (:frodo opts) t (store/in-realm @tenant realm)]
      (case kind
        :tree (update-files! files #(fw/write-journey! root realm t % id))
        :node (doseq [j (fw/journeys-with-node t id)] (update-files! files #(fw/write-journey! root realm t % j)))
        :script (if-let [js (and (not (get-in @files [:script id])) (seq (get-in @files [:embedded id])))]
                  (doseq [j js] (update-files! files #(fw/write-journey! root realm t % j)))
                  (update-files! files #(fw/write-script! root realm t % id)))
        :config (update-files! files #(fw/write-config! root t % id))
        :variable (update-files! files #(fw/write-variable! root t % id))))))

(defn- reload! [{:keys [tenant dir]} realm]
  (swap! tenant update-in [:realms realm] merge (select-keys (store/load-tenant dir realm) [:trees :nodes :scripts])))

(defn- decode-script [{:keys [script] :as body}]
  {:meta (dissoc body :script) :source (String. (.decode (Base64/getDecoder) ^String script) "UTF-8")})

(defn- manage [{:keys [tenant dir opts] :as srv} req realm kind args]
  (let [m (:method req)
        files? (and dir (not (:frodo opts)) (not (:fr-config opts)))
        t (store/in-realm @tenant realm)
        now #(store/in-realm @tenant realm)]
    (case [kind m]
      [:trees "GET"] (if-let [name (first args)]
                       (if-let [tree (get-in t [:trees name])]
                         (web/json 200 (assoc tree :_rev "0"))
                         (web/error 404 (str "Tree " name " not found")))
                       (web/json 200 {:result (vec (vals (:trees t))) :resultCount (count (:trees t))}))
      [:trees "PUT"] (let [name (first args) b (assoc (web/json-body req) :_id name)]
                       (if files? (do (store/put-tree! dir realm name b) (reload! srv realm))
                           (do (swap! tenant assoc-in [:realms realm :trees name] b) (persist! srv realm :tree name)))
                       (web/json 200 (assoc (get-in (now) [:trees name]) :_rev "0")))
      [:nodes "GET"] (if-let [n (get-in t [:nodes (nth args 2)])]
                       (web/json 200 n)
                       (web/error 404 "node not found"))
      [:nodes "PUT"] (let [[type version id] (update args 1 #(or % "1.0"))
                           cfg (web/json-body req)]
                       (if files?
                         (do (store/put-node! dir realm type version id cfg) (reload! srv realm))
                         (do (swap! tenant assoc-in [:realms realm :nodes id]
                                    (assoc cfg :_type (merge {:_id type} (:_type cfg)) :_id id))
                             (persist! srv realm :node id)))
                       (web/json 200 (get-in (now) [:nodes id])))
      [:scripts "GET"] (if-let [id (first args)]
                         (if-let [s (get-in t [:scripts id])]
                           (web/json 200 (store/script-rest s))
                           (web/error 404 "script not found"))
                         (web/json 200 {:result (mapv store/script-rest (vals (:scripts t))) :resultCount (count (:scripts t))}))
      [:scripts "PUT"] (let [id (first args) b (web/json-body req)]
                         (if files?
                           (do (store/put-script! dir realm id b) (reload! srv realm))
                           (do (swap! tenant assoc-in [:realms realm :scripts id] (decode-script (assoc b :_id id)))
                               (persist! srv realm :script id)))
                         (web/json 200 (store/script-rest (get-in (now) [:scripts id]))))
      (web/error 405 (str m " " (name kind))))))

;; ---- routing -------------------------------------------------------------------------------

(defn- outbox-view
  "The mail the outbox shows: all of it in the order it was sent, or with ?to=<address> only what that address got,
  and ?order=newest turned around so $.result[0] is the last mail (a login's OTP)."
  [msgs req]
  (let [to (web/param req "to")
        msgs (cond->> msgs to (filter #(= to (:to %))))]
    (vec (if (= "newest" (web/param req "order")) (reverse msgs) msgs))))

(def ^:private routes
  (let [pre "^/am/json(?:/realms/root/realms/([^/]+))?/"
        tre (str pre "realm-config/authentication/authenticationtrees/")]
    [[#"^/am/json/serverinfo/([^/]+)$" :am :serverinfo]
     [(re-pattern (str pre "authenticate$")) :journeys :authenticate]
     [(re-pattern (str pre "sessions/?$")) :am :sessions]
     [(re-pattern (str pre "users/?$")) :am :users]
     [(re-pattern (str tre "trees(?:/([^/]+))?$")) :journeys :trees]
     [(re-pattern (str tre "nodes/([^/]+)(?:/([0-9.]+))?/([^/]+)$")) :journeys :nodes]
     [(re-pattern (str pre "realm-config/(federation/circlesoftrust|saml2|services/SocialIdentityProviders)$")) :journeys :empty]
     [(re-pattern (str pre "scripts(?:/([^/]+))?$")) :journeys :scripts]
     [#"^/am/oauth2(?:/realms/root/realms/([^/]+))?/(.+)$" :oauth :oauth]
     [#"^/am/XUI/?$" :am :login-page]
     [#"^/am/UI/Logout$" :am :ui-logout]
     [#"^/$" :am :home]
     [#"^/openidm/managed/([^/]+)(?:/([^/]+))?$" :idm :idm]
     [#"^/openidm/endpoint/([^/]+)(?:/(.+))?$" :idm :endpoint]
     [#"^/openidm/policy/managed/([^/]+)(?:/([^/]+))?$" :idm :policy]
     [#"^/openidm/system/([^/]+)/([^/]+)(?:/([^/]+))?$" :idm :system]
     [#"^/openidm/recon$" :idm :recon]
     [#"^/openidm/config(?:/(.+))?$" :idm :config]
     [#"^/openidm/system$" :idm :system-actions]
     [#"^/sling/sync$" :am :sync-log]
     [#"^/sling/outbox$" :am :outbox]
     [#"^/environment/(variables|secrets)(?:/([^/]+))?$" :esv :env]]))

(def ^:private realm-kinds #{:authenticate :sessions :users :trees :nodes :scripts :oauth})

(defn handle
  "One request map in, one response map out. Exposed so tests can skip the socket."
  [{:keys [realm opts tenant] :as srv} req]
  (let [hit (some (fn [[re module kind]] (when-let [m (re-matches re (:path req))] [module kind m])) routes)]
    (cond
      (ui/path? (:path req)) (ui/handle srv req)
      (not hit) (web/error 404 (str "no route " (:path req)))
      :else
      (let [[module kind m] hit
            asked (when (realm-kinds kind) (second m))
            r (if (and asked (not= asked "root")) asked realm)]
        (cond
          (not ((:modules opts) module))
          (web/error 404 (str (:path req) " belongs to module " (name module) ", which is off in this run"))

          (not (contains? (:realms @tenant) r))
          (web/error 404 (str "realm " r " is not loaded; loaded: " (str/join ", " (sort (keys (:realms @tenant))))))

          :else
          (case kind
            :serverinfo (if-let [i (am/serverinfo srv (second m))] (web/json 200 i) (web/error 404 "no such serverinfo"))
            :authenticate (authenticate srv req r)
            :sessions (am/sessions srv req r)
            :users (am/users srv req r)
            (:trees :nodes :scripts) (if (allowed? srv req "fr:am:*")
                                       (manage srv req r kind (vec (drop 2 m)))
                                       (deny srv req))
            :oauth (oauth/handle srv req (or (second m) (web/param req "realm") "root") (nth m 2))
            :login-page (am/login-page @tenant (web/param req "realm") (web/param req "authIndexValue"))
            :home (web/redirect "/am/XUI/")
            :ui-logout (am/ui-logout srv req)
            ;; what a journey export also reads; this tenant has none of them
            :empty (if (allowed? srv req "fr:am:*") (web/json 200 {:result [] :resultCount 0}) (deny srv req))
            :policy (if (openidm-allowed? srv req)
                      (openidm/handle-policy (:openidm srv) req (nth m 1) (nth m 2))
                      (deny srv req))
            :idm (if (openidm-allowed? srv req)
                   (openidm/handle-managed (:openidm srv) (idm-context srv req realm) req (nth m 1) (nth m 2))
                   (deny srv req))
            ;; end users call custom endpoints too, with their session; the script decides
            :endpoint (if (openidm-allowed? srv req)
                        (openidm/handle-endpoint (:openidm srv) (idm-context srv req realm) req (nth m 1) (nth m 2))
                        (deny srv req))
            :system (if (openidm-allowed? srv req)
                      (openidm/handle-managed (:openidm srv) (idm-context srv req realm) req
                                              (str "system/" (nth m 1) "/" (nth m 2)) (nth m 3))
                      (deny srv req))
            :recon (if (openidm-allowed? srv req)
                     (try (web/json 200 (openidm/recon (:openidm srv) (idm-context srv req realm) (web/param req "mapping")))
                          (catch clojure.lang.ExceptionInfo e (web/error (or (:code (ex-data e)) 400) (ex-message e))))
                     (deny srv req))
            :config (if (openidm-allowed? srv req)
                      (let [r (openidm/handle-config (:openidm srv) req (second m))]
                        (when (and (= "PUT" (:method req)) (= 200 (:status r))) (persist! srv realm :config (second m)))
                        r)
                      (deny srv req))
            ;; Someone asks after the connector servers; this tenant has none connected
            :system-actions (if (allowed? srv req "fr:idm:*") (web/json 200 {:openicf []}) (deny srv req))
            :sync-log (web/json 200 {:result @(:sync-log (:openidm srv)) :links @(:links (:openidm srv))})
            :outbox (if (= "DELETE" (:method req))
                      (do (reset! (get-in @(:tenant srv) [:services :outbox]) []) (web/json 200 {:result []}))
                      (web/json 200 {:result (outbox-view @(get-in @(:tenant srv) [:services :outbox]) req)}))
            :env (if (allowed? srv req "fr:idc:esv:*")
                   (let [r (am/environment (:tenant srv) req (nth m 1) (nth m 2))]
                     (when (and (= "variables" (nth m 1)) (#{"PUT" "DELETE"} (:method req)) (= 200 (:status r)))
                       (persist! srv realm :variable (nth m 2)))
                     r)
                   (deny srv req))))))))

;; ---- CORS ----------------------------------------------------------------------------------

(defn- exported-origins
  "The origins the export's CORS config accepts, wherever it lists them."
  [t]
  (set (for [x (tree-seq coll? #(if (map? %) (vals %) %) (:cors t))
             :when (and (map? x) (not= false (:enabled x)))
             k [:acceptedOrigins :allowedOrigins]
             :let [v (get x k)]
             o (if (string? v) (str/split v #"\s*,\s*") v)]
         o)))

(defn- origin-allowed?
  "An SPA's origin may call with credentials: those the export accepts, and those in
  :cors-origins or, by default, any page served from localhost / 127.0.0.1, which is where a
  developer's SPA runs."
  [{:keys [opts tenant]} origin]
  (when origin
    (let [exported (exported-origins @tenant)]
      (or (contains? exported origin)
          (contains? exported "*")
          (if-let [allowed (:cors-origins opts)]
            (contains? (set allowed) origin)
            (boolean (re-matches #"https?://(localhost|127\.0\.0\.1)(:\d+)?" origin)))))))

(defn with-cors
  "Answer preflights and add the CORS headers a browser needs for fetch(..., {credentials: 'include'})."
  [srv req respond]
  (let [origin (web/header req "origin")
        ok? (origin-allowed? srv origin)
        headers (when ok? {"Access-Control-Allow-Origin" origin "Access-Control-Allow-Credentials" "true"
                           "Vary" "Origin" "Access-Control-Expose-Headers" "Location, Content-Type"})]
    (if (and (= "OPTIONS" (:method req)) (web/header req "access-control-request-method"))
      {:status (if ok? 204 403) :body ""
       :headers (merge headers (when ok? {"Access-Control-Allow-Methods" "GET, POST, PUT, PATCH, DELETE, OPTIONS"
                                          "Access-Control-Allow-Headers" (or (web/header req "access-control-request-headers") "*")
                                          "Access-Control-Max-Age" "600"}))}
      (update (respond) :headers merge headers))))

;; ---- the socket ----------------------------------------------------------------------------

(defn- ->request [^HttpExchange ex]
  (let [uri (.getRequestURI ex)]
    {:method (.getRequestMethod ex)
     :path (.getPath uri)
     :query (web/decode-form (.getRawQuery uri))
     :headers (into {} (for [[k vs] (.getRequestHeaders ex)] [(str/lower-case k) (vec vs)]))
     :body (slurp (.getRequestBody ex))
     :local? (.isLoopbackAddress (.getAddress (.getRemoteAddress ex)))}))

(defn- send! [^HttpExchange ex {:keys [status headers body]}]
  (let [bytes (.getBytes ^String (if (string? body) body (json/generate-string body)) "UTF-8")
        hs (.getResponseHeaders ex)]
    (doseq [[k v] headers, x (if (sequential? v) v [v])] (.add hs k (str x)))
    (.sendResponseHeaders ex status (if (zero? (count bytes)) -1 (count bytes)))
    (with-open [o (.getResponseBody ex)] (.write o bytes))))

(defn- seed-users!
  "Every :users entry as a user of its :realm (else the default one; attributes flattened, :managed
  merged in). One already there keeps what else it got since, and takes what the file says."
  [store services default-realm]
  (doseq [[name {:keys [password attrs realm]}] (:users services)
          :let [realm (or realm default-realm)
                type (str realm "_user")
                old (idm/find-by store type :userName name)
                id (or (:_id old) (str (UUID/nameUUIDFromBytes (.getBytes (str realm "/" name) "UTF-8"))))]]
    (idm/create! store type
                 (merge {:accountStatus "active"}
                        old
                        {:_id id :userName name :password password}
                        (update-vals (update-keys attrs keyword) #(if (and (sequential? %) (= 1 (count %))) (first %) %))
                        (get-in services [:managed name])))))

(defn- seed-identities
  "The IDM store at start: the users, and :idm from services.edn as given."
  [services default-realm]
  (let [store (atom {})]
    (seed-users! store services default-realm)
    (doseq [[type objs] (:idm services), o objs] (idm/create! store type o))
    store))

(defn- add-local
  "services.edn on top of what the source gave: :esv, :secrets, :clients and :connectors entry by
  entry, the rest whole."
  [services local]
  (reduce (fn [m k] (if (or (k services) (k local)) (assoc m k (merge (k services) (k local))) m))
          (merge services local)
          [:esv :secrets :clients :connectors]))

(defn- load-realms
  "The tenant from the source the options name, `asked` realms (\"alpha,bravo\") or all it has."
  [{:keys [dir frodo fr-config]} asked local]
  (let [[found load-one] (cond
                           fr-config [(frconfig/realms fr-config) #(frconfig/load-tenant fr-config % local)]
                           frodo [(frodo/realms frodo) #(frodo/load-tenant frodo %)]
                           :else [(store/realms dir) #(store/load-tenant dir %)])
        asked (when asked (vec (remove str/blank? (str/split asked #","))))
        missing (when (seq found) (seq (remove (set found) asked)))
        _ (when missing
            (throw (ex-info (str "no realm " (str/join ", " missing) " here; found " (str/join ", " found)) {})))
        realms (or (seq asked) (seq found) ["alpha"])]
    (store/assemble (into (array-map) (for [r realms] [r (load-one r)]))
                    (or (some #{"alpha"} realms) (first realms)))))

(defn- log-load
  "Received and unreceived items."
  [{:keys [realms services load-notes] :as t}]
  (doseq [[r {:keys [trees scripts clients]}] (sort-by key realms)]
    (log/line services "load" (str r ":") (count trees) "journeys," (count scripts) "scripts," (count clients) "clients"))
  (log/line services "load" (count (:managed-schemas t)) "managed objects," (count (:idm-endpoints t)) "endpoints,"
            (count (:mappings t)) "mappings," (count (:email-templates t)) "email templates," (count (:esv services)) "ESVs")
  (when-let [s (seq (:skipped load-notes))] (log/line services "load" "not read:" (str/join ", " s)))
  (when-let [s (seq (:missing load-notes))] (log/line services "load" "no value for:" (str/join ", " s))))

(defn- load-config
  "The tenant as its sources say it is now: the source folder, with the services file and the
  overrides on top."
  [{:keys [services overrides realm] :as source}]
  (let [local (overrides/apply-to (if services (edn/read-string (slurp services)) {})
                                  (overrides/read-file overrides))]
    (update (load-realms source realm local) :services add-local local)))

(defn reread!
  "Load the tenant from its sources again. Sessions, tokens and users signed up since stay."
  [{:keys [tenant idm source runtime openidm]}]
  (locking tenant
    (let [t (update (load-config source) :services merge runtime)]
      (seed-users! idm (:services t) (:realm runtime))
      (reset! (:connectors openidm) {})
      (reset! tenant t)
      (log-load t)
      nil)))

(defn change!
  "Set entry `k` of overrides `section` to `v` (nil takes it out) and reread; without a section,
  only reread."
  [srv section k v]
  (when section
    (if-let [path (get-in srv [:source :overrides])]
      (overrides/change! path section k v)
      (throw (ex-info "this server was started without an overrides file" {}))))
  (reread! srv))

(defn- fingerprint
  "Changes when a source file does."
  [{:keys [dir frodo fr-config services overrides]}]
  (hash (vec (for [root [(or fr-config frodo dir) services overrides]
                   :when root
                   ^File f (file-seq (io/file root))
                   :when (and (.isFile f) (not (str/includes? (str f) "/.git/")))]
               [(str f) (.lastModified f) (.length f)]))))

(defn watch!
  "Reread when a source file changes, so a script saved in the IDE is the one that runs next."
  [{:keys [source tenant] :as srv}]
  (doto (Thread. (fn []
                   (try
                     (loop [seen (fingerprint source)]
                       (Thread/sleep 1000)
                       (let [now (fingerprint source)]
                         (when (not= now seen)
                           (try (reread! srv)
                                (catch Throwable e
                                  ;; a half saved file: what ran before keeps running
                                  (log/line (:services @tenant) "error" "reread:" (ex-message e)))))
                         (recur now)))
                     (catch InterruptedException _))))
    (.setDaemon true)
    (.start)))

(defn start!
  "Start the fake tenant. opts:
    :port 8080 (0 = any)  :bind \"127.0.0.1\" (0.0.0.0 for containers; set :public-url to what they see)
    :dir \"tenant\"  :realm nil (realms to load, \"alpha,bravo\"; nil = all found)
    :frodo nil (a Frodo export to load instead)  :fr-config nil (a fr-config-manager folder instead)
    :log nil (function of one line, see sling.log; -main prints)
    :services nil (path of a services.edn to use instead of <dir>/services.edn)
    :overrides nil (path of the file the debug page writes, see sling.overrides)
    :modules all-modules  :public-url \"http://127.0.0.1:<port>\"  :token-format :jwt | :opaque
    :cookie-name \"iPlanetDirectoryPro\"  :dev-token \"local-dev\"  :access-ttl 3600
    :cors-origins nil (SPA origins allowed to call with credentials; default any localhost page)
    :write false (with :frodo: PUTs go back into the export's files, see sling.frodowrite)
  Returns the server map (atoms :tenant :sessions :sso :tokens :codes :idm); stop with (stop! it)."
  [{:keys [port bind dir realm frodo fr-config services log] :or {port 8080 bind "127.0.0.1" dir "tenant"} :as o}]
  (when (and fr-config (:write o))
    (throw (ex-info "--write is for Frodo exports; a fr-config folder is read only" {})))
  (let [source {:dir dir :frodo frodo :fr-config fr-config :realm realm :services services :overrides (:overrides o)}
        t (load-config source)
        default-realm (:realm t)
        http (HttpServer/create (InetSocketAddress. ^String bind (int port)) 0)
        port (.getPort (.getAddress http))
        opts (merge {:modules all-modules :public-url (str "http://127.0.0.1:" port) :token-format :jwt
                     :cookie-name "iPlanetDirectoryPro" :dev-token "local-dev"}
                    (dissoc o :port :bind :dir :realm :services :log :overrides))
        ;; how a script's call to this tenant's own URL gets here
        self {:public (:public-url opts)
              :local (str "http://" (if (= "0.0.0.0" bind) "127.0.0.1" bind) ":" port)}
        idm (seed-identities (:services t) default-realm)
        tenant (atom t)
        env {:tenant tenant :idm idm :links (atom {}) :sync-log (atom []) :connectors (atom {})}
        internal {:security {:authenticationId "sling" :authorization {:id "sling" :component "internal/user"
                                                                             :roles ["internal/role/openidm-admin"]}}}
        ;; what the services of a running tenant have beyond its sources; it outlives a reread
        runtime {:idm idm :realm default-realm :outbox (atom []) :public-url (:public-url opts)
                 :self self :log log :events (log/new-events)
                 :openidm (fn [op args] (openidm/dispatch env internal 0 op args))}
        _ (swap! tenant update :services merge runtime)
        _ (log-load @tenant)
        srv {:tenant tenant :openidm env
             :files (when (and frodo (:write o))
                      (into {} (for [r (keys (:realms t))] [r (atom (frodo/provenance frodo r))])))
             :sessions (atom {}) :sso (atom {}) :tokens (atom {}) :codes (atom {}) :idm idm
             :key (jwt/new-key) :dir (when-not (or frodo fr-config) dir) :realm default-realm :opts opts
             :source source :runtime runtime :history (atom {:n 0})}
        srv (assoc srv :change (partial change! srv) :retry (partial retry srv) :sign-in (partial sign-in srv))
        requests (atom 0)
        ;; one thread per request: a script may call the tenant while the tenant runs it
        executor (Executors/newCachedThreadPool)]
    (.createContext http "/" (reify HttpHandler
                               (handle [_ ex]
                                 (let [started (System/nanoTime)
                                       req (->request ex)
                                       quiet? (ui/quiet? (:path req))]
                                   (binding [log/*request* (when-not quiet? (swap! requests inc))]
                                     (let [res (try (with-cors srv req #(handle srv req))
                                                    (catch Throwable e
                                                      (log/line (:services @tenant) "error" (str e))
                                                      (web/error 500 (str e))))]
                                       (when-not quiet?
                                         (log/event (:services @tenant) "request"
                                                    (-> (select-keys req [:method :path :query :body])
                                                        (assoc :status (:status res) :response (:body res)))
                                                    (:method req) (:path req) (:status res)
                                                    (str (quot (- (System/nanoTime) started) 1000000) "ms")))
                                       (send! ex res)))))))
    (.setExecutor http executor)
    (.start http)
    (assoc srv :server http :executor executor :port port)))

(defn stop! [{:keys [server executor]}]
  (.stop ^HttpServer server 0)
  (.shutdown ^ExecutorService executor))

(defn- cli-opts
  "--port 8080 --bind 127.0.0.1 --dir tenant --frodo <export> --fr-config <folder> --services <edn> --modules oauth,idm --realm alpha,bravo
  --token-format jwt|opaque --public-url <url> --cookie-name <name> --cors-origins <o1,o2> --write true
  --debug <port, 0 = no debugger> --overrides <edn>; bare args are port then dir."
  [args]
  (loop [[a b & more :as as] args o {} bare []]
    (cond
      (empty? as) (cond-> o (first bare) (assoc :port (first bare)) (second bare) (assoc :dir (second bare)))
      (str/starts-with? a "--") (recur more (assoc o (keyword (subs a 2)) b) bare)
      :else (recur (rest as) o (conj bare a)))))

(defn options
  "The command line as `start!` takes it."
  [args]
  (let [{:keys [port modules token-format cors-origins write debug] :as o} (cli-opts args)]
    (cond-> o
      port (assoc :port (Integer/parseInt port))
      debug (assoc :debug (Integer/parseInt debug))
      cors-origins (assoc :cors-origins (str/split cors-origins #","))
      write (assoc :write (= "true" write))
      modules (assoc :modules (set (map keyword (str/split modules #","))))
      token-format (assoc :token-format (keyword token-format)))))

(defn- free? [port]
  (try (with-open [s (ServerSocket.)]
         (.bind s (InetSocketAddress. "127.0.0.1" (int port)))
         true)
       (catch java.io.IOException _ false)))

(defonce ^{:doc "The server `-main` started, for the REPL (sling.dev)."} running (atom nil))

(defn- serve-repl!
  "An nREPL into this process, on a free port of 127.0.0.1. .nrepl-port names it when no other
  REPL already claimed that file."
  []
  (let [port (:port (nrepl/start-server :bind "127.0.0.1" :port 0))
        f (io/file ".nrepl-port")]
    (when-not (.exists f)
      ;; a directory nobody may write to (a container) costs the file, not the server
      (try (spit f port) (.deleteOnExit f) (catch java.io.IOException _)))
    port))

(defn -main [& args]
  (let [{:keys [port debug] :or {port 8080 debug 9229} :as o} (options args)
        debug (cond (zero? debug) nil
                    (free? debug) (reset! script/debug-port debug)
                    :else (println "debugger: port" debug "is busy, no breakpoints in this run (--debug <port>)"))
        s (start! (assoc o :port port :log println
                         :overrides (or (:overrides o) "local/overrides.edn") :debug debug))]
    (println "sling fake tenant on" (get-in s [:opts :public-url])
             (cond (:frodo o) (str "frodo export " (:frodo o))
                   (:fr-config o) (str "fr-config " (:fr-config o))
                   :else (str "dir " (:dir s)))
             "modules" (str/join "," (sort (map name (get-in s [:opts :modules])))))
    ;; built now, not at the first script, so an IDE can attach before sign-in
    (when debug @script/engine)
    (reset! running s)
    (watch! s)
    (println (str "page      http://localhost:" (:port s) "/sling/ui"))
    (when debug (println (str "debugger  127.0.0.1:" debug)))
    (println (str "repl      127.0.0.1:" (serve-repl!)))
    @(promise)))
