(ns sling.oauthscript
  "The realm's OAuth2 scripts: access token modification and OIDC claims.

  Which script runs comes from the OAuth2 provider service (realms/<r>/services/oauth-oidc.json in
  the export), unless the client overrides the provider. Neither set means nothing runs and tokens
  are the platform's defaults. A script that throws fails the request with the OAuth2 error its
  exception stands for."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [sling.engine :as engine]
            [sling.log :as log]
            [sling.script :as script]))

(def ^:private prelude (delay (slurp (io/resource "sling/oauth.js"))))

(defn- v
  "Exports wrap some values as {:inherited false :value x}; take x either way."
  [x] (if (and (map? x) (contains? x :value)) (:value x) x))

(defn setting
  "The value of `k` wherever the service JSON keeps it (the sections differ between versions)."
  [config k]
  (some (fn [x] (when (and (map? x) (contains? x k)) (v (get x k))))
        (tree-seq coll? #(if (map? %) (vals %) %) config)))

(defn- script-id [id] (when-not (contains? #{nil "" "[Empty]"} id) id))

(defn provider
  "What tenant `t` has configured for `client`: {:access-token-script id :oidc-claims-script id
  :claims-in-id-token bool}, or nil when the realm has no OAuth2 provider export."
  [t client]
  (let [service (:oauth2 t)
        override (get-in client [:config :overrideOAuth2ClientConfig])
        override (when (v (:providerOverridesEnabled override)) override)
        pick (fn [k type-key]
               (or (when (not= "PROVIDER" (v (type-key override))) (script-id (v (k override))))
                   (script-id (setting service k))))]
    (when (or service override)
      {:access-token-script (pick :accessTokenModificationScript :accessTokenModificationPluginType)
       :oidc-claims-script (pick :oidcClaimsScript :oidcClaimsPluginType)
       :claims-in-id-token (boolean (setting service :alwaysAddClaimsToToken))})))

(defn login-url
  "The custom login URL template of the client when it overrides the provider, else the
  provider's, else nil."
  [t client]
  (let [override (get-in client [:config :overrideOAuth2ClientConfig])]
    (or (when (v (:providerOverridesEnabled override)) (not-empty (v (:customLoginUrlTemplate override))))
        (not-empty (setting (:oauth2 t) :customLoginUrlTemplate)))))

(defn- client-properties [client]
  (let [custom (v (get-in client [:config :advancedOAuth2ClientConfig :customProperties]))]
    {:clientId (:id client) :allowedGrantTypes (:grant-types client) :allowedScopes (:scopes client)
     :allowedResponseTypes (vec (v (get-in client [:config :advancedOAuth2ClientConfig :responseTypes])))
     :customProperties (into {} (for [p custom :let [[_ k value] (re-matches #"([^=]+)=(.*)" (str p))] :when k]
                                  [k value]))}))

(defn- failure
  "The script's exception as {:status :error :description}: the message says which OAuth2 error."
  [message]
  (if-let [[_ code text] (re-find #"(invalid_request|invalid_scope): (.*)" message)]
    {:status 400 :error code :description text}
    {:status 500 :error "server_error" :description message}))

(defn- run
  "Run script `id` of tenant `t` for the request in `ctx`, returning the value of `return`, or
  {:failed {...}}."
  [t id {:keys [token user username session session-id client request claims]} return]
  (if-let [{:keys [source meta file]} (get (:scripts t) id)]
    (let [data {:token token :user user :username username :session session :sessionId session-id
                :client (client-properties client) :claims (or claims {})
                :request (or request {:requestUri "" :requestParams {}})}
          r (script/run-script source {}
                               (assoc (:services t) :libraries (engine/libraries t))
                               {:legacy (= "1.0" (:evaluatorVersion meta)) :name (:name meta) :file file
                                :prelude-js (str @prelude "(" (json/generate-string data) ");")
                                :return return})]
      (doseq [{:keys [level message]} (:logs r)]
        (log/line (:services t) "script" (:name meta) level message))
      (cond
        (= "GROOVY" (:language meta))
        {:failed (failure (str "script " (pr-str (:name meta)) " is Groovy, which sling does not run"))}
        (:error r) (do (log/line (:services t) "script" (:name meta) "error" (:error r))
                       {:failed (failure (:error r))})
        :else {:value (:value r)}))
    {:failed (failure (str "the configured OAuth2 script " id " is not in this realm's scripts"))}))

(defn modify-token
  "What the access token modification script does to a token about to be issued:
  {:fields {} :extra {} :expiry secs|nil}, or {:failed {...}}. :fields go into the token, :extra
  into the token response only."
  [t id ctx]
  (let [{:keys [value failed]} (run t id ctx "__oauth.token()")]
    (if failed {:failed failed} value)))

(defn claims
  "The claims the OIDC claims script computes: {:claims {}} or {:failed {...}}."
  [t id ctx]
  (let [{:keys [value failed]} (run t id ctx "__oauth.claims(__completion)")]
    (if failed {:failed failed} {:claims (or value {})})))
