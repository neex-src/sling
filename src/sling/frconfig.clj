(ns sling.frconfig
  "Read one environment folder of a fr-config-manager repository (the one that holds realms/,
  managed-objects/ and .env) as the tenant, so the config pushed to Ping is what runs here.

    realms/<r>/journeys/<j>/<j>.json, nodes/**           trees and node configs
    realms/<r>/scripts/scripts-config, scripts-content   scripts
    realms/<r>/realm-config/agents                       OAuth2 clients, trusted JWT issuers
    realms/<r>/realm-config/authentication.json          the realm's default journey
    realms/<r>/services/oauth-oidc, session, validation  token scripts and lifetimes, session
                                                         lifetimes, allowed goto URLs
    realms/<r>/themes/<name>                             look of the login page
    managed-objects, endpoints, sync/mappings, email-templates   with their script and text files
    esvs/variables, esvs/secrets                         ESVs
    realms/<r>/password-policy, access-config, cors      enforced (sling.policy, .access)
    sync/connectors, sync/rcs, audit, email-provider, kba, locales, org-privileges,
    terms-conditions, ui                                 served by /openidm/config

  `load-tenant` returns the same flat map per realm as sling.frodo/load-tenant, plus
  :load-notes {:skipped [folder] :missing [name]}: what was not read and what had no value."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.walk :as walk])
  (:import (java.io File)
           (java.util Base64)))

;; ---- files ---------------------------------------------------------------------------------

(defn- children [dir] (sort-by #(.getName ^File %) (.listFiles (io/file dir))))
(defn- subdirs [dir] (filter #(.isDirectory ^File %) (children dir)))
(defn- json? [^File f] (and (.isFile f) (str/ends-with? (.getName f) ".json")))
(defn- json-files [dir] (filter json? (children dir)))
(defn- read-json [f] (json/parse-string (slurp f) true))

(defn folder?
  "Whether `root` is laid out by fr-config-manager."
  [root]
  (.isDirectory (io/file root "realms")))

(defn realms [root] (mapv #(.getName ^File %) (subdirs (io/file root "realms"))))

;; ---- placeholders --------------------------------------------------------------------------

(def ^:private env-line
  #"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.]*)[ \t]*=[ \t]*(?:\"([^\"\\]*+(?:\\.[^\"\\]*+)*+)\"|'([^']*+)'|([^\r\n]*))")

(defn- dotenv [root]
  (let [f (io/file root ".env")]
    (into {} (for [[_ k double-quoted single-quoted bare] (when (.isFile f) (re-seq env-line (slurp f)))]
               [k (cond double-quoted (str/replace double-quoted "\\n" "\n")
                        single-quoted single-quoted
                        :else (str/trim (str/replace bare #"(^|\s)#.*$" "")))]))))

(defn- b64 [^String s] (.encodeToString (Base64/getEncoder) (.getBytes s "UTF-8")))

(defn- fill
  "${NAME} in a file's text, as fr-config-push does it: the value of NAME, base64 when `encode?`
  unless written ${BASE64:NAME}; an escaped \\\\${ stays ${. A name without a value stays as it is."
  [text {:keys [env missing]} encode?]
  (str/replace text #"(\\\\)?\$\{(BASE64:)?([^}]*)\}"
               (fn [[all escaped encoded name]]
                 (cond
                   escaped (subs all 2)
                   (env name) (cond-> (env name) (and encode? (not encoded)) b64)
                   :else (do (swap! missing conj name) all)))))

(def ^:private typed
  {:$string str
   :$bool #(= "true" (str %))
   :$int #(parse-long (str %))
   :$number #(parse-double (str %))
   :$list #(str/split (str %) #",")
   :$array #(json/parse-string (str %) true)
   :$object #(json/parse-string (str %) true)})

(defn- resolve-esvs
  "What a tenant does at restart: &{esv.x} in configuration takes the ESV's value (&{esv.x|y}
  takes y when there is none), and {\"$int\" \"&{..}\"} and its kind get their type."
  [{:keys [esvs missing]} x]
  (walk/postwalk
   (fn [v]
     (cond
       (string? v) (str/replace v #"&\{([^}|]+)(?:\|([^}]*))?\}"
                                (fn [[all k fallback]]
                                  (str (or (get esvs k) fallback (do (swap! missing conj k) all)))))
       (and (map? v) (= 1 (count v)) (typed (key (first v))))
       (let [[k s] (first v)]
         (if (and (string? s) (str/includes? s "&{")) v ((typed k) s)))
       :else v))
   x))

(defn- inline
  "fr-config moves scripts and texts into files beside the JSON and leaves {:file name}: put them
  back. A script becomes {:source ..}, a text (mail body, CSS, terms) the string itself."
  [dir x]
  (walk/postwalk
   (fn [v]
     (let [f (when (and (map? v) (string? (:file v))) (io/file dir (:file v)))]
       (cond
         (not (and f (.isFile f))) v
         ;; the file rides along as metadata, for the debugger, and never shows in the config
         (:type v) (-> v (dissoc :file) (assoc :source (slurp f)) (vary-meta assoc :script-file (str f)))
         (= [:file] (keys v)) (slurp f)
         :else v)))
   x))

(defn- config
  "One JSON file as it runs: ESVs resolved, then the neighbour files put back (those stay as written)."
  [ctx ^File f]
  (inline (.getParentFile f) (resolve-esvs ctx (read-json f))))

;; ---- ESVs ----------------------------------------------------------------------------------

(defn- decode
  "The text of an ESV's base64 value, nil when it has none. One that is not base64 (a ${BASE64:..}
  placeholder expects it encoded already) is noted as missing under `id`."
  [{:keys [missing]} id ^String s]
  (when (and s (not (str/includes? s "${")))
    (try (String. (.decode (Base64/getDecoder) (str/replace s #"\s" "")) "UTF-8")
         (catch IllegalArgumentException _
           (swap! missing conj (str id " (value is not base64)"))
           nil))))

(defn- secret-value [{:keys [valueBase64 versions]}]
  (or valueBase64 (:valueBase64 (last (filter #(= "ENABLED" (:status %)) versions)))))

(defn- esv-files
  "{\"esv.a.b\" value} of a folder of ESV files, those without a value left out."
  [root dir ctx value-of]
  (into {} (for [f (json-files (io/file root dir))
                 :let [m (json/parse-string (fill (slurp f) ctx true) true)
                       v (decode ctx (:_id m) (value-of m))]
                 :when v]
             [(str/replace (:_id m) "-" ".") v])))

;; ---- one realm -----------------------------------------------------------------------------

(defn- agents [dir type ctx]
  (into {} (for [f (json-files (io/file dir "realm-config" "agents" type))
                 :let [a (resolve-esvs ctx (json/parse-string (fill (slurp f) ctx false) true))]]
             [(:_id a) a])))

(def ^:private read-services ["oauth-oidc" "session" "validation"])

(defn- service
  "The config of one AM service of the realm, or nil."
  [dir name ctx]
  (let [f (io/file dir "services" (str name ".json"))]
    (when (.isFile f) (resolve-esvs ctx (read-json f)))))

(defn- realm-part [dir ctx]
  (let [journeys (subdirs (io/file dir "journeys"))
        trees (into {} (for [j journeys, f (json-files j), :let [t (config ctx f)]] [(:_id t) t]))
        nodes (into {} (for [j journeys, f (file-seq (io/file j "nodes")), :when (json? f)
                             :let [n (config ctx f)]]
                         [(:_id n) n]))
        scripts (io/file dir "scripts")
        auth (io/file dir "realm-config" "authentication.json")]
    {:trees trees
     :nodes nodes
     :scripts (into {} (for [f (json-files (io/file scripts "scripts-config"))
                             :let [m (read-json f)
                                   src (some->> (get-in m [:script :file]) (io/file scripts))]]
                         [(:_id m) (cond-> {:meta (dissoc m :script) :source ""}
                                     (some-> src .isFile) (assoc :source (slurp src) :file (str src)))]))
     :clients (agents dir "OAuth2Client" ctx)
     :trusted-issuers (agents dir "TrustedJwtIssuer" ctx)
     :oauth2 (service dir "oauth-oidc" ctx)
     :session-service (service dir "session" ctx)
     :validation-service (service dir "validation" ctx)
     :default-journey (when (.isFile auth)
                        (let [j (get-in (read-json auth) [:core :orgConfig])] (when (trees j) j)))}))

;; ---- the tenant ----------------------------------------------------------------------------

(def ^:private config-folders
  ["sync/connectors" "sync/rcs" "access-config" "audit" "email-provider" "kba" "locales"
   "org-privileges" "terms-conditions" "ui"])

(def ^:private read-folders
  (into #{"realms" "managed-objects" "endpoints" "sync" "email-templates" "esvs" "cors"}
        (remove #(str/includes? % "/") config-folders)))

(defn- other-services
  "Whether the realm has service configs that are not read."
  [realm-dir]
  (let [read (set (map #(str % ".json") read-services))]
    (some #(not (read (.getName ^File %))) (json-files (io/file realm-dir "services")))))

(defn- skipped [root realm-dir]
  (vec (concat (for [d (subdirs root) :let [n (.getName ^File d)] :when (not (read-folders n))] n)
               (for [d (subdirs realm-dir) :let [n (.getName ^File d)]
                     :when (not (#{"journeys" "scripts" "realm-config" "password-policy" "themes"} n))
                     :when (or (not= n "services") (other-services realm-dir))]
                 (str "realms/*/" n)))))

(defn load-tenant
  "The environment folder `root` as the tenant of `realm`. `local` is the services.edn map: its
  :esv and :secrets count when &{..} is resolved, its :env fills ${NAME} before .env does."
  ([root realm] (load-tenant root realm {}))
  ([root realm local]
   (let [file-env (dotenv root)
         missing (atom #{})
         ctx {:env #(or (get (:env local) %) (System/getenv %) (get file-env %)) :missing missing}
         variables (esv-files root "esvs/variables" ctx #(or (:valueBase64 %) (some-> (:value %) b64)))
         secrets (esv-files root "esvs/secrets" ctx secret-value)
         ctx (assoc ctx :esvs (merge variables secrets (:esv local) (:secrets local)))
         realm-dir (io/file root "realms" realm)
         named (fn [dir] (for [d (subdirs (io/file root dir)), f (json-files d)]
                           [(.getName ^File d) (config ctx f)]))
         templates (into {} (named "email-templates"))
         objects (into {} (for [[_ o] (named "managed-objects") :when (:name o)] [(:name o) o]))
         endpoints (into {} (named "endpoints"))
         mappings (vec (map second (named "sync/mappings")))
         idm-config (into {} (for [dir (conj (mapv #(io/file root %) config-folders) (io/file realm-dir "password-policy"))
                                   f (json-files dir)
                                   :let [c (config ctx f)]
                                   :when (:_id c)]
                               [(:_id c) c]))
         themes (vec (for [d (subdirs (io/file realm-dir "themes")), f (json-files d)] (config ctx f)))
         esv-meta (into {} (for [f (json-files (io/file root "esvs/variables"))
                                 :let [m (read-json f)]]
                             [(:_id m) (select-keys m [:description :expressionType])]))
         part (realm-part realm-dir ctx)]
     (merge part
            {:dir (str root) :realm realm
             :managed-schemas objects
             :idm-endpoints endpoints
             :mappings mappings
             :email-templates templates
             :cors (let [f (io/file root "cors" "cors-config.json")] (when (.isFile f) (config ctx f)))
             :idm-config (cond-> (merge idm-config (into {} (for [[n t] templates] [(str "emailTemplate/" n) t])))
                           ;; the config manager splits ui/themerealm into a folder per theme
                           (seq themes) (assoc "ui/themerealm" {:_id "ui/themerealm" :realm {(keyword realm) themes}}))
             :services {:esv variables :secrets secrets :esv-meta esv-meta}
             :load-notes {:skipped (skipped root realm-dir) :missing (vec (sort @missing))}}))))
