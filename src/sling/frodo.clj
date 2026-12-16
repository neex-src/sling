(ns sling.frodo
  "Read a Frodo export as the tenant, so the files a team already keeps in git are what the fake
  runs: `frodo config export -AxD <dir>` (the all-separate layout, realm/root-<realm>/... and
  global/...), or any folder of *.journey.json / *.script.json files, single-file exports included.

    journey/*.journey.json      trees, nodes, innerNodes and (in single-file exports) scripts
    script/*.script.json        metadata; the source is the file:// neighbour, a string or lines
    oauth2.app/*.json           OAuth2 clients (without secrets: those go in services.edn)
    global/variable/*.json      ESVs, seen by scripts as esv.a.b
    global/idm/managed/*.json   managed object schemas and their scripts (onCreate, postUpdate ...)
    global/idm/endpoint/*.json  custom endpoints (inline source, or a file:// neighbour)
    global/emailTemplate/*.json email templates (Email Suspend, external/email sendTemplate)
    global/sync/*.sync.json     sync mappings (also global/mapping/*.mapping.json)

  Also `coverage`: for each journey, which node types and scripts sling can run, which it
  cannot and why, so the cost of a real tenant can be read off its export before writing code."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.walk]
            [sling.device]
            [sling.engine :as engine]
            [sling.frconfig :as frconfig]
            [sling.idmscript :as idmscript]
            [sling.mfa]
            [sling.nodes]
            [sling.script :as script]))

(defn- read-json [f] (json/parse-string (slurp f) true))

(defn- inline-scripts
  "Frodo extracts IDM scripts into files ({:source \"file://onCreate.js\"} next to the JSON);
  put their text back, at any depth."
  [f x]
  (clojure.walk/postwalk
   (fn [v]
     (if (and (map? v) (string? (:source v)) (str/starts-with? (:source v) "file://"))
       (let [g (io/file (.getParentFile f) (subs (:source v) 7))]
         (if (.exists g) (assoc v :source (slurp g)) v))
       v))
   x))

(defn- read-config [f] (inline-scripts f (read-json f)))

(defn- files-ending [dir suffix]
  (->> (file-seq (io/file dir))
       (filter #(and (.isFile %) (str/ends-with? (.getName %) suffix)))
       (sort-by #(.getPath %))))

(defn- in-realm?
  "Keep files of `realm` (and global ones) when the export has realm/ folders; keep all otherwise."
  [root realm f]
  (let [p (str (.relativize (.toPath (io/file root)) (.toPath f)))]
    (or (not (.exists (io/file root "realm")))
        (str/starts-with? p (str "realm/root-" realm "/"))
        (str/starts-with? p "global/"))))

(defn realms
  "The realms an export holds as folders; nil when it has none (a flat export serves any realm)."
  [root]
  (seq (sort (for [d (.listFiles (io/file root "realm"))
                   :let [[_ r] (re-matches #"root-(.+)" (.getName d))]
                   :when r]
               r))))

(defn- source-of
  "Script text from an export: a file:// reference, lines, or (in journey files) a JSON-encoded string."
  [f script]
  (cond
    (and (string? script) (str/starts-with? script "\""))
    (let [v (try (json/parse-string script) (catch Exception _ script))] (if (sequential? v) (str/join "\n" v) v))
    (and (string? script) (str/starts-with? script "file://"))
    (let [g (io/file (.getParentFile f) (subs script 7))] (when (.exists g) (slurp g)))
    (sequential? script) (str/join "\n" script)
    (string? script) script))

(defn- script-entry [f m]
  {:meta (dissoc m :script) :source (or (source-of f (:script m)) "")})

(defn load-tenant
  "The export at `root` as a tenant map, the same shape sling.store/load-tenant returns, plus
  :clients {id export-config}, :managed-schemas {type schema} and :services seeded with the ESVs."
  [root realm]
  (let [keep? #(in-realm? root realm %)
        journeys (for [f (files-ending root ".journey.json") :when (keep? f)
                       [name j] (:trees (read-json f))]
                   [f (clojure.core/name name) j])
        scripts (concat
                 (for [f (files-ending root ".script.json") :when (keep? f)
                       [_ m] (:script (read-json f))]
                   [(:_id m) (script-entry f m)])
                 (for [[f _ j] journeys, [_ m] (:scripts j) :when (:script m)]
                   [(:_id m) (script-entry f m)]))
        esv-meta (for [f (files-ending root ".variable.json") :when (keep? f)
                       [id v] (:variable (read-json f))]
                   [(clojure.core/name id) (select-keys v [:description :expressionType])])
        variables (for [f (files-ending root ".variable.json") :when (keep? f)
                        [id v] (:variable (read-json f))]
                    [(str/replace (clojure.core/name id) "-" ".")
                     (or (:value v) (some-> (:valueBase64 v) (#(String. (.decode (java.util.Base64/getDecoder) ^String %) "UTF-8"))))])]
    {:dir (str root) :realm realm
     :trees (into {} (for [[_ n j] journeys] [n (:tree j)]))
     :nodes (into {} (for [[_ _ j] journeys, k [:nodes :innerNodes], [id cfg] (get j k)]
                       [(clojure.core/name id) cfg]))
     :scripts (into {} scripts)
     :clients (into {} (for [f (files-ending root ".oauth2.app.json") :when (keep? f)
                             [id c] (:application (read-json f))]
                         [(clojure.core/name id) c]))
     :managed-schemas (into {} (for [f (files-ending root ".managed.json") :when (keep? f)
                                     :let [m (read-config f)]
                                     o (or (get-in m [:idm :managed :objects]) (when (:name m) [m])
                                           (some-> (:idm m) vals first :objects))
                                     :when (:name o)]
                                 [(:name o) o]))
     :idm-endpoints (into {} (for [f (files-ending root ".idm.json") :when (keep? f)
                                   [id cfg] (:idm (read-config f))
                                   :let [id (subs (str id) 1)]
                                   :when (str/starts-with? id "endpoint/")]
                               [(subs id 9) (cond-> cfg (and (nil? (:source cfg)) (:file cfg))
                                              (assoc :source (source-of f (str "file://" (:file cfg)))))]))
     :trusted-issuers (into {} (for [f (files-ending root ".trustedJwtIssuer.json") :when (keep? f)
                                     [id t] (:trustedJwtIssuer (read-json f))]
                                 [(clojure.core/name id) t]))
     :mappings (let [named (into {} (for [f (concat (files-ending root ".sync.json") (files-ending root ".mapping.json"))
                                          :when (keep? f)
                                          :let [m (read-config f)
                                                m (if (:idm m) (first (vals (:idm m))) m)]
                                          :when (and (:name m) (:source m))]
                                      [(:name m) m]))]
                 (vec (vals named)))
     :email-templates (into {} (for [f (files-ending root ".emailTemplate.json") :when (keep? f)
                                     [id t] (:emailTemplate (read-json f))]
                                 [(clojure.core/name id) t]))
     :idm-config (into {} (for [f (files-ending root ".idm.json") :when (keep? f)
                                [id cfg] (:idm (read-json f))
                                :let [id (subs (str id) 1)]
                                :when (not (or (str/starts-with? id "endpoint/") (#{"sync" "managed"} id)))]
                            [id cfg]))
     :services {:esv (into {} variables) :esv-meta (into {} esv-meta) :default-journey "Login"}}))

(defn provenance
  "Which file each thing came from, for writing it back: {:tree {name f} :script {id f}
  :endpoint {name f} :managed {name f} :managed-list f :mapping {name f} :mapping-list f
  :config {id f} :variable {id f}}. Scripts embedded in journey files are not listed: the
  journey's own write refreshes them."
  [root realm]
  (let [keep? #(in-realm? root realm %)
        each (fn [suffix] (filter keep? (files-ending root suffix)))]
    {:tree (into {} (for [f (each ".journey.json"), [n _] (:trees (read-json f))] [(name n) f]))
     :embedded (reduce (fn [m [sid n]] (update m sid (fnil conj #{}) n)) {}
                       (for [f (each ".journey.json"), [n j] (:trees (read-json f)), [_ s] (:scripts j) :when (:script s)]
                         [(:_id s) (name n)]))
     :script (into {} (for [f (each ".script.json"), [_ m] (:script (read-json f))] [(:_id m) f]))
     :endpoint (into {} (for [f (each ".idm.json"), [id _] (:idm (read-json f))
                              :let [id (subs (str id) 1)] :when (str/starts-with? id "endpoint/")]
                          [(subs id 9) f]))
     :managed (into {} (for [f (each ".managed.json") :let [m (read-json f)] :when (:name m)] [(:name m) f]))
     :managed-list (first (for [f (each ".idm.json") :when (get-in (read-json f) [:idm :managed])] f))
     :mapping (into {} (for [f (concat (each ".sync.json") (each ".mapping.json"))
                             :let [m (read-json f) m (if (:idm m) (first (vals (:idm m))) m)]
                             :when (:name m)]
                         [(:name m) f]))
     :mapping-list (first (for [f (each ".idm.json") :when (get-in (read-json f) [:idm :sync])] f))
     :config (into {} (for [f (each ".idm.json"), [id _] (:idm (read-json f))
                            :let [id (subs (str id) 1)]
                            :when (not (or (str/starts-with? id "endpoint/") (#{"sync" "managed"} id)))]
                        [id f]))
     :variable (into {} (for [f (each ".variable.json"), [id _] (:variable (read-json f))] [(name id) f]))}))

;; ---- coverage ------------------------------------------------------------------------------

(def ^:private implemented
  (delay (set (remove #{:default} (keys (methods engine/run-node))))))

(def built-in #{"InnerTreeEvaluatorNode"})

(def ^:private java-class
  "A class named in a script: lower case packages, then the first capitalised segment (what follows
  it, as in java.lang.Boolean.TRUE, is a member)."
  #"\b(?:org|javax|com|java)(?:\.[a-z]\w*)+\.[A-Z]\w*")

(defn- unmodelled [source]
  (vec (sort (distinct (remove @script/java-classes (re-seq java-class source))))))

(defn- calls
  "Dotted calls in `source` on the bindings named in `roots`, leaving out a name the script declares
  itself."
  [source roots]
  (let [own (set (map second (re-seq #"\b(?:var|let|const|function)\s+(\w+)" source)))
        call (re-pattern (str "(?<![\\w.])((?:" (str/join "|" (remove own roots)) ")(?:\\.[a-zA-Z_]\\w*)+)\\s*\\("))]
    (vec (sort (distinct (map second (re-seq call source)))))))

(def ^:private script-bindings
  ["nodeState" "sharedState" "transientState" "callbacksBuilder" "callbacks" "action" "httpClient" "openidm"
   "idRepository" "systemEnv" "requestHeaders" "requestParameters" "requestCookies" "existingSession" "logger"
   "secrets" "utils" "jwtAssertion" "jwtValidator"])

(def ^:private legacy-marks
  [[#"\boutcome\s*=" "assigns `outcome` (legacy)"]
   [#"\bsharedState\b" "uses sharedState (legacy)"]
   [#"\btransientState\b" "uses transientState (legacy)"]
   [#"JavaImporter|Packages\.|\borg\.forgerock\.|\bjavax\." "uses Java classes"]])

(defn- script-report [t id]
  (if-let [{:keys [meta source]} (get-in t [:scripts id])]
    (let [legacy (for [[re why] legacy-marks :when (re-find re source)] why)
          libraries (into #{} (keep #(when (= "LIBRARY" (:context (:meta %))) (:name (:meta %))))
                          (vals (:scripts t)))
          no-library (remove libraries (distinct (map second (re-seq #"\brequire\(\s*[\"']([^\"']+)[\"']" source))))
          unknown (let [used (calls source script-bindings)]
                    (when (seq used) (script/missing-methods used (= "1.0" (:evaluatorVersion meta)))))
          bindings (sort (distinct (map second (re-seq #"\b(nodeState|callbacksBuilder|callbacks|action|httpClient|openidm|idRepository|systemEnv|requestHeaders|requestParameters|requestCookies|existingSession|logger|secrets|utils|jwtAssertion|jwtValidator|resumedFromSuspend|cookieName|realm|scriptName|require)\b" source))))]
      {:script (:name meta) :id id :language (:language meta) :evaluatorVersion (:evaluatorVersion meta)
       :bindings (vec bindings)
       :legacy? (= "1.0" (:evaluatorVersion meta))
       :java-classes (vec (sort (distinct (re-seq java-class source))))
       :missing-methods (vec unknown)
       :runs? (and (= "JAVASCRIPT" (:language meta)) (empty? no-library) (empty? unknown))
       :why (vec (concat (when (not= "JAVASCRIPT" (:language meta)) [(str "language " (:language meta))])
                         (for [l no-library] (str "library " (pr-str l) " is not in the export"))
                         (for [m unknown] (str "method " m))
                         legacy))})
    {:id id :runs? false :why ["script not in the export"]}))

(defn coverage
  "Per journey: node types used (inner page nodes included), the ones missing, and its scripts."
  [t]
  (vec (for [[name tree] (sort-by key (:trees t))]
         (let [ids (map clojure.core/name (keys (:nodes tree)))
               cfgs (map #(get-in t [:nodes %]) ids)
               types (concat (map :nodeType (vals (:nodes tree)))
                             (for [c cfgs, child (:nodes c)] (:nodeType child)))
               scripts (distinct (concat (keep :script cfgs)
                                         (for [c cfgs, child (:nodes c)] (:script (get-in t [:nodes (:_id child)])))))
               scripts (map #(script-report t %) (remove nil? scripts))
               missing (sort (distinct (remove (into built-in @implemented) types)))
               inner (keep :tree cfgs)]
           {:journey name :node-types (vec (sort (distinct types))) :missing-nodes (vec missing)
            :inner-journeys (vec inner) :missing-inner (vec (remove (:trees t) inner))
            :scripts (vec scripts)
            :runnable? (and (empty? missing) (every? :runs? scripts) (every? (:trees t) inner))}))))

(defn- journey-line
  "One journey, its verdict first so `grep ^FAIL` picks the failures."
  [{:keys [journey runnable? missing-nodes missing-inner scripts]}]
  (str (if runnable? "RUNS  " "FAIL  ") journey
       (when-not runnable?
         (str " - " (str/join "; " (concat (when (seq missing-nodes) [(str "nodes: " (str/join ", " missing-nodes))])
                                           (when (seq missing-inner) [(str "inner journeys missing: " (str/join ", " missing-inner))])
                                           (for [s scripts :when (not (:runs? s))]
                                             (str "script " (pr-str (:script s)) ": " (str/join ", " (:why s))))))))))

(defn print-coverage [t]
  (let [rows (coverage t)
        nodes (frequencies (mapcat :missing-nodes rows))
        scripts (distinct (mapcat :scripts rows))]
    (run! (comp println journey-line) rows)
    (println)
    (println (count (filter :runnable? rows)) "of" (count rows) "journeys run as exported.")
    (run! (comp println journey-line) (remove :runnable? rows))
    (println "missing node types, by number of journeys that need them:")
    (doseq [[n c] (sort-by (comp - val) nodes)] (println (format "  %3d  %s" c n)))
    (when-let [missing (seq (sort (distinct (remove @script/java-classes (mapcat :java-classes scripts)))))]
      (println "Java classes named by scripts and not modelled (a script fails when it uses one):")
      (doseq [c missing] (println (str "  " c))))
    (when-let [needs (seq (frequencies (mapcat :missing-methods scripts)))]
      (println "methods scripts call that are not modelled, by number of scripts:")
      (doseq [[m n] (sort-by (juxt (comp - val) key) needs)] (println (format "  %3d  %s" n m))))
    (println "decision scripts:" (count scripts) "-" (count (filter :runs? scripts)) "run here,"
             (count (remove :runs? scripts)) "do not (" (str/join ", " (distinct (mapcat :why (remove :runs? scripts)))) ")")))

;; ---- IDM coverage --------------------------------------------------------------------------

(def ^:private modelled-actions #{"external/rest call" "external/email send" "external/email sendTemplate"})

(defn- idm-script-report
  "What one IDM script needs that is not here: language, source, actions, resources, classes,
  modules."
  [what {:keys [type source file expressionTree]}]
  (let [src (or source (idmscript/built-in file) "")
        file (when-not expressionTree file)
        actions (for [[_ res act] (re-seq #"openidm\.action\(\s*[\"']([^\"']+)[\"']\s*,\s*[\"']([^\"']+)[\"']" src)
                      :when (not (re-find #"^(policy|recon|endpoint)\b" res))
                      :when (not (modelled-actions (str res " " act)))]
                  (str res " " act))
        resources (for [[_ op res] (re-seq #"openidm\.(\w+)\(\s*[\"']([a-z]+/[\w-]+)" src)
                        :when (not= op "action")
                        :when (not (re-find #"^(managed|system|endpoint|external)/" res))
                        :when (not (and (= res "repo/link") (#{"read" "query" "create" "delete"} op)))
                        :when (not (and (= op "read") (str/starts-with? res "config/")))
                        :when (not (and (= res "profile/managed") (#{"read" "update"} op)
                                        (str/includes? src "termsAccepted")))]
                    (str op " " res))
        why (distinct (concat (when (and type (not= type "text/javascript")) [(str "language " type)])
                              (when (and (str/blank? src) file) [(str "source in file " file ", not in the export")])
                              (for [a actions] (str "action " a))
                              (for [r resources] (str "resource " r))
                              (for [[_ m] (re-seq #"\brequire\(\s*[\"']([^\"']+)[\"']" src)
                                    :when (not (idmscript/built-in m))]
                                (str "require " m))
                              (for [c (unmodelled src)] (str "Java " c))
                              (let [used (calls src ["openidm" "logger" "identityServer"])]
                                (when (seq used) (map #(str "method " %) (idmscript/missing-methods used))))))]
    {:what what :runs? (empty? why) :why (vec why)}))

(defn idm-coverage [t]
  (concat
   (for [[n cfg] (sort-by key (:idm-endpoints t))] (idm-script-report (str "endpoint/" n) cfg))
   (for [[type o] (sort-by key (:managed-schemas t))
         [hook cfg] (sort-by key (select-keys o [:onCreate :postCreate :onUpdate :postUpdate :onDelete :postDelete
                                                 :onRead :onRetrieve :onValidate :onStore :onSync]))]
     (idm-script-report (str "managed/" type " " (name hook)) cfg))
   (for [m (sort-by :name (:mappings t))
         [what cfg] (concat (keep (fn [k] (when-let [c (get m k)] [(name k) (if (sequential? c) (first c) c)]))
                                  [:validSource :validTarget :onCreate :onUpdate :onDelete :onLink :onUnlink :result :correlationQuery])
                            (for [p (:properties m) k [:transform :condition] :when (map? (get p k))] [(str (name k) " of " (:target p)) (get p k)])
                            (for [p (:policies m) :when (map? (:action p))] [(str (:situation p) " action") (:action p)]))]
     (idm-script-report (str "mapping " (:name m) " " what) cfg))))

(defn print-idm-coverage [t]
  (let [rows (idm-coverage t)]
    (doseq [{:keys [what runs? why]} rows]
      (println (str (if runs? "RUNS  " "FAIL  ") what (when-not runs? (str " - " (str/join "; " why))))))
    (println)
    (println (count (filter :runs? rows)) "of" (count rows) "IDM scripts (endpoints, managed object scripts, mapping scripts) run here.")
    (when-let [needs (seq (frequencies (mapcat :why rows)))]
      (println "what the others need, by number of scripts:")
      (doseq [[need n] (sort-by (juxt (comp - val) key) needs)] (println (format "  %3d  %s" n need))))
    (println "mappings:" (str/join ", " (for [m (:mappings t)] (str (:name m) " (" (:source m) " -> " (:target m) ")"))))))

(defn -main
  "Coverage of a Frodo export or a fr-config-manager folder, per realm."
  [root & [realm]]
  (let [fr? (frconfig/folder? root)
        found (if realm [realm] (or (seq (if fr? (frconfig/realms root) (realms root))) ["alpha"]))
        tenants (for [r found] ((if fr? frconfig/load-tenant load-tenant) root r))]
    (doseq [t tenants]
      (println (str "== realm " (:realm t)))
      (print-coverage t)
      (println))
    (print-idm-coverage (first tenants))
    (when-let [s (seq (distinct (mapcat (comp :skipped :load-notes) tenants)))]
      (println "not read:" (str/join ", " s)))
    (when-let [s (seq (distinct (mapcat (comp :missing :load-notes) tenants)))]
      (println "no value for:" (str/join ", " s))
      (println "missing:" (str (count s) ".") "${NAME} values come from" (str root "/.env") "or the environment.")))
  (shutdown-agents))
