(ns sling.idmscript
  "Runs one IDM script (a custom endpoint, a managed object trigger, a mapping transform) in
  GraalJS with the IDM bindings of resources/sling/idm-bindings.js.

  `dispatch` answers every openidm.* call: (dispatch op args) with op one of create read update
  patch delete query action property hash matches uuid, args as the script passed them. It returns
  a Clojure value, or throws ex-info with {:code n} which the script sees as a thrown {code, message}.

  Java classes are the stand-ins legacy journey scripts get, from sling.script.

  Returns {:value v :object o :logs [] :error nil} or {:error {:code n :message s}}."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [sling.script :as script])
  (:import (org.graalvm.polyglot Context PolyglotException Source Value)
           (org.graalvm.polyglot.proxy ProxyExecutable)))

(def ^:private prelude (delay (slurp (io/resource "sling/idm-bindings.js"))))

(defn built-in
  "Source of a script that ships inside Ping, so no export carries it: what a script requires
  (\"onCreateUser\") or a hook names as its file (\"roles/onDelete-roles.js\"). nil when not modelled."
  [nm]
  (some-> (io/resource (str "sling/idm/" (str/replace (str nm) #"\.js$" "") ".js")) slurp))

(defn- thrown
  "The {code message} an IDM script threw, from the guest object or the message."
  [^PolyglotException e]
  (let [g (when (.isGuestException e) (.getGuestObject e))
        member #(when (and g (.hasMember g %)) (let [v (.getMember g %)] (when-not (.isNull v) v)))]
    {:code (or (some-> (member "code") .asInt) 500)
     :message (or (some-> (member "message") .asString) (.getMessage e))}))

(defn run
  "Run `source`, read from `file` if it came from one, with `vars` (a map turned into globals:
  request, context, object ...)."
  ([source vars dispatch services] (run source vars dispatch services nil))
  ([source vars dispatch services file]
  (let [host (reify ProxyExecutable
               (execute [_ args]
                 (let [op (.asString ^Value (aget args 0))
                       a (json/parse-string (.asString ^Value (aget args 1)) true)]
                   (json/generate-string
                    (try (if (= op "module") (built-in (:name a)) (dispatch op a))
                         (catch clojure.lang.ExceptionInfo e
                           {:__error {:code (or (:code (ex-data e)) 500) :message (ex-message e)}}))))))]
    (with-open [ctx (-> (Context/newBuilder (into-array String ["js"])) (.engine @script/engine) (.build))]
      (let [env* (volatile! nil)
            result #(json/parse-string (.asString (.execute (.getMember ^Value @env* "result") (object-array [%]))) true)]
      (try
        (let [env (.execute (.eval ctx (Source/create "js" ^String @prelude)) (object-array [host (json/generate-string vars)]))
              _ (vreset! env* env)
              globals (.getBindings ctx "js")
              bindings (.getMember env "bindings")]
          (doseq [k (.getMemberKeys bindings)] (.putMember globals k (.getMember bindings k)))
          (script/install-java! ctx services)
          (let [v (.eval ctx (script/source-of source file))]
            (assoc (result v) :error nil)))
        (catch PolyglotException e
          {:error (thrown e) :logs (if @env* (try (vec (:logs (result nil))) (catch Exception _ [])) [])})))))))

(def ^:private known (atom {}))

(defn missing-methods
  "Of `calls` (\"openidm.read\"), those that are no function among the bindings an IDM script gets."
  [calls]
  (when-let [unseen (seq (remove #(contains? @known %) calls))]
    (let [gone (set (:value (run (str (json/generate-string unseen)
                                      ".filter(function (p) { try { return typeof eval(p) !== 'function'; } catch (e) { return true; } })")
                                 {} (fn [_ _] nil) {})))]
      (swap! known into (for [c unseen] [c (contains? gone c)]))))
  (vec (filter @known calls)))
