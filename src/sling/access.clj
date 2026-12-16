(ns sling.access
  "IDM's access rules (access-config/access.json), for end users and anonymous callers of
  /openidm. Administrators are not checked: which role a service client gets is set in the
  platform's authentication config, which the export does not carry.

  Of the customAuthz functions, ownDataOnly, onlyEditableManagedObjectProperties and
  restrictPatchToFields are evaluated. A rule using any other one grants nothing."
  (:require [clojure.string :as str]))

(defn- items [s] (set (remove str/blank? (str/split (str s) #"\s*,\s*"))))

(defn- listed? [s x] (or (= "*" s) (contains? (items s) x)))

(defn matches?
  "IDM resource patterns: `*`, an exact path, or `prefix/*` for anything under it."
  [pattern resource]
  (or (= "*" pattern)
      (= pattern resource)
      (and (str/ends-with? (str pattern) "/*")
           (str/starts-with? resource (subs pattern 0 (dec (count pattern)))))))

(defn- custom
  "One customAuthz call: true, false, or nil for a function this does not evaluate."
  [[_ f args] {:keys [caller resource patch-fields editable]}]
  (case f
    "ownDataOnly" (= (:id caller) (last (str/split resource #"/")))
    "onlyEditableManagedObjectProperties" (every? editable patch-fields)
    "restrictPatchToFields" (let [allowed (items (str/replace (str args) #"['\"\[\]]" ""))]
                              (every? allowed patch-fields))
    nil))

(defn- authorized? [expr request]
  (or (str/blank? expr)
      (every? (fn [part] (true? (some-> (re-matches #"(\w+)\s*\((.*)\)" (str/trim part)) (custom request))))
              (str/split expr #"&&"))))

(defn allowed?
  "Whether some rule of `rules` lets the request through. request: {:caller {:id :roles #{}}
  :resource \"managed/alpha_user/1\" :method \"read\" :action a :patch-fields [f] :editable #{f}}"
  [rules {:keys [caller resource method action] :as request}]
  (boolean
   (some (fn [{:keys [pattern roles methods actions excludePatterns customAuthz]}]
           (and (matches? pattern resource)
                (not-any? #(matches? % resource) (items excludePatterns))
                (or (= "*" roles) (some (items roles) (:roles caller)))
                (listed? methods method)
                (or (not= "action" method) (listed? actions action))
                (authorized? customAuthz request)))
         rules)))

(defn roles
  "The roles of a signed-in managed user."
  [user]
  (into #{"internal/role/openidm-authorized"} (keep :_ref (:authzRoles user))))
