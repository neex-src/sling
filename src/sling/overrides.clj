(ns sling.overrides
  "The one file the debug page writes, local/overrides.edn by default:
  {:esv {name value} :env {NAME value} :routes {url-prefix to} :users {name {:realm :password}}
  :managed {name {attribute value}}}, on top of the services file.
  `to` is :real, :refuse, an address to send the call to, or a fake answer {:status :body}."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.pprint :as pprint]))

(defn read-file [path]
  (let [f (some-> path io/file)]
    (if (and f (.isFile f)) (edn/read-string (slurp f)) {})))

(defn apply-to
  "`local` (the services file's map) with the overrides on top."
  [local over]
  (reduce (fn [m k] (if (k over) (update m k merge (k over)) m)) local [:esv :env :routes :users :managed]))

(defn change!
  "Set entry `k` of `section` to `v` in the file, or take it out when `v` is nil."
  [path section k v]
  (let [now (read-file path)
        next (if (nil? v) (update now section dissoc k) (assoc-in now [section k] v))]
    (io/make-parents path)
    (spit path (with-out-str (pprint/pprint next)))
    next))
