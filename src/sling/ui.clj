(ns sling.ui
  "The debug page (/sling/ui) and what it reads and writes (/sling/api/*): what the
  tenant did, as data, the values it runs with, where its outside calls go, and what of the config
  runs here. It writes one thing, the overrides file (sling.overrides), and the tenant is
  reread after each change.

  It shows secrets and changes behaviour, so it answers this machine only, asked for as localhost,
  and no other site's page."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [sling.frodo :as frodo]
            [sling.overrides :as overrides]
            [sling.store :as store]
            [sling.web :as web]))

(defn path? [p]
  (boolean (re-matches #"/sling/(ui|api/.*)" p)))

(defn- mine?
  "From this machine, by one of its own names (not a name rebound to it), and not sent by the page
  of another origin."
  [req]
  (let [host (str (web/header req "host"))
        origin (web/header req "origin")]
    (boolean (and (:local? req)
                  (re-matches #"(localhost|127\.0\.0\.1|\[::1\])(:\d+)?" host)
                  (or (nil? origin) (= origin (str "http://" host)))))))

(defn- events [{:keys [tenant]} req]
  (let [after (parse-long (or (web/param req "after") "0"))
        {:keys [n lines]} @(get-in @tenant [:services :events])]
    {:n n :events (vec (drop-while #(<= (:n %) after) lines))}))

(defn- state [{:keys [tenant source opts]}]
  (let [{:keys [services load-notes realms]} @tenant
        over (overrides/read-file (:overrides source))]
    {:esv (for [[k v] (sort (merge (:secrets services) (:esv services)))]
            {:name k :value v :changed (contains? (:esv over) k)})
     :env (into (sorted-map) (:env over))
     :missing (:missing load-notes)
     :routes (for [[prefix to] (sort (:routes services))]
               {:prefix prefix :to to :changed (contains? (:routes over) prefix)})
     :passthrough (:passthrough services)
     :realms (sort (keys realms))
     :overrides (:overrides source)
     :debugger (:debug opts)}))

(defn- check [{:keys [tenant]}]
  (let [t @tenant]
    {:journeys (for [r (sort (keys (:realms t)))
                     row (frodo/coverage (store/in-realm t r))]
                 {:runs (:runnable? row) :text (str r " " (subs (frodo/journey-line row) 6))})
     :idm (for [{:keys [what runs? why]} (frodo/idm-coverage t)]
            {:runs runs? :text (cond-> what (not runs?) (str " - " (str/join "; " why)))})}))

(defn- change [{:keys [change] :as srv} req]
  (let [{:keys [section value] k :key} (web/json-body req)
        section (some-> section keyword)]
    (if-not (contains? #{nil :esv :env :routes} section)
      (web/error 400 (str "no section " (name section)))
      (do (change section k (if (= :routes section) (case value "real" :real "refuse" :refuse value) value))
          (web/json 200 (state srv))))))

(defn handle [srv {:keys [method path] :as req}]
  (if-not (mine? req)
    (web/error 403 "the debug page answers only http://localhost on this machine")
    (try
      (case [method path]
        ["GET" "/sling/ui"] (assoc-in (web/html (slurp (io/resource "sling/ui.html")))
                                           [:headers "X-Frame-Options"] "DENY")
        ["GET" "/sling/api/events"] (web/json 200 (events srv req))
        ["GET" "/sling/api/state"] (web/json 200 (state srv))
        ["GET" "/sling/api/check"] (web/json 200 (check srv))
        ["POST" "/sling/api/change"] (if (re-find #"^application/json" (str (web/header req "content-type")))
                                            (change srv req)
                                            (web/error 400 "send application/json"))
        (web/error 404 (str "no route " method " " path)))
      (catch Exception e
        (web/error 400 (str (ex-message e)))))))
