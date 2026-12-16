(ns sling.log
  "One line per thing the tenant does: load, request, journey, script, out, mail, missing. `:log` in
  the services map is a function of one string; without it nothing is printed. `:events`, an atom,
  keeps the same as data, with the request it belongs to, for the debug page."
  (:require [clojure.string :as str])
  (:import (java.time LocalTime)
           (java.time.format DateTimeFormatter)))

(def ^:private clock (DateTimeFormatter/ofPattern "HH:mm:ss.SSS"))

(def ^:dynamic *request*
  "The number of the request being answered."
  nil)

(def ^:private kept 5000)

(defn new-events [] (atom {:n 0 :lines []}))

(defn- remember [{:keys [n lines]} e]
  (let [n (inc n)
        lines (conj lines (assoc e :n n))]
    {:n n :lines (if (> (count lines) kept) (into [] (drop (quot kept 4)) lines) lines)}))

(defn event
  "Log `parts` joined by spaces under `kind`. nil parts are left out, newlines shown as \\n.
  `data` is what the page can open up, never printed."
  [{:keys [log events]} kind data & parts]
  (when (or log events)
    (let [at (.format (LocalTime/now) clock)
          text (str/replace (str/join " " (remove nil? parts)) #"\r?\n" "\\\\n")]
      (when log (log (str at " " (format "%-7s " kind) text)))
      (when events
        (swap! events remember (cond-> {:at at :kind kind :text text :request *request*}
                                 data (assoc :data data)))))))

(defn line [services kind & parts]
  (apply event services kind nil parts))
