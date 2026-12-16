(ns sling.log
  "One line per thing the tenant does: load, request, journey, script, out, mail. `:log` in the
  services map is a function of one string; without it nothing is printed."
  (:require [clojure.string :as str])
  (:import (java.time LocalTime)
           (java.time.format DateTimeFormatter)))

(def ^:private clock (DateTimeFormatter/ofPattern "HH:mm:ss.SSS"))

(defn line
  "Log `parts` joined by spaces under `kind`. nil parts are left out, newlines shown as \\n."
  [{:keys [log]} kind & parts]
  (when log
    (log (str (.format (LocalTime/now) clock) " " (format "%-7s " kind)
              (str/replace (str/join " " (remove nil? parts)) #"\r?\n" "\\\\n")))))
