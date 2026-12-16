(ns sling.dev
  "Handles for the nREPL of a running `bb serve` (its port is printed at start):
  (require '[sling.dev :refer :all]), then (esv! \"esv.a.b\" \"x\"), (tenant), (lines 30)."
  (:require [sling.server :as server]))

(defn srv [] @server/running)

(defn tenant "The tenant as it runs now." [] @(:tenant (srv)))

(defn esv! "Set an ESV; nil gives back the configured value." [name value] (server/change! (srv) :esv name value))

(defn route!
  "Where calls starting with `prefix` go: :real, :refuse, \"http://elsewhere\", {:status 200 :body ..}
  or nil for the configured behaviour."
  [prefix to]
  (server/change! (srv) :routes prefix to))

(defn reload! [] (server/change! (srv) nil nil nil))

(defn lines
  "The last `n` log lines."
  [n]
  (map :text (take-last n (:lines @(get-in (tenant) [:services :events])))))
