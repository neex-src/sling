(ns sling.replay
  "`bb replay`: run every saved sign-in (local/tests/*.edn, saved from the debug page) against the
  config as it is now, and say which still take the same path to the same end. Takes the same
  options as `bb serve`; outside calls go where they would when serving."
  (:require [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [sling.engine :as engine]
            [sling.server :as server]
            [sling.ui :as ui]))

(defn- newest
  "What `re` finds in the newest mail that has it."
  [srv re]
  (some #(second (re-find re (str (:body %)))) (reverse @(get-in @(:tenant srv) [:services :outbox]))))

(defn run-test
  "Sign in as `test` says. Returns {:status :path} of what happened."
  [{:keys [history] :as srv} {:keys [realm parameters headers steps]}]
  (let [ask (fn [query body]
              (server/handle srv {:method "POST"
                                  :path (str "/am/json/realms/root/realms/" realm "/authenticate")
                                  :query query :headers headers
                                  :body (if body (json/generate-string body) "")}))
        response (loop [r (ask parameters nil) [given & more :as left] steps]
                   (cond
                     (empty? left) r
                     (= :mail-link given)
                     (recur (ask {"suspendedId" [(newest srv #"suspendedId=([A-Za-z0-9-]+)")]} nil) more)
                     (get-in r [:body :callbacks])
                     (let [code (newest srv #"\b(\d{4,8})\b")
                           values (replace {:mail-code code} given)]
                       (recur (ask parameters {:authId (get-in r [:body :authId])
                                               :callbacks (engine/answer (get-in r [:body :callbacks]) values)})
                              more))
                     :else r))
        {:keys [n] kept :steps} @history
        chain (reverse (take-while some? (iterate #(get kept (get-in % [:turn :session :step])) (get kept n))))]
    {:status (:sling.server/turn-status response)
     :path (vec (for [s chain, e (:trace s)] [(:journey e) (:node e) (or (:outcome e) "error")]))}))

(defn verdict
  "nil when `got` is what the test expects, else what differs first."
  [{:keys [status path]} got]
  (let [at (first (filter #(not= (nth path % nil) (nth (:path got) % nil))
                          (range (max (count path) (count (:path got))))))]
    (cond
      at (str "at node " (inc at) " expected " (str/join " " (nth path at ["nothing"]))
              ", got " (str/join " " (nth (:path got) at ["nothing"])))
      (not= status (:status got)) (str "expected " status ", got " (:status got)))))

(defn -main [& args]
  (let [{:keys [port public-url] :as o} (server/options args)
        overrides (or (:overrides o) "local/overrides.edn")
        tests (sort (filter #(str/ends-with? (str %) ".edn") (.listFiles (ui/tests-dir overrides))))
        ;; on a free port, so it runs beside `bb serve`; it goes by the address serve would, so a
        ;; script's call to the tenant still reaches it
        srv (server/start! (assoc o :port 0 :overrides overrides
                                  :public-url (or public-url (str "http://127.0.0.1:" (or port 8080)))))
        failed (count (for [f tests
                            :let [t (edn/read-string (slurp f))
                                  why (try (verdict (:expect t) (run-test srv t))
                                           (catch Exception e (str e)))
                                  _ (println (if why "FAIL " "PASS ") (str/replace (.getName f) #"\.edn$" "")
                                             (if why (str "- " why) ""))]
                            :when why]
                        f))]
    (println (- (count tests) failed) "of" (count tests) "saved sign-ins still do what they did")
    (server/stop! srv)
    (shutdown-agents)
    (System/exit (if (zero? failed) 0 1))))
