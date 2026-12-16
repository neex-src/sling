(ns sling.debug-page-test
  "A running tenant and its debug page: a change is what the next journey runs with, what happened
  is there as data, and only this machine's own page may ask."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [sling.engine :as engine]
            [sling.replay :as replay]
            [sling.server :as server]
            [sling.ui :as ui])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)))

(defn- copy! [from to]
  (doseq [f (file-seq (io/file from)) :when (.isFile f)
          :let [g (io/file to (str (.relativize (.toPath (io/file from)) (.toPath f))))]]
    (io/make-parents g)
    (io/copy f g)))

(defn- delete! [dir]
  (run! io/delete-file (reverse (file-seq (io/file dir)))))

(def ^:dynamic *srv* nil)
(def ^:dynamic *folder* nil)

(use-fixtures :each
  (fn [t]
    (let [dir (str ".scratch/debug-" (random-uuid))
          folder (str dir "/config")
          _ (copy! "test/fixtures/fr-config" folder)
          s (server/start! {:port 0 :fr-config folder :services "test/fixtures/fr-config-services.edn"
                            :overrides (str dir "/local/overrides.edn")})]
      (try
        ;; the ESV a tenant has for its own address; the port is known only now
        (server/change! s :esv "esv.tenant.url" (get-in s [:opts :public-url]))
        (binding [*srv* s *folder* folder] (t))
        (finally (server/stop! s) (delete! dir))))))

(def ^:private http (HttpClient/newHttpClient))

(defn- call [method path & {:keys [headers body]}]
  (let [b (HttpRequest/newBuilder (URI. (str (get-in *srv* [:opts :public-url]) path)))
        b (reduce (fn [b [k v]] (.header b k v)) b headers)
        r (.send http
                 (.build (.method b method (if body
                                             (HttpRequest$BodyPublishers/ofString (json/generate-string body))
                                             (HttpRequest$BodyPublishers/noBody))))
                 (HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode r)
     :body (try (json/parse-string (.body r) true) (catch Exception _ (.body r)))}))

(defn- login [& [password]]
  (let [path "/am/json/realms/root/realms/alpha/authenticate"]
    (loop [r (call "POST" path) n 0]
      (if-let [cbs (and (< n 5) (get-in r [:body :callbacks]))]
        (recur (call "POST" path :body {:authId (get-in r [:body :authId]) :callbacks (engine/answer cbs ["ana" (or password "ana-pw")])})
               (inc n))
        r))))

(defn- change! [section k v]
  (call "POST" "/sling/api/change" :headers {"Content-Type" "application/json"}
        :body {:section section :key k :value v}))

(defn- events [] (:events (:body (call "GET" "/sling/api/events?after=0"))))

(def risk "https://risk.example.test/")

(deftest a-route-changes-where-the-next-call-goes
  (is (= 200 (:status (login))))
  (testing "a fake answer"
    (is (= 200 (:status (change! "routes" risk {:status 200 :body "{\"score\":99}"}))))
    (is (= 401 (:status (login))) "a score of 99 fails the node"))
  (testing "refused"
    (change! "routes" risk "refuse")
    (is (= 401 (:status (login))))
    (is (some #(= "refused" (get-in % [:data :how])) (events))))
  (testing "taken out again, and who had signed in still is"
    (change! "routes" risk nil)
    (is (= 200 (:status (login))))
    (is (= 2 (count @(:sso *srv*))))))

(deftest what-happened-is-kept-by-request
  (login)
  (let [es (events)
        call (first (filter #(str/starts-with? (str (get-in % [:data :url])) risk) es))]
    (is (= "fake" (get-in call [:data :how])))
    (is (= {:score 12} (json/parse-string (get-in call [:data :got :body]) true)))
    (is (some #(and (= "journey" (:kind %)) (= (:request call) (:request %))) es)
        "the call and the node that made it belong to one request")
    (is (not-any? #(str/includes? (:text %) "/sling/") es) "the page's own polling is not logged")))

(deftest an-edited-script-is-the-one-that-runs-next
  (let [js (io/file *folder* "realms/alpha/scripts/scripts-content/AUTHENTICATION_TREE_DECISION_NODE/checks.js")
        watcher (server/watch! *srv*)]
    (try
      (is (= 200 (:status (login))))
      (Thread/sleep 100)
      (spit js "action.goTo(\"false\");")
      (is (loop [n 0] (cond (= 401 (:status (login))) true (> n 40) false :else (do (Thread/sleep 100) (recur (inc n))))))
      (finally (.interrupt watcher)))))

(deftest the-page-answers-its-own-machine-only
  (let [ask (fn [& {:keys [local? host origin method type]
                    :or {local? true host "localhost:8080" method "GET"}}]
              (:status (ui/handle *srv* {:method method :local? local? :query {} :body "{}"
                                         :path (if (= "GET" method) "/sling/api/state" "/sling/api/change")
                                         :headers (cond-> {"host" [host]}
                                                    origin (assoc "origin" [origin])
                                                    type (assoc "content-type" [type]))})))]
    (is (= 200 (ask)))
    (is (= 200 (ask :origin "http://localhost:8080")))
    (is (= 403 (ask :local? false)) "another machine")
    (is (= 403 (ask :host "attacker.example.test")) "a name pointed at 127.0.0.1")
    (is (= 403 (ask :origin "http://localhost:4200")) "a page of another origin")
    (is (= 400 (ask :method "POST" :type "text/plain")) "what a plain form can send")))

(defn- post [path body]
  (call "POST" (str "/sling/api/" path) :headers {"Content-Type" "application/json"} :body body))

(defn- ask [path] (:body (call "GET" (str "/sling/api/" path))))

(defn- last-step [] (:data (last (filter #(= "step" (:kind %)) (events)))))

(deftest a-failed-step-can-be-run-again-past-the-node-that-failed
  (is (= 401 (:status (login "wrong"))))
  (let [{:keys [step node outcomes status]} (last-step)]
    (is (= ["failure" "Check password" ["false" "true"]] [status node outcomes]))
    (testing "as it was, it fails again"
      (is (= 401 (:status (post "retry" {:step step})))))
    (testing "made to say true, the journey goes on from there"
      (is (= 200 (:status (post "retry" {:step step :force "true"}))))
      (is (= "success" (:status (last-step)))))))

(deftest a-saved-sign-in-says-when-it-stops-doing-what-it-did
  (login)
  (is (= 200 (:status (post "test" {:step (:step (last-step)) :name "ana signs in"}))))
  (let [[f] (vec (.listFiles (ui/tests-dir (get-in *srv* [:source :overrides]))))
        saved (read-string (slurp f))]
    (is (= "ana-signs-in.edn" (.getName f)))
    (is (nil? (replay/verdict (:expect saved) (replay/run-test *srv* saved))))
    (change! "routes" risk {:status 200 :body "{\"score\":99}"})
    (is (re-find #"Checks" (str (replay/verdict (:expect saved) (replay/run-test *srv* saved)))))))

(deftest users-and-sessions
  (testing "sign in without a journey"
    (is (= 200 (:status (post "signin" {:realm "alpha" :userName "ana"}))))
    (is (= "ana" (:username (first (:sessions (ask "sessions"))))))
    (post "end" {:id (:id (first (:sessions (ask "sessions"))))})
    (is (empty? (:sessions (ask "sessions")))))
  (testing "a user added on the page can sign in, also after a reread, and can be taken out"
    (post "user" {:realm "alpha" :userName "cy" :password "cy-pw" :data {:mail "cy@example.test"}})
    (server/reread! *srv*)
    (is (= "cy@example.test" (->> (ask "users") (filter #(= "cy" (:userName %))) first :data :mail)))
    (is (= 200 (:status (post "signin" {:realm "alpha" :userName "cy"}))))
    (post "user" {:realm "alpha" :userName "cy" :delete true})
    (is (not-any? #(= "cy" (:userName %)) (ask "users")))))

(deftest what-is-where
  (is (some #(str/ends-with? (:file %) "checks.js") (ask "search?q=esv.risk.url")))
  (is (= [{:realm "alpha" :names ["Login"]}] (filter #(= "alpha" (:realm %)) (ask "journeys"))))
  (let [{:keys [entry nodes]} (ask "journey?realm=alpha&name=Login")]
    (is (some #(= entry (:id %)) nodes))))

(deftest a-search-with-the-folder-given-as-an-absolute-path
  (let [s (server/start! {:port 0 :fr-config (.getAbsolutePath (io/file *folder*))
                          :services "test/fixtures/fr-config-services.edn"})]
    (try
      (is (some #(str/ends-with? (:file %) "fr-config-services.edn")
                (:body (ui/handle s {:method "GET" :path "/sling/api/search" :local? true
                                     :query {"q" ["HRDB"]} :headers {"host" ["localhost"]}}))))
      (finally (server/stop! s)))))

(deftest the-command-line-is-read-alike-by-serve-and-replay
  (is (= {:port 9 :modules #{:oauth :am} :token-format :opaque :services "s.edn"}
         (server/options ["9" "--modules" "oauth,am" "--token-format" "opaque" "--services" "s.edn"]))))
