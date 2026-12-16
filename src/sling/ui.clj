(ns sling.ui
  "The debug page (/sling/ui) and what it reads and writes (/sling/api/*): what the
  tenant did, as data, the values it runs with, where its outside calls go, its journeys, users and
  sessions, a search of its sources, and what of the config runs here. A journey step can be run
  again, and a sign-in saved as a test (sling.replay). What it changes goes to the overrides
  file (sling.overrides), and the tenant is reread after each change.

  It shows secrets and changes behaviour, so it answers this machine only, asked for as localhost,
  and no other site's page."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.pprint :as pprint]
            [clojure.string :as str]
            [sling.frodo :as frodo]
            [sling.idm :as idm]
            [sling.overrides :as overrides]
            [sling.store :as store]
            [sling.web :as web])
  (:import (java.io File)
           (java.nio.file Path)))

(defn path? [p]
  (boolean (re-matches #"/sling/(ui|api/.*)" p)))

(defn quiet?
  "Running a journey step again from the page's own reading is new."
  [p]
  (and (path? p) (not= p "/sling/api/retry")))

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

;; ---- journeys ------------------------------------------------------------------------------

(defn- journeys [{:keys [tenant]}]
  (let [t @tenant]
    (for [r (sort (keys (:realms t)))]
      {:realm r :names (sort (keys (:trees (store/in-realm t r))))})))

(defn- journey
  "What it takes to draw a journey: its nodes where the editor put them, and where each outcome
  leads."
  [{:keys [tenant]} realm nm]
  (let [t (store/in-realm @tenant realm)
        tree (get-in t [:trees nm])]
    (when tree
      {:entry (:entryNodeId tree)
       :nodes (for [[id {:keys [nodeType displayName x y connections]}] (:nodes tree)
                    :let [id (name id)]]
                {:id id :name displayName :type nodeType :x x :y y :to connections
                 :inner (when (= nodeType "InnerTreeEvaluatorNode") (get-in t [:nodes id :tree]))})
       :static (:staticNodes tree)})))

;; ---- users and sessions --------------------------------------------------------------------

(defn- users [{:keys [tenant idm]}]
  (for [r (sort (keys (:realms @tenant)))
        u (sort-by (comp str :userName) (vals (get @idm (str r "_user"))))]
    {:realm r :userName (:userName u) :password (:password u) :data (dissoc u :_id :_rev :userName :password)}))

(defn- save-user
  "The input as the page has it now: into the store, and into the overrides so it is there again
  after a restart."
  [{:keys [idm change]} {:keys [realm userName password data delete]}]
  (let [type (str realm "_user")
        old (idm/find-by idm type :userName userName)
        data (dissoc data :_id :_rev :userName :password)]
    (if delete
      ;; the file entry first: a reread makes a user of every one it still finds
      (do (change :users userName nil)
          (change :managed userName nil)
          (when old (idm/delete! idm type (:_id old))))
      (do (idm/create! idm type (merge {:accountStatus "active"} data (select-keys old [:_id])
                                       {:userName userName :password password}))
          (change :managed userName data)
          (change :users userName {:realm realm :password password})))))

(defn- sessions [{:keys [sso tokens]}]
  {:sessions (for [[id s] (sort-by (comp - :auth-time val) @sso)]
               {:id id :username (:username s) :realm (:realm s) :since (:auth-time s) :properties (:props s)})
   :tokens (for [[token {:keys [kind claims grant]}] (sort-by (comp - #(or (:exp %) 0) :claims val) @tokens)]
             {:id token :kind kind :claims (or claims grant)})})

;; ---- search --------------------------------------------------------------------------------

(defn- search
  "Lines of the source folder, the services file and the overrides that hold `q`, as written there:
  where a value, a name or a script id is used."
  [{:keys [source]} q]
  (let [q (str/lower-case (str q))
        root (io/file (or (:fr-config source) (:frodo source) (:dir source)))
        absolute (fn ^Path [^File f] (.normalize (.toAbsolutePath (.toPath f))))
        inside (fn [^File f]
                 (let [r (absolute root) p (absolute f)]
                   (str (if (.startsWith p r) (.relativize r p) p))))]
    (when-not (str/blank? q)
      (vec (take 300
                 (for [^File f (concat (file-seq root) (map io/file (keep source [:services :overrides])))
                       :when (and (.isFile f) (< (.length f) 2000000) (not (str/includes? (str f) "/.git/")))
                       [n line] (map-indexed vector (str/split-lines (slurp f)))
                       :when (str/includes? (str/lower-case line) q)]
                   {:file (inside f) :line (inc n) :text (let [s (str/trim line)] (subs s 0 (min 300 (count s))))}))))))

;; ---- saved sign-ins ------------------------------------------------------------------------

(defn tests-dir
  "Where saved sign-ins go: tests/ beside the overrides file."
  [overrides]
  (io/file (.getParentFile (.getAbsoluteFile (io/file overrides))) "tests"))

(defn- chain
  "The steps of one sign-in up to step `n`, first first: each began with the session the one before
  it left."
  [steps n]
  (reverse (take-while some? (iterate #(get steps (get-in % [:turn :session :step])) (get steps n)))))

(defn- inputs
  "What the client gave at this step. A code or a resume link it had from a mail is named as such,
  for it is another one next time."
  [codes {:keys [kind callbacks]}]
  (if (= :suspended kind)
    :mail-link
    (vec (for [c callbacks :when (seq (:input c))
               :let [v (get-in c [:input 0 :value])]]
           (if (contains? codes (str v)) :mail-code v)))))

(defn- test-of [{:keys [history tenant]} n]
  (let [steps (chain (:steps @history) n)
        start (:turn (first steps))
        codes (set (for [m @(get-in @tenant [:services :outbox]), c (re-seq #"\b\d{4,8}\b" (str (:body m)))] c))]
    (when (= :start (:kind start))
      {:realm (:realm (first steps))
       :journey (:journey start)
       :parameters (get-in start [:request :parameters])
       :headers (dissoc (get-in start [:request :headers]) "cookie" "host" "content-length" "connection")
       :steps (vec (for [s (rest steps)] (inputs codes (:turn s))))
       :expect {:status (:status (last steps))
                :path (vec (for [s steps, e (:trace s)] [(:journey e) (:node e) (or (:outcome e) "error")]))}})))

(defn- save-test [{:keys [source] :as srv} {:keys [step] nm :name}]
  (let [t (test-of srv step)
        nm (str/replace (str nm) #"[^A-Za-z0-9._-]+" "-")]
    (cond
      (not t) (web/error 404 "the start of that sign-in is not kept any more")
      (str/blank? nm) (web/error 400 "give the test a name")
      (not (:overrides source)) (web/error 400 "this server was started without an overrides file")
      :else (let [f (io/file (tests-dir (:overrides source)) (str nm ".edn"))]
              (io/make-parents f)
              (spit f (with-out-str (pprint/pprint t)))
              (web/json 200 {:saved (str f)})))))

;; ---- routes --------------------------------------------------------------------------------

(defn- change [{:keys [change] :as srv} req]
  (let [{:keys [section value] k :key} (web/json-body req)
        section (some-> section keyword)]
    (if-not (contains? #{nil :esv :env :routes} section)
      (web/error 400 (str "no section " (name section)))
      (do (change section k (if (= :routes section) (case value "real" :real "refuse" :refuse value) value))
          (web/json 200 (state srv))))))

(defn- post [{:keys [retry sign-in sso tokens] :as srv} req path]
  (let [body (web/json-body req)]
    (case path
      "/sling/api/change" (change srv req)
      ;; the journey's state is keyed by strings, so read them as strings
      "/sling/api/retry" (let [b (json/parse-string (:body req))]
                                (retry req (get b "step") {:shared (get b "shared") :force (get b "force")}))
      "/sling/api/user" (do (save-user srv body) (web/json 200 (users srv)))
      "/sling/api/signin" (sign-in (:realm body) (:userName body))
      "/sling/api/end" (do (swap! sso dissoc (:id body)) (swap! tokens dissoc (:id body))
                                (web/json 200 (sessions srv)))
      "/sling/api/test" (save-test srv body)
      (web/error 404 (str "no route POST " path)))))

(defn- answer [srv {:keys [path] :as req}]
  (case path
    "/sling/ui" (assoc-in (web/html (slurp (io/resource "sling/ui.html"))) [:headers "X-Frame-Options"] "DENY")
    "/sling/api/events" (web/json 200 (events srv req))
    "/sling/api/state" (web/json 200 (state srv))
    "/sling/api/check" (web/json 200 (check srv))
    "/sling/api/journeys" (web/json 200 (journeys srv))
    "/sling/api/journey" (if-let [j (journey srv (web/param req "realm") (web/param req "name"))]
                                (web/json 200 j)
                                (web/error 404 "no such journey"))
    "/sling/api/users" (web/json 200 (users srv))
    "/sling/api/sessions" (web/json 200 (sessions srv))
    "/sling/api/search" (web/json 200 (search srv (web/param req "q")))
    (web/error 404 (str "no route GET " path))))

(defn handle [srv {:keys [method path] :as req}]
  (if-not (mine? req)
    (web/error 403 "the debug page answers only http://localhost on this machine")
    (try
      (case method
        "GET" (answer srv req)
        "POST" (if (re-find #"^application/json" (str (web/header req "content-type")))
                 (post srv req path)
                 (web/error 400 "send application/json"))
        (web/error 405 (str method " " path)))
      (catch Exception e
        (web/error 400 (str (ex-message e)))))))
