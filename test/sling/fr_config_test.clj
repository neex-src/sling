(ns sling.fr-config-test
  "A fr-config-manager folder with two realms, served on a real socket: what a team's repository
  holds is what runs."
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [sling.engine :as engine]
            [sling.idm :as idm]
            [sling.frconfig :as frconfig]
            [sling.jwt :as jwt]
            [sling.openidm :as openidm]
            [sling.server :as server]
            [sling.web :as web])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.util Base64)))

(def folder "test/fixtures/fr-config")
(def services "test/fixtures/fr-config-services.edn")
(def ^:dynamic *srv* nil)
(def ^:dynamic *log* nil)

(defn- start [& {:as opts}]
  (server/start! (merge {:port 0 :fr-config folder :services services} opts)))

(use-fixtures :each
  (fn [t]
    (let [log (atom [])
          s (start :log #(swap! log conj %))]
      ;; the ESV a tenant has for its own address; the port is known only now
      (swap! (:tenant s) assoc-in [:services :esv "esv.tenant.url"] (get-in s [:opts :public-url]))
      (try (binding [*srv* s *log* log] (t)) (finally (server/stop! s))))))

(def ^:private http (HttpClient/newHttpClient))

(defn- call [method path & {:keys [headers form body]}]
  (let [b (cond-> (HttpRequest/newBuilder (URI. (str (get-in *srv* [:opts :public-url]) path)))
            form (.header "Content-Type" "application/x-www-form-urlencoded"))
        b (reduce (fn [b [k v]] (.header b k v)) b headers)
        out (cond form (web/query-string form) body (json/generate-string body))
        r (.send http
                 (.build (.method b method (if out (HttpRequest$BodyPublishers/ofString out) (HttpRequest$BodyPublishers/noBody))))
                 (HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode r)
     :cookie (.orElse (.firstValue (.headers r) "set-cookie") nil)
     :cookies (vec (.allValues (.headers r) "set-cookie"))
     :location (.orElse (.firstValue (.headers r) "location") nil)
     :body (try (json/parse-string (.body r) true) (catch Exception _ (.body r)))}))

(defn- login [realm & values]
  (let [path (str "/am/json/realms/root/realms/" realm "/authenticate")
        headers {"X-Sling-Debug" "true"}]
    (loop [r (call "POST" path :headers headers) n 0]
      (if-let [cbs (and (< n 5) (get-in r [:body :callbacks]))]
        (recur (call "POST" path :headers headers
                     :body {:authId (get-in r [:body :authId]) :callbacks (engine/answer cbs values)})
               (inc n))
        r))))

(defn- basic [id secret]
  {"Authorization" (str "Basic " (.encodeToString (Base64/getEncoder) (.getBytes (str id ":" secret))))})

(defn- token [realm id secret]
  (call "POST" (str "/am/oauth2/realms/root/realms/" realm "/access_token")
        :headers (basic id secret) :form {:grant_type "client_credentials"}))

(def bearer {"Authorization" "Bearer local-dev"})

(deftest a-journey-reaches-the-tenant-and-the-world-outside
  (let [r (login "alpha" "ana" "ana-pw")]
    (is (= 200 (:status r)) (pr-str (:body r)))
    (is (= {:mail "ana@example.test" :inside "ana@example.test" :own "ana"}
           (get-in r [:body :_sling :sessionProperties]))))
  (testing "and says what it did"
    (let [log (str/join "\n" @*log*)]
      (is (str/includes? log "journey alpha Login \"Checks\" -> true"))
      (is (str/includes? log "script  checks info checks for ana: risk 12"))
      (is (str/includes? log "script  endpoint/profile info profile of ana"))
      (is (re-find #"out     GET https://risk\.example\.test/score\S* -> 200 fake" log))
      (is (not (str/includes? log "k-123")) "the key in the query string")
      (is (re-find #"out     GET http://127\.0\.0\.1:\d+/openidm/endpoint/profile/ana -> 200 self" log))
      (is (re-find #"request POST /am/json/realms/root/realms/alpha/authenticate 200 \d+ms" log))
      (is (not (str/includes? log "ana-pw"))))))

(deftest both-realms-each-with-its-own
  (is (= 200 (:status (login "bravo" "bo" "bo-pw"))))
  (is (= 401 (:status (login "bravo" "ana" "ana-pw"))) "ana is an alpha user")
  (is (= 200 (:status (token "alpha" "orders-service" "orders-secret"))) "secret from .env")
  (is (= 200 (:status (token "bravo" "shop-app" "shop-secret"))))
  (is (= 401 (:status (token "bravo" "orders-service" "orders-secret"))) "an alpha client")
  (is (= 404 (:status (call "POST" "/am/json/realms/root/realms/charlie/authenticate")))))

(deftest one-realms-token-and-session-are-nothing-in-the-other
  (let [t (get-in (call "POST" "/am/oauth2/realms/root/realms/alpha/access_token"
                        :headers (basic "orders-service" "orders-secret")
                        :form {:grant_type "password" :username "ana" :password "ana-pw" :scope "openid"})
                  [:body :access_token])
        userinfo #(:status (call "GET" (str "/am/oauth2/realms/root/realms/" % "/userinfo")
                                 :headers {"Authorization" (str "Bearer " t)}))]
    (is (= 200 (userinfo "alpha")))
    (is (= 401 (userinfo "bravo"))))
  (let [cookie (first (str/split (:cookie (login "alpha" "ana" "ana-pw")) #";"))
        authorize (:location (call "GET" (str "/am/oauth2/realms/root/realms/bravo/authorize?"
                                              (web/query-string {:client_id "shop-app" :response_type "code" :scope "openid"
                                                                 :redirect_uri "http://app.example.test/shop"}))
                                   :headers {"Cookie" cookie}))]
    (is (str/ends-with? authorize "&realm=%2Fbravo") "asked to log in to bravo")))

(deftest a-client-with-its-own-login-address-sends-the-browser-there
  (let [authorize #(:location (call "GET" (str "/am/oauth2/realms/root/realms/bravo/authorize?"
                                              (web/query-string (merge {:client_id "shop-app" :response_type "code"
                                                                        :scope "openid"
                                                                        :redirect_uri "http://app.example.test/shop"}
                                                                       %)))))]
    (testing "the export's address, filled in as Ping fills its template"
      (is (str/starts-with? (authorize {}) "https://login.example.test/shop/demo?goto=http%3A%2F%2F"))
      (is (str/includes? (authorize {:acr_values "Login"}) "&acr_values=Login&realm=")))
    (testing "a login UI run locally keeps the client's path"
      (swap! (:tenant *srv*) assoc-in [:services :login-origin] "http://localhost:4200")
      (is (str/starts-with? (authorize {}) "http://localhost:4200/shop/demo?goto=")))))

(deftest the-older-logout-address-ends-the-session
  (let [cookie (first (str/split (:cookie (login "alpha" "ana" "ana-pw")) #";"))
        logout #(call "GET" (str "/am/UI/Logout" %) :headers {"Cookie" cookie})
        valid? #(get-in (call "POST" "/am/json/realms/root/realms/alpha/sessions?_action=validate"
                              :headers {"Cookie" cookie} :body {})
                        [:body :valid])]
    (is (true? (valid?)))
    (is (= [302 "/bye"] ((juxt :status :location) (logout "?goto=%2Fbye"))))
    (is (false? (valid?)))
    (is (= 200 (:status (logout "?goto=https%3A%2F%2Fevil.example%2F"))) "an address the realm does not allow")))

(deftest an-idm-script-has-java-config-and-links
  (let [r (call "GET" "/openidm/endpoint/links" :headers {"Authorization" "Bearer local-dev"})]
    (is (= {:linked "b" :left 0 :on true :theme true :encoded "YWJj"} (:body r)))))

(deftest an-idm-script-calls-out-with-the-java-http-client
  (let [r (call "GET" "/openidm/endpoint/calls" :headers {"Authorization" "Bearer local-dev"})]
    (is (= {:status 200 :ok true :same true :score 12 :refused 599 :encoded "Pz8-" :decoded "??>" :random 0} (:body r)))))

(deftest the-scripts-that-ship-inside-ping
  (let [bearer {"Authorization" "Bearer local-dev"}
        made (:body (call "PUT" "/openidm/managed/bravo_user/b1" :headers (assoc bearer "If-None-Match" "*")
                          :body {:userName "bel"}))]
    (is (= "active" (:accountStatus made)))
    (is (= "patch managed/bravo_user/b1"
           (:description (:body (call "PATCH" "/openidm/managed/bravo_user/b1" :headers bearer
                                      :body [{:operation "replace" :field "/sn" :value "B"}]))))))
  (testing "a role someone holds stays"
    (call "PUT" "/openidm/managed/bravo_role/r1" :headers (assoc bearer "If-None-Match" "*") :body {:name "ops"})
    (call "PATCH" "/openidm/managed/bravo_user/b1" :headers bearer
          :body [{:operation "add" :field "/roles/-" :value {:_ref "managed/bravo_role/r1"}}])
    (let [r (call "DELETE" "/openidm/managed/bravo_role/r1" :headers bearer)]
      (is (= 409 (:status r)))
      (is (str/ends-with? (:message (:body r)) "Cannot delete a role that is currently granted")))
    (call "PATCH" "/openidm/managed/bravo_user/b1" :headers bearer :body [{:operation "remove" :field "/roles"}])
    (is (= 200 (:status (call "DELETE" "/openidm/managed/bravo_role/r1" :headers bearer)))))
  (testing "terms are accepted on the profile path"
    (let [openidm (fn [op path content]
                    (openidm/dispatch (:openidm *srv*) {} 0 op {:resource path :content content}))
          accepted {:acceptDate "2026-01-01T00:00:00Z" :termsVersion "2"}]
      (openidm "update" "profile/managed/bravo_user/b1/termsAccepted" {:termsAccepted accepted})
      (is (= accepted (:termsAccepted (openidm "read" "profile/managed/bravo_user/b1/termsAccepted" nil))))
      (is (thrown-with-msg? Exception #"only \.\.\./termsAccepted"
                            (openidm "read" "profile/managed/bravo_user/b1/loginCount" nil))))))

(deftest a-value-that-is-not-base64-is-noted-not-thrown
  (let [missing (atom #{})]
    (is (= "abc" (#'frconfig/decode {:missing missing} "esv-a" "YW\nJj\n")) "wrapped lines, as base64 prints them")
    (is (nil? (#'frconfig/decode {:missing missing} "esv-b" "plain text!")))
    (is (= #{"esv-b (value is not base64)"} @missing))))

(deftest one-realm-when-asked
  (let [s (start :realm "bravo")]
    (try
      (is (= ["bravo"] (keys (:realms @(:tenant s)))))
      (is (= "bravo" (:realm s)))
      (finally (server/stop! s))))
  (is (thrown-with-msg? Exception #"no realm charlie" (start :realm "charlie"))))

(deftest the-browser-page
  (is (= "/am/XUI/" (:location (call "GET" "/"))))
  (let [page (:body (call "GET" "/am/XUI/?realm=/alpha&authIndexValue=%27);alert(1)//"))]
    (is (str/includes? page "authIndexValue=CustomerLogin") "every journey is a link")
    (is (not (str/includes? page "alert(1)")) "nothing of the URL is written into the page")))

(deftest what-the-files-hold
  (let [t @(:tenant *srv*)
        config #(:body (call "GET" (str "/openidm/config/" %) :headers bearer))]
    (is (= "Welcome to the shop.\n" (get-in t [:email-templates "welcome" :message :en])))
    (is (= "internal/role/openidm-authorized" (get-in (config "access") [:configs 0 :roles])))
    (is (= "Sign in" (get-in (config "uilocale/en") [:login :login :title])))
    (is (= "http://app.example.test/callback"
           (first (get-in t [:realms "alpha" :clients "orders-service" :coreOAuth2ClientConfig :redirectionUris]))))
    (is (= {:skipped [] :missing ["ESV_TENANT_URL"]} (:load-notes t))))
  (testing "a managed object's script file runs"
    (call "PUT" "/openidm/managed/alpha_user/u1" :headers (assoc bearer "If-None-Match" "*")
          :body {:userName "uma"})
    (is (= "created here" (:description (idm/find-by (:idm *srv*) "alpha_user" :userName "uma"))))))

(defn- hrdb-up? []
  (try (with-open [_ (java.net.Socket. "127.0.0.1" 15432)] true) (catch Exception _ false)))

(deftest mappings-write-through-the-connector-into-postgres
  (if-not (hrdb-up?)
    (println "SKIPPED mappings-write-through-the-connector-into-postgres: no HR database (bb hrdb:up)")
    (let [sql (fn [q] (with-open [c (java.sql.DriverManager/getConnection "jdbc:postgresql://127.0.0.1:15432/hr" "hr" "hr")]
                        (let [s (.createStatement c)]
                          (if (.execute s q)
                            (vec (for [row (resultset-seq (.getResultSet s))] (:full_name row)))
                            (.getUpdateCount s)))))
          clean! #(sql "DELETE FROM employees WHERE username <> 'greta'")]
      (clean!)
      (try
        (call "POST" "/openidm/managed/alpha_user?_action=create" :headers bearer
              :body {:userName "petra" :givenName "Petra" :sn "Vlad" :mail "petra@members.test" :accountStatus "active"})
        (is (= ["Greta Nagy" "Petra Vlad"] (sql "SELECT full_name FROM employees ORDER BY id")))
        (finally (clean!))))))

(deftest an-endpoint-gets-a-token-with-basic-auth
  (swap! (:tenant *srv*) assoc-in [:idm-endpoints "tokenFor"]
         {:type "text/javascript"
          :source (str "openidm.action('external/rest', 'call', {"
                       " url: '" (get-in *srv* [:opts :public-url]) "/am/oauth2/realms/root/realms/alpha/access_token',"
                       " method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'},"
                       " body: 'grant_type=client_credentials',"
                       " authenticate: {type: 'basic', user: request.additionalParameters.id,"
                       "                password: request.additionalParameters.secret}});")})
  (let [get-token #(call "GET" (str "/openidm/endpoint/tokenFor?id=orders-service&secret=" %) :headers bearer)]
    (is (string? (get-in (get-token "orders-secret") [:body :access_token])))
    (is (= 401 (:status (get-token "wrong"))))))

(defn- add-journey!
  "A journey of `steps` [type config] in a row, ending in `end`."
  [journey steps end]
  (let [ids (for [i (range (count steps))] (str journey i))]
    (swap! (:tenant *srv*)
           (fn [t]
             (-> t
                 (assoc-in [:realms "alpha" :trees journey]
                           {:entryNodeId (first ids)
                            :nodes (into {} (for [[[type _] id nxt] (map vector steps ids (concat (rest ids) [end]))]
                                              [(keyword id) {:nodeType type :connections {:outcome nxt}}]))})
                 (update-in [:realms "alpha" :nodes] merge (zipmap ids (map second steps))))))))

(defn- run-journey [journey & {:keys [headers]}]
  (call "POST" (str "/am/json/realms/root/realms/alpha/authenticate?authIndexType=service&authIndexValue=" journey)
        :headers headers))

(deftest cookies-failure-url-and-the-session-you-have
  (add-journey! "Cookie" [["AnonymousUserNode" {}]
                          ["SetCustomCookieNode" {:name "seen" :value "1" :domain "tenant.example" :maxAge "60" :useHttpOnlyCookie true}]]
                engine/success-id)
  (is (= "seen=1; Path=/; Max-Age=60; HttpOnly" (second (:cookies (run-journey "Cookie"))))
      "a domain this host is not under is left out")
  (add-journey! "Refused" [["SetFailureUrlNode" {:failureUrl "https://shop.example.test/no"}]] engine/failure-id)
  (is (= {:failureUrl "https://shop.example.test/no"} (get-in (run-journey "Refused") [:body :detail])))
  (add-journey! "Again" [["SessionDataNode" {:sessionDataKey "UserId" :sharedStateKey "username"}]] engine/success-id)
  (let [cookie (first (str/split (:cookie (login "alpha" "ana" "ana-pw")) #";"))
        again (run-journey "Again" :headers {"Cookie" cookie})]
    (is (= "ana" (get-in (call "POST" "/am/json/realms/root/realms/alpha/sessions?_action=getSessionInfo"
                                :headers {"Content-Type" "application/json"}
                                :body {:tokenId (get-in again [:body :tokenId])})
                         [:body :username])))))

(deftest the-realms-token-and-claim-scripts-run
  (testing "a client's own token carries the script's fields"
    (let [t (:body (token "alpha" "orders-service" "orders-secret"))
          claims (:claims (jwt/decode (:access_token t)))]
      (is (= "orders-service/client_credentials" (:client claims)))
      (is (nil? (:mail claims)) "a client has no mail")
      (is (= "idm" (:note t)))
      (let [seen (:body (call "POST" "/am/oauth2/realms/root/realms/alpha/introspect"
                              :headers (basic "orders-service" "orders-secret") :form {:token (:access_token t)}))]
        (is (= "orders-service/client_credentials" (:client seen)))
        (is (true? (:active seen))))))
  (testing "a user's token, id_token and userinfo"
    (let [path "/am/oauth2/realms/root/realms/alpha/access_token"
          form {:grant_type "password" :username "ana" :password "ana-pw" :scope "openid"}
          t (:body (call "POST" path :headers (basic "orders-service" "orders-secret") :form form))]
      (is (= "ana@example.test" (:mail (:claims (jwt/decode (:access_token t))))))
      (is (= "ana@example.test" (:contact (:claims (jwt/decode (:id_token t))))))
      (is (= "ana@example.test"
             (:contact (:body (call "GET" "/am/oauth2/realms/root/realms/alpha/userinfo"
                                    :headers {"Authorization" (str "Bearer " (:access_token t))})))))))
  (testing "the script's exception is the request's error"
    (let [r (call "POST" "/am/oauth2/realms/root/realms/alpha/access_token"
                  :headers (basic "orders-service" "orders-secret")
                  :form {:grant_type "password" :username "ana" :password "ana-pw" :scope "openid" :fail "yes"})]
      (is (= 400 (:status r)))
      (is (= "invalid_request" (get-in r [:body :error])))
      (is (= "asked to fail" (get-in r [:body :error_description]))))))

(deftest the-password-policy-holds-everywhere
  (swap! (:tenant *srv*)
         (fn [t]
           (-> t
               (assoc-in [:idm-config "fieldPolicy/alpha_user" :validator]
                         [{:type "length-based" :enabled true :minPasswordLength 10}
                          {:type "character-set" :enabled true :characterSet ["1:0123456789" "0:!?#"] :minCharacterSets 1}
                          {:type "repeated-characters" :enabled true :maxConsecutiveLength 2}
                          {:type "attribute-value" :enabled true :checkSubstrings true :minSubstringLength 5}
                          {:type "unique-characters" :enabled false :minUniqueCharacters 50}])
               (assoc-in [:managed-schemas "alpha_user" :schema :properties :userName :policies] [{:policyId "unique"}]))))
  (let [create #(call "POST" "/openidm/managed/alpha_user?_action=create" :headers bearer
                      :body {:userName %1 :password %2})
        broken (fn [r] (for [p (get-in r [:body :detail :failedPolicyRequirements]), q (:policyRequirements p)]
                         [(:property p) (:policyRequirement q)]))]
    (testing "over REST"
      (let [r (create "vasile" "vasile111")]
        (is (= 403 (:status r)))
        (is (= #{["password" "LENGTH_BASED"] ["password" "REPEATED_CHARACTERS"] ["password" "ATTRIBUTE_VALUE"]}
               (set (broken r)))))
      (is (= 201 (:status (create "vasile" "Long-enough-42"))))
      (is (= [["userName" "UNIQUE"]] (vec (broken (create "vasile" "Long-enough-42")))))
      (is (= {:result false
              :failedPolicyRequirements [{:property "password"
                                          :policyRequirements [{:policyRequirement "CHARACTER_SET"}]}]}
             (-> (call "POST" "/openidm/policy/managed/alpha_user/*?_action=validateProperty" :headers bearer
                       :body {:object {} :properties {:password "no-digits-here"}})
                 :body
                 (update-in [:failedPolicyRequirements 0 :policyRequirements] (fn [rs] (mapv #(dissoc % :params) rs)))
                 (update :failedPolicyRequirements vec))))
      (is (some #{"LENGTH_BASED"}
                (->> (call "GET" "/openidm/policy/managed/alpha_user/*" :headers bearer) :body :properties
                     (filter #(= "password" (:name %))) first :policyRequirements)))))
  (testing "in a journey, a refused password brings the whole page back"
    (add-journey! "Register" [["PageNode" {:nodes [{:_id "u1" :nodeType "ValidatedUsernameNode"}
                                                   {:_id "p1" :nodeType "ValidatedPasswordNode"}]}]]
                  engine/success-id)
    (swap! (:tenant *srv*) update-in [:realms "alpha" :nodes] merge
           {"u1" {:validateInput true} "p1" {:validateInput true}})
    (let [path "/am/json/realms/root/realms/alpha/authenticate?authIndexType=service&authIndexValue=Register"
          send (fn [asked user password]
                 (call "POST" path
                       :body (-> (:body asked)
                                 (assoc-in [:callbacks 0 :input 0 :value] user)
                                 (assoc-in [:callbacks 1 :input 0 :value] password))))
          page (call "POST" path)
          refused (send page "doina" "short")]
      (is (= ["ValidatedCreateUsernameCallback" "ValidatedCreatePasswordCallback"]
             (map :type (get-in refused [:body :callbacks]))))
      (is (= "LENGTH_BASED"
             (-> (->> (get-in refused [:body :callbacks 1 :output]) (filter #(= "failedPolicies" (:name %))) first :value first)
                 (json/parse-string true) :policyRequirement)))
      (is (string? (get-in (send refused "doina" "Long-enough-42") [:body :tokenId]))))))

(deftest access-rules-hold-end-users-and-the-unknown
  (let [cookie {"Cookie" (first (str/split (:cookie (login "alpha" "ana" "ana-pw")) #";"))}
        ana (:_id (idm/find-by (:idm *srv*) "alpha_user" :userName "ana"))
        _ (idm/create! (:idm *srv*) "alpha_user" {:_id "other" :userName "other"})
        status #(:status (call "GET" % :headers cookie))]
    (is (= 200 (status "/openidm/endpoint/profile/ana")) "the export's rule")
    (is (= 403 (status (str "/openidm/managed/alpha_user/" ana))))
    (swap! (:tenant *srv*) update-in [:idm-config "access" :configs] conj
           {:pattern "managed/alpha_user/*" :roles "internal/role/openidm-authorized" :methods "read"
            :customAuthz "ownDataOnly()"}
           {:pattern "policy/*" :roles "*" :methods "read"})
    (is (= 200 (status (str "/openidm/managed/alpha_user/" ana))))
    (is (= 403 (status "/openidm/managed/alpha_user/other")))
    (is (= 200 (status "/openidm/policy/managed/alpha_user")))
    (is (= 200 (:status (call "GET" "/openidm/policy/managed/alpha_user"))) "a rule for anyone")
    (is (= 401 (:status (call "GET" "/openidm/managed/alpha_user/other"))))
    (is (= 200 (:status (call "GET" "/openidm/managed/alpha_user/other" :headers bearer))) "administrators are not held")))

(deftest the-exports-cors-origins-and-theme
  (swap! (:tenant *srv*) assoc :cors {:services [{:acceptedOrigins ["https://shop.example.test"]}]})
  (let [preflight (fn [origin]
                    (.statusCode (.send http (-> (HttpRequest/newBuilder (URI. (str (get-in *srv* [:opts :public-url]) "/am/json/serverinfo/*")))
                                                 (.method "OPTIONS" (HttpRequest$BodyPublishers/noBody))
                                                 (.header "origin" origin)
                                                 (.header "access-control-request-method" "POST")
                                                 (.build))
                                        (HttpResponse$BodyHandlers/ofString))))]
    (is (= 204 (preflight "https://shop.example.test")))
    (is (= 403 (preflight "https://evil.example.test"))))
  (swap! (:tenant *srv*) assoc-in [:idm-config "ui/themerealm"]
         {:realm {:alpha [{:isDefault true :primaryColor "#123456" :logo {:en "https://shop.example.test/logo.png"}
                           :backgroundColor "</style><script>"}]}})
  (let [page (:body (call "GET" "/am/XUI/?realm=/alpha"))]
    (is (str/includes? page "button{background:#123456"))
    (is (str/includes? page "<img src=\"https://shop.example.test/logo.png\""))
    (is (not (str/includes? page "</style><script>")))))

(deftest the-realms-services-are-obeyed
  (testing "the theme the config manager wrote"
    (is (str/includes? (:body (call "GET" "/am/XUI/?realm=/alpha&authIndexValue=Login")) "button{background:#324054")))
  (testing "where a sign-in may go on to"
    (let [checked #(get-in (call "POST" "/am/json/realms/root/realms/alpha/users?_action=validateGoto" :body {:goto %})
                           [:body :successURL])]
      (is (= "http://app.example.test/shop?a=1" (checked "http://app.example.test/shop?a=1")))
      (is (= "/am/oauth2/authorize?x=1" (checked "/am/oauth2/authorize?x=1")))
      (is (= "/enduser/?realm=/alpha" (checked "http://evil.example.test/")))
      (is (= "/enduser/?realm=/alpha" (checked "//evil.example.test/")))))
  (testing "lifetimes of tokens and sessions"
    (swap! (:tenant *srv*) assoc-in [:realms "alpha" :oauth2 :coreOAuth2Config :accessTokenLifetime] 77)
    (is (= 77 (get-in (token "alpha" "orders-service" "orders-secret") [:body :expires_in])))
    (let [id (get-in (login "alpha" "ana" "ana-pw") [:body :tokenId])
          valid? #(get-in (call "POST" "/am/json/realms/root/realms/alpha/sessions?_action=validate" :body {:tokenId id})
                          [:body :valid])]
      (is (true? (valid?)))
      (swap! (:sso *srv*) update-in [id :auth-time] - (* 121 60))
      (is (false? (valid?)) "past the two hours of session.json"))))

(deftest a-page-sends-its-stage-and-titles
  (add-journey! "Titled" [["PageNode" {:nodes [{:_id "u9" :nodeType "UsernameCollectorNode"}] :stage "who-are-you"
                                       :pageHeader {:en "Welcome back"} :pageDescription {:en "Your name, please"}}]]
                engine/success-id)
  (is (= {:stage "who-are-you" :header "Welcome back" :description "Your name, please"}
         (select-keys (:body (run-journey "Titled")) [:stage :header :description]))))
