(ns sling.am
  "The smaller AM and platform endpoints a service or a tool touches besides journeys and OAuth:

    GET  /am/json/serverinfo/*  and  /am/json/serverinfo/version      (Frodo probes both)
    POST /am/json/realms/root/realms/<r>/sessions?_action=validate|getSessionInfo|logout
    GET  /am/XUI/?realm=/<r>&goto=<url>        a bare login page that drives /authenticate
    GET  /am/UI/Logout?goto=<url>               ends the session
    GET|PUT|DELETE /environment/variables[/<id>]   ESVs; scripts see esv-a-b as esv.a.b
    GET  /environment/secrets[/<id>]           names and metadata only, never values

  An SSO session is what a successful /authenticate leaves behind:
  {tokenId {:username :user-id :user :realm :props :auth-time}}."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [sling.jwt :as jwt]
            [sling.store :as store]
            [sling.web :as web])
  (:import (java.util Base64)))

(defn serverinfo [{:keys [opts]} what]
  (case what
    "*" {:_id "*" :_rev "0" :domains [] :protectedUserAttributes ["telephoneNumber" "mail"]
         :cookieName (:cookie-name opts) :secureCookie false :forgotPassword "false" :forgotUsername "false"
         :kbaEnabled "false" :selfRegistration "false" :lang "en-US" :successfulUserRegistrationDestination "default"
         :socialImplementations [] :referralsEnabled "false"
         :zeroPageLogin {:enabled true :refererWhitelist [] :allowedWithoutReferer true}
         :realm "/" :xuiUserSessionValidationEnabled true :fileBasedConfiguration true :userIdAttributes []
         :cloudOnlyFeaturesEnabled true}
    "version" {:_id "version" :_rev "0" :version "8.0.1"
               :fullVersion "ForgeRock Access Management 8.0.1 Build sling (2026-October-23 00:00)"
               :revision "sling" :date "2026-October-23 00:00"}
    nil))

(defn- universal-id [realm user-id] (str "id=" user-id ",ou=user,o=" realm ",ou=services,ou=am-config"))

(defn- session-limits
  "Seconds session `s` may last and sit idle, nil = no limit: its realm's session service, unless a
  journey node set its own."
  [tenant s]
  (let [{:keys [maxSessionTime maxIdleTime]} (merge (get-in (store/in-realm tenant (:realm s)) [:session-service :dynamic])
                                                    (:limits s))]
    {:max (some-> maxSessionTime (* 60)) :idle (some-> maxIdleTime (* 60))}))

(defn live-session
  "The SSO session `id` while the realm's session service lets it live, else nil."
  [{:keys [sso tenant]} id]
  (when-let [s (get @sso id)]
    (let [{:keys [max idle]} (session-limits @tenant s)
          now (jwt/now)]
      (if (or (and max (> now (+ (:auth-time s) max)))
              (and idle (> now (+ (:last-seen s (:auth-time s)) idle))))
        (do (swap! sso dissoc id) nil)
        (do (swap! sso (fn [m] (cond-> m (contains? m id) (assoc-in [id :last-seen] now)))) s)))))

(defn- allowed-goto?
  "Whether the realm's validation service lets a sign-in go on to `goto`. Paths on the tenant
  itself always may; without a validation service everything may."
  [{:keys [opts tenant]} realm goto]
  (let [patterns (get-in (store/in-realm @tenant realm) [:validation-service :validGotoDestinations])
        pattern (fn [p] (re-pattern (str/join ".*" (map #(java.util.regex.Pattern/quote %) (str/split p #"\*" -1)))))]
    (boolean (or (nil? patterns)
                 (re-matches #"/(?![/\\]).*" goto)
                 (str/starts-with? goto (str (:public-url opts) "/"))
                 (some #(re-matches (pattern %) goto) patterns)))))

(defn users
  "validateGoto, which the login page asks before it follows `goto`."
  [srv req realm]
  (if (= "validateGoto" (web/param req "_action"))
    (let [goto (str (:goto (web/json-body req)))]
      (web/json 200 {:successURL (if (allowed-goto? srv realm goto) goto (str "/enduser/?realm=/" realm))}))
    (web/error 400 (str "unknown _action " (pr-str (web/param req "_action"))))))

(defn ui-logout
  "GET /am/UI/Logout, the older address apps and web agents still send people to: the session ends
  and the browser goes to `goto` when the realm allows it, else to a signed-out page."
  [{:keys [sso opts tenant] :as srv} req]
  (let [id (get (web/cookies req) (:cookie-name opts))
        realm (or (:realm (live-session srv id))
                  (not-empty (str/replace (str (web/param req "realm")) #"^/" ""))
                  (:realm @tenant))
        goto (web/param req "goto")]
    (swap! sso dissoc id)
    (assoc-in (if (and goto (allowed-goto? srv realm goto)) (web/redirect goto) (web/html "Signed out."))
              [:headers "Set-Cookie"] [(str (:cookie-name opts) "=; Path=/; Max-Age=0")])))

(defn sessions [{:keys [sso tenant opts] :as srv} req realm]
  (let [action (web/param req "_action")
        id (or (:tokenId (web/json-body req)) (web/header req (:cookie-name opts))
               (get (web/cookies req) (:cookie-name opts)))
        s (live-session srv id)]
    (case action
      "validate" (web/json 200 (if s
                                 {:valid true :sessionUid id :uid (:user-id s) :realm (str "/" (:realm s))}
                                 {:valid false}))
      "getSessionInfo" (if s
                         (web/json 200 {:username (:username s) :universalId (universal-id (:realm s) (:user-id s))
                                        :realm (str "/" (:realm s)) :latestAccessTime (str (java.time.Instant/now))
                                        :maxIdleExpirationTime (str (.plusSeconds (java.time.Instant/now)
                                                                                   (or (:idle (session-limits @tenant s)) 1800)))
                                        :maxSessionExpirationTime (str (.plusSeconds (java.time.Instant/ofEpochSecond (:auth-time s))
                                                                                     (or (:max (session-limits @tenant s)) 43200)))
                                        :properties (or (:props s) {})})
                         (web/error 401 "Invalid session"))
      "logout" (if s
                 (do (swap! sso dissoc id) (web/json 200 {:result "Successfully logged out"}))
                 (web/error 401 "Invalid session"))
      (web/error 400 (str "unknown _action " (pr-str action))))))

;; ---- ESVs ----------------------------------------------------------------------------------

(defn esv-key [id] (str/replace id "-" "."))

(defn- b64 [s] (.encodeToString (Base64/getEncoder) (.getBytes (str s) "UTF-8")))
(defn- unb64 [s] (String. (.decode (Base64/getDecoder) ^String s) "UTF-8"))

(defn- variable
  "One ESV as the API shows it; `meta` (description, expressionType) is what the export or the last PUT said."
  [id value meta]
  {:_id id :valueBase64 (b64 value) :expressionType (or (:expressionType meta) "string") :description (or (:description meta) "") :loaded true
   :lastChangeDate (str (java.time.Instant/now)) :lastChangedBy "sling"})

(defn environment
  "/environment/variables and /environment/secrets against :esv and :secrets ({\"esv.a.b\" value})
  in the tenant's services. A PUT is live at once; the real tenant needs a restart for that."
  [tenant req kind id]
  (let [m (:method req)
        esv (get-in @tenant [:services :esv])
        secrets (get-in @tenant [:services :secrets])]
    (case kind
      "variables"
      (cond
        (and (nil? id) (= m "GET"))
        (let [vs (for [[k val] (sort esv)] (variable (str/replace k "." "-") val (get-in @tenant [:services :esv-meta (str/replace k "." "-")])))]
          (web/json 200 {:result (vec vs) :resultCount (count vs) :pagedResultsCookie nil
                         :totalPagedResultsPolicy "NONE" :totalPagedResults -1 :remainingPagedResults -1}))
        (= m "GET") (if-some [val (get esv (esv-key id))] (web/json 200 (variable id val (get-in @tenant [:services :esv-meta id]))) (web/error 404 (str "variable " id " not found")))
        (= m "PUT") (let [b (web/json-body req)
                          val (if (:valueBase64 b) (unb64 (:valueBase64 b)) (:value b))]
                      (swap! tenant (fn [t] (-> t (assoc-in [:services :esv (esv-key id)] val)
                                                (assoc-in [:services :esv-meta id] (select-keys b [:description :expressionType])))))
                      (web/json 200 (variable id val (select-keys b [:description :expressionType]))))
        (= m "DELETE") (if-some [val (get esv (esv-key id))]
                         (do (swap! tenant update-in [:services :esv] dissoc (esv-key id)) (web/json 200 (variable id val nil)))
                         (web/error 404 (str "variable " id " not found")))
        :else (web/error 405 m))
      "secrets"
      (let [meta (fn [k] {:_id (str/replace k "." "-") :encoding "generic" :useInPlaceholders true
                          :activeVersion "1" :loaded true :description ""})]
        (cond
          (and (nil? id) (= m "GET")) (let [ss (mapv meta (sort (keys secrets)))]
                                        (web/json 200 {:result ss :resultCount (count ss)}))
          (= m "GET") (if (contains? secrets (esv-key id)) (web/json 200 (meta (esv-key id))) (web/error 404 (str "secret " id " not found")))
          :else (web/error 501 "secret writes are not modelled"))))))

;; ---- the login page ------------------------------------------------------------------------

(defn- html-text [s] (str/escape (str s) {\< "&lt;" \> "&gt;" \& "&amp;" \" "&quot;"}))

(defn- journey-links
  "Not on the real page: every journey of every realm, to click."
  [realms]
  (str/join
   (for [[realm {:keys [trees]}] (sort-by key realms)]
     (str "<p><b>" (html-text realm) "</b> "
          (str/join " " (for [j (sort (keys trees))]
                          (str "<a href=\"/am/XUI/?realm=/" (web/url-encode realm) "&amp;authIndexType=service&amp;authIndexValue="
                               (web/url-encode j) "\">" (html-text j) "</a>")))
          "</p>"))))

(defn- theme
  "The realm's theme for this journey in the export: the one linked to it, else the default one."
  [tenant realm journey]
  (let [themes (get-in tenant [:idm-config "ui/themerealm" :realm (keyword realm)])]
    (or (first (filter #(some #{journey} (:linkedTrees %)) themes))
        (first (filter :isDefault themes))
        (first themes))))

(defn- theme-html
  "Its colours and logo. Values are written into the page, so only plain colours and URLs pass."
  [{:keys [primaryColor backgroundColor backgroundImage buttonRounded logo]}]
  (let [text (fn [x] (str (if (map? x) (or (:en x) (first (vals x))) x)))
        colour (fn [x] (re-matches #"#[0-9a-fA-F]{3,8}|[a-z]+|rgba?\([0-9., %]+\)" (text x)))
        url (fn [x] (re-matches #"https?://[^\s\"'<>()\\]+" (text x)))]
    (str "<style>"
         (when-let [c (colour backgroundColor)] (str "body{background-color:" c "}"))
         (when-let [u (url backgroundImage)] (str "body{background-image:url(\"" u "\");background-size:cover}"))
         (when-let [c (colour primaryColor)] (str "button{background:" c ";color:#fff;border:0}"))
         (when (number? buttonRounded) (str "button{border-radius:" buttonRounded "px}"))
         "</style>"
         (when-let [u (url logo)] (str "<img src=\"" u "\" alt=\"\" style=\"max-width:100%;max-height:4rem\">")))))

(defn login-page
  "A plain page that runs a journey through /authenticate, one round of callbacks at a time, and
  follows `goto` once the session cookie is set. Stands in for the hosted login UI; the realm,
  journey and resume link come from its own URL."
  [tenant realm journey]
  (let [realm (or (not-empty (str/replace (str realm) #"^/" "")) (:realm tenant))]
    (web/html (-> (slurp (io/resource "sling/login.html"))
                  (str/replace "<!--theme-->" (theme-html (theme tenant realm journey)))
                  (str/replace "<!--journeys-->" (journey-links (:realms tenant)))))))
