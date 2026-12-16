(ns sling.nodes
  "The platform nodes a stock Advanced Identity Cloud journey is made of, modelled from the node
  reference, working on the IDM store the server shares (tenant :services :idm):

    ZeroPageLoginNode  PageNode  ValidatedUsernameNode  ValidatedPasswordNode  IdentityStoreDecisionNode
    AttributeCollectorNode  PatchObjectNode  CreateObjectNode  IdentifyExistingUserNode
    IncrementLoginCountNode  LoginCountDecisionNode  QueryFilterDecisionNode
    AttributePresentDecisionNode  AccountActiveDecisionNode  RetryLimitDecisionNode
    AccountLockoutNode  ChoiceCollectorNode  MessageNode  SetSessionPropertiesNode
    AnonymousUserNode  SessionDataNode  SetCustomCookieNode  SetFailureUrlNode  TimerStartNode
    TimerStopNode  PollingWaitNode  AttributeValueDecisionNode  TermsAndConditionsDecisionNode
    AgentDataStoreDecisionNode  PassthroughAuthenticationNode  ConfigProviderNode
    product-Saml2Node  product-WriteFederationInformationNode

  Stand-ins, since the other side is not here: passthrough authentication checks the :users of
  services.edn, and the SAML node asks who the identity provider signed in.

  Conventions taken from the docs: the username goes to shared state `username`, the password to
  transient `password`, collected profile fields to `objectAttributes` (shared, the password in the
  transient copy), the identified user's id to shared `_id`. The login count is kept on the user
  under _meta/loginCount (the real property is not in the docs). Retries are counted on the user
  (retryLimitNodeCount), or in shared `<nodeId>.retryCount` when the node does not save them."
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [sling.engine :as engine]
            [sling.idm :as idm]
            [sling.log :as log]
            [sling.oauth :as oauth]
            [sling.policy :as policy]))

(defn- idm-of [tenant] (get-in tenant [:services :idm]))

(defn identity-type [tenant session cfg]
  (let [r (or (:identityResource cfg) (get-in tenant [:trees (:journey session) :identityResource]))]
    (if r (str/replace r #"^managed/" "") (str (get-in tenant [:services :realm] "alpha") "_user"))))

(defn- obj-attrs [session] (merge (get-in session [:shared "objectAttributes"]) (get-in session [:transient "objectAttributes"])))

(defn the-user
  "The user the journey has identified so far: by shared _id, else by `attr` (userName by default)."
  [{:keys [tenant session config]}]
  (let [store (idm-of tenant)
        type (identity-type tenant session config)
        attr (or (:identityAttribute config) "userName")
        v (or (get (obj-attrs session) (keyword attr)) (get (obj-attrs session) attr)
              (when (= attr "userName") (get-in session [:shared "username"])))]
    (when store
      (or (some->> (get-in session [:shared "_id"]) (idm/read-obj store type))
          (when v (idm/find-by store type (keyword attr) v))))))

(defn- router-call
  "Write through the IDM router when the server has one, so the managed object scripts run;
  straight to the store otherwise. A refusal (onValidate throwing, say) is nil."
  [tenant op args direct]
  (if-let [r (get-in tenant [:services :openidm])]
    (try (r op args) (catch clojure.lang.ExceptionInfo _ nil))
    (direct)))

(defn- no-store [] {:error "this node needs the IDM store: run it through the server, or seed :idm"})

(defn- shared-attrs [session m] {"objectAttributes" (merge (get-in session [:shared "objectAttributes"]) m)})

;; ---- page ----------------------------------------------------------------------------------

(defn localized [m] (if (map? m) (or (:en m) (first (vals m))) m))

(defn- page-texts
  "What /authenticate sends beside a page's callbacks: a front end picks its screen by `stage`."
  [{:keys [stage pageHeader pageDescription]}]
  (into {} (remove (comp str/blank? str val)
                   {:stage stage :header (localized pageHeader) :description (localized pageDescription)})))

(defmethod engine/run-node "PageNode" [{:keys [config tenant session all-inputs]}]
  (let [children (:nodes config)
        by-child (group-by :child all-inputs)
        run (fn [s i given]
              (let [{:keys [_id nodeType]} (nth children i)]
                (engine/run-node {:type nodeType :config (get-in tenant [:nodes _id]) :tenant tenant :session s
                                  :inputs (vec (remove :output given)) :all-inputs (vec given)})))]
    (loop [i 0 s session done [] out {:shared {} :transient {}} outcome nil]
      (if (= i (count children))
        (if (some :callbacks done)
          ;; one field refused brings the whole page back, as the platform shows it
          (assoc out :page (page-texts config)
                 :callbacks
                 (vec (for [[i r] (map-indexed vector done)
                            c (or (:callbacks r) (when (seq all-inputs) (:callbacks (run s i nil))))]
                        (assoc c :child i))))
          (assoc out :outcome (or outcome "outcome")))
        (let [r (run s i (get by-child i))
              s' (-> s (update :shared merge (:shared r)) (update :transient merge (:transient r)))
              out' (-> out (update :shared merge (:shared r)) (update :transient merge (:transient r))
                       (update :props merge (:props r)))]
          (if (:error r)
            r
            (recur (inc i) s' (conj done r) out' (if (:callbacks r) outcome (:outcome r)))))))))

;; ---- collectors ----------------------------------------------------------------------------

(defn- failed-policies
  "What the value of `prop` in `obj` fails, as the validated callbacks carry it."
  [{:keys [tenant session config]} prop obj]
  (let [type (identity-type tenant session config)
        store (idm-of tenant)
        taken? (fn [p v] (boolean (and store (idm/find-by store type p v))))]
    (vec (for [{:keys [policyRequirements]} (policy/failures tenant type obj [prop] taken?)
               r policyRequirements]
           (json/generate-string r)))))

(defn- validated
  "A callback that shows its property's policies and what the last answer failed."
  [{:keys [tenant session config]} kind prop failed output]
  {:type kind
   :args {:output (merge output {:policies (policy/requirements tenant (identity-type tenant session config) prop)
                                 :failedPolicies failed :validateOnly false})}})

(defmethod engine/run-node "ValidatedUsernameNode" [{:keys [config session inputs] :as ctx}]
  (let [attr (keyword (or (:usernameAttribute config) "userName"))
        check? (:validateInput config)
        u (str (:value (first inputs)))
        failed (if (and check? (seq inputs)) (failed-policies ctx attr (assoc (obj-attrs session) attr u)) [])]
    (if (and (seq inputs) (empty? failed) (not (:validate-only (first inputs))))
      {:outcome "outcome" :shared (merge {"username" u} (shared-attrs session {attr u}))}
      {:callbacks [(if check?
                     (validated ctx "ValidatedCreateUsernameCallback" attr failed {:prompt "Username"})
                     {:type "NameCallback" :args {:prompt "User Name"}})]})))

(defmethod engine/run-node "ValidatedPasswordNode" [{:keys [config session inputs] :as ctx}]
  (let [attr (keyword (or (:passwordAttribute config) "password"))
        check? (:validateInput config)
        p (str (:value (first inputs)))
        failed (if (and check? (seq inputs))
                 (failed-policies ctx attr (assoc (merge {:userName (get-in session [:shared "username"])} (obj-attrs session))
                                                  attr p))
                 [])]
    (if (and (seq inputs) (empty? failed) (not (:validate-only (first inputs))))
      {:outcome "outcome"
       :transient {"password" p "objectAttributes" (merge (get-in session [:transient "objectAttributes"]) {attr p})}}
      {:callbacks [(if check?
                     (validated ctx "ValidatedCreatePasswordCallback" attr failed {:echoOn false :prompt "Password"})
                     {:type "PasswordCallback" :args {:prompt "Password"}})]})))

(defn- schema-type [tenant type pointer]
  (let [path (interleave (repeat :properties) (map keyword (str/split pointer #"/")))]
    (get-in tenant (concat [:managed-schemas type :schema] path [:type]))))

(defmethod engine/run-node "AttributeCollectorNode" [{:keys [config tenant session inputs] :as ctx}]
  (let [type (identity-type tenant session config)
        attrs (:attributesToCollect config)
        kind #(case (schema-type tenant type %) "boolean" :boolean "number" :number :string)]
    (let [path (fn [a] (map keyword (str/split a #"/")))
          coerce (fn [a v] (case (kind a)
                             :boolean (contains? #{true "true"} v)
                             :number (if (number? v) v (parse-double (str v)))
                             v))
          collected (reduce (fn [m [a in]] (assoc-in m (path a) (coerce a (:value in))))
                            {} (map vector attrs inputs))
          failed (when (and (seq inputs) (:validateInputs config))
                   (into {} (for [a attrs :let [f (failed-policies ctx (keyword a) collected)] :when (seq f)] [a f])))]
      (if (and (seq inputs) (empty? failed) (not-any? :validate-only inputs))
        {:outcome "outcome" :shared (shared-attrs session collected)}
        {:callbacks (vec (for [a attrs]
                           {:type (case (kind a) :boolean "BooleanAttributeInputCallback"
                                        :number "NumberAttributeInputCallback" "StringAttributeInputCallback")
                            :args {:output {:name a :prompt a :required (boolean (:required config))
                                            :policies (policy/requirements tenant type (keyword a))
                                            :failedPolicies (get failed a []) :validateOnly false
                                            :value (get-in (merge (obj-attrs session) collected) (path a) "")}
                                   :default (if (= :boolean (kind a)) false "")}}))}))))

(defmethod engine/run-node "ChoiceCollectorNode" [{:keys [config inputs]}]
  (let [choices (vec (:choices config))]
    (if (seq inputs)
      (let [i (let [v (:value (first inputs))] (if (number? v) (long v) (parse-long (str v))))]
        {:outcome (get choices i (:defaultChoice config))})
      {:callbacks [{:type "ChoiceCallback" :args {:prompt (:prompt config) :choices choices
                                                   :defaultChoice (max 0 (.indexOf choices (:defaultChoice config)))}}]})))

(defmethod engine/run-node "MessageNode" [{:keys [config inputs]}]
  (if (seq inputs)
    (let [yes? (contains? #{0 "0"} (:value (first inputs)))]
      (cond-> {:outcome (if yes? "true" "false")}
        (:stateField config) (assoc :shared {(:stateField config) (if yes? 0 1)})))
    {:callbacks [{:type "TextOutputCallback" :args {:messageType 0 :message (localized (:message config))}}
                 {:type "ConfirmationCallback" :args {:prompt "" :options [(or (localized (:messageYes config)) "Yes")
                                                                         (or (localized (:messageNo config)) "No")]}}]}))

;; ---- identity ------------------------------------------------------------------------------

(defmethod engine/run-node "IdentityStoreDecisionNode" [{:keys [tenant session config] :as ctx}]
  (if-not (idm-of tenant)
    (no-store)
    (let [u (idm/find-by (idm-of tenant) (identity-type tenant session config) :userName (get-in session [:shared "username"]))
          pw (get-in session [:transient "password"])]
      (cond
        (or (nil? u) (nil? pw) (not= pw (:password u))) {:outcome "FALSE"}
        (not= "active" (or (:accountStatus u) "active")) {:outcome "LOCKED"}
        :else {:outcome "TRUE" :shared {"_id" (:_id u)}}))))

(defmethod engine/run-node "IdentifyExistingUserNode" [{:keys [tenant session config]}]
  (if-not (idm-of tenant)
    (no-store)
    (let [attr (or (:identityAttribute config) "mail")
          v (or (get (obj-attrs session) (keyword attr)) (get-in session [:shared attr]))
          u (when v (idm/find-by (idm-of tenant) (identity-type tenant session config) (keyword attr) v))]
      (if u
        {:outcome "true" :shared (merge {"_id" (:_id u)
                                         "username" (get u (keyword (or (:identifier config) "userName")) (:userName u))}
                                        (shared-attrs session {:userName (:userName u)}))}
        {:outcome "false"}))))

(defmethod engine/run-node "AttributePresentDecisionNode" [{:keys [config] :as ctx}]
  (let [u (the-user ctx)]
    {:outcome (if (and u (some? (get-in u (map keyword (str/split (:presentAttribute config) #"/"))))) "true" "false")}))

(defmethod engine/run-node "AccountActiveDecisionNode" [ctx]
  (let [u (the-user ctx)]
    {:outcome (if (and u (= "active" (or (:accountStatus u) "active"))) "true" "false")}))

(defmethod engine/run-node "QueryFilterDecisionNode" [{:keys [config] :as ctx}]
  (if-let [u (the-user ctx)]
    {:outcome (if (idm/matches? (idm/parse-filter (:queryFilter config)) u) "true" "false")}
    {:outcome "false"}))

(defmethod engine/run-node "PatchObjectNode" [{:keys [tenant session config] :as ctx}]
  (let [u (the-user ctx)
        ignored (set (map keyword (:ignoredFields config)))
        changes (apply dissoc (obj-attrs session) ignored)]
    (let [type (identity-type tenant session config)
          ops (vec (for [[k v] changes] {:operation "replace" :field (str "/" (name k)) :value v}))]
      (if (and u (idm-of tenant)
               (router-call tenant "patch" {:resource (str "managed/" type "/" (:_id u)) :ops ops}
                            #(idm/patch! (idm-of tenant) type (:_id u) ops)))
        {:outcome "PATCHED"}
        {:outcome "FAILURE"}))))

(defmethod engine/run-node "CreateObjectNode" [{:keys [tenant session config]}]
  (if-let [store (idm-of tenant)]
    (let [attrs (obj-attrs session)
          type (identity-type tenant session config)]
      (if (or (nil? (:userName attrs)) (idm/find-by store type :userName (:userName attrs)))
        {:outcome "FAILURE"}
        (if-let [u (router-call tenant "create" {:resource (str "managed/" type) :content (merge {:accountStatus "active"} attrs)}
                                #(idm/create! store type (merge {:accountStatus "active"} attrs)))]
          {:outcome "CREATED" :shared {"_id" (:_id u) "username" (:userName u)}}
          {:outcome "FAILURE"})))
    (no-store)))

(defmethod engine/run-node "IncrementLoginCountNode" [{:keys [tenant session config] :as ctx}]
  (when-let [u (the-user ctx)]
    (idm/patch! (idm-of tenant) (identity-type tenant session config) (:_id u)
                [{:operation "replace" :field "/_meta/loginCount" :value (inc (or (get-in u [:_meta :loginCount]) 0))}]))
  {:outcome "outcome"})

(defmethod engine/run-node "LoginCountDecisionNode" [{:keys [config] :as ctx}]
  (let [n (or (get-in (the-user ctx) [:_meta :loginCount]) 0)
        amount (or (:amount config) 1)]
    {:outcome (if (if (= "EVERY" (:interval config)) (and (pos? n) (zero? (mod n amount))) (= n amount)) "true" "false")}))

;; `retryLimit` retries are allowed: with 3, the fourth failure is rejected
(defmethod engine/run-node "RetryLimitDecisionNode" [{:keys [config tenant session] :as ctx}]
  (let [outcome #(if (<= % (or (:retryLimit config) 3)) "Retry" "Reject")]
    (if (false? (:incrementUserAttributeOnFailure config))
      (let [k (str (:_id config) ".retryCount")
            n (inc (or (get-in session [:shared k]) 0))]
        {:outcome (outcome n) :shared {k n}})
      ;; the count stays on the user until a journey holding this node succeeds
      (if-let [u (the-user ctx)]
        (let [n (inc (or (:retryLimitNodeCount u) 0))]
          (idm/patch! (idm-of tenant) (identity-type tenant session config) (:_id u)
                      [{:operation "replace" :field "/retryLimitNodeCount" :value n}])
          {:outcome (outcome n)})
        {:error "Retry Limit Decision: no user to keep the retry count on"}))))

(defmethod engine/run-node "AccountLockoutNode" [{:keys [tenant session config] :as ctx}]
  (when-let [u (the-user ctx)]
    (idm/patch! (idm-of tenant) (identity-type tenant session config) (:_id u)
                [{:operation "replace" :field "/accountStatus" :value (if (= "UNLOCK" (:lockAction config)) "active" "inactive")}]))
  {:outcome "outcome"})

(defmethod engine/run-node "SetSessionPropertiesNode" [{:keys [config]}]
  {:outcome "outcome"
   :props (into {} (map (fn [[k v]] [(name k) (str v)]) (:properties config)))
   ;; minutes; they replace the realm's session limits, the last node wins
   :session-limits (into {} (filter (comp number? val)) (select-keys config [:maxSessionTime :maxIdleTime]))})

;; ---- zero page login -----------------------------------------------------------------------

(defn- rfc2047
  "A header value, out of its `=?UTF-8?B?...?=` wrapping when it has one."
  [v]
  (if-let [[_ b64] (re-matches #"(?i)=\?UTF-8\?B\?([A-Za-z0-9+/=]*)\?=" v)]
    (String. (.decode (java.util.Base64/getDecoder) ^String b64) "UTF-8")
    v))

(defmethod engine/run-node "ZeroPageLoginNode" [{:keys [config session]}]
  (let [header (fn [name] (for [v (get-in session [:request :headers (str/lower-case name)]) :when (not (str/blank? v))]
                            (rfc2047 v)))
        users (header (or (:usernameHeader config) "X-OpenAM-Username"))
        passwords (header (or (:passwordHeader config) "X-OpenAM-Password"))
        referer (first (header "Referer"))
        referer-ok? (or (not (false? (:allowWithoutReferer config)))
                        (and referer (some #{referer} (:referrerWhiteList config))))]
    (cond
      (not (and (seq users) (seq passwords) referer-ok?)) {:outcome "noCredentials"}
      (or (next users) (next passwords))
      {:error (str "Expecting only one header value for username and/or password but size is "
                   (max (count users) (count passwords)) ".")}
      :else {:outcome "hasCredentials" :shared {"username" (first users)} :transient {"password" (first passwords)}})))

;; ---- session and timing --------------------------------------------------------------------

(defmethod engine/run-node "AnonymousUserNode" [{:keys [config]}]
  {:outcome "outcome" :shared {"username" (or (:anonymousUserName config) "anonymous")}})

(defmethod engine/run-node "SessionDataNode" [{:keys [config session]}]
  (let [v (get (:existing session) (:sessionDataKey config))]
    (cond-> {:outcome "outcome"} (some? v) (assoc :shared {(:sharedStateKey config) v}))))

(defmethod engine/run-node "SetCustomCookieNode" [{:keys [config]}]
  {:outcome "outcome" :cookies [config]})

(defmethod engine/run-node "SetFailureUrlNode" [{:keys [config]}]
  {:outcome "outcome" :failure-url (:failureUrl config)})

(defmethod engine/run-node "TimerStartNode" [{:keys [config]}]
  {:outcome "outcome" :shared {(:startTimeProperty config) (System/currentTimeMillis)}})

(defmethod engine/run-node "TimerStopNode" [{:keys [config session tenant]}]
  (when-let [start (get-in session [:shared (:startTimeProperty config)])]
    (log/line (:services tenant) "timer" (:metricKey config) (str (- (System/currentTimeMillis) start) " ms")))
  {:outcome "outcome"})

(defmethod engine/run-node "PollingWaitNode" [{:keys [config session inputs]}]
  (let [k (str (:_id config) ".polling")
        [until polls] (get-in session [:shared k])
        now (System/currentTimeMillis)
        wait (fn [until polls]
               {:shared {k [until polls]}
                :callbacks (cond-> [{:type "PollingWaitCallback"
                                     :args {:output {:waitTime (str (max 0 (- until now)))
                                                     :message (str (localized (:waitingMessage config)))}
                                            :output-only true}}]
                             ;; 100: no button pressed
                             (:exitable config) (conj {:type "ConfirmationCallback"
                                                       :args {:prompt "" :defaultOption 100
                                                              :options [(or (localized (:exitMessage config)) "Exit")]}}))})
        done (fn [outcome] {:outcome outcome :shared {k nil}})]
    (cond
      (nil? until) (wait (+ now (* 1000 (or (:secondsToWait config) 8))) 0)
      (#{0 "0"} (:value (first inputs))) (done "EXITED")
      (>= now until) (done "DONE")
      (and (:spamDetectionEnabled config) (>= polls (or (:spamDetectionTolerance config) 3))) (done "SPAM")
      :else (wait until (inc polls)))))

;; ---- more decisions ------------------------------------------------------------------------

(defmethod engine/run-node "AttributeValueDecisionNode" [{:keys [config] :as ctx}]
  (let [u (the-user ctx)
        v (get-in u (map keyword (str/split (str (:comparisonAttribute config)) #"/")))]
    {:outcome (if (and u (if (= "EQUALS" (:comparisonOperation config))
                           (some #(= (str %) (str (:comparisonValue config))) (if (sequential? v) v [v]))
                           (some? v)))
                "true" "false")}))

(defmethod engine/run-node "TermsAndConditionsDecisionNode" [{:keys [tenant] :as ctx}]
  (let [active (get-in tenant [:idm-config "selfservice.terms" :active])]
    {:outcome (if (and active (= active (get-in (the-user ctx) [:_meta :termsAccepted :termsVersion]))) "true" "false")}))

(defmethod engine/run-node "AgentDataStoreDecisionNode" [{:keys [tenant session]}]
  (let [agent (get (oauth/clients tenant) (get-in session [:shared "username"]))
        secret (get-in session [:transient "password"])]
    {:outcome (if (and agent secret (= secret (:secret agent))) "true" "false")}))

(defmethod engine/run-node "PassthroughAuthenticationNode" [{:keys [tenant session config]}]
  (let [attrs (obj-attrs session)
        ;; the configured attribute when the journey collected it, else username / password
        pick (fn [state k fallback] (or (get state k) (get attrs (keyword k)) (get attrs k) (get state fallback)))
        user (pick (:shared session) (or (:identityAttribute config) "userName") "username")
        password (pick (:transient session) (or (:passwordAttribute config) "password") "password")]
    {:outcome (cond (not (and (seq user) (seq password))) "MISSING_INPUT"
                    (= password (get-in tenant [:services :users user :password])) "AUTHENTICATED"
                    :else "FAILED")}))

;; ---- configuration provider ----------------------------------------------------------------

(defmethod engine/run-node "ConfigProviderNode" [{:keys [tenant session config all-inputs] :as ctx}]
  (if-let [found (get-in tenant [:scripts (:script config)])]
    (let [r (engine/run-node-script tenant session all-inputs found {:return "typeof config === 'undefined' ? null : config"})]
      (if (or (:error r) (not (map? (:value r))))
        (do (log/line (:services tenant) "journey" "configuration provider" (or (:error r) "set no `config`"))
            {:outcome "CONFIGURATION_FAILED"})
        (engine/run-node (assoc ctx :type (:nodeType config) :config (assoc (:value r) :_id (:_id config))))))
    {:error (str "script " (pr-str (:script config)) " not found")}))

;; ---- federation: no SAML runs here ---------------------------------------------------------

(defmethod engine/run-node "product-Saml2Node" [{:keys [tenant session config inputs]}]
  (let [idp (or (not-empty (:idpEntityId config)) "the identity provider")]
    (if-not (seq inputs)
      {:callbacks [{:type "NameCallback" :args {:prompt (str "Stand-in for " idp ": sign in as")}}]}
      (let [who (str (:value (first inputs)))
            store (idm-of tenant)
            type (identity-type tenant session config)
            u (when store (or (idm/find-by store type :userName who) (idm/find-by store type :mail who)))
            link {"sling.federation" (str idp "|" who)}]
        (if u
          {:outcome "ACCOUNT_EXISTS" :shared (merge link {"username" (:userName u) "_id" (:_id u)})}
          {:outcome "NO_ACCOUNT" :shared (merge link {"username" who} (shared-attrs session {:userName who :mail who}))})))))

(defmethod engine/run-node "product-WriteFederationInformationNode" [{:keys [tenant session config] :as ctx}]
  (let [u (the-user ctx)
        link (get-in session [:shared "sling.federation"])]
    (when (and u link)
      (idm/patch! (idm-of tenant) (identity-type tenant session config) (:_id u)
                  [{:operation "replace" :field "/aliasList" :value (vec (distinct (conj (vec (:aliasList u)) link)))}])))
  {:outcome "outcome"})
