(ns sling.journey-steps-test
  "Step types one by one: state in, what the node answers. The passkey is answered the way an
  authenticator does it, with a key made here."
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [sling.device]
            [sling.engine :as engine]
            [sling.idm :as idm]
            [sling.mfa :as mfa]
            [sling.nodes])
  (:import (java.security KeyPairGenerator MessageDigest Signature)
           (java.security.spec ECGenParameterSpec)
           (java.util Arrays Base64)))

(defn- tenant [& {:as extra}]
  (let [store (atom {})]
    (idm/create! store "alpha_user" {:_id "u1" :userName "ana" :mail "ana@example.test" :roles ["admin" "buyer"]})
    (merge {:services {:idm store :realm "alpha" :users {"ana" {:password "pw"}} :clients {"agent-1" {:secret "s1"}}}}
           extra)))

(defn- step [t type config & {:keys [shared transient existing answers]}]
  (let [inputs (mapv (fn [a] (if (map? a) a {:value a})) answers)]
    (engine/run-node {:type type :config config :tenant t :inputs inputs :all-inputs inputs
                      :session {:journey "j" :shared (or shared {}) :transient (or transient {}) :existing (or existing {})
                                :request {:headers {"host" ["localhost:8080"]}}}})))

(defn- user [t] (idm/read-obj (get-in t [:services :idm]) "alpha_user" "u1"))
(def ^:private ana {"username" "ana"})

(deftest session-and-timing-steps
  (let [t (tenant)]
    (is (= {"username" "anonymous"} (:shared (step t "AnonymousUserNode" {}))))
    (is (= {"who" "ana"} (:shared (step t "SessionDataNode" {:sessionDataKey "UserId" :sharedStateKey "who"}
                                        :existing {"UserId" "ana"}))))
    (is (= [{:name "seen" :value "1"}] (:cookies (step t "SetCustomCookieNode" {:name "seen" :value "1"}))))
    (is (= "https://x.test/no" (:failure-url (step t "SetFailureUrlNode" {:failureUrl "https://x.test/no"}))))
    (let [started (:shared (step t "TimerStartNode" {:startTimeProperty "t0"}))]
      (is (number? (get started "t0")))
      (is (= "outcome" (:outcome (step t "TimerStopNode" {:startTimeProperty "t0" :metricKey "m"} :shared started)))))
    (is (= {:maxSessionTime 10} (:session-limits (step t "SetSessionPropertiesNode" {:maxSessionTime 10}))))))

(deftest retry-limit
  (let [t (tenant)
        outcomes (fn [config] (for [_ (range 4)] (:outcome (step t "RetryLimitDecisionNode" config :shared ana))))]
    (testing "counted on the user unless the node says not to; three retries, then no more"
      (is (= ["Retry" "Retry" "Retry" "Reject"] (vec (outcomes {:retryLimit 3}))))
      (is (= 4 (:retryLimitNodeCount (user t))))
      (is (:error (step t "RetryLimitDecisionNode" {}))))
    (testing "counted in state"
      (let [config {:_id "r" :retryLimit 1 :incrementUserAttributeOnFailure false}
            one (step t "RetryLimitDecisionNode" config)]
        (is (= "Retry" (:outcome one)))
        (is (= "Reject" (:outcome (step t "RetryLimitDecisionNode" config :shared (:shared one)))))))))

(deftest headers-and-connector-credentials
  (let [t (tenant)
        login (fn [user pw] (engine/run-node
                             {:type "ZeroPageLoginNode" :config {} :tenant t
                              :session {:request {:headers {"x-openam-username" [user] "x-openam-password" [pw]}}}}))]
    (is (= {"username" "ana"} (:shared (login "=?UTF-8?B?YW5h?=" "pw"))))
    (is (= "noCredentials" (:outcome (login "ana" " "))))
    (is (= "AUTHENTICATED" (:outcome (step t "PassthroughAuthenticationNode" {:identityAttribute "uid" :passwordAttribute "secret"}
                                           :shared {"uid" "ana"} :transient {"secret" "pw"}))))))

(deftest polling-wait
  (let [t (tenant)
        poll (fn [config shared & answers] (step t "PollingWaitNode" (assoc config :_id "p") :shared shared :answers answers))]
    (let [first-round (poll {:secondsToWait 0} {})]
      (is (= "PollingWaitCallback" (-> first-round :callbacks first :type)))
      (is (= "DONE" (:outcome (poll {:secondsToWait 0} (:shared first-round))))))
    (testing "asked too early it asks again, then calls it spam; the exit button leaves"
      (let [config {:secondsToWait 60 :spamDetectionEnabled true :spamDetectionTolerance 1 :exitable true}
            one (poll config {})
            two (poll config (:shared one) 100)]
        (is (= ["PollingWaitCallback" "ConfirmationCallback"] (map :type (:callbacks two))))
        (is (= "SPAM" (:outcome (poll config (:shared two) 100))))
        (is (= "EXITED" (:outcome (poll config (:shared one) 0))))))))

(deftest decisions
  (let [t (tenant :idm-config {"selfservice.terms" {:active "2.0"}})
        outcome (fn [type config & more] (:outcome (apply step t type config more)))]
    (is (= "true" (outcome "AttributeValueDecisionNode" {:comparisonAttribute "roles" :comparisonOperation "EQUALS" :comparisonValue "buyer"} :shared ana)))
    (is (= "false" (outcome "AttributeValueDecisionNode" {:comparisonAttribute "telephoneNumber" :comparisonOperation "PRESENT"} :shared ana)))
    (is (= "false" (outcome "TermsAndConditionsDecisionNode" {} :shared ana)))
    (idm/patch! (get-in t [:services :idm]) "alpha_user" "u1"
                [{:operation "replace" :field "/_meta/termsAccepted" :value {:termsVersion "2.0"}}])
    (is (= "true" (outcome "TermsAndConditionsDecisionNode" {} :shared ana)))
    (is (= "true" (outcome "AgentDataStoreDecisionNode" {} :shared {"username" "agent-1"} :transient {"password" "s1"})))
    (is (= "false" (outcome "AgentDataStoreDecisionNode" {} :shared {"username" "agent-1"} :transient {"password" "no"})))
    (is (= ["AUTHENTICATED" "FAILED" "MISSING"]
           (for [pw ["pw" "no" nil]]
             (outcome "PassthroughAuthenticationNode" {} :shared ana :transient {"password" pw}))))))

(deftest configuration-provider
  (let [script (fn [src] {:scripts {"s" {:meta {:name "provide" :evaluatorVersion "2.0" :language "JAVASCRIPT"} :source src}}})
        provide (fn [src] (step (tenant :scripts (:scripts (script src))) "ConfigProviderNode"
                                {:script "s" :nodeType "AnonymousUserNode"} :shared {"who" "guest7"}))]
    (is (= {"username" "guest7"} (:shared (provide "config = {anonymousUserName: nodeState.get('who')};"))))
    (is (= "CONFIGURATION_FAILED" (:outcome (provide "nodeState.get('who');"))))))

(deftest federation-stand-in
  (let [t (tenant)
        config {:idpEntityId "https://idp.test"}]
    (is (= "NameCallback" (-> (step t "product-Saml2Node" config) :callbacks first :type)))
    (let [known (step t "product-Saml2Node" config :answers ["ana@example.test"])]
      (is (= "ACCOUNT_EXISTS" (:outcome known)))
      (step t "product-WriteFederationInformationNode" {} :shared (:shared known))
      (is (= ["https://idp.test|ana@example.test"] (:aliasList (user t)))))
    (is (= "NO_ACCOUNT" (:outcome (step t "product-Saml2Node" config :answers ["zed@example.test"]))))))

(deftest device-profile-and-oath-storage
  (let [t (tenant)
        answer (json/generate-string {:identifier "d1" :metadata {:platform {:platform "mac"}}})
        seen (:shared (step t "DeviceProfileCollectorNode" {:deviceMetadata true} :answers [answer]))
        match #(:outcome (step t "DeviceMatchNode" {} :shared (merge ana %)))]
    (is (= "DeviceProfileCallback" (-> (step t "DeviceProfileCollectorNode" {}) :callbacks first :type)))
    (is (= "unknownDevice" (match seen)))
    (step t "DeviceSaveNode" {} :shared (merge ana seen))
    (is (= "true" (match seen)))
    (is (= "false" (match (assoc-in seen ["forgeRock.device.profile" "metadata" "platform" "platform"] "win"))))
    (testing "tolerances"
      (let [other (assoc-in seen ["forgeRock.device.profile" "metadata" "platform" "platform"] "win")
            with #(:outcome (step t "DeviceMatchNode" %1 :shared (merge ana %2)))]
        (is (= "true" (with {:acceptableVariance 1} other)))
        (is (= "true" (with {:expiration 30} seen)))
        (swap! (get-in t [:services :idm]) update-in ["alpha_user" (:_id (user t)) :_meta :deviceProfiles 0 :lastSelectedDate]
               - (* 31 86400000))
        (is (= "unknownDevice" (with {:expiration 30} seen)))))
    (testing "a match script of the tenant's own"
      (let [t (assoc t :scripts {"m" {:meta {:name "match" :evaluatorVersion "1.0" :language "JAVASCRIPT"}
                                      :source "outcome = deviceProfilesDao.getDeviceProfiles('ana', 'alpha').size() === 1 ? 'true' : 'false';"}})]
        (is (= "true" (:outcome (step t "DeviceMatchNode" {:useScript true :script "m"} :shared ana))))))
    (testing "collect and save settings"
      (is (:error (step t "DeviceProfileCollectorNode" {:maximumSize "1"}
                        :answers [(json/generate-string {:identifier (apply str (repeat 2000 "x"))})])))
      (doseq [id ["d2" "d3"]]
        (step t "DeviceSaveNode" {:maxSavedProfiles 2 :saveDeviceMetadata false :variableName "label"}
              :shared (assoc ana "label" "laptop" "forgeRock.device.profile" {"identifier" id "metadata" {"a" 1}})))
      (let [saved (get-in (user t) [:_meta :deviceProfiles])]
        (is (= ["d2" "d3"] (sort (map :identifier saved))))
        (is (= ["laptop" nil] ((juxt :alias :metadata) (last saved))))))
    (is (= "successOutcome" (:outcome (step t "OathDeviceStorageNode" {}
                                            :shared (assoc ana "oathDeviceProfile" {:uuid "o1" :sharedSecret "00"})))))
    (is (= ["o1"] (map :uuid (get-in (user t) [:_meta :oathDeviceProfiles]))))))

(deftest oath-codes-and-text-messages
  (let [sent (atom [])
        t (assoc-in (tenant) [:services :outbox] sent)
        register (fn [config] (let [r (step t "OathRegistrationNode" config :shared ana)]
                                (step t "OathRegistrationNode" config :shared (merge ana (:shared r)) :answers ["0"])
                                (:secret (last @sent))))
        verify (fn [config code] (:outcome (step t "OathTokenVerifierNode" config :shared ana :answers [code])))]
    (testing "eight digits, set where the device was registered"
      (let [secret (register {:passwordLength "8"})]
        (is (= "successOutcome" (verify {} (mfa/totp secret {:passwordLength "8"} 0))))))
    (testing "counter codes work once"
      (idm/patch! (get-in t [:services :idm]) "alpha_user" "u1" [{:operation "replace" :field "/_meta/oathDeviceProfiles" :value []}])
      (let [code (mfa/hotp (register {:algorithm "HOTP"}) 3 6 "HmacSHA1")]
        (is (= "successOutcome" (verify {:algorithm "HOTP"} code)))
        (is (= "failureOutcome" (verify {:algorithm "HOTP"} code)))))
    (testing "a text message goes to the carrier's gateway"
      (idm/patch! (get-in t [:services :idm]) "alpha_user" "u1" [{:operation "replace" :field "/telephoneNumber" :value "+1555"}
                                                                  {:operation "replace" :field "/carrier" :value "sms.test"}])
      (step t "OneTimePasswordSmsSenderNode" {:mobileCarrierAttributeName "carrier"} :shared ana :transient {"oneTimePassword" "1"})
      (is (= "+1555@sms.test" (:to (last @sent)))))))

;; ---- passkeys ------------------------------------------------------------------------------

(defn- cbor [x]
  (let [head (fn [major n] (cond (< n 24) [(+ (* major 32) n)]
                                 (< n 256) [(+ (* major 32) 24) n]
                                 :else [(+ (* major 32) 25) (quot n 256) (mod n 256)]))]
    (cond (integer? x) (if (neg? x) (head 1 (- -1 x)) (head 0 x))
          (string? x) (let [b (.getBytes ^String x "UTF-8")] (concat (head 3 (count b)) b))
          (map? x) (concat (head 5 (count x)) (mapcat (fn [[k v]] (concat (cbor k) (cbor v))) x))
          :else (concat (head 2 (count x)) x))))

(defn- bytes-of ^bytes [xs] (byte-array (map unchecked-byte xs)))
(defn- sha256 [^bytes bs] (.digest (MessageDigest/getInstance "SHA-256") bs))
(defn- ints-of [bs] (str/join "," (map int bs)))

(defn- fixed
  "A coordinate as exactly 32 bytes."
  [^BigInteger n]
  (let [bs (.toByteArray n) len (count bs)]
    (bytes-of (if (>= len 32) (Arrays/copyOfRange bs (- len 32) len) (concat (repeat (- 32 len) 0) bs)))))

(deftest a-passkey-registers-and-signs-in
  (let [t (tenant)
        pair (.generateKeyPair (doto (KeyPairGenerator/getInstance "EC") (.initialize (ECGenParameterSpec. "secp256r1"))))
        point (.getW ^java.security.interfaces.ECPublicKey (.getPublic pair))
        id (bytes-of (range 16))
        id-text (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) id)
        rp-hash (sha256 (.getBytes "localhost"))
        client (fn [type shared] (json/generate-string {:type type :challenge (get shared "sling.challenge")
                                                        :origin "http://localhost:8080"}))
        register (step t "WebAuthnRegistrationNode" {} :shared ana)
        attested (bytes-of (concat rp-hash [0x41] [0 0 0 0] (repeat 16 0) [0 16] id
                                   (cbor (array-map 1 2, 3 -7, -1 1, -2 (fixed (.getAffineX point)), -3 (fixed (.getAffineY point))))))
        registered (str/join "::" [(client "webauthn.create" (:shared register))
                                   (ints-of (bytes-of (cbor (array-map "fmt" "none" "authData" attested))))
                                   id-text])]
    (is (= ["MetadataCallback" "HiddenValueCallback"] (map :type (:callbacks register))))
    (is (= "success" (:outcome (step t "WebAuthnRegistrationNode" {} :shared (merge ana (:shared register))
                                     :answers [registered]))))
    (let [ask (step t "WebAuthnAuthenticationNode" {} :shared ana)
          answer (fn [shared]
                   (let [data (bytes-of (concat rp-hash [0x05] [0 0 0 1]))
                         text (client "webauthn.get" shared)
                         signature (.sign (doto (Signature/getInstance "SHA256withECDSA")
                                            (.initSign (.getPrivate pair))
                                            (.update (bytes-of (concat data (sha256 (.getBytes ^String text)))))))]
                     (str/join "::" [text (ints-of data) (ints-of signature) id-text ""])))
          sign-in (fn [value] (:outcome (step t "WebAuthnAuthenticationNode" {} :shared (merge ana (:shared ask))
                                              :answers [value])))]
      (is (= "success" (sign-in (answer (:shared ask)))))
      (testing "the sign count did not move"
        (is (= "signCountMismatch" (:outcome (step t "WebAuthnAuthenticationNode" {:detectSignCountMismatch true}
                                                   :shared (merge ana (:shared ask)) :answers [(answer (:shared ask))])))))
      (testing "what the platform SDK reads, and the handle as it stores it"
        (let [data (-> register :callbacks first :args :output :data)]
          (is (every? #(string? (% data)) [:pubKeyCredParams :authenticatorSelection :relyingPartyId])))
        (is (= "success" (:outcome (step t "WebAuthnAuthenticationNode" {} :shared (:shared ask)
                                         :answers [(str (answer (:shared ask)) (.encodeToString (Base64/getEncoder) (.getBytes "u1")))])))))
      (testing "no more passkeys than the node allows"
        (is (= "exceedDeviceLimit" (:outcome (step t "WebAuthnRegistrationNode" {:maxSavedDevices 1}
                                                   :shared (merge ana (:shared register)) :answers [registered])))))
      (testing "the node's own list of outcomes names them"
        (is (= "OVER" (:outcome (step t "WebAuthnRegistrationNode"
                                      {:maxSavedDevices 1 :_outcomes [{:id "OVER" :displayName "Exceed Device Limit"}]}
                                      :shared (merge ana (:shared register)) :answers [registered])))))
      (testing "kept in state for the storage node"
        (let [r (step t "WebAuthnRegistrationNode" {:postponeDeviceProfileStorage true}
                      :shared (merge ana (:shared register)) :answers [registered])]
          (is (= "success" (:outcome (step t "WebAuthnDeviceStorageNode" {} :shared ana :transient (:transient r)))))))
      (testing "another challenge, or no passkey at all"
        (is (= "failure" (sign-in (answer {"sling.challenge" "other"}))))
        (is (= "unsupported" (sign-in "unsupported")))
        (is (= "noDevice" (:outcome (step (tenant) "WebAuthnAuthenticationNode" {} :shared ana))))))))
